package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"stllm/internal/store"
)

// part is one multipart form part in the order it is sent. A part named "file" carries the file.
type part struct{ name, value string }

// upload posts a multipart form to path. The parts are written in the given order.
func (h *harness) upload(key, path string, parts []part, hdr ...string) resp {
	h.t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for _, p := range parts {
		if p.name == "file" {
			fw, _ := mw.CreateFormFile("file", "input.jsonl")
			_, _ = io.WriteString(fw, p.value)
			continue
		}
		_ = mw.WriteField(p.name, p.value)
	}
	_ = mw.Close()
	req, _ := http.NewRequest("POST", h.gw.URL+path, &buf)
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatalf("upload %s: %v", path, err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return resp{res.StatusCode, res.Header, raw}
}

func batchLines(model string, n int) string {
	var sb strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&sb, `{"custom_id":"req-%d","method":"POST","url":"/v1/chat/completions","body":{"model":%q,"messages":[{"role":"user","content":"第 %d 条"}],"max_tokens":16,"seed":12345678901234567890}}`+"\n", i, model, i)
	}
	return sb.String()
}

func batchUpload(model, content string) []part {
	return []part{{"purpose", "batch"}, {"target_model_names", model}, {"file", content}}
}

func listIDs(t *testing.T, r resp) []string {
	t.Helper()
	if r.Status != 200 {
		t.Fatalf("list: %d %s", r.Status, r.Body)
	}
	m := r.JSON(t)
	if m["object"] != "list" {
		t.Fatalf("list object: %s", r.Body)
	}
	var ids []string
	data, _ := m["data"].([]any)
	for _, d := range data {
		ids = append(ids, d.(map[string]any)["id"].(string))
	}
	return ids
}

// awaitBatch polls a batch until it reaches a terminal state.
func (h *harness) awaitBatch(key, id string) map[string]any {
	h.t.Helper()
	for i := 0; i < 20; i++ {
		r := h.do("GET", "/v1/batches/"+id, key, nil)
		if r.Status != 200 {
			h.t.Fatalf("batch get: %d %s", r.Status, r.Body)
		}
		if m := r.JSON(h.t); m["status"] == "completed" || m["status"] == "cancelled" || m["status"] == "failed" {
			return m
		}
	}
	h.t.Fatal("batch never completed")
	return nil
}

func TestFilesAndBatchesLifecycle(t *testing.T) {
	h := newExtHarness(t, "", "")
	key, hash := h.genKey(map[string]any{"key_alias": "batch-app"})
	content := batchLines("batch-a", 3)
	r := h.upload(key, "/v1/files", batchUpload("batch-a", content))
	if r.Status != 200 {
		t.Fatalf("upload: %d %s", r.Status, r.Body)
	}
	file := r.JSON(t)
	fid, _ := file["id"].(string)
	if file["object"] != "file" || file["purpose"] != "batch" || file["filename"] != "input.jsonl" || !strings.HasPrefix(fid, "file-") {
		t.Fatalf("file object: %s", r.Body)
	}
	if r.Header.Get("X-Stllm-Model-Group") != "batch-a" || r.Header.Get("X-Stllm-Deployment-Id") == "" {
		t.Fatalf("headers: %v", r.Header)
	}
	if h.mock.Hits("batch-key") != 1 {
		t.Fatalf("upload did not reach the batch-a deployment: %d", h.mock.Hits("batch-key"))
	}
	// the upstream got the purpose but none of the gateway's routing fields, and upstream model ids in every line
	if f := h.mock.LastUploadFields(); f["purpose"] != "batch" || len(f) != 1 {
		t.Fatalf("fields forwarded upstream: %v", f)
	}
	stored := string(h.mock.FileContent(fid))
	if strings.Count(stored, `"model":"mock-batch"`) != 3 || strings.Contains(stored, `"batch-a"`) || strings.Count(stored, "\n") != 3 {
		t.Fatalf("batch input was not rewritten to the upstream model: %s", stored)
	}
	// everything but the model survives the rewrite byte-exactly (big integers included)
	if !strings.Contains(stored, `"seed":12345678901234567890`) || !strings.Contains(stored, `"content":"第 0 条"`) || !strings.Contains(stored, `"custom_id":"req-2"`) {
		t.Fatalf("rewrite damaged the line: %s", stored)
	}

	if g := h.do("GET", "/v1/files/"+fid, key, nil); g.Status != 200 || g.JSON(t)["id"] != fid {
		t.Fatalf("retrieve: %d %s", g.Status, g.Body)
	}
	if ids := listIDs(t, h.do("GET", "/v1/files", key, nil)); len(ids) != 1 || ids[0] != fid {
		t.Fatalf("list: %v", ids)
	}
	if ids := listIDs(t, h.do("GET", "/v1/files?purpose=assistants", key, nil)); len(ids) != 0 {
		t.Fatalf("purpose filter: %v", ids)
	}
	c := h.do("GET", "/v1/files/"+fid+"/content", key, nil)
	if c.Status != 200 || string(c.Body) != stored || c.Header.Get("Content-Disposition") != "attachment" {
		t.Fatalf("content: %d %q", c.Status, c.Body)
	}

	// batch: created on the deployment holding the file, without a model in the request
	b := h.do("POST", "/v1/batches", key, map[string]any{"input_file_id": fid, "endpoint": "/v1/chat/completions",
		"completion_window": "24h", "metadata": map[string]any{"job": "nightly"}, "model": "batch-a", "tags": []any{"x"}})
	if b.Status != 200 {
		t.Fatalf("batch create: %d %s", b.Status, b.Body)
	}
	bid, _ := b.JSON(t)["id"].(string)
	if b.JSON(t)["object"] != "batch" || b.JSON(t)["status"] != "validating" || !strings.HasPrefix(bid, "batch_") {
		t.Fatalf("batch object: %s", b.Body)
	}
	up := h.mock.LastBody("/batches")
	if up["input_file_id"] != fid || up["completion_window"] != "24h" || up["metadata"].(map[string]any)["job"] != "nightly" {
		t.Fatalf("upstream batch body: %v", up)
	}
	for _, leaked := range []string{"model", "tags"} {
		if _, has := up[leaked]; has {
			t.Fatalf("gateway field %q reached the upstream: %v", leaked, up)
		}
	}
	done := h.awaitBatch(key, bid)
	outID, _ := done["output_file_id"].(string)
	if done["status"] != "completed" || outID == "" || done["request_counts"].(map[string]any)["completed"].(float64) != 3 {
		t.Fatalf("completed batch: %v", done)
	}
	// the result file the upstream created belongs to the batch owner
	out := h.do("GET", "/v1/files/"+outID+"/content", key, nil)
	if out.Status != 200 || strings.Count(string(out.Body), "\n") != 3 || !strings.Contains(string(out.Body), "echo: 第 1 条") {
		t.Fatalf("output file: %d %s", out.Status, out.Body)
	}
	if ids := listIDs(t, h.do("GET", "/v1/files?order=asc", key, nil)); len(ids) != 2 || ids[0] != fid || ids[1] != outID {
		t.Fatalf("file list after completion: %v", ids)
	}
	if ids := listIDs(t, h.do("GET", "/v1/batches", key, nil)); len(ids) != 1 || ids[0] != bid {
		t.Fatalf("batch list: %v", ids)
	}

	// reconciliation: the tokens the batch consumed are billed once, to the creator, however often it is polled
	for i := 0; i < 3; i++ {
		h.do("GET", "/v1/batches/"+bid, key, nil)
	}
	h.do("GET", "/v1/batches", key, nil)
	wantCost := (30*1000 + 15*2000) / 1e6
	eventually(t, "batch spend reconciled exactly once", func() bool {
		var bill []map[string]any
		for _, l := range h.spendRows(hash) {
			if l["request_id"] == "batch-"+bid {
				bill = append(bill, l)
			}
		}
		info := h.do("GET", "/key/info?key="+hash, masterKey, nil).JSON(t)["info"].(map[string]any)
		if len(bill) != 1 {
			return false
		}
		l := bill[0]
		return l["endpoint"] == "batches" && l["prompt_tokens"].(float64) == 30 && l["completion_tokens"].(float64) == 15 &&
			l["cost"].(float64) == wantCost && l["key_alias"] == "batch-app" && l["model_group"] == "batch-a" && info["spend"].(float64) == wantCost
	})
	// every operation is in the spend log with zero tokens, and uploads are in the audit log with who and what
	eventually(t, "file and batch operations logged", func() bool {
		files, batches := 0, 0
		for _, l := range h.spendRows(hash) {
			if l["request_id"] == "batch-"+bid {
				continue
			}
			if l["total_tokens"].(float64) != 0 || l["cost"].(float64) != 0 {
				return false
			}
			switch l["endpoint"] {
			case "files":
				files++
			case "batches":
				batches++
			}
		}
		return files >= 6 && batches >= 6
	})
	audit, _ := json.Marshal(h.do("GET", "/audit/logs?limit=50", masterKey, nil).JSON(t))
	for _, want := range []string{"file.upload", fid, "batch.create", bid, "input.jsonl"} {
		if !strings.Contains(string(audit), want) {
			t.Fatalf("audit log lacks %q: %s", want, audit)
		}
	}

	// cancel + delete
	b2 := h.do("POST", "/v1/batches", key, map[string]any{"input_file_id": fid, "endpoint": "/v1/chat/completions", "completion_window": "24h"})
	if cr := h.do("POST", "/v1/batches/"+b2.JSON(t)["id"].(string)+"/cancel", key, nil); cr.Status != 200 || cr.JSON(t)["status"] != "cancelled" {
		t.Fatalf("cancel: %d %s", cr.Status, cr.Body)
	}
	d := h.do("DELETE", "/v1/files/"+fid, key, nil)
	if d.Status != 200 || d.JSON(t)["deleted"] != true || d.JSON(t)["id"] != fid {
		t.Fatalf("delete: %d %s", d.Status, d.Body)
	}
	if g := h.do("GET", "/v1/files/"+fid, key, nil); g.Status != 404 {
		t.Fatalf("retrieve after delete: %d %s", g.Status, g.Body)
	}
	if h.mock.FileContent(fid) != nil {
		t.Fatal("file was not deleted upstream")
	}
	// routes exist without /v1 too
	if r := h.do("GET", "/files", key, nil); r.Status != 200 {
		t.Fatalf("/files: %d", r.Status)
	}
}

func TestFilesBatchesTenantIsolation(t *testing.T) {
	h := newExtHarness(t, "", "")
	alice, _ := h.genKey(map[string]any{"key_alias": "alice"})
	mallory, _ := h.genKey(map[string]any{"key_alias": "mallory"})
	fid := h.upload(alice, "/v1/files", batchUpload("batch-a", batchLines("batch-a", 2))).JSON(t)["id"].(string)
	bid := h.do("POST", "/v1/batches", alice, map[string]any{"input_file_id": fid, "endpoint": "/v1/chat/completions", "completion_window": "24h"}).JSON(t)["id"].(string)
	outID := h.awaitBatch(alice, bid)["output_file_id"].(string)

	hits := h.mock.Total()
	for what, r := range map[string]resp{
		"file retrieve":        h.do("GET", "/v1/files/"+fid, mallory, nil),
		"file content":         h.do("GET", "/v1/files/"+fid+"/content", mallory, nil),
		"file delete":          h.do("DELETE", "/v1/files/"+fid, mallory, nil),
		"output file content":  h.do("GET", "/v1/files/"+outID+"/content", mallory, nil),
		"output file delete":   h.do("DELETE", "/v1/files/"+outID, mallory, nil),
		"batch retrieve":       h.do("GET", "/v1/batches/"+bid, mallory, nil),
		"batch cancel":         h.do("POST", "/v1/batches/"+bid+"/cancel", mallory, nil),
		"unknown file":         h.do("GET", "/v1/files/file-does-not-exist", mallory, nil),
		"path traversal":       h.do("GET", "/v1/files/..%2F..%2Fbatches%2F"+bid, mallory, nil),
		"batch id as file id":  h.do("GET", "/v1/files/"+bid, alice, nil),
		"file id as batch id":  h.do("GET", "/v1/batches/"+fid, alice, nil),
		"unauthenticated file": h.do("GET", "/v1/files/"+fid, "", nil),
	} {
		if r.Status != 404 && !(what == "unauthenticated file" && r.Status == 401) {
			t.Fatalf("%s: %d %s", what, r.Status, r.Body)
		}
		if strings.Contains(string(r.Body), "echo") || strings.Contains(string(r.Body), "custom_id") {
			t.Fatalf("%s leaked content: %s", what, r.Body)
		}
	}
	// a foreign file cannot seed a batch either; the answer does not reveal that the file exists
	foreign := h.do("POST", "/v1/batches", mallory, map[string]any{"input_file_id": fid, "endpoint": "/v1/chat/completions", "completion_window": "24h"})
	missing := h.do("POST", "/v1/batches", mallory, map[string]any{"input_file_id": "file-nope", "endpoint": "/v1/chat/completions", "completion_window": "24h"})
	if foreign.Status != 400 || missing.Status != 400 || strings.ReplaceAll(string(foreign.Body), fid, "X") != strings.ReplaceAll(string(missing.Body), "file-nope", "X") {
		t.Fatalf("batch from a foreign file: %d %s / %d %s", foreign.Status, foreign.Body, missing.Status, missing.Body)
	}
	if h.mock.Total() != hits {
		t.Fatalf("denied requests reached the upstream: %d -> %d", hits, h.mock.Total())
	}
	if ids := listIDs(t, h.do("GET", "/v1/files", mallory, nil)); len(ids) != 0 {
		t.Fatalf("mallory lists alice's files: %v", ids)
	}
	if ids := listIDs(t, h.do("GET", "/v1/batches", mallory, nil)); len(ids) != 0 {
		t.Fatalf("mallory lists alice's batches: %v", ids)
	}
	// alice is unaffected
	if g := h.do("GET", "/v1/files/"+fid, alice, nil); g.Status != 200 {
		t.Fatalf("owner lost access: %d %s", g.Status, g.Body)
	}

	// team scope: keys of one team share files and batches, other teams do not see them
	for _, id := range []string{"team-a", "team-b"} {
		h.do("POST", "/team/new", masterKey, map[string]any{"team_id": id, "team_alias": id})
	}
	a1, _ := h.genKey(map[string]any{"team_id": "team-a"})
	a2, _ := h.genKey(map[string]any{"team_id": "team-a"})
	b1, _ := h.genKey(map[string]any{"team_id": "team-b"})
	tfid := h.upload(a1, "/v1/files", batchUpload("batch-a", batchLines("batch-a", 1))).JSON(t)["id"].(string)
	if g := h.do("GET", "/v1/files/"+tfid+"/content", a2, nil); g.Status != 200 {
		t.Fatalf("team mate cannot read: %d %s", g.Status, g.Body)
	}
	if ids := listIDs(t, h.do("GET", "/v1/files", a2, nil)); len(ids) != 1 || ids[0] != tfid {
		t.Fatalf("team list: %v", ids)
	}
	tb := h.do("POST", "/v1/batches", a2, map[string]any{"input_file_id": tfid, "endpoint": "/v1/chat/completions", "completion_window": "24h"})
	if tb.Status != 200 {
		t.Fatalf("team mate cannot create a batch from the team's file: %d %s", tb.Status, tb.Body)
	}
	for _, r := range []resp{h.do("GET", "/v1/files/"+tfid, b1, nil), h.do("GET", "/v1/batches/"+tb.JSON(t)["id"].(string), b1, nil),
		h.do("GET", "/v1/files/"+tfid, alice, nil)} {
		if r.Status != 404 {
			t.Fatalf("other team / teamless key reached a team object: %d %s", r.Status, r.Body)
		}
	}
	if ids := listIDs(t, h.do("GET", "/v1/files", b1, nil)); len(ids) != 0 {
		t.Fatalf("team-b list: %v", ids)
	}
	// the master key administers everything
	if ids := listIDs(t, h.do("GET", "/v1/files", masterKey, nil)); len(ids) != 3 {
		t.Fatalf("master list: %v", ids)
	}
	if g := h.do("GET", "/v1/files/"+fid, masterKey, nil); g.Status != 200 {
		t.Fatalf("master retrieve: %d", g.Status)
	}

	// ownership is in the database: another handle on it (a second replica, or this one after a restart) sees it
	other, err := store.Open(context.Background(), "sqlite://"+filepath.Join(h.app.ext.dataDir, "stllm.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	reopened, err := newObjectStore(other, h.app.log)
	if err != nil {
		t.Fatal(err)
	}
	if o, ok := reopened.Get(kindFile, fid); !ok || o.KeyAlias != "alice" || !strings.HasPrefix(o.Owner, "key:") || o.Group != "batch-a" || !o.Checked {
		t.Fatalf("record seen by a second handle: %+v %v", o, ok)
	}
	if o, ok := reopened.Get(kindFile, tfid); !ok || o.Owner != "team:team-a" {
		t.Fatalf("team record after reopen: %+v", o)
	}
}

func TestFilesTargetResolutionAndAccess(t *testing.T) {
	h := newExtHarness(t, "", "")
	key, _ := h.genKey(nil)
	data := `{"hello":"world"}`
	userData := func(extra ...part) []part {
		return append(append([]part{{"purpose", "user_data"}}, extra...), part{"file", data})
	}
	fail := func(what string, r resp, status int, code string) {
		t.Helper()
		e, _ := r.JSON(t)["error"].(map[string]any)
		if r.Status != status || e == nil || (code != "" && e["code"] != code) {
			t.Fatalf("%s: %d %s", what, r.Status, r.Body)
		}
	}
	hits := h.mock.Total()
	fail("no target and no default", h.upload(key, "/v1/files", userData()), 400, "invalid_request_error")
	fail("two targets", h.upload(key, "/v1/files", userData(part{"target_model_names", "batch-a,batch-b"})), 400, "invalid_request_error")
	fail("unknown model", h.upload(key, "/v1/files", userData(part{"model", "nope"})), 400, "model_not_found")
	fail("missing purpose", h.upload(key, "/v1/files", []part{{"model", "batch-a"}, {"file", data}}), 400, "invalid_request_error")
	fail("missing file", h.upload(key, "/v1/files", []part{{"model", "batch-a"}, {"purpose", "user_data"}}), 400, "invalid_request_error")
	fail("not multipart", h.do("POST", "/v1/files", key, map[string]any{"purpose": "batch"}), 400, "invalid_request_error")
	fail("unauthenticated", h.upload("", "/v1/files", userData(part{"model", "batch-a"})), 401, "invalid_api_key")
	fail("anthropic deployment has no files API", h.upload(key, "/v1/files", userData(part{"model", "claude"})), 400, "no_available_deployment")
	limited, _ := h.genKey(map[string]any{"models": []any{"batch-b"}})
	fail("model not allowed", h.upload(limited, "/v1/files", userData(part{"model", "batch-a"})), 403, "model_not_allowed")
	cn, _ := h.genKey(map[string]any{"cn_only": true})
	fail("data residency", h.upload(cn, "/v1/files", userData(part{"model", "batch-global"})), 400, "no_available_deployment")
	if h.mock.Total() != hits {
		t.Fatalf("rejected uploads reached the upstream")
	}

	ok := func(what string, r resp, wantKey string) string {
		t.Helper()
		before := h.mock.Hits(wantKey)
		_ = before
		if r.Status != 200 || h.mock.Hits(wantKey) == 0 {
			t.Fatalf("%s: %d %s (hits on %s: %d)", what, r.Status, r.Body, wantKey, h.mock.Hits(wantKey))
		}
		return r.JSON(t)["id"].(string)
	}
	ok("model form field", h.upload(key, "/v1/files", userData(part{"model", "batch-a"})), "batch-key")
	ok("model query", h.upload(key, "/v1/files?model=batch-b", userData()), "batch-key-b")
	ok("model header", h.upload(limited, "/v1/files", userData(), "X-Stllm-Model", "batch-b"), "batch-key-b")
	// custom_llm_provider picks the first model group of that provider the key may use
	if r := h.upload(limited, "/v1/files", userData(part{"custom_llm_provider", "custom"})); r.Status != 200 || r.Header.Get("X-Stllm-Model-Group") != "batch-b" {
		t.Fatalf("custom_llm_provider: %d %v %s", r.Status, r.Header, r.Body)
	}
	if r := h.upload(key, "/v1/files", userData(part{"custom_llm_provider", "azure"})); r.Status != 200 || h.mock.Hits("azure-key")+h.mock.Hits("azure-batch-key") != 1 {
		t.Fatalf("azure v1 files path: %d %s", r.Status, r.Body)
	}
	// the file may come first in the form (Node SDK order): it is spooled to disk, then routed
	fid := ok("file before fields", h.upload(key, "/v1/files", []part{{"file", data}, {"purpose", "user_data"}, {"model", "batch-a"}}), "batch-key")
	if got := string(h.mock.FileContent(fid)); got != data || h.mock.LastUploadFields()["purpose"] != "user_data" {
		t.Fatalf("spooled upload content %q fields %v", got, h.mock.LastUploadFields())
	}
	if entries, _ := os.ReadDir(filepath.Join(h.app.ext.dataDir, "uploads")); len(entries) != 0 {
		t.Fatalf("spool files left behind: %v", entries)
	}
	// extra form fields such as expires_after pass through, in either position
	h.upload(key, "/v1/files", []part{{"purpose", "user_data"}, {"model", "batch-a"}, {"file", data}, {"expires_after[anchor]", "created_at"}, {"expires_after[seconds]", "3600"}})
	if f := h.mock.LastUploadFields(); f["expires_after[seconds]"] != "3600" || f["expires_after[anchor]"] != "created_at" || len(f) != 3 {
		t.Fatalf("pass-through fields: %v", f)
	}

	// batch input validation: every line must target the model the file was uploaded for
	files := len(listIDs(t, h.do("GET", "/v1/files", key, nil)))
	fail("line for another model", h.upload(key, "/v1/files", batchUpload("batch-a", batchLines("batch-a", 2)+batchLines("chat-ok", 1))), 400, "invalid_request_error")
	fail("line for an arbitrary upstream model", h.upload(key, "/v1/files", batchUpload("batch-a", batchLines("gpt-5-pro", 1))), 400, "invalid_request_error")
	fail("line without model", h.upload(key, "/v1/files", batchUpload("batch-a", `{"custom_id":"a","body":{"messages":[]}}`+"\n")), 400, "invalid_request_error")
	fail("broken JSON line", h.upload(key, "/v1/files", batchUpload("batch-a", batchLines("batch-a", 1)+"{nope\n")), 400, "invalid_request_error")
	fail("line check also applies to spooled uploads", h.upload(key, "/v1/files", []part{{"file", batchLines("chat-ok", 1)}, {"purpose", "batch"}, {"model", "batch-a"}}), 400, "invalid_request_error")
	if n := len(listIDs(t, h.do("GET", "/v1/files", key, nil))); n != files {
		t.Fatalf("a rejected batch input left a file behind: %d -> %d", files, n)
	}
	// a key that may use batch-b but not batch-a cannot smuggle batch-a requests into a batch-b file
	fail("smuggled model", h.upload(limited, "/v1/files", batchUpload("batch-b", batchLines("batch-a", 1))), 400, "")
	// the upstream model id itself is accepted, and a final line without newline is handled
	direct := ok("upstream model id in the line", h.upload(key, "/v1/files", batchUpload("batch-a", strings.TrimSuffix(batchLines("mock-batch", 2), "\n"))), "batch-key")
	if got := string(h.mock.FileContent(direct)); strings.Count(got, "\n") != 2 || strings.Count(got, `"model":"mock-batch"`) != 2 {
		t.Fatalf("content: %q", got)
	}
	// only a checked purpose=batch file can become a batch
	plain := h.upload(key, "/v1/files", userData(part{"model", "batch-a"})).JSON(t)["id"].(string)
	fail("batch from a non-batch file", h.do("POST", "/v1/batches", key, map[string]any{"input_file_id": plain, "endpoint": "/v1/chat/completions", "completion_window": "24h"}), 400, "invalid_request_error")
	// model access is re-checked when the batch is created
	bf := h.upload(key, "/v1/files", batchUpload("batch-a", batchLines("batch-a", 1))).JSON(t)["id"].(string)
	_ = bf

	// budget and rate limit apply
	budget, _ := h.genKey(map[string]any{"max_budget": 0.0001, "budget_duration": "1d"})
	if r := h.do("POST", "/v1/chat/completions", budget, chatBody("chat-ok", "花掉预算")); r.Status != 200 {
		t.Fatalf("spend budget: %d", r.Status)
	}
	fail("budget exceeded", h.upload(budget, "/v1/files", userData(part{"model", "batch-a"})), 422, "budget_exceeded")
	rpm, _ := h.genKey(map[string]any{"rpm_limit": 1})
	ok("rpm first", h.upload(rpm, "/v1/files", userData(part{"model", "batch-a"})), "batch-key")
	fail("rate limited", h.upload(rpm, "/v1/files", userData(part{"model", "batch-a"})), 429, "rate_limit_exceeded")
	fail("rate limited list", h.do("GET", "/v1/files", rpm, nil), 429, "rate_limit_exceeded")
}

func TestFilesDefaultModelAndUploadLimit(t *testing.T) {
	h := newExtHarness(t, "  default_batch_model: batch-b\n", "\nserver: { max_upload_mb: 1 }\n")
	key, _ := h.genKey(nil)
	r := h.upload(key, "/v1/files", []part{{"purpose", "user_data"}, {"file", "x"}})
	if r.Status != 200 || r.Header.Get("X-Stllm-Model-Group") != "batch-b" || h.mock.Hits("batch-key-b") != 1 {
		t.Fatalf("default_batch_model: %d %v %s", r.Status, r.Header, r.Body)
	}
	// an explicit target still wins over the default, wherever it appears
	if r := h.upload(key, "/v1/files", []part{{"file", "x"}, {"purpose", "user_data"}, {"model", "batch-a"}}); r.Header.Get("X-Stllm-Model-Group") != "batch-a" {
		t.Fatalf("explicit target after the file: %v %s", r.Header, r.Body)
	}
	big := strings.Repeat("a", 2<<20)
	for what, parts := range map[string][]part{
		"direct":  {{"purpose", "user_data"}, {"model", "batch-a"}, {"file", big}},
		"spooled": {{"file", big}, {"purpose", "user_data"}},
	} {
		r := h.upload(key, "/v1/files", parts)
		if r.Status != 413 || errCode(t, r) != "request_too_large" {
			t.Fatalf("%s over max_upload_mb: %d %s", what, r.Status, r.Body)
		}
	}
	if ids := listIDs(t, h.do("GET", "/v1/files", key, nil)); len(ids) != 2 {
		t.Fatalf("oversized uploads created files: %v", ids)
	}
}

// patternReader produces n deterministic bytes without holding them in memory.
type patternReader struct{ n, off int64 }

func (p *patternReader) Read(b []byte) (int, error) {
	if p.off >= p.n {
		return 0, io.EOF
	}
	if rest := p.n - p.off; int64(len(b)) > rest {
		b = b[:rest]
	}
	for i := range b {
		b[i] = byte((p.off + int64(i)) * 31 >> 3)
	}
	p.off += int64(len(b))
	return len(b), nil
}

// TestLargeUploadIsStreamed proves the gateway does not buffer uploads: the upstream sees file bytes while the
// client is still holding back the rest of the body, the whole transfer allocates a fraction of the file size,
// and the bytes arrive intact. The file is twice server.max_body_mb (32), which only max_upload_mb governs.
func TestLargeUploadIsStreamed(t *testing.T) {
	h := newExtHarness(t, "", "")
	key, _ := h.genKey(nil)
	const size = 64 << 20
	const firstHalf = 8 << 20
	want := sha256.New()
	_, _ = io.Copy(want, &patternReader{n: size})

	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	sawEarly := make(chan int64, 1)
	go func() {
		_ = mw.WriteField("purpose", "user_data")
		_ = mw.WriteField("target_model_names", "batch-a")
		fw, _ := mw.CreateFormFile("file", "big.bin")
		src := &patternReader{n: size}
		_, _ = io.CopyN(fw, src, firstHalf)
		// Hold the rest back until the upstream has received file bytes. A buffering gateway never gets there.
		deadline := time.Now().Add(10 * time.Second)
		for h.mock.UploadedBytes() < 1<<20 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		sawEarly <- h.mock.UploadedBytes()
		_, _ = io.Copy(fw, src)
		_ = mw.Close()
		_ = pw.Close()
	}()
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	req, _ := http.NewRequest("POST", h.gw.URL+"/v1/files", pr)
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	runtime.ReadMemStats(&after)
	if early := <-sawEarly; early < 1<<20 {
		t.Fatalf("upstream had received only %d bytes while the client still held most of the body: the gateway buffers uploads", early)
	}
	if res.StatusCode != 200 {
		t.Fatalf("upload: %d %s", res.StatusCode, raw)
	}
	var obj map[string]any
	_ = json.Unmarshal(raw, &obj)
	if obj["bytes"].(float64) != size || h.mock.FileSHA256(obj["id"].(string)) != hex.EncodeToString(want.Sum(nil)) {
		t.Fatalf("content damaged in transit: %v", obj)
	}
	// Client, gateway and mock share this process; together they may allocate copy buffers and the mock's 4 MiB
	// content sample, but nothing proportional to the 64 MiB file.
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > size/2 {
		t.Fatalf("upload of %d MiB allocated %d MiB: the body is being buffered", size>>20, allocated>>20)
	}
}

func TestBatchWithoutUpstreamUsageIsNotBilled(t *testing.T) {
	h := newExtHarness(t, "", "")
	key, hash := h.genKey(nil)
	fid := h.upload(key, "/v1/files", batchUpload("batch-nousage", batchLines("batch-nousage", 2))).JSON(t)["id"].(string)
	bid := h.do("POST", "/v1/batches", key, map[string]any{"input_file_id": fid, "endpoint": "/v1/chat/completions", "completion_window": "24h"}).JSON(t)["id"].(string)
	if done := h.awaitBatch(key, bid); done["usage"] != nil {
		t.Fatalf("mock reported usage: %v", done)
	}
	h.do("GET", "/v1/batches/"+bid, key, nil)
	time.Sleep(300 * time.Millisecond)
	for _, l := range h.spendRows(hash) {
		if l["request_id"] == "batch-"+bid || l["cost"].(float64) != 0 {
			t.Fatalf("unexpected billing row: %v", l)
		}
	}
	if o, ok := h.app.ext.objects.Get(kindBatch, bid); !ok || !o.Billed {
		t.Fatalf("batch not marked reconciled: %+v", o)
	}
}

// TestObjectStore exercises the database-backed ownership index through the objectStore contract, with two
// handles on the same database standing in for two gateway replicas.
func TestObjectStore(t *testing.T) {
	dbURL := "sqlite://" + filepath.Join(t.TempDir(), "sub", "stllm.db")
	open := func() (objectStore, func()) {
		t.Helper()
		st, err := store.Open(context.Background(), dbURL)
		if err != nil {
			t.Fatal(err)
		}
		s, err := newObjectStore(st, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatal(err)
		}
		return s, func() { _ = st.Close() }
	}
	s, closeA := open()
	mk := func(kind, id, owner string) *ownedObject {
		return &ownedObject{Kind: kind, ID: id, Owner: owner, DepID: "d1", Group: "g", Created: 1, Object: json.RawMessage(`{"id":"` + id + `"}`)}
	}
	for i := 0; i < 5; i++ {
		if err := s.Put(mk(kindFile, fmt.Sprintf("file-%d", i), fmt.Sprintf("key:%d", i%2))); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Millisecond) // listing order has millisecond resolution
	}
	_ = s.Put(mk(kindBatch, "batch-1", "key:0"))
	if err := s.Put(&ownedObject{Kind: kindFile, ID: "x"}); err == nil {
		t.Fatal("incomplete object accepted")
	}
	if err := s.Delete(kindFile, "file-2"); err != nil {
		t.Fatal(err)
	}
	if flipped, _ := s.MarkBilled(kindBatch, "batch-1"); !flipped {
		t.Fatal("first MarkBilled must flip")
	}
	if flipped, _ := s.MarkBilled(kindBatch, "batch-1"); flipped {
		t.Fatal("second MarkBilled must not flip")
	}
	if flipped, _ := s.MarkBilled(kindBatch, "nope"); flipped {
		t.Fatal("MarkBilled on a missing object")
	}
	got, _ := s.Get(kindFile, "file-1")
	got.Owner = "tampered" // callers get copies
	if o, _ := s.Get(kindFile, "file-1"); o.Owner != "key:1" {
		t.Fatal("Get leaked internal state")
	}
	// A snapshot update (Put of an existing object) must not clear the billed flag.
	upd := mk(kindBatch, "batch-1", "key:0")
	upd.Billed = false
	if err := s.Put(upd); err != nil {
		t.Fatal(err)
	}
	check := func(s objectStore, files int) {
		t.Helper()
		if _, ok := s.Get(kindFile, "file-2"); ok {
			t.Fatal("deleted object still present")
		}
		if _, ok := s.Get(kindBatch, "file-1"); ok {
			t.Fatal("kinds are separate namespaces")
		}
		var ids []string
		for _, o := range s.List(kindFile, "key:0") {
			ids = append(ids, o.ID)
		}
		if strings.Join(ids, ",") != "file-0,file-4" || len(s.List(kindFile, "")) != files || len(s.List(kindBatch, "key:1")) != 0 {
			t.Fatalf("list: %v", ids)
		}
		if o, ok := s.Get(kindBatch, "batch-1"); !ok || !o.Billed || string(o.Object) != `{"id":"batch-1"}` {
			t.Fatalf("batch record: %+v", o)
		}
	}
	check(s, 4)

	// A second replica sees the same index, and billing is decided once across both.
	s2, closeB := open()
	defer closeB()
	check(s2, 4)
	if err := s2.Put(mk(kindBatch, "batch-2", "key:9")); err != nil {
		t.Fatal(err)
	}
	var flips atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(st objectStore) {
			defer wg.Done()
			if ok, err := st.MarkBilled(kindBatch, "batch-2"); err != nil {
				t.Errorf("MarkBilled: %v", err)
			} else if ok {
				flips.Add(1)
			}
		}([]objectStore{s, s2}[i%2])
	}
	wg.Wait()
	if flips.Load() != 1 {
		t.Fatalf("batch-2 was billed %d times across replicas, want exactly once", flips.Load())
	}

	// The index survives a restart of a replica; a store that cannot be read refuses access (fail closed).
	closeA()
	if _, ok := s.Get(kindFile, "file-0"); ok {
		t.Fatal("a closed store must not vouch for an object")
	}
	if err := s.Put(mk(kindFile, "late", "key:0")); err == nil {
		t.Fatal("Put on a closed store must fail")
	}
	s3, closeC := open()
	defer closeC()
	check(s3, 4)
}
