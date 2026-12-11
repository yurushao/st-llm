package server

import (
	"bytes"
	"context"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Evals and Skills run against mockllm's fakes of the two APIs (internal/mockllm/evals_skills.go), written from
// the API references; nothing here was verified against OpenAI or Anthropic.

func evalBody(grader string) map[string]any {
	return map[string]any{"name": "客服质检", "data_source_config": map[string]any{"type": "custom", "item_schema": map[string]any{"type": "object"}},
		"testing_criteria": []any{map[string]any{"type": "label_model", "name": "tone", "model": grader,
			"input":  []any{map[string]any{"role": "developer", "content": "判断回复语气是否礼貌"}},
			"labels": []string{"polite", "rude"}, "passing_labels": []string{"polite"}}}}
}

func runBody(model string) map[string]any {
	return map[string]any{"name": "r1", "data_source": map[string]any{"type": "completions", "model": model,
		"source":         map[string]any{"type": "file_content", "content": []any{map[string]any{"item": map[string]any{"q": "你好"}}}},
		"input_messages": map[string]any{"type": "template", "template": []any{map[string]any{"role": "user", "content": "{{item.q}}"}}}}}
}

func TestEvalsModelAccessIsolationAndBilling(t *testing.T) {
	h := newObjHarness(t, "", "")
	key, hash := h.genKey(map[string]any{"models": []string{"obj-a", "obj-a-mini"}})
	narrow, _ := h.genKey(map[string]any{"models": []string{"obj-a"}})
	other, _ := h.genKey(nil)

	// grader model access, account and data-source rules, all before anything is created upstream
	before := h.mock.CountObjects("evals")
	if r := h.do("POST", "/v1/evals?model=obj-a", narrow, evalBody("obj-a-mini")); r.Status != 401 && r.Status != 403 {
		t.Fatalf("grader without access: %d %s", r.Status, r.Body)
	}
	h.must(400, "POST", "/v1/evals?model=obj-a", other, evalBody("obj-b")) // another provider account
	h.must(400, "POST", "/v1/evals?model=obj-a", key, evalBody("no-such")) // not a gateway model
	logs := evalBody("obj-a")
	logs["data_source_config"] = map[string]any{"type": "logs"}
	h.must(400, "POST", "/v1/evals?model=obj-a", key, logs)
	if h.mock.CountObjects("evals") != before {
		t.Fatal("a refused eval reached the upstream")
	}

	ev := h.must(200, "POST", "/v1/evals?model=obj-a", key, evalBody("obj-a-mini"))
	id := ev["id"].(string)
	if up, _ := h.mock.LastRequest("/evals"); !strings.Contains(string(jsonOf(up)), `"model":"mock-obj-mini"`) {
		t.Fatalf("grader not rewritten to the upstream id: %v", up)
	}
	// tenant isolation of the eval and its runs
	unknown := "eval_unknown0000"
	for _, rq := range [][3]any{{"GET", "/v1/evals/%s", nil}, {"POST", "/v1/evals/%s", map[string]any{"name": "x"}}, {"DELETE", "/v1/evals/%s", nil},
		{"POST", "/v1/evals/%s/runs", runBody("obj-a")}, {"GET", "/v1/evals/%s/runs", nil}} {
		f := h.do(rq[0].(string), strings.Replace(rq[1].(string), "%s", id, 1), other, rq[2])
		u := h.do(rq[0].(string), strings.Replace(rq[1].(string), "%s", unknown, 1), other, rq[2])
		if f.Status != 404 || u.Status != 404 || strings.ReplaceAll(string(f.Body), id, "X") != strings.ReplaceAll(string(u.Body), unknown, "X") {
			t.Fatalf("%v: foreign %d %s / unknown %d %s", rq[:2], f.Status, f.Body, u.Status, u.Body)
		}
	}
	if ids := listIDs(t, h.do("GET", "/v1/evals", other, nil)); len(ids) != 0 {
		t.Fatalf("other tenant lists: %v", ids)
	}
	if ids := listIDs(t, h.do("GET", "/v1/evals", key, nil)); len(ids) != 1 || ids[0] != id {
		t.Fatalf("list: %v", ids)
	}
	h.must(400, "POST", "/v1/evals/"+id, key, map[string]any{"testing_criteria": []any{}})

	// runs: every model checked, shared-account data sources refused
	h.must(403, "POST", "/v1/evals/"+id+"/runs", key, runBody("obj-b"))
	if r := h.do("POST", "/v1/evals/"+id+"/runs", key, runBody("chat-ok")); r.Status != 401 && r.Status != 403 {
		t.Fatalf("run model without access: %d %s", r.Status, r.Body)
	}
	stored := runBody("obj-a")
	stored["data_source"].(map[string]any)["source"] = map[string]any{"type": "stored_completions"}
	h.must(400, "POST", "/v1/evals/"+id+"/runs", key, stored)
	foreignFile := h.uploadFile(other, "obj-a", "evals", `{"item":{"q":"x"}}`)
	viaFile := runBody("obj-a")
	viaFile["data_source"].(map[string]any)["source"] = map[string]any{"type": "file_id", "id": foreignFile}
	h.must(400, "POST", "/v1/evals/"+id+"/runs", key, viaFile)

	run := h.must(200, "POST", "/v1/evals/"+id+"/runs", key, runBody("obj-a"))
	rid := run["id"].(string)
	if up, _ := h.mock.LastRequest("/evals/{id}/runs"); up["data_source"].(map[string]any)["model"] != "mock-obj" {
		t.Fatalf("run model not rewritten: %v", up)
	}
	// a running run cannot be deleted, nor its eval
	h.must(400, "DELETE", "/v1/evals/"+id+"/runs/"+rid, key, nil)
	// the client's polls drive it to completion; it is billed once from per_model_usage
	for i := 0; i < 3; i++ {
		h.must(200, "GET", "/v1/evals/"+id+"/runs/"+rid, key, nil)
	}
	h.must(200, "GET", "/v1/evals/"+id+"/runs", key, nil)
	evalRows := func(h2 string) []map[string]any {
		return spendRowsWhere(h, h2, func(l map[string]any) bool { return l["endpoint"] == "evals" && l["cost"].(float64) > 0 })
	}
	eventually(t, "eval run billed", func() bool { return len(evalRows(hash)) == 2 })
	var total float64
	groups := map[string]bool{}
	for _, l := range evalRows(hash) {
		total += l["cost"].(float64)
		groups[l["model_group"].(string)] = true
	}
	// data source model mock-obj on obj-a (1000/2000 per Mtok) and grader mock-obj-mini on obj-a-mini (10/20 per Mtok), 100 + 20 tokens each
	if want := 0.1 + 0.04 + 0.001 + 0.0004; total < want-1e-9 || total > want+1e-9 || !groups["obj-a"] || !groups["obj-a-mini"] {
		t.Fatalf("eval billing: %v %v", total, groups)
	}
	h.must(200, "GET", "/v1/evals/"+id+"/runs/"+rid, key, nil)
	time.Sleep(50 * time.Millisecond)
	if n := len(evalRows(hash)); n != 2 {
		t.Fatalf("billed again: %d rows", n)
	}
	h.must(200, "GET", "/v1/evals/"+id+"/runs/"+rid+"/output_items", key, nil)
	h.must(200, "DELETE", "/v1/evals/"+id+"/runs/"+rid, key, nil)

	// a run nobody polls is billed by the gateway's reconciler
	run2 := h.must(200, "POST", "/v1/evals/"+id+"/runs", key, runBody("obj-a"))
	h.must(400, "DELETE", "/v1/evals/"+id, key, nil) // a run is still going
	for i := 0; i < 3; i++ {
		h.app.reconcileJobs(context.Background())
	}
	eventually(t, "reconciled run billed", func() bool { return len(evalRows(hash)) == 4 })
	_ = run2

	// grader access is checked again at run time
	h.must(200, "POST", "/key/update", masterKey, map[string]any{"key": hash, "models": []string{"obj-a"}})
	eventually(t, "grader access revoked", func() bool {
		r := h.do("POST", "/v1/evals/"+id+"/runs", key, runBody("obj-a"))
		return r.Status == 401 || r.Status == 403
	})
	// budget
	h.must(200, "POST", "/key/update", masterKey, map[string]any{"key": hash, "models": []string{"obj-a", "obj-a-mini"}, "max_budget": 0.0000001})
	eventually(t, "budget", func() bool { return h.do("POST", "/v1/evals/"+id+"/runs", key, runBody("obj-a")).Status == 422 })
	h.must(200, "DELETE", "/v1/evals/"+id, key, nil)
}

func skillForm(t *testing.T, title string) (*bytes.Buffer, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("display_title", title)
	hdr := make(map[string][]string)
	hdr["Content-Disposition"] = []string{`form-data; name="files[]"; filename="my-skill/SKILL.md"`}
	hdr["Content-Type"] = []string{"text/markdown"}
	w, _ := mw.CreatePart(hdr)
	_, _ = io.WriteString(w, "---\nname: my-skill\ndescription: test\n---\n# 说明\n")
	_ = mw.Close()
	return &buf, mw.FormDataContentType()
}

func (h *harness) postSkill(key, path, title string) resp {
	h.t.Helper()
	body, ct := skillForm(h.t, title)
	req, _ := http.NewRequest("POST", h.gw.URL+path, body)
	req.Header.Set("Content-Type", ct)
	req.Header.Set("X-Api-Key", key)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return resp{res.StatusCode, res.Header, raw}
}

func TestSkillFormKeepsPaths(t *testing.T) {
	out, ct := encodeSkillForm([]skillPart{{name: "display_title", data: []byte("x")}, {name: "files[]", filename: "my-skill/scripts/run.py", data: []byte("print(1)")}})
	_, params, _ := mime.ParseMediaType(ct)
	mr := multipart.NewReader(bytes.NewReader(out), params["boundary"])
	var names []string
	for {
		p, err := mr.NextRawPart()
		if err != nil {
			break
		}
		_, cd, _ := mime.ParseMediaType(p.Header.Get("Content-Disposition"))
		names = append(names, cd["filename"])
	}
	if len(names) != 2 || names[1] != "my-skill/scripts/run.py" {
		t.Fatalf("parts: %v", names)
	}
}

func TestSkillsIsolationAndMessagesEnforcement(t *testing.T) {
	h := newVSConfigHarness(t, func(cfg string) string {
		// a second Anthropic account in the same model group
		return strings.Replace(cfg, "  - model_name: claude\n", "  - model_name: claude\n    params: { model: custom_anthropic/mock-claude, api_base: "+
			strings.Split(strings.Split(cfg, "custom_anthropic/mock-claude, api_base: ")[1], ",")[0]+", api_key: claude-key-2 }\n  - model_name: claude\n", 1) +
			"\nguardrails:\n  - name: no-code\n    type: tool_permission\n    default_on: false\n    default_action: allow\n    rules:\n      - { id: deny-ce, tool_name: code_execution, decision: deny }\n"
	})
	keyA, _ := h.genKey(map[string]any{"models": []string{"claude"}})
	keyB, _ := h.genKey(map[string]any{"models": []string{"claude"}})
	guarded, _ := h.genKey(map[string]any{"models": []string{"claude"}, "guardrails": []string{"no-code"}})

	r := h.postSkill(keyA, "/v1/skills?model=claude", "我的技能")
	if r.Status != 200 {
		t.Fatalf("create: %d %s", r.Status, r.Body)
	}
	sk := r.JSON(t)
	id := sk["id"].(string)
	if !strings.HasPrefix(id, "skill_") || sk["source"] != "custom" {
		t.Fatalf("skill: %v", sk)
	}
	skillKey := "claude-key"
	if h.mock.Hits("claude-key-2") > 0 {
		skillKey = "claude-key-2"
	}
	// list / get / versions / delete are the owner's only
	if l := h.must(200, "GET", "/v1/skills", keyA, nil); len(l["data"].([]any)) != 1 {
		t.Fatalf("list A: %v", l)
	}
	if l := h.must(200, "GET", "/v1/skills", keyB, nil); len(l["data"].([]any)) != 0 {
		t.Fatalf("list B: %v", l)
	}
	if l := h.must(200, "GET", "/v1/skills?source=anthropic", keyB, nil); !strings.Contains(string(jsonOf(l)), `"pptx"`) {
		t.Fatalf("anthropic list: %v", l)
	}
	h.must(200, "GET", "/v1/skills/pptx", keyB, nil)
	unknown := "skill_unknown000"
	for _, rq := range [][2]string{{"GET", "/v1/skills/%s"}, {"DELETE", "/v1/skills/%s"}, {"GET", "/v1/skills/%s/versions"}, {"DELETE", "/v1/skills/%s/versions/1"}} {
		f := h.do(rq[0], strings.Replace(rq[1], "%s", id, 1), keyB, nil)
		u := h.do(rq[0], strings.Replace(rq[1], "%s", unknown, 1), keyB, nil)
		if f.Status != 404 || u.Status != 404 || strings.ReplaceAll(string(f.Body), id, "X") != strings.ReplaceAll(string(u.Body), unknown, "X") {
			t.Fatalf("%v: %d %s / %d %s", rq, f.Status, f.Body, u.Status, u.Body)
		}
	}
	if r := h.postSkill(keyB, "/v1/skills/"+id+"/versions", "x"); r.Status != 404 {
		t.Fatalf("foreign version create: %d %s", r.Status, r.Body)
	}
	if r := h.postSkill(keyA, "/v1/skills/"+id+"/versions", "x"); r.Status != 200 {
		t.Fatalf("version create: %d %s", r.Status, r.Body)
	}
	h.must(200, "GET", "/v1/skills/"+id+"/versions", keyA, nil)

	msg := func(key string, skills []any, tools []any) resp {
		body := map[string]any{"model": "claude", "max_tokens": 64, "messages": []any{map[string]any{"role": "user", "content": "做一份三页的演示文稿"}},
			"container": map[string]any{"skills": skills}}
		if tools != nil {
			body["tools"] = tools
		}
		return h.do("POST", "/v1/messages", key, body)
	}
	custom := map[string]any{"type": "custom", "skill_id": id, "version": "latest"}
	ce := []any{map[string]any{"type": "code_execution_20250825", "name": "code_execution"}}
	if r := msg(keyB, []any{custom}, ce); r.Status != 400 || !strings.Contains(string(r.Body), "skill not found") {
		t.Fatalf("foreign skill in messages: %d %s", r.Status, r.Body)
	}
	if r := msg(keyA, []any{map[string]any{"type": "anthropic", "skill_id": "../../etc"}}, ce); r.Status != 400 {
		t.Fatalf("unknown anthropic skill: %d %s", r.Status, r.Body)
	}
	// the owner's skill pins the request to the account holding it
	for i := 0; i < 4; i++ {
		before := h.mock.Hits(skillKey)
		if r := msg(keyA, []any{custom, map[string]any{"type": "anthropic", "skill_id": "pptx", "version": "latest"}}, ce); r.Status != 200 {
			t.Fatalf("owner: %d %s", r.Status, r.Body)
		}
		if h.mock.Hits(skillKey) != before+1 {
			t.Fatalf("request %d not served by the skill's account", i)
		}
	}
	if up := h.mock.LastBody("/messages"); up["container"] == nil {
		t.Fatalf("container not forwarded: %v", up)
	}
	// code_execution is subject to tool_permission
	if r := msg(guarded, []any{map[string]any{"type": "anthropic", "skill_id": "xlsx"}}, ce); r.Status != 400 || !strings.Contains(string(r.Body), "code_execution") {
		t.Fatalf("tool_permission on code_execution: %d %s", r.Status, r.Body)
	}
	// the /anthropic pass-through applies the same rule
	if r := h.do("POST", "/anthropic/v1/messages", keyB, map[string]any{"model": "claude", "max_tokens": 16, "messages": []any{map[string]any{"role": "user", "content": "hi"}},
		"container": map[string]any{"skills": []any{custom}}}); r.Status != 400 {
		t.Fatalf("pass-through foreign skill: %d %s", r.Status, r.Body)
	}
	h.must(200, "DELETE", "/v1/skills/"+id, keyA, nil)
	h.must(404, "GET", "/v1/skills/"+id, keyA, nil)
	if r := msg(keyA, []any{custom}, ce); r.Status != 400 {
		t.Fatalf("deleted skill: %d %s", r.Status, r.Body)
	}
}
