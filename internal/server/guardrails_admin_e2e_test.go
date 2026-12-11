package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"stllm/internal/core"
	"stllm/internal/secure"
)

const registryFileGuardrails = `
guardrails:
  - { name: file-words, type: keyword, stage: input, action: block, keywords: [文件里的禁词] }
  - name: file-hook
    type: webhook
    default_on: false
    webhook: { url: "http://127.0.0.1:1/never", headers: { X-File-Secret: file-secret-value } }
`

func blockedChat(h *harness, key, text string, kv ...any) bool {
	h.t.Helper()
	r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", text, kv...))
	switch {
	case r.Status == 200:
		return false
	case r.Status == 400 && errCode(h.t, r) == "content_policy_violation":
		return true
	}
	h.t.Fatalf("chat: unexpected answer %d %s", r.Status, r.Body)
	return false
}

func litellmGuardrail(name, typ string, mode any, extra map[string]any) map[string]any {
	lp := map[string]any{"guardrail": typ, "mode": mode}
	for k, v := range extra {
		lp[k] = v
	}
	return map[string]any{"guardrail": map[string]any{"guardrail_name": name, "litellm_params": lp}}
}

func (h *harness) guardrailNames() map[string]map[string]any {
	h.t.Helper()
	r := h.do("GET", "/guardrails/list", masterKey, nil)
	if r.Status != 200 {
		h.t.Fatalf("guardrails/list: %d %s", r.Status, r.Body)
	}
	out := map[string]map[string]any{}
	for _, g := range r.JSON(h.t)["guardrails"].([]any) {
		m := g.(map[string]any)
		out[m["guardrail_name"].(string)] = m
	}
	return out
}

func TestGuardrailRegistryLifecycle(t *testing.T) {
	h := newHarness(t, registryFileGuardrails)
	key, _ := h.genKey(nil)

	// The configuration file's guardrails are listed, marked as file-owned, with no secret.
	list := h.guardrailNames()
	if g := list["file-words"]; g == nil || g["guardrail_definition_location"] != "config" || g["guardrail_id"] == "" {
		t.Fatalf("file guardrail not listed: %v", list)
	}
	if raw := h.do("GET", "/v2/guardrails/list", masterKey, nil); strings.Contains(string(raw.Body), "file-secret-value") ||
		!strings.Contains(string(raw.Body), `"webhook.headers.X-File-Secret"`) {
		t.Fatalf("file guardrail secret handling: %s", raw.Body)
	}

	// Create in LiteLLM's shape: takes effect at once (block).
	if blockedChat(h, key, "讨论一下运行时禁词") {
		t.Fatal("blocked before the guardrail exists")
	}
	r := h.do("POST", "/guardrails", masterKey, map[string]any{"guardrail": map[string]any{
		"guardrail_name": "rt-words",
		"litellm_params": map[string]any{"guardrail": "keyword", "mode": "pre_call", "default_on": true, "keywords": []string{"运行时禁词"},
			"some_unset_field": nil},
		"guardrail_info": map[string]any{"description": "runtime block list"},
	}})
	if r.Status != 200 {
		t.Fatalf("create: %d %s", r.Status, r.Body)
	}
	created := r.JSON(t)
	id, _ := created["guardrail_id"].(string)
	lp, _ := created["litellm_params"].(map[string]any)
	if id == "" || created["guardrail_name"] != "rt-words" || lp["guardrail"] != "keyword" || lp["mode"] != "pre_call" ||
		lp["default_on"] != true || created["created_at"] == nil || created["guardrail_definition_location"] != "db" ||
		created["guardrail_info"].(map[string]any)["description"] != "runtime block list" {
		t.Fatalf("create response: %s", r.Body)
	}
	hits := h.mock.Total()
	if !blockedChat(h, key, "讨论一下运行时禁词") || h.mock.Total() != hits {
		t.Fatal("created guardrail does not block")
	}
	if !blockedChat(h, key, "文件里的禁词") {
		t.Fatal("file guardrail stopped working")
	}

	// Create in the configuration-file shape: mask.
	r = h.do("POST", "/guardrails", masterKey, map[string]any{"name": "rt-pii", "type": "pii", "action": "mask", "entities": []string{"phone"}})
	if r.Status != 200 || r.JSON(t)["litellm_params"].(map[string]any)["default_on"] != true {
		t.Fatalf("create native: %d %s", r.Status, r.Body)
	}
	if blockedChat(h, key, "我的手机号是13812345678") {
		t.Fatal("mask guardrail blocked")
	}
	if up, _ := json.Marshal(h.mock.LastBody("/chat/completions")); strings.Contains(string(up), "13812345678") || !strings.Contains(string(up), "138****5678") {
		t.Fatalf("phone number reached the upstream unmasked: %s", up)
	}

	// Rejected definitions: nothing is stored.
	for name, c := range map[string]struct {
		body   any
		status int
		want   string
	}{
		"duplicate":        {litellmGuardrail("rt-words", "keyword", "pre_call", map[string]any{"keywords": []string{"x"}}), 409, "already exists"},
		"file-owned name":  {litellmGuardrail("file-words", "keyword", "pre_call", map[string]any{"keywords": []string{"x"}}), 400, "config file"},
		"litellm provider": {litellmGuardrail("g1", "bedrock", "pre_call", map[string]any{"guardrailIdentifier": "x"}), 400, "bedrock"},
		"unknown type":     {litellmGuardrail("g2", "no_such_type", "pre_call", nil), 400, "no_such_type"},
		"bad regex":        {map[string]any{"name": "g3", "type": "regex", "patterns": []any{map[string]any{"name": "p", "regex": "("}}}, 400, "Guardrail configuration error"},
		"unknown field":    {litellmGuardrail("g4", "keyword", "pre_call", map[string]any{"keywords": []string{"x"}, "guardrailIdentifier": "y"}), 400, "guardrailIdentifier"},
		"local file":       {map[string]any{"name": "g5", "type": "keyword", "keyword_files": []string{"/etc/passwd"}}, 400, "keyword_files"},
		"bad mode":         {litellmGuardrail("g6", "keyword", "logging_only", map[string]any{"keywords": []string{"x"}}), 400, "logging_only"},
		"no type":          {map[string]any{"guardrail": map[string]any{"guardrail_name": "g7", "litellm_params": map[string]any{"mode": "pre_call"}}}, 400, "type"},
		"no name":          {litellmGuardrail("", "keyword", "pre_call", map[string]any{"keywords": []string{"x"}}), 400, "guardrail_name"},
		"forged envelope":  {map[string]any{"name": "g8", "type": "webhook", "webhook": map[string]any{"url": "http://example.com", "headers": map[string]any{"A": map[string]any{"$enc": "zz"}}}}, 400, "$"},
		"not json":         {"{", 400, ""},
	} {
		r := h.do("POST", "/guardrails", masterKey, c.body)
		if r.Status != c.status || !strings.Contains(string(r.Body), c.want) {
			t.Fatalf("%s: got %d %s", name, r.Status, r.Body)
		}
	}
	if n := len(h.guardrailNames()); n != 4 {
		t.Fatalf("rejected definitions were stored: %d guardrails", n)
	}

	// Reads: by id, by name, /info; unknown → 404.
	for _, path := range []string{"/guardrails/" + id, "/guardrails/rt-words", "/guardrails/" + id + "/info"} {
		if r := h.do("GET", path, masterKey, nil); r.Status != 200 || r.JSON(t)["guardrail_id"] != id {
			t.Fatalf("GET %s: %d %s", path, r.Status, r.Body)
		}
	}
	cfgID, _ := list["file-words"]["guardrail_id"].(string)
	if r := h.do("GET", "/guardrails/"+cfgID+"/info", masterKey, nil); r.Status != 200 || r.JSON(t)["guardrail_definition_location"] != "config" {
		t.Fatalf("GET file guardrail: %d %s", r.Status, r.Body)
	}
	if r := h.do("GET", "/guardrails/nope", masterKey, nil); r.Status != 404 {
		t.Fatalf("GET unknown: %d %s", r.Status, r.Body)
	}

	// PATCH default_on=false: only keys that list the guardrail get it.
	r = h.do("PATCH", "/guardrails/"+id, masterKey, map[string]any{"litellm_params": map[string]any{"default_on": false}})
	if r.Status != 200 || r.JSON(t)["litellm_params"].(map[string]any)["default_on"] != false ||
		r.JSON(t)["guardrail_info"].(map[string]any)["description"] != "runtime block list" {
		t.Fatalf("patch: %d %s", r.Status, r.Body)
	}
	if blockedChat(h, key, "运行时禁词") {
		t.Fatal("default_on=false guardrail still applies to every key")
	}
	optIn, _ := h.genKey(map[string]any{"guardrails": []string{"rt-words"}})
	if !blockedChat(h, optIn, "运行时禁词") {
		t.Fatal("per-key opt-in does not apply the guardrail")
	}

	// PUT replaces the definition (LiteLLM's default_on default is false; set it back).
	r = h.do("PUT", "/guardrails/"+id, masterKey, litellmGuardrail("rt-words", "keyword", []string{"pre_call", "post_call"},
		map[string]any{"default_on": true, "keywords": []string{"新的禁词"}}))
	if r.Status != 200 {
		t.Fatalf("put: %d %s", r.Status, r.Body)
	}
	if mode, _ := json.Marshal(r.JSON(t)["litellm_params"].(map[string]any)["mode"]); string(mode) != `["pre_call","post_call"]` {
		t.Fatalf("put mode: %s", r.Body)
	}
	if blockedChat(h, key, "运行时禁词") || !blockedChat(h, key, "新的禁词") {
		t.Fatal("PUT did not replace the keyword list")
	}
	// An update that does not compile is refused and changes nothing.
	if r := h.do("PATCH", "/guardrails/"+id, masterKey, map[string]any{"litellm_params": map[string]any{"action": "explode"}}); r.Status != 422 {
		t.Fatalf("invalid patch: %d %s", r.Status, r.Body)
	}
	if !blockedChat(h, key, "新的禁词") {
		t.Fatal("refused update changed the guardrail")
	}
	// Rename: the new name works, the old one is free again.
	if r := h.do("PATCH", "/guardrails/"+id, masterKey, map[string]any{"guardrail_name": "file-words"}); r.Status != 400 {
		t.Fatalf("rename onto a file guardrail: %d %s", r.Status, r.Body)
	}
	if r := h.do("PATCH", "/guardrails/"+id, masterKey, map[string]any{"guardrail_name": "rt-words-2"}); r.Status != 200 || r.JSON(t)["guardrail_id"] != id {
		t.Fatalf("rename: %d %s", r.Status, r.Body)
	}
	if names := h.guardrailNames(); names["rt-words"] != nil || names["rt-words-2"] == nil || !blockedChat(h, key, "新的禁词") {
		t.Fatalf("after rename: %v", names)
	}

	// File-owned guardrails cannot be changed or deleted.
	for _, c := range [][2]string{{"PUT", cfgID}, {"PATCH", "file-words"}, {"DELETE", cfgID}, {"DELETE", "file-hook"}} {
		r := h.do(c[0], "/guardrails/"+c[1], masterKey, litellmGuardrail("file-words", "keyword", "pre_call", map[string]any{"keywords": []string{"x"}}))
		if r.Status != 400 || !strings.Contains(string(r.Body), "file-") {
			t.Fatalf("%s file-owned: %d %s", c[0], r.Status, r.Body)
		}
	}
	if !blockedChat(h, key, "文件里的禁词") {
		t.Fatal("file guardrail changed")
	}

	// A reload of the configuration file keeps the runtime guardrails.
	if err := h.app.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !blockedChat(h, key, "新的禁词") || !blockedChat(h, key, "文件里的禁词") {
		t.Fatal("reload dropped guardrails")
	}

	// Roles: a viewer reads, only an administrator writes, an ordinary key gets nothing.
	viewer, _ := h.genKey(map[string]any{"role": "viewer"})
	if r := h.do("GET", "/guardrails/list", viewer, nil); r.Status != 200 {
		t.Fatalf("viewer list: %d %s", r.Status, r.Body)
	}
	if r := h.do("DELETE", "/guardrails/"+id, viewer, nil); r.Status != 403 {
		t.Fatalf("viewer delete: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/guardrails", viewer, litellmGuardrail("v1", "keyword", "pre_call", map[string]any{"keywords": []string{"x"}})); r.Status != 403 {
		t.Fatalf("viewer create: %d %s", r.Status, r.Body)
	}
	if r := h.do("GET", "/guardrails/list", key, nil); r.Status != 403 {
		t.Fatalf("user key list: %d %s", r.Status, r.Body)
	}
	if r := h.do("GET", "/guardrails/list", "", nil); r.Status != 401 {
		t.Fatalf("anonymous list: %d %s", r.Status, r.Body)
	}

	// Delete: stops applying at once; the id is gone.
	if r := h.do("DELETE", "/guardrails/"+id, masterKey, nil); r.Status != 200 || r.JSON(t)["guardrail_name"] != "rt-words-2" {
		t.Fatalf("delete: %d %s", r.Status, r.Body)
	}
	if blockedChat(h, key, "新的禁词") {
		t.Fatal("deleted guardrail still applies")
	}
	if r := h.do("DELETE", "/guardrails/"+id, masterKey, nil); r.Status != 404 {
		t.Fatalf("second delete: %d %s", r.Status, r.Body)
	}
	if r := h.do("GET", "/guardrails/"+id, masterKey, nil); r.Status != 404 {
		t.Fatalf("get after delete: %d %s", r.Status, r.Body)
	}

	// Every write left an audit entry.
	for action, want := range map[string]int{"guardrail.new": 2, "guardrail.update": 3, "guardrail.delete": 1} {
		r := h.do("GET", "/audit/logs?action="+action, masterKey, nil)
		if data, _ := r.JSON(t)["data"].([]any); len(data) != want {
			t.Fatalf("audit %s: want %d entries: %s", action, want, r.Body)
		}
	}
	// The routes are part of the generated OpenAPI document.
	if r := h.do("GET", "/openapi.json", masterKey, nil); !strings.Contains(string(r.Body), `"/guardrails/{id}"`) {
		t.Fatalf("openapi misses the guardrail routes")
	}
}

// hookServer is a moderation webhook that blocks texts containing "forbidden" and records the headers it saw.
type hookServer struct {
	*httptest.Server
	mu    sync.Mutex
	auth  []string
	calls atomic.Int64
}

func newHookServer(t *testing.T) *hookServer {
	hs := &hookServer{}
	hs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hs.calls.Add(1)
		hs.mu.Lock()
		hs.auth = append(hs.auth, r.Header.Get("Authorization"))
		hs.mu.Unlock()
		raw, _ := io.ReadAll(r.Body)
		if strings.Contains(string(raw), "forbidden") {
			_, _ = w.Write([]byte(`{"action":"block","category":"test"}`))
			return
		}
		_, _ = w.Write([]byte(`{"action":"allow"}`))
	}))
	t.Cleanup(hs.Close)
	return hs
}

func (hs *hookServer) sawAuth(v string) bool {
	hs.mu.Lock()
	defer hs.mu.Unlock()
	for _, a := range hs.auth {
		if a == v {
			return true
		}
	}
	return false
}

func (hs *hookServer) lastAuth() string {
	hs.mu.Lock()
	defer hs.mu.Unlock()
	if len(hs.auth) == 0 {
		return ""
	}
	return hs.auth[len(hs.auth)-1]
}

func TestGuardrailRegistrySecretsAndSSRF(t *testing.T) {
	h := newHarness(t, "")
	key, _ := h.genKey(nil)
	hook, hook2 := newHookServer(t), newHookServer(t)
	const secret = "Bearer hook-s3cret-value"

	r := h.do("POST", "/guardrails", masterKey, litellmGuardrail("hook", "webhook", "pre_call", map[string]any{
		"default_on": true, "webhook": map[string]any{"url": hook.URL, "headers": map[string]any{"Authorization": secret, "X-Tenant": "t1"}}}))
	if r.Status != 200 {
		t.Fatalf("create: %d %s", r.Status, r.Body)
	}
	id := r.JSON(t)["guardrail_id"].(string)
	noSecret := func(what string, r resp) {
		t.Helper()
		if strings.Contains(string(r.Body), "s3cret") || strings.Contains(string(r.Body), "$enc") || strings.Contains(string(r.Body), "t1") {
			t.Fatalf("%s returns a secret: %s", what, r.Body)
		}
	}
	noSecret("create", r)
	if fields, _ := json.Marshal(r.JSON(t)["secret_fields"]); string(fields) != `["webhook.headers.Authorization","webhook.headers.X-Tenant"]` {
		t.Fatalf("secret_fields: %s", fields)
	}
	noSecret("list", h.do("GET", "/guardrails/list", masterKey, nil))
	noSecret("get", h.do("GET", "/guardrails/"+id, masterKey, nil))
	noSecret("audit", h.do("GET", "/audit/logs?action=guardrail.new", masterKey, nil))
	// At rest the header is encrypted.
	raws, err := h.app.store.(core.BudgetStore).ListDocs(context.Background(), docGuardrail)
	if err != nil || len(raws) != 1 || strings.Contains(string(raws[0]), "s3cret") || !strings.Contains(string(raws[0]), `"$enc"`) ||
		!strings.Contains(string(raws[0]), hook.URL) {
		t.Fatalf("stored document: %v %s", err, raws)
	}
	// ... and still reaches the webhook.
	if !blockedChat(h, key, "this is forbidden") || blockedChat(h, key, "this is fine") || hook.lastAuth() != secret {
		t.Fatalf("webhook guardrail: auth header seen %q", hook.lastAuth())
	}

	// An update that leaves the secret out keeps it.
	if r := h.do("PATCH", "/guardrails/"+id, masterKey, map[string]any{"litellm_params": map[string]any{"webhook": map[string]any{"timeout": "2s"}}}); r.Status != 200 {
		t.Fatalf("patch timeout: %d %s", r.Status, r.Body)
	} else {
		noSecret("patch", r)
	}
	if !blockedChat(h, key, "forbidden again") || hook.lastAuth() != secret {
		t.Fatalf("secret lost on update: %q", hook.lastAuth())
	}
	// Pointing the guardrail somewhere else never takes the stored secret along.
	r = h.do("PATCH", "/guardrails/"+id, masterKey, map[string]any{"litellm_params": map[string]any{"webhook": map[string]any{"url": hook2.URL}}})
	if r.Status != 400 || !strings.Contains(string(r.Body), "webhook.headers.Authorization") {
		t.Fatalf("address change with stored secrets: %d %s", r.Status, r.Body)
	}
	r = h.do("PUT", "/guardrails/"+id, masterKey, litellmGuardrail("hook", "webhook", "pre_call", map[string]any{
		"default_on": true, "webhook": map[string]any{"url": hook2.URL}}))
	if r.Status != 400 {
		t.Fatalf("PUT address change with stored secrets: %d %s", r.Status, r.Body)
	}
	if blockedChat(h, key, "ok"); hook2.calls.Load() != 0 {
		t.Fatal("refused update took effect")
	}
	r = h.do("PATCH", "/guardrails/"+id, masterKey, map[string]any{"litellm_params": map[string]any{
		"webhook": map[string]any{"url": hook2.URL, "headers": map[string]any{"Authorization": "Bearer other", "X-Tenant": ""}}}})
	if r.Status != 200 {
		t.Fatalf("address change with new secrets: %d %s", r.Status, r.Body)
	}
	if fields, _ := json.Marshal(r.JSON(t)["secret_fields"]); string(fields) != `["webhook.headers.Authorization"]` {
		t.Fatalf("secret_fields after removal: %s", fields)
	}
	if !blockedChat(h, key, "forbidden") || hook2.lastAuth() != "Bearer other" {
		t.Fatalf("moved webhook: %q", hook2.lastAuth())
	}

	// Environment references: master key only, never the gateway's own secrets, only in credential / address
	// fields, and the value is never shown.
	t.Setenv("GUARDRAIL_HOOK_AUTH", "Bearer from-env-s3cret")
	admin, _ := h.genKey(map[string]any{"role": "admin"})
	envBody := func(name, ref string) map[string]any {
		return litellmGuardrail(name, "webhook", "pre_call", map[string]any{"default_on": false,
			"webhook": map[string]any{"url": hook.URL, "headers": map[string]any{"Authorization": ref}}})
	}
	if r := h.do("POST", "/guardrails", admin, envBody("env1", "os.environ/GUARDRAIL_HOOK_AUTH")); r.Status != 403 {
		t.Fatalf("env reference by an admin key: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/guardrails", masterKey, envBody("env1", "os.environ/STLLM_MASTER_KEY")); r.Status != 400 {
		t.Fatalf("reference to a gateway secret: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/guardrails", masterKey, envBody("env1", "os.environ/GUARDRAIL_NOT_SET")); r.Status != 400 {
		t.Fatalf("reference to an unset variable: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/guardrails", masterKey, map[string]any{"name": "env2", "type": "keyword", "keywords": []string{"os.environ/GUARDRAIL_HOOK_AUTH"}}); r.Status != 400 {
		t.Fatalf("env reference in a content field: %d %s", r.Status, r.Body)
	}
	r = h.do("POST", "/guardrails", masterKey, envBody("env1", "os.environ/GUARDRAIL_HOOK_AUTH"))
	if r.Status != 200 {
		t.Fatalf("env reference by master: %d %s", r.Status, r.Body)
	}
	noSecret("env create", r)
	envKey, _ := h.genKey(map[string]any{"guardrails": []string{"env1"}})
	// A text every guardrail lets through reaches each of them, whatever their order (database guardrails run
	// in creation order; the one created earlier in this test would otherwise block first).
	if !blockedChat(h, envKey, "forbidden") || blockedChat(h, envKey, "fine with every hook") || !hook.sawAuth("Bearer from-env-s3cret") {
		t.Fatalf("env reference not resolved: %q", hook.lastAuth())
	}

	// SSRF: with loopback endpoints not allowed, an API-supplied address is checked when saved ...
	cfg := *h.app.cfg.Load()
	cfg.General.AllowLoopbackModelEndpoints = false
	h.app.cfg.Store(&cfg)
	for _, u := range []string{hook.URL, "http://169.254.169.254/latest/meta-data", "http://100.100.100.200/", "http://[::1]:8080/x", "ftp://example.com/x"} {
		r := h.do("POST", "/guardrails", masterKey, litellmGuardrail("ssrf", "webhook", "pre_call", map[string]any{"webhook": map[string]any{"url": u}}))
		if r.Status != 400 {
			t.Fatalf("webhook url %s accepted: %d %s", u, r.Status, r.Body)
		}
	}
	// ... and on every connection: the guardrails stored while loopback was allowed are recompiled under the
	// new policy, their calls are refused at dial time, and a webhook that cannot be reached fails closed.
	if err := h.app.syncGuardrails(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := hook2.calls.Load()
	if !blockedChat(h, key, "harmless") || hook2.calls.Load() != before {
		t.Fatalf("dial-time policy not enforced (calls %d -> %d)", before, hook2.calls.Load())
	}
}

func TestGuardrailRegistryReplicasAndBrokenDocs(t *testing.T) {
	h := newHarness(t, registryFileGuardrails)
	h2 := h.secondReplica(t)
	key, _ := h.genKey(nil)
	ctx := context.Background()

	r := h.do("POST", "/guardrails", masterKey, litellmGuardrail("shared", "keyword", "pre_call", map[string]any{"default_on": true, "keywords": []string{"跨副本禁词"}}))
	if r.Status != 200 {
		t.Fatalf("create: %d %s", r.Status, r.Body)
	}
	id := r.JSON(t)["guardrail_id"].(string)
	if !blockedChat(h, key, "跨副本禁词") {
		t.Fatal("writer replica does not apply the guardrail at once")
	}
	eventually(t, "key visible on replica 2", func() bool {
		return h2.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "hi")).Status == 200
	})
	if blockedChat(h2, key, "跨副本禁词") {
		t.Fatal("replica 2 applied the guardrail before its sync")
	}
	if err := h2.app.syncGuardrails(ctx); err != nil { // what the 10 s tick does
		t.Fatal(err)
	}
	if !blockedChat(h2, key, "跨副本禁词") || !blockedChat(h2, key, "文件里的禁词") {
		t.Fatal("replica 2 does not apply the guardrail after its sync")
	}
	// An unchanged registry is not rebuilt.
	eng := h2.app.guard.Load()
	if err := h2.app.syncGuardrails(ctx); err != nil || h2.app.guard.Load() != eng {
		t.Fatalf("sync without a change rebuilt the engine (err %v)", err)
	}
	// The other replica can serve and change it.
	if r := h2.do("PATCH", "/guardrails/"+id, masterKey, map[string]any{"litellm_params": map[string]any{"keywords": []string{"改过的禁词"}}}); r.Status != 200 {
		t.Fatalf("patch on replica 2: %d %s", r.Status, r.Body)
	}
	if err := h.app.syncGuardrails(ctx); err != nil {
		t.Fatal(err)
	}
	if blockedChat(h, key, "跨副本禁词") || !blockedChat(h, key, "改过的禁词") {
		t.Fatal("replica 1 did not pick up the change")
	}

	// A stored guardrail that does not compile (written by a newer version, or its secret key changed) is
	// skipped: the others keep working and the gateway keeps serving.
	bs := h.app.store.(core.BudgetStore)
	otherSuite, err := secure.New("standard", "a-different-secret-key-0123456789")
	if err != nil {
		t.Fatal(err)
	}
	foreign, _ := otherSuite.Encrypt("Bearer x") // what a document looks like after secret_key changed
	for name, def := range map[string]string{
		"broken-regex":  `{"type":"regex","patterns":[{"name":"p","regex":"("}]}`,
		"broken-field":  `{"type":"keyword","keywords":["x"],"field_from_the_future":1}`,
		"broken-secret": `{"type":"webhook","webhook":{"url":"http://example.com","headers":{"A":{"$enc":"` + foreign + `"}}}}`,
		"file-words":    `{"type":"keyword","keywords":["hi"]}`, // collides with a file guardrail: the file wins
	} {
		doc := `{"id":"gr-` + name + `","name":"` + name + `","def":` + def + `,"created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z"}`
		if err := bs.PutDoc(ctx, docGuardrail, name, []byte(doc), true); err != nil {
			t.Fatal(err)
		}
	}
	if err := h.app.syncGuardrails(ctx); err != nil {
		t.Fatalf("sync with broken documents: %v", err)
	}
	if !blockedChat(h, key, "改过的禁词") || !blockedChat(h, key, "文件里的禁词") || blockedChat(h, key, "hi there") {
		t.Fatal("broken documents affected the working guardrails")
	}
	names := h.guardrailNames()
	if names["broken-regex"]["active"] != false || names["broken-secret"]["active"] != false || names["shared"]["active"] != true {
		t.Fatalf("active flags: %v", names)
	}
	// A broken one can be deleted through the API.
	if r := h.do("DELETE", "/guardrails/gr-broken-regex", masterKey, nil); r.Status != 200 {
		t.Fatalf("delete broken: %d %s", r.Status, r.Body)
	}

	// A fresh replica loads the registry at startup.
	h3 := h.secondReplica(t)
	if !blockedChat(h3, key, "改过的禁词") {
		t.Fatal("a new replica did not load the runtime guardrails at startup")
	}

	// Delete propagates.
	if r := h.do("DELETE", "/guardrails/"+id, masterKey, nil); r.Status != 200 {
		t.Fatalf("delete: %d %s", r.Status, r.Body)
	}
	if err := h2.app.syncGuardrails(ctx); err != nil {
		t.Fatal(err)
	}
	if blockedChat(h2, key, "改过的禁词") {
		t.Fatal("replica 2 still applies a deleted guardrail")
	}
}

// Cases ported (by intent) from LiteLLM's guardrail endpoint tests and its `guardrails` e2e suite.
func TestGuardrailRegistryLiteLLMCases(t *testing.T) {
	h := newHarness(t, "")
	key, _ := h.genKey(nil)

	// e2e test_apply_guardrail_e2e: apply_guardrail blocks banned text and passes clean text. The suite
	// registers a litellm_content_filter with blocked_words, which maps onto a keyword guardrail.
	if r := h.do("POST", "/guardrails", masterKey, litellmGuardrail("banned", "litellm_content_filter", "pre_call", map[string]any{
		"blocked_words": []any{map[string]any{"keyword": "banned-phrase", "action": "BLOCK"}}})); r.Status != 200 ||
		r.JSON(t)["litellm_params"].(map[string]any)["guardrail"] != "keyword" {
		t.Fatalf("create: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/guardrails", masterKey, litellmGuardrail("cf2", "litellm_content_filter", "pre_call", map[string]any{
		"blocked_words": []any{map[string]any{"keyword": "x", "action": "BLOCK"}}, "categories": []any{map[string]any{"category": "harmful_violence"}}})); r.Status != 400 {
		t.Fatalf("content filter feature without an equivalent accepted: %d %s", r.Status, r.Body)
	}
	for _, path := range []string{"/guardrails/apply_guardrail", "/apply_guardrail"} {
		if r := h.do("POST", path, masterKey, map[string]any{"guardrail_name": "banned", "text": "say the banned-phrase now"}); r.Status != 400 {
			t.Fatalf("%s on banned text: %d %s", path, r.Status, r.Body)
		}
		r := h.do("POST", path, masterKey, map[string]any{"guardrail_name": "banned", "text": "a clean sentence"})
		if r.Status != 200 || r.JSON(t)["response_text"] != "a clean sentence" {
			t.Fatalf("%s on clean text: %d %s", path, r.Status, r.Body)
		}
	}
	// unit test_apply_guardrail_not_found
	if r := h.do("POST", "/guardrails/apply_guardrail", masterKey, map[string]any{"guardrail_name": "missing", "text": "x"}); r.Status != 404 {
		t.Fatalf("apply unknown guardrail: %d %s", r.Status, r.Body)
	}
	// apply returns the masked text of a mask guardrail
	if r := h.do("POST", "/guardrails", masterKey, map[string]any{"name": "mask-phone", "type": "pii", "action": "mask", "entities": []string{"phone"}, "default_on": false}); r.Status != 200 {
		t.Fatalf("create: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/guardrails/apply_guardrail", masterKey, map[string]any{"guardrail_name": "mask-phone", "text": "call 13812345678"}); r.Status != 200 ||
		r.JSON(t)["response_text"] != "call 138****5678" {
		t.Fatalf("apply mask: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/guardrails/apply_guardrail", masterKey, map[string]any{"guardrail_name": "mask-phone", "text": "x", "input_type": "response"}); r.Status != 400 {
		t.Fatalf("apply on a stage the guardrail does not cover: %d %s", r.Status, r.Body)
	}

	// LiteLLM's default: a guardrail created without default_on is opt-in (the e2e suite attaches it to a key).
	if blockedChat(h, key, "banned-phrase") {
		t.Fatal("a guardrail created without default_on applies to every key")
	}
	scoped, _ := h.genKey(map[string]any{"guardrails": []string{"banned"}})
	if !blockedChat(h, scoped, "banned-phrase") {
		t.Fatal("key-attached guardrail does not block")
	}

	// e2e test_streaming_guardrail_e2e: a during_call guardrail blocks a streamed request before the first chunk.
	if r := h.do("POST", "/guardrails", masterKey, litellmGuardrail("during", "keyword", "during_call", map[string]any{"default_on": true, "keywords": []string{"stream-banned"}})); r.Status != 200 {
		t.Fatalf("create during_call: %d %s", r.Status, r.Body)
	}
	hits := h.mock.Total()
	r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "stream-banned", "stream", true))
	if r.Status != 400 || strings.Contains(string(r.Body), "data: ") || h.mock.Total() != hits {
		t.Fatalf("during_call on a stream: %d %s", r.Status, r.Body)
	}
	// ... and on /v1/messages (e2e test_moderation_blocks_flagged_input_on_messages, with the keyword guardrail).
	r = h.do("POST", "/v1/messages", key, map[string]any{"model": "claude", "max_tokens": 10,
		"messages": []any{map[string]any{"role": "user", "content": "stream-banned"}}})
	if r.Status != 400 || r.JSON(t)["type"] != "error" {
		t.Fatalf("block on /v1/messages: %d %s", r.Status, r.Body)
	}

	// unit test_patch_guardrail_with_blank_value_clears_the_stored_value
	hook := newHookServer(t)
	r = h.do("POST", "/guardrails", masterKey, litellmGuardrail("hook", "webhook", "pre_call", map[string]any{"webhook": map[string]any{"url": hook.URL, "timeout": "7s"}}))
	if r.Status != 200 {
		t.Fatalf("create hook: %d %s", r.Status, r.Body)
	}
	r = h.do("PATCH", "/guardrails/hook", masterKey, map[string]any{"litellm_params": map[string]any{"webhook": map[string]any{"timeout": ""}}})
	if wh, _ := r.JSON(t)["litellm_params"].(map[string]any)["webhook"].(map[string]any); r.Status != 200 || wh["timeout"] != "" || wh["url"] != hook.URL {
		t.Fatalf("blank value: %d %s", r.Status, r.Body)
	}
	// ... while blanking a required value is refused with 422 and nothing changes
	// (unit test_update_guardrail_endpoint's invalid-configuration branch).
	if r := h.do("PATCH", "/guardrails/hook", masterKey, map[string]any{"litellm_params": map[string]any{"webhook": map[string]any{"url": ""}}}); r.Status != 422 {
		t.Fatalf("blank required value: %d %s", r.Status, r.Body)
	}
	if r := h.do("GET", "/guardrails/hook", masterKey, nil); !strings.Contains(string(r.Body), hook.URL) {
		t.Fatalf("refused patch changed the guardrail: %s", r.Body)
	}

	// e2e test_openai_moderation_guardrail_e2e: an openai_moderation guardrail created through POST /guardrails
	// with LiteLLM's field names (api_base, api_key, model) blocks input the endpoint flags.
	var modAuth atomic.Value
	mod := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		modAuth.Store(r.Header.Get("Authorization"))
		raw, _ := io.ReadAll(r.Body)
		flagged := strings.Contains(string(raw), "violent-text")
		_ = json.NewEncoder(w).Encode(map[string]any{"id": "modr-1", "model": "omni-moderation-latest", "results": []any{map[string]any{
			"flagged": flagged, "categories": map[string]bool{"violence": flagged}, "category_scores": map[string]float64{"violence": 0.99}}}})
	}))
	t.Cleanup(mod.Close)
	r = h.do("POST", "/guardrails", masterKey, litellmGuardrail("openai-mod", "openai_moderation", "pre_call", map[string]any{
		"default_on": true, "api_base": mod.URL, "api_key": "sk-moderation-s3cret", "model": "omni-moderation-latest"}))
	if r.Status != 200 || strings.Contains(string(r.Body), "s3cret") {
		t.Fatalf("create openai_moderation: %d %s", r.Status, r.Body)
	}
	if fields, _ := json.Marshal(r.JSON(t)["secret_fields"]); string(fields) != `["openai_moderation.api_key"]` {
		t.Fatalf("secret_fields: %s", fields)
	}
	if !blockedChat(h, key, "some violent-text here") || blockedChat(h, key, "a friendly hello") {
		t.Fatal("openai_moderation guardrail verdicts")
	}
	if got, _ := modAuth.Load().(string); got != "Bearer sk-moderation-s3cret" {
		t.Fatalf("moderation endpoint saw Authorization %q", got)
	}

	// unit test_create_guardrail_audit_row_records_the_caller_and_no_provider_secret
	r = h.do("GET", "/audit/logs?action=guardrail.new", masterKey, nil)
	found := false
	for _, e := range r.JSON(t)["data"].([]any) {
		if row := e.(map[string]any); row["target_id"] == "openai-mod" && row["actor"] == "master" {
			found = true
		}
	}
	if !found || strings.Contains(string(r.Body), "s3cret") {
		t.Fatalf("audit row: %s", r.Body)
	}

	// A Presidio definition in LiteLLM's field names is translated (the analyzer here is a stub).
	presidio := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[]`))
	}))
	t.Cleanup(presidio.Close)
	r = h.do("POST", "/guardrails", masterKey, litellmGuardrail("presidio-pii", "presidio", "pre_call", map[string]any{
		"presidio_analyzer_api_base": presidio.URL, "presidio_anonymizer_api_base": presidio.URL, "presidio_language": "en",
		"pii_entities_config": map[string]any{"EMAIL_ADDRESS": "BLOCK", "PHONE_NUMBER": "BLOCK"}}))
	if r.Status != 200 {
		t.Fatalf("create presidio: %d %s", r.Status, r.Body)
	}
	p, _ := r.JSON(t)["litellm_params"].(map[string]any)
	pp, _ := p["presidio"].(map[string]any)
	if ents, _ := json.Marshal(pp["entities"]); p["action"] != "block" || pp["analyzer_url"] != presidio.URL || string(ents) != `["EMAIL_ADDRESS","PHONE_NUMBER"]` {
		t.Fatalf("presidio translation: %s", r.Body)
	}
	if r := h.do("POST", "/guardrails", masterKey, litellmGuardrail("presidio-mixed", "presidio", "pre_call", map[string]any{
		"presidio_analyzer_api_base": presidio.URL, "pii_entities_config": map[string]any{"EMAIL_ADDRESS": "BLOCK", "PHONE_NUMBER": "MASK"}})); r.Status != 400 {
		t.Fatalf("mixed per-entity actions: %d %s", r.Status, r.Body)
	}
}
