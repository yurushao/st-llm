package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"stllm/internal/core"
)

// secondReplica starts another gateway instance on the same configuration file (same database).
func (h *harness) secondReplica(t *testing.T) *harness {
	t.Helper()
	app, err := New(context.Background(), h.app.cfgPath)
	if err != nil {
		t.Fatalf("second replica: %v", err)
	}
	gw := httptest.NewServer(app.Handler())
	t.Cleanup(func() {
		gw.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = app.Shutdown(ctx)
	})
	return &harness{t: t, app: app, gw: gw, mock: h.mock, up: h.up}
}

func TestRuntimeRouterSettingsAndFallbacks(t *testing.T) {
	h := newHarness(t, "")
	settings := func(hh *harness) (values map[string]any, source map[string]any) {
		r := hh.do("GET", "/router/settings", masterKey, nil)
		if r.Status != 200 {
			t.Fatalf("router/settings: %d %s", r.Status, r.Body)
		}
		m := r.JSON(t)
		return m["current_values"].(map[string]any), m["source"].(map[string]any)
	}
	values, source := settings(h)
	if source["fallbacks"] != "config" || source["num_retries"] != "config" || source["content_policy_fallbacks"] != "default" ||
		source["retry_after"] != "default" || values["retry_after"].(float64) != 0 || values["num_retries"].(float64) != 2 {
		t.Fatalf("initial settings: %v / %v", values, source)
	}
	rules, _ := json.Marshal(values["fallbacks"])
	if string(rules) != `[{"always-fail":["chat-ok"]}]` {
		t.Fatalf("config fallbacks rendered as %s", rules)
	}

	// A fallback type the file owns cannot be written; nothing changes.
	r := h.do("POST", "/fallback", masterKey, map[string]any{"model": "bad-request", "fallback_models": []string{"chat-ok"}, "fallback_type": "general"})
	if r.Status != 400 {
		t.Fatalf("write to config-owned fallbacks: %d %s", r.Status, r.Body)
	}
	detail := r.JSON(t)["detail"].(map[string]any)
	if keys, _ := json.Marshal(detail["keys"]); string(keys) != `["fallbacks"]` || detail["section"] != "router_settings" {
		t.Fatalf("config-owned detail: %s", r.Body)
	}
	if r := h.do("GET", "/fallback/bad-request?fallback_type=general", masterKey, nil); r.Status != 404 {
		t.Fatalf("refused rule is served: %d %s", r.Status, r.Body)
	}
	if r := h.do("GET", "/fallback/always-fail?fallback_type=general", masterKey, nil); r.Status != 200 || !strings.Contains(string(r.Body), `"chat-ok"`) {
		t.Fatalf("config rule read: %d %s", r.Status, r.Body)
	}
	if r := h.do("DELETE", "/fallback/always-fail?fallback_type=general", masterKey, nil); r.Status != 400 {
		t.Fatalf("delete of a config-owned rule: %d %s", r.Status, r.Body)
	}

	// A type the file does not set is owned by the database: the rule is stored, served and applied.
	if r := h.do("POST", "/v1/chat/completions", masterKey, chatBody("bad-request", "x")); r.Status != 400 {
		t.Fatalf("before the rule: %d %s", r.Status, r.Body)
	}
	for _, bad := range []map[string]any{
		{"model": "bad-request", "fallback_models": []string{"no-such-model"}, "fallback_type": "content_policy"},
		{"model": "no-such-model", "fallback_models": []string{"chat-ok"}, "fallback_type": "content_policy"},
		{"model": "bad-request", "fallback_models": []string{}, "fallback_type": "content_policy"},
		{"model": "bad-request", "fallback_models": []string{"bad-request"}, "fallback_type": "content_policy"},
		{"model": "bad-request", "fallback_models": []string{"chat-ok"}, "fallback_type": "sideways"},
	} {
		if r := h.do("POST", "/fallback", masterKey, bad); r.Status != 400 {
			t.Fatalf("invalid rule %v accepted: %d %s", bad, r.Status, r.Body)
		}
	}
	r = h.do("POST", "/fallback", masterKey, map[string]any{"model": "bad-request", "fallback_models": []string{"chat-ok"}, "fallback_type": "content_policy"})
	if r.Status != 200 || r.JSON(t)["model"] != "bad-request" {
		t.Fatalf("create rule: %d %s", r.Status, r.Body)
	}
	r = h.do("GET", "/fallback/bad-request?fallback_type=content_policy", masterKey, nil)
	if got, _ := json.Marshal(r.JSON(t)["fallback_models"]); r.Status != 200 || string(got) != `["chat-ok"]` {
		t.Fatalf("read rule back: %d %s", r.Status, r.Body)
	}
	r = h.do("POST", "/v1/chat/completions", masterKey, chatBody("bad-request", "x"))
	if r.Status != 200 || r.Header.Get("X-Stllm-Fallback-From") != "bad-request" {
		t.Fatalf("rule not applied: %d %s", r.Status, r.Body)
	}
	if _, source = settings(h); source["content_policy_fallbacks"] != "db" {
		t.Fatalf("source after write: %v", source)
	}

	// Another replica on the same database: sees it at startup, and later changes at its next sync.
	h2 := h.secondReplica(t)
	if r := h2.do("POST", "/v1/chat/completions", masterKey, chatBody("bad-request", "x")); r.Status != 200 {
		t.Fatalf("second replica did not load the rule: %d %s", r.Status, r.Body)
	}
	if r := h.do("DELETE", "/fallback/bad-request?fallback_type=content_policy", masterKey, nil); r.Status != 200 || r.JSON(t)["fallback_type"] != "content_policy" {
		t.Fatalf("delete rule: %d %s", r.Status, r.Body)
	}
	if r := h.do("GET", "/fallback/bad-request?fallback_type=content_policy", masterKey, nil); r.Status != 404 {
		t.Fatalf("deleted rule still served: %d", r.Status)
	}
	if r := h.do("DELETE", "/fallback/bad-request?fallback_type=content_policy", masterKey, nil); r.Status != 404 {
		t.Fatalf("second delete: %d", r.Status)
	}
	if r := h.do("POST", "/v1/chat/completions", masterKey, chatBody("bad-request", "x")); r.Status != 400 {
		t.Fatalf("after delete: %d", r.Status)
	}
	if err := h2.app.syncDBModels(context.Background()); err != nil { // what the 10 s tick does
		t.Fatal(err)
	}
	if r := h2.do("POST", "/v1/chat/completions", masterKey, chatBody("bad-request", "x")); r.Status != 400 {
		t.Fatalf("second replica kept the deleted rule: %d", r.Status)
	}

	// /config/update: scalar settings, ownership, validation, removal.
	update := func(body any) resp { return h.do("POST", "/config/update", masterKey, body) }
	if r := update(map[string]any{"router_settings": map[string]any{"retry_after": 1}}); r.Status != 200 || !strings.Contains(strings.ToLower(string(r.Body)), "success") {
		t.Fatalf("config/update: %d %s", r.Status, r.Body)
	}
	if values, source = settings(h); values["retry_after"].(float64) != 1 || source["retry_after"] != "db" {
		t.Fatalf("retry_after after update: %v %v", values["retry_after"], source["retry_after"])
	}
	// The setting takes effect: both retries of the single always-fail deployment now wait at least a second.
	start := time.Now()
	if r := h.do("POST", "/v1/chat/completions", masterKey, chatBody("always-fail", "x")); r.Status != 200 {
		t.Fatalf("always-fail with fallback: %d", r.Status)
	}
	if d := time.Since(start); d < 2*time.Second {
		t.Fatalf("retry_after=1 not applied: request took %s", d)
	}
	if r := update(map[string]any{"router_settings": map[string]any{"retry_after": nil}}); r.Status != 200 {
		t.Fatalf("remove runtime value: %d %s", r.Status, r.Body)
	}
	if values, source = settings(h); values["retry_after"].(float64) != 0 || source["retry_after"] != "default" {
		t.Fatalf("retry_after after removal: %v %v", values["retry_after"], source["retry_after"])
	}
	start = time.Now()
	h.do("POST", "/v1/chat/completions", masterKey, chatBody("always-fail", "x"))
	if d := time.Since(start); d > time.Second {
		t.Fatalf("retry_after still applied after removal: %s", d)
	}
	r = update(map[string]any{"router_settings": map[string]any{"num_retries": 5, "allowed_fails": 7}})
	if r.Status != 400 || !strings.Contains(string(r.Body), `"num_retries"`) {
		t.Fatalf("config-owned num_retries: %d %s", r.Status, r.Body)
	}
	if values, _ = settings(h); values["allowed_fails"].(float64) == 7 {
		t.Fatal("a refused update was partly applied")
	}
	for _, bad := range []any{
		map[string]any{"router_settings": map[string]any{"retry_after": -1}},
		map[string]any{"router_settings": map[string]any{"retry_after": "soon"}},
		map[string]any{"router_settings": map[string]any{"routing_strategy": "telepathy"}},
		map[string]any{"router_settings": map[string]any{"model_aliases": map[string]any{"a": "b"}}},
		map[string]any{"router_settings": map[string]any{}},
		map[string]any{"general_settings": map[string]any{"master_key": "x"}},
		map[string]any{"router_settings": map[string]any{"default_fallbacks": []string{"no-such-model"}}},
	} {
		if r := update(bad); r.Status != 400 {
			t.Fatalf("invalid update %v accepted: %d %s", bad, r.Status, r.Body)
		}
	}
	if r := update(map[string]any{"router_settings": map[string]any{"routing_strategy": "least-busy", "default_fallbacks": []string{"chat-ok"}}}); r.Status != 200 {
		t.Fatalf("valid update: %d %s", r.Status, r.Body)
	}
	if values, _ = settings(h); values["routing_strategy"] != "least-busy" {
		t.Fatalf("routing_strategy: %v", values["routing_strategy"])
	}

	// Only administrators write; viewers read; ordinary keys neither.
	viewer, _ := h.genKey(map[string]any{"role": "viewer"})
	user, _ := h.genKey(nil)
	if r := h.do("GET", "/router/settings", viewer, nil); r.Status != 200 {
		t.Fatalf("viewer read: %d", r.Status)
	}
	if r := h.do("POST", "/config/update", viewer, map[string]any{"router_settings": map[string]any{"retry_after": 2}}); r.Status != 403 {
		t.Fatalf("viewer write: %d", r.Status)
	}
	if r := h.do("POST", "/fallback", user, map[string]any{"model": "bad-request", "fallback_models": []string{"chat-ok"}, "fallback_type": "content_policy"}); r.Status != 403 && r.Status != 401 {
		t.Fatalf("user write: %d", r.Status)
	}
	if r := h.do("GET", "/router/settings", user, nil); r.Status != 403 && r.Status != 401 {
		t.Fatalf("user read: %d", r.Status)
	}
	// Mutations are audited.
	a := h.do("GET", "/audit/logs?action=router_settings.update", masterKey, nil).JSON(t)
	if a["total"].(float64) < 4 {
		t.Fatalf("audit rows: %v", a["total"])
	}
}

func TestCredentialStore(t *testing.T) {
	h := newHarness(t, "")
	base := h.up.URL + "/v1"
	r := h.do("POST", "/credentials", masterKey, map[string]any{
		"credential_name": "prov-a", "credential_info": map[string]any{"description": "<b>shared</b>"},
		"credential_values": map[string]any{"api_key": "cred-key-1", "api_base": base},
	})
	if r.Status != 200 {
		t.Fatalf("create: %d %s", r.Status, r.Body)
	}
	noSecret := func(what string, r resp) {
		t.Helper()
		if strings.Contains(string(r.Body), "cred-key-") {
			t.Fatalf("%s returned the secret: %s", what, r.Body)
		}
	}
	noSecret("create", r)
	if r := h.do("POST", "/credentials", masterKey, map[string]any{"credential_name": "prov-a", "credential_values": map[string]any{"api_key": "x"}}); r.Status != 409 {
		t.Fatalf("duplicate: %d %s", r.Status, r.Body)
	}
	for _, bad := range []map[string]any{
		{"credential_name": "", "credential_values": map[string]any{"api_key": "x"}},
		{"credential_name": "bad name", "credential_values": map[string]any{"api_key": "x"}},
		{"credential_name": "no-key", "credential_values": map[string]any{"api_base": base}},
		{"credential_name": "odd-field", "credential_values": map[string]any{"api_key": "x", "aws_secret_access_key": "y"}},
		{"credential_name": "bad-type", "credential_values": map[string]any{"api_key": 5}},
	} {
		if r := h.do("POST", "/credentials", masterKey, bad); r.Status != 400 {
			t.Fatalf("invalid credential %v accepted: %d %s", bad, r.Status, r.Body)
		}
	}
	// Encrypted at rest.
	raw, err := h.app.store.(core.BudgetStore).GetDoc(context.Background(), docCredential, "prov-a")
	if err != nil || strings.Contains(string(raw), "cred-key-1") || strings.Contains(string(raw), base) || !strings.Contains(string(raw), "enc:") {
		t.Fatalf("stored credential: %s %v", raw, err)
	}
	r = h.do("GET", "/credentials", masterKey, nil)
	noSecret("list", r)
	list := r.JSON(t)["credentials"].([]any)
	if len(list) != 1 {
		t.Fatalf("list: %s", r.Body)
	}
	c := list[0].(map[string]any)
	if c["credential_name"] != "prov-a" || c["credential_values"].(map[string]any)["api_base"] != base ||
		len(c["secret_fields"].([]any)) != 1 || c["secret_fields"].([]any)[0] != "api_key" {
		t.Fatalf("credential view: %v", c)
	}
	if _, has := c["credential_values"].(map[string]any)["api_key"]; has {
		t.Fatal("api_key present in the view")
	}

	// A model that names the credential uses its key and endpoint.
	mid := h.addModel(t, "via-cred", map[string]any{"model": "custom/mock-chat", "litellm_credential_name": "prov-a"})
	if r := h.do("POST", "/v1/chat/completions", masterKey, chatBody("via-cred", "hi")); r.Status != 200 {
		t.Fatalf("chat through the credential: %d %s", r.Status, r.Body)
	}
	if h.mock.Hits("cred-key-1") != 1 {
		t.Fatalf("upstream calls with the credential's key: %d", h.mock.Hits("cred-key-1"))
	}
	mi := h.do("GET", "/model/info", masterKey, nil)
	noSecret("model/info", mi)
	for _, m := range mi.JSON(t)["data"].([]any) {
		if mm := m.(map[string]any); mm["model_name"] == "via-cred" {
			if p := mm["params"].(map[string]any); p["api_key"] != "" || p["credential_name"] != "prov-a" {
				t.Fatalf("model/info of a credential-backed model shows a key: %v", p)
			}
		}
	}
	r = h.do("GET", "/credentials/by_name/prov-a", masterKey, nil)
	noSecret("by_name", r)
	if used, _ := json.Marshal(r.JSON(t)["used_by"]); string(used) != `["via-cred"]` {
		t.Fatalf("used_by: %s", r.Body)
	}
	// Models must name an existing credential and not carry a key of their own next to it.
	if r := h.do("POST", "/model/new", masterKey, map[string]any{"model_name": "x", "litellm_params": map[string]any{"model": "custom/mock-chat", "litellm_credential_name": "nope"}}); r.Status != 400 {
		t.Fatalf("model with an unknown credential: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/model/new", masterKey, map[string]any{"model_name": "x", "litellm_params": map[string]any{"model": "custom/mock-chat", "api_key": "k", "litellm_credential_name": "prov-a"}}); r.Status != 400 {
		t.Fatalf("model with both a key and a credential: %d %s", r.Status, r.Body)
	}

	// An existing model can be moved onto a credential (its own key is dropped) and back onto a key of its own.
	own := h.addModel(t, "own-key", map[string]any{"model": "custom/mock-chat", "api_base": base, "api_key": "own-key-1"})
	if r := h.do("POST", "/model/update", masterKey, map[string]any{"id": own, "litellm_params": map[string]any{"litellm_credential_name": "prov-a"}}); r.Status != 200 {
		t.Fatalf("move a model onto a credential: %d %s", r.Status, r.Body)
	}
	hits := h.mock.Hits("cred-key-1")
	if r := h.do("POST", "/v1/chat/completions", masterKey, chatBody("own-key", "hi")); r.Status != 200 || h.mock.Hits("cred-key-1") != hits+1 || h.mock.Hits("own-key-1") != 0 {
		t.Fatalf("model moved onto a credential: %d", r.Status)
	}
	if r := h.do("POST", "/model/update", masterKey, map[string]any{"id": own, "litellm_params": map[string]any{"litellm_credential_name": "", "api_key": "own-key-2"}}); r.Status != 200 {
		t.Fatalf("move a model back onto its own key: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/chat/completions", masterKey, chatBody("own-key", "hi")); r.Status != 200 || h.mock.Hits("own-key-2") != 1 {
		t.Fatalf("model back on its own key: %d", r.Status)
	}
	if r := h.do("POST", "/model/delete", masterKey, map[string]any{"id": own}); r.Status != 200 {
		t.Fatal("delete own-key model")
	}
	h.mock.Reset()
	if r := h.do("POST", "/v1/chat/completions", masterKey, chatBody("via-cred", "hi")); r.Status != 200 {
		t.Fatalf("chat: %d", r.Status)
	}

	// Rotation: one write, every model that names the credential follows — on the other replica too.
	h2 := h.secondReplica(t)
	if r := h2.do("POST", "/v1/chat/completions", masterKey, chatBody("via-cred", "hi")); r.Status != 200 || h.mock.Hits("cred-key-1") != 2 {
		t.Fatalf("second replica through the credential: %d, hits %d", r.Status, h.mock.Hits("cred-key-1"))
	}
	r = h.do("PATCH", "/credentials/prov-a", masterKey, map[string]any{"credential_values": map[string]any{"api_key": "cred-key-2"}})
	if r.Status != 200 {
		t.Fatalf("rotate: %d %s", r.Status, r.Body)
	}
	noSecret("update", r)
	if r := h.do("POST", "/v1/chat/completions", masterKey, chatBody("via-cred", "hi")); r.Status != 200 || h.mock.Hits("cred-key-2") != 1 || h.mock.Hits("cred-key-1") != 2 {
		t.Fatalf("after rotation: %d, old %d new %d", r.Status, h.mock.Hits("cred-key-1"), h.mock.Hits("cred-key-2"))
	}
	if err := h2.app.syncDBModels(context.Background()); err != nil {
		t.Fatal(err)
	}
	if r := h2.do("POST", "/v1/chat/completions", masterKey, chatBody("via-cred", "hi")); r.Status != 200 || h.mock.Hits("cred-key-2") != 2 {
		t.Fatalf("second replica after rotation: %d, new %d", r.Status, h.mock.Hits("cred-key-2"))
	}
	// api_base kept its stored value through the partial update.
	if c := h.do("GET", "/credentials/by_name/prov-a", masterKey, nil).JSON(t); c["credential_values"].(map[string]any)["api_base"] != base {
		t.Fatalf("api_base lost on partial update: %v", c)
	}

	// Deleting a referenced credential is refused; a credential that vanishes anyway takes its models out of
	// service instead of calling the provider without a key.
	if r := h.do("DELETE", "/credentials/prov-a", masterKey, nil); r.Status != 409 || !strings.Contains(string(r.Body), "via-cred") {
		t.Fatalf("delete while referenced: %d %s", r.Status, r.Body)
	}
	if err := h.app.store.(core.BudgetStore).DeleteDoc(context.Background(), docCredential, "prov-a"); err != nil {
		t.Fatal(err)
	}
	h.app.dbModelSig = ""
	if err := h.app.syncDBModels(context.Background()); err != nil {
		t.Fatal(err)
	}
	before := h.mock.Total()
	if r := h.do("POST", "/v1/chat/completions", masterKey, chatBody("via-cred", "hi")); r.Status == 200 || h.mock.Total() != before {
		t.Fatalf("model served without its credential: %d", r.Status)
	}
	if r := h.do("POST", "/model/delete", masterKey, map[string]any{"id": mid}); r.Status != 200 {
		t.Fatalf("model delete: %d %s", r.Status, r.Body)
	}

	// Permissions: admin writes, viewer reads (never the secret), ordinary keys nothing; env references are
	// for the master key only and never the gateway's own secrets.
	admin, _ := h.genKey(map[string]any{"role": "admin"})
	viewer, _ := h.genKey(map[string]any{"role": "viewer"})
	user, _ := h.genKey(nil)
	if r := h.do("POST", "/credentials", admin, map[string]any{"credential_name": "prov-b", "credential_values": map[string]any{"api_key": "cred-key-3"}}); r.Status != 200 {
		t.Fatalf("admin create: %d %s", r.Status, r.Body)
	}
	if r := h.do("GET", "/credentials", viewer, nil); r.Status != 200 {
		t.Fatalf("viewer list: %d", r.Status)
	} else {
		noSecret("viewer list", r)
	}
	if r := h.do("PATCH", "/credentials/prov-b", viewer, map[string]any{"credential_values": map[string]any{"api_key": "z"}}); r.Status != 403 {
		t.Fatalf("viewer update: %d", r.Status)
	}
	if r := h.do("GET", "/credentials", user, nil); r.Status != 403 && r.Status != 401 {
		t.Fatalf("user list: %d", r.Status)
	}
	t.Setenv("PROVIDER_TEST_KEY", "from-env")
	if r := h.do("POST", "/credentials", admin, map[string]any{"credential_name": "env-a", "credential_values": map[string]any{"api_key": "os.environ/PROVIDER_TEST_KEY"}}); r.Status != 403 {
		t.Fatalf("env reference by a non-master admin: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/credentials", masterKey, map[string]any{"credential_name": "env-b", "credential_values": map[string]any{"api_key": "os.environ/STLLM_MASTER_KEY"}}); r.Status != 400 {
		t.Fatalf("reference to a gateway secret: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/credentials", masterKey, map[string]any{"credential_name": "env-c", "credential_values": map[string]any{"api_key": "os.environ/PROVIDER_TEST_KEY_UNSET"}}); r.Status != 400 {
		t.Fatalf("reference to an unset variable: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/credentials", masterKey, map[string]any{"credential_name": "env-d", "credential_values": map[string]any{"api_key": "os.environ/PROVIDER_TEST_KEY"}}); r.Status != 200 {
		t.Fatalf("env reference by the master key: %d %s", r.Status, r.Body)
	}
	h.addModel(t, "via-env", map[string]any{"model": "custom/mock-chat", "api_base": base, "litellm_credential_name": "env-d"})
	if r := h.do("POST", "/v1/chat/completions", masterKey, chatBody("via-env", "hi")); r.Status != 200 || h.mock.Hits("from-env") != 1 {
		t.Fatalf("credential with an env reference: %d hits %d", r.Status, h.mock.Hits("from-env"))
	}

	r = h.do("GET", "/credentials/migrate-encryption/check", masterKey, nil)
	rep := r.JSON(t)["report"].(map[string]any)
	if r.Status != 200 || r.JSON(t)["status"] != "success" || rep["residual_legacy"].(float64) != 0 || rep["total_undecryptable"].(float64) != 0 || rep["total_scanned"].(float64) < 2 {
		t.Fatalf("encryption check: %d %s", r.Status, r.Body)
	}
	if r := h.do("DELETE", "/credentials/prov-b", masterKey, nil); r.Status != 200 {
		t.Fatalf("delete unreferenced: %d %s", r.Status, r.Body)
	}
	if r := h.do("GET", "/credentials/by_name/prov-b", masterKey, nil); r.Status != 404 {
		t.Fatalf("deleted credential: %d", r.Status)
	}
	a := h.do("GET", "/audit/logs?action=credential.new", masterKey, nil)
	noSecret("audit", a)
	if a.JSON(t)["total"].(float64) < 3 {
		t.Fatalf("audit rows: %s", a.Body)
	}
}

func TestCredentialAPIBaseIsHeldToSSRFPolicy(t *testing.T) {
	h := newHarness(t, "")
	// Turn the loopback allowance off for this replica, as production configurations have it.
	cfg := *h.app.cfg.Load()
	cfg.General.AllowLoopbackModelEndpoints = false
	h.app.cfg.Store(&cfg)
	// The policy is the one /model/new applies to api_base: metadata / link-local targets, non-HTTP schemes and
	// URLs with credentials are refused.
	for _, base := range []string{"http://169.254.169.254/latest", "http://100.100.100.200/latest", "file:///etc/passwd", "http://user:pw@example.com/v1"} {
		r := h.do("POST", "/credentials", masterKey, map[string]any{"credential_name": "ssrf", "credential_values": map[string]any{"api_key": "k", "api_base": base}})
		if r.Status != 400 {
			t.Fatalf("api_base %s accepted: %d %s", base, r.Status, r.Body)
		}
	}
}

func TestCredentialInConfigFile(t *testing.T) {
	h := newHarness(t, "")
	// A configuration-file model may name a stored credential: it is served once the credential exists.
	cfgPath := h.app.cfgPath
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	extra := "  - model_name: file-cred\n    params: { model: custom/mock-chat, api_base: " + h.up.URL + "/v1, credential_name: file-prov }\n"
	if err := os.WriteFile(filepath.Join(filepath.Dir(cfgPath), "config.yaml"), append(raw, []byte(extra)...), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := h.do("POST", "/config/reload", masterKey, nil); r.Status != 200 {
		t.Fatalf("reload: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/chat/completions", masterKey, chatBody("file-cred", "hi")); r.Status == 200 {
		t.Fatal("model served before its credential exists")
	}
	if r := h.do("POST", "/credentials", masterKey, map[string]any{"credential_name": "file-prov", "credential_values": map[string]any{"api_key": "file-cred-key"}}); r.Status != 200 {
		t.Fatalf("create: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/chat/completions", masterKey, chatBody("file-cred", "hi")); r.Status != 200 || h.mock.Hits("file-cred-key") != 1 {
		t.Fatalf("config model through the credential: %d hits %d", r.Status, h.mock.Hits("file-cred-key"))
	}
	if r := h.do("DELETE", "/credentials/file-prov", masterKey, nil); r.Status != 409 {
		t.Fatalf("delete while a config model references it: %d", r.Status)
	}
}

func TestSpendCaptureRate(t *testing.T) {
	h := newHarness(t, "")
	for i := 0; i < 3; i++ {
		if r := h.do("POST", "/v1/chat/completions", masterKey, chatBody("chat-ok", "hi")); r.Status != 200 {
			t.Fatalf("chat: %d", r.Status)
		}
	}
	var captured float64
	eventually(t, "rows", func() bool {
		rows := h.logsOf(t, "model=chat-ok")
		captured = 0
		for _, row := range rows {
			captured += row["cost"].(float64)
		}
		return len(rows) == 3
	})
	today := time.Now().In(h.app.loc).Format("2006-01-02")
	q := "/spend/capture_rate?provider=custom&start_date=" + today + "&end_date=" + today
	r := h.do("GET", q+"&billed_amount="+jsonNum(captured*2), masterKey, nil)
	if r.Status != 200 {
		t.Fatalf("capture rate: %d %s", r.Status, r.Body)
	}
	m := r.JSON(t)
	if !nearF(m["captured_spend"].(float64), captured) || !nearF(m["capture_rate"].(float64), 0.5) || m["below_threshold"] != true ||
		m["above_threshold"] != false || m["bill_source"] != "manual" || len(m["days"].([]any)) != 1 {
		t.Fatalf("report: %s", r.Body)
	}
	// A USD bill is converted with usd_to_cny (7.2 by default).
	r = h.do("GET", q+"&billed_currency=USD&billed_amount="+jsonNum(captured/7.2), masterKey, nil)
	if m := r.JSON(t); r.Status != 200 || !nearF(m["capture_rate"].(float64), 1) || m["below_threshold"] != false {
		t.Fatalf("usd bill: %d %s", r.Status, r.Body)
	}
	for _, bad := range []string{
		"/spend/capture_rate?provider=custom&start_date=" + today, // no end
		"/spend/capture_rate?provider=custom&start_date=2026-03-02&end_date=2026-03-01&billed_amount=1",
		"/spend/capture_rate?provider=custom&start_date=2026-01-01&end_date=2026-12-01&billed_amount=1",
		q + "&billed_amount=-1", q + "&billed_amount=1&billed_currency=EUR", q + "&billed_amount=1&threshold=2",
		q, // no bill and no billing API for this provider
	} {
		if r := h.do("GET", bad, masterKey, nil); r.Status != 400 {
			t.Fatalf("%s: %d %s", bad, r.Status, r.Body)
		}
	}
	viewer, _ := h.genKey(map[string]any{"role": "viewer"})
	if r := h.do("GET", q+"&billed_amount=1", viewer, nil); r.Status != 403 {
		t.Fatalf("viewer: %d", r.Status)
	}

	// provider=openai reads the OpenAI Costs API with OPENAI_ADMIN_KEY.
	oq := "/spend/capture_rate?provider=openai&start_date=" + today + "&end_date=" + today
	t.Setenv("OPENAI_ADMIN_KEY", "")
	if r := h.do("GET", oq, masterKey, nil); r.Status != 503 || !strings.Contains(string(r.Body), "OPENAI_ADMIN_KEY is not set") {
		t.Fatalf("missing admin key: %d %s", r.Status, r.Body)
	}
	var calls []string
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		calls = append(calls, req.URL.RawQuery)
		if req.URL.Path != "/organization/costs" || req.Header.Get("Authorization") != "Bearer admin-key-xyz" {
			http.Error(w, "nope", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if req.URL.Query().Get("page") == "" {
			_, _ = w.Write([]byte(`{"object":"page","data":[{"object":"bucket","results":[{"amount":{"value":1.5,"currency":"usd"}},{"amount":{"value":0.5,"currency":"usd"}}]}],"has_more":true,"next_page":"p2"}`))
			return
		}
		_, _ = w.Write([]byte(`{"object":"page","data":[{"object":"bucket","results":[{"amount":{"value":3,"currency":"usd"}}]}],"has_more":false,"next_page":null}`))
	}))
	defer fake.Close()
	t.Setenv("OPENAI_ADMIN_API_BASE", fake.URL)
	t.Setenv("OPENAI_ADMIN_KEY", "admin-key-xyz")
	r = h.do("GET", oq, masterKey, nil)
	m = r.JSON(t)
	if r.Status != 200 || !nearF(m["billed_spend"].(float64), 5*7.2) || m["bill_source"] != "openai_costs_api" || m["captured_spend"].(float64) != 0 ||
		m["capture_rate"].(float64) != 0 || m["below_threshold"] != true {
		t.Fatalf("openai bill: %d %s", r.Status, r.Body)
	}
	if len(calls) != 2 || !strings.Contains(calls[0], "bucket_width=1d") || !strings.Contains(calls[1], "page=p2") {
		t.Fatalf("costs api calls: %v", calls)
	}
	if strings.Contains(string(r.Body), "admin-key-xyz") {
		t.Fatal("admin key in the response")
	}
	t.Setenv("OPENAI_ADMIN_KEY", "wrong")
	if r := h.do("GET", oq, masterKey, nil); r.Status != 502 || strings.Contains(string(r.Body), "wrong") {
		t.Fatalf("billing api failure: %d %s", r.Status, r.Body)
	}
}

func jsonNum(f float64) string {
	b, _ := json.Marshal(f)
	return string(b)
}

func nearF(a, b float64) bool {
	d := a - b
	if d < 0 {
		d = -d
	}
	return d < 1e-9+1e-9*b
}
