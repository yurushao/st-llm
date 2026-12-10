package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeKV is a minimal Vault KV v2 endpoint (token auth) for gateway-level tests.
type fakeKV struct {
	mu      sync.Mutex
	secrets map[string]map[string]string
	down    atomic.Bool
	srv     *httptest.Server
}

func newFakeKV(t *testing.T) *fakeKV {
	t.Helper()
	k := &fakeKV{secrets: map[string]map[string]string{
		"secret/data/providers/a": {"api_key": "vault-provider-key-1"},
		"secret/data/providers/b": {"api_key": "vault-provider-key-2"},
		"secret/data/file/model":  {"api_key": "vault-file-key-1"},
		"secret/data/other/x":     {"api_key": "vault-outside-prefix"},
		"secret/data/gateway/own": {"db_password": "vault-gateway-own-secret"},
	}}
	k.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if k.down.Load() {
			http.Error(w, `{"errors":["sealed"]}`, 503)
			return
		}
		if r.Header.Get("X-Vault-Token") != "gw-test-token" {
			http.Error(w, `{"errors":["permission denied"]}`, 403)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/auth/token/lookup-self") {
			_, _ = w.Write([]byte(`{"data":{"ttl":0,"renewable":false}}`))
			return
		}
		k.mu.Lock()
		data, ok := k.secrets[strings.TrimPrefix(r.URL.Path, "/v1/")]
		k.mu.Unlock()
		if !ok {
			http.Error(w, `{"errors":[]}`, 404)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"data": data}})
	}))
	t.Cleanup(k.srv.Close)
	return k
}

func (k *fakeKV) set(path, field, val string) {
	k.mu.Lock()
	k.secrets[path][field] = val
	k.mu.Unlock()
}

// Secret manager references in the management API follow the os.environ/ rules: master key only,
// gateway-owned secrets and paths outside admin_api_prefixes are refused, the resolved value is
// never returned, and it is what the upstream receives.
func TestSecretManagerReferences(t *testing.T) {
	kv := newFakeKV(t)
	h := newHarness(t, `
  - model_name: from-file
    params: { model: custom/mock-chat, api_base: http://127.0.0.1:1/v1, api_key: "vault/secret/file/model#api_key" }
secret_managers:
  - type: vault
    address: `+kv.srv.URL+`
    token: gw-test-token
    cache_ttl: 1s
    admin_api_prefixes: ["secret/providers", "secret/gateway"]
`)
	// Point the file-defined model at the mock upstream (the harness template cannot) and reload:
	// the reload re-resolves the reference through the manager's cache.
	raw, err := os.ReadFile(h.app.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.app.cfgPath, []byte(strings.ReplaceAll(string(raw), "http://127.0.0.1:1/v1", h.up.URL+"/v1")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.app.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	chat := func(model, wantKey string, wantHits int) {
		t.Helper()
		if r := h.do("POST", "/v1/chat/completions", masterKey, chatBody(model, "hi")); r.Status != 200 {
			t.Fatalf("chat %s: %d %s", model, r.Status, r.Body)
		}
		if got := h.mock.Hits(wantKey); got != wantHits {
			t.Fatalf("upstream saw key %q %d times, want %d", wantKey, got, wantHits)
		}
	}
	chat("from-file", "vault-file-key-1", 1)

	admin, _ := h.genKey(map[string]any{"role": "admin"})
	model := func(name, ref string) map[string]any {
		return map[string]any{"model_name": name, "litellm_params": map[string]any{
			"model": "custom/mock-chat", "api_base": h.up.URL + "/v1", "api_key": ref}}
	}
	// an admin-role key may not make the gateway read its secret manager
	if r := h.do("POST", "/model/new", admin, model("m-admin", "vault/secret/providers/a#api_key")); r.Status != 403 {
		t.Fatalf("admin key used a secret reference: %d %s", r.Status, r.Body)
	}
	// outside admin_api_prefixes
	if r := h.do("POST", "/model/new", masterKey, model("m-out", "vault/secret/other/x#api_key")); r.Status != 400 {
		t.Fatalf("reference outside admin_api_prefixes accepted: %d %s", r.Status, r.Body)
	}
	// the secret the config file itself uses is outside the prefixes as well
	if r := h.do("POST", "/model/new", masterKey, model("m-file", "vault/secret/file/model#api_key")); r.Status != 400 {
		t.Fatalf("file secret accepted: %d %s", r.Status, r.Body)
	}
	// a gateway-owned (protected) secret is refused even inside the prefixes, whatever the field
	h.app.cfg.Load().Secrets.Protect("vault/secret/gateway/own#anything")
	if r := h.do("POST", "/model/new", masterKey, model("m-own", "vault/secret/gateway/own#db_password")); r.Status != 400 {
		t.Fatalf("gateway-owned secret accepted: %d %s", r.Status, r.Body)
	}
	// unresolvable references are refused at write time
	for _, ref := range []string{"vault/secret/providers/missing#api_key", "vault/secret/providers/a#no_such_field"} {
		if r := h.do("POST", "/model/new", masterKey, model("m-missing", ref)); r.Status != 400 {
			t.Fatalf("unresolvable reference %s accepted: %d %s", ref, r.Status, r.Body)
		}
	}
	for _, leaked := range []string{"vault-outside-prefix", "vault-gateway-own-secret", "vault-file-key-1"} {
		if h.mock.Hits(leaked) != 0 && leaked != "vault-file-key-1" {
			t.Fatalf("%s reached an upstream", leaked)
		}
	}
	// the master key may: the value is resolved at load time and is what the upstream receives
	r := h.do("POST", "/model/new", masterKey, model("via-vault", "vault/secret/providers/a#api_key"))
	if r.Status != 200 {
		t.Fatalf("master secret reference: %d %s", r.Status, r.Body)
	}
	noSecret := func(what string, r resp) {
		t.Helper()
		if strings.Contains(string(r.Body), "vault-provider-key") || strings.Contains(string(r.Body), "vault-file-key") {
			t.Fatalf("%s returned a resolved secret: %s", what, r.Body)
		}
	}
	noSecret("model/new", r)
	chat("via-vault", "vault-provider-key-1", 1)
	for _, path := range []string{"/model/info", "/v1/model/info", "/v2/model/info", "/models", "/model/list", "/credentials"} {
		noSecret(path, h.do("GET", path, masterKey, nil))
	}

	// credential store: api_key only, same rules
	cred := func(name, field, ref string) map[string]any {
		vals := map[string]any{"api_key": "placeholder-key", "api_base": h.up.URL + "/v1"}
		vals[field] = ref
		return map[string]any{"credential_name": name, "credential_values": vals}
	}
	if r := h.do("POST", "/credentials", masterKey, cred("c-base", "api_base", "vault/secret/providers/b#api_key")); r.Status != 400 {
		t.Fatalf("secret reference as api_base accepted: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/credentials", masterKey, cred("c-out", "api_key", "vault/secret/other/x#api_key")); r.Status != 400 {
		t.Fatalf("credential outside prefixes accepted: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/credentials", admin, cred("c-admin", "api_key", "vault/secret/providers/b#api_key")); r.Status != 403 {
		t.Fatalf("admin credential with a secret reference: %d %s", r.Status, r.Body)
	}
	r = h.do("POST", "/credentials", masterKey, cred("c-vault", "api_key", "vault/secret/providers/b#api_key"))
	if r.Status != 200 {
		t.Fatalf("credential with a secret reference: %d %s", r.Status, r.Body)
	}
	noSecret("credentials create", r)
	h.addModel(t, "via-cred-vault", map[string]any{"model": "custom/mock-chat", "litellm_credential_name": "c-vault"})
	chat("via-cred-vault", "vault-provider-key-2", 1)
	noSecret("credentials list", h.do("GET", "/credentials", masterKey, nil))

	// rotation: the background refresh notices the new value (cache_ttl 1s) and the watcher reloads
	kv.set("secret/data/providers/a", "api_key", "vault-provider-key-1-rotated")
	kv.set("secret/data/file/model", "api_key", "vault-file-key-2")
	var failedAt uint64
	eventually(t, "rotated secret reloaded", func() bool {
		h.app.reloadIfSecretsChanged(&failedAt)
		r := h.do("POST", "/v1/chat/completions", masterKey, chatBody("via-vault", "hi"))
		return r.Status == 200 && h.mock.Hits("vault-provider-key-1-rotated") > 0
	})
	eventually(t, "rotated file secret reloaded", func() bool {
		h.app.reloadIfSecretsChanged(&failedAt)
		r := h.do("POST", "/v1/chat/completions", masterKey, chatBody("from-file", "hi"))
		return r.Status == 200 && h.mock.Hits("vault-file-key-2") > 0
	})

	// keep-last-good: with the manager down past the cache ttl, a reload keeps every credential
	kv.down.Store(true)
	time.Sleep(1300 * time.Millisecond)
	if err := h.app.Reload(context.Background()); err != nil {
		t.Fatalf("reload while the secret manager is down: %v", err)
	}
	before := h.mock.Hits("vault-provider-key-1-rotated")
	if r := h.do("POST", "/v1/chat/completions", masterKey, chatBody("via-vault", "hi")); r.Status != 200 || h.mock.Hits("vault-provider-key-1-rotated") != before+1 {
		t.Fatalf("db model lost its credential while the manager is down: %d %s", r.Status, r.Body)
	}
	beforeFile := h.mock.Hits("vault-file-key-2")
	if r := h.do("POST", "/v1/chat/completions", masterKey, chatBody("from-file", "hi")); r.Status != 200 || h.mock.Hits("vault-file-key-2") != beforeFile+1 {
		t.Fatalf("file model lost its credential while the manager is down: %d %s", r.Status, r.Body)
	}
	// ... while a reference never read before is refused (fail closed)
	kv.secrets["secret/data/providers/c"] = map[string]string{"api_key": "never-read"}
	if r := h.do("POST", "/model/new", masterKey, model("m-down", "vault/secret/providers/c#api_key")); r.Status != 400 {
		t.Fatalf("unread reference accepted while the manager is down: %d %s", r.Status, r.Body)
	}
}

// Without a matching secret manager a reference-shaped api_key stays an ordinary string.
func TestSecretReferenceShapeWithoutManager(t *testing.T) {
	h := newHarness(t, "")
	admin, _ := h.genKey(map[string]any{"role": "admin"})
	r := h.do("POST", "/model/new", admin, map[string]any{"model_name": "literal", "litellm_params": map[string]any{
		"model": "custom/mock-chat", "api_base": h.up.URL + "/v1", "api_key": "kms/some/path#field"}})
	if r.Status != 200 {
		t.Fatalf("literal key refused: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/chat/completions", masterKey, chatBody("literal", "hi")); r.Status != 200 || h.mock.Hits("kms/some/path#field") != 1 {
		t.Fatalf("literal key not forwarded as is: %d %s", r.Status, r.Body)
	}
}
