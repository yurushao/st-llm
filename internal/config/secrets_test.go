package config

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// kvServer is a minimal Vault KV v2 endpoint for config-level tests.
type kvServer struct {
	mu      sync.Mutex
	secrets map[string]map[string]any
	down    atomic.Bool
	srv     *httptest.Server
}

func newKVServer(t *testing.T) *kvServer {
	t.Helper()
	k := &kvServer{secrets: map[string]map[string]any{
		"secret/data/stllm/gateway":  {"master_key": "master-key-from-vault-0123456789", "secret_key": "secret-key-from-vault-0123456789"},
		"secret/data/stllm/deepseek": {"api_key": "sk-deepseek-from-vault", "numeric": "123456"},
	}}
	k.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if k.down.Load() {
			http.Error(w, `{"errors":["sealed"]}`, 503)
			return
		}
		if r.Header.Get("X-Vault-Token") != "cfg-test-token" {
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

func (k *kvServer) set(path, field, val string) {
	k.mu.Lock()
	k.secrets[path][field] = val
	k.mu.Unlock()
}

func secretsYAML(addr, extra string) string {
	return `
secret_managers:
  - type: vault
    address: ` + addr + `
    token: ${STLLM_TEST_CFG_VAULT_TOKEN}
    cache_ttl: 1s
    admin_api_prefixes: ["secret/stllm/providers"]
general:
  master_key: vault/secret/stllm/gateway#master_key
  secret_key: vault/secret/stllm/gateway#secret_key
model_list:
  - model_name: deepseek-chat
    params:
      model: deepseek/deepseek-chat
      api_key: vault/secret/stllm/deepseek#api_key
` + extra
}

func TestSecretRefsResolved(t *testing.T) {
	k := newKVServer(t)
	t.Setenv("STLLM_TEST_CFG_VAULT_TOKEN", "cfg-test-token")
	cfg, err := Parse([]byte(secretsYAML(k.srv.URL, `
  - model_name: numeric-key
    params:
      model: deepseek/deepseek-chat
      api_key: vault/secret/stllm/deepseek#numeric
  # a model id that merely starts with a manager name is NOT a reference (no #field) ...
  - model_name: vault/not-a-ref
    params:
      model: vault/secret/stllm/deepseek#api_key
      api_base: http://127.0.0.1:1/v1
      api_key: literal
`)))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.General.MasterKey != "master-key-from-vault-0123456789" || cfg.General.SecretKey != "secret-key-from-vault-0123456789" {
		t.Fatalf("general keys not resolved: %q", cfg.General.MasterKey)
	}
	if got := cfg.Deployments[0].APIKey; got != "sk-deepseek-from-vault" {
		t.Fatalf("api_key = %q", got)
	}
	if got := cfg.Deployments[1].APIKey; got != "123456" {
		t.Fatalf("numeric-looking secret must stay a string, got %q", got)
	}
	// ... and `model` / `model_name` are never resolved even when they match the grammar.
	if d := cfg.Deployments[2]; d.ModelName != "vault/not-a-ref" || d.UpstreamModel != "vault/secret/stllm/deepseek#api_key" {
		t.Fatalf("model fields were touched: %q %q", d.ModelName, d.UpstreamModel)
	}
	if cfg.Secrets == nil || !cfg.Secrets.IsRef("vault/secret/x#y") || cfg.Secrets.IsRef("aliyun_kms/x#y") {
		t.Fatal("registry not attached to the config")
	}
	// management API policy derived from the file
	if err := cfg.Secrets.AdminAllowed("vault/secret/stllm/gateway#master_key"); err == nil {
		t.Fatal("secrets referenced under general: must be protected")
	}
	if err := cfg.Secrets.AdminAllowed("vault/secret/stllm/deepseek#api_key"); err == nil {
		t.Fatal("admin_api_prefixes not enforced")
	}
	if err := cfg.Secrets.AdminAllowed("vault/secret/stllm/providers/x#api_key"); err != nil {
		t.Fatal(err)
	}
}

func TestSecretRefsFailClosed(t *testing.T) {
	k := newKVServer(t)
	t.Setenv("STLLM_TEST_CFG_VAULT_TOKEN", "cfg-test-token")

	// missing secret
	_, err := Parse([]byte(secretsYAML(k.srv.URL, `
  - model_name: m2
    params:
      model: deepseek/deepseek-chat
      api_key: vault/secret/stllm/absent#api_key
`)))
	if err == nil || !strings.Contains(err.Error(), "vault/secret/stllm/absent#api_key") {
		t.Fatalf("missing secret: %v", err)
	}
	// missing field
	if _, err := Parse([]byte(secretsYAML(k.srv.URL, `
  - model_name: m2
    params:
      model: deepseek/deepseek-chat
      api_key: vault/secret/stllm/deepseek#nope
`))); err == nil {
		t.Fatal("missing field accepted")
	}
	// wrong token: nothing resolves, and neither token nor secret leaks into the error
	t.Setenv("STLLM_TEST_CFG_VAULT_TOKEN", "wrong-token-value")
	_, err = Parse([]byte(secretsYAML(k.srv.URL, "")))
	if err == nil || strings.Contains(err.Error(), "wrong-token-value") || strings.Contains(err.Error(), "from-vault") {
		t.Fatalf("wrong token: %v", err)
	}
	// unreachable manager at first load
	t.Setenv("STLLM_TEST_CFG_VAULT_TOKEN", "cfg-test-token")
	if _, err := Parse([]byte(secretsYAML("http://127.0.0.1:1", ""))); err == nil {
		t.Fatal("unreachable manager accepted at first load")
	}
	// a reference to a built-in manager type that is not declared is an error, not a literal
	_, err = Parse([]byte(`
general:
  master_key: sk-0123456789abcdef0123
model_list:
  - model_name: m
    params:
      model: deepseek/deepseek-chat
      api_key: vault/secret/stllm/deepseek#api_key
`))
	if err == nil || !strings.Contains(err.Error(), "secret_managers") {
		t.Fatalf("undeclared manager: %v", err)
	}
	// invalid manager definitions
	for _, y := range []string{
		"secret_managers:\n  - type: nope\n",
		"secret_managers:\n  - type: vault\n    address: http://x\n",                             // no token
		"secret_managers:\n  - {type: vault, name: 'Bad Name', address: 'http://x', token: t}\n", // bad name
		"secret_managers:\n  - {type: vault, address: 'http://x', token: t}\n  - {type: vault, address: 'http://y', token: t}\n",
	} {
		if _, err := Parse([]byte(y + "general:\n  master_key: sk-0123456789abcdef0123\n")); err == nil {
			t.Errorf("accepted: %s", y)
		}
	}
}

func TestSecretRefsKeepLastGoodAcrossReload(t *testing.T) {
	k := newKVServer(t)
	t.Setenv("STLLM_TEST_CFG_VAULT_TOKEN", "cfg-test-token")
	y := []byte(secretsYAML(k.srv.URL, ""))
	cfg, err := Parse(y)
	if err != nil {
		t.Fatal(err)
	}
	v0 := cfg.SecretsVersion

	// manager down on reload: the last good values are used, the load does not fail
	k.down.Store(true)
	cfg2, err := Parse(y)
	if err != nil {
		t.Fatalf("reload while the manager is down must keep the last good values: %v", err)
	}
	if cfg2.Deployments[0].APIKey != "sk-deepseek-from-vault" || cfg2.General.MasterKey != cfg.General.MasterKey {
		t.Fatal("last good values not served")
	}
	// ... but a reference never read before still fails closed
	if _, err := Parse([]byte(secretsYAML(k.srv.URL, `
  - model_name: m2
    params:
      model: deepseek/deepseek-chat
      api_key: vault/secret/stllm/deepseek#numeric2
`))); err == nil {
		t.Fatal("new reference must fail closed while the manager is down")
	}

	// rotation: after the cache ttl a reload sees the new value and the registry version moved
	k.down.Store(false)
	k.set("secret/data/stllm/deepseek", "api_key", "sk-rotated")
	deadline := 0
	for {
		cfg3, err := Parse(y)
		if err != nil {
			t.Fatal(err)
		}
		if cfg3.Deployments[0].APIKey == "sk-rotated" {
			if cfg3.Secrets.Version() == v0 {
				t.Fatal("version did not change on rotation")
			}
			break
		}
		if deadline++; deadline > 100 {
			t.Fatal("rotation not picked up")
		}
		sleepMs(50)
	}
}

func sleepMs(n int) { time.Sleep(time.Duration(n) * time.Millisecond) }
