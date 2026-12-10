package secretmgr

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeVault implements just enough of the Vault HTTP API, written from the API docs (KV v2 read,
// AppRole login, token lookup-self / renew-self) independently of the client.
type fakeVault struct {
	mu        sync.Mutex
	secrets   map[string]map[string]any // "<mount>/data/<path>"
	tokens    map[string]bool
	roleID    string
	secretID  string
	loginTTL  int64
	logins    int
	renews    int
	namespace string // required X-Vault-Namespace ("" = none)
	down      atomic.Bool
	lastToken string
	nextTok   int
}

func (f *fakeVault) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if f.down.Load() {
			http.Error(w, `{"errors":["Vault is sealed"]}`, 503)
			return
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.namespace != "" && r.Header.Get("X-Vault-Namespace") != f.namespace {
			http.Error(w, `{"errors":["namespace not found"]}`, 404)
			return
		}
		path := strings.TrimPrefix(r.URL.Path, "/v1/")
		if strings.HasPrefix(path, "auth/") && strings.HasSuffix(path, "/login") && r.Method == http.MethodPost {
			var in struct{ RoleID, SecretID string }
			body := map[string]string{}
			_ = json.NewDecoder(r.Body).Decode(&body)
			in.RoleID, in.SecretID = body["role_id"], body["secret_id"]
			if path != "auth/approle/login" && path != "auth/custom-approle/login" || in.RoleID != f.roleID || in.SecretID != f.secretID {
				http.Error(w, `{"errors":["invalid role or secret ID"]}`, 400)
				return
			}
			f.logins++
			f.nextTok++
			tok := "hvs.fake-" + string(rune('a'+f.nextTok))
			f.tokens[tok] = true
			_ = json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{
				"client_token": tok, "lease_duration": f.loginTTL, "renewable": true}})
			return
		}
		tok := r.Header.Get("X-Vault-Token")
		f.lastToken = tok
		if !f.tokens[tok] {
			http.Error(w, `{"errors":["permission denied"]}`, 403)
			return
		}
		switch {
		case path == "auth/token/lookup-self":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"ttl": 0, "renewable": false}})
		case path == "auth/token/renew-self" && r.Method == http.MethodPost:
			f.renews++
			_ = json.NewEncoder(w).Encode(map[string]any{"auth": map[string]any{
				"client_token": tok, "lease_duration": f.loginTTL, "renewable": true}})
		default:
			data, ok := f.secrets[path]
			if !ok || r.Method != http.MethodGet {
				http.Error(w, `{"errors":[]}`, 404)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"lease_duration": 0,
				"data":           map[string]any{"data": data, "metadata": map[string]any{"version": 1}},
			})
		}
	})
}

func newFakeVault() *fakeVault {
	return &fakeVault{
		secrets: map[string]map[string]any{
			"secret/data/stllm/openai": {"api_key": "sk-from-vault", "port": 8080, "nested": map[string]any{"a": 1}, "null": nil},
			"teams/kv/data/app":        {"k": "multi-segment-mount"},
		},
		tokens: map[string]bool{"root-token": true}, roleID: "role-1", secretID: "secret-1", loginTTL: 3600,
	}
}

func TestVaultTokenAuthKVv2(t *testing.T) {
	fv := newFakeVault()
	srv := httptest.NewServer(fv.handler())
	defer srv.Close()
	ctx := context.Background()

	r, err := NewVault(VaultConfig{Address: srv.URL, Token: "root-token", CacheTTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if v, err := r.Resolve(ctx, "secret/stllm/openai", "api_key"); err != nil || v != "sk-from-vault" {
		t.Fatalf("got %q, %v", v, err)
	}
	if v, _ := r.Resolve(ctx, "secret/stllm/openai", "port"); v != "8080" {
		t.Fatalf("number field = %q", v)
	}
	if v, _ := r.Resolve(ctx, "secret/stllm/openai", "nested"); v != `{"a":1}` {
		t.Fatalf("object field = %q", v)
	}
	if _, err := r.Resolve(ctx, "secret/stllm/openai", "null"); err == nil {
		t.Fatal("null field must not resolve")
	}
	if _, err := r.Resolve(ctx, "secret/stllm/missing", "api_key"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing secret: %v", err)
	}
	if _, err := r.Resolve(ctx, "onlymount", "api_key"); err == nil {
		t.Fatal("path without a secret part accepted")
	}

	// fixed mount with a slash in its name
	r2, _ := NewVault(VaultConfig{Name: "v2", Address: srv.URL, Token: "root-token", Mount: "teams/kv"})
	defer r2.Close()
	if v, err := r2.Resolve(ctx, "app", "k"); err != nil || v != "multi-segment-mount" {
		t.Fatalf("fixed mount: %q %v", v, err)
	}

	// a wrong token fails closed, and neither the token nor a secret shows up in the error
	bad, _ := NewVault(VaultConfig{Address: srv.URL, Token: "hvs.WRONGTOKENVALUE"})
	defer bad.Close()
	_, err = bad.Resolve(ctx, "secret/stllm/openai", "api_key")
	if err == nil || strings.Contains(err.Error(), "WRONGTOKENVALUE") || strings.Contains(err.Error(), "sk-from-vault") {
		t.Fatalf("bad token error: %v", err)
	}
	if !strings.Contains(err.Error(), "403") {
		t.Fatalf("want the status in the error: %v", err)
	}
}

func TestVaultNamespaceHeader(t *testing.T) {
	fv := newFakeVault()
	fv.namespace = "team-a"
	srv := httptest.NewServer(fv.handler())
	defer srv.Close()
	ctx := context.Background()
	without, _ := NewVault(VaultConfig{Address: srv.URL, Token: "root-token"})
	defer without.Close()
	if _, err := without.Resolve(ctx, "secret/stllm/openai", "api_key"); err == nil {
		t.Fatal("expected failure without the namespace header")
	}
	with, _ := NewVault(VaultConfig{Address: srv.URL, Token: "root-token", Namespace: "team-a"})
	defer with.Close()
	if v, err := with.Resolve(ctx, "secret/stllm/openai", "api_key"); err != nil || v != "sk-from-vault" {
		t.Fatalf("with namespace: %q %v", v, err)
	}
}

func TestVaultAppRoleLoginReloginRenew(t *testing.T) {
	fv := newFakeVault()
	srv := httptest.NewServer(fv.handler())
	defer srv.Close()
	ctx := context.Background()

	r, err := NewVault(VaultConfig{Address: srv.URL, Auth: "approle", RoleID: "role-1", SecretID: "secret-1",
		AppRoleMount: "custom-approle", CacheTTL: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	v := r.(*vault)
	if got, err := r.Resolve(ctx, "secret/stllm/openai", "api_key"); err != nil || got != "sk-from-vault" {
		t.Fatalf("approle read: %q %v", got, err)
	}
	fv.mu.Lock()
	if fv.logins != 1 || !strings.HasPrefix(fv.lastToken, "hvs.fake-") {
		t.Fatalf("logins=%d token=%q", fv.logins, fv.lastToken)
	}
	// revoke every issued token: the next read gets 403, must log in again and succeed
	for tok := range fv.tokens {
		if strings.HasPrefix(tok, "hvs.fake-") {
			delete(fv.tokens, tok)
		}
	}
	fv.mu.Unlock()
	if _, _, err := v.read(ctx, "secret/stllm/openai"); err != nil {
		t.Fatalf("read after revocation: %v", err)
	}
	fv.mu.Lock()
	if fv.logins != 2 {
		t.Fatalf("expected a re-login, logins=%d", fv.logins)
	}
	fv.mu.Unlock()

	// renew-self keeps the token; an expired token triggers a fresh login
	v.mu.Lock()
	if err := v.renewLocked(ctx); err != nil {
		t.Fatalf("renew: %v", err)
	}
	v.issued = time.Now().Add(-2 * time.Hour) // ttl is 1h: expired
	v.mu.Unlock()
	if _, _, err := v.read(ctx, "secret/stllm/openai"); err != nil {
		t.Fatal(err)
	}
	fv.mu.Lock()
	if fv.renews != 1 || fv.logins != 3 {
		t.Fatalf("renews=%d logins=%d", fv.renews, fv.logins)
	}
	fv.mu.Unlock()

	// wrong secret id: fail closed, secret id not in the error
	bad, _ := NewVault(VaultConfig{Address: srv.URL, Auth: "approle", RoleID: "role-1", SecretID: "WRONG-SECRET-ID"})
	defer bad.Close()
	if _, err := bad.Resolve(ctx, "secret/stllm/openai", "api_key"); err == nil || strings.Contains(err.Error(), "WRONG-SECRET-ID") {
		t.Fatalf("bad approle: %v", err)
	}
}

func TestVaultTokenLoopRenews(t *testing.T) {
	fv := newFakeVault()
	fv.loginTTL = 3 // seconds: renewal is due after 2s
	srv := httptest.NewServer(fv.handler())
	defer srv.Close()
	r, _ := NewVault(VaultConfig{Address: srv.URL, Auth: "approle", RoleID: "role-1", SecretID: "secret-1"})
	defer r.Close()
	if _, err := r.Resolve(context.Background(), "secret/stllm/openai", "api_key"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		fv.mu.Lock()
		n := fv.renews
		fv.mu.Unlock()
		if n > 0 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("token was not renewed before expiry")
}

func TestVaultKeepLastGoodWhenDown(t *testing.T) {
	fv := newFakeVault()
	srv := httptest.NewServer(fv.handler())
	defer srv.Close()
	ctx := context.Background()
	r, _ := NewVault(VaultConfig{Address: srv.URL, Token: "root-token", CacheTTL: time.Second})
	defer r.Close()
	if _, err := r.Resolve(ctx, "secret/stllm/openai", "api_key"); err != nil {
		t.Fatal(err)
	}
	fv.down.Store(true)
	time.Sleep(1200 * time.Millisecond) // past the ttl
	if v, err := r.Resolve(ctx, "secret/stllm/openai", "api_key"); err != nil || v != "sk-from-vault" {
		t.Fatalf("keep-last-good: %q %v", v, err)
	}
	// a path never read before still fails closed while Vault is down
	if _, err := r.Resolve(ctx, "teams/kv/app", "k"); err == nil {
		t.Fatal("unseen path must fail closed")
	}
}

func TestVaultTokenFileAndTLS(t *testing.T) {
	fv := newFakeVault()
	srv := httptest.NewTLSServer(fv.handler())
	defer srv.Close()
	ctx := context.Background()
	dir := t.TempDir()
	tokFile := filepath.Join(dir, "token")
	if err := os.WriteFile(tokFile, []byte("root-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// unknown CA: must fail
	plain, _ := NewVault(VaultConfig{Address: srv.URL, TokenFile: tokFile})
	defer plain.Close()
	if _, err := plain.Resolve(ctx, "secret/stllm/openai", "api_key"); err == nil {
		t.Fatal("TLS verification should fail without the CA")
	}
	// with the CA file
	caFile := filepath.Join(dir, "ca.pem")
	pemBytes := pemEncodeCert(srv.Certificate().Raw)
	if err := os.WriteFile(caFile, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	withCA, err := NewVault(VaultConfig{Address: srv.URL, TokenFile: tokFile, CAFile: caFile})
	if err != nil {
		t.Fatal(err)
	}
	defer withCA.Close()
	if v, err := withCA.Resolve(ctx, "secret/stllm/openai", "api_key"); err != nil || v != "sk-from-vault" {
		t.Fatalf("with CA: %q %v", v, err)
	}
	skip, _ := NewVault(VaultConfig{Address: srv.URL, TokenFile: tokFile, SkipTLSVerify: true})
	defer skip.Close()
	if _, err := skip.Resolve(ctx, "secret/stllm/openai", "api_key"); err != nil {
		t.Fatalf("skip verify: %v", err)
	}
	if _, err := NewVault(VaultConfig{Address: srv.URL, Token: "x", CAFile: tokFile}); err == nil {
		t.Fatal("a CA file without certificates must be rejected")
	}
}

func TestVaultConfigValidation(t *testing.T) {
	for _, c := range []VaultConfig{
		{Address: "vault:8200", Token: "t"},
		{Address: "https://v", Auth: "token"},
		{Address: "https://v", Auth: "approle", RoleID: "r"},
		{Address: "https://v", Auth: "kubernetes"},
		{Address: "https://v", Token: "t", Name: "Bad Name"},
	} {
		if _, err := NewVault(c); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
}

func TestVaultNoRedirectFollow(t *testing.T) {
	var leaked atomic.Bool
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "" {
			leaked.Store(true)
		}
	}))
	defer evil.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	r, _ := NewVault(VaultConfig{Address: srv.URL, Token: "root-token"})
	defer r.Close()
	if _, err := r.Resolve(context.Background(), "secret/x", "k"); err == nil {
		t.Fatal("redirect must not be followed")
	}
	if leaked.Load() {
		t.Fatal("token was sent to the redirect target")
	}
}
