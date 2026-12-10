package secretmgr

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestVaultIntegration runs against a REAL Vault server in dev mode:
//
//	docker run -d --name stllm-test-vault --cap-add=IPC_LOCK -p 127.0.0.1:14120:8200 \
//	  -e VAULT_DEV_ROOT_TOKEN_ID=stllm-root-token -e VAULT_DEV_LISTEN_ADDRESS=0.0.0.0:8200 hashicorp/vault
//	STLLM_TEST_VAULT_ADDR=http://127.0.0.1:14120 STLLM_TEST_VAULT_TOKEN=stllm-root-token \
//	  STLLM_TEST_VAULT_CONTAINER=stllm-test-vault go test -run TestVaultIntegration -v ./internal/secretmgr
//
// It provisions what it needs through the HTTP API with the root token (idempotent). When
// STLLM_TEST_VAULT_CONTAINER is set the last step stops that container to prove keep-last-good,
// then starts it again (a dev-mode server loses its data on restart).
func TestVaultIntegration(t *testing.T) {
	addr, root := os.Getenv("STLLM_TEST_VAULT_ADDR"), os.Getenv("STLLM_TEST_VAULT_TOKEN")
	if addr == "" || root == "" {
		t.Skip("STLLM_TEST_VAULT_ADDR / STLLM_TEST_VAULT_TOKEN not set")
	}
	ctx := context.Background()

	// admin performs provisioning calls with the root token; status 400 "already in use" is tolerated.
	admin := func(method, path string, body any) map[string]any {
		t.Helper()
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, addr+"/v1/"+path, rd)
		req.Header.Set("X-Vault-Token", root)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("provisioning %s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode >= 300 && !strings.Contains(string(raw), "already in use") {
			t.Fatalf("provisioning %s %s: %d %s", method, path, resp.StatusCode, raw)
		}
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		return out
	}
	admin("POST", "sys/mounts/teams/kv", map[string]any{"type": "kv", "options": map[string]string{"version": "2"}})
	admin("POST", "sys/mounts/kv1", map[string]any{"type": "kv", "options": map[string]string{"version": "1"}})
	admin("POST", "sys/auth/approle", map[string]any{"type": "approle"})
	admin("POST", "secret/data/stllm/it", map[string]any{"data": map[string]any{"api_key": "it-key-1", "port": 8443}})
	admin("POST", "teams/kv/data/app", map[string]any{"data": map[string]any{"k": "multi-mount-value"}})
	admin("POST", "kv1/legacy", map[string]any{"k": "v1-value"})
	admin("PUT", "sys/policies/acl/stllm-it", map[string]any{"policy": `path "secret/data/stllm/*" { capabilities = ["read"] }`})
	admin("POST", "auth/approle/role/stllm-it", map[string]any{"token_policies": "stllm-it", "token_ttl": "4s", "token_max_ttl": "120s"})
	roleID := admin("GET", "auth/approle/role/stllm-it/role-id", nil)["data"].(map[string]any)["role_id"].(string)
	secretID := admin("POST", "auth/approle/role/stllm-it/secret-id", map[string]any{})["data"].(map[string]any)["secret_id"].(string)

	t.Run("token auth, KV v2", func(t *testing.T) {
		r, err := NewVault(VaultConfig{Address: addr, Token: root})
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		if v, err := r.Resolve(ctx, "secret/stllm/it", "api_key"); err != nil || v != "it-key-1" {
			t.Fatalf("read: %q %v", v, err)
		}
		if v, _ := r.Resolve(ctx, "secret/stllm/it", "port"); v != "8443" {
			t.Fatalf("number: %q", v)
		}
		_, err = r.Resolve(ctx, "secret/stllm/absent", "api_key")
		t.Logf("missing secret → %v", err)
		if !errors.Is(err, ErrNotFound) {
			t.Fatal("missing secret must be ErrNotFound")
		}
		_, err = r.Resolve(ctx, "kv1/legacy", "k")
		t.Logf("KV v1 mount → %v", err)
		if err == nil {
			t.Fatal("KV v1 must not resolve")
		}
		fixed, _ := NewVault(VaultConfig{Name: "v2", Address: addr, Token: root, Mount: "teams/kv"})
		defer fixed.Close()
		if v, err := fixed.Resolve(ctx, "app", "k"); err != nil || v != "multi-mount-value" {
			t.Fatalf("multi-segment mount: %q %v", v, err)
		}
	})

	t.Run("bad token fails closed", func(t *testing.T) {
		r, _ := NewVault(VaultConfig{Address: addr, Token: "hvs.this-token-does-not-exist"})
		defer r.Close()
		_, err := r.Resolve(ctx, "secret/stllm/it", "api_key")
		t.Logf("bad token → %v", err)
		if err == nil || strings.Contains(err.Error(), "this-token-does-not-exist") {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("namespace header on a non-Enterprise server", func(t *testing.T) {
		r, _ := NewVault(VaultConfig{Address: addr, Token: root, Namespace: "team-a"})
		defer r.Close()
		v, err := r.Resolve(ctx, "secret/stllm/it", "api_key")
		// Namespaces are a Vault Enterprise / HCP feature; this only records what a Community
		// server does with the header.
		t.Logf("X-Vault-Namespace: team-a → value read: %v, err: %v", v != "", err)
	})

	t.Run("approle login, policy, renewal", func(t *testing.T) {
		r, err := NewVault(VaultConfig{Address: addr, Auth: "approle", RoleID: roleID, SecretID: secretID})
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		v := r.(*vault)
		if got, err := r.Resolve(ctx, "secret/stllm/it", "api_key"); err != nil || got != "it-key-1" {
			t.Fatalf("approle read: %q %v", got, err)
		}
		_, _, err = v.read(ctx, "teams/kv/app")
		t.Logf("approle read outside its policy → %v", err)
		if err == nil {
			t.Fatal("policy not enforced?")
		}
		v.mu.Lock()
		tok0, issued0, ttl0 := v.token, v.issued, v.ttl
		v.mu.Unlock()
		t.Logf("approle token ttl=%s renewable=%v", ttl0, v.renewable)
		if ttl0 != 4*time.Second {
			t.Fatalf("ttl = %s", ttl0)
		}
		time.Sleep(7 * time.Second) // well past the 4s ttl: only a renewed (or re-issued) token still works
		v.mu.Lock()
		tok1, issued1 := v.token, v.issued
		v.mu.Unlock()
		if !issued1.After(issued0) {
			t.Fatal("token was neither renewed nor re-issued")
		}
		t.Logf("after 7s: same token kept (renew-self) = %v", tok0 == tok1)
		if _, _, err := v.read(ctx, "secret/stllm/it"); err != nil {
			t.Fatalf("read after the original ttl: %v", err)
		}
		// revoke the token behind the client's back: the next read must log in again
		req, _ := http.NewRequest("POST", addr+"/v1/auth/token/revoke", strings.NewReader(`{"token":"`+tok1+`"}`))
		req.Header.Set("X-Vault-Token", root)
		if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode >= 300 {
			t.Fatalf("revoke: %v", err)
		}
		if _, _, err := v.read(ctx, "secret/stllm/it"); err != nil {
			t.Fatalf("read after revocation: %v", err)
		}
		v.mu.Lock()
		relogged := v.token != tok1
		v.mu.Unlock()
		if !relogged {
			t.Fatal("expected a new token after revocation")
		}
	})

	t.Run("static renewable token is renewed", func(t *testing.T) {
		shortTok := admin("POST", "auth/token/create", map[string]any{"policies": []string{"stllm-it"}, "ttl": "4s", "renewable": true})["auth"].(map[string]any)["client_token"].(string)
		r, _ := NewVault(VaultConfig{Address: addr, Token: shortTok})
		defer r.Close()
		v := r.(*vault)
		if _, err := r.Resolve(ctx, "secret/stllm/it", "api_key"); err != nil {
			t.Fatal(err)
		}
		v.mu.Lock()
		t.Logf("static token: ttl=%s renewable=%v", v.ttl, v.renewable)
		v.mu.Unlock()
		time.Sleep(7 * time.Second)
		if _, _, err := v.read(ctx, "secret/stllm/it"); err != nil {
			t.Fatalf("static token expired despite renewal: %v", err)
		}
	})

	t.Run("rotation after cache ttl, then keep-last-good", func(t *testing.T) {
		r, _ := NewVault(VaultConfig{Address: addr, Token: root, CacheTTL: time.Second, Timeout: 2 * time.Second})
		defer r.Close()
		if v, _ := r.Resolve(ctx, "secret/stllm/it", "api_key"); v != "it-key-1" {
			t.Fatalf("seed: %q", v)
		}
		ver := r.(Versioned).Version()
		admin("POST", "secret/data/stllm/it", map[string]any{"data": map[string]any{"api_key": "it-key-2", "port": 8443}})
		if v, _ := r.Resolve(ctx, "secret/stllm/it", "api_key"); v != "it-key-1" {
			t.Logf("note: rotation visible before the ttl (%q) — the background refresh ran in between", v)
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			v, _ := r.Resolve(ctx, "secret/stllm/it", "api_key")
			if v == "it-key-2" {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("rotation not picked up, still %q", v)
			}
			time.Sleep(100 * time.Millisecond)
		}
		if r.(Versioned).Version() == ver {
			t.Fatal("version did not change")
		}
		admin("POST", "secret/data/stllm/it", map[string]any{"data": map[string]any{"api_key": "it-key-1", "port": 8443}}) // restore for re-runs
		time.Sleep(1500 * time.Millisecond)
		last, _ := r.Resolve(ctx, "secret/stllm/it", "api_key")

		container := os.Getenv("STLLM_TEST_VAULT_CONTAINER")
		if container == "" {
			t.Log("STLLM_TEST_VAULT_CONTAINER not set: skipping the stopped-server step")
			return
		}
		if out, err := exec.Command("docker", "stop", "-t", "1", container).CombinedOutput(); err != nil {
			t.Fatalf("docker stop: %v %s", err, out)
		}
		defer func() {
			if out, err := exec.Command("docker", "start", container).CombinedOutput(); err != nil {
				t.Errorf("docker start: %v %s", err, out)
			}
		}()
		time.Sleep(1500 * time.Millisecond) // past the cache ttl
		start := time.Now()
		v, err := r.Resolve(ctx, "secret/stllm/it", "api_key")
		t.Logf("server stopped: Resolve → value == last good: %v, err: %v, took %s", v == last, err, time.Since(start).Round(time.Millisecond))
		if err != nil || v != last || v == "" {
			t.Fatalf("keep-last-good failed: %q %v", v, err)
		}
		_, err = r.Resolve(ctx, "secret/stllm/never-read", "api_key")
		t.Logf("server stopped: never-read path → %v", err)
		if err == nil {
			t.Fatal("unseen path must fail closed")
		}
		fresh, _ := NewVault(VaultConfig{Address: addr, Token: root, Timeout: 2 * time.Second})
		defer fresh.Close()
		_, err = fresh.Resolve(ctx, "secret/stllm/it", "api_key")
		t.Logf("server stopped: fresh process (no cache) → %v", err)
		if err == nil {
			t.Fatal("a fresh resolver must fail closed while the server is down")
		}
	})
}
