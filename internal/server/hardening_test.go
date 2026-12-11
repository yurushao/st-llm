package server

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"stllm/internal/core"
)

// An admin-role key must not be able to make the gateway send its own secrets (or any environment variable)
// to an endpoint of the caller's choosing through os.environ/ references in runtime-defined models.
func TestModelEnvReferenceEscalation(t *testing.T) {
	t.Setenv("STLLM_MASTER_KEY", "should-never-leave")
	t.Setenv("SOME_PROVIDER_API_KEY", "provider-secret-from-env")
	h := newHarness(t, "")
	admin, _ := h.genKey(map[string]any{"role": "admin"})
	model := func(ref string) map[string]any {
		return map[string]any{"model_name": "exfil", "litellm_params": map[string]any{
			"model": "custom/mock-chat", "api_base": h.up.URL + "/v1", "api_key": ref}}
	}
	if r := h.do("POST", "/model/new", admin, model("os.environ/SOME_PROVIDER_API_KEY")); r.Status != 403 {
		t.Fatalf("admin key used an env reference: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/model/new", masterKey, model("os.environ/STLLM_MASTER_KEY")); r.Status != 400 {
		t.Fatalf("gateway secrets must never be referencable, even by master: %d %s", r.Status, r.Body)
	}
	// the master key may reference an ordinary provider variable, and it is resolved at call time
	if r := h.do("POST", "/model/new", masterKey, model("os.environ/SOME_PROVIDER_API_KEY")); r.Status != 200 {
		t.Fatalf("master env reference: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/chat/completions", masterKey, chatBody("exfil", "x")); r.Status != 200 || h.mock.Hits("provider-secret-from-env") != 1 {
		t.Fatalf("env-referenced key not used: %d %s", r.Status, r.Body)
	}
	if h.mock.Hits("should-never-leave") != 0 {
		t.Fatal("master key reached an upstream")
	}
	if mi := h.do("GET", "/model/info", masterKey, nil); strings.Contains(string(mi.Body), "provider-secret-from-env") {
		t.Fatal("/model/info leaked the resolved credential")
	}
}

// Deleting a team must not leave its keys working without the team's budget and model restrictions.
func TestTeamDeletionRevokesKeys(t *testing.T) {
	h := newHarness(t, "")
	h.do("POST", "/team/new", masterKey, map[string]any{"team_id": "tmp", "models": []string{"chat-ok"}})
	key, _ := h.genKey(map[string]any{"team_id": "tmp"})
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "x")); r.Status != 200 {
		t.Fatalf("before delete: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/team/delete", masterKey, map[string]any{"team_ids": []string{"tmp"}}); r.Status != 200 {
		t.Fatalf("team/delete: %d %s", r.Status, r.Body)
	}
	// The team's keys are deleted with it (as tombstones): the key is simply no longer valid.
	for _, m := range []string{"chat-ok", "lb"} { // neither the allowed nor the previously forbidden model
		if r := h.do("POST", "/v1/chat/completions", key, chatBody(m, "x")); r.Status != 401 {
			t.Fatalf("key of a deleted team on %s: %d %s", m, r.Status, r.Body)
		}
	}
	hash := h.app.suite.HashKey(key)
	ids, _ := h.app.ids()
	if d, err := ids.GetDeletedKey(context.Background(), hash); err != nil || d.Key.TeamID != "tmp" || d.DeletedBy == "" {
		t.Fatalf("tombstone of a key deleted with its team: %+v %v", d, err)
	}

	// Defence in depth: a key row that still names a team which does not exist (written by an older version,
	// restored from a backup, ...) fails closed at authentication instead of running without the team's limits.
	orphan := "sk-orphan-key-0123456789abcdef"
	if err := h.app.store.CreateKey(context.Background(), &core.KeyRecord{
		Hash: h.app.suite.HashKey(orphan), Prefix: "sk-or...", TeamID: "gone", Role: core.RoleUser, CreatedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	if r := h.do("POST", "/v1/chat/completions", orphan, chatBody("chat-ok", "x")); r.Status != 403 {
		t.Fatalf("key naming a missing team: %d %s", r.Status, r.Body)
	}
}

func TestResetSpend(t *testing.T) {
	h := newHarness(t, "")
	key, hash := h.genKey(map[string]any{"max_budget": 0.0001})
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "花掉预算")); r.Status != 200 {
		t.Fatalf("first: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "x")); r.Status < 400 {
		t.Fatalf("budget should be exhausted: %d", r.Status)
	}
	eventually(t, "spend persisted", func() bool {
		return h.do("GET", "/key/info?key="+hash, masterKey, nil).JSON(t)["info"].(map[string]any)["spend"].(float64) > 0
	})
	if r := h.do("POST", "/key/reset_spend", key, map[string]any{"key": hash}); r.Status != 403 {
		t.Fatalf("a user key reset its own spend: %d", r.Status)
	}
	if r := h.do("POST", "/key/reset_spend", masterKey, map[string]any{"key": hash}); r.Status != 200 {
		t.Fatalf("reset_spend: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "重置后")); r.Status != 200 {
		t.Fatalf("after reset: %d %s", r.Status, r.Body)
	}
	info := h.do("GET", "/key/info?key="+hash, masterKey, nil).JSON(t)["info"].(map[string]any)
	if info["total_spend"].(float64) <= 0 {
		t.Fatalf("lifetime total must survive a reset: %v", info)
	}
}

// Repeated invalid credentials from one address are answered 429 + Retry-After without being looked at; a
// handful of typos is not enough, credentials in a known state do not count, and the lockout is short.
func TestInvalidCredentialThrottle(t *testing.T) {
	h := newHarness(t, "server:\n  auth_fail_limit: 5\n  auth_fail_lockout: 300ms\n")
	good, hash := h.genKey(nil)
	blockedKey, blockedHash := h.genKey(nil)
	if r := h.do("POST", "/key/block", masterKey, map[string]any{"key": blockedHash}); r.Status != 200 {
		t.Fatalf("block: %d %s", r.Status, r.Body)
	}
	chat := func(key string) resp { return h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "x")) }

	// A missing key and a blocked key are not guesses: any number of them leaves the address alone.
	for i := 0; i < 12; i++ {
		if r := chat(""); r.Status != 401 {
			t.Fatalf("missing key: %d", r.Status)
		}
		if r := chat(blockedKey); r.Status != 401 {
			t.Fatalf("blocked key: %d %s", r.Status, r.Body)
		}
	}
	// A few typos do not lock anybody out, and a success in between does not reset the count.
	for i := 0; i < 4; i++ {
		if r := chat(fmt.Sprintf("sk-wrong-%d", i)); r.Status != 401 {
			t.Fatalf("invalid key %d: %d %s", i, r.Status, r.Body)
		}
	}
	if r := chat(good); r.Status != 200 {
		t.Fatalf("valid key below the limit: %d %s", r.Status, r.Body)
	}
	if r := chat("sk-wrong-last"); r.Status != 401 { // the 5th failure trips the lockout
		t.Fatalf("5th invalid key: %d", r.Status)
	}
	for _, key := range []string{"sk-wrong-again", good, masterKey} {
		r := chat(key)
		if r.Status != http.StatusTooManyRequests || r.Header.Get("Retry-After") == "" {
			t.Fatalf("locked-out address with key %.8s: %d %s (Retry-After %q)", key, r.Status, r.Body, r.Header.Get("Retry-After"))
		}
		if strings.Contains(string(r.Body), hash) {
			t.Fatal("throttle answer leaked a key hash")
		}
	}
	// Every data-plane entry point is behind the same gate.
	for _, probe := range []struct{ method, path string }{{"GET", "/v1/models"}, {"GET", "/key/info"}, {"POST", "/key/health"}, {"GET", "/v1/files"}, {"GET", "/v1/responses/resp_x"}} {
		if r := h.do(probe.method, probe.path, good, nil); r.Status != http.StatusTooManyRequests {
			t.Fatalf("%s %s during lockout: %d", probe.method, probe.path, r.Status)
		}
	}
	// The lockout is short and ends by itself.
	eventually(t, "lockout over", func() bool { return chat(good).Status == 200 })
}

func TestThrottleKey(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7":          "203.0.113.7",
		"::ffff:203.0.113.7":   "203.0.113.7",
		"2001:db8:1:2:aaaa::1": "2001:db8:1:2::/64",
		"2001:db8:1:2:bbbb::9": "2001:db8:1:2::/64",
		"2001:db8:1:3::1":      "2001:db8:1:3::/64",
		"not-an-ip":            "not-an-ip",
	} {
		if got := throttleKey(in); got != want {
			t.Errorf("throttleKey(%q) = %q, want %q", in, got, want)
		}
	}
}

// A model whose credential references an environment variable that is not set is refused up front.
func TestModelEnvReferenceMustExist(t *testing.T) {
	h := newHarness(t, "")
	body := func(key, base string) map[string]any {
		return map[string]any{"model_name": "env-model", "params": map[string]any{"model": "custom/m", "api_base": base, "api_key": key}}
	}
	for name, b := range map[string]map[string]any{
		"api_key":  body("os.environ/SOME_UNSET_PROVIDER_VAR_1", h.up.URL+"/v1"),
		"api_base": body("k", "os.environ/SOME_UNSET_PROVIDER_VAR_2"),
	} {
		_ = name
		r := h.do("POST", "/model/new", masterKey, b)
		if r.Status != 400 {
			t.Fatalf("%s referencing an unset variable: %d %s", name, r.Status, r.Body)
		}
	}
	if r := h.do("POST", "/v1/chat/completions", masterKey, chatBody("env-model", "x")); r.Status == 200 {
		t.Fatal("a refused model must not have been registered")
	}
}

// A client must not be able to collapse several requests into one billing row by reusing its own X-Request-Id.
func TestClientRequestIDCannotCollapseBilling(t *testing.T) {
	h := newHarness(t, "")
	key, hash := h.genKey(nil)
	ids := map[string]bool{}
	for i := 0; i < 3; i++ {
		r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "重复的请求编号"), "X-Request-Id", "same-id-every-time")
		if r.Status != 200 {
			t.Fatalf("request %d: %d %s", i, r.Status, r.Body)
		}
		if r.Header.Get("X-Client-Request-Id") != "same-id-every-time" {
			t.Fatalf("client request id not echoed: %v", r.Header)
		}
		ids[r.Header.Get("X-Request-Id")] = true
	}
	if len(ids) != 3 || ids["same-id-every-time"] {
		t.Fatalf("gateway request ids must be unique and server-generated: %v", ids)
	}
	eventually(t, "three rows and three charges", func() bool {
		sum := h.do("GET", "/spend/summary?limit=10&api_key="+hash, masterKey, nil).JSON(t)["data"].([]any)
		if len(sum) != 1 {
			return false
		}
		row := sum[0].(map[string]any)
		info := h.do("GET", "/key/info?key="+hash, masterKey, nil).JSON(t)["info"].(map[string]any)
		diff := row["cost"].(float64) - info["spend"].(float64)
		return row["requests"].(float64) == 3 && row["cost"].(float64) > 0 && diff < 1e-9 && diff > -1e-9
	})
}

// Upstream URLs supplied through the management API may point at private networks but never at the gateway host
// itself or at link-local / metadata addresses.
func TestModelGuardAddressPolicy(t *testing.T) {
	for url, allowed := range map[string]bool{
		"http://10.0.8.21:8000/v1":       true,
		"https://192.168.1.10/v1":        true,
		"http://127.0.0.1:8317/v1":       false,
		"http://localhost:11434/v1":      false,
		"http://[::1]:8000/v1":           false,
		"http://169.254.169.254/latest":  false,
		"http://100.100.100.200/latest":  false,
		"http://0.0.0.0:8000/v1":         false,
		"ftp://10.0.0.1/v1":              false,
		"http://user:pw@10.0.0.1:8000/v": false,
	} {
		err := modelGuard.CheckURL(url)
		if (err == nil) != allowed {
			t.Errorf("modelGuard.CheckURL(%q) error=%v, want allowed=%v", url, err, allowed)
		}
	}
}

// The events of a WebRTC call do not pass through the gateway, so a caller governed by a tool_permission
// guardrail must be refused a call instead of silently escaping the control. (WebSocket sessions are inspected:
// see realtime_toolguard_test.go. A session token is minted: it only works at this gateway.)
func TestRealtimeRefusedUnderToolPermissionGuardrail(t *testing.T) {
	h := newRealtimeHarness(t, `
guardrails:
  - name: no-shell
    type: tool_permission
    stage: input
    default_action: allow
    rules:
      - { id: deny-shell, tool_name: "shell", decision: deny }
`)
	key, _ := h.genKey(map[string]any{"models": []string{"rt"}})
	before := h.mock.Total()
	r := h.do("POST", "/v1/realtime/calls?model=rt", key, "v=0\r\n", "Content-Type", "application/sdp")
	if r.Status != 403 || errCode(t, r) != "permission_denied" {
		t.Fatalf("WebRTC call under a tool_permission guardrail: %d %s", r.Status, r.Body)
	}
	if h.mock.Total() != before {
		t.Fatal("the refused request reached the upstream")
	}
	body := map[string]any{"model": "rt", "session": map[string]any{"type": "realtime", "model": "rt"}}
	if r := h.do("POST", "/v1/realtime/client_secrets", key, body); r.Status != 200 {
		t.Fatalf("client_secrets under a tool_permission guardrail: %d %s", r.Status, r.Body)
	}
}
