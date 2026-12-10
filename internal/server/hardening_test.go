package server

import (
	"strings"
	"testing"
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
	for _, m := range []string{"chat-ok", "lb"} { // neither the allowed nor the previously forbidden model
		if r := h.do("POST", "/v1/chat/completions", key, chatBody(m, "x")); r.Status != 403 {
			t.Fatalf("key of a deleted team on %s: %d %s", m, r.Status, r.Body)
		}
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
