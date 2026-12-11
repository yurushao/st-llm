package server

import (
	"strings"
	"testing"
)

func TestConsolePasswordLogin(t *testing.T) {
	h := newHarness(t, "")
	pw := "correct-horse-battery-staple"
	// only the master key (or an owner user) can manage console users
	adminKey, _ := h.genKey(map[string]any{"role": "admin"})
	if r := h.do("POST", "/console_user/set", adminKey, map[string]any{"username": "eve", "password": pw, "role": "owner"}); r.Status != 403 {
		t.Fatalf("admin-role key created a console user: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/console_user/set", masterKey, map[string]any{"username": "admin", "password": "short", "role": "owner"}); r.Status != 400 {
		t.Fatalf("short password accepted: %d", r.Status)
	}
	if r := h.do("POST", "/console_user/set", masterKey, map[string]any{"username": "admin", "password": pw, "role": "owner"}); r.Status != 200 {
		t.Fatalf("create: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/console_user/set", masterKey, map[string]any{"username": "viewer1", "password": pw, "role": "viewer"}); r.Status != 200 {
		t.Fatalf("create viewer: %d %s", r.Status, r.Body)
	}
	list := h.do("GET", "/console_user/list", masterKey, nil)
	if list.Status != 200 || strings.Contains(string(list.Body), "hash") || strings.Contains(string(list.Body), "salt") {
		t.Fatalf("list leaks password material: %s", list.Body)
	}

	if r := h.do("POST", "/auth/login", "", map[string]any{"username": "admin", "password": "wrong-password-xx"}); r.Status != 401 {
		t.Fatalf("wrong password: %d", r.Status)
	}
	if r := h.do("POST", "/auth/login", "", map[string]any{"username": "nobody", "password": pw}); r.Status != 401 {
		t.Fatalf("unknown user: %d", r.Status)
	}
	r := h.do("POST", "/auth/login", "", map[string]any{"username": "admin", "password": pw})
	if r.Status != 200 {
		t.Fatalf("login: %d %s", r.Status, r.Body)
	}
	tok := r.JSON(t)["token"].(string)
	if !strings.HasPrefix(tok, "stpw1.") {
		t.Fatalf("token %q", tok)
	}
	// an owner session has master authority on the management API
	if r := h.do("GET", "/admin/status", tok, nil); r.Status != 200 {
		t.Fatalf("status with session: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/key/generate", tok, map[string]any{"role": "admin", "key_alias": "made-by-owner"}); r.Status != 200 {
		t.Fatalf("owner mint admin key: %d %s", r.Status, r.Body)
	}
	// tampered session
	if r := h.do("GET", "/admin/status", tok[:len(tok)-2]+"AA", nil); r.Status != 401 {
		t.Fatalf("tampered session: %d", r.Status)
	}
	// viewer session is read-only
	vr := h.do("POST", "/auth/login", "", map[string]any{"username": "viewer1", "password": pw})
	vtok := vr.JSON(t)["token"].(string)
	if r := h.do("GET", "/key/list?limit=10", vtok, nil); r.Status != 200 {
		t.Fatalf("viewer read: %d", r.Status)
	}
	if r := h.do("POST", "/key/generate", vtok, map[string]any{}); r.Status != 403 {
		t.Fatalf("viewer write: %d", r.Status)
	}
	// changing the password revokes outstanding sessions
	if r := h.do("POST", "/console_user/set", masterKey, map[string]any{"username": "admin", "password": pw + "-new"}); r.Status != 200 {
		t.Fatalf("change password: %d", r.Status)
	}
	if r := h.do("GET", "/admin/status", tok, nil); r.Status != 401 {
		t.Fatalf("old session after password change: %d", r.Status)
	}
	// disabling and deleting
	dis := true
	h.do("POST", "/console_user/set", masterKey, map[string]any{"username": "viewer1", "disabled": dis})
	if r := h.do("GET", "/key/list", vtok, nil); r.Status != 401 {
		t.Fatalf("disabled user's session: %d", r.Status)
	}
	if r := h.do("POST", "/auth/login", "", map[string]any{"username": "viewer1", "password": pw}); r.Status != 401 {
		t.Fatalf("disabled user login: %d", r.Status)
	}
	// session tokens are not data-plane credentials for budgets beyond their identity, but must not be API keys either
	aud := h.do("GET", "/audit/logs?limit=100", masterKey, nil)
	if !strings.Contains(string(aud.Body), "console.login") || !strings.Contains(string(aud.Body), "user:admin") {
		t.Fatalf("login not audited: %.400s", aud.Body)
	}
	if strings.Contains(string(aud.Body), pw) {
		t.Fatal("password in audit log")
	}
}

func TestConsoleLoginThrottle(t *testing.T) {
	h := newHarness(t, "")
	h.do("POST", "/console_user/set", masterKey, map[string]any{"username": "admin", "password": "correct-horse-battery-staple", "role": "admin"})
	last := 0
	for i := 0; i < 7; i++ {
		last = h.do("POST", "/auth/login", "", map[string]any{"username": "admin", "password": "guess-password-00"}).Status
	}
	if last != 429 {
		t.Fatalf("repeated wrong passwords must be throttled, got %d", last)
	}
	if r := h.do("POST", "/auth/login", "", map[string]any{"username": "admin", "password": "correct-horse-battery-staple"}); r.Status != 429 {
		t.Fatalf("throttle must also hold the correct password during lockout: %d", r.Status)
	}
}
