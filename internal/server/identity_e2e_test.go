package server

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"
)

// ---- helpers ----

func (h *harness) ok(method, path, key string, body any) map[string]any {
	h.t.Helper()
	r := h.do(method, path, key, body)
	if r.Status != 200 {
		h.t.Fatalf("%s %s: %d %s", method, path, r.Status, r.Body)
	}
	m, _ := h.jsonAny(r).(map[string]any)
	return m
}

func (h *harness) want(status int, method, path, key string, body any) resp {
	h.t.Helper()
	r := h.do(method, path, key, body)
	if r.Status != status {
		h.t.Fatalf("%s %s: got %d, want %d: %s", method, path, r.Status, status, r.Body)
	}
	return r
}

// org is the cast used by the authorization tests.
type org struct {
	h *harness
	// keys
	adminA, adminB, member, plain, global, viewer string
}

// newOrg builds two teams with one administrator each, a plain member of team A, and keys for every authority.
//
//	team-a (models: chat-ok, lb; budget 10; rpm 100)   admin: alice   member: bob, root (proxy_admin), dual
//	team-b                                             admin: carol, dual
func newOrg(t *testing.T) *org {
	h := newHarness(t, "")
	o := &org{h: h}
	for _, u := range []string{"alice", "bob", "carol", "dual"} {
		h.ok("POST", "/user/new", masterKey, map[string]any{"user_id": u, "user_email": u + "@example.com"})
	}
	h.ok("POST", "/user/new", masterKey, map[string]any{"user_id": "root", "user_role": "proxy_admin"})
	h.ok("POST", "/team/new", masterKey, map[string]any{
		"team_id": "team-a", "models": []string{"chat-ok", "lb"}, "max_budget": 10, "rpm_limit": 100,
		"members_with_roles": []any{map[string]any{"user_id": "alice", "role": "admin"}},
	})
	h.ok("POST", "/team/new", masterKey, map[string]any{"team_id": "team-b"})
	h.ok("POST", "/team/member_add", masterKey, map[string]any{"team_id": "team-a", "member": []any{
		map[string]any{"user_id": "bob", "role": "user"}, map[string]any{"user_id": "root"}, map[string]any{"user_id": "dual"},
	}})
	h.ok("POST", "/team/member_add", masterKey, map[string]any{"team_id": "team-b", "member": []any{
		map[string]any{"user_id": "carol", "role": "admin"}, map[string]any{"user_id": "dual", "role": "admin"},
	}})
	o.adminA, _ = h.genKey(map[string]any{"user_id": "alice"})
	o.adminB, _ = h.genKey(map[string]any{"user_id": "carol"})
	o.member, _ = h.genKey(map[string]any{"user_id": "bob", "team_id": "team-a"})
	o.plain, _ = h.genKey(map[string]any{})
	o.global, _ = h.genKey(map[string]any{"role": "admin"})
	o.viewer, _ = h.genKey(map[string]any{"role": "viewer"})
	return o
}

// teamKey mints a fresh ordinary key in a team with the master key and returns its hash.
func (o *org) teamKey(team string, extra map[string]any) string {
	f := map[string]any{"team_id": team}
	for k, v := range extra {
		f[k] = v
	}
	_, hash := o.h.genKey(f)
	return hash
}

// ---- authorization matrix ----

// TestIdentityAuthzMatrix calls every route this feature set adds or opens to team administrators as each
// authority: master, global admin key, global viewer key, administrator of the target team, administrator of
// another team, plain member of the target team, ordinary key.
func TestIdentityAuthzMatrix(t *testing.T) {
	o := newOrg(t)
	h := o.h
	h.ok("POST", "/customer/new", masterKey, map[string]any{"user_id": "cust-x"})
	h.ok("POST", "/budget/new", masterKey, map[string]any{"budget_id": "bud-x", "max_budget": 1})
	h.ok("POST", "/access_group/new", masterKey, map[string]any{"access_group": "grp-x", "model_names": []string{"chat-ok"}})

	seq := 0
	uniq := func(p string) string { seq++; return fmt.Sprintf("%s-%d", p, seq) }
	type route struct {
		method, path string
		body         func() any // fresh per call, so a call that succeeds does not change the next one
		read         bool       // a global viewer may call it
		delegated    bool       // the administrator of team-a may call it
	}
	q := func(path string) string { return path }
	routes := []route{
		// global-only
		{"POST", "/access_group/new", func() any { return map[string]any{"access_group": uniq("g"), "model_names": []string{"chat-ok"}} }, false, false},
		{"PUT", "/access_group/grp-x/update", func() any { return map[string]any{"model_names": []string{"chat-ok", "lb"}} }, false, false},
		{"DELETE", "/access_group/nope/delete", nil, false, false},
		{"GET", "/access_group/list", nil, true, false},
		{"GET", "/access_group/grp-x/info", nil, true, false},
		{"POST", "/customer/new", func() any { return map[string]any{"user_id": uniq("c")} }, false, false},
		{"POST", "/end_user/new", func() any { return map[string]any{"user_id": uniq("c")} }, false, false},
		{"POST", "/customer/update", func() any { return map[string]any{"user_id": "cust-x", "alias": "x"} }, false, false},
		{"POST", "/customer/block", func() any { return map[string]any{"user_ids": []string{uniq("blk")}} }, false, false},
		{"POST", "/customer/unblock", func() any { return map[string]any{"user_ids": []string{"cust-x"}} }, false, false},
		{"POST", "/customer/delete", func() any { return map[string]any{"user_ids": []string{"nobody"}} }, false, false},
		{"GET", "/customer/info?end_user_id=cust-x", nil, true, false},
		{"GET", "/end_user/info?end_user_id=cust-x", nil, true, false},
		{"GET", "/customer/list", nil, true, false},
		{"POST", "/budget/new", func() any { return map[string]any{"max_budget": 1} }, false, false},
		{"POST", "/budget/update", func() any { return map[string]any{"budget_id": "bud-x", "max_budget": 2} }, false, false},
		{"POST", "/budget/delete", func() any { return map[string]any{"id": "nope"} }, false, false},
		{"POST", "/budget/info", func() any { return map[string]any{"budgets": []string{"bud-x"}} }, true, false},
		{"GET", "/budget/list", nil, true, false},
		{"GET", "/management/v1/budgets", nil, true, false},
		{"GET", "/get/ui_settings", nil, true, false},
		{"PATCH", "/update/ui_settings", func() any { return map[string]any{"team_admin_editable_team_fields": []string{}} }, false, false},
		// existing global routes a team administrator must still not reach
		{"POST", "/team/new", func() any { return map[string]any{"team_id": uniq("t")} }, false, false},
		{"POST", "/team/delete", func() any { return map[string]any{"team_ids": []string{"nope"}} }, false, false},
		{"POST", "/team/block", func() any { return map[string]any{"team_id": "nope"} }, false, false},
		{"POST", "/team/reset_spend", func() any { return map[string]any{"team_id": "team-a"} }, false, false},
		{"POST", "/key/reset_spend", func() any { return map[string]any{"key": o.teamKey("team-a", nil)} }, false, false},
		{"POST", "/key/bulk_update", func() any {
			return map[string]any{"keys": []any{map[string]any{"key": o.teamKey("team-a", nil), "key_alias": "x"}}}
		}, false, false},
		{"POST", "/user/new", func() any { return map[string]any{"user_id": uniq("u")} }, false, false},
		{"POST", "/user/update", func() any { return map[string]any{"user_id": "bob", "user_alias": "b"} }, false, false},
		{"POST", "/user/delete", func() any { return map[string]any{"user_ids": []string{"nobody"}} }, false, false},
		{"POST", "/model/delete", func() any { return map[string]any{"id": "nope"} }, false, false},
		{"POST", "/config/reload", nil, false, false},
		{"GET", "/audit/logs", nil, true, false},
		// GET /team/list is not in this matrix: every team administrator may call it and gets only its own
		// teams, which TestWhoamiAndTeamAdminScopedReads checks (including the refusal for everyone else).
		{"GET", "/user/list", nil, true, false},
		{"GET", "/user/info?user_id=bob", nil, true, false},
		{"GET", "/global/spend", nil, true, false},
		// delegated to the administrator of team-a
		{"POST", "/team/member_add", func() any {
			return map[string]any{"team_id": "team-a", "member": map[string]any{"user_id": uniq("m"), "role": "user"}}
		}, false, true},
		{"POST", "/team/member_update", func() any { return map[string]any{"team_id": "team-a", "user_id": "bob", "max_budget_in_team": 5} }, false, true},
		{"POST", "/team/member_delete", func() any {
			u := uniq("gone")
			h.ok("POST", "/team/member_add", masterKey, map[string]any{"team_id": "team-a", "member": map[string]any{"user_id": u}})
			return map[string]any{"team_id": "team-a", "user_id": u}
		}, false, true},
		{"POST", "/key/generate", func() any { return map[string]any{"team_id": "team-a", "models": []string{"chat-ok"}} }, false, true},
		{"POST", "/key/update", func() any { return map[string]any{"key": o.teamKey("team-a", nil), "key_alias": "renamed"} }, false, true},
		{"POST", "/key/delete", func() any { return map[string]any{"keys": []string{o.teamKey("team-a", nil)}} }, false, true},
		{"POST", "/key/block", func() any { return map[string]any{"key": o.teamKey("team-a", nil)} }, false, true},
		{"POST", "/key/unblock", func() any { return map[string]any{"key": o.teamKey("team-a", nil)} }, false, true},
		{"POST", "/key/regenerate", func() any { return map[string]any{"key": o.teamKey("team-a", nil)} }, false, true},
		{"GET", q("/team/info?team_id=team-a"), nil, true, true},
		{"GET", q("/key/list?team_id=team-a"), nil, true, true},
		{"GET", q("/spend/logs?team_id=team-a"), nil, true, true},
		{"GET", q("/spend/logs/v2?team_id=team-a"), nil, true, true},
		{"GET", q("/spend/logs/ui?team_id=team-a"), nil, true, true},
		{"GET", q("/spend/summary?team_id=team-a&group_by=key"), nil, true, true},
	}
	actors := []struct {
		name, key string
		allowed   func(r route) bool
	}{
		{"other team's admin", o.adminB, func(route) bool { return false }},
		{"plain member", o.member, func(route) bool { return false }},
		{"ordinary key", o.plain, func(route) bool { return false }},
		{"no key", "", func(route) bool { return false }},
		{"viewer", o.viewer, func(r route) bool { return r.read }},
		{"team admin", o.adminA, func(r route) bool { return r.delegated }},
		{"global admin", o.global, func(route) bool { return true }},
		{"master", masterKey, func(route) bool { return true }},
	}
	for _, rt := range routes {
		for _, ac := range actors {
			var body any
			if rt.body != nil {
				body = rt.body()
			}
			r := h.do(rt.method, rt.path, ac.key, body)
			denied := r.Status == 403 || r.Status == 401
			switch {
			case ac.key == "" && r.Status != 401:
				t.Errorf("%s %s without a key: got %d, want 401", rt.method, rt.path, r.Status)
			case ac.key != "" && !ac.allowed(rt) && r.Status != 403:
				t.Errorf("%s %s as %s: got %d, want 403: %s", rt.method, rt.path, ac.name, r.Status, r.Body)
			case ac.allowed(rt) && denied:
				t.Errorf("%s %s as %s: refused (%d): %s", rt.method, rt.path, ac.name, r.Status, r.Body)
			case ac.allowed(rt) && r.Status >= 500:
				t.Errorf("%s %s as %s: %d %s", rt.method, rt.path, ac.name, r.Status, r.Body)
			}
			if ac.key != "" && !ac.allowed(rt) && !strings.Contains(strings.ToLower(string(r.Body)), "not allowed") {
				t.Errorf("%s %s as %s: refusal does not say 'not allowed': %s", rt.method, rt.path, ac.name, r.Body)
			}
		}
	}
	// POST /team/update is delegated but closed until a global administrator enables fields (tested below).
	for _, key := range []string{o.adminA, o.adminB, o.member, o.plain, o.viewer} {
		h.want(403, "POST", "/team/update", key, map[string]any{"team_id": "team-a", "tpm_limit": 5})
	}
	// every mutation above was audited with its actor
	logs := h.ok("GET", "/audit/logs?limit=1000", masterKey, nil)["data"].([]any)
	seen := map[string]bool{}
	for _, l := range logs {
		seen[l.(map[string]any)["action"].(string)] = true
	}
	for _, action := range []string{"team.member_add", "team.member_update", "team.member_delete", "access_group.new", "access_group.update",
		"customer.new", "customer.update", "customer.block", "customer.unblock", "budget.new", "budget.update", "settings.update",
		"key.generate", "key.update", "key.delete", "key.block", "key.unblock", "key.regenerate"} {
		if !seen[action] {
			t.Errorf("no audit record for %s", action)
		}
	}
}

// ---- privilege escalation ----

func TestTeamAdminCannotEscalate(t *testing.T) {
	o := newOrg(t)
	h := o.h
	deny := func(what, method, path string, body any) {
		t.Helper()
		if r := h.do(method, path, o.adminA, body); r.Status != 403 {
			t.Errorf("%s: got %d, want 403: %s", what, r.Status, r.Body)
		}
	}
	gen := func(what string, body map[string]any) {
		t.Helper()
		deny("generate: "+what, "POST", "/key/generate", body)
	}

	// --- creating keys ---
	gen("in another team", map[string]any{"team_id": "team-b"})
	gen("in a team that does not exist", map[string]any{"team_id": "ghost"})
	gen("admin role", map[string]any{"team_id": "team-a", "role": "admin"})
	gen("viewer role", map[string]any{"team_id": "team-a", "role": "viewer"})
	gen("for a user outside the team", map[string]any{"team_id": "team-a", "user_id": "carol"})
	gen("for a proxy_admin member (would inherit global admin)", map[string]any{"team_id": "team-a", "user_id": "root"})
	gen("for a member who administers another team", map[string]any{"team_id": "team-a", "user_id": "dual"})
	gen("model outside the team's list", map[string]any{"team_id": "team-a", "models": []string{"chat-ok", "claude"}})
	gen("wildcard beyond the team's list", map[string]any{"team_id": "team-a", "models": []string{"*"}})
	gen("budget above the team's", map[string]any{"team_id": "team-a", "max_budget": 10.01})
	gen("rpm above the team's", map[string]any{"team_id": "team-a", "rpm_limit": 101})
	gen("guardrails", map[string]any{"team_id": "team-a", "guardrails": []string{}})
	gen("cn_only", map[string]any{"team_id": "team-a", "cn_only": false})
	gen("unknown field", map[string]any{"team_id": "team-a", "permissions": map[string]any{}})
	if n := len(h.ok("GET", "/key/list?team_id=team-b", masterKey, nil)["keys"].([]any)); n != 0 {
		t.Fatalf("%d keys appeared in team-b", n)
	}

	// what IS allowed: within the team's limits, for itself or a plain member
	for _, body := range []map[string]any{
		{"team_id": "team-a", "models": []string{"chat-ok"}, "max_budget": 10, "rpm_limit": 100, "user_id": "bob"},
		{"models": []string{"all-team-models"}, "user_id": "alice"}, // team_id defaults to the only team
	} {
		r := h.want(200, "POST", "/key/generate", o.adminA, body).JSON(t)
		if r["team_id"] != "team-a" || r["role"] != "user" {
			t.Fatalf("delegated key: %v", r)
		}
	}

	// --- acting on existing keys ---
	foreign := o.teamKey("team-b", nil)
	_, personal := h.genKey(map[string]any{"user_id": "bob"})
	_, adminRole := h.genKey(map[string]any{"team_id": "team-a", "role": "admin"})
	rootKey := o.teamKey("team-a", map[string]any{"user_id": "root"})
	dualKey := o.teamKey("team-a", map[string]any{"user_id": "dual"})
	own := o.teamKey("team-a", map[string]any{"user_id": "bob"})
	for name, hash := range map[string]string{"key of another team": foreign, "personal key": personal, "admin-role key": adminRole,
		"key of a proxy_admin": rootKey, "key of another team's admin": dualKey, "unknown key": strings.Repeat("ab", 32)} {
		deny("update "+name, "POST", "/key/update", map[string]any{"key": hash, "key_alias": "pwned"})
		deny("regenerate "+name, "POST", "/key/regenerate", map[string]any{"key": hash})
		deny("block "+name, "POST", "/key/block", map[string]any{"key": hash})
		deny("unblock "+name, "POST", "/key/unblock", map[string]any{"key": hash})
		deny("delete "+name, "POST", "/key/delete", map[string]any{"keys": []string{hash}})
	}
	deny("delete: one foreign key refuses the batch", "POST", "/key/delete", map[string]any{"keys": []string{own, foreign}})
	deny("delete by alias", "POST", "/key/delete", map[string]any{"key_aliases": []string{"anything"}})
	for _, hash := range []string{foreign, personal, adminRole, rootKey, dualKey, own} {
		info := h.ok("GET", "/key/info?key="+hash, masterKey, nil)["info"].(map[string]any)
		if info["status"] == "deleted" || info["key_alias"] == "pwned" || info["blocked"] == true {
			t.Fatalf("a refused request changed key %s: %v", hash[:8], info)
		}
	}
	deny("update: move to another team", "POST", "/key/update", map[string]any{"key": own, "team_id": "team-b"})
	deny("update: detach from the team", "POST", "/key/update", map[string]any{"key": own, "team_id": ""})
	deny("update: grant admin role", "POST", "/key/update", map[string]any{"key": own, "role": "admin"})
	deny("update: hand to a proxy_admin", "POST", "/key/update", map[string]any{"key": own, "user_id": "root"})
	deny("update: hand to another team's admin", "POST", "/key/update", map[string]any{"key": own, "user_id": "dual"})
	deny("update: models beyond the team", "POST", "/key/update", map[string]any{"key": own, "models": []string{"claude"}})
	deny("update: budget beyond the team", "POST", "/key/update", map[string]any{"key": own, "max_budget": 11})
	deny("update: tpm unknown field", "POST", "/key/update", map[string]any{"key": own, "guardrails": []string{}})
	deny("regenerate: unknown field", "POST", "/key/regenerate", map[string]any{"key": own, "team_id": "team-b"})
	info := h.ok("GET", "/key/info?key="+own, masterKey, nil)["info"].(map[string]any)
	if info["team_id"] != "team-a" || info["role"] != "user" || info["user_id"] != "bob" {
		t.Fatalf("own key changed by refused updates: %v", info)
	}
	h.want(200, "POST", "/key/update", o.adminA, map[string]any{"key": own, "models": []string{"lb"}, "max_budget": 3})
	h.want(200, "POST", "/key/block", o.adminA, map[string]any{"key": own})
	h.want(200, "POST", "/key/unblock", o.adminA, map[string]any{"key": own})
	rot := h.want(200, "POST", "/key/regenerate", o.adminA, map[string]any{"key": own}).JSON(t)
	h.want(200, "POST", "/key/delete", o.adminA, map[string]any{"keys": []string{rot["token"].(string)}})

	// --- members ---
	deny("add a member to another team", "POST", "/team/member_add", map[string]any{"team_id": "team-b", "member": map[string]any{"user_id": "alice", "role": "admin"}})
	deny("update a member of another team", "POST", "/team/member_update", map[string]any{"team_id": "team-b", "user_id": "carol", "role": "user"})
	deny("remove a member of another team", "POST", "/team/member_delete", map[string]any{"team_id": "team-b", "user_id": "carol"})
	deny("member budget above the team's", "POST", "/team/member_add", map[string]any{"team_id": "team-a", "member": map[string]any{"user_id": "bob"}, "max_budget_in_team": 11})
	deny("member budget above the team's (update)", "POST", "/team/member_update", map[string]any{"team_id": "team-a", "user_id": "bob", "max_budget_in_team": 11})
	deny("member routes of a team that does not exist", "POST", "/team/member_add", map[string]any{"team_id": "ghost", "member": map[string]any{"user_id": "bob"}})
	mb := h.ok("GET", "/team/info?team_id=team-b", masterKey, nil)["team_info"].(map[string]any)["members_with_roles"].([]any)
	if len(mb) != 2 {
		t.Fatalf("team-b membership changed: %v", mb)
	}

	// --- reads stay inside the team ---
	deny("info of another team", "GET", "/team/info?team_id=team-b", nil)
	deny("keys of another team", "GET", "/key/list?team_id=team-b", nil)
	deny("spend logs of another team", "GET", "/spend/logs?team_id=team-b", nil)
	deny("spend summary of another team", "GET", "/spend/summary?team_id=team-b", nil)
	kb, _ := h.genKey(map[string]any{"team_id": "team-b"})
	ka, _ := h.genKey(map[string]any{"team_id": "team-a"})
	h.want(200, "POST", "/v1/chat/completions", kb, chatBody("chat-ok", "secret of team b"))
	h.want(200, "POST", "/v1/chat/completions", ka, chatBody("chat-ok", "team a"))
	eventually(t, "both requests logged", func() bool {
		return len(h.jsonAny(h.do("GET", "/spend/logs", masterKey, nil)).([]any)) >= 2
	})
	for _, path := range []string{"/spend/logs", "/spend/logs?team_id=team-a&team_id=team-b", "/spend/logs?user_id=&api_key=" + h.app.suite.HashKey(kb)} {
		rows := h.jsonAny(h.want(200, "GET", path, o.adminA, nil)).([]any)
		for _, row := range rows {
			if row.(map[string]any)["team_id"] != "team-a" {
				t.Fatalf("GET %s leaked a row of another team: %v", path, row)
			}
		}
	}
	rows := h.ok("GET", "/spend/summary?group_by=team", o.adminA, nil)["data"].([]any)
	if len(rows) != 1 || rows[0].(map[string]any)["group"] != "team-a" {
		t.Fatalf("summary leaked other teams: %v", rows)
	}
	for _, k := range h.ok("GET", "/key/list?limit=1000", o.adminA, nil)["keys"].([]any) {
		if k.(map[string]any)["team_id"] != "team-a" {
			t.Fatalf("key list leaked a key of another team: %v", k)
		}
	}
	// an administrator of two teams must say which one
	dualAdmin, _ := h.genKey(map[string]any{"user_id": "dual"})
	h.ok("POST", "/team/member_update", masterKey, map[string]any{"team_id": "team-a", "user_id": "dual", "role": "admin"})
	h.want(400, "GET", "/spend/logs", dualAdmin, nil)
	h.want(200, "GET", "/spend/logs?team_id=team-b", dualAdmin, nil)
	h.want(403, "POST", "/key/generate", dualAdmin, map[string]any{})

	// --- rights follow the membership immediately ---
	h.ok("POST", "/team/member_update", masterKey, map[string]any{"team_id": "team-a", "user_id": "alice", "role": "user"})
	deny("after demotion", "GET", "/team/info?team_id=team-a", nil)
	deny("after demotion", "POST", "/key/generate", map[string]any{"team_id": "team-a"})
	h.ok("POST", "/team/member_update", masterKey, map[string]any{"team_id": "team-a", "user_id": "alice", "role": "admin"})
	h.want(200, "GET", "/team/info?team_id=team-a", o.adminA, nil)
	h.ok("POST", "/team/delete", masterKey, map[string]any{"team_ids": []string{"team-a"}})
	deny("after the team was deleted", "POST", "/key/generate", map[string]any{"team_id": "team-a"})
	h.ok("POST", "/team/new", masterKey, map[string]any{"team_id": "team-a"}) // a new team with the old id has no admins
	deny("after the team id was reused", "POST", "/key/generate", map[string]any{"team_id": "team-a"})
}

// A blocked user's or expired key's team-admin rights are gone with the authentication itself.
func TestTeamAdminNeedsValidKey(t *testing.T) {
	o := newOrg(t)
	h := o.h
	h.ok("POST", "/user/update", masterKey, map[string]any{"user_id": "alice", "blocked": true})
	time.Sleep(80 * time.Millisecond) // auth_cache_ttl is 50ms in the harness
	if r := h.do("GET", "/team/info?team_id=team-a", o.adminA, nil); r.Status != 403 && r.Status != 401 {
		t.Fatalf("blocked user still administers: %d %s", r.Status, r.Body)
	}
}

// ---- delegated team settings ----

func TestTeamAdminEditableTeamFields(t *testing.T) {
	o := newOrg(t)
	h := o.h
	info := func(key string) map[string]any {
		return h.ok("GET", "/team/info?team_id=team-a", key, nil)["team_info"].(map[string]any)
	}
	access := func(key string) map[string]any { return info(key)["caller_edit_access"].(map[string]any) }
	if a := access(masterKey); a["kind"] != "unrestricted" {
		t.Fatalf("master: %v", a)
	}
	if a := access(o.adminA); a["kind"] != "team_admin_disabled" || len(a["editable_fields"].([]any)) != 0 {
		t.Fatalf("default: %v", a)
	}
	r := h.want(403, "POST", "/team/update", o.adminA, map[string]any{"team_id": "team-a", "tpm_limit": 5000})
	if !strings.Contains(string(r.Body), "cannot edit team settings") {
		t.Fatalf("disabled message: %s", r.Body)
	}
	// the setting itself is validated
	h.want(400, "PATCH", "/update/ui_settings", masterKey, map[string]any{"team_admin_editable_team_fields": []string{"models"}})
	h.want(400, "PATCH", "/update/ui_settings", masterKey, map[string]any{"team_admin_editable_team_fields": []string{"blocked"}})
	h.want(400, "PATCH", "/update/ui_settings", masterKey, map[string]any{"team_admin_editable_team_fields": []string{"raise_max_budget"}})
	h.want(400, "PATCH", "/update/ui_settings", masterKey, map[string]any{"master_key": "x"})

	h.ok("PATCH", "/update/ui_settings", masterKey, map[string]any{"team_admin_editable_team_fields": []string{"tpm_limit", "max_budget"}})
	got := h.ok("GET", "/get/ui_settings", masterKey, nil)["values"].(map[string]any)["team_admin_editable_team_fields"].([]any)
	if len(got) != 2 {
		t.Fatalf("ui settings: %v", got)
	}
	if a := access(o.adminA); a["kind"] != "team_admin" || fmt.Sprint(a["editable_fields"]) != "[max_budget tpm_limit]" || a["may_raise_max_budget"] != false {
		t.Fatalf("enabled: %v", a)
	}
	before := info(masterKey)
	// unchanged values resent with the form are not edits
	h.want(200, "POST", "/team/update", o.adminA, map[string]any{"team_id": "team-a", "models": []string{"chat-ok", "lb"}, "rpm_limit": 100, "tpm_limit": 5000, "max_budget": 4})
	after := info(masterKey)
	if after["tpm_limit"].(float64) != 5000 || after["max_budget"].(float64) != 4 || fmt.Sprint(after["models"]) != fmt.Sprint(before["models"]) || after["rpm_limit"] != before["rpm_limit"] {
		t.Fatalf("after delegated update: %v", after)
	}
	for field, value := range map[string]any{"rpm_limit": 10, "team_alias": "x", "models": []string{"claude"}, "budget_duration": "1d",
		"metadata": map[string]any{"a": 1}, "blocked": true, "cn_only": false, "members_with_roles": []any{}} {
		r := h.want(403, "POST", "/team/update", o.adminA, map[string]any{"team_id": "team-a", "tpm_limit": 1, field: value})
		if !strings.Contains(string(r.Body), "'"+field+"'") {
			t.Fatalf("refusal for %s does not name it: %s", field, r.Body)
		}
	}
	if r := h.want(403, "POST", "/team/update", o.adminA, map[string]any{"team_id": "team-a", "max_budget": 20}); !strings.Contains(string(r.Body), "Only a proxy admin can raise") {
		t.Fatalf("raise: %s", r.Body)
	}
	if r := h.want(403, "POST", "/team/update", o.adminA, map[string]any{"team_id": "team-a", "max_budget": nil}); !strings.Contains(string(r.Body), "Only a proxy admin can remove") {
		t.Fatalf("remove: %s", r.Body)
	}
	h.want(403, "POST", "/team/update", o.adminA, map[string]any{"team_id": "team-b", "tpm_limit": 1})
	h.want(403, "POST", "/team/update", o.adminB, map[string]any{"team_id": "team-a", "tpm_limit": 1})
	if now := info(masterKey); now["tpm_limit"].(float64) != 5000 || now["max_budget"].(float64) != 4 || now["blocked"] != false {
		t.Fatalf("a refused update changed the team: %v", now)
	}
	h.ok("PATCH", "/update/ui_settings", masterKey, map[string]any{"team_admin_editable_team_fields": []string{"max_budget", "raise_max_budget"}})
	if a := access(o.adminA); a["may_raise_max_budget"] != true || fmt.Sprint(a["editable_fields"]) != "[max_budget]" {
		t.Fatalf("raise enabled: %v", a)
	}
	h.want(200, "POST", "/team/update", o.adminA, map[string]any{"team_id": "team-a", "max_budget": 20})
	h.want(403, "POST", "/team/update", o.adminA, map[string]any{"team_id": "team-a", "max_budget": nil})
}

// ---- membership lifecycle ----

func TestTeamMembersLifecycle(t *testing.T) {
	h := newHarness(t, "")
	h.ok("POST", "/user/new", masterKey, map[string]any{"user_id": "u1", "user_email": "U1@example.com"})
	h.ok("POST", "/team/new", masterKey, map[string]any{"team_id": "t1"})
	teamInfo := func() (map[string]any, map[string]map[string]any, map[string]map[string]any) {
		body := h.ok("GET", "/team/info?team_id=t1", masterKey, nil)
		roles, ms := map[string]map[string]any{}, map[string]map[string]any{}
		for _, m := range body["team_info"].(map[string]any)["members_with_roles"].([]any) {
			roles[m.(map[string]any)["user_id"].(string)] = m.(map[string]any)
		}
		for _, m := range body["team_memberships"].([]any) {
			ms[m.(map[string]any)["user_id"].(string)] = m.(map[string]any)
		}
		return body, roles, ms
	}
	if body, roles, _ := teamInfo(); len(roles) != 0 || body["team_id"] != "t1" {
		t.Fatalf("new team: %v", body)
	}
	// single object, by e-mail (case-insensitive), unknown user created, list form
	h.ok("POST", "/team/member_add", masterKey, map[string]any{"team_id": "t1", "member": map[string]any{"user_email": "u1@EXAMPLE.com", "role": "admin"}, "max_budget_in_team": 7})
	h.ok("POST", "/team/member_add", masterKey, map[string]any{"team_id": "t1", "member": []any{
		map[string]any{"user_id": "u2"}, map[string]any{"user_email": "new@example.com", "role": "user"},
	}})
	_, roles, ms := teamInfo()
	if len(roles) != 3 || roles["u1"]["role"] != "admin" || roles["u1"]["user_email"] != "U1@example.com" || roles["u2"]["role"] != "user" {
		t.Fatalf("members_with_roles: %v", roles)
	}
	if ms["u1"]["litellm_budget_table"].(map[string]any)["max_budget"].(float64) != 7 || ms["u2"]["litellm_budget_table"].(map[string]any)["max_budget"] != nil {
		t.Fatalf("team_memberships: %v", ms)
	}
	if h.do("GET", "/user/info?user_id=u2", masterKey, nil).Status != 200 {
		t.Fatal("member_add did not create the unknown user")
	}
	// re-adding keeps the budget unless one is given
	h.ok("POST", "/team/member_add", masterKey, map[string]any{"team_id": "t1", "member": map[string]any{"user_id": "u1", "role": "user"}})
	if _, roles, ms = teamInfo(); roles["u1"]["role"] != "user" || ms["u1"]["max_budget_in_team"].(float64) != 7 || len(roles) != 3 {
		t.Fatalf("re-add: %v %v", roles, ms)
	}
	// update: role, budget, window (reset time set at once); null removes the budget
	upd := h.ok("POST", "/team/member_update", masterKey, map[string]any{"team_id": "t1", "user_id": "u1", "role": "admin", "max_budget_in_team": 4242.0, "budget_duration": "30d"})
	if upd["role"] != "admin" || upd["max_budget_in_team"].(float64) != 4242 {
		t.Fatalf("member_update: %v", upd)
	}
	_, roles, ms = teamInfo()
	bt := ms["u1"]["litellm_budget_table"].(map[string]any)
	if roles["u1"]["role"] != "admin" || bt["max_budget"].(float64) != 4242 || bt["budget_reset_at"] == nil || bt["budget_duration"] != "30d" {
		t.Fatalf("after update: %v %v", roles, ms)
	}
	h.ok("POST", "/team/member_update", masterKey, map[string]any{"team_id": "t1", "user_id": "u1", "max_budget_in_team": nil})
	if _, _, ms = teamInfo(); ms["u1"]["max_budget_in_team"] != nil {
		t.Fatalf("budget not removed: %v", ms["u1"])
	}
	ui := h.ok("GET", "/user/info?user_id=u1", masterKey, nil)
	if fmt.Sprint(ui["teams"]) != "[t1]" {
		t.Fatalf("user/info teams: %v", ui["teams"])
	}
	// validation
	for _, bad := range []map[string]any{
		{"team_id": "t1"},
		{"team_id": "t1", "member": map[string]any{"role": "user"}},
		{"team_id": "t1", "member": map[string]any{"user_id": "u9", "role": "owner"}},
		{"team_id": "t1", "member": map[string]any{"user_id": "bad id!"}},
		{"team_id": "t1", "member": []any{}},
		{"team_id": "t1", "member": map[string]any{"user_id": "u9"}, "max_budget_in_team": -1},
		{"member": map[string]any{"user_id": "u9"}},
	} {
		h.want(400, "POST", "/team/member_add", masterKey, bad)
	}
	h.want(404, "POST", "/team/member_add", masterKey, map[string]any{"team_id": "ghost", "member": map[string]any{"user_id": "u1"}})
	h.want(404, "POST", "/team/member_update", masterKey, map[string]any{"team_id": "t1", "user_id": "stranger"})
	h.want(404, "POST", "/team/member_delete", masterKey, map[string]any{"team_id": "t1", "user_id": "u9"})
	h.want(400, "POST", "/team/member_update", masterKey, map[string]any{"team_id": "t1", "user_id": "u1", "role": "root"})

	// removing a member deletes that member's keys in the team (and only those); the keys leave tombstones
	inTeam, hTeam := h.genKey(map[string]any{"team_id": "t1", "user_id": "u2"})
	personal, _ := h.genKey(map[string]any{"user_id": "u2"})
	peer, _ := h.genKey(map[string]any{"team_id": "t1", "user_id": "u1"})
	for _, k := range []string{inTeam, personal, peer} {
		h.want(200, "POST", "/v1/chat/completions", k, chatBody("chat-ok", "x"))
	}
	del := h.ok("POST", "/team/member_delete", masterKey, map[string]any{"team_id": "t1", "user_id": "u2"})
	if del["deleted_keys"].(float64) != 1 {
		t.Fatalf("member_delete: %v", del)
	}
	if _, roles, _ = teamInfo(); roles["u2"] != nil || len(roles) != 2 {
		t.Fatalf("member still listed: %v", roles)
	}
	h.want(401, "POST", "/v1/chat/completions", inTeam, chatBody("chat-ok", "x"))
	h.want(200, "POST", "/v1/chat/completions", personal, chatBody("chat-ok", "x"))
	h.want(200, "POST", "/v1/chat/completions", peer, chatBody("chat-ok", "x"))
	gone := h.ok("GET", "/key/info?key="+hTeam, masterKey, nil)["info"].(map[string]any)
	if gone["status"] != "deleted" || gone["team_id"] != "t1" || gone["user_id"] != "u2" {
		t.Fatalf("tombstone: %v", gone)
	}

	// deleting the team removes its memberships; deleting a user removes theirs
	h.ok("POST", "/team/new", masterKey, map[string]any{"team_id": "t2", "members_with_roles": []any{map[string]any{"user_id": "u1", "role": "admin"}}})
	h.ok("POST", "/team/delete", masterKey, map[string]any{"team_ids": []string{"t1"}})
	h.want(404, "GET", "/team/info?team_id=t1", masterKey, nil)
	if ui = h.ok("GET", "/user/info?user_id=u1", masterKey, nil); fmt.Sprint(ui["teams"]) != "[t2]" {
		t.Fatalf("teams after team delete: %v", ui["teams"])
	}
	h.want(200, "POST", "/user/delete", masterKey, map[string]any{"user_ids": []string{"u1"}})
	if ms := h.ok("GET", "/team/info?team_id=t2", masterKey, nil)["team_memberships"].([]any); len(ms) != 0 {
		t.Fatalf("membership survived its user: %v", ms)
	}
	// a large team in one call
	big := make([]any, 300)
	for i := range big {
		big[i] = map[string]any{"user_id": fmt.Sprintf("bulk-%03d", i), "role": "user"}
	}
	h.ok("POST", "/team/member_add", masterKey, map[string]any{"team_id": "t2", "member": big})
	if n := len(h.ok("GET", "/team/info?team_id=t2", masterKey, nil)["team_info"].(map[string]any)["members_with_roles"].([]any)); n != 300 {
		t.Fatalf("bulk add: %d members", n)
	}
}

// ---- per-member budget ----

func TestTeamMemberBudget(t *testing.T) {
	h := newHarness(t, "")
	h.ok("POST", "/team/new", masterKey, map[string]any{"team_id": "t1", "max_budget": 100})
	h.ok("POST", "/team/member_add", masterKey, map[string]any{"team_id": "t1", "member": map[string]any{"user_id": "tight"}, "max_budget_in_team": 0.0001})
	h.ok("POST", "/team/member_add", masterKey, map[string]any{"team_id": "t1", "member": map[string]any{"user_id": "roomy"}, "max_budget_in_team": 100})
	tight, _ := h.genKey(map[string]any{"team_id": "t1", "user_id": "tight"})
	tight2, _ := h.genKey(map[string]any{"team_id": "t1", "user_id": "tight"})
	roomy, _ := h.genKey(map[string]any{"team_id": "t1", "user_id": "roomy"})
	personal, _ := h.genKey(map[string]any{"user_id": "tight"})
	stranger, _ := h.genKey(map[string]any{"team_id": "t1", "user_id": "not-a-member"})
	chat := func(key string) resp { return h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "x")) }

	if r := chat(tight); r.Status != 200 {
		t.Fatalf("first call: %d %s", r.Status, r.Body)
	}
	for _, k := range []string{tight, tight2} { // the member's budget spans all of the member's keys in the team
		if r := chat(k); r.Status != 422 || errCode(t, r) != "budget_exceeded" {
			t.Fatalf("member over budget: %d %s", r.Status, r.Body)
		}
	}
	// a blocked member does not block peers, its own keys outside the team, or non-members
	for name, k := range map[string]string{"peer": roomy, "personal key": personal, "non-member key": stranger} {
		if r := chat(k); r.Status != 200 {
			t.Fatalf("%s blocked by another member's budget: %d %s", name, r.Status, r.Body)
		}
	}
	spendOf := func(user string) (float64, map[string]any) {
		for _, m := range h.ok("GET", "/team/info?team_id=t1", masterKey, nil)["team_memberships"].([]any) {
			if m.(map[string]any)["user_id"] == user {
				return m.(map[string]any)["spend"].(float64), m.(map[string]any)
			}
		}
		return -1, nil
	}
	var tightSpend float64
	eventually(t, "member spend persisted", func() bool {
		tightSpend, _ = spendOf("tight")
		r, _ := spendOf("roomy")
		return tightSpend > 0 && r > 0
	})
	// exactly one request of "tight" in the team was served: its member spend equals that request's cost
	logs := h.jsonAny(h.do("GET", "/spend/logs?user_id=tight&team_id=t1&status=success", masterKey, nil)).([]any)
	if len(logs) != 1 || logs[0].(map[string]any)["cost"].(float64) != tightSpend {
		t.Fatalf("member spend %v does not match its single served request: %v", tightSpend, logs)
	}
	// raising the member budget lifts the block; a window resets it
	h.ok("POST", "/team/member_update", masterKey, map[string]any{"team_id": "t1", "user_id": "tight", "max_budget_in_team": 50})
	eventually(t, "raised member budget applies", func() bool { return chat(tight).Status == 200 })
	h.ok("POST", "/team/member_update", masterKey, map[string]any{"team_id": "t1", "user_id": "tight", "max_budget_in_team": 0.0001, "budget_duration": "1s"})
	_, m := spendOf("tight")
	first := m["litellm_budget_table"].(map[string]any)["budget_reset_at"]
	if first == nil {
		t.Fatal("member_update with a duration must schedule the reset at once")
	}
	eventually(t, "member blocked again", func() bool { return chat(tight).Status == 422 })
	eventually(t, "member budget window resets", func() bool { return chat(tight).Status == 200 })
	eventually(t, "idle member's reset time advances on read", func() bool {
		_, m := spendOf("tight")
		return m["litellm_budget_table"].(map[string]any)["budget_reset_at"] != first
	})
	// removing the membership removes the limit for keys that still exist (member_delete revokes them; this is a re-add)
	h.ok("POST", "/team/member_delete", masterKey, map[string]any{"team_id": "t1", "user_id": "tight"})
	h.want(401, "POST", "/v1/chat/completions", tight, chatBody("chat-ok", "x"))
}

// ---- model access groups ----

func TestModelAccessGroups(t *testing.T) {
	h := newHarness(t, "")
	newModel := func(name, upstream string, groups ...string) {
		h.ok("POST", "/model/new", masterKey, map[string]any{
			"model_name": name, "litellm_params": map[string]any{"model": upstream, "api_base": h.up.URL + "/v1", "api_key": "good-key"},
			"model_info": map[string]any{"access_groups": groups},
		})
	}
	newModel("east-chat", "custom/mock-chat", "east")
	newModel("openai/gpt-9*", "openai/gpt-9*", "east")
	newModel("west-chat", "custom/mock-chat", "west")
	newModel("nogroup-chat", "custom/mock-chat")
	// a runtime group over config-file models
	created := h.ok("POST", "/access_group/new", masterKey, map[string]any{"access_group": "legacy", "model_names": []string{"chat-ok", "lb"}})
	if created["access_group"] != "legacy" || created["models_updated"].(float64) != 3 {
		t.Fatalf("access_group/new: %v", created)
	}
	h.want(409, "POST", "/access_group/new", masterKey, map[string]any{"access_group": "legacy", "model_names": []string{"chat-ok"}})
	h.want(409, "POST", "/access_group/new", masterKey, map[string]any{"access_group": "east", "model_names": []string{"chat-ok"}})
	h.want(409, "POST", "/access_group/new", masterKey, map[string]any{"access_group": "chat-ok", "model_names": []string{"lb"}}) // would shadow a model
	h.want(400, "POST", "/access_group/new", masterKey, map[string]any{"access_group": "all", "model_names": []string{"lb"}})
	h.want(400, "POST", "/access_group/new", masterKey, map[string]any{"access_group": "g2", "model_names": []string{"no-such-model"}})
	h.want(400, "POST", "/access_group/new", masterKey, map[string]any{"access_group": "g2", "model_names": []string{}})
	h.want(404, "GET", "/access_group/nope/info", masterKey, nil)
	info := h.ok("GET", "/access_group/east/info", masterKey, nil)
	if fmt.Sprint(info["model_names"]) != "[east-chat openai/gpt-9*]" || info["deployment_count"].(float64) != 2 {
		t.Fatalf("east info: %v", info)
	}
	if info = h.ok("GET", "/access_group/legacy/info", masterKey, nil); fmt.Sprint(info["model_names"]) != "[chat-ok lb]" || info["deployment_count"].(float64) != 3 {
		t.Fatalf("legacy info: %v", info)
	}

	chat := func(key, model string) resp { return h.do("POST", "/v1/chat/completions", key, chatBody(model, "x")) }
	models := func(key string) string {
		var ids []string
		for _, m := range h.ok("GET", "/v1/models", key, nil)["data"].([]any) {
			ids = append(ids, m.(map[string]any)["id"].(string))
		}
		return strings.Join(ids, ",")
	}
	eastKey, _ := h.genKey(map[string]any{"models": []string{"east"}})
	for _, m := range []string{"east-chat", "openai/gpt-9-turbo", "gpt-9-turbo"} { // the bare name reaches the provider wildcard
		if r := chat(eastKey, m); r.Status != 200 {
			t.Fatalf("group member %s: %d %s", m, r.Status, r.Body)
		}
	}
	for _, m := range []string{"west-chat", "nogroup-chat", "chat-ok", "no-such-model", "gpt-8"} {
		r := chat(eastKey, m)
		if r.Status != 403 || r.JSON(t)["error"].(map[string]any)["type"] != "key_model_access_denied" {
			t.Fatalf("outside the group %s: %d %s", m, r.Status, r.Body)
		}
	}
	if got := models(eastKey); got != "east-chat,openai/gpt-9*" {
		t.Fatalf("/v1/models for the east key: %s", got)
	}
	mixed, _ := h.genKey(map[string]any{"models": []string{"legacy", "west-chat"}})
	if got := models(mixed); got != "chat-ok,lb,west-chat" {
		t.Fatalf("/v1/models for the mixed key: %s", got)
	}
	// team scoped to a group; the key's own list is empty
	h.ok("POST", "/team/new", masterKey, map[string]any{"team_id": "t-west", "models": []string{"west"}})
	teamKey, _ := h.genKey(map[string]any{"team_id": "t-west"})
	h.want(200, "POST", "/v1/chat/completions", teamKey, chatBody("west-chat", "x"))
	if r := chat(teamKey, "east-chat"); r.Status != 403 || r.JSON(t)["error"].(map[string]any)["type"] != "team_model_access_denied" {
		t.Fatalf("team outside its group: %d %s", r.Status, r.Body)
	}
	if r := chat(teamKey, "unknown-xyz"); r.Status != 403 || r.JSON(t)["error"].(map[string]any)["type"] != "team_model_access_denied" {
		t.Fatalf("team, unknown model: %d %s", r.Status, r.Body)
	}
	if got := models(teamKey); got != "west-chat" {
		t.Fatalf("/v1/models for the team key: %s", got)
	}
	// key AND team lists both apply: the key's group cannot widen the team's
	both, _ := h.genKey(map[string]any{"team_id": "t-west", "models": []string{"east", "west"}})
	if chat(both, "east-chat").Status != 403 || chat(both, "west-chat").Status != 200 {
		t.Fatal("a key's access group widened its team's model list")
	}
	// a group name is not a model, and an unknown group grants nothing
	ghost, _ := h.genKey(map[string]any{"models": []string{"no-such-group"}})
	if chat(ghost, "chat-ok").Status != 403 || chat(eastKey, "east").Status != 400 || models(ghost) != "" {
		t.Fatal("unknown group or group name used as a model was accepted")
	}

	// changes take effect: retagging a deployment, updating and deleting a runtime group
	h.ok("PUT", "/access_group/legacy/update", masterKey, map[string]any{"model_names": []string{"lb"}})
	legacyKey, _ := h.genKey(map[string]any{"models": []string{"legacy"}})
	if chat(legacyKey, "chat-ok").Status != 403 || chat(legacyKey, "lb").Status != 200 {
		t.Fatal("access group update not applied")
	}
	h.want(400, "PUT", "/access_group/east/update", masterKey, map[string]any{"model_names": []string{"lb"}}) // tag-only group
	h.ok("DELETE", "/access_group/legacy/delete", masterKey, nil)
	h.want(404, "DELETE", "/access_group/legacy/delete", masterKey, nil)
	if r := chat(legacyKey, "lb"); r.Status != 403 {
		t.Fatalf("deleted group still grants: %d", r.Status)
	}
	var westID string
	for _, m := range h.ok("GET", "/model/info", masterKey, nil)["data"].([]any) {
		if m.(map[string]any)["model_name"] == "west-chat" {
			westID = m.(map[string]any)["model_info"].(map[string]any)["id"].(string)
		}
	}
	h.ok("POST", "/model/delete", masterKey, map[string]any{"id": westID})
	h.want(404, "GET", "/access_group/west/info", masterKey, nil)
	if r := chat(teamKey, "west-chat"); r.Status != 403 {
		t.Fatalf("a deleted deployment still grants through its group: %d %s", r.Status, r.Body)
	}
}

// ---- customers ----

func TestCustomers(t *testing.T) {
	h := newHarness(t, "")
	key, _ := h.genKey(map[string]any{})
	chat := func(k, model, user string) resp {
		return h.do("POST", "/v1/chat/completions", k, chatBody(model, "x", "user", user))
	}
	c := h.ok("POST", "/customer/new", masterKey, map[string]any{"user_id": "cust 1/甲", "max_budget": 0.0001, "alias": "甲方"})
	if c["user_id"] != "cust 1/甲" || c["blocked"] != false || c["max_budget"].(float64) != 0.0001 {
		t.Fatalf("customer/new: %v", c)
	}
	h.want(409, "POST", "/customer/new", masterKey, map[string]any{"user_id": "cust 1/甲"})
	for _, bad := range []map[string]any{
		{}, {"user_id": ""}, {"user_id": strings.Repeat("x", 129)}, {"user_id": "c", "max_budget": -1},
		{"user_id": "c", "max_budget": 1, "budget_id": "b"}, {"user_id": "c", "budget_id": "no-such-budget"},
		{"user_id": "c", "allowed_model_region": "eu"}, {"user_id": "c", "budget_duration": "soon"}, {"user_id": "c", "spend": 5},
	} {
		h.want(400, "POST", "/customer/new", masterKey, bad)
	}
	infoPath := func(id string) string { return "/customer/info?end_user_id=" + url.QueryEscape(id) }
	h.want(404, "GET", infoPath("nobody"), masterKey, nil)
	h.want(400, "GET", "/customer/info", masterKey, nil)

	// budget: first call served, then refused; other customers and anonymous calls are unaffected
	if r := chat(key, "chat-ok", "cust 1/甲"); r.Status != 200 {
		t.Fatalf("first call: %d %s", r.Status, r.Body)
	}
	if r := chat(key, "chat-ok", "cust 1/甲"); r.Status != 422 || errCode(t, r) != "budget_exceeded" {
		t.Fatalf("customer over budget: %d %s", r.Status, r.Body)
	}
	other, _ := h.genKey(map[string]any{})
	if r := chat(other, "chat-ok", "cust 1/甲"); r.Status != 422 { // the budget follows the customer, not the key
		t.Fatalf("customer over budget through another key: %d %s", r.Status, r.Body)
	}
	for _, user := range []string{"someone-else", ""} {
		if r := chat(key, "chat-ok", user); r.Status != 200 {
			t.Fatalf("user %q blocked by another customer's budget: %d %s", user, r.Status, r.Body)
		}
	}
	var spend float64
	eventually(t, "customer spend persisted", func() bool {
		spend = h.ok("GET", infoPath("cust 1/甲"), masterKey, nil)["spend"].(float64)
		return spend > 0
	})
	logs := h.jsonAny(h.do("GET", "/spend/logs?status=success", masterKey, nil)).([]any)
	var logged float64
	for _, l := range logs {
		if l.(map[string]any)["end_user"] == "cust 1/甲" {
			logged += l.(map[string]any)["cost"].(float64)
		}
	}
	if logged != spend {
		t.Fatalf("customer spend %v != logged cost %v", spend, logged)
	}
	h.ok("POST", "/customer/update", masterKey, map[string]any{"user_id": "cust 1/甲", "max_budget": 100})
	eventually(t, "raised customer budget applies", func() bool { return chat(key, "chat-ok", "cust 1/甲").Status == 200 })
	h.want(404, "POST", "/customer/update", masterKey, map[string]any{"user_id": "nobody", "alias": "x"})

	// block flag: refused for every key including the master key; unblock restores
	h.ok("POST", "/customer/block", masterKey, map[string]any{"user_ids": []string{"cust 1/甲", "preemptive"}})
	for _, k := range []string{key, masterKey} {
		for _, u := range []string{"cust 1/甲", "preemptive"} {
			if r := chat(k, "chat-ok", u); r.Status != 403 {
				t.Fatalf("blocked customer %s served: %d %s", u, r.Status, r.Body)
			}
		}
	}
	if r := h.do("POST", "/v1/embeddings", key, map[string]any{"model": "embed", "input": "x", "user": "preemptive"}); r.Status != 403 {
		t.Fatalf("blocked customer served on /embeddings: %d %s", r.Status, r.Body)
	}
	h.ok("POST", "/customer/unblock", masterKey, map[string]any{"user_ids": []string{"cust 1/甲"}})
	eventually(t, "unblocked", func() bool { return chat(key, "chat-ok", "cust 1/甲").Status == 200 })

	// region restriction
	h.ok("POST", "/customer/new", masterKey, map[string]any{"user_id": "domestic", "allowed_model_region": "cn"})
	if r := chat(key, "overseas", "domestic"); r.Status == 200 {
		t.Fatalf("region-restricted customer reached an overseas deployment: %s", r.Body)
	}
	if r := chat(key, "overseas", "someone-else"); r.Status != 200 {
		t.Fatalf("unrestricted customer: %d %s", r.Status, r.Body)
	}

	// a linked reusable budget supplies the limit
	h.ok("POST", "/budget/new", masterKey, map[string]any{"budget_id": "tiny", "max_budget": 0.0001, "budget_duration": "1d"})
	linked := h.ok("POST", "/end_user/new", masterKey, map[string]any{"user_id": "linked", "budget_id": "tiny"})
	if linked["budget_id"] != "tiny" || linked["budget_reset_at"] == nil || linked["litellm_budget_table"].(map[string]any)["max_budget"].(float64) != 0.0001 {
		t.Fatalf("linked customer: %v", linked)
	}
	if chat(key, "chat-ok", "linked").Status != 200 || chat(key, "chat-ok", "linked").Status != 422 {
		t.Fatal("linked budget not enforced")
	}
	h.ok("POST", "/budget/update", masterKey, map[string]any{"budget_id": "tiny", "max_budget": 50})
	eventually(t, "budget update reaches linked customers", func() bool { return chat(key, "chat-ok", "linked").Status == 200 })

	// Four declared customers plus "someone-else", created automatically when its first paid request was recorded.
	eventually(t, "auto-created customer", func() bool {
		return h.do("GET", "/customer/info?end_user_id=someone-else", masterKey, nil).Status == 200
	})
	list := h.jsonAny(h.want(200, "GET", "/customer/list", masterKey, nil)).([]any)
	if len(list) != 5 {
		t.Fatalf("customer/list: %d entries", len(list))
	}
	del := h.ok("POST", "/customer/delete", masterKey, map[string]any{"user_ids": []string{"linked", "nobody"}})
	if del["deleted_customers"].(float64) != 1 {
		t.Fatalf("customer/delete: %v", del)
	}
	h.want(404, "GET", "/end_user/info?end_user_id=linked", masterKey, nil)
	eventually(t, "a deleted customer is no longer limited", func() bool { return chat(key, "chat-ok", "linked").Status == 200 })
}

// ---- reusable budgets ----

func TestBudgetObjects(t *testing.T) {
	h := newHarness(t, "")
	b := h.ok("POST", "/budget/new", masterKey, map[string]any{"max_budget": 12.5, "soft_budget": 10.0, "budget_duration": "30d"})
	bid := b["budget_id"].(string)
	rows := h.jsonAny(h.want(200, "POST", "/budget/info", masterKey, map[string]any{"budgets": []string{bid, "nope"}})).([]any)
	row := rows[0].(map[string]any)
	if len(rows) != 1 || row["max_budget"].(float64) != 12.5 || row["soft_budget"].(float64) != 10 || row["budget_reset_at"] == "" || row["budget_reset_at"] == nil {
		t.Fatalf("budget/info: %v", rows)
	}
	for _, name := range []string{"gpt4o", "glm-5.2"} {
		h.ok("POST", "/budget/update", masterKey, map[string]any{"budget_id": bid, "model_max_budget": map[string]any{name: map[string]any{"budget_limit": 5.0, "time_period": "1d", "rpm_limit": nil}}})
		row = h.jsonAny(h.do("POST", "/budget/info", masterKey, map[string]any{"budgets": []string{bid}})).([]any)[0].(map[string]any)
		if fmt.Sprint(row["model_max_budget"].(map[string]any)[name]) != "map[budget_limit:5 time_period:1d]" || row["max_budget"].(float64) != 12.5 {
			t.Fatalf("model_max_budget: %v", row)
		}
	}
	h.ok("POST", "/budget/update", masterKey, map[string]any{"budget_id": bid, "max_budget": 91.25})
	h.want(404, "POST", "/budget/update", masterKey, map[string]any{"budget_id": "nope", "max_budget": 1})
	for _, bad := range []map[string]any{{"max_budget": -1}, {"budget_duration": "later"}, {"budget_id": "bad id"}, {"rpm_limit": -1}, {"spend": 1}} {
		h.want(400, "POST", "/budget/new", masterKey, bad)
	}
	h.want(409, "POST", "/budget/new", masterKey, map[string]any{"budget_id": bid})

	for id, v := range map[string][2]any{"m-small": {1.0, "7d"}, "m-medium": {2.0, "30d"}, "m-large": {3.0, "30d"}} {
		h.ok("POST", "/budget/new", masterKey, map[string]any{"budget_id": id, "max_budget": v[0], "budget_duration": v[1], "tpm_limit": 60000})
	}
	h.ok("POST", "/budget/new", masterKey, map[string]any{"budget_id": "m-uncapped"})
	idsOf := func(query string) string {
		var out []string
		for _, r := range h.ok("GET", "/management/v1/budgets?"+query, masterKey, nil)["data"].([]any) {
			out = append(out, r.(map[string]any)["budget_id"].(string))
		}
		return strings.Join(out, ",")
	}
	if got := idsOf("q=m-&sort=-max_budget&filter%5Bmax_budget%5D%5Bis_null%5D=False"); got != "m-large,m-medium,m-small" {
		t.Fatalf("sorted: %s", got)
	}
	if got := idsOf("q=m-&filter%5Bbudget_duration%5D%5Bin%5D=30d&sort=budget_id"); got != "m-large,m-medium" {
		t.Fatalf("filtered: %s", got)
	}
	if got := idsOf("q=m-&filter%5Bmax_budget%5D%5Bis_null%5D=True"); got != "m-uncapped" {
		t.Fatalf("is_null: %s", got)
	}
	pg := h.ok("GET", "/management/v1/budgets?q=m-&sort=budget_id&page=2&page_size=1", masterKey, nil)
	meta, links := pg["meta"].(map[string]any), pg["links"].(map[string]any)
	if pg["data"].([]any)[0].(map[string]any)["budget_id"] != "m-medium" || meta["total_count"].(float64) != 4 || meta["total_pages"].(float64) != 4 ||
		links["prev"] == nil || links["next"] == nil || links["first"] == "" {
		t.Fatalf("page 2: %v", pg)
	}
	h.want(400, "GET", "/management/v1/budgets?sort=not_a_field", masterKey, nil)
	h.want(400, "GET", "/management/v1/budgets?filter%5Bbudget_id%5D%5Beq%5D=b-1", masterKey, nil)
	h.want(400, "GET", "/management/v1/budgets?page=0", masterKey, nil)

	list := h.jsonAny(h.want(200, "GET", "/budget/list", masterKey, nil)).([]any)
	if len(list) != 5 {
		t.Fatalf("budget/list: %d", len(list))
	}
	h.ok("POST", "/budget/delete", masterKey, map[string]any{"id": bid})
	h.want(404, "POST", "/budget/delete", masterKey, map[string]any{"id": bid})
	if rows = h.jsonAny(h.do("POST", "/budget/info", masterKey, map[string]any{"budgets": []string{bid}})).([]any); len(rows) != 0 {
		t.Fatalf("deleted budget still listed: %v", rows)
	}
}

// ---- key tombstones ----

func TestDeletedKeyTombstone(t *testing.T) {
	h := newHarness(t, "")
	key, hash := h.genKey(map[string]any{"key_alias": "short-lived", "max_budget": 25, "metadata": map[string]any{"tag": "x"}})
	other, _ := h.genKey(map[string]any{})
	h.want(200, "POST", "/v1/chat/completions", key, chatBody("chat-ok", "x"))
	h.ok("POST", "/key/delete", masterKey, map[string]any{"keys": []string{key}})
	h.want(401, "POST", "/v1/chat/completions", key, chatBody("chat-ok", "x"))
	for _, ref := range []string{key, hash} {
		info := h.ok("GET", "/key/info?key="+ref, masterKey, nil)["info"].(map[string]any)
		if info["status"] != "deleted" || info["key_alias"] != "short-lived" || info["max_budget"].(float64) != 25 || info["models"] == nil {
			t.Fatalf("deleted key info: %v", info)
		}
	}
	// only administrators can read tombstones; the deleted key itself cannot authenticate at all
	h.want(403, "GET", "/key/info?key="+hash, other, nil)
	h.want(401, "GET", "/key/info", key, nil)
	h.want(404, "GET", "/key/info?key="+strings.Repeat("cd", 32), masterKey, nil)
	// a tombstone is not a key: it is not listed and cannot be updated, blocked or regenerated back to life
	for _, k := range h.ok("GET", "/key/list?limit=1000", masterKey, nil)["keys"].([]any) {
		if k.(map[string]any)["token"] == hash {
			t.Fatal("a deleted key is listed")
		}
	}
	h.want(404, "POST", "/key/update", masterKey, map[string]any{"key": hash, "key_alias": "zombie"})
	h.want(404, "POST", "/key/regenerate", masterKey, map[string]any{"key": hash})
	h.want(404, "POST", "/key/unblock", masterKey, map[string]any{"key": hash})
	h.ok("POST", "/key/delete", masterKey, map[string]any{"keys": []string{key}}) // deleting again is a no-op
}

// ---- per-model budgets of a key ----

func TestKeyModelMaxBudget(t *testing.T) {
	h := newHarness(t, "")
	r := h.ok("POST", "/key/generate", masterKey, map[string]any{"model_max_budget": map[string]any{
		"chat-ok": map[string]any{"budget_limit": 0.0001, "time_period": "30d"},
		"claude":  map[string]any{"max_budget": 1000.0, "budget_duration": "1d"},
	}})
	key, hash := r["key"].(string), r["token"].(string)
	if fmt.Sprint(r["model_max_budget"].(map[string]any)["chat-ok"]) != "map[budget_limit:0.0001 time_period:30d]" {
		t.Fatalf("key view: %v", r["model_max_budget"])
	}
	chat := func(k, model string) resp { return h.do("POST", "/v1/chat/completions", k, chatBody(model, "x")) }
	if s := chat(key, "chat-ok").Status; s != 200 {
		t.Fatalf("first call: %d", s)
	}
	if r := chat(key, "chat-ok"); r.Status != 422 || errCode(t, r) != "budget_exceeded" {
		t.Fatalf("model over budget: %d %s", r.Status, r.Body)
	}
	// the alias of the model resolves to the same budget; other models and other keys are unaffected
	if r := chat(key, "gpt-3.5-turbo"); r.Status != 422 {
		t.Fatalf("alias bypassed the model budget: %d %s", r.Status, r.Body)
	}
	other, _ := h.genKey(map[string]any{})
	for name, st := range map[string]int{"budgeted model with room": chat(key, "claude").Status, "model without a budget": chat(key, "lb").Status, "another key": chat(other, "chat-ok").Status} {
		if st != 200 {
			t.Fatalf("%s: %d", name, st)
		}
	}
	// the limit survives a cold cache: spend is rebuilt from the request log
	eventually(t, "request logged", func() bool {
		return len(h.jsonAny(h.do("GET", "/spend/logs?status=success&model=chat-ok&api_key="+hash, masterKey, nil)).([]any)) == 1
	})
	h.app.auth.Invalidate("key", hash)
	time.Sleep(80 * time.Millisecond)
	if r := chat(key, "chat-ok"); r.Status != 422 {
		t.Fatalf("after cache expiry: %d %s", r.Status, r.Body)
	}
	// raising / removing the limit
	h.ok("POST", "/key/update", masterKey, map[string]any{"key": hash, "model_max_budget": map[string]any{"chat-ok": map[string]any{"budget_limit": 50}}})
	eventually(t, "raised model budget applies", func() bool { return chat(key, "chat-ok").Status == 200 })
	h.ok("POST", "/key/update", masterKey, map[string]any{"key": hash, "model_max_budget": nil})
	if info := h.ok("GET", "/key/info?key="+hash, masterKey, nil)["info"].(map[string]any); info["model_max_budget"] != nil {
		t.Fatalf("model budgets not removed: %v", info["model_max_budget"])
	}
	for _, bad := range []any{
		map[string]any{"m": map[string]any{"budget_limit": -1}}, map[string]any{"m": map[string]any{"time_period": "1d"}},
		map[string]any{"m": map[string]any{"budget_limit": 1, "time_period": "soon"}}, "x", []any{},
	} {
		h.want(400, "POST", "/key/generate", masterKey, map[string]any{"model_max_budget": bad})
	}
}
