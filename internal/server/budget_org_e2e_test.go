package server

import (
	"fmt"
	"strings"
	"testing"
)

const tiny = 1e-9 // a budget any priced request exceeds

func (h *harness) ask(key, model string, kv ...any) resp {
	return h.do("POST", "/v1/chat/completions", key, chatBody(model, "hi", kv...))
}

// blockedSoon sends requests until one is refused for budget reasons and returns that response.
func (h *harness) blockedSoon(key, model string, kv ...any) resp {
	h.t.Helper()
	var last resp
	eventually(h.t, "budget block for "+model, func() bool {
		last = h.ask(key, model, kv...)
		return last.Status == 422
	})
	if errCode(h.t, last) != "budget_exceeded" {
		h.t.Fatalf("422 without budget_exceeded: %s", last.Body)
	}
	return last
}

func windowsIn(t *testing.T, v any) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	list, _ := v.([]any)
	for _, w := range list {
		m := w.(map[string]any)
		out[m["budget_duration"].(string)] = m
	}
	return out
}

func TestBudgetLimitsOnKeysAndTeams(t *testing.T) {
	h := newHarness(t, "")
	two := []any{map[string]any{"budget_duration": "30s", "max_budget": tiny}, map[string]any{"budget_duration": "1d", "max_budget": 100}}
	key, hash := h.genKey(map[string]any{"models": []string{"chat-ok"}, "budget_limits": two})
	if r := h.ask(key, "chat-ok"); r.Status != 200 {
		t.Fatalf("first request: %d %s", r.Status, r.Body)
	}
	blocked := h.blockedSoon(key, "chat-ok")
	if !strings.Contains(string(blocked.Body), "over 30s budget") {
		t.Fatalf("block does not name the window: %s", blocked.Body)
	}
	var ws map[string]map[string]any
	eventually(t, "window counters on /key/info", func() bool {
		info := h.ok("GET", "/key/info?key="+hash, masterKey, nil)["info"].(map[string]any)
		ws = windowsIn(t, info["budget_limits"])
		return len(ws) == 2 && ws["30s"]["spend"].(float64) > 0 && ws["1d"]["spend"].(float64) > 0
	})
	if ws["30s"]["reset_at"] == nil || ws["1d"]["reset_at"] == nil || ws["30s"]["spend"] != ws["1d"]["spend"] {
		t.Fatalf("window state: %v", ws)
	}
	spent := ws["1d"]["spend"].(float64)
	// Raising one window's limit keeps every counter; the key works again.
	h.ok("POST", "/key/update", masterKey, map[string]any{"key": hash, "budget_limits": []any{
		map[string]any{"budget_duration": "30s", "max_budget": 100}, map[string]any{"budget_duration": "1d", "max_budget": 100}}})
	eventually(t, "key usable after raising the window", func() bool { return h.ask(key, "chat-ok").Status == 200 })
	info := h.ok("GET", "/key/info?key="+hash, masterKey, nil)["info"].(map[string]any)
	if ws = windowsIn(t, info["budget_limits"]); ws["1d"]["spend"].(float64) < spent {
		t.Fatalf("reconfiguring windows lost spend: %v < %v", ws["1d"]["spend"], spent)
	}
	// Rotation carries the windows over to the new secret.
	rot := h.ok("POST", "/key/regenerate", masterKey, map[string]any{"key": hash})
	newHash := rot["token"].(string)
	info = h.ok("GET", "/key/info?key="+newHash, masterKey, nil)["info"].(map[string]any)
	if ws = windowsIn(t, info["budget_limits"]); len(ws) != 2 || ws["1d"]["spend"].(float64) < spent {
		t.Fatalf("rotated key lost its window spend: %v", ws)
	}
	// Clearing the windows.
	h.ok("POST", "/key/update", masterKey, map[string]any{"key": newHash, "budget_limits": nil})
	if info = h.ok("GET", "/key/info?key="+newHash, masterKey, nil)["info"].(map[string]any); info["budget_limits"] != nil {
		t.Fatalf("budget_limits not cleared: %v", info["budget_limits"])
	}

	for name, bad := range map[string]any{
		"duplicate": []any{map[string]any{"budget_duration": "1d", "max_budget": 1}, map[string]any{"budget_duration": "1d", "max_budget": 2}},
		"negative":  []any{map[string]any{"budget_duration": "1d", "max_budget": -1}},
		"no limit":  []any{map[string]any{"budget_duration": "1d"}},
		"bad span":  []any{map[string]any{"budget_duration": "soon", "max_budget": 1}},
		"not list":  "1d",
	} {
		if r := h.do("POST", "/key/generate", masterKey, map[string]any{"budget_limits": bad}); r.Status != 400 {
			t.Fatalf("%s: got %d %s", name, r.Status, r.Body)
		}
	}

	// Teams: the window is shared by every key of the team.
	h.ok("POST", "/team/new", masterKey, map[string]any{"team_id": "tw", "budget_limits": []any{map[string]any{"budget_duration": "1d", "max_budget": tiny}}})
	k1, _ := h.genKey(map[string]any{"team_id": "tw"})
	k2, _ := h.genKey(map[string]any{"team_id": "tw"})
	if r := h.ask(k1, "chat-ok"); r.Status != 200 {
		t.Fatalf("team key first request: %d %s", r.Status, r.Body)
	}
	if r := h.blockedSoon(k2, "chat-ok"); !strings.Contains(string(r.Body), "over 1d budget") {
		t.Fatalf("team window block: %s", r.Body)
	}
	eventually(t, "/team/info windows", func() bool {
		ti := h.ok("GET", "/team/info?team_id=tw", masterKey, nil)["team_info"].(map[string]any)
		ws = windowsIn(t, ti["budget_limits"])
		return ws["1d"]["spend"].(float64) > 0 && ws["1d"]["reset_at"] != nil
	})
	// Users, team members and customers accept windows too.
	h.ok("POST", "/user/new", masterKey, map[string]any{"user_id": "uw", "budget_limits": []any{map[string]any{"budget_duration": "1d", "max_budget": tiny}}})
	ku, _ := h.genKey(map[string]any{"user_id": "uw"})
	h.ask(ku, "chat-ok")
	h.blockedSoon(ku, "chat-ok")
	h.ok("POST", "/customer/new", masterKey, map[string]any{"user_id": "cw", "budget_limits": []any{map[string]any{"budget_duration": "1h", "max_budget": tiny}}})
	kc, _ := h.genKey(nil)
	h.ask(kc, "chat-ok", "user", "cw")
	if r := h.blockedSoon(kc, "chat-ok", "user", "cw"); !strings.Contains(string(r.Body), "over 1h budget") {
		t.Fatalf("customer window block: %s", r.Body)
	}
	if r := h.ask(kc, "chat-ok", "user", "someone-else"); r.Status != 200 {
		t.Fatalf("another customer must not be blocked: %d %s", r.Status, r.Body)
	}
	h.ok("POST", "/team/new", masterKey, map[string]any{"team_id": "tmw", "members_with_roles": []any{map[string]any{"user_id": "uw2", "role": "user"}}})
	h.ok("POST", "/team/member_update", masterKey, map[string]any{"team_id": "tmw", "user_id": "uw2",
		"budget_limits": []any{map[string]any{"budget_duration": "1d", "max_budget": tiny}}})
	km, _ := h.genKey(map[string]any{"team_id": "tmw", "user_id": "uw2"})
	other, _ := h.genKey(map[string]any{"team_id": "tmw"})
	h.ask(km, "chat-ok")
	h.blockedSoon(km, "chat-ok")
	if r := h.ask(other, "chat-ok"); r.Status != 200 {
		t.Fatalf("the member's window must not block the team's other keys: %d %s", r.Status, r.Body)
	}
}

func TestSoftBudgetAndLinkedBudget(t *testing.T) {
	h := newHarness(t, "")
	soft, softHash := h.genKey(map[string]any{"soft_budget": tiny, "max_budget": 1000})
	for i := 0; i < 4; i++ {
		if r := h.ask(soft, "chat-ok"); r.Status != 200 {
			t.Fatalf("soft budget blocked request %d: %d %s", i, r.Status, r.Body)
		}
	}
	eventually(t, "soft_budget_exceeded on /key/info", func() bool {
		info := h.ok("GET", "/key/info?key="+softHash, masterKey, nil)["info"].(map[string]any)
		return info["soft_budget_exceeded"] == true && info["soft_budget"].(float64) == tiny
	})
	h.want(400, "POST", "/key/generate", masterKey, map[string]any{"soft_budget": -1})

	h.ok("POST", "/budget/new", masterKey, map[string]any{"budget_id": "small", "max_budget": tiny, "soft_budget": tiny / 2, "budget_duration": "30d", "rpm_limit": 1000})
	h.want(400, "POST", "/key/generate", masterKey, map[string]any{"budget_id": "no-such-budget"})
	key, hash := h.genKey(map[string]any{"budget_id": "small"})
	info := h.ok("GET", "/key/info?key="+hash, masterKey, nil)["info"].(map[string]any)
	linked, _ := info["litellm_budget_table"].(map[string]any)
	if info["budget_id"] != "small" || linked == nil || linked["max_budget"].(float64) != tiny || info["budget_reset_at"] == nil {
		t.Fatalf("linked budget not reflected: %v", info)
	}
	h.ask(key, "chat-ok")
	h.blockedSoon(key, "chat-ok")
	// Unlinking gives the key back its own (unlimited) budget.
	h.ok("POST", "/key/update", masterKey, map[string]any{"key": hash, "budget_id": nil})
	eventually(t, "unlinked key works", func() bool { return h.ask(key, "chat-ok").Status == 200 })
}

func TestKeyAndTeamModelAliases(t *testing.T) {
	h := newHarness(t, "")
	h.ok("POST", "/team/new", masterKey, map[string]any{"team_id": "ta", "models": []string{"chat-ok", "lb"},
		"model_aliases": map[string]any{"fast": "chat-ok", "shared": "chat-ok", "escape": "claude"}})
	key, _ := h.genKey(map[string]any{"team_id": "ta", "aliases": map[string]any{"shared": "lb", "mine": "chat-ok", "ghost": "no-such-model"}})
	group := func(model string) (int, string) {
		r := h.ask(key, model)
		return r.Status, r.Header.Get("X-Stllm-Model-Group")
	}
	if s, g := group("fast"); s != 200 || g != "chat-ok" {
		t.Fatalf("team alias: %d %q", s, g)
	}
	if s, g := group("mine"); s != 200 || g != "chat-ok" {
		t.Fatalf("key alias: %d %q", s, g)
	}
	if s, g := group("shared"); s != 200 || g != "lb" {
		t.Fatalf("the key's alias must win over the team's: %d %q", s, g)
	}
	// An alias never widens access: its target is checked against the caller's allow-lists.
	r := h.ask(key, "escape")
	if e, _ := r.JSON(t)["error"].(map[string]any); r.Status != 403 || e["type"] != "team_model_access_denied" {
		t.Fatalf("alias to a model outside the team's list: %d %s", r.Status, r.Body)
	}
	if r := h.ask(key, "ghost"); r.Status == 200 {
		t.Fatalf("alias to an unknown model served: %s", r.Body)
	}
	// A key of another team does not see these aliases.
	outsider, _ := h.genKey(nil)
	if r := h.ask(outsider, "fast"); r.Status != 400 {
		t.Fatalf("another caller resolved a private alias: %d %s", r.Status, r.Body)
	}
	listed := map[string]bool{}
	for _, m := range h.ok("GET", "/v1/models", key, nil)["data"].([]any) {
		listed[m.(map[string]any)["id"].(string)] = true
	}
	if !listed["fast"] || !listed["mine"] || !listed["shared"] || listed["escape"] || listed["ghost"] || !listed["chat-ok"] || listed["claude"] {
		t.Fatalf("/v1/models with aliases: %v", listed)
	}
	h.want(400, "POST", "/key/generate", masterKey, map[string]any{"aliases": map[string]any{"*": "chat-ok"}})
	h.want(400, "POST", "/team/update", masterKey, map[string]any{"team_id": "ta", "model_aliases": []string{"x"}})
	// The spend row is attributed to the real model group.
	eventually(t, "alias request logged under its target", func() bool {
		logs := h.jsonAny(h.do("GET", "/spend/logs?model=lb", masterKey, nil))
		list, _ := logs.([]any)
		return len(list) >= 1
	})
}

func TestOrganizationsHierarchyAndOrgAdmin(t *testing.T) {
	h := newHarness(t, "")
	org := h.ok("POST", "/organization/new", masterKey, map[string]any{"organization_id": "bu1", "organization_alias": "事业一部",
		"models": []string{"chat-ok", "lb"}, "max_budget": 5, "rpm_limit": 100})
	if org["organization_id"] != "bu1" || org["max_budget"].(float64) != 5 {
		t.Fatalf("organization/new: %v", org)
	}
	h.want(409, "POST", "/organization/new", masterKey, map[string]any{"organization_id": "bu1"})
	h.want(400, "POST", "/organization/new", masterKey, map[string]any{"organization_id": "bu2", "surprise": 1})
	h.want(404, "GET", "/organization/info?organization_id=nope", masterKey, nil)

	// A team inside the organization can never exceed it.
	h.want(400, "POST", "/team/new", masterKey, map[string]any{"team_id": "t-x", "organization_id": "nope"})
	h.want(400, "POST", "/team/new", masterKey, map[string]any{"team_id": "t-x", "organization_id": "bu1", "models": []string{"claude"}})
	h.want(400, "POST", "/team/new", masterKey, map[string]any{"team_id": "t-x", "organization_id": "bu1", "max_budget": 6})
	h.want(400, "POST", "/team/new", masterKey, map[string]any{"team_id": "t-x", "organization_id": "bu1", "rpm_limit": 101})
	h.ok("POST", "/team/new", masterKey, map[string]any{"team_id": "t1", "organization_id": "bu1", "max_budget": 5})
	h.ok("POST", "/team/new", masterKey, map[string]any{"team_id": "t2", "organization_id": "bu1", "models": []string{"chat-ok"}})
	h.want(400, "POST", "/team/update", masterKey, map[string]any{"team_id": "t1", "max_budget": 50})
	h.want(400, "POST", "/team/update", masterKey, map[string]any{"team_id": "t2", "models": []string{"claude"}})
	k1, _ := h.genKey(map[string]any{"team_id": "t1"})
	k2, _ := h.genKey(map[string]any{"team_id": "t2"})

	// The organization's model list caps a team without one of its own.
	r := h.ask(k1, "claude")
	if e, _ := r.JSON(t)["error"].(map[string]any); r.Status != 403 || e["type"] != "org_model_access_denied" {
		t.Fatalf("model outside the organization: %d %s", r.Status, r.Body)
	}
	for _, m := range h.ok("GET", "/v1/models", k1, nil)["data"].([]any) {
		if id := m.(map[string]any)["id"]; id != "chat-ok" && id != "lb" && id != "gpt-3.5-turbo" { // the last is a gateway alias of chat-ok
			t.Fatalf("/v1/models lists %v outside the organization", id)
		}
	}
	if r := h.ask(k1, "chat-ok"); r.Status != 200 {
		t.Fatalf("org team request: %d %s", r.Status, r.Body)
	}
	eventually(t, "organization spend", func() bool {
		return h.ok("GET", "/organization/info?organization_id=bu1", masterKey, nil)["spend"].(float64) > 0
	})
	info := h.ok("GET", "/organization/info?organization_id=bu1", masterKey, nil)
	if len(info["teams"].([]any)) != 2 {
		t.Fatalf("organization teams: %v", info["teams"])
	}
	// Shrinking the organization's budget below its spend blocks every team under it, and only those.
	h.ok("POST", "/organization/update", masterKey, map[string]any{"organization_id": "bu1", "max_budget": tiny})
	if b := h.blockedSoon(k2, "chat-ok"); !strings.Contains(string(b.Body), "组织") {
		t.Fatalf("organization budget block: %s", b.Body)
	}
	free, _ := h.genKey(nil)
	if r := h.ask(free, "chat-ok"); r.Status != 200 {
		t.Fatalf("a key outside the organization was blocked: %d %s", r.Status, r.Body)
	}
	h.ok("POST", "/organization/update", masterKey, map[string]any{"organization_id": "bu1", "max_budget": 5})

	// Blocking the organization refuses its keys.
	h.ok("POST", "/organization/update", masterKey, map[string]any{"organization_id": "bu1", "blocked": true})
	eventually(t, "blocked organization", func() bool { return h.ask(k1, "chat-ok").Status == 403 })
	h.ok("POST", "/organization/update", masterKey, map[string]any{"organization_id": "bu1", "blocked": false})
	eventually(t, "unblocked organization", func() bool { return h.ask(k1, "chat-ok").Status == 200 })

	// An organization with teams cannot be deleted (that would silently lift its caps).
	h.want(400, "POST", "/organization/delete", masterKey, map[string]any{"organization_ids": []string{"bu1"}})

	// ---- organization administrator: a delegated authority confined to its organization ----
	h.ok("POST", "/user/new", masterKey, map[string]any{"user_id": "olga"})
	h.ok("POST", "/user/new", masterKey, map[string]any{"user_id": "pat"})
	h.ok("POST", "/organization/new", masterKey, map[string]any{"organization_id": "bu9"})
	h.ok("POST", "/team/new", masterKey, map[string]any{"team_id": "t9", "organization_id": "bu9"})
	h.ok("POST", "/organization/member_add", masterKey, map[string]any{"organization_id": "bu1", "member": []any{
		map[string]any{"user_id": "olga", "role": "org_admin"}, map[string]any{"user_id": "pat", "role": "internal_user"}}})
	h.want(400, "POST", "/organization/member_add", masterKey, map[string]any{"organization_id": "bu1", "member": map[string]any{"user_id": "olga", "role": "org_admin"}})
	h.want(400, "POST", "/organization/member_add", masterKey, map[string]any{"organization_id": "bu1", "member": map[string]any{"user_id": "x", "role": "proxy_admin"}})
	olga, _ := h.genKey(map[string]any{"user_id": "olga"})
	pat, _ := h.genKey(map[string]any{"user_id": "pat"})

	// creates teams inside its organization only, capped like any other team
	h.ok("POST", "/team/new", olga, map[string]any{"team_id": "t3", "organization_id": "bu1", "models": []string{"chat-ok"}})
	h.ok("POST", "/team/new", olga, map[string]any{"team_id": "t4"}) // its only organization is implied
	if ti := h.ok("GET", "/team/info?team_id=t4", masterKey, nil)["team_info"].(map[string]any); ti["organization_id"] != "bu1" {
		t.Fatalf("implied organization: %v", ti["organization_id"])
	}
	h.want(403, "POST", "/team/new", olga, map[string]any{"team_id": "t5", "organization_id": "bu9"})
	h.want(400, "POST", "/team/new", olga, map[string]any{"team_id": "t5", "organization_id": "bu1", "models": []string{"claude"}})
	h.want(403, "POST", "/team/new", olga, map[string]any{"team_id": "t5", "organization_id": "bu1", "cn_only": false})
	h.want(403, "POST", "/team/new", olga, map[string]any{"team_id": "t5", "organization_id": "bu1", "budget_limits": []any{}})
	// is a team administrator of every team of the organization: keys, members, reads
	made := h.ok("POST", "/key/generate", olga, map[string]any{"team_id": "t1", "key_alias": "by-olga"})
	if made["team_id"] != "t1" {
		t.Fatalf("org admin key/generate: %v", made)
	}
	h.want(403, "POST", "/key/generate", olga, map[string]any{"team_id": "t9"})
	h.ok("GET", "/team/info?team_id=t2", olga, nil)
	h.want(403, "GET", "/team/info?team_id=t9", olga, nil)
	h.ok("GET", "/organization/info?organization_id=bu1", olga, nil)
	h.want(403, "GET", "/organization/info?organization_id=bu9", olga, nil)
	if list := h.jsonAny(h.want(200, "GET", "/organization/list", olga, nil)).([]any); len(list) != 1 || list[0].(map[string]any)["organization_id"] != "bu1" {
		t.Fatalf("org admin sees other organizations: %v", list)
	}
	// cannot mint a key for a user with authority elsewhere: quinn administers bu9 (a different organization,
	// with authority the caller lacks), so a key owned by quinn would carry rights outside the caller's reach
	h.ok("POST", "/user/new", masterKey, map[string]any{"user_id": "quinn"})
	h.ok("POST", "/organization/new", masterKey, map[string]any{"organization_id": "bu-empty"})
	h.ok("POST", "/organization/member_add", masterKey, map[string]any{"organization_id": "bu-empty", "member": map[string]any{"user_id": "quinn", "role": "org_admin"}})
	h.ok("POST", "/team/member_add", masterKey, map[string]any{"team_id": "t1", "member": map[string]any{"user_id": "quinn", "role": "user"}})
	if r := h.want(403, "POST", "/key/generate", olga, map[string]any{"team_id": "t1", "user_id": "quinn"}); !strings.Contains(string(r.Body), "权限高于") {
		t.Fatalf("refusal for the wrong reason: %s", r.Body)
	}
	h.ok("POST", "/team/member_add", masterKey, map[string]any{"team_id": "t1", "member": map[string]any{"user_id": "pat", "role": "user"}})
	h.ok("POST", "/key/generate", olga, map[string]any{"team_id": "t1", "user_id": "pat"}) // a plain member is fine
	// cannot change the organization, its membership, or anything global
	h.want(403, "POST", "/organization/update", olga, map[string]any{"organization_id": "bu1", "max_budget": 9999})
	h.want(403, "POST", "/organization/member_add", olga, map[string]any{"organization_id": "bu1", "member": map[string]any{"user_id": "pat", "role": "org_admin"}})
	h.want(403, "POST", "/organization/new", olga, map[string]any{"organization_id": "mine"})
	h.want(403, "POST", "/user/new", olga, map[string]any{"user_id": "x"})
	h.want(403, "POST", "/team/update", olga, map[string]any{"team_id": "t1", "organization_id": nil}) // cannot detach a team from the caps
	// deletes teams of its organization only
	h.want(403, "POST", "/team/delete", olga, map[string]any{"team_ids": []string{"t9"}})
	h.want(403, "POST", "/team/delete", olga, map[string]any{"team_ids": []string{"t3", "no-such-team"}})
	h.ok("POST", "/team/delete", olga, map[string]any{"team_ids": []string{"t3"}})
	// a plain organization member has no management rights at all
	h.want(403, "POST", "/team/new", pat, map[string]any{"team_id": "t6", "organization_id": "bu1"})
	h.want(403, "GET", "/organization/info?organization_id=bu1", pat, nil)
	// demotion takes effect immediately
	h.ok("POST", "/organization/member_update", masterKey, map[string]any{"organization_id": "bu1", "user_id": "olga", "role": "internal_user"})
	h.want(403, "POST", "/team/new", olga, map[string]any{"team_id": "t7", "organization_id": "bu1"})
	h.want(403, "POST", "/key/generate", olga, map[string]any{"team_id": "t1"})
	h.ok("POST", "/organization/member_delete", masterKey, map[string]any{"organization_id": "bu1", "user_id": "pat"})

	// Only a global administrator moves a team out; an empty organization can then be deleted.
	for _, tid := range []string{"t1", "t2", "t4"} {
		h.ok("POST", "/team/update", masterKey, map[string]any{"team_id": tid, "organization_id": nil})
	}
	h.ok("POST", "/organization/delete", masterKey, map[string]any{"organization_ids": []string{"bu1"}})
	h.want(404, "GET", "/organization/info?organization_id=bu1", masterKey, nil)
	if r := h.ask(k1, "claude"); r.Status != 200 {
		t.Fatalf("a team moved out of the organization is no longer capped by it: %d %s", r.Status, r.Body)
	}
}

func TestTagAndAccessGroupBudgets(t *testing.T) {
	h := newHarness(t, "")
	h.ok("POST", "/tag/new", masterKey, map[string]any{"name": "campaign", "description": "双十一", "max_budget": tiny})
	h.ok("POST", "/tag/new", masterKey, map[string]any{"name": "tracked"}) // declared without a budget: counted, never blocks
	h.want(409, "POST", "/tag/new", masterKey, map[string]any{"name": "campaign"})
	h.want(404, "POST", "/tag/update", masterKey, map[string]any{"name": "nope"})
	key, _ := h.genKey(nil)
	if r := h.ask(key, "chat-ok", "tags", []string{"campaign", "tracked"}); r.Status != 200 {
		t.Fatalf("tagged request: %d %s", r.Status, r.Body)
	}
	if b := h.blockedSoon(key, "chat-ok", "tags", []string{"campaign"}); !strings.Contains(string(b.Body), "campaign") {
		t.Fatalf("tag budget block does not name the tag: %s", b.Body)
	}
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "hi"), "X-Stllm-Tags", "campaign"); r.Status != 422 {
		t.Fatalf("tag from the header must draw on the same budget: %d %s", r.Status, r.Body)
	}
	for _, tags := range [][]string{{"tracked"}, {"undeclared"}, nil} {
		if r := h.ask(key, "chat-ok", "tags", tags); r.Status != 200 {
			t.Fatalf("tags %v blocked by another tag's budget: %d %s", tags, r.Status, r.Body)
		}
	}
	eventually(t, "tag spend on /tag/list", func() bool {
		list := h.tags()
		c, tr := list["campaign"], list["tracked"]
		return c != nil && tr != nil && c["spend"].(float64) > 0 && tr["spend"].(float64) > c["spend"].(float64) && c["description"] == "双十一"
	})
	h.ok("POST", "/tag/update", masterKey, map[string]any{"name": "campaign", "max_budget": 100})
	eventually(t, "raised tag budget", func() bool { return h.ask(key, "chat-ok", "tags", []string{"campaign"}).Status == 200 })
	h.ok("POST", "/tag/delete", masterKey, map[string]any{"name": "campaign"})
	h.want(404, "POST", "/tag/delete", masterKey, map[string]any{"name": "campaign"})
	// A tag created again under the same name starts from zero.
	h.ok("POST", "/tag/new", masterKey, map[string]any{"name": "campaign", "max_budget": 1})
	if c := h.tags()["campaign"]; c["spend"].(float64) != 0 {
		t.Fatalf("recreated tag inherited spend: %v", c)
	}

	// ---- model access group with a shared pool ----
	h.ok("POST", "/access_group/new", masterKey, map[string]any{"access_group": "paid", "model_names": []string{"chat-ok"}})
	h.ok("POST", "/access_group/new", masterKey, map[string]any{"access_group": "free", "model_names": []string{"lb"}})
	h.want(404, "PUT", "/access_group/nope/budget", masterKey, map[string]any{"max_budget": 1})
	h.want(400, "PUT", "/access_group/paid/budget", masterKey, map[string]any{"max_budget": 1, "models": []string{"x"}})
	set := h.ok("PUT", "/access_group/paid/budget", masterKey, map[string]any{"max_budget": tiny})
	if set["access_group"] != "paid" || set["budget"].(map[string]any)["max_budget"].(float64) != tiny {
		t.Fatalf("set access group budget: %v", set)
	}
	spender, _ := h.genKey(map[string]any{"models": []string{"paid", "free"}})
	newcomer, _ := h.genKey(map[string]any{"models": []string{"paid"}})
	direct, _ := h.genKey(map[string]any{"models": []string{"chat-ok"}})
	if r := h.ask(spender, "chat-ok"); r.Status != 200 {
		t.Fatalf("first pooled request: %d %s", r.Status, r.Body)
	}
	if b := h.blockedSoon(spender, "chat-ok"); !strings.Contains(string(b.Body), "paid") {
		t.Fatalf("pool block does not name the group: %s", b.Body)
	}
	if r := h.ask(newcomer, "chat-ok"); r.Status != 422 {
		t.Fatalf("a key that spent nothing must be refused by the drained pool: %d %s", r.Status, r.Body)
	}
	if r := h.ask(spender, "lb"); r.Status != 200 {
		t.Fatalf("a drained group blocked a different group: %d %s", r.Status, r.Body)
	}
	if r := h.ask(direct, "chat-ok"); r.Status != 200 {
		t.Fatalf("a key that reaches the model without the group drew on its pool: %d %s", r.Status, r.Body)
	}
	eventually(t, "pool spend", func() bool {
		return h.ok("GET", "/access_group/paid/budget", masterKey, nil)["spend"].(float64) >= tiny
	})
	h.ok("DELETE", "/access_group/paid/budget", masterKey, nil)
	eventually(t, "pool removed", func() bool { return h.ask(newcomer, "chat-ok").Status == 200 })
	if got := h.ok("GET", "/access_group/paid/budget", masterKey, nil); got["budget"] != nil || got["spend"].(float64) != 0 {
		t.Fatalf("deleted pool: %v", got)
	}
	// viewers read, only administrators write
	viewer, _ := h.genKey(map[string]any{"role": "viewer"})
	h.ok("GET", "/tag/list", viewer, nil)
	h.ok("GET", "/access_group/free/budget", viewer, nil)
	h.want(403, "POST", "/tag/new", viewer, map[string]any{"name": "v"})
	h.want(403, "PUT", "/access_group/free/budget", viewer, map[string]any{"max_budget": 1})
	h.want(403, "GET", "/tag/list", key, nil)
}

func TestBudgetFallbacksAndCustomerDefaultModel(t *testing.T) {
	h := newHarness(t, "")
	key, _ := h.genKey(map[string]any{"models": []string{"chat-ok", "lb"},
		"model_max_budget": map[string]any{"chat-ok": map[string]any{"budget_limit": tiny, "time_period": "1d"}},
		"budget_fallbacks": map[string]any{"chat-ok": []string{"claude", "lb"}}})
	if r := h.ask(key, "chat-ok"); r.Status != 200 || r.Header.Get("X-Stllm-Model-Group") != "chat-ok" {
		t.Fatalf("under budget: %d %s", r.Status, r.Body)
	}
	// Once the model's budget is spent the first fallback the key may call serves ("claude" is outside its models).
	eventually(t, "budget fallback", func() bool {
		r := h.ask(key, "chat-ok")
		return r.Status == 200 && r.Header.Get("X-Stllm-Model-Group") == "lb" && r.Header.Get("X-Stllm-Budget-Fallback") == "lb"
	})
	noFallback, _ := h.genKey(map[string]any{"models": []string{"chat-ok"},
		"model_max_budget": map[string]any{"chat-ok": map[string]any{"budget_limit": tiny, "time_period": "1d"}},
		"budget_fallbacks": map[string]any{"chat-ok": []string{"claude"}}})
	h.ask(noFallback, "chat-ok")
	h.blockedSoon(noFallback, "chat-ok") // a fallback outside the key's allow-list is never used
	h.want(400, "POST", "/key/generate", masterKey, map[string]any{"budget_fallbacks": map[string]any{"chat-ok": []string{}}})

	// ---- customer default_model ----
	h.want(422, "POST", "/customer/new", masterKey, map[string]any{"user_id": "c0", "default_model": "no-such-model"})
	h.ok("POST", "/customer/new", masterKey, map[string]any{"user_id": "cn-cust", "allowed_model_region": "cn", "default_model": "chat-ok"})
	open, _ := h.genKey(nil)
	// "overseas" has no deployment in the customer's region: the customer's default model serves instead.
	r := h.ask(open, "overseas", "user", "cn-cust")
	if r.Status != 200 || r.Header.Get("X-Stllm-Model-Group") != "chat-ok" {
		t.Fatalf("customer default model: %d %q %s", r.Status, r.Header.Get("X-Stllm-Model-Group"), r.Body)
	}
	// A model that is available in the region is not replaced.
	if r := h.ask(open, "lb", "user", "cn-cust"); r.Status != 200 || r.Header.Get("X-Stllm-Model-Group") != "lb" {
		t.Fatalf("default model replaced an available model: %d %q", r.Status, r.Header.Get("X-Stllm-Model-Group"))
	}
	// Without the customer the request is served by the overseas deployment as before.
	if r := h.ask(open, "overseas"); r.Status != 200 || r.Header.Get("X-Stllm-Model-Group") != "overseas" {
		t.Fatalf("no customer: %d %q", r.Status, r.Header.Get("X-Stllm-Model-Group"))
	}
	// The substitute is held to the calling key's model access: it is not a way around the allow-list.
	narrow, _ := h.genKey(map[string]any{"models": []string{"overseas"}})
	if r := h.ask(narrow, "overseas", "user", "cn-cust"); r.Status != 403 {
		t.Fatalf("default_model bypassed the key's allow-list: %d %s", r.Status, r.Body)
	}
}

func TestModelBlockAuditReadAndOpenAPI(t *testing.T) {
	h := newHarness(t, "")
	created := h.ok("POST", "/model/new", masterKey, map[string]any{"model_name": "blockable",
		"litellm_params": map[string]any{"model": "custom/mock-chat", "api_base": h.up.URL + "/v1", "api_key": "good-key"}})
	mid := created["model_info"].(map[string]any)["id"].(string)
	blocked := func() any {
		for _, m := range h.ok("GET", "/model/info", masterKey, nil)["data"].([]any) {
			if mi := m.(map[string]any)["model_info"].(map[string]any); mi["id"] == mid {
				return mi["blocked"]
			}
		}
		return "missing"
	}
	key, hash := h.genKey(nil)
	if r := h.ask(key, "blockable"); r.Status != 200 || blocked() != false {
		t.Fatalf("before block: %d %v", r.Status, blocked())
	}
	if out := h.ok("POST", "/model/block", masterKey, map[string]any{"model_id": mid}); out["blocked"] != true || out["model_id"] != mid {
		t.Fatalf("model/block: %v", out)
	}
	if r := h.ask(key, "blockable"); r.Status == 200 || blocked() != true {
		t.Fatalf("a blocked deployment served a request: %d, blocked=%v", r.Status, blocked())
	}
	h.ok("POST", "/model/unblock", masterKey, map[string]any{"model_id": mid})
	if r := h.ask(key, "blockable"); r.Status != 200 || blocked() != false {
		t.Fatalf("after unblock: %d %v", r.Status, blocked())
	}
	h.want(404, "POST", "/model/block", masterKey, map[string]any{"model_id": "no-such-id"})

	// LiteLLM's audit read API over the gateway's audit log.
	h.ok("POST", "/key/delete", masterKey, map[string]any{"keys": []string{hash}})
	q := "/audit?table_name=LiteLLM_VerificationToken&action=deleted&page_size=100&object_id=" + hash
	page := h.ok("GET", q, masterKey, nil)
	rows := page["audit_logs"].([]any)
	if page["total"].(float64) != 1 || len(rows) != 1 {
		t.Fatalf("/audit: %v", page)
	}
	row := rows[0].(map[string]any)
	if row["action"] != "deleted" || row["table_name"] != "LiteLLM_VerificationToken" || row["object_id"] != hash || row["changed_by"] != "master" {
		t.Fatalf("/audit row: %v", row)
	}
	if p := h.ok("GET", "/audit?action=created&table_name=LiteLLM_VerificationToken&object_id="+hash, masterKey, nil); p["total"].(float64) != 1 {
		t.Fatalf("/audit created: %v", p)
	}
	h.want(400, "GET", "/audit?action=exploded", masterKey, nil)
	plain, _ := h.genKey(nil)
	h.want(403, "GET", "/audit", plain, nil)

	// /openapi.json is generated from the route table: everything registered is described, nothing else.
	doc := h.ok("GET", "/openapi.json", masterKey, nil)
	paths := doc["paths"].(map[string]any)
	for path, method := range map[string]string{"/v1/chat/completions": "post", "/key/generate": "post", "/organization/info": "get",
		"/access_group/{name}/budget": "put", "/sso/callback/{provider}": "get", "/openapi.json": "get", "/tag/new": "post"} {
		item, _ := paths[path].(map[string]any)
		if item == nil || item[method] == nil {
			t.Fatalf("/openapi.json lacks %s %s", method, path)
		}
	}
	registered := *h.app.routes.Load()
	described := 0
	for _, item := range paths {
		described += len(item.(map[string]any))
	}
	if described != len(registered) {
		t.Fatalf("/openapi.json describes %d operations, the route table has %d", described, len(registered))
	}
	if op := paths["/health/readiness"].(map[string]any)["get"].(map[string]any); len(op["security"].([]any)) != 0 {
		t.Fatalf("public route marked as authenticated: %v", op)
	}
	if op := paths["/access_group/{name}/budget"].(map[string]any)["put"].(map[string]any); fmt.Sprint(op["parameters"]) == "<nil>" {
		t.Fatalf("path parameter not described: %v", op)
	}
	// Every described GET without path parameters is really routed (no 404 from the mux).
	for path, item := range paths {
		if strings.Contains(path, "{") || item.(map[string]any)["get"] == nil || strings.HasPrefix(path, "/sso/") {
			continue
		}
		if r := h.do("GET", path, masterKey, nil); r.Status == 404 && strings.Contains(string(r.Body), "404 page not found") {
			t.Fatalf("described route %s is not served", path)
		}
	}
	h.want(401, "GET", "/openapi.json", "", nil)
	h.want(403, "GET", "/openapi.json", plain, nil)

	// failed requests per deployment (read from the request log)
	if r := h.ask(plain, "bad-request"); r.Status == 200 {
		t.Fatalf("bad-request model unexpectedly succeeded")
	}
	h.want(400, "GET", "/global/activity/exceptions/deployment", masterKey, nil)
	eventually(t, "exceptions per deployment", func() bool {
		ex := h.ok("GET", "/global/activity/exceptions/deployment?start_date=2020-01-01&end_date=2100-01-01", masterKey, nil)
		for _, d := range ex["data"].([]any) {
			m := d.(map[string]any)
			if m["model_group"] == "bad-request" && m["api_exceptions"].(float64) >= 1 && m["api_base"] != nil {
				return ex["sum_api_exceptions"].(float64) >= 1
			}
		}
		return false
	})
	// small LiteLLM routes
	if cb := h.ok("GET", "/callbacks/list", masterKey, nil); fmt.Sprint(cb["success_and_failure"]) != "[spend_log]" {
		t.Fatalf("/callbacks/list: %v", cb)
	}
	est := h.ok("POST", "/cost/estimate", masterKey, map[string]any{"model": "chat-ok", "input_tokens": 1000, "output_tokens": 500, "num_requests_per_day": 100})
	if est["input_cost_per_request"].(float64) != 1 || est["output_cost_per_request"].(float64) != 1 || est["cost_per_request"].(float64) != 2 || est["daily_cost"].(float64) != 200 {
		t.Fatalf("/cost/estimate: %v", est)
	}
	h.want(404, "POST", "/cost/estimate", masterKey, map[string]any{"model": "nope", "input_tokens": 1, "output_tokens": 1})
}

func (h *harness) tags() map[string]map[string]any {
	h.t.Helper()
	out := map[string]map[string]any{}
	list, _ := h.jsonAny(h.want(200, "GET", "/tag/list", masterKey, nil)).([]any)
	for _, v := range list {
		m := v.(map[string]any)
		out[m["name"].(string)] = m
	}
	return out
}

func TestPerRequestRoutingStrategy(t *testing.T) {
	h := newHarness(t, "")
	add := func(in float64) string {
		m := h.ok("POST", "/model/new", masterKey, map[string]any{"model_name": "priced",
			"litellm_params": map[string]any{"model": "custom/mock-chat", "api_base": h.up.URL + "/v1", "api_key": "good-key"},
			"model_info":     map[string]any{"input_cost_per_mtok": in, "output_cost_per_mtok": in}})
		return m["model_info"].(map[string]any)["id"].(string)
	}
	dear, cheap := add(9000), add(1)
	key, _ := h.genKey(nil)
	seen := map[string]int{}
	for i := 0; i < 12; i++ {
		r := h.ask(key, "priced", "router_settings_override", map[string]any{"routing_strategy": "cost-based-routing"})
		if r.Status != 200 {
			t.Fatalf("override request: %d %s", r.Status, r.Body)
		}
		seen[r.Header.Get("X-Stllm-Deployment-Id")]++
	}
	if seen[cheap] != 12 {
		t.Fatalf("cost-based override must always pick the cheapest deployment: %v (cheap %s, dear %s)", seen, cheap, dear)
	}
	// Without the override the configured strategy (weighted shuffle) uses both; an unknown name is ignored.
	seen = map[string]int{}
	for i := 0; i < 40; i++ {
		r := h.ask(key, "priced", "router_settings_override", map[string]any{"routing_strategy": "no-such-strategy"})
		seen[r.Header.Get("X-Stllm-Deployment-Id")]++
	}
	if seen[cheap] == 0 || seen[dear] == 0 {
		t.Fatalf("default strategy should use both deployments: %v", seen)
	}
}
