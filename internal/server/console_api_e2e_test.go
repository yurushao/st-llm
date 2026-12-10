package server

import (
	"strings"
	"testing"
)

// The identity and scoped-read routes the console relies on. Everything here must fail closed: a caller sees
// its own identity, the teams it administers and their keys, and nothing else.
func TestWhoamiAndTeamAdminScopedReads(t *testing.T) {
	h := newTunedHarness(t, "", "", "")
	for _, step := range []struct {
		path string
		body map[string]any
	}{
		{"/team/new", map[string]any{"team_id": "t-a", "team_alias": "甲队", "models": []string{"chat-ok", "embed"}}},
		{"/team/new", map[string]any{"team_id": "t-b", "team_alias": "乙队"}},
		{"/team/new", map[string]any{"team_id": "t-c", "team_alias": "丙队"}},
		{"/user/new", map[string]any{"user_id": "lead", "user_email": "lead@example.com"}},
		{"/user/new", map[string]any{"user_id": "plain"}},
		{"/team/member_add", map[string]any{"team_id": "t-a", "member": map[string]any{"user_id": "lead", "role": "admin"}}},
		{"/team/member_add", map[string]any{"team_id": "t-b", "member": map[string]any{"user_id": "lead", "role": "admin"}}},
		{"/team/member_add", map[string]any{"team_id": "t-c", "member": map[string]any{"user_id": "lead", "role": "user"}}},
		{"/team/member_add", map[string]any{"team_id": "t-a", "member": map[string]any{"user_id": "plain", "role": "user"}}},
	} {
		h.ok("POST", step.path, masterKey, step.body)
	}
	lead, leadHash := h.genKey(map[string]any{"user_id": "lead", "key_alias": "lead-key"})
	plain, _ := h.genKey(map[string]any{"user_id": "plain", "team_id": "t-a"})
	_, aHash := h.genKey(map[string]any{"team_id": "t-a", "key_alias": "a-key"})
	cKey, cHash := h.genKey(map[string]any{"team_id": "t-c"})
	_, loneHash := h.genKey(nil)

	// ---- whoami
	who := h.ok("GET", "/auth/whoami", lead, nil)
	if who["role"] != "user" || who["is_master"] != false || who["auth_type"] != "key" || who["key_alias"] != "lead-key" ||
		who["user_id"] != "lead" || who["user_email"] != "lead@example.com" || who["key_hash_prefix"] != leadHash[:8] {
		t.Fatalf("whoami: %v", who)
	}
	teams := func(v any) string {
		var out []string
		for _, e := range v.([]any) {
			m := e.(map[string]any)
			out = append(out, m["team_id"].(string)+"="+m["team_alias"].(string))
		}
		return strings.Join(out, ",")
	}
	if teams(who["admin_of_teams"]) != "t-a=甲队,t-b=乙队" || teams(who["member_of_teams"]) != "t-a=甲队,t-b=乙队,t-c=丙队" {
		t.Fatalf("whoami teams: %v / %v", who["admin_of_teams"], who["member_of_teams"])
	}
	raw := string(h.do("GET", "/auth/whoami", lead, nil).Body)
	if strings.Contains(raw, leadHash) || strings.Contains(raw, lead) {
		t.Fatalf("whoami leaks the credential: %s", raw)
	}
	if m := h.ok("GET", "/auth/whoami", masterKey, nil); m["auth_type"] != "master" || m["is_master"] != true || m["role"] != "master" {
		t.Fatalf("master whoami: %v", m)
	}
	if r := h.do("GET", "/auth/whoami", "sk-not-a-key", nil); r.Status != 401 {
		t.Fatalf("whoami without a valid credential: %d", r.Status)
	}
	if r := h.do("GET", "/auth/whoami", "", nil); r.Status != 401 {
		t.Fatalf("whoami without a credential: %d", r.Status)
	}

	// ---- /admin/status carries the same identity and the login switches
	st := h.ok("GET", "/admin/status", masterKey, nil)
	settings := st["settings"].(map[string]any)
	if st["auth_type"] != "master" || st["identity"].(map[string]any)["is_master"] != true || settings["jwt_auth_enabled"] != false || settings["sso_enabled"] != false {
		t.Fatalf("admin/status: identity %v settings %v", st["identity"], settings)
	}
	if r := h.do("GET", "/admin/status", lead, nil); r.Status != 403 {
		t.Fatalf("team admin on /admin/status: %d", r.Status)
	}

	// ---- /team/list: a team administrator gets exactly its teams
	list := h.jsonAny(h.want(200, "GET", "/team/list", lead, nil)).([]any)
	if len(list) != 2 || list[0].(map[string]any)["team_id"] != "t-a" || list[1].(map[string]any)["team_id"] != "t-b" {
		t.Fatalf("team admin /team/list: %v", list)
	}
	paged := h.ok("GET", "/team/list?limit=1&offset=1", lead, nil)
	if paged["total"].(float64) != 2 || len(paged["data"].([]any)) != 1 || paged["data"].([]any)[0].(map[string]any)["team_id"] != "t-b" {
		t.Fatalf("team admin paged /team/list: %v", paged)
	}
	if all := h.jsonAny(h.want(200, "GET", "/team/list", masterKey, nil)).([]any); len(all) != 3 {
		t.Fatalf("master /team/list: %d", len(all))
	}
	for _, key := range []string{plain, cKey} {
		if r := h.do("GET", "/team/list", key, nil); r.Status != 403 {
			t.Fatalf("non-admin /team/list: %d", r.Status)
		}
	}

	// ---- /key/info for the keys of administered teams, live and deleted, and nothing else
	if info := h.ok("GET", "/key/info?key="+aHash, lead, nil); info["info"].(map[string]any)["key_alias"] != "a-key" {
		t.Fatalf("team admin reading its team's key: %v", info)
	}
	for name, hash := range map[string]string{"member-only team": cHash, "no team": loneHash, "unknown": strings.Repeat("ab", 32)} {
		r := h.do("GET", "/key/info?key="+hash, lead, nil)
		if r.Status != 403 {
			t.Fatalf("team admin reading a key of %s: %d %s", name, r.Status, r.Body)
		}
	}
	if r := h.do("GET", "/key/info?key="+aHash, plain, nil); r.Status != 403 {
		t.Fatalf("plain member reading a team key: %d", r.Status)
	}
	h.ok("POST", "/key/delete", masterKey, map[string]any{"keys": []string{aHash, cHash}})
	if r := h.do("GET", "/key/info?key="+aHash, lead, nil); r.Status != 200 || !strings.Contains(string(r.Body), "a-key") {
		t.Fatalf("team admin reading the tombstone of its team's key: %d %s", r.Status, r.Body)
	}
	if r := h.do("GET", "/key/info?key="+cHash, lead, nil); r.Status != 403 {
		t.Fatalf("team admin reading another team's tombstone: %d", r.Status)
	}
	if own := h.ok("GET", "/key/info", lead, nil); own["info"].(map[string]any)["key_alias"] != "lead-key" {
		t.Fatalf("own key info: %v", own)
	}

	// ---- what the team may call, without endpoints, credentials or prices
	ti := h.do("GET", "/team/info?team_id=t-a", lead, nil)
	if ti.Status != 200 {
		t.Fatalf("team info: %d %s", ti.Status, ti.Body)
	}
	var ids []string
	for _, m := range ti.JSON(t)["available_models"].([]any) {
		mm := m.(map[string]any)
		ids = append(ids, mm["id"].(string)+":"+mm["mode"].(string))
		for k := range mm {
			if k != "id" && k != "mode" && k != "access_groups" {
				t.Fatalf("available_models exposes %q", k)
			}
		}
	}
	if strings.Join(ids, ",") != "chat-ok:chat,embed:embedding" {
		t.Fatalf("available_models: %v", ids)
	}
	if strings.Contains(string(ti.Body), "good-key") || strings.Contains(string(ti.Body), h.up.URL) {
		t.Fatal("team info leaks a deployment endpoint or credential")
	}
	for _, path := range []string{"/model/info", "/access_group/list"} {
		if r := h.do("GET", path, lead, nil); r.Status != 403 {
			t.Fatalf("team admin on %s: %d", path, r.Status)
		}
	}
}

func TestBudgetDeleteGuardAndListPaging(t *testing.T) {
	h := newTunedHarness(t, "", "", "")
	h.ok("POST", "/budget/new", masterKey, map[string]any{"budget_id": "gold", "max_budget": 5})
	h.ok("POST", "/budget/new", masterKey, map[string]any{"budget_id": "unused", "max_budget": 1})
	for _, id := range []string{"acme-1", "acme-2", "Beta 公司"} {
		body := map[string]any{"user_id": id}
		if strings.HasPrefix(id, "acme") {
			body["budget_id"] = "gold"
		}
		h.ok("POST", "/customer/new", masterKey, body)
	}
	// a referenced budget is not deleted, and the customers keep their limit
	r := h.do("POST", "/budget/delete", masterKey, map[string]any{"id": "gold"})
	if r.Status != 409 || !strings.Contains(string(r.Body), "2") {
		t.Fatalf("deleting a referenced budget: %d %s", r.Status, r.Body)
	}
	if c := h.ok("GET", "/customer/info?end_user_id=acme-1", masterKey, nil); c["budget_id"] != "gold" || c["litellm_budget_table"].(map[string]any)["max_budget"].(float64) != 5 {
		t.Fatalf("customer after the refused delete: %v", c)
	}
	h.ok("POST", "/budget/delete", masterKey, map[string]any{"id": "unused"})
	if r := h.do("POST", "/budget/delete", masterKey, map[string]any{"id": "unused"}); r.Status != 404 {
		t.Fatalf("deleting a missing budget: %d", r.Status)
	}
	h.ok("POST", "/customer/delete", masterKey, map[string]any{"user_ids": []string{"acme-1", "acme-2"}})
	h.ok("POST", "/budget/delete", masterKey, map[string]any{"id": "gold"})

	// lists: LiteLLM's bare array without paging parameters, {data,total} with them
	h.ok("POST", "/customer/new", masterKey, map[string]any{"user_id": "acme-3"})
	if bare := h.jsonAny(h.want(200, "GET", "/customer/list", masterKey, nil)).([]any); len(bare) != 2 {
		t.Fatalf("bare customer list: %d", len(bare))
	}
	pg := h.ok("GET", "/customer/list?limit=1&offset=0", masterKey, nil)
	if pg["total"].(float64) != 2 || len(pg["data"].([]any)) != 1 {
		t.Fatalf("paged customer list: %v", pg)
	}
	for search, want := range map[string]int{"ACME": 1, "公司": 1, "%": 0, "_": 0, "nobody": 0} {
		got := h.ok("GET", "/customer/list?search="+strings.ReplaceAll(search, "%", "%25"), masterKey, nil)
		if int(got["total"].(float64)) != want || len(got["data"].([]any)) != want {
			t.Fatalf("customer search %q: %v", search, got)
		}
	}
	h.ok("POST", "/budget/new", masterKey, map[string]any{"budget_id": "b-one", "max_budget": 1})
	h.ok("POST", "/budget/new", masterKey, map[string]any{"budget_id": "b-two", "max_budget": 2})
	if bare := h.jsonAny(h.want(200, "GET", "/budget/list", masterKey, nil)).([]any); len(bare) != 2 {
		t.Fatalf("bare budget list: %d", len(bare))
	}
	bp := h.ok("GET", "/budget/list?limit=1&search=B-T", masterKey, nil)
	if bp["total"].(float64) != 1 || bp["data"].([]any)[0].(map[string]any)["budget_id"] != "b-two" {
		t.Fatalf("budget search: %v", bp)
	}
}

func TestAccessGroupSourceAndModelInfoGroups(t *testing.T) {
	h := newTunedHarness(t, "", "", "")
	modelNew(h, "tagged-model", "tag-key", nil, map[string]any{"access_groups": []string{"by-tag"}})
	h.ok("POST", "/access_group/new", masterKey, map[string]any{"access_group": "managed-g", "model_names": []string{"chat-ok"}})
	sources := map[string]any{}
	for _, g := range h.ok("GET", "/access_group/list", masterKey, nil)["access_groups"].([]any) {
		m := g.(map[string]any)
		sources[m["access_group"].(string)] = m["source"]
		if m["editable"] != (m["source"] != "tag") {
			t.Fatalf("editable flag: %v", m)
		}
	}
	if sources["by-tag"] != "tag" || sources["managed-g"] != "managed" {
		t.Fatalf("sources: %v", sources)
	}
	for _, probe := range []struct{ method, path string }{{"PUT", "/access_group/by-tag/update"}, {"DELETE", "/access_group/by-tag/delete"}} {
		r := h.do(probe.method, probe.path, masterKey, map[string]any{"model_names": []string{"chat-ok"}})
		if r.Status != 400 || !strings.Contains(string(r.Body), "model_info.access_groups") {
			t.Fatalf("%s on a tag-defined group: %d %s", probe.path, r.Status, r.Body)
		}
	}
	if r := h.do("DELETE", "/access_group/no-such/delete", masterKey, nil); r.Status != 404 {
		t.Fatalf("deleting an unknown group: %d", r.Status)
	}
	if r := h.do("DELETE", "/access_group/managed-g/delete", masterKey, nil); r.Status != 200 {
		t.Fatalf("deleting a managed group: %d %s", r.Status, r.Body)
	}
	found := false
	for _, d := range h.ok("GET", "/model/info", masterKey, nil)["data"].([]any) {
		m := d.(map[string]any)
		groups, isList := m["model_info"].(map[string]any)["access_groups"].([]any)
		if !isList {
			t.Fatalf("model_info.access_groups must always be a list: %v", m["model_info"])
		}
		if m["model_name"] == "tagged-model" {
			found = len(groups) == 1 && groups[0] == "by-tag"
		}
	}
	if !found {
		t.Fatal("/model/info does not report the deployment's access groups")
	}
}
