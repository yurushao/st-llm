package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"stllm/internal/core"
)

func errType(t *testing.T, r resp) string {
	t.Helper()
	e, _ := r.JSON(t)["error"].(map[string]any)
	s, _ := e["type"].(string)
	return s
}

func (h *harness) list(path, key string) []map[string]any {
	h.t.Helper()
	r := h.do("GET", path, key, nil)
	if r.Status != 200 {
		h.t.Fatalf("GET %s: %d %s", path, r.Status, r.Body)
	}
	arr, ok := h.jsonAny(r).([]any)
	if !ok {
		h.t.Fatalf("GET %s: not an array: %s", path, r.Body)
	}
	out := make([]map[string]any, len(arr))
	for i := range arr {
		out[i] = arr[i].(map[string]any)
	}
	return out
}

func projectIDs(list []map[string]any) string {
	ids := make([]string, len(list))
	for i, p := range list {
		ids[i], _ = p["project_id"].(string)
	}
	return strings.Join(ids, ",")
}

func (h *harness) auditActions(target string) map[string]int {
	h.t.Helper()
	out := map[string]int{}
	data, _ := h.ok("GET", "/audit/logs?limit=1000", masterKey, nil)["data"].([]any)
	for _, d := range data {
		m := d.(map[string]any)
		if m["target_id"] == target {
			out[m["action"].(string)]++
		}
	}
	return out
}

// TestProjectHierarchy walks the hierarchy with the master key: project under a team, keys in the project,
// model caps and their check order, block, detach / reassign, delete rules and the cascade from the team.
func TestProjectHierarchy(t *testing.T) {
	h := newHarness(t, "")
	h.ok("POST", "/team/new", masterKey, map[string]any{"team_id": "t1", "models": []string{"chat-ok", "lb"}})
	h.ok("POST", "/team/new", masterKey, map[string]any{"team_id": "t2"})

	// ---- creating projects ----
	p := h.ok("POST", "/project/new", masterKey, map[string]any{"team_id": "t1", "project_alias": "搜索助手", "description": "d",
		"models": []string{"chat-ok"}, "metadata": map[string]any{"use_case": "SNOW-1"}, "tags": []string{"prod"},
		"model_max_budget": map[string]any{}, "budget_id": nil})
	pid, _ := p["project_id"].(string)
	if !strings.HasPrefix(pid, "proj-") || p["team_id"] != "t1" || p["project_alias"] != "搜索助手" || p["blocked"] != false ||
		p["spend"] != 0.0 || p["budget_id"] != "project:"+pid || p["created_by"] != "master" || p["max_budget"] != nil {
		t.Fatalf("/project/new response: %v", p)
	}
	if md := p["metadata"].(map[string]any); md["use_case"] != "SNOW-1" || len(md["tags"].([]any)) != 1 {
		t.Fatalf("metadata / tags: %v", p["metadata"])
	}
	h.ok("POST", "/project/new", masterKey, map[string]any{"project_id": "p-inherit", "team_id": "t1", "models": []string{"all-team-models"}})
	h.ok("POST", "/project/new", masterKey, map[string]any{"project_id": "p-t2", "team_id": "t2"})
	for name, tc := range map[string]struct {
		status int
		body   map[string]any
	}{
		"no team":             {400, map[string]any{"project_alias": "x"}},
		"unknown team":        {404, map[string]any{"team_id": "nope"}},
		"model beyond team":   {400, map[string]any{"team_id": "t1", "models": []string{"claude"}}},
		"wildcard beyond":     {400, map[string]any{"team_id": "t1", "models": []string{"all-proxy-models"}}},
		"duplicate id":        {409, map[string]any{"team_id": "t1", "project_id": "p-inherit"}},
		"bad id":              {400, map[string]any{"team_id": "t1", "project_id": "a b"}},
		"unknown field":       {400, map[string]any{"team_id": "t1", "cn_only": true}},
		"unsupported limit":   {400, map[string]any{"team_id": "t1", "model_max_budget": map[string]any{"chat-ok": 1}}},
		"unsupported budget":  {400, map[string]any{"team_id": "t1", "budget_id": "b1"}},
		"negative rpm":        {400, map[string]any{"team_id": "t1", "rpm_limit": -1}},
		"limit in metadata":   {400, map[string]any{"team_id": "t1", "metadata": map[string]any{"model_rpm_limit": map[string]any{"chat-ok": 1}}}},
		"bad model limit map": {400, map[string]any{"team_id": "t1", "model_rpm_limit": []int{1}}},
	} {
		if r := h.do("POST", "/project/new", masterKey, tc.body); r.Status != tc.status {
			t.Fatalf("%s: got %d, want %d: %s", name, r.Status, tc.status, r.Body)
		}
	}
	if all := h.list("/project/list", masterKey); len(all) != 3 {
		t.Fatalf("a refused /project/new left a project behind: %s", projectIDs(all))
	}

	// ---- keys in a project ----
	key, hash := h.genKey(map[string]any{"team_id": "t1", "project_id": pid, "key_alias": "in-project"})
	info := h.ok("GET", "/key/info?key="+hash, masterKey, nil)["info"].(map[string]any)
	if info["project_id"] != pid || info["team_id"] != "t1" || info["project_alias"] != "搜索助手" || info["organization_id"] != nil {
		t.Fatalf("/key/info of a project key: %v", info)
	}
	plainKey, plainHash := h.genKey(map[string]any{"team_id": "t1"})
	if pi := h.ok("GET", "/key/info?key="+plainHash, masterKey, nil)["info"].(map[string]any); pi["project_id"] != nil {
		t.Fatalf("a key without a project reports project_id %v", pi["project_id"])
	}
	if keys := h.ok("GET", "/key/list?project_id="+pid, masterKey, nil); keys["total"] != 1.0 || keys["keys"].([]any)[0].(map[string]any)["token"] != hash {
		t.Fatalf("/key/list by project: %v", keys)
	}
	if keys := h.ok("GET", "/key/list?team_id=t1", masterKey, nil); keys["total"] != 2.0 {
		t.Fatalf("/key/list by team: %v", keys["total"])
	}
	for name, tc := range map[string]struct {
		status int
		body   map[string]any
	}{
		"no team":              {400, map[string]any{"project_id": pid}},
		"another team":         {400, map[string]any{"team_id": "t2", "project_id": pid}},
		"unknown project":      {404, map[string]any{"team_id": "t1", "project_id": "nope"}},
		"model beyond project": {400, map[string]any{"team_id": "t1", "project_id": pid, "models": []string{"lb"}}},
	} {
		if r := h.do("POST", "/key/generate", masterKey, tc.body); r.Status != tc.status {
			t.Fatalf("key in project, %s: got %d, want %d: %s", name, r.Status, tc.status, r.Body)
		}
	}
	// The inheriting sentinel is accepted on a key of any project; the project narrows it on every request.
	sentinel, _ := h.genKey(map[string]any{"team_id": "t1", "project_id": pid, "models": []string{"all-team-models"}})

	// ---- model caps and the order of the checks ----
	if r := h.ask(key, "chat-ok"); r.Status != 200 {
		t.Fatalf("project key on a project model: %d %s", r.Status, r.Body)
	}
	if r := h.ask(key, "lb"); r.Status != 403 || errType(t, r) != "project_model_access_denied" {
		t.Fatalf("team model outside the project: %d %s", r.Status, r.Body)
	}
	if r := h.ask(sentinel, "lb"); r.Status != 403 || errType(t, r) != "project_model_access_denied" {
		t.Fatalf("all-team-models key in a narrower project: %d %s", r.Status, r.Body)
	}
	if r := h.ask(key, "claude"); r.Status != 403 || errType(t, r) != "team_model_access_denied" {
		t.Fatalf("model outside the team: the team must answer first: %d %s", r.Status, r.Body)
	}
	if r := h.ask(plainKey, "lb"); r.Status != 200 {
		t.Fatalf("a key outside the project is capped by it: %d %s", r.Status, r.Body)
	}
	inherit, _ := h.genKey(map[string]any{"team_id": "t1", "project_id": "p-inherit", "models": []string{"all-team-models"}})
	if r := h.ask(inherit, "lb"); r.Status != 200 {
		t.Fatalf("all-team-models project on a team model: %d %s", r.Status, r.Body)
	}
	if r := h.ask(inherit, "claude"); r.Status != 403 || errType(t, r) != "team_model_access_denied" || strings.Contains(string(r.Body), "project_model_access_denied") {
		t.Fatalf("all-team-models project outside the team: %d %s", r.Status, r.Body)
	}
	// Narrowing the team reaches the inheriting project (within the auth cache TTL).
	h.ok("POST", "/team/update", masterKey, map[string]any{"team_id": "t1", "models": []string{"chat-ok"}})
	eventually(t, "team change reaching the inheriting project", func() bool {
		r := h.ask(inherit, "lb")
		return r.Status == 403 && errType(t, r) == "team_model_access_denied"
	})
	h.ok("POST", "/team/update", masterKey, map[string]any{"team_id": "t1", "models": []string{"chat-ok", "lb"}})
	// Widening the project is held to the team; a valid change applies at once on this replica.
	h.want(400, "POST", "/project/update", masterKey, map[string]any{"project_id": pid, "models": []string{"chat-ok", "claude"}})
	h.ok("POST", "/project/update", masterKey, map[string]any{"project_id": pid, "models": []string{"chat-ok", "lb"}})
	if r := h.ask(key, "lb"); r.Status != 200 {
		t.Fatalf("project update did not reach the next request: %d %s", r.Status, r.Body)
	}
	h.ok("POST", "/project/update", masterKey, map[string]any{"project_id": pid, "models": []string{"chat-ok"}})

	// ---- block ----
	upd := h.ok("PATCH", "/project/update", masterKey, map[string]any{"project_id": pid, "blocked": true})
	if upd["blocked"] != true || upd["project_alias"] != "搜索助手" || len(upd["models"].([]any)) != 1 {
		t.Fatalf("a partial update changed other fields: %v", upd)
	}
	if r := h.ask(key, "chat-ok"); r.Status != 403 || !strings.Contains(string(r.Body), "Project="+pid+" is blocked") {
		t.Fatalf("blocked project: %d %s", r.Status, r.Body)
	}
	if r := h.ask(plainKey, "chat-ok"); r.Status != 200 {
		t.Fatalf("a blocked project stopped a key outside it: %d %s", r.Status, r.Body)
	}

	// ---- reassign / detach ----
	h.ok("POST", "/key/update", masterKey, map[string]any{"key": hash, "key_alias": "renamed"})
	h.ok("POST", "/key/update", masterKey, map[string]any{"key": hash, "project_id": pid}) // same project: not a change
	if r := h.want(400, "POST", "/key/update", masterKey, map[string]any{"key": hash, "project_id": "p-inherit"}); !strings.Contains(string(r.Body), "reassignment") {
		t.Fatalf("reassignment refusal: %s", r.Body)
	}
	h.want(400, "POST", "/key/update", masterKey, map[string]any{"key": hash, "team_id": "t2"}) // a project key cannot leave the project's team
	h.want(400, "POST", "/key/update", masterKey, map[string]any{"key": hash, "models": []string{"lb"}})
	if info = h.ok("GET", "/key/info?key="+hash, masterKey, nil)["info"].(map[string]any); info["project_id"] != pid || info["team_id"] != "t1" || info["key_alias"] != "renamed" {
		t.Fatalf("refused updates changed the key: %v", info)
	}
	det := h.ok("POST", "/key/update", masterKey, map[string]any{"key": hash, "project_id": nil})
	if v, present := det["project_id"]; !present || v != nil {
		t.Fatalf("detach response project_id = %v (present %v)", v, present)
	}
	if info = h.ok("GET", "/key/info?key="+hash, masterKey, nil)["info"].(map[string]any); info["project_id"] != nil || info["team_id"] != "t1" || info["key_alias"] != "renamed" {
		t.Fatalf("detached key: %v", info)
	}
	// Detached, the key answers to its own scope and the team's again — at once, although the project is blocked.
	if r := h.ask(key, "lb"); r.Status != 200 {
		t.Fatalf("detached key: %d %s", r.Status, r.Body)
	}
	h.ok("POST", "/key/update", masterKey, map[string]any{"key": hash, "project_id": nil}) // detaching twice is fine
	h.want(404, "POST", "/key/update", masterKey, map[string]any{"key": hash, "project_id": "nope"})
	h.want(400, "POST", "/key/update", masterKey, map[string]any{"key": hash, "project_id": "p-t2"})
	h.ok("POST", "/key/update", masterKey, map[string]any{"key": hash, "project_id": pid}) // attach a key that has none
	if r := h.ask(key, "chat-ok"); r.Status != 403 {
		t.Fatalf("re-attached to the blocked project: %d %s", r.Status, r.Body)
	}
	h.ok("POST", "/project/update", masterKey, map[string]any{"project_id": pid, "blocked": false})
	if r := h.ask(key, "chat-ok"); r.Status != 200 {
		t.Fatalf("unblocked project: %d %s", r.Status, r.Body)
	}
	// Rotation keeps the key in its project.
	rot := h.ok("POST", "/key/regenerate", masterKey, map[string]any{"key": hash})
	if rot["project_id"] != pid {
		t.Fatalf("rotated key lost its project: %v", rot["project_id"])
	}
	key, hash = rot["key"].(string), rot["token"].(string)
	if r := h.ask(key, "lb"); r.Status != 403 || errType(t, r) != "project_model_access_denied" {
		t.Fatalf("rotated key is no longer capped: %d %s", r.Status, r.Body)
	}

	// ---- info / list ----
	pi := h.ok("GET", "/project/info?project_id="+pid, masterKey, nil)
	if pi["key_count"] != 2.0 || pi["team_alias"] != nil || pi["organization_id"] != nil || pi["project_id"] != pid {
		t.Fatalf("/project/info: %v", pi)
	}
	h.want(404, "GET", "/project/info?project_id=nope", masterKey, nil)
	h.want(400, "GET", "/project/info", masterKey, nil)
	if l := h.list("/project/list?team_id=t1", masterKey); len(l) != 2 {
		t.Fatalf("/project/list by team: %s", projectIDs(l))
	}
	if pg := h.ok("GET", "/project/list?limit=2&offset=2", masterKey, nil); pg["total"] != 3.0 || len(pg["data"].([]any)) != 1 {
		t.Fatalf("paged /project/list: %v", pg)
	}

	// ---- moving a project ----
	r := h.want(400, "POST", "/project/update", masterKey, map[string]any{"project_id": pid, "team_id": "t2"})
	if !strings.Contains(string(r.Body), "Detach or delete them") {
		t.Fatalf("move with keys: %s", r.Body)
	}
	h.want(404, "POST", "/project/update", masterKey, map[string]any{"project_id": "p-t2", "team_id": "nope"})
	h.want(400, "POST", "/project/update", masterKey, map[string]any{"project_id": "p-t2", "team_id": ""})
	// The destination team's caps apply to the project as it arrives.
	h.ok("POST", "/project/update", masterKey, map[string]any{"project_id": "p-t2", "models": []string{"claude"}})
	h.want(400, "POST", "/project/update", masterKey, map[string]any{"project_id": "p-t2", "team_id": "t1"})
	h.ok("POST", "/project/update", masterKey, map[string]any{"project_id": "p-t2", "team_id": "t1", "models": []string{"lb"}})
	if got := h.ok("GET", "/project/info?project_id=p-t2", masterKey, nil); got["team_id"] != "t1" {
		t.Fatalf("moved project: %v", got)
	}

	// ---- deleting ----
	r = h.want(400, "DELETE", "/project/delete", masterKey, map[string]any{"project_ids": []string{pid}})
	if !strings.Contains(string(r.Body), "key(s) are associated") {
		t.Fatalf("delete with keys: %s", r.Body)
	}
	if rr := h.ask(key, "chat-ok"); rr.Status != 200 {
		t.Fatalf("a refused delete broke the project's keys: %d %s", rr.Status, rr.Body)
	}
	h.want(404, "POST", "/project/delete", masterKey, map[string]any{"project_ids": []string{"p-t2", "nope"}})
	if _, err := h.app.store.(core.ProjectStore).GetProject(context.Background(), "p-t2"); err != nil {
		t.Fatalf("a refused delete request deleted one of its projects: %v", err)
	}
	h.want(400, "POST", "/project/delete", masterKey, map[string]any{})
	h.want(400, "POST", "/project/delete", masterKey, map[string]any{"project_ids": []string{"p-t2"}, "force": true})
	del := h.do("DELETE", "/project/delete", masterKey, map[string]any{"project_ids": []string{"p-t2"}})
	var gone []map[string]any
	if del.Status != 200 || json.Unmarshal(del.Body, &gone) != nil || len(gone) != 1 || gone[0]["project_id"] != "p-t2" {
		t.Fatalf("delete response: %d %s", del.Status, del.Body)
	}
	h.want(404, "GET", "/project/info?project_id=p-t2", masterKey, nil)
	// A deleted project's id starts from scratch when it is used again.
	h.ok("POST", "/project/new", masterKey, map[string]any{"project_id": "p-t2", "team_id": "t2"})

	// ---- audit and API description ----
	if a := h.auditActions(pid); a["project.new"] != 1 || a["project.update"] < 4 {
		t.Fatalf("audit of %s: %v", pid, a)
	}
	if a := h.auditActions("p-t2"); a["project.delete"] != 1 || a["project.new"] != 2 {
		t.Fatalf("audit of p-t2: %v", a)
	}
	paths := h.ok("GET", "/openapi.json", masterKey, nil)["paths"].(map[string]any)
	for _, p := range []string{"/project/new", "/project/update", "/project/delete", "/project/info", "/project/list", "/project/daily/activity"} {
		if paths[p] == nil {
			t.Fatalf("/openapi.json does not list %s", p)
		}
	}

	// ---- the team takes its projects (and keys) with it ----
	res := h.ok("POST", "/team/delete", masterKey, map[string]any{"team_ids": []string{"t1"}})
	if res["deleted_keys"] != 4.0 { // the rotated project key, the plain one, the sentinel one and the inheriting one
		t.Fatalf("team delete: %v", res)
	}
	h.want(404, "GET", "/project/info?project_id="+pid, masterKey, nil)
	if l := h.list("/project/list", masterKey); projectIDs(l) != "p-t2" {
		t.Fatalf("projects after deleting team t1: %s", projectIDs(l))
	}
	if rr := h.ask(key, "chat-ok"); rr.Status != 401 {
		t.Fatalf("key of the deleted team: %d %s", rr.Status, rr.Body)
	}
	if bs := h.app.store.(core.BudgetStore); true {
		if _, err := bs.GetPool(context.Background(), core.ScopeProject, pid); err == nil {
			t.Fatal("the budget rows of a project survived its team")
		}
	}
	// A key left pointing at a project that is gone (rows changed behind the API) is refused, not uncapped.
	orphan, orphanHash := h.genKey(map[string]any{"team_id": "t2", "project_id": "p-t2"})
	if rr := h.ask(orphan, "chat-ok"); rr.Status != 200 {
		t.Fatalf("project key: %d %s", rr.Status, rr.Body)
	}
	k, err := h.app.store.GetKey(context.Background(), orphanHash)
	if err != nil {
		t.Fatal(err)
	}
	k.ProjectID = "vanished"
	if err := h.app.store.UpdateKey(context.Background(), k); err != nil {
		t.Fatal(err)
	}
	eventually(t, "key of a vanished project refused", func() bool {
		rr := h.ask(orphan, "chat-ok")
		return rr.Status == 403 && errCode(t, rr) == core.CodeKeyBlocked
	})
}

// TestProjectBudgetsLimitsAndAttribution covers the pooled budget (main, windows, soft), the caps against
// the team, rate limits shared by the project's keys, and where a project's spend shows up.
func TestProjectBudgetsLimitsAndAttribution(t *testing.T) {
	h := newHarness(t, "")
	h.ok("POST", "/team/new", masterKey, map[string]any{"team_id": "t1", "max_budget": 10, "rpm_limit": 100, "tpm_limit": 100000})
	h.ok("POST", "/team/new", masterKey, map[string]any{"team_id": "t2"})

	// ---- a project cannot be configured beyond its team ----
	for name, body := range map[string]map[string]any{
		"budget":     {"team_id": "t1", "max_budget": 10.5},
		"rpm":        {"team_id": "t1", "rpm_limit": 101},
		"tpm":        {"team_id": "t1", "tpm_limit": 100001},
		"model rpm":  {"team_id": "t1", "model_rpm_limit": map[string]any{"chat-ok": 101}},
		"soft>=max":  {"team_id": "t1", "max_budget": 5, "soft_budget": 5},
		"negative":   {"team_id": "t1", "max_budget": -1},
		"bad span":   {"team_id": "t1", "budget_duration": "soon"},
		"bad window": {"team_id": "t1", "budget_limits": []any{map[string]any{"budget_duration": "1d"}}},
	} {
		if r := h.do("POST", "/project/new", masterKey, body); r.Status != 400 {
			t.Fatalf("%s beyond the team: got %d: %s", name, r.Status, r.Body)
		}
	}
	p := h.ok("POST", "/project/new", masterKey, map[string]any{"project_id": "pb", "team_id": "t1", "max_budget": 10, "soft_budget": 1,
		"budget_duration": "30d", "rpm_limit": 100, "max_parallel_requests": 50})
	bt := p["litellm_budget_table"].(map[string]any)
	if p["max_budget"] != 10.0 || p["soft_budget"] != 1.0 || p["budget_duration"] != "30d" || p["budget_reset_at"] == nil ||
		p["rpm_limit"] != 100.0 || p["max_parallel_requests"] != 50.0 || bt["max_budget"] != 10.0 || bt["rpm_limit"] != 100.0 {
		t.Fatalf("project budget echo: %v", p)
	}
	h.want(400, "POST", "/project/update", masterKey, map[string]any{"project_id": "pb", "max_budget": 11})
	h.want(400, "POST", "/project/update", masterKey, map[string]any{"project_id": "pb", "rpm_limit": 500})
	if got := h.ok("GET", "/project/info?project_id=pb", masterKey, nil); got["max_budget"] != 10.0 || got["rpm_limit"] != 100.0 {
		t.Fatalf("a refused update changed the project: %v", got)
	}
	// A team tightened afterwards does not stand in the way of blocking (or renaming) the project, but any
	// change to a capped setting must leave the project within the team again.
	h.ok("POST", "/team/update", masterKey, map[string]any{"team_id": "t1", "max_budget": 4})
	h.ok("POST", "/project/update", masterKey, map[string]any{"project_id": "pb", "blocked": true, "project_alias": "paused"})
	h.want(400, "POST", "/project/update", masterKey, map[string]any{"project_id": "pb", "rpm_limit": 50})
	h.ok("POST", "/project/update", masterKey, map[string]any{"project_id": "pb", "blocked": false})
	h.ok("POST", "/team/update", masterKey, map[string]any{"team_id": "t1", "max_budget": 10})
	// A key inside a project cannot be given more than the project has.
	h.want(400, "POST", "/key/generate", masterKey, map[string]any{"team_id": "t1", "project_id": "pb", "max_budget": 10.5})
	k1, h1 := h.genKey(map[string]any{"team_id": "t1", "project_id": "pb", "max_budget": 10})
	h.want(400, "POST", "/key/update", masterKey, map[string]any{"key": h1, "max_budget": 11})
	k2, h2 := h.genKey(map[string]any{"team_id": "t1", "project_id": "pb"})
	outside, hOut := h.genKey(map[string]any{"team_id": "t1"})

	// ---- the budget is shared by the project's keys ----
	h.ok("POST", "/project/update", masterKey, map[string]any{"project_id": "pb", "max_budget": tiny, "soft_budget": nil})
	if r := h.ask(k1, "chat-ok"); r.Status != 200 {
		t.Fatalf("first request: %d %s", r.Status, r.Body)
	}
	blocked := h.blockedSoon(k2, "chat-ok")
	if !strings.Contains(string(blocked.Body), "Project=pb") {
		t.Fatalf("budget block does not name the project: %s", blocked.Body)
	}
	if r := h.ask(outside, "chat-ok"); r.Status != 200 {
		t.Fatalf("the project's budget stopped a key outside it: %d %s", r.Status, r.Body)
	}
	var spent float64
	eventually(t, "project spend on /project/info", func() bool {
		got := h.ok("GET", "/project/info?project_id=pb", masterKey, nil)
		spent, _ = got["spend"].(float64)
		return spent > 0 && got["total_spend"] == spent
	})
	// Clearing the limit keeps the counter.
	h.ok("POST", "/project/update", masterKey, map[string]any{"project_id": "pb", "max_budget": nil})
	if r := h.ask(k2, "chat-ok"); r.Status != 200 {
		t.Fatalf("after clearing the budget: %d %s", r.Status, r.Body)
	}
	if got := h.ok("GET", "/project/info?project_id=pb", masterKey, nil); got["max_budget"] != nil || num(got["spend"]) < spent {
		t.Fatalf("clearing the limit lost the spend: %v", got)
	}

	// ---- budget windows ----
	h.ok("POST", "/project/new", masterKey, map[string]any{"project_id": "pw", "team_id": "t2", "budget_limits": []any{
		map[string]any{"budget_duration": "30s", "max_budget": tiny}, map[string]any{"budget_duration": "1d", "max_budget": 100}}})
	w1, _ := h.genKey(map[string]any{"team_id": "t2", "project_id": "pw"})
	w2, _ := h.genKey(map[string]any{"team_id": "t2", "project_id": "pw"})
	if r := h.ask(w1, "chat-ok"); r.Status != 200 {
		t.Fatalf("first request: %d %s", r.Status, r.Body)
	}
	if r := h.blockedSoon(w2, "chat-ok"); !strings.Contains(string(r.Body), "over 30s budget") {
		t.Fatalf("window block: %s", r.Body)
	}
	var ws map[string]map[string]any
	eventually(t, "window counters on /project/info", func() bool {
		ws = windowsIn(t, h.ok("GET", "/project/info?project_id=pw", masterKey, nil)["budget_limits"])
		return len(ws) == 2 && num(ws["30s"]["spend"]) > 0 && num(ws["1d"]["spend"]) > 0
	})
	if ws["30s"]["reset_at"] == nil || ws["30s"]["spend"] != ws["1d"]["spend"] {
		t.Fatalf("window state: %v", ws)
	}
	h.ok("POST", "/project/update", masterKey, map[string]any{"project_id": "pw", "budget_limits": []any{
		map[string]any{"budget_duration": "30s", "max_budget": 100}, map[string]any{"budget_duration": "1d", "max_budget": 100}}})
	if r := h.ask(w2, "chat-ok"); r.Status != 200 {
		t.Fatalf("after raising the window: %d %s", r.Status, r.Body)
	}
	if after := windowsIn(t, h.ok("GET", "/project/info?project_id=pw", masterKey, nil)["budget_limits"]); num(after["1d"]["spend"]) < num(ws["1d"]["spend"]) {
		t.Fatalf("reconfiguring the windows lost spend: %v", after)
	}
	h.ok("POST", "/project/update", masterKey, map[string]any{"project_id": "pw", "budget_limits": nil})
	if got := h.ok("GET", "/project/info?project_id=pw", masterKey, nil); got["budget_limits"] != nil {
		t.Fatalf("budget_limits not cleared: %v", got["budget_limits"])
	}

	// ---- rate limits are the project's, not each key's ----
	h.ok("POST", "/project/new", masterKey, map[string]any{"project_id": "pr", "team_id": "t2", "rpm_limit": 2})
	r1, _ := h.genKey(map[string]any{"team_id": "t2", "project_id": "pr"})
	r2, _ := h.genKey(map[string]any{"team_id": "t2", "project_id": "pr"})
	r3, _ := h.genKey(map[string]any{"team_id": "t2", "project_id": "pr"})
	if a, b := h.ask(r1, "chat-ok"), h.ask(r2, "chat-ok"); a.Status != 200 || b.Status != 200 {
		t.Fatalf("within the project's rpm: %d %d", a.Status, b.Status)
	}
	if r := h.ask(r3, "chat-ok"); r.Status != 429 {
		t.Fatalf("third request of the project in the minute: %d %s", r.Status, r.Body)
	}
	h.ok("POST", "/project/new", masterKey, map[string]any{"project_id": "pm", "team_id": "t2", "model_rpm_limit": map[string]any{"chat-ok": 1}})
	m1, _ := h.genKey(map[string]any{"team_id": "t2", "project_id": "pm"})
	m2, _ := h.genKey(map[string]any{"team_id": "t2", "project_id": "pm"})
	if r := h.ask(m1, "chat-ok"); r.Status != 200 {
		t.Fatalf("first request on the limited model: %d %s", r.Status, r.Body)
	}
	if r := h.ask(m2, "chat-ok"); r.Status != 429 {
		t.Fatalf("second request of the project on the limited model: %d %s", r.Status, r.Body)
	}
	if r := h.ask(m2, "lb"); r.Status != 200 {
		t.Fatalf("another model of the project: %d %s", r.Status, r.Body)
	}

	// ---- attribution ----
	var rows []map[string]any
	eventually(t, "log rows of project pb", func() bool {
		rows = h.logsBy("project_id=pb")
		return len(rows) >= 3
	})
	for _, row := range rows {
		if row["project_id"] != "pb" || (row["api_key"] != h1 && row["api_key"] != h2) || row["metadata"].(map[string]any)["user_api_key_project_id"] != "pb" {
			t.Fatalf("row in the project filter: %v", row)
		}
	}
	eventually(t, "log rows of the key outside", func() bool { return len(h.logsBy("api_key="+hOut)) == 1 })
	if row := h.logsBy("api_key=" + hOut)[0]; row["project_id"] != nil {
		t.Fatalf("a request outside any project carries project_id %v", row["project_id"])
	}
	var byProject map[string]map[string]any
	eventually(t, "summary by project", func() bool {
		byProject = map[string]map[string]any{}
		data, _ := h.ok("GET", "/spend/summary?group_by=project", masterKey, nil)["data"].([]any)
		for _, d := range data {
			m := d.(map[string]any)
			byProject[m["group"].(string)] = m
		}
		// pr: two served and one rate limited
		return num(byProject["pb"]["cost"]) > 0 && num(byProject["pw"]["cost"]) > 0 && num(byProject[""]["requests"]) >= 1 &&
			num(byProject["pr"]["requests"]) == 3 && num(byProject["pm"]["requests"]) == 3
	})
	if num(byProject["pr"]["failures"]) != 1 {
		t.Fatalf("summary of pr: %v", byProject["pr"])
	}
	// The project's stored spend equals the cost of its paid log rows.
	eventually(t, "project spend equals its log rows", func() bool {
		info := h.ok("GET", "/project/info?project_id=pb", masterKey, nil)
		var cost float64
		for _, row := range h.logsBy("project_id=pb") {
			cost += num(row["cost"])
		}
		return cost > 0 && near9(num(info["total_spend"]), cost)
	})
	for _, lp := range h.list("/project/list?team_id=t1", masterKey) {
		if lp["project_id"] == "pb" && num(lp["spend"]) <= 0 {
			t.Fatalf("/project/list does not show the project's spend: %v", lp)
		}
	}
	// The daily rollup has the project as entity.
	today := logDay(h)
	act := h.ok("GET", "/project/daily/activity?start_date="+today+"&end_date="+today, masterKey, nil)
	results := act["results"].([]any)
	if len(results) != 1 {
		t.Fatalf("/project/daily/activity: %v", act)
	}
	ents := results[0].(map[string]any)["breakdown"].(map[string]any)["entities"].(map[string]any)
	for _, pid := range []string{"pb", "pw", "pr", "pm"} {
		if ents[pid] == nil {
			t.Fatalf("project %s missing from the daily entities: %v", pid, ents)
		}
	}
	pbEnt := ents["pb"].(map[string]any)
	if keys := pbEnt["api_key_breakdown"].(map[string]any); keys[h1] == nil || keys[h2] == nil || keys[hOut] != nil {
		t.Fatalf("key breakdown of pb: %v", keys)
	}
	if m := pbEnt["metrics"].(map[string]any); num(m["spend"]) <= 0 || num(m["api_requests"]) < 3 {
		t.Fatalf("daily metrics of pb: %v", m)
	}
	one := h.ok("GET", "/project/daily/activity?project_id=pr&start_date="+today+"&end_date="+today, masterKey, nil)
	oneEnts := one["results"].([]any)[0].(map[string]any)["breakdown"].(map[string]any)["entities"].(map[string]any)
	if len(oneEnts) != 1 || num(oneEnts["pr"].(map[string]any)["metrics"].(map[string]any)["api_requests"]) != 3 {
		t.Fatalf("daily activity of one project: %v", oneEnts)
	}
	// The team's own report is unchanged by the project buckets: every request counted once.
	team := h.ok("GET", "/team/daily/activity?team_ids=t2&start_date="+today+"&end_date="+today, masterKey, nil)
	t2Logs := float64(len(h.logsBy("team_id=t2")))
	if got := num(team["metadata"].(map[string]any)["total_api_requests"]); got != t2Logs {
		t.Fatalf("team activity counts %v requests, the log has %v", got, t2Logs)
	}

	// ---- exactly once: rows delivered to the store again (what a spool replay does) change nothing ----
	before := h.ok("GET", "/project/info?project_id=pb", masterKey, nil)
	logs, _, err := h.app.store.QueryLogs(context.Background(), core.LogFilter{ProjectID: "pb", Page: core.Page{Limit: 100}})
	if err != nil || len(logs) == 0 {
		t.Fatalf("read back the project's rows: %d %v", len(logs), err)
	}
	for i := range logs {
		l := logs[i]
		l.Charges = []core.Charge{{Kind: core.ScopeProject, ID: "pb"}}
		h.app.recorder.Record(&l)
	}
	marker, _ := h.genKey(nil) // a later request, to know the recorder flushed past the duplicates
	h.ask(marker, "chat-ok")
	eventually(t, "recorder flushed", func() bool { return len(h.logsBy("api_key="+h.app.suite.HashKey(marker))) == 1 })
	after := h.ok("GET", "/project/info?project_id=pb", masterKey, nil)
	if after["spend"] != before["spend"] || after["total_spend"] != before["total_spend"] {
		t.Fatalf("duplicate delivery changed the project's spend: %v -> %v", before["total_spend"], after["total_spend"])
	}
	again := h.ok("GET", "/project/daily/activity?project_id=pb&start_date="+today+"&end_date="+today, masterKey, nil)
	if got := num(again["metadata"].(map[string]any)["total_api_requests"]); got != float64(len(logs)) {
		t.Fatalf("duplicate delivery changed the rollup: %v requests, %d rows", got, len(logs))
	}
}

func near9(a, b float64) bool {
	d := a - b
	return d < 1e-9 && d > -1e-9
}

// logDay returns the calendar day (gateway timezone) of the newest log row.
func logDay(h *harness) string {
	h.t.Helper()
	logs, _, err := h.app.store.QueryLogs(context.Background(), core.LogFilter{Page: core.Page{Limit: 1}})
	if err != nil || len(logs) == 0 {
		h.t.Fatalf("no log rows: %v", err)
	}
	return logs[0].Day
}

// TestProjectDelegatedAuthority: who may do what with projects, and what nobody may do through them.
//
//	team-a (models: chat-ok, lb; budget 10; rpm 100)   admin: alice   member: bob, root (proxy_admin), dual
//	team-b                                             admin: carol, dual
func TestProjectDelegatedAuthority(t *testing.T) {
	o := newOrg(t)
	h := o.h
	h.ok("POST", "/project/new", masterKey, map[string]any{"project_id": "pa", "team_id": "team-a", "models": []string{"chat-ok"}})
	h.ok("POST", "/project/new", masterKey, map[string]any{"project_id": "pb", "team_id": "team-b"})
	dual, _ := h.genKey(map[string]any{"user_id": "dual"})
	root, _ := h.genKey(map[string]any{"user_id": "root"})

	// ---- the team administrator: full control inside its team, bounded by the team ----
	created := h.ok("POST", "/project/new", o.adminA, map[string]any{"project_alias": "alice 的项目", "max_budget": 5}) // sole team: implied
	mine, _ := created["project_id"].(string)
	if created["team_id"] != "team-a" || mine == "" {
		t.Fatalf("project created by the team admin: %v", created)
	}
	h.want(403, "POST", "/project/new", o.adminA, map[string]any{"team_id": "team-b"})
	h.want(403, "POST", "/project/new", o.adminA, map[string]any{"team_id": "no-such-team"}) // same answer as a foreign team
	for name, body := range map[string]map[string]any{
		"budget beyond the team": {"project_id": mine, "max_budget": 10.5},
		"models beyond the team": {"project_id": mine, "models": []string{"claude"}},
		"all models":             {"project_id": mine, "models": []string{"all-proxy-models"}},
		"rpm beyond the team":    {"project_id": mine, "rpm_limit": 101},
	} {
		h.want(400, "POST", "/project/update", o.adminA, body).JSON(t)
		_ = name
	}
	upd := h.ok("POST", "/project/update", o.adminA, map[string]any{"project_id": mine, "max_budget": 10, "models": []string{"lb"}, "blocked": true})
	if upd["max_budget"] != 10.0 || upd["blocked"] != true || upd["updated_by"] == "master" {
		t.Fatalf("update by the team admin: %v", upd)
	}
	h.ok("POST", "/project/update", o.adminA, map[string]any{"project_id": mine, "blocked": false})
	// Outside its team: refused, with the same answer whether or not the project exists.
	foreign := h.want(403, "POST", "/project/update", o.adminA, map[string]any{"project_id": "pb", "blocked": true})
	unknown := h.want(403, "POST", "/project/update", o.adminA, map[string]any{"project_id": "no-such-project", "blocked": true})
	if string(foreign.JSON(t)["error"].(map[string]any)["message"].(string)) != unknown.JSON(t)["error"].(map[string]any)["message"].(string) {
		t.Fatalf("a foreign project is distinguishable from a missing one:\n%s\n%s", foreign.Body, unknown.Body)
	}
	h.want(403, "GET", "/project/info?project_id=pb", o.adminA, nil)
	h.want(403, "GET", "/project/info?project_id=no-such-project", o.adminA, nil)
	h.want(403, "GET", "/project/list?team_id=team-b", o.adminA, nil)
	if l := h.list("/project/list", o.adminA); len(l) != 2 || strings.Contains(projectIDs(l), "pb") {
		t.Fatalf("the team admin's list: %s", projectIDs(l))
	}
	// A project cannot be moved by someone without rights on both teams — in either direction.
	h.want(403, "POST", "/project/update", o.adminA, map[string]any{"project_id": mine, "team_id": "team-b"})
	h.want(403, "POST", "/project/update", o.adminB, map[string]any{"project_id": mine, "team_id": "team-b"})
	h.want(403, "POST", "/project/update", o.adminA, map[string]any{"project_id": "pb", "team_id": "team-a"})
	h.want(403, "POST", "/project/update", dual, map[string]any{"project_id": "pb", "team_id": "team-a"}) // admin of b, only a member of a
	if got := h.ok("GET", "/project/info?project_id=pb", masterKey, nil); got["team_id"] != "team-b" || got["blocked"] != false {
		t.Fatalf("refused requests changed project pb: %v", got)
	}
	if got := h.ok("GET", "/project/info?project_id="+mine, masterKey, nil); got["team_id"] != "team-a" {
		t.Fatalf("refused requests moved the project: %v", got)
	}

	// ---- keys in projects, minted by the team administrator ----
	gen := h.ok("POST", "/key/generate", o.adminA, map[string]any{"team_id": "team-a", "project_id": "pa"})
	pk, pkHash := gen["key"].(string), gen["token"].(string)
	if gen["project_id"] != "pa" {
		t.Fatalf("key minted in a project: %v", gen)
	}
	if r := h.ask(pk, "lb"); r.Status != 403 || errType(t, r) != "project_model_access_denied" {
		t.Fatalf("key minted by the team admin is not capped by the project: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/key/generate", o.adminA, map[string]any{"team_id": "team-a", "project_id": "pb"}); r.Status != 400 {
		t.Fatalf("team admin minting into another team's project: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/key/generate", o.adminA, map[string]any{"team_id": "team-b", "project_id": "pb"}); r.Status != 403 {
		t.Fatalf("team admin minting in another team: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/key/generate", o.adminA, map[string]any{"team_id": "team-a", "project_id": "pa", "models": []string{"lb"}}); r.Status != 400 {
		t.Fatalf("key beyond its project: %d %s", r.Status, r.Body)
	}
	h.ok("POST", "/key/update", o.adminA, map[string]any{"key": pkHash, "project_id": nil})
	h.ok("POST", "/key/update", o.adminA, map[string]any{"key": pkHash, "project_id": mine})
	h.want(400, "POST", "/key/update", o.adminA, map[string]any{"key": pkHash, "project_id": "pa"}) // reassignment
	bKey := o.teamKey("team-b", nil)
	h.want(403, "POST", "/key/update", o.adminA, map[string]any{"key": bKey, "project_id": "pa"})
	if keys := h.ok("GET", "/key/list?project_id="+mine, o.adminA, nil); keys["total"] != 1.0 {
		t.Fatalf("team admin listing the keys of its project: %v", keys["total"])
	}
	// The filter never widens a team administrator's view.
	if keys := h.ok("GET", "/key/list?project_id=pb", o.adminA, nil); keys["total"] != 0.0 {
		t.Fatalf("team admin listing the keys of a foreign project: %v", keys["total"])
	}
	// An ordinary key cannot attach itself (or anything) to a project.
	_, plainHash := h.genKey(map[string]any{"team_id": "team-a"})
	h.want(403, "POST", "/key/update", o.plain, map[string]any{"key": plainHash, "project_id": "pa"})
	h.want(403, "POST", "/key/update", o.member, map[string]any{"key": plainHash, "project_id": "pa"})
	h.want(403, "POST", "/key/generate", o.member, map[string]any{"team_id": "team-a", "project_id": "pa"})

	// ---- team members read, and only read ----
	if got := h.ok("GET", "/project/info?project_id=pa", o.member, nil); got["project_id"] != "pa" {
		t.Fatalf("member reading a project of its team: %v", got)
	}
	if l := h.list("/project/list", o.member); len(l) != 2 || strings.Contains(projectIDs(l), "pb") {
		t.Fatalf("the member's list: %s", projectIDs(l))
	}
	h.want(403, "GET", "/project/info?project_id=pb", o.member, nil)
	h.want(403, "GET", "/project/list?team_id=team-b", o.member, nil)
	for _, c := range []struct {
		method, path string
		body         any
	}{
		{"POST", "/project/new", map[string]any{"team_id": "team-a"}},
		{"POST", "/project/update", map[string]any{"project_id": "pa", "blocked": true}},
		{"PATCH", "/project/update", map[string]any{"project_id": "pa", "max_budget": 1}},
		{"POST", "/project/delete", map[string]any{"project_ids": []string{"pa"}}},
		{"DELETE", "/project/delete", map[string]any{"project_ids": []string{"pa"}}},
		{"GET", "/project/daily/activity?start_date=2026-01-01&end_date=2026-12-31", nil},
	} {
		h.want(403, c.method, c.path, o.member, c.body)
		h.want(403, c.method, c.path, o.plain, c.body)
	}
	// dual is a member of team-a (reads) and an administrator of team-b (manages there only).
	if l := h.list("/project/list", dual); len(l) != 3 {
		t.Fatalf("dual's list: %s", projectIDs(l))
	}
	h.want(403, "POST", "/project/update", dual, map[string]any{"project_id": "pa", "blocked": true})
	h.ok("POST", "/project/update", dual, map[string]any{"project_id": "pb", "description": "by dual"})

	// ---- nobody else ----
	for _, path := range []string{"/project/info?project_id=pa", "/project/list"} {
		h.want(403, "GET", path, o.plain, nil)
	}
	h.want(403, "GET", "/project/info?project_id=pa", o.adminB, nil)
	if l := h.list("/project/list", o.adminB); projectIDs(l) != "pb" {
		t.Fatalf("team-b admin's list: %s", projectIDs(l))
	}
	h.want(401, "GET", "/project/list", "sk-not-a-key-0123456789abcdef", nil)

	// ---- global authorities ----
	if l := h.list("/project/list", o.viewer); len(l) != 3 {
		t.Fatalf("viewer's list: %s", projectIDs(l))
	}
	h.ok("GET", "/project/info?project_id=pb", o.viewer, nil)
	h.want(403, "POST", "/project/update", o.viewer, map[string]any{"project_id": "pa", "blocked": true})
	h.want(403, "POST", "/project/new", o.viewer, map[string]any{"team_id": "team-a"})
	h.ok("POST", "/project/update", o.global, map[string]any{"project_id": "pb", "description": "by admin key"})
	h.ok("POST", "/project/update", root, map[string]any{"project_id": "pb", "description": "by proxy_admin user"})

	// ---- daily activity: a team administrator sees its teams' projects only ----
	if r := h.ask(pk, "lb"); r.Status != 200 { // pk now sits in "mine" (models: lb)
		t.Fatalf("request in the admin's project: %d %s", r.Status, r.Body)
	}
	bk, _ := h.genKey(map[string]any{"team_id": "team-b", "project_id": "pb"})
	if r := h.ask(bk, "chat-ok"); r.Status != 200 {
		t.Fatalf("request in team-b's project: %d %s", r.Status, r.Body)
	}
	eventually(t, "the project rows logged", func() bool {
		return len(h.logsBy("project_id="+mine)) == 1 && len(h.logsBy("project_id=pb")) == 1 && len(h.logsBy("project_id=pa")) == 1
	})
	today := logDay(h)
	q := "?start_date=" + today + "&end_date=" + today
	ents := func(key, extra string) map[string]any {
		t.Helper()
		act := h.ok("GET", "/project/daily/activity"+q+extra, key, nil)
		res := act["results"].([]any)
		if len(res) == 0 {
			return map[string]any{}
		}
		return res[0].(map[string]any)["breakdown"].(map[string]any)["entities"].(map[string]any)
	}
	if e := ents(masterKey, ""); e[mine] == nil || e["pb"] == nil {
		t.Fatalf("global daily activity: %v", e)
	}
	// (pa is there too: the request the project refused above was logged against it)
	if e := ents(o.adminA, ""); e[mine] == nil || e["pa"] == nil || e["pb"] != nil || len(e) != 2 {
		t.Fatalf("team-a admin's daily activity: %v", e)
	}
	if e := ents(o.adminA, "&project_ids=pb"); len(e) != 0 { // naming a foreign project yields nothing
		t.Fatalf("team-a admin asking for a foreign project: %v", e)
	}
	h.want(403, "GET", "/project/daily/activity"+q+"&team_ids=team-b", o.adminA, nil)
	h.want(403, "GET", "/project/daily/activity"+q+"&team_id=team-a,team-b", o.adminA, nil)
	if e := ents(o.adminA, "&team_ids=team-a"); e[mine] == nil {
		t.Fatalf("team-a admin, own team named: %v", e)
	}
	// The team administrator's log and summary views stay pinned to its team, project filter or not.
	if r := h.do("GET", "/spend/logs?limit=100&project_id=pb", o.adminA, nil); r.Status != 200 || len(r.JSON(t)["data"].([]any)) != 0 {
		t.Fatalf("team admin reading a foreign project's log rows: %d %s", r.Status, r.Body)
	}
	if r := h.do("GET", "/spend/logs?limit=100&project_id="+mine, o.adminA, nil); r.Status != 200 || len(r.JSON(t)["data"].([]any)) != 1 {
		t.Fatalf("team admin reading its own project's log rows: %d %s", r.Status, r.Body)
	}

	// ---- deleting ----
	h.want(403, "POST", "/project/delete", o.adminA, map[string]any{"project_ids": []string{"pa", "pb"}}) // one foreign id refuses all
	h.want(403, "POST", "/project/delete", o.adminA, map[string]any{"project_ids": []string{"pa", "no-such-project"}})
	if got := h.ok("GET", "/project/info?project_id=pa", masterKey, nil); got["project_id"] != "pa" {
		t.Fatal("a refused delete removed a project")
	}
	h.want(400, "POST", "/project/delete", o.adminA, map[string]any{"project_ids": []string{mine}}) // it has a key
	h.ok("POST", "/key/delete", o.adminA, map[string]any{"keys": []string{pkHash}})
	if r := h.do("DELETE", "/project/delete", o.adminA, map[string]any{"project_ids": []string{mine, "pa"}}); r.Status != 200 {
		t.Fatalf("team admin deleting its projects: %d %s", r.Status, r.Body)
	}
	if l := h.list("/project/list", o.adminA); len(l) != 0 {
		t.Fatalf("projects left after deletion: %s", projectIDs(l))
	}
	if a := h.auditActions(mine); a["project.new"] != 1 || a["project.update"] != 2 || a["project.delete"] != 1 {
		t.Fatalf("audit of the team admin's project: %v", a)
	}

	// ---- organization administrator: administrator of every team of its organization ----
	h.ok("POST", "/user/new", masterKey, map[string]any{"user_id": "olga"})
	h.ok("POST", "/organization/new", masterKey, map[string]any{"organization_id": "bu", "models": []string{"chat-ok"}})
	h.ok("POST", "/team/new", masterKey, map[string]any{"team_id": "t-bu", "organization_id": "bu", "models": []string{"chat-ok"}})
	h.ok("POST", "/organization/member_add", masterKey, map[string]any{"organization_id": "bu", "member": map[string]any{"user_id": "olga", "role": "org_admin"}})
	olga, _ := h.genKey(map[string]any{"user_id": "olga"})
	op := h.ok("POST", "/project/new", olga, map[string]any{"team_id": "t-bu", "project_id": "p-bu", "models": []string{"all-team-models"}})
	if op["team_id"] != "t-bu" {
		t.Fatalf("project created by the organization admin: %v", op)
	}
	h.want(400, "POST", "/project/update", olga, map[string]any{"project_id": "p-bu", "models": []string{"lb"}}) // beyond the team (and the organization)
	h.want(403, "POST", "/project/new", olga, map[string]any{"team_id": "team-a"})
	h.want(403, "GET", "/project/info?project_id=pb", olga, nil)
	ok, okHash := func() (string, string) {
		g := h.ok("POST", "/key/generate", olga, map[string]any{"team_id": "t-bu", "project_id": "p-bu"})
		return g["key"].(string), g["token"].(string)
	}()
	if r := h.ask(ok, "chat-ok"); r.Status != 200 {
		t.Fatalf("key minted by the organization admin: %d %s", r.Status, r.Body)
	}
	if info := h.ok("GET", "/key/info?key="+okHash, masterKey, nil)["info"].(map[string]any); info["organization_id"] != "bu" || info["project_id"] != "p-bu" {
		t.Fatalf("/key/info hierarchy: %v", info)
	}
	if got := h.ok("GET", "/project/info?project_id=p-bu", olga, nil); got["organization_id"] != "bu" || got["key_count"] != 1.0 {
		t.Fatalf("/project/info for the organization admin: %v", got)
	}
	// Removing the role removes the authority at once.
	h.ok("POST", "/organization/member_delete", masterKey, map[string]any{"organization_id": "bu", "user_id": "olga"})
	h.want(403, "POST", "/project/update", olga, map[string]any{"project_id": "p-bu", "blocked": true})
	h.want(403, "GET", "/project/info?project_id=p-bu", olga, nil)
}
