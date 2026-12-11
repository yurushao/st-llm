package server

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"stllm/internal/auth"
)

const policyGuardrails = `
guardrails:
  - { name: g-parent, type: keyword, default_on: false, keywords: [父词] }
  - { name: g-child, type: keyword, default_on: false, keywords: [子词] }
  - { name: g-extra, type: keyword, default_on: false, keywords: [加词] }
  - { name: g-default, type: keyword, keywords: [默认禁词] }
`

func (h *harness) newPolicy(body map[string]any) map[string]any {
	h.t.Helper()
	return h.ok("POST", "/policies", masterKey, body)
}

func (h *harness) attach(body map[string]any) string {
	h.t.Helper()
	return h.ok("POST", "/policies/attachments", masterKey, body)["attachment_id"].(string)
}

func headerSet(r resp, name string) map[string]bool {
	out := map[string]bool{}
	for _, n := range strings.Split(r.Header.Get(name), ",") {
		if n = strings.TrimSpace(n); n != "" {
			out[n] = true
		}
	}
	return out
}

// The LiteLLM contract (tests/e2e/guardrails/test_policy_inherited_guardrail_e2e.py): a child policy attached
// to a tag keeps the guardrails of its unconditional parent when only its own condition misses.
func TestPolicyInheritanceConditionAndTagAttachment(t *testing.T) {
	h := newHarness(t, policyGuardrails)
	key, _ := h.genKey(nil)
	parent := h.newPolicy(map[string]any{"policy_name": "parent", "guardrails_add": []string{"g-parent"}})
	if parent["policy_id"] == "" || parent["version_number"] != float64(1) || parent["version_status"] != "production" {
		t.Fatalf("create: %v", parent)
	}
	h.newPolicy(map[string]any{"policy_name": "child-miss", "inherit": "parent", "guardrails_add": []string{"g-child"},
		"condition": map[string]any{"model": "never-matches"}})
	h.newPolicy(map[string]any{"policy_name": "child-hit", "inherit": "parent", "guardrails_add": []string{"g-child"},
		"condition": map[string]any{"model": "chat-ok"}})
	h.attach(map[string]any{"policy_name": "child-miss", "tags": []string{"tag-miss"}})
	h.attach(map[string]any{"policy_name": "child-hit", "tags": []string{"tag-hit"}})

	chat := func(text string, tags ...string) resp {
		body := chatBody("chat-ok", text)
		if len(tags) > 0 {
			body["metadata"] = map[string]any{"tags": tags}
		}
		return h.do("POST", "/v1/chat/completions", key, body)
	}
	// no tag: no policy
	if r := chat("父词 子词"); r.Status != 200 || r.Header.Get(headerAppliedPolicies) != "" {
		t.Fatalf("untagged request: %d %s %v", r.Status, r.Body, r.Header)
	}
	// condition miss: the inherited parent guardrail blocks, the child's own does not run
	r := chat("这里有父词", "tag-miss")
	if r.Status != 400 || errCode(t, r) != "content_policy_violation" {
		t.Fatalf("parent guardrail did not block: %d %s", r.Status, r.Body)
	}
	if g := headerSet(r, headerAppliedGuardrails); !g["g-parent"] || g["g-child"] {
		t.Fatalf("applied guardrails: %v", r.Header)
	}
	if !headerSet(r, headerAppliedPolicies)["child-miss"] || !strings.Contains(r.Header.Get(headerPolicySources), "child-miss=tag:tag-miss") {
		t.Fatalf("policy headers: %v", r.Header)
	}
	if r := chat("这里有子词", "tag-miss"); r.Status != 200 {
		t.Fatalf("child guardrail ran although its condition missed: %d %s", r.Status, r.Body)
	}
	// condition match: both run
	r = chat("这里有子词", "tag-hit")
	if g := headerSet(r, headerAppliedGuardrails); r.Status != 400 || !g["g-parent"] || !g["g-child"] {
		t.Fatalf("child-hit: %d %v", r.Status, r.Header)
	}
	// default_on guardrails are untouched by policies
	if r := chat("默认禁词", "tag-hit"); r.Status != 400 {
		t.Fatalf("default guardrail: %d", r.Status)
	}
	// the tag header works too, and the stream path
	rs := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "父词", "stream", true), "X-Litellm-Tags", "tag-miss")
	if rs.Status != 400 {
		t.Fatalf("stream + header tag: %d %s", rs.Status, rs.Body)
	}
	// every data-plane surface goes through the same selection
	if r := h.do("POST", "/v1/messages", key, map[string]any{"model": "chat-ok", "max_tokens": 8, "metadata": map[string]any{"tags": []string{"tag-miss"}},
		"messages": []any{map[string]any{"role": "user", "content": "父词"}}}); r.Status != 400 {
		t.Fatalf("/v1/messages: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/responses", key, map[string]any{"model": "chat-ok", "input": "父词", "metadata": map[string]any{"tags": []string{"tag-miss"}}}); r.Status != 400 {
		t.Fatalf("/v1/responses: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/embeddings", key, map[string]any{"model": "embed", "input": "父词"}, "X-Stllm-Tags", "tag-miss"); r.Status != 400 && r.Status != 404 {
		// (404/400 unknown model when the base config has no embedding model: the selection is what is under test)
		t.Fatalf("/v1/embeddings: %d %s", r.Status, r.Body)
	}

	// the "why" view
	res := h.ok("POST", "/policies/resolve", masterKey, map[string]any{"model": "chat-ok", "tags": []string{"tag-miss"}})
	if got := strings.Join(anyStrings(res["effective_guardrails"]), ","); got != "g-parent" {
		t.Fatalf("resolve: %v", res)
	}
	mp := res["matched_policies"].([]any)[0].(map[string]any)
	chain := mp["inheritance_chain"].([]any)
	if mp["policy_name"] != "child-miss" || mp["matched_via"] != "tag:tag-miss" || len(chain) != 2 ||
		chain[1].(map[string]any)["reason"] != "condition" || chain[0].(map[string]any)["applied"] != true {
		t.Fatalf("resolve explanation: %v", mp)
	}
	why := map[string]string{}
	for _, g := range res["guardrails"].([]any) {
		m := g.(map[string]any)
		why[m["guardrail_name"].(string)] = strings.Join(anyStrings(m["sources"]), "|")
	}
	if why["g-default"] != "default_on" || !strings.Contains(why["g-parent"], "policy:child-miss (inherited from parent) via tag:tag-miss") {
		t.Fatalf("why: %v", why)
	}
}

func anyStrings(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, e := range list {
		s, _ := e.(string)
		out = append(out, s)
	}
	return out
}

func TestPolicyScopesNamedPoliciesAndFailClosed(t *testing.T) {
	h := newHarness(t, policyGuardrails)
	h.ok("POST", "/team/new", masterKey, map[string]any{"team_id": "t-health", "team_alias": "health-eu"})
	h.ok("POST", "/team/new", masterKey, map[string]any{"team_id": "t-other", "team_alias": "other"})
	health, _ := h.genKey(map[string]any{"team_id": "t-health", "key_alias": "health-app"})
	other, _ := h.genKey(map[string]any{"team_id": "t-other", "key_alias": "dev-key-1"})
	lone, _ := h.genKey(nil)

	h.newPolicy(map[string]any{"policy_name": "p-team", "guardrails_add": []string{"g-parent"}})
	h.newPolicy(map[string]any{"policy_name": "p-key", "guardrails_add": []string{"g-child"}})
	h.newPolicy(map[string]any{"policy_name": "p-model", "guardrails_add": []string{"g-extra"}})
	h.newPolicy(map[string]any{"policy_name": "p-bound", "guardrails_add": []string{"g-extra"}})
	h.attach(map[string]any{"policy_name": "p-team", "teams": []string{"health-*"}})
	h.attach(map[string]any{"policy_name": "p-key", "keys": []string{"dev-key-*"}})
	modelAtt := h.attach(map[string]any{"policy_name": "p-model", "models": []string{"gpt-3.5-*"}})

	blocked := func(key, model, text string, kv ...any) bool {
		t.Helper()
		r := h.do("POST", "/v1/chat/completions", key, chatBody(model, text, kv...))
		if r.Status != 200 && r.Status != 400 {
			t.Fatalf("unexpected %d %s", r.Status, r.Body)
		}
		return r.Status == 400
	}
	if !blocked(health, "chat-ok", "父词") || blocked(other, "chat-ok", "父词") || blocked(lone, "chat-ok", "父词") {
		t.Fatal("team scope")
	}
	if !blocked(other, "chat-ok", "子词") || blocked(health, "chat-ok", "子词") {
		t.Fatal("key scope")
	}
	// model scope: the requested name (here a gateway alias of chat-ok) matches; the plain name does not
	if !blocked(lone, "gpt-3.5-turbo", "加词") || blocked(lone, "chat-ok", "加词") {
		t.Fatal("model scope")
	}
	h.ok("DELETE", "/policies/attachments/"+modelAtt, masterKey, nil)
	if blocked(lone, "gpt-3.5-turbo", "加词") {
		t.Fatal("attachment deletion not applied at once")
	}

	// a request may add policies by name; it can never remove one
	if !blocked(lone, "chat-ok", "加词", "policies", []string{"p-bound"}) {
		t.Fatal("request policies")
	}
	if got := h.mock.LastBody("/chat/completions"); got["policies"] != nil {
		t.Fatalf("policies forwarded upstream: %v", got)
	}
	h.do("POST", "/v1/chat/completions", lone, chatBody("chat-ok", "ok", "policies", []string{"p-bound"}))
	if got := h.mock.LastBody("/chat/completions"); got["policies"] != nil {
		t.Fatalf("policies forwarded upstream: %v", got)
	}
	r := h.do("POST", "/v1/chat/completions", lone, chatBody("chat-ok", "x", "policies", []string{"no-such-policy"}))
	if r.Status != 400 || !strings.Contains(string(r.Body), "Policy not found") {
		t.Fatalf("unknown request policy: %d %s", r.Status, r.Body)
	}
	for _, bad := range []any{"p-bound", []any{1}, map[string]any{"p-bound": true}, []any{""}} {
		if r := h.do("POST", "/v1/chat/completions", lone, chatBody("chat-ok", "x", "policies", bad)); r.Status != 400 {
			t.Fatalf("malformed policies %v: %d", bad, r.Status)
		}
	}

	// bound by name on a key / team (an administrator's decision)
	bound, boundHash := h.genKey(map[string]any{"metadata": map[string]any{"policies": []string{"p-bound"}}})
	if !blocked(bound, "chat-ok", "加词") {
		t.Fatal("key metadata.policies")
	}
	h.ok("POST", "/team/update", masterKey, map[string]any{"team_id": "t-other", "metadata": map[string]any{"policies": []string{"p-bound"}}})
	eventually(t, "team metadata.policies", func() bool { return blocked(other, "chat-ok", "加词") })

	// fail closed: the bound policy disappears -> refused, not served unprotected
	h.want(409, "DELETE", "/policies/name/p-team/all-versions", masterKey, nil) // still attached
	h.ok("DELETE", "/policies/name/p-bound/all-versions", masterKey, nil)       // metadata bindings are not tracked
	r = h.do("POST", "/v1/chat/completions", bound, chatBody("chat-ok", "hello"))
	if r.Status != 503 || !strings.Contains(string(r.Body), "p-bound") {
		t.Fatalf("missing bound policy must fail closed: %d %s", r.Status, r.Body)
	}
	// ...until an administrator repairs the binding
	h.ok("POST", "/key/update", masterKey, map[string]any{"key": boundHash, "metadata": map[string]any{"policies": []string{}}})
	eventually(t, "key repaired", func() bool {
		return h.do("POST", "/v1/chat/completions", bound, chatBody("chat-ok", "hello")).Status == 200
	})

	// fail closed: a policy adds a guardrail that is no longer loaded on this replica
	eng := h.app.guard.Load()
	h.app.guard.Store(nil) // as if the guardrails had vanished out of band
	r = h.do("POST", "/v1/chat/completions", health, chatBody("chat-ok", "hello"))
	h.app.guard.Store(eng)
	if r.Status != 503 || !strings.Contains(string(r.Body), "g-parent") {
		t.Fatalf("missing guardrail must fail closed: %d %s", r.Status, r.Body)
	}
	if res := h.ok("POST", "/policies/resolve", masterKey, map[string]any{"team_id": "t-health"}); res["context"].(map[string]any)["team_alias"] != "health-eu" ||
		strings.Join(anyStrings(res["effective_guardrails"]), ",") != "g-parent" {
		t.Fatalf("resolve by team id: %v", res)
	}

	// non-model paths (MCP, helper calls) get the team / key scoped policies too
	set, gerr := h.app.guardsFor(&auth.Identity{TeamAlias: "health-eu"})
	if gerr != nil || strings.Join(set.Names(), ",") != "g-parent,g-default" {
		t.Fatalf("guardsFor: %v %v", set.Names(), gerr)
	}
	id := &auth.Identity{}
	id.Metadata = map[string]any{"policies": []any{"gone"}}
	if _, gerr := h.app.guardsFor(id); gerr == nil || gerr.Status != 503 {
		t.Fatalf("guardsFor must fail closed: %v", gerr)
	}
}

func TestPolicyVersions(t *testing.T) {
	h := newHarness(t, policyGuardrails)
	key, _ := h.genKey(nil)
	v1 := h.newPolicy(map[string]any{"policy_name": "pol", "guardrails_add": []string{"g-parent"}, "description": "v1"})
	h.attach(map[string]any{"policy_name": "pol", "scope": "*"})
	blocked := func(text string, kv ...any) bool {
		t.Helper()
		r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", text, kv...))
		return r.Status == 400
	}
	if !blocked("父词") || blocked("加词") {
		t.Fatal("v1 not in force")
	}
	// production versions are frozen
	id1 := v1["policy_id"].(string)
	if r := h.want(400, "PUT", "/policies/"+id1, masterKey, map[string]any{"guardrails_add": []string{}}); !strings.Contains(string(r.Body), "Only draft versions") {
		t.Fatalf("edit of production: %s", r.Body)
	}
	// new draft cloned from production
	v2 := h.ok("POST", "/policies/name/pol/versions", masterKey, map[string]any{})
	id2 := v2["policy_id"].(string)
	if v2["version_number"] != float64(2) || v2["version_status"] != "draft" || v2["parent_version_id"] != id1 ||
		strings.Join(anyStrings(v2["guardrails_add"]), ",") != "g-parent" || v2["description"] != "v1" {
		t.Fatalf("draft: %v", v2)
	}
	h.ok("PUT", "/policies/"+id2, masterKey, map[string]any{"guardrails_add": []string{"g-parent", "g-extra"}, "description": "v2"})
	h.want(400, "PUT", "/policies/"+id2, masterKey, map[string]any{"policy_name": "renamed"})
	if blocked("加词") {
		t.Fatal("a draft must not be in force")
	}
	// ...but a request may try it on itself (additive)
	if !blocked("加词", "policies", []string{"policy_" + id2}) {
		t.Fatal("draft named by id")
	}
	// draft -> production is refused; publish first
	h.want(400, "PUT", "/policies/"+id2+"/status", masterKey, map[string]any{"version_status": "production"})
	h.want(400, "PUT", "/policies/"+id2+"/status", masterKey, map[string]any{"version_status": "draft"})
	pub := h.ok("PUT", "/policies/"+id2+"/status", masterKey, map[string]any{"version_status": "published"})
	if pub["version_status"] != "published" || pub["published_at"] == nil || blocked("加词") {
		t.Fatalf("published: %v", pub)
	}
	h.want(400, "PUT", "/policies/"+id2, masterKey, map[string]any{"description": "x"}) // published is frozen
	cmp := h.ok("GET", "/policies/compare?version_a="+id1+"&version_b="+id2, masterKey, nil)
	if d := cmp["field_diffs"].(map[string]any); d["guardrails_add"] == nil || d["description"] == nil || d["inherit"] != nil {
		t.Fatalf("compare: %v", d)
	}
	prod := h.ok("PUT", "/policies/"+id2+"/status", masterKey, map[string]any{"version_status": "production"})
	if prod["version_status"] != "production" || !blocked("加词") || !blocked("父词") {
		t.Fatalf("promotion: %v", prod)
	}
	vs := h.ok("GET", "/policies/name/pol/versions", masterKey, nil)["versions"].([]any)
	if len(vs) != 2 || vs[0].(map[string]any)["version_status"] != "production" || vs[1].(map[string]any)["version_status"] != "published" ||
		vs[0].(map[string]any)["is_latest"] != true || vs[1].(map[string]any)["is_latest"] != false {
		t.Fatalf("versions: %v", vs)
	}
	// roll back: promote v1 again
	h.ok("PUT", "/policies/"+id1+"/status", masterKey, map[string]any{"version_status": "production"})
	if blocked("加词") || !blocked("父词") {
		t.Fatal("rollback")
	}
	// the version in force cannot be withdrawn while attached; other versions can be deleted
	h.want(409, "PUT", "/policies/"+id1+"/status", masterKey, map[string]any{"version_status": "published"})
	h.want(409, "DELETE", "/policies/"+id1, masterKey, nil)
	h.ok("DELETE", "/policies/"+id2, masterKey, nil)
	rg := h.ok("GET", "/policies/"+id1+"/resolved-guardrails", masterKey, nil)
	if strings.Join(anyStrings(rg["resolved_guardrails"]), ",") != "g-parent" || rg["policy_name"] != "pol" {
		t.Fatalf("resolved-guardrails: %v", rg)
	}
	list := h.ok("GET", "/policies/list?version_status=production", masterKey, nil)
	if list["total_count"] != float64(1) || list["policies"].([]any)[0].(map[string]any)["in_force"] != true {
		t.Fatalf("list: %v", list)
	}
	h.want(400, "GET", "/policies/list?version_status=bogus", masterKey, nil)
	// a draft that no longer validates cannot go live
	v3 := h.ok("POST", "/policies/name/pol/versions", masterKey, map[string]any{"source_policy_id": id1})
	id3 := v3["policy_id"].(string)
	h.want(400, "POST", "/policies/name/pol/versions", masterKey, map[string]any{"source_policy_id": "nope"})
	h.want(404, "POST", "/policies/name/absent/versions", masterKey, map[string]any{})
	h.ok("PUT", "/policies/"+id3+"/status", masterKey, map[string]any{"version_status": "published"})
	h.ok("PUT", "/policies/"+id3+"/status", masterKey, map[string]any{"version_status": "production"})
	if v := h.ok("GET", "/policies/"+id3, masterKey, nil); v["version_number"] != float64(2) || v["version_status"] != "production" {
		t.Fatalf("v3: %v", v)
	}
}

func TestPolicyValidationIntegrityAndAuthorization(t *testing.T) {
	h := newHarness(t, policyGuardrails)
	h.ok("POST", "/team/new", masterKey, map[string]any{"team_id": "t-a"})
	h.ok("POST", "/user/new", masterKey, map[string]any{"user_id": "lead"})
	h.ok("POST", "/team/member_add", masterKey, map[string]any{"team_id": "t-a", "member": map[string]any{"user_id": "lead", "role": "admin"}})
	lead, _ := h.genKey(map[string]any{"user_id": "lead"})
	plain, plainHash := h.genKey(map[string]any{"team_id": "t-a"})
	viewer, _ := h.genKey(map[string]any{"role": "viewer"})
	admin, _ := h.genKey(map[string]any{"role": "admin"})

	base := h.newPolicy(map[string]any{"policy_name": "base", "guardrails_add": []string{"g-parent"}})
	h.newPolicy(map[string]any{"policy_name": "kid", "inherit": "base"})
	att := h.attach(map[string]any{"policy_name": "kid", "scope": "*"})

	// --- validation
	for name, body := range map[string]map[string]any{
		"missing name":      {"guardrails_add": []string{"g-parent"}},
		"reserved prefix":   {"policy_name": "policy_x"},
		"bad chars":         {"policy_name": "a/b"},
		"control chars":     {"policy_name": "a\nb"},
		"unknown guardrail": {"policy_name": "x", "guardrails_add": []string{"nope"}},
		"unknown parent":    {"policy_name": "x", "inherit": "nope"},
		"self parent":       {"policy_name": "x", "inherit": "x"},
		"pipeline":          {"policy_name": "x", "pipeline": map[string]any{"mode": "pre_call", "steps": []any{}}},
		"unknown field":     {"policy_name": "x", "guardrails": []string{"g-parent"}},
		"condition field":   {"policy_name": "x", "condition": map[string]any{"team": "a"}},
		"condition type":    {"policy_name": "x", "condition": map[string]any{"model": 5}},
		"condition regex":   {"policy_name": "x", "condition": map[string]any{"model": "(?=lookahead)x"}},
		"add type":          {"policy_name": "x", "guardrails_add": "g-parent"},
	} {
		if r := h.do("POST", "/policies", masterKey, body); r.Status != 400 {
			t.Errorf("%s: %d %s", name, r.Status, r.Body)
		}
	}
	h.want(409, "POST", "/policies", masterKey, map[string]any{"policy_name": "base"})
	if r := h.do("POST", "/policies", masterKey, strings.Repeat("x", maxPolicyBody+10)); r.Status != 400 {
		t.Fatalf("oversized body: %d", r.Status)
	}
	// hostile strings are data
	hostile := `<img src=x onerror=alert(1)>"'; DROP TABLE`
	hp := h.newPolicy(map[string]any{"policy_name": hostile, "description": hostile})
	if got := h.ok("GET", "/policies/"+hp["policy_id"].(string), masterKey, nil); got["policy_name"] != hostile || got["description"] != hostile {
		t.Fatalf("hostile round trip: %v", got)
	}
	// a cycle cannot be created through a draft either
	draft := h.ok("POST", "/policies/name/base/versions", masterKey, map[string]any{})
	h.want(400, "PUT", "/policies/"+draft["policy_id"].(string), masterKey, map[string]any{"inherit": "kid"})
	// attachments
	for name, body := range map[string]map[string]any{
		"no scope":        {"policy_name": "base"},
		"bad scope":       {"policy_name": "base", "scope": "team-a"},
		"scope + teams":   {"policy_name": "base", "scope": "*", "teams": []string{"a"}},
		"unknown field":   {"policy_name": "base", "scope": "*", "team": "a"},
		"empty pattern":   {"policy_name": "base", "teams": []string{""}},
		"priority type":   {"policy_name": "base", "scope": "*", "priority": "high"},
		"priority range":  {"policy_name": "base", "scope": "*", "priority": 1 << 40},
		"control pattern": {"policy_name": "base", "keys": []string{"a\x00b"}},
	} {
		if r := h.do("POST", "/policies/attachments", masterKey, body); r.Status != 400 {
			t.Errorf("attachment %s: %d %s", name, r.Status, r.Body)
		}
	}
	h.want(404, "POST", "/policies/attachments", masterKey, map[string]any{"policy_name": "nope", "scope": "*"})
	got := h.ok("GET", "/policies/attachments/"+att, masterKey, nil)
	if got["policy_name"] != "kid" || got["scope"] != "*" || got["definition_location"] != "db" {
		t.Fatalf("attachment get: %v", got)
	}
	if l := h.ok("GET", "/policies/attachments/list", masterKey, nil); l["total_count"] != float64(1) {
		t.Fatalf("attachment list: %v", l)
	}
	h.want(404, "GET", "/policies/attachments/nope", masterKey, nil)
	h.want(404, "DELETE", "/policies/attachments/nope", masterKey, nil)
	h.want(404, "GET", "/policies/nope", masterKey, nil)
	h.want(404, "GET", "/policies/nope/resolved-guardrails", masterKey, nil)
	h.want(404, "GET", "/policies/compare?version_a=a&version_b=b", masterKey, nil)

	// --- integrity: nothing a policy depends on can be pulled from under it
	h.want(409, "DELETE", "/policies/"+base["policy_id"].(string), masterKey, nil) // kid inherits from it
	h.want(409, "DELETE", "/policies/name/base/all-versions", masterKey, nil)
	h.want(409, "DELETE", "/policies/name/kid/all-versions", masterKey, nil) // attached
	h.ok("POST", "/guardrails", masterKey, litellmGuardrail("rt-words", "litellm_content_filter", "pre_call",
		map[string]any{"blocked_words": []any{map[string]any{"keyword": "运行时词", "action": "BLOCK"}}}))
	h.newPolicy(map[string]any{"policy_name": "uses-rt", "guardrails_add": []string{"rt-words"}})
	if r := h.want(409, "DELETE", "/guardrails/rt-words", masterKey, nil); !strings.Contains(string(r.Body), "uses-rt") {
		t.Fatalf("guardrail deletion: %s", r.Body)
	}
	h.want(409, "PATCH", "/guardrails/rt-words", masterKey, map[string]any{"guardrail_name": "rt-renamed"})
	h.ok("DELETE", "/policies/name/uses-rt/all-versions", masterKey, nil)
	h.ok("DELETE", "/guardrails/rt-words", masterKey, nil)

	// --- authorization: global administrators only; viewers read
	for _, k := range []string{lead, plain, viewer, ""} {
		for _, c := range [][2]string{{"POST", "/policies"}, {"PUT", "/policies/" + base["policy_id"].(string)},
			{"DELETE", "/policies/" + base["policy_id"].(string)}, {"PUT", "/policies/" + base["policy_id"].(string) + "/status"},
			{"POST", "/policies/name/base/versions"}, {"DELETE", "/policies/name/base/all-versions"},
			{"POST", "/policies/attachments"}, {"DELETE", "/policies/attachments/" + att}} {
			r := h.do(c[0], c[1], k, map[string]any{"policy_name": "evil", "scope": "*", "version_status": "published"})
			if r.Status != 403 && r.Status != 401 {
				t.Errorf("%s %s with key %.8q: %d %s", c[0], c[1], k, r.Status, r.Body)
			}
		}
	}
	for _, k := range []string{lead, plain, ""} {
		for _, c := range [][2]string{{"GET", "/policies/list"}, {"GET", "/policies/attachments/list"}, {"POST", "/policies/resolve"},
			{"GET", "/policies/" + base["policy_id"].(string)}, {"GET", "/policies/name/base/versions"}} {
			if r := h.do(c[0], c[1], k, map[string]any{}); r.Status != 403 && r.Status != 401 {
				t.Errorf("read %s %s with key %.8q: %d", c[0], c[1], k, r.Status)
			}
		}
	}
	h.ok("GET", "/policies/list", viewer, nil)
	h.ok("POST", "/policies/resolve", viewer, map[string]any{"model": "chat-ok"})
	h.ok("GET", "/policies/list", admin, nil)
	if l := h.ok("GET", "/policies/list", masterKey, nil); strings.Contains(string(h.do("GET", "/policies/list", masterKey, nil).Body), `"evil"`) || l["total_count"] == float64(0) {
		t.Fatal("an unauthorized write went through")
	}

	// a team administrator cannot bind or unbind policies on the keys of its team (metadata.policies)
	h.ok("POST", "/key/update", masterKey, map[string]any{"key": plainHash, "metadata": map[string]any{"policies": []string{"base"}}})
	h.want(403, "POST", "/key/update", lead, map[string]any{"key": plainHash, "metadata": map[string]any{"policies": []string{}}})
	h.want(403, "POST", "/key/update", lead, map[string]any{"key": plainHash, "metadata": map[string]any{"policies": []string{"base", "kid"}}})
	h.want(403, "POST", "/key/generate", lead, map[string]any{"team_id": "t-a", "metadata": map[string]any{"policies": []string{"base"}}})
	h.ok("POST", "/key/update", lead, map[string]any{"key": plainHash, "metadata": map[string]any{"note": "x"}}) // other metadata is theirs to edit
	if raw := string(h.do("GET", "/key/info?key="+plainHash, masterKey, nil).Body); !strings.Contains(raw, `"policies":["base"]`) {
		t.Fatalf("key policies binding lost: %s", raw)
	}
	// a team may forbid its callers to choose guardrails per request: that covers policies
	h.ok("POST", "/team/new", masterKey, map[string]any{"team_id": "t-locked", "metadata": map[string]any{"guardrails": map[string]any{"modify_guardrails": false}}})
	locked, _ := h.genKey(map[string]any{"team_id": "t-locked"})
	h.want(403, "POST", "/v1/chat/completions", locked, chatBody("chat-ok", "x", "policies", []string{"base"}))

	// --- audit
	aud := string(h.do("GET", "/audit/logs?limit=200", masterKey, nil).Body)
	for _, action := range []string{"policy.new", "policy.version.new", "policy.attachment.new", "policy.delete_all", "team.guardrail_controls"} {
		if !strings.Contains(aud, `"`+action+`"`) {
			t.Errorf("audit log lacks %s", action)
		}
	}
}

const configPolicies_ = policyGuardrails + `
policies:
  file-base:
    description: from the file
    guardrails: { add: [g-parent] }
  file-child:
    inherit: file-base
    guardrails: { add: [g-child] }
    condition: { model: ["chat-ok", "gpt-.*"] }
policy_attachments:
  - { policy: file-child, teams: ["t-file"] }
`

func TestPoliciesFromConfigFileAndReplicaSync(t *testing.T) {
	h := newHarness(t, configPolicies_)
	h.ok("POST", "/team/new", masterKey, map[string]any{"team_id": "t-file"})
	key, _ := h.genKey(map[string]any{"team_id": "t-file"})
	blockedOn := func(base, text string) bool {
		t.Helper()
		hh := *h
		_ = base
		r := hh.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", text))
		return r.Status == 400
	}
	if !blockedOn("", "父词") || !blockedOn("", "子词") {
		t.Fatal("file policies not enforced")
	}
	list := h.ok("GET", "/policies/list", masterKey, nil)
	var fileID string
	for _, p := range list["policies"].([]any) {
		m := p.(map[string]any)
		if m["definition_location"] != "config" {
			t.Fatalf("unexpected policy: %v", m)
		}
		if m["policy_name"] == "file-base" {
			fileID = m["policy_id"].(string)
		}
	}
	if list["total_count"] != float64(2) || fileID == "" {
		t.Fatalf("list: %v", list)
	}
	// file-owned: read-only through the API, names reserved
	h.want(409, "POST", "/policies", masterKey, map[string]any{"policy_name": "file-base"})
	h.want(409, "PUT", "/policies/"+fileID, masterKey, map[string]any{"description": "x"})
	h.want(409, "DELETE", "/policies/"+fileID, masterKey, nil)
	h.want(409, "DELETE", "/policies/name/file-base/all-versions", masterKey, nil)
	h.want(409, "POST", "/policies/name/file-base/versions", masterKey, map[string]any{})
	al := h.ok("GET", "/policies/attachments/list", masterKey, nil)["attachments"].([]any)
	if len(al) != 1 || al[0].(map[string]any)["definition_location"] != "config" {
		t.Fatalf("attachments: %v", al)
	}
	h.want(409, "DELETE", "/policies/attachments/"+al[0].(map[string]any)["attachment_id"].(string), masterKey, nil)
	// a database policy may inherit from a file policy
	h.newPolicy(map[string]any{"policy_name": "db-kid", "inherit": "file-base", "guardrails_add": []string{"g-extra"}})

	// a second replica on the same database: sees the write on its next sync
	app2, err := New(context.Background(), h.app.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	gw2 := httptest.NewServer(app2.Handler())
	t.Cleanup(func() {
		gw2.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = app2.Shutdown(ctx)
	})
	h2 := &harness{t: t, app: app2, gw: gw2, mock: h.mock, up: h.up}
	lone, _ := h.genKey(map[string]any{"key_alias": "replica-key"})
	chat2 := func(text string) int {
		return h2.do("POST", "/v1/chat/completions", lone, chatBody("chat-ok", text)).Status
	}
	eventually(t, "key visible on replica 2", func() bool { return chat2("加词") == 200 })
	att := h.attach(map[string]any{"policy_name": "db-kid", "keys": []string{"replica-key"}})
	if chat2("加词") != 200 {
		t.Log("replica 2 already synced") // the 10 s tick may have fired
	}
	if err := app2.syncPolicies(context.Background()); err != nil { // what the tick does
		t.Fatal(err)
	}
	if chat2("加词") != 400 || chat2("父词") != 400 {
		t.Fatal("replica 2 did not pick up the attachment")
	}
	h.ok("DELETE", "/policies/attachments/"+att, masterKey, nil)
	if err := app2.syncPolicies(context.Background()); err != nil {
		t.Fatal(err)
	}
	if chat2("加词") != 200 {
		t.Fatal("replica 2 kept a deleted attachment (stale cache)")
	}
}

// Without any policy the request path must not resolve anything.
func TestPolicyHotPathIsIdle(t *testing.T) {
	h := newHarness(t, policyGuardrails)
	if h.app.pol.eng.Load() != nil {
		t.Fatal("an engine is loaded although no policy exists")
	}
	p := h.newPolicy(map[string]any{"policy_name": "p", "guardrails_add": []string{"g-parent"}})
	if h.app.pol.eng.Load() == nil {
		t.Fatal("engine not loaded after a policy was created")
	}
	h.ok("DELETE", "/policies/"+p["policy_id"].(string), masterKey, nil)
	if h.app.pol.eng.Load() != nil {
		t.Fatal("engine still loaded after the last policy was deleted")
	}
}
