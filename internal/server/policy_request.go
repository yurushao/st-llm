package server

import (
	"net/http"
	"sort"
	"strings"

	"stllm/internal/auth"
	"stllm/internal/core"
	"stllm/internal/guardrail"
	"stllm/internal/policy"
)

// Guardrail policies on requests. A policy adds guardrails to a request, next to the ones the
// configuration (default_on), the key, the team and the request itself select; it never takes one away
// (see internal/policy and guardrail_request.go).
//
// Which policies apply:
//
//	attachments          scope "*", teams (alias or id), keys (alias), models (requested name or resolved
//	                     group), tags (request tags plus the `tags` of the key's and team's metadata)
//	key / team           metadata.policies: a list of policy names (an administrator's decision, like
//	                     metadata.guardrails; only a global administrator may change it)
//	request              "policies": ["<name>", "policy_<version id>"] in the body — LiteLLM's dynamic policies
//
// A tag-scoped attachment matches on tags the caller chooses, so by itself it is an opt-in: use team, key or
// model scopes (or key / team tags) for controls a caller must not be able to step out of.
//
// Failing closed: a request is refused, not served with less protection, when
//   - the request names a policy that does not exist (400), or names one while its team forbids choosing
//     guardrails per request (403);
//   - the key or team is bound to a policy that does not exist any more (503);
//   - a policy that applies adds a guardrail that is not loaded on this replica (503) — the write path keeps
//     policies and guardrails consistent, so this only happens when a guardrail vanished out of band.
//
// Reported in the response headers: X-Litellm-Applied-Policies (names) and X-Litellm-Policy-Sources
// (name=matched_via). Which policy contributed which guardrail is answered by POST /policies/resolve.

const (
	policyBodyField       = "policies"
	policyVersionPrefix   = "policy_"
	headerAppliedPolicies = "X-Litellm-Applied-Policies"
	headerPolicySources   = "X-Litellm-Policy-Sources"
	maxNamedPolicies      = 16
)

// identityPolicies lists the policies bound to the key and its team by name.
func identityPolicies(id *auth.Identity) []policy.Named {
	if id == nil || id.Metadata == nil && id.TeamMetadata == nil {
		return nil
	}
	var out []policy.Named
	for _, src := range [...]struct {
		md  map[string]any
		via string
	}{{id.Metadata, "key"}, {id.TeamMetadata, "team"}} {
		list, _ := src.md[guardMetaPolicies].([]any)
		for _, e := range list {
			if s, ok := e.(string); ok && s != "" && len(out) < 2*maxNamedPolicies {
				out = append(out, policy.Named{Name: s, Via: src.via})
			}
		}
	}
	return out
}

// identityTags are the tags an administrator put on the key and its team (metadata.tags).
func identityTags(id *auth.Identity, tags []string) []string {
	if id == nil || id.Metadata == nil && id.TeamMetadata == nil {
		return tags
	}
	for _, md := range [...]map[string]any{id.Metadata, id.TeamMetadata} {
		list, _ := md["tags"].([]any)
		for _, e := range list {
			if s, ok := e.(string); ok && s != "" && len(tags) < 64 {
				tags = append(tags[:len(tags):len(tags)], s)
			}
		}
	}
	return tags
}

func policyContext(id *auth.Identity, model, group string, tags []string) policy.Context {
	ctx := policy.Context{Model: model, Group: group, Tags: identityTags(id, tags)}
	if id != nil {
		ctx.TeamAlias, ctx.TeamID, ctx.KeyAlias = id.TeamAlias, id.TeamID, id.KeyAlias
	}
	return ctx
}

func policyUnavailable(msg string) *core.Error {
	e := core.NewError(http.StatusServiceUnavailable, core.CodeInternal, msg)
	return e
}

// policyGuardrails resolves the policies of a caller and returns the guardrails they add. named holds the
// policies the request asked for; the key's and team's are added here.
func (a *App) policyGuardrails(pe *policy.Engine, eng *guardrail.Engine, id *auth.Identity, model, group string, tags []string,
	named []policy.Named) (*policy.Resolution, *core.Error) {
	if bound := identityPolicies(id); len(bound) > 0 {
		named = append(bound, named...)
	}
	if !pe.HasAttachments() && len(named) == 0 {
		return nil, nil
	}
	res := pe.Resolve(policyContext(id, model, group, tags), named)
	if len(res.Unknown) > 0 {
		u := res.Unknown[0]
		if u.Via == "request" {
			e := core.NewError(http.StatusBadRequest, core.CodeInvalidRequest, "请求指定的策略不存在: "+truncate(u.Name, 128)+" (Policy not found)")
			e.Param = policyBodyField
			return nil, e
		}
		a.log.Error("密钥或团队绑定的护栏策略不存在, 已拒绝请求", "policy", u.Name, "via", u.Via, "key", id.KeyAlias, "team", id.TeamID)
		a.metrics.GuardrailEvent("policy", "unavailable")
		return nil, policyUnavailable("当前密钥或团队绑定的护栏策略不存在, 请联系管理员 (a guardrail policy bound to this " + u.Via + " does not exist: " +
			truncate(u.Name, 128) + ")")
	}
	for _, g := range res.Guardrails {
		if !eng.Has(g) {
			a.log.Error("护栏策略引用的护栏未加载, 已拒绝请求", "guardrail", g, "policies", strings.Join(res.Names(), ","))
			a.metrics.GuardrailEvent("policy", "unavailable")
			return nil, policyUnavailable("护栏策略要求的护栏当前不可用, 请求已被拒绝 (a guardrail required by policy is not available: " +
				truncate(g, 128) + ")")
		}
	}
	return res, nil
}

// requestPolicies reads and removes the request's "policies" field.
func requestPolicies(body map[string]any) ([]policy.Named, *core.Error) {
	v, ok := body[policyBodyField]
	if !ok {
		return nil, nil
	}
	delete(body, policyBodyField) // a gateway field: never forwarded upstream
	if v == nil {
		return nil, nil
	}
	list, isList := v.([]any)
	if !isList || len(list) > maxNamedPolicies {
		e := core.ErrBadRequest("policies 必须是字符串数组 (最多 16 项)")
		e.Param = policyBodyField
		return nil, e
	}
	out := make([]policy.Named, 0, len(list))
	for _, el := range list {
		s, isStr := el.(string)
		if !isStr || s == "" {
			e := core.ErrBadRequest("policies 必须是字符串数组")
			e.Param = policyBodyField
			return nil, e
		}
		if id, byID := strings.CutPrefix(s, policyVersionPrefix); byID {
			out = append(out, policy.Named{Name: id, ByID: true, Via: "request"})
		} else {
			out = append(out, policy.Named{Name: s, Via: "request"})
		}
	}
	return out, nil
}

// applyPolicies adds the policy guardrails of the request to sel. Returns false after writing the error.
// Called by selectGuards only when a policy engine is loaded or the body carries "policies".
func (st *state) applyPolicies(pe *policy.Engine, eng *guardrail.Engine, sel *guardrail.Selection) bool {
	var named []policy.Named
	if st.body != nil {
		var perr *core.Error
		if named, perr = requestPolicies(st.body); perr != nil {
			st.fail(perr)
			return false
		}
	}
	if len(named) > 0 && teamForbidsRequestGuardrails(st.id) {
		st.fail(core.ErrForbidden(core.CodePermissionDenied,
			"所在团队不允许在请求中选择护栏策略 (Your team does not have permission to modify guardrails.)"))
		return false
	}
	res, perr := st.a.policyGuardrails(pe, eng, st.id, st.model, st.group, st.log.Tags, named)
	if perr != nil {
		st.log.Status = "blocked"
		st.fail(perr)
		return false
	}
	if res == nil || len(res.Policies) == 0 {
		return true
	}
	if len(res.Guardrails) > 0 {
		sel.Extra = append(append(make([]string, 0, len(sel.Extra)+len(res.Guardrails)), sel.Extra...), res.Guardrails...)
	}
	h := st.w.Header()
	h.Set(headerAppliedPolicies, headerList(res.Names()))
	h.Set(headerPolicySources, headerList(res.Sources()))
	return true
}

// guardsFor selects the guardrails for a caller outside a model request (MCP calls, router helper calls):
// the key's and team's own selection plus the policies attached to them. Policies scoped to models or tags
// do not match here (there is no model and no request tag); a policy problem fails closed like on a request.
func (a *App) guardsFor(id *auth.Identity) (*guardrail.Set, *core.Error) {
	eng := a.guard.Load()
	sel := identitySelection(id)
	if pe := a.pol.eng.Load(); pe != nil {
		res, perr := a.policyGuardrails(pe, eng, id, "", "", nil, nil)
		if perr != nil {
			return nil, perr
		}
		if res != nil && len(res.Guardrails) > 0 {
			sel.Extra = append(append(make([]string, 0, len(sel.Extra)+len(res.Guardrails)), sel.Extra...), res.Guardrails...)
		}
	}
	return eng.SelectWith(sel), nil
}

// ---------- POST /policies/resolve ----------

// policyResolve answers "which policies and guardrails would apply, and why" for a team / key / model / tags
// (LiteLLM: /policies/resolve). On top of LiteLLM's answer (effective_guardrails, matched_policies) it
// reports the inheritance chain of every matched policy — which member added or removed what, and which was
// skipped because its condition failed — and, per guardrail, every source that selects it, including the
// default_on guardrails that apply regardless of policies.
func (a *App) policyResolve(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	p, err := readPolicyBody(w, r, map[string]bool{"team_alias": true, "team_id": true, "key_alias": true, "model": true,
		"tags": true, "policies": true, "force_sync": true})
	if err != nil {
		return err
	}
	var teamAlias, teamID, keyAlias, model *string
	var tags, names []string
	for _, f := range [...]struct {
		k   string
		dst **string
	}{{"team_alias", &teamAlias}, {"team_id", &teamID}, {"key_alias", &keyAlias}, {"model", &model}} {
		if err := pget(p, f.k, f.dst); err != nil {
			return err
		}
	}
	if err := pget(p, "tags", &tags); err != nil {
		return err
	}
	if err := pget(p, "policies", &names); err != nil {
		return err
	}
	if len(tags) > 64 || len(names) > maxNamedPolicies {
		return core.ErrBadRequest("tags 或 policies 过多")
	}
	if err := a.syncPolicies(r.Context()); err != nil {
		return err
	}
	str := func(s *string) string {
		if s == nil {
			return ""
		}
		return *s
	}
	ctx := policy.Context{TeamAlias: str(teamAlias), TeamID: str(teamID), KeyAlias: str(keyAlias), Model: str(model), Tags: tags}
	var teamMeta map[string]any
	if ctx.TeamID != "" { // a team id fills in the alias and the team's own selection
		if t, terr := a.store.GetTeam(r.Context(), ctx.TeamID); terr == nil && t != nil {
			if ctx.TeamAlias == "" {
				ctx.TeamAlias = t.Alias
			}
			teamMeta = t.Metadata
		}
	}
	if ctx.Model != "" {
		if g, ok := a.router.Resolve(ctx.Model); ok {
			ctx.Group = g
		}
	}
	var named []policy.Named
	for _, n := range names {
		if id, byID := strings.CutPrefix(n, policyVersionPrefix); byID {
			named = append(named, policy.Named{Name: id, ByID: true, Via: "request"})
		} else {
			named = append(named, policy.Named{Name: n, Via: "request"})
		}
	}
	probe := &auth.Identity{TeamMetadata: teamMeta}
	named = append(identityPolicies(probe), named...)
	ctx.Tags = identityTags(probe, ctx.Tags)
	pe, eng := a.policyEngine(), a.guard.Load()
	res := pe.Resolve(ctx, named)

	// Every source of every guardrail, for the "why" view.
	sources := map[string][]string{}
	add := func(g, src string) { sources[g] = append(sources[g], src) }
	sel := identitySelection(probe)
	base := eng.SelectWith(sel)
	for _, g := range base.Names() {
		src := "default_on"
		for _, x := range sel.Extra {
			if x == g {
				src = "team:metadata.guardrails"
			}
		}
		add(g, src)
	}
	for i := range res.Policies {
		ap := &res.Policies[i]
		for _, g := range ap.Guardrails {
			from := ap.Policy
			for _, step := range ap.Chain { // the chain member that added it last
				for _, x := range step.Added {
					if x == g {
						from = step.Policy
					}
				}
			}
			src := "policy:" + ap.Policy
			if from != ap.Policy {
				src += " (inherited from " + from + ")"
			}
			add(g, src+" via "+ap.Via)
		}
	}
	gnames := sortedKeys(sources)
	why := make([]map[string]any, 0, len(gnames))
	missing := []string{}
	for _, g := range gnames {
		loaded := eng.Has(g)
		if !loaded {
			missing = append(missing, g)
		}
		why = append(why, map[string]any{"guardrail_name": g, "sources": sources[g], "loaded": loaded})
	}
	unknown := []string{}
	for _, u := range res.Unknown {
		unknown = append(unknown, u.Name)
	}
	sort.Strings(unknown)
	matched := res.Policies
	if matched == nil {
		matched = []policy.Applied{}
	}
	out := map[string]any{
		"effective_guardrails": nonNil(res.Guardrails),
		"matched_policies":     matched,
		"guardrails":           why,
		"missing_guardrails":   missing,
		"unknown_policies":     unknown,
		"context": map[string]any{"team_alias": ctx.TeamAlias, "team_id": ctx.TeamID, "key_alias": ctx.KeyAlias,
			"model": ctx.Model, "model_group": ctx.Group, "tags": nonNil(ctx.Tags)},
	}
	if len(missing) > 0 || len(unknown) > 0 {
		out["would_fail_closed"] = true // such a request is refused (see policy_request.go)
	}
	writeJSON(w, 200, out)
	return nil
}
