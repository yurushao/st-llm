package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"stllm/internal/auth"
	"stllm/internal/autoroute"
	"stllm/internal/config"
	"stllm/internal/convert"
	"stllm/internal/core"
	"stllm/internal/observe"
	"stllm/internal/provider"
	"stllm/internal/ratelimit"
	"stllm/internal/router"
)

// Auto-routers (internal/autoroute) are virtual model groups: the model that serves a request is chosen
// from its prompt, and the request then goes through the normal pipeline FOR THE CHOSEN MODEL — access
// control, budgets, rate limits, fallbacks, residency, guardrails, cache, pricing. The hook is one call in
// state.resolveModel, before the model name is resolved:
//
//	name has an auto-router -> pick the router (tags) -> caller may call the router? -> route
//	-> rewrite the model to the target -> normal resolveModel (caller may call the target? budgets ...)
//
// A request that names a plain model pays one atomic load (no router configured) or one map lookup.
//
// This file also implements tag-based routing (deployment tags + enable_tag_filtering), which LiteLLM's
// auto-router cases build on: a router and a plain deployment may share one model name, split by tags.

// autoRouting is the App's auto-router state.
type autoRouting struct {
	reg atomic.Pointer[autoroute.Registry] // nil while no auto-router is configured
}

// routeState is the per-request routing context; nil for requests that involve neither an auto-router nor
// tag filtering.
type routeState struct {
	routed   bool
	dec      autoroute.Decision
	consumed []string   // request tags that selected the router: they no longer constrain deployments
	tags     *tagFilter // nil = no tag filtering
}

// autoShapes are the endpoints an auto-router serves.
var autoShapes = map[string]string{
	core.EndpointChat: autoroute.ShapeChat, core.EndpointMessages: autoroute.ShapeMessages, core.EndpointResponses: autoroute.ShapeResponses,
}

// Reasons of the rows a router writes for its own helper calls (see helperRow), and other fixed labels.
const (
	reasonRoutingEmbedding  = "routing_embedding"
	reasonRouteEmbeddings   = "route_utterance_embeddings"
	reasonRoutingClassifier = "routing_classifier"
	viaHelper               = "helper"
	viaSticky               = "sticky" // a follow-up turn kept on the model group that owns previous_response_id
	autoRouterInternalAlias = "auto-router"
	failTargetUnavailable   = "target_unavailable"
)

// ---------------------------------------------------------------- registry maintenance

// isAutoRouterRecord reports whether a stored model is an auto-router marker.
func isAutoRouterRecord(r *core.ModelRecord) bool {
	m, _ := r.Params["model"].(string)
	return autoroute.IsMarkerModel(m)
}

func stringList(v any) []string {
	var out []string
	switch t := v.(type) {
	case []any:
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
	case []string:
		out = t
	}
	return out
}

// autoRouterSpec builds the spec of a stored marker. Tags follow LiteLLM (litellm_params.tags) and the
// native place (model_info.tags).
func autoRouterSpec(r *core.ModelRecord) (*autoroute.Spec, error) {
	spec, err := autoroute.Build(r.ModelName, autoroute.ParamsFromMap(r.Params))
	if err != nil {
		return nil, err
	}
	tags := stringList(r.Params["tags"])
	if len(tags) == 0 {
		tags = stringList(r.Info["tags"])
	}
	spec.Raw = make(map[string]any, len(r.Params))
	for k, v := range r.Params {
		spec.Raw[k] = v
	}
	return spec.WithMeta(r.ID, "db", tags, stringList(r.Info["access_groups"])), nil
}

// setAutoRouters swaps the registry: the config file's routers plus the stored ones (blocked ones excluded).
// Called with dbModelsMu held, or during startup / reload.
func (a *App) setAutoRouters(cfg *config.Config, recs []*core.ModelRecord) {
	specs := append([]*autoroute.Spec(nil), cfg.AutoRouters...)
	for _, r := range recs {
		if blocked, _ := r.Info["blocked"].(bool); blocked {
			continue
		}
		spec, err := autoRouterSpec(r)
		if err != nil {
			a.log.Warn("忽略无效的自动路由模型", "id", r.ID, "model", r.ModelName, "err", err)
			continue
		}
		specs = append(specs, spec)
	}
	reg := autoroute.NewRegistry(specs, a.auto.reg.Load(), cfg.Router.ModelAliases)
	a.auto.reg.Store(reg)
	// Embed the utterances of semantic routers ahead of the first request (a no-op for routers whose
	// vectors are already there; a failure is retried by the requests that need them).
	for _, m := range reg.Markers() {
		if m.Semantic != nil {
			m.Warm(a.routeEmbedder(m))
		}
	}
}

// routeEmbedder returns the application-level dependencies for a semantic router's own utterances.
func (a *App) routeEmbedder(m *autoroute.Marker) *autoroute.Deps {
	routerName := m.Name
	return &autoroute.Deps{
		EmbeddingSig: a.embeddingSig(m.Semantic.EmbeddingModel),
		EmbedRoutes: func(ctx context.Context, model string, texts []string) ([][]float32, error) {
			return a.embedRoutes(ctx, routerName, model, texts)
		},
	}
}

// saveAutoRouter validates and stores a marker sent to /model/new or /model/update. A marker never calls a
// provider, so credentials sent with it are dropped rather than stored.
func (a *App) saveAutoRouter(ctx context.Context, rec *core.ModelRecord) error {
	for _, k := range []string{"api_key", "aws_secret_access_key", "aws_access_key_id", "vertex_credentials"} {
		delete(rec.Params, k)
	}
	if _, err := autoRouterSpec(rec); err != nil {
		return core.ErrBadRequest("自动路由配置无效: " + err.Error())
	}
	rec.UpdatedAt = time.Now()
	if err := a.store.UpsertModel(ctx, rec); err != nil {
		return err
	}
	a.dbModelsMu.Lock()
	a.dbModelSig = ""
	a.dbModelsMu.Unlock()
	return a.syncDBModels(ctx)
}

// autoRouterInfos renders the routers for /model/info.
func (a *App) autoRouterInfos() []any {
	var out []any
	for _, m := range a.auto.reg.Load().Markers() {
		tags := m.Tags
		if tags == nil {
			tags = []string{}
		}
		lp := map[string]any{}
		for k, v := range m.Raw { // what was registered through the admin API (it never holds a credential)
			lp[k] = v
		}
		lp["model"] = m.Model
		if len(m.Tags) > 0 {
			lp["tags"] = m.Tags
		}
		out = append(out, map[string]any{
			"model_name":     m.Name,
			"params":         map[string]any{"model": m.Model},
			"litellm_params": lp,
			"model_info": map[string]any{
				"id": m.ID, "mode": core.ModeChat, "provider": "auto_router", "litellm_provider": "auto_router",
				"source": m.Source, "db_model": m.Source == "db", "tags": tags,
				"access_groups": append([]string{}, m.AccessGroups...), "auto_router": m.View(),
			},
		})
	}
	return out
}

// appendAutoRouterModels adds the routers the caller may call to a /v1/models listing.
func (a *App) appendAutoRouterModels(data []any, id *auth.Identity) []any {
	reg := a.auto.reg.Load()
	if reg == nil {
		return data
	}
	seen := map[string]bool{}
	for _, d := range data {
		if m, ok := d.(map[string]any); ok {
			if name, ok := m["id"].(string); ok {
				seen[name] = true
			}
		}
	}
	for _, m := range reg.Markers() {
		if seen[m.Name] {
			continue
		}
		seen[m.Name] = true
		if !id.IsMaster && (!a.auth.ListAllows(id.KeyModels, m.Name) || !a.auth.ListAllows(id.TeamModels, m.Name) || !a.auth.ListAllows(id.OrgModels, m.Name)) {
			continue
		}
		data = append(data, map[string]any{"id": m.Name, "object": "model", "created": a.started.Unix(), "owned_by": "auto_router"})
	}
	return data
}

// ---------------------------------------------------------------- key-level router_settings

const keyRouterSettingsField = "router_settings"

// keyRouterSettings returns the router_settings stored on a key record (nil = none). They live in the
// gateway-owned metadata slot, which clients cannot write through `metadata`.
func keyRouterSettings(meta map[string]any) map[string]any {
	if len(meta) == 0 {
		return nil
	}
	sys, _ := meta[auth.ReservedMetadataKey].(map[string]any)
	rs, _ := sys[keyRouterSettingsField].(map[string]any)
	return rs
}

// applyKeyRouterSettings handles the `router_settings` field of /key/generate and /key/update and keeps the
// reserved metadata slot out of client reach. reserved is the slot's value before the patch was applied.
func applyKeyRouterSettings(p patch, k *core.KeyRecord, reserved any) error {
	if p.has("metadata") {
		delete(k.Metadata, auth.ReservedMetadataKey) // never client-writable
		if reserved != nil {
			if k.Metadata == nil {
				k.Metadata = map[string]any{}
			}
			k.Metadata[auth.ReservedMetadataKey] = reserved
		}
	}
	if !p.has(keyRouterSettingsField) {
		return nil
	}
	var rs map[string]any
	if !p.isNull(keyRouterSettingsField) {
		if len(p[keyRouterSettingsField]) > 16<<10 {
			return paramErr(keyRouterSettingsField, "router_settings 过大 (上限 16 KiB)")
		}
		if err := json.Unmarshal(p[keyRouterSettingsField], &rs); err != nil {
			return paramErr(keyRouterSettingsField, "router_settings 必须是对象")
		}
		for _, f := range []string{"enable_tag_filtering", "tag_filtering_match_any"} {
			if v, has := rs[f]; has && v != nil {
				if _, isBool := v.(bool); !isBool {
					return paramErr(keyRouterSettingsField, "router_settings."+f+" 必须是 true 或 false")
				}
			}
		}
	}
	sys, _ := k.Metadata[auth.ReservedMetadataKey].(map[string]any)
	next := map[string]any{}
	for name, v := range sys {
		next[name] = v
	}
	if len(rs) == 0 {
		delete(next, keyRouterSettingsField)
	} else {
		next[keyRouterSettingsField] = rs
	}
	if len(next) == 0 {
		delete(k.Metadata, auth.ReservedMetadataKey)
		return nil
	}
	if k.Metadata == nil {
		k.Metadata = map[string]any{}
	}
	k.Metadata[auth.ReservedMetadataKey] = next
	return nil
}

// keyRouterSettingsView moves the stored router_settings out of the metadata of a rendered key.
func keyRouterSettingsView(m map[string]any, k *core.KeyRecord) {
	m[keyRouterSettingsField] = map[string]any{}
	if rs := keyRouterSettings(k.Metadata); rs != nil {
		m[keyRouterSettingsField] = rs
	}
	if _, has := k.Metadata[auth.ReservedMetadataKey]; has {
		meta := make(map[string]any, len(k.Metadata))
		for name, v := range k.Metadata {
			if name != auth.ReservedMetadataKey {
				meta[name] = v
			}
		}
		m["metadata"] = meta
	}
}

// ---------------------------------------------------------------- tag filtering

// tagFiltering reports whether tag-based routing applies to the request: router.enable_tag_filtering, or
// the calling key's router_settings.enable_tag_filtering. A request cannot switch it on or off itself.
// It does not allocate.
func (st *state) tagFiltering() (on, matchAny bool) {
	on = st.cfg.Router.EnableTagFiltering
	matchAny = st.cfg.Router.TagFilteringMatchAny == nil || *st.cfg.Router.TagFilteringMatchAny
	if st.id == nil || len(st.id.Metadata) == 0 {
		return on, matchAny
	}
	rs := keyRouterSettings(st.id.Metadata)
	if rs == nil {
		return on, matchAny
	}
	if v, ok := rs["enable_tag_filtering"].(bool); ok && v {
		on = true
	}
	if v, ok := rs["tag_filtering_match_any"].(bool); ok {
		matchAny = v
	}
	return on, matchAny
}

// Tag modes of one model group for one request.
const (
	tagAll     = iota // no constraint
	tagMatch          // only deployments whose tags match the request's
	tagDefault        // only deployments tagged "default"
	tagDeny           // nothing may serve
)

// tagFilter implements LiteLLM's strict tag routing for one request:
//
//   - a tagged request is served by the deployments whose tags match (any overlap, or all request tags
//     with tag_filtering_match_any: false); when none matches, by those tagged "default"; otherwise it is
//     refused — a tagged request never reaches an untagged deployment;
//   - an untagged request is served by the deployments tagged "default" when the group has any, else by all.
//
// The mode is decided per model group, so fallback groups are held to the same rule.
type tagFilter struct {
	a        *App
	tags     []string
	matchAny bool
	known    bool
	group    string // last group looked at (a request touches very few)
	mode     int
}

func (f *tagFilter) modeOf(group string) int {
	if f.known && group == f.group {
		return f.mode
	}
	mode := tagAll
	matched, def := false, false
	for _, d := range f.a.router.GroupDeployments(group) {
		if autoroute.TagsMatch(d.Tags, f.tags, f.matchAny) {
			matched = true
		}
		if autoroute.HasTag(d.Tags, autoroute.TagDefault) {
			def = true
		}
	}
	switch {
	case len(f.tags) > 0 && matched:
		mode = tagMatch
	case def:
		mode = tagDefault
	case len(f.tags) > 0:
		mode = tagDeny
	}
	f.known, f.group, f.mode = true, group, mode
	return mode
}

func (f *tagFilter) admits(d *core.Deployment) bool {
	switch f.modeOf(d.ModelName) {
	case tagMatch:
		return autoroute.TagsMatch(d.Tags, f.tags, f.matchAny)
	case tagDefault:
		return autoroute.HasTag(d.Tags, autoroute.TagDefault)
	case tagDeny:
		return false
	}
	return true
}

// tagAdmits is the hook in residencyFilter.
func (st *state) tagAdmits(d *core.Deployment) bool {
	return st.route == nil || st.route.tags == nil || st.route.tags.admits(d)
}

// tagDenied builds LiteLLM's tag refusal (401; its tests match on the English text).
func tagDenied(model string, tags []string) *core.Error {
	e := core.NewError(http.StatusUnauthorized, core.CodePermissionDenied, fmt.Sprintf(
		"当前请求携带的标签无权访问该模型 (Not allowed to access model due to tags configuration. Passed model=%s and tags=%v)",
		truncate(model, 128), tags))
	e.Param = "model"
	return e
}

// checkTags arms tag filtering for the resolved model group. Returns false after writing the refusal.
func (st *state) checkTags() bool {
	on, matchAny := st.tagFiltering()
	if !on {
		return true
	}
	tags := st.log.Tags
	if st.route != nil && len(st.route.consumed) > 0 {
		kept := make([]string, 0, len(tags))
		for _, t := range tags {
			if !autoroute.HasTag(st.route.consumed, t) {
				kept = append(kept, t)
			}
		}
		tags = kept
	}
	f := &tagFilter{a: st.a, tags: tags, matchAny: matchAny}
	if f.modeOf(st.group) == tagDeny {
		st.fail(tagDenied(st.model, tags))
		return false
	}
	if st.route == nil {
		st.route = &routeState{}
	}
	st.route.tags = f
	return true
}

// ---------------------------------------------------------------- the routing hook

// regionAdmits is the caller's data-residency policy for one deployment (helper calls obey it too).
func (st *state) regionAdmits(d *core.Deployment) bool {
	if (st.cfg.General.DataResidency == "cn_only" || st.id.CNOnly) && d.Region == core.RegionGlobal {
		return false
	}
	return st.id.RegionOnly == "" || d.Region == st.id.RegionOnly
}

// autoRoute is the hook in resolveModel. When model names an auto-router that handles this request, the
// caller's access to the router is checked, the router picks a target and the target is returned in place
// of model; resolveModel then treats it exactly like a model the caller named, so it must pass the same
// access checks (fail closed: a router is never a way around an allow-list). ok is false after an error
// was written.
func (st *state) autoRoute(reg *autoroute.Registry, model string) (target string, ok bool) {
	markers := reg.Lookup(model) // the one lookup a plain model pays
	if markers == nil {
		return model, true
	}
	shape, served := autoShapes[st.endpoint]
	if !served {
		return model, true // embeddings, images ...: a router has nothing to say; plain deployments (if any) serve
	}
	name := markers[0].Name
	if name != model && st.a.router.HasMode(model, "") {
		return model, true // reached through a gateway-wide alias, but a real model group of that name wins (as in the router)
	}
	tags := requestTags(st.r, st.body)
	filtering, matchAny := st.tagFiltering()
	hasPlain := st.a.router.HasMode(name, "")
	m, consumed := autoroute.Select(markers, tags, filtering, matchAny, hasPlain)
	if m == nil {
		if !hasPlain && filtering && len(tags) > 0 {
			st.model, st.log.ModelGroup = model, truncate(model, 128)
			st.fail(tagDenied(model, tags))
			return "", false
		}
		return model, true
	}
	st.model, st.log.ModelGroup = model, truncate(name, 128)
	if st.a.auth.SelectTeamForModel(st.id, model, name) { // JWT caller in several teams: bind one that grants the router
		st.log.TeamID = st.id.TeamID
	}
	if err := st.a.auth.CheckModel(st.id, model, name); err != nil {
		st.fail(core.AsError(err))
		return "", false
	}
	// Routing may call billable helpers (embedding): a caller whose budget is spent gets its usual answer first.
	if err := st.a.auth.CheckBudget(st.r.Context(), st.id); err != nil {
		st.fail(budgetError(err))
		return "", false
	}

	in := autoroute.ExtractInput(st.body, shape)
	if shape == autoroute.ShapeResponses {
		in.EstTokens = convert.EstimateResponsesTokens(st.body)
	} else {
		in.EstTokens = convert.EstimateRequestTokens(st.body, st.format)
	}
	var dec autoroute.Decision
	if sticky := st.stickyResponseGroup(); sticky != "" {
		dec = autoroute.Decision{Router: m.Name, Kind: m.Kind, Via: viaSticky, Target: sticky, Reason: "previous_response_id"}
	} else {
		dec = m.Route(st.r.Context(), &in, st.autoDeps(m))
	}
	result := dec.Degraded
	// The chosen model must be a real model group. A target that is not configured (or is itself only an
	// auto-router: routers do not chain) falls back to the router's default model.
	if _, found := st.a.router.Resolve(dec.Target); !found {
		def := m.DefaultModel()
		if _, defFound := st.a.router.Resolve(def); def == "" || def == dec.Target || !defFound {
			st.a.metrics.AutoRoute(m.Name, dec.Via, failTargetUnavailable)
			st.a.log.Warn("auto-router has no usable target", "router", m.Name, "target", dec.Target, "default", def)
			st.fail(core.NewError(http.StatusServiceUnavailable, core.CodeNoDeployment,
				fmt.Sprintf("自动路由 %s 选中的目标模型 %s 未配置, 且没有可用的默认模型", truncate(m.Name, 128), truncate(dec.Target, 128))))
			return "", false
		}
		dec.Reason = "target_unavailable(" + dec.Target + ") " + dec.Reason
		dec.Via, dec.Target, dec.ContextWindowFallbacks = autoroute.ViaDefault, def, nil
		result = failTargetUnavailable
	}
	if result != "" {
		st.a.log.Warn("auto-router fell back to its default model", "router", m.Name, "cause", result,
			"target", dec.Target, "request_id", st.log.RequestID)
	}
	st.a.metrics.AutoRoute(m.Name, dec.Via, result)
	st.route = &routeState{routed: true, dec: dec, consumed: consumed}
	st.log.RouteInfo = dec.RouteInfo()
	h := st.w.Header()
	h.Set("X-Stllm-Auto-Router", autoroute.HeaderValue(m.Name))
	h.Set("X-Stllm-Auto-Router-Target", autoroute.HeaderValue(dec.Target))
	h.Set("X-Stllm-Auto-Router-Via", dec.Via)
	h.Set("X-Stllm-Auto-Router-Reason", autoroute.HeaderValue(dec.Reason))
	return dec.Target, true
}

// stickyResponseGroup keeps a /v1/responses follow-up on the model group whose deployment owns the
// conversation: a natively served response is pinned to its deployment, so routing the next turn to another
// model could only fail. "" when the request is not such a follow-up.
func (st *state) stickyResponseGroup() string {
	if st.endpoint != core.EndpointResponses {
		return ""
	}
	pid, _ := st.body["previous_response_id"].(string)
	if pid == "" {
		return ""
	}
	scope, scoped := respScope(st.id)
	if _, valid := resourceID(pid); !valid || !scoped {
		return ""
	}
	rec := st.a.loadResponse(st.r.Context(), scope, pid)
	if rec == nil || !rec.Native || rec.Group == "" {
		return ""
	}
	if _, ok := st.a.router.Resolve(rec.Group); !ok {
		return ""
	}
	return rec.Group
}

// autoContextFallbacks are the router's context-window escalation models, held to the caller's model access
// like any other model the request may reach.
func (st *state) autoContextFallbacks(allowed func([]string) []string) []string {
	if st.route == nil || len(st.route.dec.ContextWindowFallbacks) == 0 {
		return nil
	}
	return allowed(append([]string(nil), st.route.dec.ContextWindowFallbacks...))
}

// ---------------------------------------------------------------- helper calls (embedding, classifier)

func (st *state) autoDeps(m *autoroute.Marker) *autoroute.Deps {
	d := &autoroute.Deps{}
	if !st.id.IsMaster {
		d.Allowed = func(model string) bool {
			group, ok := st.a.router.Resolve(model)
			return ok && st.a.auth.CheckModel(st.id, model, group) == nil
		}
	}
	switch m.Kind {
	case autoroute.KindSemantic:
		base := st.a.routeEmbedder(m)
		d.EmbeddingSig, d.EmbedRoutes = base.EmbeddingSig, base.EmbedRoutes
		d.CacheScope = st.cacheScope()
		d.EmbedAsk = func(ctx context.Context, model, text string) ([]float32, error) {
			return st.embedAsk(ctx, m, model, text)
		}
	case autoroute.KindComplexity:
		d.Classify = func(ctx context.Context, model, system, user string, maxTokens int) (string, error) {
			return st.classify(ctx, m, model, system, user, maxTokens)
		}
	}
	return d
}

// embeddingSig identifies the deployments currently behind an embedding model group.
func (a *App) embeddingSig(model string) string {
	group, ok := a.router.Resolve(model)
	if !ok {
		return "unresolved:" + model
	}
	var b strings.Builder
	for _, d := range a.router.GroupDeployments(group) {
		b.WriteString(d.ID)
		b.WriteByte('|')
		b.WriteString(d.Provider)
		b.WriteByte('|')
		b.WriteString(d.UpstreamModel)
		b.WriteByte('|')
		b.WriteString(d.APIBase)
		b.WriteByte(';')
	}
	return b.String()
}

// helperLimit rate-limits a router's helper call made on behalf of a caller. The helper has its own
// buckets ("…|autoroute") sized like the caller's request limits: it does not eat into the quota of real
// requests, yet a caller who is over its limit cannot make the gateway issue unbounded helper calls.
func (st *state) helperLimit(ctx context.Context) (ratelimit.Ticket, error) {
	var limits []ratelimit.Limit
	if !st.id.IsMaster {
		if rpm, _ := st.keyLimits(); rpm > 0 && st.id.KeyHash != "" {
			limits = append(limits, ratelimit.Limit{Scope: "key:" + st.id.KeyHash + "|autoroute", RPM: rpm})
		}
		if st.id.TeamID != "" && st.id.TeamRPM > 0 {
			limits = append(limits, ratelimit.Limit{Scope: "team:" + st.id.TeamID + "|autoroute", RPM: st.id.TeamRPM})
		}
		if st.id.OrgID != "" && st.id.OrgRPM > 0 {
			limits = append(limits, ratelimit.Limit{Scope: "org:" + st.id.OrgID + "|autoroute", RPM: st.id.OrgRPM})
		}
	}
	if g := st.cfg.RateLimit.GlobalRPM; g > 0 {
		limits = append(limits, ratelimit.Limit{Scope: "global|autoroute", RPM: g})
	}
	if len(limits) == 0 {
		return nil, nil
	}
	t, err := st.a.limiter.Acquire(ctx, limits, 0)
	if err != nil {
		return nil, &autoroute.Error{Class: autoroute.FailRateLimited, Err: err}
	}
	return t, nil
}

// helperText applies the caller's input guardrails to text that is about to leave the gateway in a helper
// call: what a guardrail masks for the model must be masked for the embedding / classifier model too.
func (st *state) helperText(ctx context.Context, text string) (string, error) {
	guards, gerr := st.a.guardsFor(st.id)
	if gerr != nil { // a guardrail policy cannot be honoured: fail closed, as a block
		return "", &autoroute.Error{Class: autoroute.FailBlocked}
	}
	if !guards.HasInput() {
		return text, nil
	}
	out, v := guards.CheckInput(ctx, text)
	if v.Blocked {
		return "", &autoroute.Error{Class: autoroute.FailBlocked}
	}
	return out, nil
}

// helperCall is the outcome of one helper call through the router.
type helperCall struct {
	start time.Time
	lease *router.Lease
	usage core.Usage
	cost  float64
}

// embedVia calls the embedding model group through the normal router (retries, cooldowns, deployment
// limits) and returns one vector per input, in input order. hc is non-nil whenever an upstream answered
// (the call cost something even if its vectors turn out unusable).
func (a *App) embedVia(ctx context.Context, cfg *config.Config, model string, texts []string, filter func(*core.Deployment) bool) ([][]float32, *helperCall, error) {
	var est int64
	for _, t := range texts {
		est += convert.EstimateTokens(t)
	}
	hc := &helperCall{start: time.Now()}
	var resp *provider.Response
	lease, err := a.router.Execute(ctx, router.Request{Model: model, Filter: filter, EstTokens: est},
		func(ctx context.Context, dep *core.Deployment, upModel string) error {
			body := map[string]any{"model": upModel, "input": texts}
			for k, v := range dep.ExtraBody {
				body[k] = v
			}
			raw, merr := json.Marshal(body)
			if merr != nil {
				return core.ErrBadRequest("请求体无法序列化")
			}
			rs, derr := a.upstream.Do(ctx, dep, provider.Call{Endpoint: core.EndpointEmbeddings, Model: upModel, Body: raw})
			if derr != nil {
				return derr
			}
			resp = rs
			return nil
		})
	if err != nil {
		return nil, nil, err
	}
	hc.lease = lease
	usage, ok := convert.UsageFromOpenAI(resp.Body)
	if !ok {
		usage = core.Usage{PromptTokens: est, Estimated: true}
	}
	hc.usage = usage
	hc.cost = observe.Cost(lease.Dep.Pricing, usage, cfg.General.USDToCNY)
	lease.Done(usage.Total(), nil)

	var parsed struct {
		Data []struct {
			Index     *int      `json:"index"`
			Embedding []float32 `json:"embedding"`
		} `json:"data"`
	}
	if jerr := json.Unmarshal(resp.Body, &parsed); jerr != nil || len(parsed.Data) != len(texts) {
		return nil, hc, &autoroute.Error{Class: autoroute.FailBadVectors, Err: fmt.Errorf("embedding response carries %d vectors for %d inputs", len(parsed.Data), len(texts))}
	}
	out := make([][]float32, len(texts))
	for i, d := range parsed.Data {
		idx := i
		if d.Index != nil {
			idx = *d.Index
		}
		if idx < 0 || idx >= len(out) || out[idx] != nil || len(d.Embedding) == 0 {
			return nil, hc, &autoroute.Error{Class: autoroute.FailBadVectors, Err: fmt.Errorf("embedding response is malformed")}
		}
		out[idx] = d.Embedding
	}
	return out, hc, nil
}

// helperRow records a helper call in the request log. billed rows belong to the caller (LiteLLM bills the
// routing embedding to the caller's key); the others are the gateway's own (no key), so their cost is
// visible without being charged to anyone.
func (st *state) helperRow(hc *helperCall, endpoint, suffix, router, reason string, billed bool) {
	st.a.helperRow(hc, endpoint, st.log.RequestID+suffix, router, reason, func(l *core.SpendLog) {
		l.ClientIP, l.UserAgent = st.log.ClientIP, st.log.UserAgent
		if !billed {
			return
		}
		l.KeyHash, l.KeyAlias, l.TeamID, l.UserID = st.log.KeyHash, st.log.KeyAlias, st.log.TeamID, st.log.UserID
		if !st.id.IsMaster {
			st.a.auth.AddSpend(st.id, l.Cost)
		}
		l.SkipUserSpend = st.id.SkipUserSpend()
		l.Charges = st.id.Charges()
	})
}

func (a *App) helperRow(hc *helperCall, endpoint, requestID, router, reason string, owner func(*core.SpendLog)) {
	if hc == nil || hc.lease == nil {
		return
	}
	now := time.Now()
	dep := hc.lease.Dep
	l := &core.SpendLog{
		RequestID: requestID, StartTime: hc.start, EndTime: now, Day: hc.start.In(a.loc).Format("2006-01-02"),
		KeyAlias: autoRouterInternalAlias, Endpoint: endpoint, ModelGroup: hc.lease.Group, DeploymentID: dep.ID,
		Provider: dep.Provider, UpstreamModel: hc.lease.UpstreamModel,
		PromptTokens: hc.usage.PromptTokens, CompletionTokens: hc.usage.CompletionTokens,
		CacheReadTokens: hc.usage.CacheReadTokens, TotalTokens: hc.usage.Total(), Cost: hc.cost,
		Status: "success", HTTPStatus: http.StatusOK, LatencyMs: now.Sub(hc.start).Milliseconds(), Attempts: hc.lease.Attempts,
		RouteInfo: autoroute.Decision{Router: router, Via: viaHelper, Target: hc.lease.Group, Reason: reason}.RouteInfo(),
	}
	if owner != nil {
		owner(l)
	}
	a.metrics.ObserveRequest(l)
	a.recorder.Record(l)
}

// isHelperRow reports whether a request-log row is an auto-router helper call.
func isHelperRow(l *core.SpendLog) bool {
	return l.RouteInfo != "" && strings.Contains(l.RouteInfo, ";via="+viaHelper+";")
}

// embedAsk embeds the caller's current ask for a semantic router: masked by the caller's guardrails, held
// to its residency policy and helper rate limit, billed to it as its own request-log row.
func (st *state) embedAsk(ctx context.Context, m *autoroute.Marker, model, text string) ([]float32, error) {
	text, err := st.helperText(ctx, text)
	if err != nil {
		return nil, err
	}
	ticket, err := st.helperLimit(ctx)
	if err != nil {
		return nil, err
	}
	if ticket != nil {
		defer ticket.Release(0)
	}
	vecs, hc, err := st.a.embedVia(ctx, st.cfg, model, []string{text}, func(d *core.Deployment) bool {
		return notAnthropic(d) && st.regionAdmits(d)
	})
	st.helperRow(hc, core.EndpointEmbeddings, "-ar-emb", m.Name, reasonRoutingEmbedding, true)
	if err != nil {
		return nil, err
	}
	return vecs[0], nil
}

// embedRoutes embeds a router's example utterances. It runs outside any request (see autoroute.Deps), so it
// only uses application state; the cost is logged as the gateway's own.
func (a *App) embedRoutes(ctx context.Context, routerName, model string, texts []string) ([][]float32, error) {
	cfg := a.cfg.Load()
	cnOnly := cfg.General.DataResidency == "cn_only"
	vecs, hc, err := a.embedVia(ctx, cfg, model, texts, func(d *core.Deployment) bool {
		return notAnthropic(d) && !(cnOnly && d.Region == core.RegionGlobal)
	})
	a.helperRow(hc, core.EndpointEmbeddings, newID("ar-utt-"), routerName, reasonRouteEmbeddings, nil)
	return vecs, err
}

// classify asks the classifier model group for a verdict on the caller's ask. The call is the gateway's
// own: it is not billed to the caller and does not appear in the caller's request log (LiteLLM's
// behaviour); its cost is logged without a key.
func (st *state) classify(ctx context.Context, m *autoroute.Marker, model, system, user string, maxTokens int) (string, error) {
	user, err := st.helperText(ctx, user)
	if err != nil {
		return "", err
	}
	ticket, err := st.helperLimit(ctx)
	if err != nil {
		return "", err
	}
	if ticket != nil {
		defer ticket.Release(0)
	}
	a := st.a
	body := map[string]any{
		"messages": []any{
			map[string]any{"role": "system", "content": system},
			map[string]any{"role": "user", "content": user},
		},
		"max_tokens": maxTokens, "temperature": 0,
	}
	est := convert.EstimateRequestTokens(body, core.FormatOpenAI)
	hc := &helperCall{start: time.Now()}
	var resp *provider.Response
	lease, err := a.router.Execute(ctx, router.Request{Model: model, Mode: core.ModeChat, Filter: st.regionAdmits, EstTokens: est},
		func(ctx context.Context, dep *core.Deployment, upModel string) error {
			if dm := a.dbModel(dep.ID); dm != nil && dm.mock != "" {
				usage := core.Usage{PromptTokens: est, CompletionTokens: convert.EstimateTokens(dm.mock)}
				resp = &provider.Response{Status: http.StatusOK, Body: synthesizeCompletion(wireFormat(dep), upModel, dm.mock, "stop", usage)}
				return nil
			}
			raw, _, berr := buildChatBody(body, core.FormatOpenAI, dep, upModel, false)
			if berr != nil {
				return berr
			}
			ep := core.EndpointChat
			if isAnthropic(dep) {
				ep = core.EndpointMessages
			}
			rs, derr := a.upstream.Do(ctx, dep, provider.Call{Endpoint: ep, Model: upModel, Body: raw})
			if derr != nil {
				return derr
			}
			resp = rs
			return nil
		})
	if err != nil {
		return "", err
	}
	format := wireFormat(lease.Dep)
	var ok bool
	if format == core.FormatAnthropic {
		hc.usage, ok = convert.UsageFromAnthropic(resp.Body)
	} else {
		hc.usage, ok = convert.UsageFromOpenAI(resp.Body)
	}
	text := convert.ResponseText(format, resp.Body)
	if !ok {
		hc.usage = core.Usage{PromptTokens: est, CompletionTokens: convert.EstimateTokens(text), Estimated: true}
	}
	hc.lease = lease
	hc.cost = observe.Cost(lease.Dep.Pricing, hc.usage, st.cfg.General.USDToCNY)
	lease.Done(hc.usage.Total(), nil)
	st.helperRow(hc, core.EndpointChat, "-ar-cls", m.Name, reasonRoutingClassifier, false)
	return text, nil
}
