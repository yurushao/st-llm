package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"stllm/internal/auth"
	"stllm/internal/cache"
	"stllm/internal/config"
	"stllm/internal/convert"
	"stllm/internal/core"
	"stllm/internal/guardrail"
	"stllm/internal/observe"
	"stllm/internal/provider"
	"stllm/internal/ratelimit"
	"stllm/internal/router"
)

const maxCapturedText = 1 << 20

// state carries one data-plane request through the pipeline and guarantees it is recorded exactly once.
type state struct {
	a        *App
	w        http.ResponseWriter
	r        *http.Request
	cfg      *config.Config
	format   string // client wire format
	endpoint string
	start    time.Time

	id     *auth.Identity
	body   map[string]any
	model  string // as requested
	group  string
	stream bool
	est    int64 // estimated prompt tokens
	guards *guardrail.Set
	gr     guardState // guardrail selection flags and report; see guardrail_request.go
	// attemptAt is when the first upstream attempt of the request started (zero: none yet); see noteAttempt.
	attemptAt time.Time
	// inOrigin is where the text currently handed to the input guardrails came from (see fromRole).
	inOrigin guardrail.Origin

	ticket ratelimit.Ticket
	lease  *router.Lease
	route  *routeState // auto-router decision / tag filter; nil for most requests (see autoroute.go)

	log      core.SpendLog
	respText string
	done     bool
	ttft     time.Duration

	tr  *reqTrace   // OpenTelemetry trace state; nil unless trace export is on (see otel.go)
	sem *semPending // semantic-cache entry to index when the request succeeds (see semantic.go)
	rag *ragState   // retrieval from gateway-managed vector stores (nil for most requests; see vs_rag.go)
}

func (a *App) newState(w http.ResponseWriter, r *http.Request, endpoint, format string) *state {
	st := &state{a: a, w: w, r: r, cfg: a.cfg.Load(), format: format, endpoint: endpoint, start: time.Now()}
	st.log = core.SpendLog{
		RequestID: reqID(r), StartTime: st.start, Endpoint: endpoint,
		ClientIP: clientIP(r), UserAgent: truncate(r.UserAgent(), 200),
	}
	st.tr = a.startTrace(w, r)
	a.metrics.InFlight(1)
	return st
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 { // don't cut a UTF-8 sequence in half
		n--
	}
	return s[:n]
}

// authenticate resolves the caller. Returns false after writing the error.
func (st *state) authenticate() bool {
	id, err := st.a.authenticate(st.r)
	if err != nil {
		st.fail(err)
		return false
	}
	st.id = id
	st.log.KeyHash, st.log.KeyAlias, st.log.TeamID, st.log.UserID = id.KeyHash, id.KeyAlias, id.TeamID, id.UserID
	st.log.ProjectID = id.ProjectID
	return true
}

// readJSON reads and decodes the request body as a JSON object.
func (st *state) readJSON() bool {
	raw, err := io.ReadAll(http.MaxBytesReader(st.w, st.r.Body, int64(st.cfg.Server.MaxBodyMB)<<20))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			st.fail(core.NewError(http.StatusRequestEntityTooLarge, core.CodeBodyTooLarge,
				fmt.Sprintf("请求体超过上限 %d MB", st.cfg.Server.MaxBodyMB)))
		} else {
			st.fail(core.ErrBadRequest("读取请求体失败"))
		}
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var body map[string]any
	if err := dec.Decode(&body); err != nil || body == nil {
		st.fail(core.ErrBadRequest("请求体不是合法的 JSON 对象"))
		return false
	}
	st.body = body
	st.log.SessionID = requestSessionID(st.r, body)
	return true
}

// resolveModel extracts the model, resolves the group and checks access + budget.
func (st *state) resolveModel() bool {
	model, _ := st.body["model"].(string)
	if model == "" {
		model = st.r.PathValue("deployment") // Azure SDK path style
	}
	if model == "" {
		st.fail(errMissingModel())
		return false
	}
	// A caller-private alias (key `aliases`, team `model_aliases`; the key's wins) only renames: everything
	// below — resolution, access control, budgets, routing — is done on the target, so an alias can never
	// reach a model the caller's allow-lists do not grant. Gateway-wide aliases are resolved by the router.
	if target, isAlias := st.id.ResolveAlias(model); isAlias {
		model = target
	}
	if reg := st.a.auto.reg.Load(); reg != nil { // nil unless an auto-router is configured
		target, routed := st.autoRoute(reg, model)
		if !routed {
			return false
		}
		model = target
	}
	st.model = model
	st.log.ModelGroup = truncate(model, 128)
	group, ok := st.a.router.Resolve(model)
	if !ok {
		// A bare well-known name ("gpt-4o") also reaches a provider-prefixed wildcard group ("openai/gpt-4*").
		if p := inferProvider(model); p != "" && !strings.Contains(model, "/") {
			if g, found := st.a.router.Resolve(p + "/" + model); found {
				group, ok, model = g, true, p+"/"+model
				st.model = model
			}
		}
	}
	if !ok {
		// A caller with a restricted model list is told "no access", not whether the name exists.
		if err := st.a.auth.CheckModel(st.id, model, ""); err != nil && (len(st.id.KeyModels) > 0 || len(st.id.TeamModels) > 0) {
			st.fail(core.AsError(err))
			return false
		}
		st.fail(errUnknownModel(model)) // 400 (not 404) like LiteLLM; see model_errors.go
		return false
	}
	st.group = group
	st.log.ModelGroup = group
	if st.a.auth.SelectTeamForModel(st.id, model, group) { // JWT caller in several teams: bind one that serves the model
		st.log.TeamID = st.id.TeamID
	}
	if err := st.a.auth.CheckModel(st.id, model, group); err != nil {
		st.fail(core.AsError(err))
		return false
	}
	if !st.gateEndpoint() { // the group (or a fallback of it) must serve this endpoint; see endpoint_gate.go
		return false
	}
	st.log.EndUser = endUser(st.body)
	if eu := st.id.ExternalEndUser(); eu != "" { // asserted by the identity provider: not overridable by the body
		st.log.EndUser = eu
	}
	if err := st.a.auth.AttachEndUser(st.r.Context(), st.id, st.log.EndUser); err != nil {
		st.fail(core.AsError(err))
		return false
	}
	if !st.customerDefaultModel() {
		return false
	}
	st.log.Tags = requestTags(st.r, st.body)
	if !st.checkTags() {
		return false
	}
	if !st.attachPools() {
		return false
	}
	if err := st.a.auth.CheckBudget(st.r.Context(), st.id); err != nil {
		st.fail(budgetError(err))
		return false
	}
	if err := st.a.auth.CheckModelBudget(st.r.Context(), st.id, st.model, st.group); err != nil {
		if !st.budgetFallback(err) {
			return false
		}
	}
	st.stream, _ = st.body["stream"].(bool)
	st.log.Stream = st.stream
	st.log.EndUser = endUser(st.body)
	if eu := st.id.ExternalEndUser(); eu != "" { // asserted by the identity provider: not overridable by the body
		st.log.EndUser = eu
	}
	return true
}

// budgetError answers an exhausted budget with 422, LiteLLM's current default (budget_exceeded_status_code):
// unlike 429 it is not auto-retried by the OpenAI/Anthropic SDKs.
func budgetError(err error) *core.Error {
	e := core.AsError(err)
	if e.Code != core.CodeBudgetExceeded {
		return e
	}
	c := *e
	c.Status = http.StatusUnprocessableEntity
	return &c
}

func requestTags(r *http.Request, body map[string]any) []string {
	var tags []string
	add := func(v any) {
		if arr, ok := v.([]any); ok {
			for _, t := range arr {
				if s, ok := t.(string); ok && s != "" && len(tags) < 16 {
					tags = append(tags, truncate(s, 64))
				}
			}
		}
	}
	add(body["tags"])
	if md, ok := body["metadata"].(map[string]any); ok {
		add(md["tags"])
	}
	if md, ok := body["litellm_metadata"].(map[string]any); ok { // where /v1/responses clients put them
		add(md["tags"])
	}
	for _, name := range []string{"X-Stllm-Tags", "X-Litellm-Tags"} {
		h := r.Header.Get(name)
		if h == "" {
			continue
		}
	next:
		for _, t := range strings.Split(h, ",") {
			if t = truncate(strings.TrimSpace(t), 64); t == "" || len(tags) >= 16 {
				continue
			}
			for _, have := range tags {
				if have == t {
					continue next
				}
			}
			tags = append(tags, t)
		}
	}
	return tags
}

func endUser(body map[string]any) string {
	if u, ok := body["user"].(string); ok {
		return truncate(u, 128)
	}
	if md, ok := body["metadata"].(map[string]any); ok {
		if u, ok := md["user_id"].(string); ok {
			return truncate(u, 128)
		}
	}
	return ""
}

// keyLimits returns the effective per-key RPM/TPM (the key's own or the configured defaults); 0 = unlimited.
func (st *state) keyLimits() (rpm, tpm int64) {
	if st.id.IsMaster {
		return 0, 0
	}
	rpm, tpm = st.id.RPM, st.id.TPM
	if rpm == 0 {
		rpm = st.cfg.RateLimit.DefaultRPM
	}
	if tpm == 0 {
		tpm = st.cfg.RateLimit.DefaultTPM
	}
	return rpm, tpm
}

// rateLimit acquires rate-limit capacity for key, team and gateway scopes.
func (st *state) rateLimit() bool {
	rl := st.cfg.RateLimit
	var limits []ratelimit.Limit
	if !st.id.IsMaster {
		rpm, tpm := st.id.RPM, st.id.TPM
		if rpm == 0 {
			rpm = rl.DefaultRPM
		}
		if tpm == 0 {
			tpm = rl.DefaultTPM
		}
		if rpm > 0 || tpm > 0 || st.id.MaxParallel > 0 {
			limits = append(limits, ratelimit.Limit{Scope: "key:" + st.id.KeyHash, RPM: rpm, TPM: tpm, MaxParallel: st.id.MaxParallel})
		}
		if st.group != "" {
			// The model group's default per-key limit: one bucket per (key, group), so calls through an alias
			// of the group draw on the same bucket.
			if grpm, gtpm := st.a.router.GroupKeyLimits(st.group); grpm > 0 || gtpm > 0 {
				limits = append(limits, ratelimit.Limit{Scope: "key:" + st.id.KeyHash + "|model:" + st.group, RPM: grpm, TPM: gtpm})
			}
		}
		if st.id.TeamID != "" && (st.id.TeamRPM > 0 || st.id.TeamTPM > 0) {
			limits = append(limits, ratelimit.Limit{Scope: "team:" + st.id.TeamID, RPM: st.id.TeamRPM, TPM: st.id.TeamTPM})
		}
		if st.id.OrgID != "" && (st.id.OrgRPM > 0 || st.id.OrgTPM > 0) {
			limits = append(limits, ratelimit.Limit{Scope: "org:" + st.id.OrgID, RPM: st.id.OrgRPM, TPM: st.id.OrgTPM})
		}
		limits = projectRateLimits(limits, st.id, st.model, st.group)
	}
	if rl.GlobalRPM > 0 {
		limits = append(limits, ratelimit.Limit{Scope: "global", RPM: rl.GlobalRPM})
	}
	if len(limits) == 0 {
		return true
	}
	t, err := st.a.limiter.Acquire(st.r.Context(), limits, st.est)
	if err != nil {
		e := core.AsError(err)
		if e.Status == http.StatusTooManyRequests {
			st.a.metrics.RateLimited("key")
		}
		st.fail(e)
		return false
	}
	st.ticket = t
	info := t.Info()
	h := st.w.Header()
	// The OpenAI names report the tightest applicable limit. LiteLLM clients read the per-scope names
	// (x-ratelimit-api_key-*); those are only emitted when the key's own limit is that tightest limit.
	keyRPM, keyTPM := st.keyLimits()
	if info.LimitRequests >= 0 {
		h.Set("X-Ratelimit-Limit-Requests", strconv.FormatInt(info.LimitRequests, 10))
		h.Set("X-Ratelimit-Remaining-Requests", strconv.FormatInt(info.RemainingRequests, 10))
		if keyRPM > 0 && keyRPM == info.LimitRequests {
			h.Set("X-Ratelimit-Api_key-Limit-Requests", strconv.FormatInt(info.LimitRequests, 10))
			h.Set("X-Ratelimit-Api_key-Remaining-Requests", strconv.FormatInt(info.RemainingRequests, 10))
		}
	}
	if info.LimitTokens >= 0 {
		h.Set("X-Ratelimit-Limit-Tokens", strconv.FormatInt(info.LimitTokens, 10))
		h.Set("X-Ratelimit-Remaining-Tokens", strconv.FormatInt(info.RemainingTokens, 10))
		if keyTPM > 0 && keyTPM == info.LimitTokens {
			h.Set("X-Ratelimit-Api_key-Limit-Tokens", strconv.FormatInt(info.LimitTokens, 10))
			h.Set("X-Ratelimit-Api_key-Remaining-Tokens", strconv.FormatInt(info.RemainingTokens, 10))
		}
	}
	return true
}

// applyInputGuardrails masks or blocks the request content. Returns false after writing the error.
func (st *state) applyInputGuardrails(apply func(fn func(text string) string)) bool {
	if !st.selectGuards() { // key / team / request selection; see guardrail_request.go
		return false
	}
	if st.guards.HasToolAny() && !st.checkDeclaredTools() { // tool_permission
		return false
	}
	if !st.guards.HasInput() {
		return true
	}
	var verdicts []guardrail.Verdict
	ctx := st.r.Context()
	t0 := st.tr.now()
	apply(func(text string) string {
		if text == "" {
			return text
		}
		out, v := st.guards.CheckInputRec(guardrail.WithOrigin(ctx, st.inOrigin), text, st.gr.rec)
		verdicts = append(verdicts, v)
		return out
	})
	v := guardrail.MergeVerdicts(verdicts...)
	st.tr.guard("input", t0, &v)
	st.noteVerdict(v)
	if v.Blocked {
		if v.Reply {
			st.replyBlocked(v)
		} else {
			st.blocked(v)
		}
		return false
	}
	return true
}

func (st *state) noteVerdict(v guardrail.Verdict) {
	if v.Masked > 0 {
		st.a.metrics.GuardrailEvent("mask", "mask")
	}
	for _, h := range v.Hits {
		st.a.metrics.GuardrailEvent(h.Guardrail, "hit")
	}
}

func (st *state) blocked(v guardrail.Verdict) {
	st.a.metrics.GuardrailEvent(v.Guardrail, "block")
	st.a.alerter.Notify(core.Alert{
		Type: "guardrail", Level: "warn", Title: "内容护栏拦截了一次请求",
		Body:      fmt.Sprintf("护栏: %s\n类别: %s\n密钥: %s\n模型: %s", v.Guardrail, v.Category, st.log.KeyAlias, st.group),
		DedupeKey: "guardrail:" + v.Guardrail + ":" + st.log.KeyHash,
	})
	e := core.NewError(http.StatusBadRequest, core.CodeContentPolicy, guardBlockMessage(v, "请求内容触发了内容安全策略, 已被拦截"))
	st.log.Status = "blocked"
	st.guardHeaders()
	st.fail(e)
}

func (st *state) residencyFilter(extra func(*core.Deployment) bool) func(*core.Deployment) bool {
	cnOnly := st.cfg.General.DataResidency == "cn_only" || st.id.CNOnly
	return func(d *core.Deployment) bool {
		if cnOnly && d.Region == core.RegionGlobal {
			return false
		}
		if st.id.RegionOnly != "" && d.Region != st.id.RegionOnly {
			return false
		}
		if !st.tagAdmits(d) {
			return false
		}
		if !endpointServes(d, st.endpoint) { // model_info.mode / supported_endpoints; see endpoint_gate.go
			return false
		}
		return extra == nil || extra(d)
	}
}

func (st *state) cacheScope() string {
	switch st.cfg.Cache.Scope {
	case "global":
		return ""
	case "team":
		if st.id.TeamID != "" {
			return "team:" + st.id.TeamID
		}
	}
	if st.id.IsMaster {
		return "master"
	}
	return "key:" + st.id.KeyHash
}

// perRequestFallbacks reads one per-request fallback list: the flat form {"<field>": ["m1", "m2"]} or
// LiteLLM's {"router_settings_override": {"<field>": [{"<requested model>": ["m1", "m2"]}]}}.
func perRequestFallbacks(body map[string]any, field string) []string {
	var out []string
	add := func(v any) {
		arr, _ := v.([]any)
		for _, e := range arr {
			if s, ok := e.(string); ok && s != "" && len(out) < 16 {
				out = append(out, truncate(s, 128))
			}
		}
	}
	add(body[field])
	if ov, ok := body["router_settings_override"].(map[string]any); ok {
		model, _ := body["model"].(string)
		entries, _ := ov[field].([]any)
		for _, e := range entries {
			if m, ok := e.(map[string]any); ok {
				add(m[model])
			}
		}
	}
	return out
}

// perRequestRetries reads num_retries from the body or from router_settings_override (nil when absent or
// not a non-negative integer).
func perRequestRetries(body map[string]any) *int {
	read := func(v any) *int {
		n, ok := v.(json.Number)
		if !ok {
			return nil
		}
		i, err := n.Int64()
		if err != nil || i < 0 {
			return nil
		}
		r := int(min(i, router.MaxRequestRetries))
		return &r
	}
	if ov, ok := body["router_settings_override"].(map[string]any); ok {
		if r := read(ov["num_retries"]); r != nil {
			return r
		}
	}
	return read(body["num_retries"])
}

// routeRequest builds the router request with the caller's per-request routing options. Fallback models
// named by the caller are held to the caller's own model access: a key restricted to one model must not
// reach another one by listing it as a fallback. (Fallbacks configured by the operator are the operator's
// decision and are not filtered.)
func (st *state) routeRequest(filter func(*core.Deployment) bool) router.Request {
	allowed := func(names []string) []string {
		if st.id == nil || st.id.IsMaster || len(names) == 0 {
			return names
		}
		kept := names[:0]
		for _, name := range names {
			group, ok := st.a.router.Resolve(name)
			if ok && st.a.auth.CheckModel(st.id, name, group) == nil {
				kept = append(kept, name)
			}
		}
		return kept
	}
	ctxFallbacks := allowed(perRequestFallbacks(st.body, "context_window_fallbacks"))
	if len(ctxFallbacks) == 0 {
		ctxFallbacks = st.autoContextFallbacks(allowed) // an auto-router's "escalate on context-window error"
	}
	return router.Request{
		Model: st.model, Filter: filter, EstTokens: st.est,
		Fallbacks:              allowed(perRequestFallbacks(st.body, "fallbacks")),
		ContextWindowFallbacks: ctxFallbacks,
		ContentPolicyFallbacks: allowed(perRequestFallbacks(st.body, "content_policy_fallbacks")),
		NumRetries:             perRequestRetries(st.body),
		Strategy:               perRequestStrategy(st.body),
		OnAttempt:              st.noteAttempt,
	}
}

// noteAttempt marks the start of the first upstream attempt: everything before it is the request's queue
// time (stllm_request_queue_time_seconds / litellm_request_queue_time_seconds).
func (st *state) noteAttempt() {
	if st.attemptAt.IsZero() {
		st.attemptAt = time.Now()
	}
}

// perRequestStrategy reads router_settings_override.routing_strategy: the caller may choose how the router
// picks among the deployments it would consider anyway (it adds no deployment and lifts no limit).
func perRequestStrategy(body map[string]any) string {
	if ov, ok := body["router_settings_override"].(map[string]any); ok {
		if s, ok := ov["routing_strategy"].(string); ok {
			return truncate(s, 64)
		}
	}
	return ""
}

// regionServes reports whether the model group has a deployment the identity's data-residency policy admits.
func (st *state) regionServes(group string) bool {
	cnOnly := st.cfg.General.DataResidency == "cn_only" || st.id.CNOnly
	for _, d := range st.a.router.GroupDeployments(group) {
		if cnOnly && d.Region == core.RegionGlobal {
			continue
		}
		if st.id.RegionOnly != "" && d.Region != st.id.RegionOnly {
			continue
		}
		return true
	}
	return false
}

// customerDefaultModel applies the customer's default_model: when the customer is restricted to a region
// and the requested model has no deployment there, the request is served by the customer's default model
// instead of being refused (LiteLLM documents the field as "if no equivalent model in allowed region —
// default all requests to this model"). The substitute passes the same access checks as a model the caller
// named itself, so it cannot be used to reach a model outside the calling key's allow-list.
func (st *state) customerDefaultModel() bool {
	def := st.id.CustomerDefaultModel
	if def == "" || st.id.CustomerRegion == "" || def == st.model || st.regionServes(st.group) {
		return true
	}
	group, ok := st.a.router.Resolve(def)
	if !ok || !st.regionServes(group) {
		return true // nothing better to offer: the residency filter refuses the original request as before
	}
	if err := st.a.auth.CheckModel(st.id, def, group); err != nil {
		st.fail(core.AsError(err))
		return false
	}
	st.log.FallbackFrom = st.group
	st.model, st.group, st.log.ModelGroup = def, group, group
	return true
}

// attachPools makes the request draw on the shared budgets it falls under: declared tags it carries and
// the model access groups through which its caller reaches the model.
func (st *state) attachPools() bool {
	var refs []core.Charge
	for _, t := range st.log.Tags {
		refs = append(refs, core.Charge{Kind: core.ScopeTag, ID: t})
	}
	for _, g := range st.a.auth.GrantingGroups(st.id, st.group) {
		refs = append(refs, core.Charge{Kind: core.ScopeAccessGroup, ID: g})
	}
	if len(refs) == 0 {
		return true
	}
	if err := st.a.auth.AttachPools(st.r.Context(), st.id, refs); err != nil {
		st.fail(core.AsError(err))
		return false
	}
	return true
}

// budgetFallback handles a spent per-model budget of the key: when the key names budget fallbacks for the
// model, the first of them that the caller may call and whose own budget is not spent serves the request.
// Returns false after writing the error.
func (st *state) budgetFallback(cause error) bool {
	e := core.AsError(cause)
	if e.Code != core.CodeBudgetExceeded || len(st.id.BudgetFallbacks) == 0 {
		st.fail(budgetError(cause))
		return false
	}
	list := st.id.BudgetFallbacks[st.group]
	if len(list) == 0 {
		list = st.id.BudgetFallbacks[st.model]
	}
	for _, name := range list {
		group, ok := st.a.router.Resolve(name)
		if !ok || group == st.group {
			continue
		}
		if st.a.auth.CheckModel(st.id, name, group) != nil {
			continue
		}
		if st.a.auth.CheckModelBudget(st.r.Context(), st.id, name, group) != nil {
			continue
		}
		st.log.FallbackFrom = st.group
		st.model, st.group, st.log.ModelGroup = name, group, group
		st.w.Header().Set("X-Stllm-Budget-Fallback", group)
		return st.attachPools() // the substitute's access groups are charged too
	}
	st.fail(budgetError(cause))
	return false
}

// fail writes the error to the client and records the request.
func (st *state) fail(e *core.Error) {
	if e.Status >= 500 && e.Cause != nil {
		st.a.log.Error("request failed", "request_id", st.log.RequestID, "err", e.Error())
	}
	e = st.clientError(e)
	writeErr(st.w, st.r, e, st.format)
	st.finishErr(e)
}

// attributeUnrouted stamps provider and deployment on a request that never reached the router (rejected by a
// rate limit, budget or guardrail, or answered from the cache) when the model group leaves no doubt: the
// provider when every deployment of the group shares it, the deployment when the group has exactly one.
// Per-provider and per-deployment failure reports can then count these rows too.
func (st *state) attributeUnrouted() {
	deps := st.a.router.GroupDeployments(st.group)
	if len(deps) == 0 {
		return
	}
	provider := deps[0].Provider
	for _, d := range deps[1:] {
		if d.Provider != provider {
			return
		}
	}
	st.log.Provider = provider
	if len(deps) == 1 && st.log.DeploymentID == "" {
		st.log.DeploymentID = deps[0].ID
		if st.log.UpstreamModel == "" && !strings.Contains(deps[0].UpstreamModel, "*") {
			st.log.UpstreamModel = deps[0].UpstreamModel
		}
	}
}

// clientError maps a gateway error to what the client is told. An upstream timeout is 504 by default and
// 408 (LiteLLM's status) when router.timeout_status says so; an unreachable upstream is 502 by default and 500
// (LiteLLM's status) when router.connect_error_status says so. The router always sees the original.
func (st *state) clientError(e *core.Error) *core.Error {
	if e.Code == core.CodeUpstreamTimeout && e.Status == http.StatusGatewayTimeout && st.cfg.Router.TimeoutStatus == http.StatusRequestTimeout {
		c := *e
		c.Status = http.StatusRequestTimeout
		return &c
	}
	if e.Transport && e.Status == http.StatusBadGateway && st.cfg.Router.ConnectErrorStatus == http.StatusInternalServerError {
		c := *e
		c.Status = http.StatusInternalServerError
		return &c
	}
	return e
}

// finishErr records a failed request without writing anything (used once the response has started).
func (st *state) finishErr(e *core.Error) {
	if st.log.Status == "" {
		st.log.Status = "failure"
		if e.Status == 499 {
			st.log.Status = "cancelled"
		}
	}
	st.log.HTTPStatus, st.log.ErrorCode, st.log.ErrorMessage = e.Status, e.Code, truncate(e.Message, 500)
	if e.Upstream && e.Status >= 500 && st.group != "" {
		st.a.alerter.Notify(core.Alert{
			Type: "failure", Level: "error", Title: fmt.Sprintf("模型 %s 请求失败 (所有重试与回退已耗尽)", st.group),
			Body: fmt.Sprintf("状态码: %d\n错误: %s", e.Status, truncate(e.Message, 300)), DedupeKey: "failure:" + st.group,
		})
	}
	st.finish(core.Usage{}, 0, e)
}

// finish releases resources and records the request. Safe to call once; later calls are ignored.
func (st *state) finish(u core.Usage, cost float64, streamErr *core.Error) {
	if st.done {
		return
	}
	st.done = true
	st.a.metrics.InFlight(-1)
	total := u.Total()
	if st.lease != nil {
		var lerr error
		if streamErr != nil && streamErr.Upstream {
			lerr = streamErr
		}
		st.lease.Done(total, lerr)
		st.log.DeploymentID, st.log.Provider = st.lease.Dep.ID, st.lease.Dep.Provider
		st.log.UpstreamModel, st.log.Attempts, st.log.FallbackFrom = st.lease.UpstreamModel, st.lease.Attempts, st.lease.FallbackFrom
	} else if st.group != "" && st.log.Provider == "" {
		st.attributeUnrouted()
	}
	if st.ticket != nil {
		if total == 0 {
			total = st.est
		}
		st.ticket.Release(total)
	}
	l := &st.log
	if l.Status == "" {
		l.Status, l.HTTPStatus = "success", http.StatusOK
	}
	l.EndTime = time.Now()
	l.Day = l.StartTime.In(st.a.loc).Format("2006-01-02")
	l.LatencyMs = l.EndTime.Sub(l.StartTime).Milliseconds()
	l.TTFTMs = st.ttft.Milliseconds()
	l.PromptTokens, l.CompletionTokens, l.CacheReadTokens, l.TotalTokens = u.PromptTokens, u.CompletionTokens, u.CacheReadTokens, u.Total()
	l.Cost = cost
	if st.lease != nil && l.CostBreakdown == nil {
		l.CostBreakdown = costBreakdown(st.lease.Dep, u, cost, st.cfg.General.USDToCNY) // see cost_breakdown.go
	}
	if st.cfg.General.StorePrompts && st.body != nil {
		max := st.cfg.General.MaxPromptLogKB << 10
		if b, err := json.Marshal(st.body); err == nil {
			l.RequestBody = truncate(string(b), max)
		}
		l.ResponseBody = truncate(st.respText, max)
	}
	if st.id != nil && !st.id.IsMaster {
		st.a.auth.AddSpend(st.id, cost)
	}
	l.SkipUserSpend = st.id.SkipUserSpend()
	l.Charges = st.id.Charges()
	l.GuardrailInfo = st.guardLogInfo() // which guardrails ran (names, status, counts); see guardrail_request.go
	if !st.attemptAt.IsZero() {
		l.QueueTime = max(st.attemptAt.Sub(st.start), time.Nanosecond)
	}
	if cost > 0 && l.EndUser != "" && st.id != nil && st.id.EndUser == "" {
		// A paying request named a customer nobody declared: have its record created with the spend, while
		// the creation caps allow (see customers_auto.go).
		l.AutoCreateEndUser = st.a.autoCust.allow(st.cfg, st.id.KeyHash, l.EndUser)
	}
	st.a.metrics.ObserveRequest(l)
	st.semanticStore()
	if st.id != nil { // unauthenticated noise is not persisted (it would let anyone fill the log table)
		l.Trace = st.tr.finish(st)
		st.a.recorder.Record(l)
	}
}

func (st *state) setRouteHeaders(cacheState string) {
	h := st.w.Header()
	if st.lease != nil {
		st.log.ModelGroup = st.lease.Group // the group that actually served (differs after a fallback)
	}
	h.Set("X-Stllm-Model-Group", st.log.ModelGroup)
	h.Set("X-Stllm-Cache", cacheState)
	h.Set("X-Litellm-Call-Id", st.log.RequestID)
	st.guardHeaders()
	if st.lease != nil {
		h.Set("X-Stllm-Deployment-Id", st.lease.Dep.ID)
		h.Set("X-Stllm-Provider", st.lease.Dep.Provider)
		h.Set("X-Stllm-Attempts", strconv.Itoa(st.lease.Attempts))
		h.Set("X-Litellm-Model-Id", st.lease.Dep.ID)
		// LiteLLM's reliability headers. The router reports total attempts and whether another group served,
		// so with a fallback these are lower bounds: at least one fallback, and the remaining attempts as retries.
		fallbacks := 0
		if st.lease.FallbackFrom != "" {
			h.Set("X-Stllm-Fallback-From", st.lease.FallbackFrom)
			fallbacks = 1
		}
		h.Set("X-Litellm-Attempted-Fallbacks", strconv.Itoa(fallbacks))
		h.Set("X-Litellm-Attempted-Retries", strconv.Itoa(max(st.lease.Attempts-1-fallbacks, 0)))
		h.Set("X-Litellm-Model-Group", st.lease.Group)
	}
}

func setCostHeader(w http.ResponseWriter, cost float64) {
	v := strconv.FormatFloat(cost, 'f', -1, 64)
	w.Header().Set("X-Stllm-Response-Cost", v)
	w.Header().Set("X-Litellm-Response-Cost", v)
}

// ---------- chat completions & messages ----------

var gatewayFields = []string{"cache", "fallbacks", "tags", "request_id", "guardrails", "router_settings_override",
	"num_retries", "context_window_fallbacks", "content_policy_fallbacks", "litellm_metadata",
	guardInfoFlag, guardMetaDisable, guardMetaDisableOne, guardMetaOptOut}

func isAnthropic(d *core.Deployment) bool { return d.Format == core.FormatAnthropic }

func wireFormat(d *core.Deployment) string {
	if isAnthropic(d) {
		return core.FormatAnthropic
	}
	return core.FormatOpenAI
}

func shallowCopy(m map[string]any) map[string]any {
	out := make(map[string]any, len(m)+2)
	for k, v := range m {
		out[k] = v
	}
	return out
}

// buildChatBody produces the upstream request body for one deployment.
// injectedUsage reports whether stream usage was requested on the client's behalf.
func buildChatBody(body map[string]any, clientFormat string, dep *core.Deployment, upModel string, stream bool) (raw []byte, injectedUsage bool, err error) {
	out := shallowCopy(body)
	for _, f := range gatewayFields {
		delete(out, f)
	}
	up := wireFormat(dep)
	switch {
	case clientFormat == core.FormatOpenAI && up == core.FormatOpenAI:
		if dep.Provider != "openai" && dep.Provider != "azure" {
			delete(out, "metadata") // OpenAI-only parameter most compatible vendors reject
		}
	case clientFormat == core.FormatOpenAI && up == core.FormatAnthropic:
		delete(out, "metadata")
		defMax := dep.MaxOutputTok
		if defMax <= 0 {
			defMax = 4096
		}
		if out, err = convert.OpenAIToAnthropicRequest(out, defMax); err != nil {
			return nil, false, core.ErrBadRequest("请求无法转换为 Anthropic 格式: " + err.Error())
		}
		if dep.Provider == "anthropic" || dep.Cloud != nil { // Claude on Vertex AI / Bedrock follows the same model rules
			effort, _ := body["reasoning_effort"].(string)
			adaptAnthropicBody(out, upModel, effort)
		}
	case clientFormat == core.FormatAnthropic && up == core.FormatOpenAI:
		if out, err = convert.AnthropicToOpenAIRequest(out); err != nil {
			return nil, false, core.ErrBadRequest("请求无法转换为 OpenAI 格式: " + err.Error())
		}
		if th, ok := body["thinking"].(map[string]any); ok && (dep.Format == core.FormatGemini || dep.Format == core.FormatBedrock) {
			out["thinking"] = th // the native adapters map Anthropic's thinking switch (thinkingConfig / reasoning fields)
		}
	}
	out["model"] = upModel
	if stream {
		out["stream"] = true
		if up == core.FormatOpenAI && dep.StreamUsage {
			so, _ := out["stream_options"].(map[string]any)
			if inc, _ := so["include_usage"].(bool); !inc {
				so = shallowCopy(so)
				so["include_usage"] = true
				out["stream_options"] = so
				injectedUsage = true
			}
		}
	} else {
		delete(out, "stream")
		delete(out, "stream_options")
	}
	for _, p := range dep.DropParams {
		delete(out, p)
	}
	for k, v := range dep.ExtraBody {
		out[k] = v
	}
	raw, err = json.Marshal(out)
	return raw, injectedUsage, err
}

func clientWantsUsage(body map[string]any) bool {
	so, _ := body["stream_options"].(map[string]any)
	inc, _ := so["include_usage"].(bool)
	return inc
}

func (a *App) handleChat(format string) http.HandlerFunc {
	endpoint := core.EndpointChat
	if format == core.FormatAnthropic {
		endpoint = core.EndpointMessages
	}
	return func(w http.ResponseWriter, r *http.Request) {
		st := a.newState(w, r, endpoint, format)
		// mcpToolsHook: gateway MCP servers attached as tools (type "mcp", server_url "litellm_proxy"); see mcp_chat.go
		if !st.authenticate() || !st.readJSON() || !st.expandPrompt() || a.mcpToolsHook(st, false) || !st.resolveModel() {
			return
		}
		ok := st.applyInputGuardrails(func(fn func(string) string) {
			if nb, n := convert.MapInputTexts(st.body, format, st.fromRole(fn)); n > 0 {
				st.body = nb
			}
		})
		if !ok {
			return
		}
		if !st.ragChat() { // retrieval from gateway-managed vector stores (vector_store_ids / file_search); see vs_rag.go
			return
		}
		var skillPin *core.Deployment // custom skills in container.skills pin the request to their account (skills.go)
		if format == core.FormatAnthropic && st.body["container"] != nil {
			var okSkills bool
			if skillPin, okSkills = st.skillRefs(st.body); !okSkills {
				return
			}
		}
		st.est = convert.EstimateRequestTokens(st.body, format)
		if !st.rateLimit() {
			return
		}

		// response cache
		var cacheKey string
		var cacheTTL time.Duration
		// a caller whose output is inspected is never served an unchecked copy; retrieval answers are never cached
		if a.cache != nil && !st.outputGuarded() && st.rag == nil {
			if okc, noStore, ttl := cache.Cacheable(st.body, false); okc {
				key := cache.RequestKey(st.cacheScope(), endpoint, st.group, st.body)
				t0 := st.tr.now()
				data, hit := a.cache.Get(r.Context(), key)
				st.tr.cache("exact", t0, hit, -1)
				if hit {
					a.metrics.CacheEvent(true)
					st.serveCached(data)
					return
				}
				a.metrics.CacheEvent(false)
				if !noStore {
					cacheKey, cacheTTL = key, ttl
					if cacheTTL <= 0 {
						cacheTTL = st.cfg.Cache.TTL.D()
					}
				}
				if st.semanticLookup(key, !noStore, cacheTTL) { // opt-in semantic cache; see semantic.go
					return
				}
			}
		}

		var resp *provider.Response
		var injected bool
		passHeaders := http.Header{}
		if format == core.FormatAnthropic {
			for _, h := range []string{"Anthropic-Beta", "Anthropic-Version"} {
				if v := r.Header.Get(h); v != "" {
					passHeaders.Set(h, v)
				}
			}
		}
		rreq := st.routeRequest(st.residencyFilter(onAccount(skillPin)))
		rreq.DisableFallbacks = rreq.DisableFallbacks || skillPin != nil
		lease, err := st.execute(rreq, func(ctx context.Context, dep *core.Deployment, upModel string) error {
			if m := a.dbModel(dep.ID); m != nil && m.mock != "" {
				rs, merr := st.mockResponse(dep, upModel, m.mock)
				if merr != nil {
					return merr
				}
				resp, injected = rs, false
				return nil
			}
			raw, inj, berr := buildChatBody(st.body, format, dep, upModel, st.stream)
			if berr != nil {
				return berr
			}
			ep, hdr := core.EndpointChat, http.Header(nil)
			if isAnthropic(dep) {
				ep = core.EndpointMessages
				if format == core.FormatAnthropic {
					hdr = passHeaders
				}
			}
			rs, derr := a.upstream.Do(ctx, dep, provider.Call{Endpoint: ep, Model: upModel, Body: raw, Stream: st.stream, Header: hdr})
			if derr != nil {
				return derr
			}
			resp, injected = rs, inj
			return nil
		})
		if err != nil {
			st.fail(core.AsError(err))
			return
		}
		st.lease = lease
		st.setRouteHeaders("MISS")
		if st.stream && resp.Stream != nil {
			st.serveStream(resp.Stream, injected, cacheKey, cacheTTL)
			return
		}
		st.serveJSON(resp, cacheKey, cacheTTL)
	}
}

// mockResponse implements LiteLLM's litellm_params.mock_response: the deployment answers with the configured
// text (in its own wire format, so the normal pipeline applies) without any upstream call.
func (st *state) mockResponse(dep *core.Deployment, upModel, text string) (*provider.Response, error) {
	up := wireFormat(dep)
	usage := core.Usage{PromptTokens: st.est, CompletionTokens: convert.EstimateTokens(text)}
	body := synthesizeCompletion(up, upModel, text, "stop", usage)
	rs := &provider.Response{Status: http.StatusOK, Header: http.Header{}, ContentType: "application/json", Body: body}
	if st.stream {
		s, err := convert.SynthesizeStream(up, body, true)
		if err != nil {
			return nil, err
		}
		rs.Stream = s
	}
	return rs, nil
}

func (st *state) usageOf(format string, body []byte) core.Usage {
	var u core.Usage
	var ok bool
	if format == core.FormatAnthropic {
		u, ok = convert.UsageFromAnthropic(body)
	} else {
		u, ok = convert.UsageFromOpenAI(body)
	}
	if !ok {
		u = core.Usage{PromptTokens: st.est, CompletionTokens: convert.EstimateTokens(convert.ResponseText(format, body)), Estimated: true}
	}
	return u
}

func (st *state) serveJSON(resp *provider.Response, cacheKey string, cacheTTL time.Duration) {
	dep := st.lease.Dep
	up := wireFormat(dep)
	usage := st.usageOf(up, resp.Body)
	cost := observe.Cost(dep.Pricing, usage, st.cfg.General.USDToCNY)
	out := resp.Body
	var err error
	switch {
	case st.format == core.FormatOpenAI && up == core.FormatAnthropic:
		out, err = convert.AnthropicToOpenAIResponse(resp.Body, st.model)
	case st.format == core.FormatAnthropic && up == core.FormatOpenAI:
		out, err = convert.OpenAIToAnthropicResponse(resp.Body, st.model)
	}
	if err != nil {
		e := core.NewError(http.StatusBadGateway, core.CodeUpstreamError, "上游返回了无法解析的响应")
		e.Cause, e.Upstream = err, true
		writeErr(st.w, st.r, e, st.format)
		st.log.Status, st.log.HTTPStatus, st.log.ErrorCode, st.log.ErrorMessage = "failure", e.Status, e.Code, e.Message
		st.finish(usage, cost, e)
		return
	}
	if checked, tv, okTools := st.checkResponseTools(out); !okTools { // tool_permission on the model's tool calls
		st.refuseResponse(tv) // the upstream already consumed tokens: billed, not delivered
		st.finish(usage, cost, nil)
		return
	} else if tv != nil {
		out, cacheKey = checked, ""
	}
	if st.guards.HasOutput() {
		ctx := st.r.Context()
		t0 := st.tr.now()
		_, v := st.guards.CheckOutputRec(ctx, convert.ResponseText(st.format, out), st.gr.rec)
		st.tr.guard("output", t0, &v)
		st.noteVerdict(v)
		if v.Blocked {
			// The upstream already consumed tokens: bill them, but do not return the content.
			st.a.metrics.GuardrailEvent(v.Guardrail, "block")
			e := core.NewError(http.StatusBadRequest, core.CodeContentPolicy, guardBlockMessage(v, "模型输出触发了内容安全策略, 已被拦截"))
			st.guardHeaders()
			writeErr(st.w, st.r, e, st.format)
			st.log.Status, st.log.HTTPStatus, st.log.ErrorCode, st.log.ErrorMessage = "blocked", e.Status, e.Code, e.Message
			st.finish(usage, cost, nil)
			return
		}
		if v.Masked > 0 {
			if masked, _, merr := convert.MapResponseTexts(st.format, out, func(text string) string {
				m, _ := st.guards.CheckOutput(ctx, text)
				return m
			}); merr == nil {
				out = masked
			}
		}
		cacheKey = "" // never cache moderated output decisions across guardrail config changes
	}
	st.ttft = time.Since(st.start)
	st.log.ResponseID = responseID(out)
	if st.rag != nil && st.format == core.FormatOpenAI {
		out = st.rag.annotateChat(out) // search results of gateway-managed vector stores; see vs_rag.go
	}
	setCostHeader(st.w, cost)
	st.guardHeaders()
	writeRaw(st.w, http.StatusOK, "", st.attachGuardInfo(out)) // the report is never part of what is cached
	if cacheKey != "" && len(out) <= st.cfg.Cache.MaxEntryKB<<10 {
		st.a.cache.Set(context.WithoutCancel(st.r.Context()), cacheKey, out, cacheTTL)
	}
	if st.wantText() {
		st.respText = convert.ResponseText(st.format, out)
	}
	st.finish(usage, cost, nil)
}

func (st *state) serveCached(data []byte) {
	st.log.CacheHit = true
	st.log.ResponseID = cacheHitID(responseID(data))
	st.setRouteHeaders("HIT")
	usage := st.usageOf(st.format, data)
	usage.Estimated = false
	setCostHeader(st.w, 0)
	if !st.stream {
		st.ttft = time.Since(st.start)
		writeRaw(st.w, http.StatusOK, "", st.attachGuardInfo(data))
		st.finish(usage, 0, nil)
		return
	}
	s, err := convert.SynthesizeStream(st.format, data, clientWantsUsage(st.body))
	if err != nil {
		st.fail(core.ErrInternal("缓存内容损坏", err))
		return
	}
	defer s.Close()
	sw := newSSEWriter(st.w)
	sw.start()
	for {
		ev, rerr := s.Recv()
		if rerr != nil {
			break
		}
		if sw.write(ev) != nil {
			break
		}
	}
	if st.format == core.FormatOpenAI {
		sw.done()
	}
	st.ttft = time.Since(st.start)
	st.finish(usage, 0, nil)
}

// meteredStream feeds every upstream event to the meter before any format conversion.
type meteredStream struct {
	src   core.Stream
	meter *convert.Meter
}

func (m *meteredStream) Recv() (core.StreamEvent, error) {
	ev, err := m.src.Recv()
	if err == nil {
		m.meter.Observe(ev)
	}
	return ev, err
}
func (m *meteredStream) Close() error { return m.src.Close() }

var usageOnlyMarker = []byte(`"choices":[]`)

func isUsageOnlyChunk(data []byte) bool {
	return bytes.Contains(data, usageOnlyMarker) && bytes.Contains(data, []byte(`"usage"`))
}

func (st *state) serveStream(src core.Stream, injectedUsage bool, cacheKey string, cacheTTL time.Duration) {
	dep := st.lease.Dep
	up := wireFormat(dep)
	meter := convert.NewMeter(up, true, maxCapturedText)
	var out core.Stream = &meteredStream{src: src, meter: meter}
	wantsUsage := clientWantsUsage(st.body)
	switch {
	case st.format == core.FormatOpenAI && up == core.FormatAnthropic:
		out = convert.AnthropicToOpenAIStream(out, st.model, wantsUsage)
	case st.format == core.FormatAnthropic && up == core.FormatOpenAI:
		out = convert.OpenAIToAnthropicStream(out, st.model)
	}
	out = st.gateToolStream(out) // tool_permission on streamed tool calls; out itself without such a guardrail
	defer out.Close()
	dropUsageChunk := st.format == core.FormatOpenAI && up == core.FormatOpenAI && injectedUsage && !wantsUsage

	// Read the first event before committing the status line, so an immediately failing stream
	// still yields a proper HTTP error instead of a broken 200.
	first, err := out.Recv()
	if err != nil && !errors.Is(err, io.EOF) {
		e := core.AsError(err)
		if st.log.Status == "blocked" { // refused by the tool-call gate: the upstream ran to its end and is billed
			usage, ok := meter.Usage()
			if !ok {
				usage = core.Usage{PromptTokens: st.est, CompletionTokens: int64(meter.OutputChars()) / 3, Estimated: true}
			}
			st.guardHeaders()
			writeErr(st.w, st.r, e, st.format)
			st.log.HTTPStatus, st.log.ErrorCode, st.log.ErrorMessage = e.Status, e.Code, truncate(e.Message, 500)
			st.finish(usage, observe.Cost(dep.Pricing, usage, st.cfg.General.USDToCNY), nil)
			return
		}
		st.fail(e)
		return
	}

	if err == nil {
		st.log.ResponseID = streamEventID(first.Data)
	}
	var checker *guardrail.StreamChecker
	if st.guards.HasOutput() && !st.gr.held { // held: already checked in full (guardrail_hold.go)
		checker = st.guards.NewStreamChecker(st.r.Context()).Report(st.guards, st.gr.rec)
		cacheKey = ""
	}
	if st.outputGuarded() {
		st.gr.rec.ExpectOutput(st.guards)
		st.guardHeaders() // the output guardrails that scan this stream are named in the headers up front
	}
	sw := newSSEWriter(st.w)
	sw.start()
	var streamErr *core.Error
	blocked := false
	ev, rerr := first, err
	for rerr == nil {
		if st.ttft == 0 {
			st.ttft = time.Since(st.start)
		}
		if checker != nil {
			if delta := convert.DeltaText(st.format, ev); delta != "" {
				if v := checker.Feed(delta); v.Blocked {
					st.noteVerdict(v)
					st.a.metrics.GuardrailEvent(v.Guardrail, "block")
					blocked = true
					break
				}
			}
		}
		if !(dropUsageChunk && isUsageOnlyChunk(ev.Data)) {
			if werr := sw.write(ev); werr != nil {
				streamErr = &core.Error{Status: 499, Code: core.CodeInvalidRequest, Message: "客户端已断开连接", Cause: werr}
				break
			}
		}
		ev, rerr = out.Recv()
	}
	if rerr != nil && !errors.Is(rerr, io.EOF) && streamErr == nil && !blocked {
		streamErr = core.AsError(rerr)
	}
	if checker != nil {
		if v := checker.Finish(); v.Blocked && streamErr == nil { // Finish also hands the report to the recorder
			blocked = true
		}
	}

	switch {
	case blocked:
		sw.terminate(st.format, st.model, core.NewError(400, core.CodeContentPolicy, "模型输出触发了内容安全策略, 已中止输出"), true)
		st.log.Status, st.log.HTTPStatus, st.log.ErrorCode = "blocked", 200, core.CodeContentPolicy
	case streamErr != nil && streamErr.Status != 499:
		sw.terminate(st.format, st.model, streamErr, false)
	case streamErr == nil && st.format == core.FormatOpenAI:
		if st.rag != nil { // search results of gateway-managed vector stores (vs_rag.go)
			if rev, ok := st.rag.streamChunk(st); ok {
				_ = sw.write(rev)
			}
		}
		if iev, ok := st.guardInfoChunk(); ok { // include_guardrail_response: the report as a last chunk
			_ = sw.write(iev)
		}
		sw.done()
	}

	usage, ok := meter.Usage()
	if !ok {
		outTok := convert.EstimateTokens(meter.Text())
		if extra := int64(meter.OutputChars()-len(meter.Text())) / 3; extra > 0 {
			outTok += extra
		}
		usage = core.Usage{PromptTokens: st.est, CompletionTokens: outTok, Estimated: true}
	}
	cost := observe.Cost(dep.Pricing, usage, st.cfg.General.USDToCNY)
	if inband := meter.StreamError(); inband != nil && streamErr == nil {
		streamErr = inband
	}
	if st.wantText() {
		st.respText = meter.Text()
	}
	if streamErr != nil {
		if st.log.Status != "blocked" { // "blocked": the tool-call gate refused the stream (guardrail_request.go)
			st.log.Status = "failure"
		}
		if streamErr.Status == 499 {
			st.log.Status = "cancelled"
		}
		st.log.HTTPStatus, st.log.ErrorCode, st.log.ErrorMessage = streamErr.Status, streamErr.Code, truncate(streamErr.Message, 500)
	} else if !blocked && cacheKey != "" {
		if body := synthesizeCompletion(st.format, st.model, meter.Text(), meter.FinishReason(), usage); body != nil &&
			len(body) <= st.cfg.Cache.MaxEntryKB<<10 {
			st.a.cache.Set(context.WithoutCancel(st.r.Context()), cacheKey, body, cacheTTL)
		}
	}
	st.finish(usage, cost, streamErr)
}

// synthesizeCompletion rebuilds a cacheable non-stream body from a finished text-only stream.
// Streams that ended in tool calls (or anything but a normal stop) are not cached.
func synthesizeCompletion(format, model, text, finish string, u core.Usage) []byte {
	if text == "" {
		return nil
	}
	switch finish {
	case "stop", "end_turn", "length", "max_tokens", "stop_sequence":
	default:
		return nil
	}
	var v any
	if format == core.FormatAnthropic {
		stop := finish
		switch finish {
		case "stop":
			stop = "end_turn"
		case "length":
			stop = "max_tokens"
		}
		v = map[string]any{
			"id": newID("msg_"), "type": "message", "role": "assistant", "model": model,
			"content":     []any{map[string]any{"type": "text", "text": text}},
			"stop_reason": stop, "stop_sequence": nil,
			"usage": map[string]any{"input_tokens": u.PromptTokens - u.CacheReadTokens - u.CacheWriteTokens, "output_tokens": u.CompletionTokens},
		}
	} else {
		fr := finish
		switch finish {
		case "end_turn", "stop_sequence":
			fr = "stop"
		case "max_tokens":
			fr = "length"
		}
		v = map[string]any{
			"id": newID("chatcmpl-"), "object": "chat.completion", "created": time.Now().Unix(), "model": model,
			"choices": []any{map[string]any{"index": 0, "finish_reason": fr,
				"message": map[string]any{"role": "assistant", "content": text}}},
			"usage": map[string]any{"prompt_tokens": u.PromptTokens, "completion_tokens": u.CompletionTokens, "total_tokens": u.Total()},
		}
	}
	b, _ := json.Marshal(v)
	return b
}

// ---------- SSE writer ----------

var sseBufPool = sync.Pool{New: func() any { return new(bytes.Buffer) }}

type sseWriter struct {
	w  http.ResponseWriter
	rc *http.ResponseController
}

func newSSEWriter(w http.ResponseWriter) *sseWriter {
	return &sseWriter{w: w, rc: http.NewResponseController(w)}
}

func (s *sseWriter) start() {
	h := s.w.Header()
	h.Set("Content-Type", "text/event-stream; charset=utf-8")
	h.Set("Cache-Control", "no-cache, no-transform")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no") // disable nginx proxy buffering
	h.Del("Content-Length")
	s.w.WriteHeader(http.StatusOK)
	_ = s.rc.Flush()
}

func (s *sseWriter) write(ev core.StreamEvent) error {
	buf := sseBufPool.Get().(*bytes.Buffer)
	buf.Reset()
	defer sseBufPool.Put(buf)
	if ev.Event != "" {
		buf.WriteString("event: ")
		buf.WriteString(ev.Event)
		buf.WriteByte('\n')
	}
	data := ev.Data
	for {
		i := bytes.IndexByte(data, '\n')
		buf.WriteString("data: ")
		if i < 0 {
			buf.Write(data)
			buf.WriteByte('\n')
			break
		}
		buf.Write(data[:i])
		buf.WriteByte('\n')
		data = data[i+1:]
	}
	buf.WriteByte('\n')
	if _, err := s.w.Write(buf.Bytes()); err != nil {
		return err
	}
	return s.rc.Flush()
}

func (s *sseWriter) done() {
	_, _ = io.WriteString(s.w, "data: [DONE]\n\n")
	_ = s.rc.Flush()
}

// terminate ends a stream that cannot continue. contentFilter ends it "cleanly" with a content_filter finish reason.
func (s *sseWriter) terminate(format, model string, e *core.Error, contentFilter bool) {
	if format == core.FormatAnthropic {
		_ = s.write(core.StreamEvent{Event: "error", Data: e.AnthropicBody()})
		return
	}
	if contentFilter {
		b, _ := json.Marshal(map[string]any{
			"id": newID("chatcmpl-"), "object": "chat.completion.chunk", "created": time.Now().Unix(), "model": model,
			"choices": []any{map[string]any{"index": 0, "delta": map[string]any{}, "finish_reason": "content_filter"}},
		})
		_ = s.write(core.StreamEvent{Data: b})
	} else {
		_ = s.write(core.StreamEvent{Data: e.OpenAIBody()})
	}
	s.done()
}
