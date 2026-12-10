// Package router implements load balancing, retries, cooldowns (circuit breaking) and
// fallbacks across deployments. A "model group" is the set of deployments sharing
// Deployment.ModelName.
//
// Rules chosen where the behaviour is a matter of policy (all covered by tests):
//
//   - Resolve: exact non-wildcard group name, then cfg.ModelAliases (one hop; the alias target
//     may itself be an exact group or match a wildcard group, but is never alias-resolved
//     again), then wildcard groups. A wildcard pattern contains exactly one "*" ("deepseek/*",
//     "*", "ft:*-prod"); the pattern with the most literal characters wins, ties by name.
//     The "*" must match a non-empty string that does not itself contain "*".
//   - Order tiers: explicit Order values (>0) come first, lower first; Order 0 (unset) is the
//     last tier. Filtering order per attempt is: availability (mode, Filter, cooldown, RPM/TPM,
//     MaxParallel) -> prefer deployments not yet tried in this Execute -> lowest tier. So a
//     retry after a failure on the order=1 deployment moves on to the next tier when the
//     first tier has no untried deployment left.
//   - Failure window: failures are counted in a fixed one-minute window (rotating counter,
//     shared with RPM/TPM). When the count exceeds AllowedFails the deployment is cooled down
//     for CooldownTime and the counter is reset.
//   - Single-deployment groups are never cooled down for 429/408/5xx/transport errors
//     (LiteLLM behaviour); they ARE cooled down for upstream 401/402/403 (a broken credential
//     will not heal by retrying) and by MarkHealth(false).
//   - Fallback list: the first non-empty of req.Fallbacks, cfg.Fallbacks[requested model or
//     group], cfg.DefaultFallbacks.
//   - Backup-only deployments: Weight 0 marks a deployment that is never picked while a deployment with a
//     positive weight is a candidate (after the availability, untried and order-tier filters). It serves
//     once its weighted siblings are cooling down, rate limited, or already tried in this Execute. This
//     holds for every routing strategy.
//   - Per-deployment overrides: Deployment.CooldownTime (0 = never cooled down for failures) and
//     Deployment.AllowedFails (per failure class or for all) replace the router-wide values. A class with
//     an explicit allowed-fails value is counted for that deployment even where the default rule would
//     cool down immediately (401/403, 429). Single-deployment groups keep their exemption.
//   - Costs are compared as Pricing.InputPerMTok+OutputPerMTok without currency conversion:
//     all deployments of one group are assumed to be priced in the same currency.
package router

import (
	"context"
	"math/rand/v2"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"stllm/internal/config"
	"stllm/internal/core"
)

// Event kinds delivered to Options.OnEvent.
const (
	EventAttemptOK     = "attempt_ok"
	EventAttemptFail   = "attempt_fail"
	EventCooldownStart = "cooldown_start"
	EventCooldownEnd   = "cooldown_end"
	EventFallback      = "fallback"
)

// CodeClientClosed is the Error.Code of the 499 error returned when the client went away.
const CodeClientClosed = "client_closed_request"

// StatusClientClosed is the nginx-style "client closed request" status.
const StatusClientClosed = 499

// maxRateLimitCooldown caps the cooldown derived from an upstream Retry-After on 429.
const maxRateLimitCooldown = 5 * time.Minute

// Options configures optional collaborators of the Router.
type Options struct {
	Alerter core.Alerter     // optional; notified on cooldown start and when all deployments of a group are down
	Now     func() time.Time // optional, for tests
	Rand    *rand.Rand       // optional (math/rand/v2); guarded by a mutex when injected
	OnEvent func(Event)      // optional metrics hook; called synchronously on the request path, must be cheap
}

// Event is a router lifecycle notification.
type Event struct {
	Kind    string // Event* constant
	Dep     *core.Deployment
	Group   string
	Err     *core.Error
	Latency time.Duration
}

// Request describes one routed call.
type Request struct {
	Model            string                      // as sent by the client (Resolve is applied inside Execute)
	Mode             string                      // core.Mode*; "" = any
	Fallbacks        []string                    // per-request fallback groups (take precedence over configured ones)
	DisableFallbacks bool                        //
	Filter           func(*core.Deployment) bool // optional extra filter (data residency etc.); nil = all
	EstTokens        int64                       // estimated prompt tokens, for TPM-aware selection
	// NumRetries overrides the configured retries within a model group for this request (nil = configured).
	// The router caps it at MaxRequestRetries.
	NumRetries *int
	// ContextWindowFallbacks / ContentPolicyFallbacks are per-request fallback groups for those two error
	// classes (take precedence over the configured ones).
	ContextWindowFallbacks []string
	ContentPolicyFallbacks []string
	// Strategy overrides the configured routing strategy for this request ("" or an unknown name = configured).
	Strategy string
	// OnAttempt, when set, is called right before every upstream attempt (capacity acquired, backoff slept).
	OnAttempt func()
}

// strategyOf maps a routing_strategy name to its constant; ok is false for unknown names.
func strategyOf(name string) (int, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "simple-shuffle":
		return strategyShuffle, true
	case "least-busy":
		return strategyLeastBusy, true
	case "latency-based-routing":
		return strategyLatency, true
	case "usage-based-routing", "usage-based-routing-v2":
		return strategyUsage, true
	case "cost-based-routing":
		return strategyCost, true
	}
	return 0, false
}

// MaxRequestRetries bounds a per-request NumRetries: a caller must not be able to multiply upstream load
// beyond what an operator could reasonably configure.
const MaxRequestRetries = 10

// Attempt performs one upstream call. It must return promptly once the response is established
// (for streams: when headers arrived). The ctx passed in is the caller's ctx.
type Attempt func(ctx context.Context, dep *core.Deployment, upstreamModel string) error

// DeploymentStatus is a point-in-time view of one deployment for the admin API / metrics.
type DeploymentStatus struct {
	ID, Group, Provider, UpstreamModel, Region, Mode string
	Healthy                                          bool
	CooldownUntil                                    time.Time
	InFlight                                         int
	Successes, Failures                              int64   // lifetime
	AvgLatencyMs                                     float64 // EWMA of time-to-response
	RPMUsed, TPMUsed                                 int64   // current minute window
	LastError                                        string
	LastErrorAt                                      time.Time
}

const (
	strategyShuffle = iota
	strategyLeastBusy
	strategyLatency
	strategyUsage
	strategyCost
)

// settings is the sanitized, pre-parsed part of config.Router used on the hot path.
type settings struct {
	strategy     int
	retries      int
	backoff      time.Duration
	maxBackoff   time.Duration
	cooldown     time.Duration
	allowedFails int64
	retryAfter   time.Duration // minimum wait before retrying an already-tried deployment (router.retry_after)
}

type group struct {
	name     string
	entries  []*entry
	wildcard bool
	prefix   string // literal part before "*"
	suffix   string // literal part after "*"
	// keyRPM / keyTPM: the group's default per-key limits (smallest non-zero value among its deployments).
	keyRPM, keyTPM int64
}

// match reports whether model matches the wildcard pattern and returns the part matched by "*".
func (g *group) match(model string) (string, bool) {
	if len(model) <= len(g.prefix)+len(g.suffix) ||
		!strings.HasPrefix(model, g.prefix) || !strings.HasSuffix(model, g.suffix) {
		return "", false
	}
	star := model[len(g.prefix) : len(model)-len(g.suffix)]
	if strings.Contains(star, "*") {
		return "", false
	}
	return star, true
}

// upstreamModel resolves the "*" of a wildcard deployment from the requested model.
func (g *group) upstreamModel(dep *core.Deployment, model string) string {
	if !g.wildcard || !strings.Contains(dep.UpstreamModel, "*") {
		return dep.UpstreamModel
	}
	star, ok := g.match(model)
	if !ok {
		return dep.UpstreamModel
	}
	return strings.Replace(dep.UpstreamModel, "*", star, 1)
}

// snapshot is the immutable routing table swapped atomically by Update.
type snapshot struct {
	cfg    settings
	raw    config.Router
	groups map[string]*group
	wild   []*group // most specific first
	names  []string // sorted
	byID   map[string]*entry
	all    []*entry
	access map[string]map[string]int // access group -> model group -> number of deployments; see access.go
}

func parseSettings(c config.Router) settings {
	s := settings{
		retries:      c.NumRetries,
		backoff:      c.RetryBackoff.D(),
		maxBackoff:   c.MaxRetryBackoff.D(),
		cooldown:     c.CooldownTime.D(),
		allowedFails: int64(c.AllowedFails),
		retryAfter:   time.Duration(max(c.RetryAfter, 0)) * time.Second,
	}
	switch strings.ToLower(strings.TrimSpace(c.Strategy)) {
	case "least-busy":
		s.strategy = strategyLeastBusy
	case "latency-based-routing":
		s.strategy = strategyLatency
	case "usage-based-routing", "usage-based-routing-v2":
		s.strategy = strategyUsage
	case "cost-based-routing":
		s.strategy = strategyCost
	default:
		s.strategy = strategyShuffle
	}
	if s.retries < 0 {
		s.retries = 0
	}
	if s.backoff < 0 {
		s.backoff = 0
	}
	if s.maxBackoff <= 0 {
		s.maxBackoff = 3 * time.Second
	}
	if s.cooldown <= 0 {
		s.cooldown = 30 * time.Second
	}
	if s.allowedFails < 0 {
		s.allowedFails = 0
	}
	return s
}

func buildSnapshot(cfg config.Router, deps []*core.Deployment, old *snapshot) *snapshot {
	s := &snapshot{
		cfg:    parseSettings(cfg),
		raw:    cfg,
		groups: make(map[string]*group),
		byID:   make(map[string]*entry, len(deps)),
	}
	for _, d := range deps {
		if d == nil {
			continue
		}
		if _, dup := s.byID[d.ID]; dup {
			continue // IDs are unique by contract; keep the first on violation
		}
		var st *state
		if old != nil {
			if oe := old.byID[d.ID]; oe != nil {
				st = oe.st
			}
		}
		if st == nil {
			st = &state{}
		}
		e := &entry{dep: d, st: st}
		s.byID[d.ID] = e
		s.all = append(s.all, e)
		g := s.groups[d.ModelName]
		if g == nil {
			g = &group{name: d.ModelName}
			if i := strings.IndexByte(d.ModelName, '*'); i >= 0 {
				g.wildcard = true
				g.prefix, g.suffix = d.ModelName[:i], d.ModelName[i+1:]
				s.wild = append(s.wild, g)
			}
			s.groups[d.ModelName] = g
			s.names = append(s.names, d.ModelName)
		}
		g.entries = append(g.entries, e)
		if d.KeyRPM > 0 && (g.keyRPM == 0 || d.KeyRPM < g.keyRPM) {
			g.keyRPM = d.KeyRPM
		}
		if d.KeyTPM > 0 && (g.keyTPM == 0 || d.KeyTPM < g.keyTPM) {
			g.keyTPM = d.KeyTPM
		}
	}
	sort.Strings(s.names)
	sort.SliceStable(s.wild, func(i, j int) bool {
		li, lj := len(s.wild[i].prefix)+len(s.wild[i].suffix), len(s.wild[j].prefix)+len(s.wild[j].suffix)
		if li != lj {
			return li > lj
		}
		return s.wild[i].name < s.wild[j].name
	})
	s.access = buildAccess(s.all)
	return s
}

// lookup finds a group for a name without consulting aliases.
func (s *snapshot) lookup(model string) (*group, bool) {
	if g := s.groups[model]; g != nil && !g.wildcard {
		return g, true
	}
	for _, g := range s.wild {
		if _, ok := g.match(model); ok {
			return g, true
		}
	}
	return nil, false
}

// resolve returns the group and the effective model name (alias target when an alias was used).
func (s *snapshot) resolve(model string) (*group, string, bool) {
	if model == "" {
		return nil, "", false
	}
	if g := s.groups[model]; g != nil && !g.wildcard {
		return g, model, true
	}
	if target, ok := s.raw.ModelAliases[model]; ok && target != "" {
		if g, ok := s.lookup(target); ok {
			return g, target, true
		}
		// A dangling alias falls through to wildcard matching of the original name.
	}
	for _, g := range s.wild {
		if _, ok := g.match(model); ok {
			return g, model, true
		}
	}
	return nil, "", false
}

// Router picks deployments, runs attempts and applies retries, cooldowns and fallbacks.
// All methods are safe for concurrent use.
type Router struct {
	snap     atomic.Pointer[snapshot]
	updateMu sync.Mutex // serializes Update

	alerter core.Alerter
	nowFn   func() time.Time
	onEvent func(Event)
	rng     rng
}

// New builds a Router.
func New(cfg config.Router, deps []*core.Deployment, opts Options) *Router {
	r := &Router{alerter: opts.Alerter, nowFn: opts.Now, onEvent: opts.OnEvent}
	if r.nowFn == nil {
		r.nowFn = time.Now
	}
	r.rng.r = opts.Rand
	r.snap.Store(buildSnapshot(cfg, deps, nil))
	return r
}

// Update atomically swaps config + deployments. Runtime state of deployments whose ID is
// unchanged is preserved. In-flight requests keep working on the snapshot they started with.
func (r *Router) Update(cfg config.Router, deps []*core.Deployment) {
	r.updateMu.Lock()
	r.snap.Store(buildSnapshot(cfg, deps, r.snap.Load()))
	r.updateMu.Unlock()
}

// Resolve maps a client-supplied model name to a model group.
func (r *Router) Resolve(model string) (string, bool) {
	g, _, ok := r.snap.Load().resolve(model)
	if !ok {
		return "", false
	}
	return g.name, true
}

// Groups lists public model group names (wildcards included as-is), sorted.
func (r *Router) Groups() []string {
	names := r.snap.Load().names
	out := make([]string, len(names))
	copy(out, names)
	return out
}

// GroupDeployments returns the deployments of a group (exact group name, as listed by Groups).
func (r *Router) GroupDeployments(group string) []*core.Deployment {
	g := r.snap.Load().groups[group]
	if g == nil {
		return nil
	}
	out := make([]*core.Deployment, len(g.entries))
	for i, e := range g.entries {
		out[i] = e.dep
	}
	return out
}

// GroupKeyLimits returns the default per-key RPM / TPM of a model group (0 = none). It does not allocate.
func (r *Router) GroupKeyLimits(group string) (rpm, tpm int64) {
	if g := r.snap.Load().groups[group]; g != nil {
		return g.keyRPM, g.keyTPM
	}
	return 0, 0
}

// HasMode reports whether the group has at least one deployment of the mode.
func (r *Router) HasMode(group, mode string) bool {
	g := r.snap.Load().groups[group]
	if g == nil {
		return false
	}
	for _, e := range g.entries {
		if modeMatches(e.dep, mode) {
			return true
		}
	}
	return false
}

// modeMatches treats an empty requested mode or an empty deployment mode as "any".
func modeMatches(d *core.Deployment, mode string) bool {
	return mode == "" || d.Mode == "" || d.Mode == mode
}

// Status returns a snapshot of all deployments, sorted by group then ID.
func (r *Router) Status() []DeploymentStatus {
	snap := r.snap.Load()
	now := r.now()
	nowN, minute := now.UnixNano(), unixMinute(now)
	out := make([]DeploymentStatus, 0, len(snap.all))
	for _, e := range snap.all {
		d, st := e.dep, e.st
		ds := DeploymentStatus{
			ID: d.ID, Group: d.ModelName, Provider: d.Provider, UpstreamModel: d.UpstreamModel,
			Region: d.Region, Mode: d.Mode,
			Healthy:      true,
			InFlight:     int(st.inflight.Load()),
			Successes:    st.successes.Load(),
			Failures:     st.failures.Load(),
			AvgLatencyMs: st.latency() / float64(time.Millisecond),
		}
		if u := st.coolUntil.Load(); u > nowN {
			ds.Healthy = false
			ds.CooldownUntil = time.Unix(0, u)
		}
		if st.minute.Load() == minute {
			ds.RPMUsed = st.rpm.Load()
			ds.TPMUsed = st.tpmUsed()
		}
		st.mu.Lock()
		ds.LastError, ds.LastErrorAt = st.lastErr, st.lastErrAt
		st.mu.Unlock()
		out = append(out, ds)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Group != out[j].Group {
			return out[i].Group < out[j].Group
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// MarkHealth lets a background health checker force a cooldown of CooldownTime
// (healthy=false; also applies to single-deployment groups) or clear it (healthy=true).
// An unhealthy mark must be refreshed by the checker before it expires to stay in effect.
func (r *Router) MarkHealth(depID string, healthy bool, err error) {
	snap := r.snap.Load()
	e := snap.byID[depID]
	if e == nil {
		return
	}
	now := r.now()
	if healthy {
		e.st.mu.Lock()
		was := e.st.coolUntil.Swap(0)
		e.st.fails.Store(0)
		e.st.mu.Unlock()
		if was != 0 {
			r.emit(Event{Kind: EventCooldownEnd, Dep: e.dep, Group: e.dep.ModelName})
		}
		return
	}
	var ce *core.Error
	if err != nil {
		ce = core.AsError(err)
		e.st.setLastErr(ce.Message, now)
	} else {
		e.st.setLastErr("健康检查失败", now)
	}
	r.startCooldown(e, snap.groups[e.dep.ModelName], snap.cfg.cooldown, now, ce)
}

func (r *Router) now() time.Time { return r.nowFn() }

func unixMinute(t time.Time) int64 { return t.Unix() / 60 }

func (r *Router) emit(ev Event) {
	if r.onEvent != nil {
		r.onEvent(ev)
	}
}

// cooling reports whether the deployment is in cooldown, lazily ending expired cooldowns.
func (r *Router) cooling(e *entry, g *group, nowN int64) (until int64, active bool) {
	u := e.st.coolUntil.Load()
	if u == 0 {
		return 0, false
	}
	if nowN < u {
		return u, true
	}
	if e.st.coolUntil.CompareAndSwap(u, 0) {
		r.emit(Event{Kind: EventCooldownEnd, Dep: e.dep, Group: g.name})
	}
	return 0, false
}

// startCooldown puts a deployment into cooldown for d (extending a running one silently).
func (r *Router) startCooldown(e *entry, g *group, d time.Duration, now time.Time, cause *core.Error) {
	st := e.st
	nowN := now.UnixNano()
	until := now.Add(d).UnixNano()
	st.mu.Lock()
	old := st.coolUntil.Load()
	if until > old {
		st.coolUntil.Store(until)
	}
	st.fails.Store(0)
	st.mu.Unlock()
	if old > nowN {
		return // already cooling down
	}
	groupName := e.dep.ModelName
	if g != nil {
		groupName = g.name
	}
	if old != 0 { // expired but its end was not observed yet
		r.emit(Event{Kind: EventCooldownEnd, Dep: e.dep, Group: groupName})
	}
	r.emit(Event{Kind: EventCooldownStart, Dep: e.dep, Group: groupName, Err: cause})
	if r.alerter == nil {
		return
	}
	reason := "健康检查失败"
	if cause != nil {
		reason = cause.Message
	}
	r.alerter.Notify(core.Alert{
		Type:  "cooldown",
		Level: "warn",
		Title: "部署进入冷却: " + e.dep.ID,
		Body: "模型组 " + groupName + " 的部署 " + e.dep.ID + " (" + e.dep.Provider + "/" + e.dep.UpstreamModel +
			") 已进入冷却，持续 " + d.String() + "。原因: " + reason,
		DedupeKey: "cooldown:" + e.dep.ID,
	})
	if g == nil {
		return
	}
	for _, o := range g.entries {
		if o.st.coolUntil.Load() <= nowN {
			return
		}
	}
	r.alerter.Notify(core.Alert{
		Type:      "cooldown",
		Level:     "error",
		Title:     "模型组全部部署不可用: " + groupName,
		Body:      "模型组 " + groupName + " 的所有部署均处于冷却状态，请求将失败或转移到降级模型组。最近原因: " + reason,
		DedupeKey: "group_down:" + groupName,
	})
}
