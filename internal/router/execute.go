package router

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"time"

	"stllm/internal/core"
)

// Lease represents a successfully established upstream call holding an in-flight slot.
type Lease struct {
	Dep           *core.Deployment
	Group         string // group that actually served
	UpstreamModel string // dep.UpstreamModel with "*" resolved from the requested model
	Attempts      int    // total attempts made (>=1)
	FallbackFrom  string // originally requested group when a fallback group served, else ""

	r      *Router
	e      *entry
	g      *group
	est    int64
	minute int64
	done   atomic.Bool
}

// Done must be called exactly once when the request (including its stream) has finished; it
// releases the in-flight slot, records total tokens for TPM accounting (totalTokens <= 0 keeps
// the estimate) and, if err is an upstream *core.Error (mid-stream failure), counts a failure
// under the same rules as a failed attempt. Client cancellations and gateway-side errors are
// not counted. Idempotent and safe on a nil / zero Lease.
func (l *Lease) Done(totalTokens int64, err error) {
	if l == nil || l.r == nil || !l.done.CompareAndSwap(false, true) {
		return
	}
	r, st := l.r, l.e.st
	now := r.now()
	st.inflight.Add(-1)
	actual := totalTokens
	if actual <= 0 {
		actual = l.est
	}
	st.settle(l.minute, unixMinute(now), l.est, actual)
	if err == nil {
		return
	}
	if errors.Is(err, context.Canceled) {
		return
	}
	ce := core.AsError(err)
	switch classify(ce) {
	case classAuth, classRate, classWindow:
		r.recordFailure(&r.snap.Load().cfg, l.e, l.g, ce, classify(ce), now)
	}
}

type errClass int

const (
	classCancel        errClass = iota // client went away
	classFinal                         // return immediately, not a deployment failure
	classContextWindow                 // context-window fallbacks
	classContentPolicy                 // content-policy fallbacks
	classAuth                          // immediate cooldown, retry elsewhere
	classRate                          // 429: cooldown (multi-deployment groups), retry elsewhere
	classWindow                        // counted failure, cooldown past AllowedFails, retry
)

// classify maps an attempt error to its handling class.
func classify(e *core.Error) errClass {
	switch {
	case e.Status == StatusClientClosed:
		return classCancel
	case !e.Upstream:
		return classFinal
	case e.Code == core.CodeContextWindow:
		return classContextWindow
	case e.Code == core.CodeContentPolicy:
		return classContentPolicy
	}
	switch e.Status {
	case http.StatusUnauthorized, http.StatusPaymentRequired, http.StatusForbidden:
		// Bad credential / exhausted provider balance: this deployment is broken for everyone.
		return classAuth
	case http.StatusTooManyRequests:
		return classRate
	case http.StatusNotFound:
		if e.Code == core.CodeModelNotFound {
			return classWindow // usually a misconfigured deployment
		}
		return classFinal
	case http.StatusRequestTimeout, http.StatusConflict, http.StatusTooEarly:
		return classWindow
	}
	if e.Status >= 400 && e.Status < 500 {
		return classFinal // 400/413/422 and any other client-side 4xx
	}
	return classWindow // 5xx, and status 0 / odd statuses from transport failures
}

// recordFailure counts a failure against a deployment and applies the cooldown rules.
func (r *Router) recordFailure(cfg *settings, e *entry, g *group, ce *core.Error, class errClass, now time.Time) {
	st := e.st
	st.failures.Add(1)
	st.setLastErr(ce.Message, now)
	single := g != nil && len(g.entries) == 1
	cooldown := cfg.cooldown
	if e.dep.HasCooldownTime {
		if e.dep.CooldownTime <= 0 {
			return // this deployment is never cooled down for failures
		}
		cooldown = e.dep.CooldownTime
	}
	// A per-deployment allowed-fails value for this failure class turns every class into a counted one.
	if allowed, ok := allowedFailsFor(e.dep, class, ce); ok {
		st.roll(unixMinute(now))
		if n := st.fails.Add(1); n > int64(allowed) && (!single || class == classAuth) {
			r.startCooldown(e, g, cooldown, now, ce)
		}
		return
	}
	switch class {
	case classAuth:
		r.startCooldown(e, g, cooldown, now, ce)
	case classRate:
		if single {
			return
		}
		d := cooldown
		if ce.RetryAfter > d {
			d = ce.RetryAfter
		}
		if d > maxRateLimitCooldown {
			d = maxRateLimitCooldown
		}
		r.startCooldown(e, g, d, now, ce)
	case classWindow:
		st.roll(unixMinute(now))
		if n := st.fails.Add(1); n > cfg.allowedFails && !single {
			r.startCooldown(e, g, cooldown, now, ce)
		}
	}
}

// allowedFailsFor returns the deployment's own allowed-fails value for the failure, if it has one: the
// entry of the failure's class, else the deployment-wide entry ("").
func allowedFailsFor(d *core.Deployment, class errClass, ce *core.Error) (int, bool) {
	if len(d.AllowedFails) == 0 {
		return 0, false
	}
	name := "server"
	switch {
	case class == classAuth:
		name = "auth"
	case class == classRate:
		name = "rate_limit"
	case ce.Code == core.CodeUpstreamTimeout || ce.Status == http.StatusRequestTimeout || ce.Status == http.StatusGatewayTimeout:
		name = "timeout"
	}
	if v, ok := d.AllowedFails[name]; ok {
		return v, true
	}
	v, ok := d.AllowedFails[""]
	return v, ok
}

type outcome int

const (
	outFinal         outcome = iota // return the error to the client as is
	outExhausted                    // retries used up or no deployment available: generic fallbacks
	outContextWindow                // context-window fallbacks
	outContentPolicy                // content-policy fallbacks
)

type result struct {
	kind outcome
	err  *core.Error
}

func cancelError(cause error) *core.Error {
	msg := "客户端已取消请求"
	if errors.Is(cause, context.DeadlineExceeded) {
		msg = "请求在完成前已超时"
	}
	e := core.NewError(StatusClientClosed, CodeClientClosed, msg)
	e.Cause = cause
	return e
}

// Execute routes one request. It returns a Lease on success; on failure the most relevant
// *core.Error: 404 when the model resolves to no group, 503 CodeNoDeployment when nothing
// was available and no upstream call failed, otherwise the last upstream error.
func (r *Router) Execute(ctx context.Context, req Request, fn Attempt) (*Lease, error) {
	snap := r.snap.Load()
	g, model, ok := snap.resolve(req.Model)
	if !ok {
		return nil, core.NewError(http.StatusNotFound, core.CodeModelNotFound, "模型 "+req.Model+" 不存在或未配置")
	}
	if req.EstTokens < 0 {
		req.EstTokens = 0
	}
	attempts := 0
	lease, res := r.runGroup(ctx, snap, g, model, &req, fn, &attempts)
	if lease != nil {
		return lease, nil
	}
	if res.kind == outFinal || req.DisableFallbacks {
		return nil, res.err
	}
	var chain []string
	switch res.kind {
	case outContextWindow:
		if chain = req.ContextWindowFallbacks; len(chain) == 0 {
			chain = fallbacksFor(snap.raw.ContextWindowFallbacks, req.Model, g.name)
		}
	case outContentPolicy:
		if chain = req.ContentPolicyFallbacks; len(chain) == 0 {
			chain = fallbacksFor(snap.raw.ContentPolicyFallbacks, req.Model, g.name)
		}
	default:
		chain = req.Fallbacks
		if len(chain) == 0 {
			chain = fallbacksFor(snap.raw.Fallbacks, req.Model, g.name)
		}
		if len(chain) == 0 {
			chain = snap.raw.DefaultFallbacks
		}
	}
	best := res.err
	if len(chain) == 0 {
		return nil, best
	}
	triedGroups := []*group{g}
next:
	for _, name := range chain {
		fg, fmodel, ok := snap.resolve(name)
		if !ok {
			continue
		}
		for _, t := range triedGroups {
			if t == fg {
				continue next
			}
		}
		triedGroups = append(triedGroups, fg)
		r.emit(Event{Kind: EventFallback, Group: fg.name, Err: best})
		lease, fres := r.runGroup(ctx, snap, fg, fmodel, &req, fn, &attempts)
		if lease != nil {
			lease.FallbackFrom = g.name
			return lease, nil
		}
		if fres.kind == outFinal {
			return nil, fres.err
		}
		if fres.err.Upstream {
			best = fres.err // the client should see the real, most recent upstream cause
		}
	}
	return nil, best
}

// fallbacksFor looks a fallback list up by the requested model name first (lets operators
// configure fallbacks for one concrete model served by a wildcard group), then by group.
func fallbacksFor(m map[string][]string, model, group string) []string {
	if len(m) == 0 {
		return nil
	}
	if v := m[model]; len(v) > 0 {
		return v
	}
	return m[group]
}

// runGroup runs the retry loop inside one model group.
func (r *Router) runGroup(ctx context.Context, snap *snapshot, g *group, model string, req *Request, fn Attempt, attempts *int) (*Lease, result) {
	cfg := &snap.cfg
	var triedBuf [8]*state
	tried := triedBuf[:0]
	var lastErr *core.Error
	var lastSt *state
	sleeps := 0
	retries := cfg.retries
	if req.NumRetries != nil {
		retries = min(max(*req.NumRetries, 0), MaxRequestRetries)
	}
	for i := 0; i <= retries; i++ {
		if err := ctx.Err(); err != nil {
			return nil, result{outFinal, cancelError(err)}
		}
		e, minute, nd := r.pick(snap, g, req, tried)
		if e == nil {
			if lastErr == nil {
				lastErr = nd.err(g.name)
			}
			break
		}
		// Back off only when re-trying a deployment already used in this call; switching to
		// an untried deployment is immediate.
		if i > 0 && containsState(tried, e.st) {
			d := r.backoffFor(cfg, sleeps, lastErr, e.st == lastSt)
			sleeps++
			if d > 0 {
				unacquire(e, req.EstTokens) // do not hold a slot while sleeping
				if err := sleepCtx(ctx, d); err != nil {
					return nil, result{outFinal, cancelError(err)}
				}
				if e, minute, _ = r.pick(snap, g, req, tried); e == nil {
					break
				}
			}
		}
		*attempts++
		upstream := g.upstreamModel(e.dep, model)
		if req.OnAttempt != nil {
			req.OnAttempt()
		}
		start := r.now()
		err := fn(ctx, e.dep, upstream)
		end := r.now()
		lat := end.Sub(start)
		if err == nil {
			e.st.successes.Add(1)
			e.st.observeLatency(lat)
			r.emit(Event{Kind: EventAttemptOK, Dep: e.dep, Group: g.name, Latency: lat})
			return &Lease{
				Dep: e.dep, Group: g.name, UpstreamModel: upstream, Attempts: *attempts,
				r: r, e: e, g: g, est: req.EstTokens, minute: minute,
			}, result{}
		}
		ce := core.AsError(err)
		e.st.inflight.Add(-1)
		e.st.settle(minute, unixMinute(end), req.EstTokens, 0) // refund the reservation; the request still counts for RPM
		r.emit(Event{Kind: EventAttemptFail, Dep: e.dep, Group: g.name, Err: ce, Latency: lat})

		class := classify(ce)
		if class != classCancel && ctx.Err() != nil {
			// The caller's context ended while the attempt ran: not the deployment's fault.
			return nil, result{outFinal, cancelError(ctx.Err())}
		}
		switch class {
		case classCancel, classFinal:
			return nil, result{outFinal, ce}
		case classContextWindow:
			return nil, result{outContextWindow, ce}
		case classContentPolicy:
			return nil, result{outContentPolicy, ce}
		}
		r.recordFailure(cfg, e, g, ce, class, end)
		lastErr, lastSt = ce, e.st
		if !containsState(tried, e.st) {
			tried = append(tried, e.st)
		}
	}
	return nil, result{outExhausted, lastErr}
}

// backoffFor computes the sleep before retrying an already-tried deployment: exponential
// backoff with full jitter (never less than router.retry_after), or the upstream Retry-After when it
// applies to the same deployment and does not exceed the cap.
func (r *Router) backoffFor(cfg *settings, n int, last *core.Error, sameDep bool) time.Duration {
	if sameDep && last != nil && last.RetryAfter > 0 && last.RetryAfter <= cfg.maxBackoff {
		return last.RetryAfter
	}
	ceil := cfg.backoff
	for i := 0; i < n && ceil < cfg.maxBackoff; i++ {
		ceil *= 2
	}
	if ceil > cfg.maxBackoff {
		ceil = cfg.maxBackoff
	}
	var d time.Duration
	if ceil > 0 {
		d = time.Duration(r.rng.int64n(int64(ceil) + 1))
	}
	// router.retry_after is a floor under the jittered backoff (LiteLLM: "minimum time to wait before retrying").
	return max(d, cfg.retryAfter)
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func containsState(list []*state, s *state) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
