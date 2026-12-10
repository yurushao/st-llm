package router

import (
	"math"
	"net/http"
	"time"

	"stllm/internal/core"
)

// noDep explains why no deployment could be picked.
type noDep struct {
	eligible int           // deployments passing mode + Filter
	wait     time.Duration // shortest known wait until one may become available (0 = unknown)
}

func (n *noDep) addWait(d time.Duration) {
	if d <= 0 {
		d = time.Second
	}
	if n.wait == 0 || d < n.wait {
		n.wait = d
	}
}

func (n noDep) err(group string) *core.Error {
	if n.eligible == 0 {
		return core.NewError(http.StatusServiceUnavailable, core.CodeNoDeployment,
			"模型 "+group+" 没有符合当前请求策略（接口类型、数据驻留等）的可用部署")
	}
	e := core.NewError(http.StatusServiceUnavailable, core.CodeNoDeployment,
		"模型 "+group+" 的所有部署均处于冷却或限流中，请稍后重试")
	e.RetryAfter = n.wait
	return e
}

// pick selects and acquires one deployment of the group. On success the in-flight slot,
// one request and req.EstTokens are already reserved on the returned entry.
func (r *Router) pick(snap *snapshot, g *group, req *Request, tried []*state) (*entry, int64, noDep) {
	now := r.now()
	nowN, minute := now.UnixNano(), unixMinute(now)
	untilNextMinute := time.Duration(60-now.Unix()%60) * time.Second
	est := req.EstTokens
	var skipBuf [4]*entry
	skip := skipBuf[:0] // deployments that lost an acquire race in this call
	for {
		var buf [16]*entry
		cands := buf[:0]
		var nd noDep
	scan:
		for _, e := range g.entries {
			d, st := e.dep, e.st
			if d.Blocked || !modeMatches(d, req.Mode) {
				continue
			}
			if req.Filter != nil && !req.Filter(d) {
				continue
			}
			nd.eligible++
			if until, active := r.cooling(e, g, nowN); active {
				nd.addWait(time.Duration(until - nowN))
				continue
			}
			st.roll(minute)
			if d.RPM > 0 && st.rpm.Load()+1 > d.RPM {
				nd.addWait(untilNextMinute)
				continue
			}
			if d.TPM > 0 && st.tpmUsed()+est > d.TPM {
				nd.addWait(untilNextMinute)
				continue
			}
			if d.MaxParallel > 0 && st.inflight.Load() >= int64(d.MaxParallel) {
				nd.addWait(time.Second)
				continue
			}
			for _, s := range skip {
				if s == e {
					nd.addWait(time.Second)
					continue scan
				}
			}
			cands = append(cands, e)
		}
		if len(cands) == 0 {
			return nil, 0, nd
		}
		cands = preferUntried(cands, tried)
		cands = lowestTier(cands)
		cands = dropBackups(cands)
		strategy := snap.cfg.strategy
		if req.Strategy != "" {
			if s, ok := strategyOf(req.Strategy); ok {
				strategy = s
			}
		}
		e := r.choose(strategy, cands)
		if acquire(e, est) {
			return e, minute, nd
		}
		skip = append(skip, e)
	}
}

// acquire reserves an in-flight slot, one request and est tokens, enforcing the caps strictly
// (the pre-checks in pick are racy by design; this is the authoritative check).
func acquire(e *entry, est int64) bool {
	d, st := e.dep, e.st
	if n := st.inflight.Add(1); d.MaxParallel > 0 && n > int64(d.MaxParallel) {
		st.inflight.Add(-1)
		return false
	}
	if n := st.rpm.Add(1); d.RPM > 0 && n > d.RPM {
		st.rpm.Add(-1)
		st.inflight.Add(-1)
		return false
	}
	if est > 0 {
		if n := st.tpm.Add(est); d.TPM > 0 && n > d.TPM {
			st.tpm.Add(-est)
			st.rpm.Add(-1)
			st.inflight.Add(-1)
			return false
		}
	}
	return true
}

// unacquire fully reverts acquire for an attempt that was never started.
func unacquire(e *entry, est int64) {
	e.st.inflight.Add(-1)
	e.st.rpm.Add(-1)
	if est > 0 {
		e.st.tpm.Add(-est)
	}
}

// preferUntried keeps only deployments not yet tried in this Execute call, when there are any.
func preferUntried(c []*entry, tried []*state) []*entry {
	if len(tried) == 0 {
		return c
	}
	n := 0
	for _, e := range c {
		if !containsState(tried, e.st) {
			c[n], n = e, n+1
		}
	}
	if n == 0 {
		return c // everything was tried: the loop above only swapped nothing
	}
	return c[:n]
}

func tierOf(d *core.Deployment) int {
	if d.Order > 0 {
		return d.Order
	}
	return math.MaxInt // unset order: last tier
}

// lowestTier keeps only the candidates of the lowest order tier.
func lowestTier(c []*entry) []*entry {
	lo := math.MaxInt
	mixed := false
	for i, e := range c {
		t := tierOf(e.dep)
		if i > 0 && t != lo {
			mixed = true
		}
		if t < lo {
			lo = t
		}
	}
	if !mixed {
		return c
	}
	n := 0
	for _, e := range c {
		if tierOf(e.dep) == lo {
			c[n], n = e, n+1
		}
	}
	return c[:n]
}

// dropBackups removes backup-only (weight 0) deployments while a weighted one is a candidate.
func dropBackups(c []*entry) []*entry {
	backups, weighted := 0, 0
	for _, e := range c {
		if e.dep.Weight <= 0 {
			backups++
		} else {
			weighted++
		}
	}
	if backups == 0 || weighted == 0 {
		return c
	}
	n := 0
	for _, e := range c {
		if e.dep.Weight > 0 {
			c[n], n = e, n+1
		}
	}
	return c[:n]
}

// latencyTieBand: deployments within 10% of the fastest EWMA are treated as equal.
const latencyTieBand = 0.10

// choose applies the routing strategy to a non-empty candidate list.
func (r *Router) choose(strategy int, c []*entry) *entry {
	if len(c) == 1 {
		return c[0]
	}
	switch strategy {
	case strategyLeastBusy:
		return r.pickMin(c, 0, func(e *entry) float64 { return float64(e.st.inflight.Load()) })
	case strategyLatency:
		// Explore deployments without a latency sample first.
		n := 0
		for _, e := range c {
			if e.st.ewma.Load() == 0 {
				n++
			}
		}
		if n > 0 {
			k := r.rng.intn(n)
			for _, e := range c {
				if e.st.ewma.Load() == 0 {
					if k == 0 {
						return e
					}
					k--
				}
			}
		}
		return r.pickMin(c, latencyTieBand, func(e *entry) float64 { return e.st.latency() })
	case strategyUsage:
		// Relative utilisation when every candidate has a TPM cap, absolute tokens otherwise.
		capped := true
		for _, e := range c {
			if e.dep.TPM <= 0 {
				capped = false
				break
			}
		}
		if capped {
			return r.pickMin(c, 0, func(e *entry) float64 { return float64(e.st.tpmUsed()) / float64(e.dep.TPM) })
		}
		return r.pickMin(c, 0, func(e *entry) float64 { return float64(e.st.tpmUsed()) })
	case strategyCost:
		return r.pickMin(c, 0, func(e *entry) float64 { return e.dep.Pricing.InputPerMTok + e.dep.Pricing.OutputPerMTok })
	}
	// simple-shuffle: weighted random by Weight. Backup-only (weight 0) deployments only get here when no
	// weighted candidate is left, and then share the pick evenly.
	var total int64
	for _, e := range c {
		total += weightOf(e.dep)
	}
	x := r.rng.int64n(total)
	for _, e := range c {
		if x -= weightOf(e.dep); x < 0 {
			return e
		}
	}
	return c[len(c)-1]
}

func weightOf(d *core.Deployment) int64 {
	if d.Weight < 1 {
		return 1
	}
	return int64(d.Weight)
}

// pickMin returns a uniformly random candidate among those whose score is within
// min*(1+band) of the minimum.
func (r *Router) pickMin(c []*entry, band float64, score func(*entry) float64) *entry {
	best := c[0]
	lo := score(best)
	for _, e := range c[1:] {
		if s := score(e); s < lo {
			lo, best = s, e
		}
	}
	limit := lo * (1 + band)
	var chosen *entry
	n := 0
	for _, e := range c {
		if score(e) <= limit {
			n++
			if r.rng.intn(n) == 0 { // reservoir sampling
				chosen = e
			}
		}
	}
	if chosen == nil { // scores moved concurrently between the two passes
		return best
	}
	return chosen
}
