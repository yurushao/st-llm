package router

import (
	"net/http"
	"testing"
	"time"

	"stllm/internal/core"
)

func weight(w int) func(*core.Deployment) { return func(d *core.Deployment) { d.Weight = w } }

func intp(v int) *int { return &v }

// A weight-0 deployment is a backup: it serves only when no weighted deployment is a candidate.
func TestZeroWeightBackup(t *testing.T) {
	for _, strategy := range []string{"simple-shuffle", "least-busy", "latency-based-routing", "usage-based-routing", "cost-based-routing"} {
		cfg := baseCfg()
		cfg.Strategy = strategy
		h := newHarness(cfg, dep("main", "g"), dep("backup", "g", weight(0)))
		for i := 0; i < 200; i++ {
			l := mustOK(t, h.r, Request{Model: "g"}, okFn)
			if l.Dep.ID != "main" {
				t.Fatalf("%s: backup picked while the weighted deployment was available", strategy)
			}
			l.Done(1, nil)
		}
		// The weighted deployment fails: the retry inside the same request lands on the backup.
		rc := &recorder{fail: map[string]error{"main": upErr(http.StatusInternalServerError, core.CodeUpstreamError)}}
		l := mustOK(t, h.r, Request{Model: "g"}, rc.fn)
		if l.Dep.ID != "backup" || l.Attempts != 2 {
			t.Fatalf("%s: retry served by %s after %d attempts", strategy, l.Dep.ID, l.Attempts)
		}
		l.Done(1, nil)
		// Benched weighted deployment: every call goes to the backup until the cooldown lapses.
		h.r.MarkHealth("main", false, nil)
		for i := 0; i < 20; i++ {
			l := mustOK(t, h.r, Request{Model: "g"}, okFn)
			if l.Dep.ID != "backup" {
				t.Fatalf("%s: %s served while main was cooling down", strategy, l.Dep.ID)
			}
			l.Done(1, nil)
		}
		h.clock.Advance(31 * time.Second)
		if l := mustOK(t, h.r, Request{Model: "g"}, okFn); l.Dep.ID != "main" {
			t.Fatalf("%s: main must be back after its cooldown, got %s", strategy, l.Dep.ID)
		}
	}
	// Only backups: they share the traffic.
	h := newHarness(baseCfg(), dep("b1", "g", weight(0)), dep("b2", "g", weight(0)))
	seen := map[string]int{}
	for i := 0; i < 400; i++ {
		l := mustOK(t, h.r, Request{Model: "g"}, okFn)
		seen[l.Dep.ID]++
		l.Done(1, nil)
	}
	if seen["b1"] < 100 || seen["b2"] < 100 {
		t.Fatalf("backups alone must share the pick: %v", seen)
	}
	// A backup respects order tiers and filters like any other deployment.
	h = newHarness(baseCfg(), dep("main", "g"), dep("backup", "g", weight(0)))
	l := mustOK(t, h.r, Request{Model: "g", Filter: func(d *core.Deployment) bool { return d.ID == "backup" }}, okFn)
	if l.Dep.ID != "backup" {
		t.Fatal("a filter that leaves only the backup must select it")
	}
}

func TestPerDeploymentCooldownAndAllowedFails(t *testing.T) {
	fail500 := upErr(http.StatusInternalServerError, core.CodeUpstreamError)
	noRetry := Request{Model: "g", NumRetries: intp(0)}

	// allowed_fails 0 for the failure's class: benched on the first failure, for the deployment's own cooldown.
	h := newHarness(baseCfg(),
		dep("a", "g", func(d *core.Deployment) {
			d.AllowedFails = map[string]int{"server": 0}
			d.CooldownTime, d.HasCooldownTime = 5*time.Second, true
		}),
		dep("b", "g", weight(0)))
	rc := &recorder{fail: map[string]error{"a": fail500}}
	if e := mustErr(t, h.r, noRetry, rc.fn); e.Status != 500 {
		t.Fatalf("first failure must reach the caller: %v", e)
	}
	if st := statusOf(t, h.r, "a"); st.Healthy || st.CooldownUntil.Sub(h.clock.Now()) != 5*time.Second {
		t.Fatalf("a must be benched for its own 5s: %+v", st)
	}
	if l := mustOK(t, h.r, noRetry, rc.fn); l.Dep.ID != "b" {
		t.Fatalf("during the cooldown the backup serves, got %s", l.Dep.ID)
	}
	h.clock.Advance(6 * time.Second)
	if e := mustErr(t, h.r, noRetry, rc.fn); e.Status != 500 {
		t.Fatal("after the cooldown the deployment is tried again")
	}

	// A class without its own value falls back to the deployment-wide one, then to the router's.
	h = newHarness(baseCfg(),
		dep("a", "g", func(d *core.Deployment) { d.AllowedFails = map[string]int{"timeout": 0, "": 1} }), dep("b", "g", weight(0)))
	rc = &recorder{fail: map[string]error{"a": fail500}}
	mustErr(t, h.r, noRetry, rc.fn)
	if !statusOf(t, h.r, "a").Healthy {
		t.Fatal(`one server failure with allowed_fails 1 ("" entry) must not bench`)
	}
	mustErr(t, h.r, noRetry, rc.fn)
	if statusOf(t, h.r, "a").Healthy {
		t.Fatal("the second server failure exceeds allowed_fails 1")
	}
	h = newHarness(baseCfg(),
		dep("a", "g", func(d *core.Deployment) { d.AllowedFails = map[string]int{"timeout": 0} }), dep("b", "g", weight(0)))
	rc = &recorder{fail: map[string]error{"a": upErr(http.StatusGatewayTimeout, core.CodeUpstreamTimeout)}}
	mustErr(t, h.r, noRetry, rc.fn)
	if statusOf(t, h.r, "a").Healthy {
		t.Fatal("a timeout with TimeoutErrorAllowedFails 0 benches on the first failure")
	}

	// An explicit allowance turns even 401 and 429 into counted failures.
	for name, err := range map[string]*core.Error{"auth": upErr(http.StatusUnauthorized, core.CodeInvalidAPIKey), "rate_limit": upErr(http.StatusTooManyRequests, core.CodeRateLimited)} {
		h = newHarness(baseCfg(),
			dep("a", "g", func(d *core.Deployment) { d.AllowedFails = map[string]int{name: 1} }), dep("b", "g", weight(0)))
		rc = &recorder{fail: map[string]error{"a": err}}
		mustErr(t, h.r, noRetry, rc.fn)
		if !statusOf(t, h.r, "a").Healthy {
			t.Fatalf("%s: first failure within the allowance must not bench", name)
		}
		mustErr(t, h.r, noRetry, rc.fn)
		if statusOf(t, h.r, "a").Healthy {
			t.Fatalf("%s: second failure must bench", name)
		}
	}

	// cooldown_time 0: never benched, whatever fails.
	h = newHarness(baseCfg(), dep("a", "g", func(d *core.Deployment) { d.HasCooldownTime = true }), dep("b", "g", weight(0)))
	rc = &recorder{fail: map[string]error{"a": upErr(http.StatusUnauthorized, core.CodeInvalidAPIKey)}}
	for i := 0; i < 10; i++ {
		mustErr(t, h.r, noRetry, rc.fn)
	}
	if !statusOf(t, h.r, "a").Healthy || h.events.count(EventCooldownStart) != 0 {
		t.Fatal("a deployment with cooldown_time 0 must never be cooled down")
	}
}

func TestPerRequestRetriesAndTypedFallbacks(t *testing.T) {
	fail := upErr(http.StatusInternalServerError, core.CodeUpstreamError)
	for req, want := range map[int]int{0: 1, 1: 2, 5: 6, 1000: MaxRequestRetries + 1, -3: 1} {
		h := newHarness(baseCfg(), dep("a", "solo"))
		rc := &recorder{fail: map[string]error{"a": fail}}
		mustErr(t, h.r, Request{Model: "solo", NumRetries: intp(req)}, rc.fn)
		if rc.n() != want {
			t.Fatalf("NumRetries %d: %d attempts, want %d", req, rc.n(), want)
		}
	}
	h := newHarness(baseCfg(), dep("a", "solo"))
	rc := &recorder{fail: map[string]error{"a": fail}}
	mustErr(t, h.r, Request{Model: "solo"}, rc.fn)
	if rc.n() != 3 {
		t.Fatalf("configured retries: %d attempts, want 3", rc.n())
	}

	// per-request context-window / content-policy fallbacks take precedence over the configured ones
	cfg := baseCfg()
	cfg.ContextWindowFallbacks = map[string][]string{"small": {"configured"}}
	h = newHarness(cfg, dep("s", "small"), dep("c", "configured"), dep("r", "requested"), dep("p", "policy"))
	rc = &recorder{fail: map[string]error{"s": upErr(http.StatusBadRequest, core.CodeContextWindow)}}
	if l := mustOK(t, h.r, Request{Model: "small"}, rc.fn); l.Dep.ID != "c" {
		t.Fatalf("configured context fallback: %s", l.Dep.ID)
	}
	if l := mustOK(t, h.r, Request{Model: "small", ContextWindowFallbacks: []string{"requested"}}, rc.fn); l.Dep.ID != "r" || l.FallbackFrom != "small" {
		t.Fatalf("per-request context fallback: %s", l.Dep.ID)
	}
	// generic per-request fallbacks are not used for a context-window error
	if l := mustOK(t, h.r, Request{Model: "small", Fallbacks: []string{"policy"}}, rc.fn); l.Dep.ID != "c" {
		t.Fatalf("a context-window error must use the context-window chain: %s", l.Dep.ID)
	}
	rc = &recorder{fail: map[string]error{"s": upErr(http.StatusBadRequest, core.CodeContentPolicy)}}
	if l := mustOK(t, h.r, Request{Model: "small", ContentPolicyFallbacks: []string{"policy"}}, rc.fn); l.Dep.ID != "p" {
		t.Fatalf("per-request content policy fallback: %s", l.Dep.ID)
	}
	if e := mustErr(t, h.r, Request{Model: "small"}, rc.fn); e.Code != core.CodeContentPolicy {
		t.Fatalf("without a content-policy chain the error is final: %v", e)
	}
}
