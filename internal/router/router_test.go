package router

import (
	"context"
	"errors"
	"math/rand/v2"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"stllm/internal/config"
	"stllm/internal/core"
)

// ---- helpers ----

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newClock() *fakeClock {
	// Start at second 5 of a minute so small advances stay inside the same minute window.
	return &fakeClock{t: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)}
}
func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type fakeAlerter struct {
	mu     sync.Mutex
	alerts []core.Alert
}

func (a *fakeAlerter) Notify(al core.Alert) {
	a.mu.Lock()
	a.alerts = append(a.alerts, al)
	a.mu.Unlock()
}
func (a *fakeAlerter) keys() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []string
	for _, al := range a.alerts {
		out = append(out, al.DedupeKey)
	}
	return out
}

type eventLog struct {
	mu     sync.Mutex
	events []Event
}

func (l *eventLog) add(e Event) {
	l.mu.Lock()
	l.events = append(l.events, e)
	l.mu.Unlock()
}
func (l *eventLog) count(kind string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, e := range l.events {
		if e.Kind == kind {
			n++
		}
	}
	return n
}

func dep(id, group string, mut ...func(*core.Deployment)) *core.Deployment {
	d := &core.Deployment{ID: id, ModelName: group, Provider: "test", UpstreamModel: "up-" + id, Mode: core.ModeChat, Weight: 1, Region: core.RegionCN}
	for _, m := range mut {
		m(d)
	}
	return d
}

func baseCfg() config.Router {
	return config.Router{
		NumRetries:      2,
		RetryBackoff:    config.Duration(time.Millisecond),
		MaxRetryBackoff: config.Duration(2 * time.Millisecond),
		AllowedFails:    3,
		CooldownTime:    config.Duration(30 * time.Second),
	}
}

type harness struct {
	r      *Router
	clock  *fakeClock
	alerts *fakeAlerter
	events *eventLog
}

func newHarness(cfg config.Router, deps ...*core.Deployment) *harness {
	h := &harness{clock: newClock(), alerts: &fakeAlerter{}, events: &eventLog{}}
	h.r = New(cfg, deps, Options{
		Alerter: h.alerts, Now: h.clock.Now, Rand: rand.New(rand.NewPCG(1, 2)), OnEvent: h.events.add,
	})
	return h
}

func upErr(status int, code string) *core.Error {
	e := core.NewError(status, code, "upstream says no")
	e.Upstream = true
	return e
}

func okFn(context.Context, *core.Deployment, string) error { return nil }

// failIDs fails with err for the listed deployment IDs and records every call.
type recorder struct {
	mu    sync.Mutex
	calls []string
	fail  map[string]error
}

func (rc *recorder) fn(_ context.Context, d *core.Deployment, _ string) error {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	rc.calls = append(rc.calls, d.ID)
	return rc.fail[d.ID]
}
func (rc *recorder) n() int {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return len(rc.calls)
}

func statusOf(t *testing.T, r *Router, id string) DeploymentStatus {
	t.Helper()
	for _, s := range r.Status() {
		if s.ID == id {
			return s
		}
	}
	t.Fatalf("deployment %s not in status", id)
	return DeploymentStatus{}
}

func mustOK(t *testing.T, r *Router, req Request, fn Attempt) *Lease {
	t.Helper()
	l, err := r.Execute(context.Background(), req, fn)
	if err != nil {
		t.Fatalf("Execute(%s): unexpected error: %v", req.Model, err)
	}
	return l
}

func mustErr(t *testing.T, r *Router, req Request, fn Attempt) *core.Error {
	t.Helper()
	l, err := r.Execute(context.Background(), req, fn)
	if err == nil {
		l.Done(0, nil)
		t.Fatalf("Execute(%s): expected error, served by %s", req.Model, l.Dep.ID)
	}
	var ce *core.Error
	if !errors.As(err, &ce) {
		t.Fatalf("error is not *core.Error: %T", err)
	}
	return ce
}

// ---- resolve ----

func TestResolve(t *testing.T) {
	cfg := baseCfg()
	cfg.ModelAliases = map[string]string{
		"gpt-4":    "qwen-max",
		"ds":       "deepseek/deepseek-chat", // alias into a wildcard group
		"loop-a":   "loop-b",                 // aliases are one hop only
		"loop-b":   "loop-a",
		"qwen-max": "other", // exact group wins over alias
	}
	h := newHarness(cfg,
		dep("a", "qwen-max"), dep("b", "deepseek/*"), dep("c", "deepseek/r1-*"), dep("d", "other"))
	cases := []struct {
		in, want string
		ok       bool
	}{
		{"qwen-max", "qwen-max", true},
		{"gpt-4", "qwen-max", true},
		{"ds", "deepseek/*", true},
		{"deepseek/deepseek-chat", "deepseek/*", true},
		{"deepseek/r1-large", "deepseek/r1-*", true}, // longest literal prefix wins
		{"deepseek/", "", false},                     // "*" must match something
		{"deepseek/*", "", false},                    // the pattern itself is not a model
		{"loop-a", "", false},
		{"nope", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		got, ok := h.r.Resolve(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("Resolve(%q) = %q,%v want %q,%v", c.in, got, ok, c.want, c.ok)
		}
	}

	// A catch-all group is the least specific.
	h.r.Update(cfg, []*core.Deployment{dep("a", "qwen-max"), dep("b", "deepseek/*"), dep("z", "*")})
	if g, _ := h.r.Resolve("deepseek/x"); g != "deepseek/*" {
		t.Errorf("want deepseek/*, got %q", g)
	}
	if g, _ := h.r.Resolve("anything"); g != "*" {
		t.Errorf("want *, got %q", g)
	}
	if got := strings.Join(h.r.Groups(), ","); got != "*,deepseek/*,qwen-max" {
		t.Errorf("Groups = %s", got)
	}
	if n := len(h.r.GroupDeployments("deepseek/*")); n != 1 {
		t.Errorf("GroupDeployments = %d", n)
	}
	if h.r.GroupDeployments("missing") != nil {
		t.Error("GroupDeployments(missing) should be nil")
	}
	if !h.r.HasMode("qwen-max", core.ModeChat) || h.r.HasMode("qwen-max", core.ModeEmbedding) {
		t.Error("HasMode wrong")
	}
}

func TestUnknownModel404(t *testing.T) {
	h := newHarness(baseCfg(), dep("a", "m"))
	e := mustErr(t, h.r, Request{Model: "ghost"}, okFn)
	if e.Status != 404 || e.Code != core.CodeModelNotFound || !strings.Contains(e.Message, "ghost") {
		t.Fatalf("got %+v", e)
	}
}

func TestWildcardUpstreamModel(t *testing.T) {
	cfg := baseCfg()
	cfg.ModelAliases = map[string]string{"ds": "deepseek/deepseek-chat"}
	h := newHarness(cfg,
		dep("w", "deepseek/*", func(d *core.Deployment) { d.UpstreamModel = "*" }),
		dep("all", "*", func(d *core.Deployment) { d.UpstreamModel = "openrouter/*" }),
		dep("fixed", "plain", func(d *core.Deployment) { d.UpstreamModel = "qwen-plus" }),
	)
	cases := map[string]string{
		"deepseek/deepseek-chat": "deepseek-chat",
		"ds":                     "deepseek-chat",
		"foo/bar":                "openrouter/foo/bar",
		"plain":                  "qwen-plus",
	}
	for model, want := range cases {
		var seen string
		l := mustOK(t, h.r, Request{Model: model}, func(_ context.Context, _ *core.Deployment, up string) error {
			seen = up
			return nil
		})
		l.Done(0, nil)
		if seen != want || l.UpstreamModel != want {
			t.Errorf("%s: upstream model fn=%q lease=%q want %q", model, seen, l.UpstreamModel, want)
		}
	}
}

// ---- strategies ----

func TestWeightedShuffleDistribution(t *testing.T) {
	h := newHarness(baseCfg(),
		dep("a", "m", func(d *core.Deployment) { d.Weight = 1 }),
		dep("b", "m", func(d *core.Deployment) { d.Weight = 3 }),
		dep("c", "m", func(d *core.Deployment) { d.Weight = 6 }),
	)
	const n = 20000
	counts := map[string]int{}
	for i := 0; i < n; i++ {
		l := mustOK(t, h.r, Request{Model: "m"}, okFn)
		counts[l.Dep.ID]++
		l.Done(0, nil)
	}
	for id, want := range map[string]float64{"a": 0.1, "b": 0.3, "c": 0.6} {
		got := float64(counts[id]) / n
		if got < want-0.02 || got > want+0.02 {
			t.Errorf("%s: share %.3f, want %.2f±0.02", id, got, want)
		}
	}
}

func TestLeastBusy(t *testing.T) {
	cfg := baseCfg()
	cfg.Strategy = "least-busy"
	h := newHarness(cfg, dep("a", "m"), dep("b", "m"), dep("c", "m"))
	held := mustOK(t, h.r, Request{Model: "m"}, okFn)
	held2 := mustOK(t, h.r, Request{Model: "m"}, okFn)
	if held.Dep.ID == held2.Dep.ID {
		t.Fatal("second request should avoid the busy deployment")
	}
	for i := 0; i < 50; i++ {
		l := mustOK(t, h.r, Request{Model: "m"}, okFn)
		if l.Dep.ID == held.Dep.ID || l.Dep.ID == held2.Dep.ID {
			t.Fatalf("picked busy deployment %s", l.Dep.ID)
		}
		l.Done(0, nil)
	}
	held.Done(0, nil)
	held2.Done(0, nil)
}

func TestLatencyBased(t *testing.T) {
	cfg := baseCfg()
	cfg.Strategy = "latency-based-routing"
	h := newHarness(cfg, dep("slow", "m"), dep("fast", "m"), dep("mid", "m"))
	lat := map[string]time.Duration{"slow": 900 * time.Millisecond, "fast": 100 * time.Millisecond, "mid": 300 * time.Millisecond}
	fn := func(_ context.Context, d *core.Deployment, _ string) error {
		h.clock.Advance(lat[d.ID])
		return nil
	}
	seen := map[string]bool{}
	for i := 0; i < 3; i++ { // untested deployments are explored first
		l := mustOK(t, h.r, Request{Model: "m"}, fn)
		seen[l.Dep.ID] = true
		l.Done(0, nil)
	}
	if len(seen) != 3 {
		t.Fatalf("exploration should touch all 3 deployments, got %v", seen)
	}
	for i := 0; i < 50; i++ {
		l := mustOK(t, h.r, Request{Model: "m"}, fn)
		if l.Dep.ID != "fast" {
			t.Fatalf("picked %s, want fast", l.Dep.ID)
		}
		l.Done(0, nil)
	}
	if ms := statusOf(t, h.r, "fast").AvgLatencyMs; ms < 99 || ms > 101 {
		t.Errorf("fast AvgLatencyMs = %v", ms)
	}
}

func TestLatencyTieBand(t *testing.T) {
	cfg := baseCfg()
	cfg.Strategy = "latency-based-routing"
	h := newHarness(cfg, dep("a", "m"), dep("b", "m"))
	lat := map[string]time.Duration{"a": 100 * time.Millisecond, "b": 105 * time.Millisecond}
	fn := func(_ context.Context, d *core.Deployment, _ string) error {
		h.clock.Advance(lat[d.ID])
		return nil
	}
	counts := map[string]int{}
	for i := 0; i < 400; i++ {
		l := mustOK(t, h.r, Request{Model: "m"}, fn)
		counts[l.Dep.ID]++
		l.Done(0, nil)
	}
	if counts["a"] < 100 || counts["b"] < 100 {
		t.Errorf("deployments within the tie band should share traffic: %v", counts)
	}
}

func TestUsageBased(t *testing.T) {
	cfg := baseCfg()
	cfg.Strategy = "usage-based-routing"
	h := newHarness(cfg, dep("a", "m"), dep("b", "m"))
	first := mustOK(t, h.r, Request{Model: "m"}, okFn)
	first.Done(1000, nil)
	other := "a"
	if first.Dep.ID == "a" {
		other = "b"
	}
	for i := 0; i < 20; i++ {
		l := mustOK(t, h.r, Request{Model: "m"}, okFn)
		if l.Dep.ID != other {
			t.Fatalf("picked %s, want the less used %s", l.Dep.ID, other)
		}
		l.Done(10, nil)
	}

	// With TPM caps on every candidate, utilisation relative to the cap decides.
	h2 := newHarness(cfg,
		dep("big", "m", func(d *core.Deployment) { d.TPM = 1_000_000 }),
		dep("small", "m", func(d *core.Deployment) { d.TPM = 10_000 }),
	)
	seed := func(id string, tokens int64) {
		l := mustOK(t, h2.r, Request{Model: "m", Filter: func(d *core.Deployment) bool { return d.ID == id }}, okFn)
		l.Done(tokens, nil)
	}
	seed("big", 5000)  // 0.5%
	seed("small", 500) // 5%
	for i := 0; i < 20; i++ {
		l := mustOK(t, h2.r, Request{Model: "m"}, okFn)
		if l.Dep.ID != "big" {
			t.Fatalf("picked %s, want big (lower relative usage)", l.Dep.ID)
		}
		l.Done(1, nil)
	}
}

func TestCostBased(t *testing.T) {
	cfg := baseCfg()
	cfg.Strategy = "cost-based-routing"
	price := func(in, out float64) func(*core.Deployment) {
		return func(d *core.Deployment) { d.Pricing = core.Pricing{InputPerMTok: in, OutputPerMTok: out} }
	}
	h := newHarness(cfg, dep("pricey", "m", price(10, 30)), dep("cheap1", "m", price(1, 2)), dep("cheap2", "m", price(2, 1)))
	counts := map[string]int{}
	for i := 0; i < 200; i++ {
		l := mustOK(t, h.r, Request{Model: "m"}, okFn)
		counts[l.Dep.ID]++
		l.Done(0, nil)
	}
	if counts["pricey"] != 0 || counts["cheap1"] < 50 || counts["cheap2"] < 50 {
		t.Errorf("cost routing counts: %v", counts)
	}
}

// ---- candidate filtering ----

func TestOrderTiers(t *testing.T) {
	h := newHarness(baseCfg(),
		dep("unset", "m"),
		dep("second", "m", func(d *core.Deployment) { d.Order = 2 }),
		dep("first", "m", func(d *core.Deployment) { d.Order = 1 }),
	)
	expect := func(want string) {
		t.Helper()
		for i := 0; i < 20; i++ {
			l := mustOK(t, h.r, Request{Model: "m"}, okFn)
			l.Done(0, nil)
			if l.Dep.ID != want {
				t.Fatalf("picked %s, want %s", l.Dep.ID, want)
			}
		}
	}
	expect("first")
	h.r.MarkHealth("first", false, nil)
	expect("second")
	h.r.MarkHealth("second", false, nil)
	expect("unset") // Order 0 is the last tier
	h.r.MarkHealth("first", true, nil)
	expect("first")
}

func TestOrderTierRetryMovesToNextTier(t *testing.T) {
	h := newHarness(baseCfg(),
		dep("first", "m", func(d *core.Deployment) { d.Order = 1 }),
		dep("second", "m", func(d *core.Deployment) { d.Order = 2 }),
	)
	rc := &recorder{fail: map[string]error{"first": upErr(500, core.CodeUpstreamError)}}
	l := mustOK(t, h.r, Request{Model: "m"}, rc.fn)
	l.Done(0, nil)
	if l.Dep.ID != "second" || l.Attempts != 2 || strings.Join(rc.calls, ",") != "first,second" {
		t.Fatalf("dep=%s attempts=%d calls=%v", l.Dep.ID, l.Attempts, rc.calls)
	}
}

func TestModeFilter(t *testing.T) {
	h := newHarness(baseCfg(),
		dep("chat", "m"),
		dep("emb", "m", func(d *core.Deployment) { d.Mode = core.ModeEmbedding }),
	)
	for i := 0; i < 20; i++ {
		l := mustOK(t, h.r, Request{Model: "m", Mode: core.ModeEmbedding}, okFn)
		l.Done(0, nil)
		if l.Dep.ID != "emb" {
			t.Fatalf("picked %s", l.Dep.ID)
		}
	}
	e := mustErr(t, h.r, Request{Model: "m", Mode: core.ModeImage}, okFn)
	if e.Status != 503 || e.Code != core.CodeNoDeployment {
		t.Fatalf("got %+v", e)
	}
}

func TestRPMLimitAndRollover(t *testing.T) {
	h := newHarness(baseCfg(), dep("a", "m", func(d *core.Deployment) { d.RPM = 2 }))
	for i := 0; i < 2; i++ {
		mustOK(t, h.r, Request{Model: "m"}, okFn).Done(0, nil)
	}
	e := mustErr(t, h.r, Request{Model: "m"}, okFn)
	if e.Status != 503 || e.Code != core.CodeNoDeployment || !strings.Contains(e.Message, "限流") {
		t.Fatalf("got %+v", e)
	}
	if e.RetryAfter != 55*time.Second { // the clock starts at second 5
		t.Errorf("RetryAfter = %v, want 55s", e.RetryAfter)
	}
	if s := statusOf(t, h.r, "a"); s.RPMUsed != 2 {
		t.Errorf("RPMUsed = %d", s.RPMUsed)
	}
	h.clock.Advance(time.Minute)
	if s := statusOf(t, h.r, "a"); s.RPMUsed != 0 {
		t.Errorf("RPMUsed after rollover = %d", s.RPMUsed)
	}
	mustOK(t, h.r, Request{Model: "m"}, okFn).Done(0, nil)
}

func TestRPMSpillsToOtherDeployment(t *testing.T) {
	h := newHarness(baseCfg(),
		dep("a", "m", func(d *core.Deployment) { d.RPM = 1; d.Order = 1 }),
		dep("b", "m", func(d *core.Deployment) { d.Order = 2 }),
	)
	var ids []string
	for i := 0; i < 3; i++ {
		l := mustOK(t, h.r, Request{Model: "m"}, okFn)
		l.Done(0, nil)
		ids = append(ids, l.Dep.ID)
	}
	if strings.Join(ids, ",") != "a,b,b" {
		t.Fatalf("got %v", ids)
	}
}

func TestTPMLimitAndRollover(t *testing.T) {
	h := newHarness(baseCfg(), dep("a", "m", func(d *core.Deployment) { d.TPM = 100 }))
	l := mustOK(t, h.r, Request{Model: "m", EstTokens: 60}, okFn)
	if s := statusOf(t, h.r, "a"); s.TPMUsed != 60 {
		t.Errorf("reserved TPMUsed = %d, want 60", s.TPMUsed)
	}
	// The estimate of the request about to be made counts against the cap.
	if e := mustErr(t, h.r, Request{Model: "m", EstTokens: 60}, okFn); e.Code != core.CodeNoDeployment {
		t.Fatalf("got %+v", e)
	}
	l.Done(30, nil) // actual usage replaces the estimate
	if s := statusOf(t, h.r, "a"); s.TPMUsed != 30 {
		t.Errorf("TPMUsed = %d, want 30", s.TPMUsed)
	}
	mustOK(t, h.r, Request{Model: "m", EstTokens: 60}, okFn).Done(70, nil) // 30+70 = 100
	if e := mustErr(t, h.r, Request{Model: "m", EstTokens: 1}, okFn); e.Code != core.CodeNoDeployment {
		t.Fatalf("got %+v", e)
	}
	h.clock.Advance(time.Minute)
	l2 := mustOK(t, h.r, Request{Model: "m", EstTokens: 60}, okFn)
	// A request finishing in a later minute books its actual tokens there.
	h.clock.Advance(time.Minute)
	l2.Done(40, nil)
	if s := statusOf(t, h.r, "a"); s.TPMUsed != 40 {
		t.Errorf("TPMUsed after cross-minute Done = %d, want 40", s.TPMUsed)
	}
}

func TestFailedAttemptRefundsTokens(t *testing.T) {
	cfg := baseCfg()
	cfg.NumRetries = 0
	h := newHarness(cfg, dep("a", "m", func(d *core.Deployment) { d.TPM = 100 }))
	rc := &recorder{fail: map[string]error{"a": upErr(500, core.CodeUpstreamError)}}
	mustErr(t, h.r, Request{Model: "m", EstTokens: 80}, rc.fn)
	s := statusOf(t, h.r, "a")
	if s.TPMUsed != 0 || s.RPMUsed != 1 || s.InFlight != 0 {
		t.Fatalf("after failed attempt: tpm=%d rpm=%d inflight=%d", s.TPMUsed, s.RPMUsed, s.InFlight)
	}
}

func TestMaxParallel(t *testing.T) {
	h := newHarness(baseCfg(), dep("a", "m", func(d *core.Deployment) { d.MaxParallel = 1 }))
	l := mustOK(t, h.r, Request{Model: "m"}, okFn)
	e := mustErr(t, h.r, Request{Model: "m"}, okFn)
	if e.Status != 503 || e.RetryAfter <= 0 {
		t.Fatalf("got %+v", e)
	}
	l.Done(0, nil)
	mustOK(t, h.r, Request{Model: "m"}, okFn).Done(0, nil)
}

func TestFilterExcludesEverything(t *testing.T) {
	h := newHarness(baseCfg(), dep("a", "m", func(d *core.Deployment) { d.Region = core.RegionGlobal }))
	rc := &recorder{}
	e := mustErr(t, h.r, Request{Model: "m", Filter: func(d *core.Deployment) bool { return d.Region != core.RegionGlobal }}, rc.fn)
	if e.Status != 503 || e.Code != core.CodeNoDeployment || !strings.Contains(e.Message, "策略") || e.RetryAfter != 0 {
		t.Fatalf("got %+v", e)
	}
	if rc.n() != 0 {
		t.Fatal("fn must not be called")
	}
	// In contrast, a cooled-down group reports cooldown and a retry hint.
	h.r.MarkHealth("a", false, errors.New("probe failed"))
	e = mustErr(t, h.r, Request{Model: "m"}, rc.fn)
	if e.Status != 503 || !strings.Contains(e.Message, "冷却") || e.RetryAfter != 30*time.Second {
		t.Fatalf("got %+v", e)
	}
}

// ---- retries & classification ----

func TestRetryOn5xxHitsDifferentDeployment(t *testing.T) {
	h := newHarness(baseCfg(), dep("a", "m"), dep("b", "m"), dep("c", "m"))
	for i := 0; i < 30; i++ {
		var calls []string
		l := mustOK(t, h.r, Request{Model: "m"}, func(_ context.Context, d *core.Deployment, _ string) error {
			calls = append(calls, d.ID)
			if len(calls) == 1 {
				return upErr(502, core.CodeUpstreamError)
			}
			return nil
		})
		l.Done(0, nil)
		if len(calls) != 2 || calls[0] == calls[1] || l.Attempts != 2 || l.Dep.ID != calls[1] {
			t.Fatalf("calls=%v attempts=%d", calls, l.Attempts)
		}
		h.clock.Advance(time.Minute) // keep the failure window from tripping cooldowns
	}
}

func TestRetriesExhaustedReturnsLastUpstreamError(t *testing.T) {
	h := newHarness(baseCfg(), dep("a", "m"), dep("b", "m"))
	bad := upErr(503, core.CodeUpstreamError)
	bad.Message = "the real cause"
	rc := &recorder{fail: map[string]error{"a": bad, "b": bad}}
	e := mustErr(t, h.r, Request{Model: "m"}, rc.fn)
	if e != bad {
		t.Fatalf("want the upstream error itself, got %+v", e)
	}
	if rc.n() != 3 { // NumRetries+1
		t.Fatalf("calls = %d, want 3", rc.n())
	}
	if h.events.count(EventAttemptFail) != 3 {
		t.Errorf("attempt_fail events = %d", h.events.count(EventAttemptFail))
	}
}

func TestNonRetryableErrors(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{"400", upErr(400, core.CodeInvalidRequest)},
		{"404-not-model", upErr(404, core.CodeNotFound)},
		{"413", upErr(413, core.CodeBodyTooLarge)},
		{"422", upErr(422, core.CodeInvalidRequest)},
		{"gateway-side", core.ErrBadRequest("bad")},
		{"plain-error", errors.New("boom")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := baseCfg()
			cfg.Fallbacks = map[string][]string{"m": {"fb"}}
			h := newHarness(cfg, dep("a", "m"), dep("b", "m"), dep("f", "fb"))
			rc := &recorder{fail: map[string]error{"a": c.err, "b": c.err}}
			e := mustErr(t, h.r, Request{Model: "m"}, rc.fn)
			if rc.n() != 1 {
				t.Fatalf("calls = %d, want 1", rc.n())
			}
			if want := core.AsError(c.err); e.Status != want.Status || e.Code != want.Code {
				t.Fatalf("got %+v", e)
			}
			for _, s := range h.r.Status() {
				if s.Failures != 0 || !s.Healthy || s.InFlight != 0 {
					t.Fatalf("no failure must be recorded: %+v", s)
				}
			}
		})
	}
}

func TestModelNotFoundFromUpstreamIsRetried(t *testing.T) {
	h := newHarness(baseCfg(),
		dep("a", "m", func(d *core.Deployment) { d.Order = 1 }),
		dep("b", "m", func(d *core.Deployment) { d.Order = 2 }))
	rc := &recorder{fail: map[string]error{"a": upErr(404, core.CodeModelNotFound)}}
	l := mustOK(t, h.r, Request{Model: "m"}, rc.fn)
	l.Done(0, nil)
	if l.Dep.ID != "b" || statusOf(t, h.r, "a").Failures != 1 {
		t.Fatalf("dep=%s failures=%d", l.Dep.ID, statusOf(t, h.r, "a").Failures)
	}
}

func TestRetryAfterHonouredOnSameDeployment(t *testing.T) {
	cfg := baseCfg()
	cfg.RetryBackoff = config.Duration(time.Hour) // would hang if the jittered backoff were used
	cfg.MaxRetryBackoff = config.Duration(time.Hour)
	h := newHarness(cfg, dep("a", "m"))
	n := 0
	l := mustOK(t, h.r, Request{Model: "m"}, func(context.Context, *core.Deployment, string) error {
		if n++; n == 1 {
			e := upErr(429, core.CodeRateLimited)
			e.RetryAfter = 3 * time.Millisecond
			return e
		}
		return nil
	})
	l.Done(0, nil)
	if l.Attempts != 2 {
		t.Fatalf("attempts = %d", l.Attempts)
	}
}

func TestBackoffBounds(t *testing.T) {
	r := New(config.Router{}, nil, Options{Rand: rand.New(rand.NewPCG(3, 4))})
	cfg := &settings{backoff: 100 * time.Millisecond, maxBackoff: time.Second}
	for n, ceil := range []time.Duration{100 * time.Millisecond, 200 * time.Millisecond, 400 * time.Millisecond, 800 * time.Millisecond, time.Second, time.Second} {
		var max time.Duration
		for i := 0; i < 2000; i++ {
			d := r.backoffFor(cfg, n, nil, false)
			if d < 0 || d > ceil {
				t.Fatalf("n=%d: backoff %v outside [0,%v]", n, d, ceil)
			}
			if d > max {
				max = d
			}
		}
		if max < ceil*8/10 {
			t.Errorf("n=%d: max sampled %v suspiciously far below ceiling %v", n, max, ceil)
		}
	}
	ra := &core.Error{RetryAfter: 300 * time.Millisecond}
	if d := r.backoffFor(cfg, 0, ra, true); d != 300*time.Millisecond {
		t.Errorf("RetryAfter below the cap on the same deployment must be used, got %v", d)
	}
	if d := r.backoffFor(cfg, 0, ra, false); d > 100*time.Millisecond {
		t.Errorf("RetryAfter must be ignored for a different deployment, got %v", d)
	}
	ra.RetryAfter = time.Minute
	if d := r.backoffFor(cfg, 0, ra, true); d > 100*time.Millisecond {
		t.Errorf("RetryAfter above the cap must be ignored, got %v", d)
	}
}

func TestClientCancelMidBackoff(t *testing.T) {
	cfg := baseCfg()
	cfg.MaxRetryBackoff = config.Duration(30 * time.Second)
	h := newHarness(cfg, dep("a", "m"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rc := &recorder{}
	bad := upErr(503, core.CodeUpstreamError)
	bad.RetryAfter = 20 * time.Second
	rc.fail = map[string]error{"a": bad}
	time.AfterFunc(5*time.Millisecond, cancel)
	start := time.Now()
	_, err := h.r.Execute(ctx, Request{Model: "m"}, rc.fn)
	if time.Since(start) > 5*time.Second {
		t.Fatal("Execute did not abort the backoff promptly")
	}
	e := core.AsError(err)
	if e.Status != StatusClientClosed || e.Upstream || e.Code != CodeClientClosed || !errors.Is(err, context.Canceled) {
		t.Fatalf("got %+v", e)
	}
	if rc.n() != 1 {
		t.Fatalf("calls = %d", rc.n())
	}
	if s := statusOf(t, h.r, "a"); s.InFlight != 0 || s.RPMUsed != 1 {
		t.Fatalf("slot must be released while sleeping: %+v", s)
	}
}

func TestClientCancelDuringAttemptNotCounted(t *testing.T) {
	h := newHarness(baseCfg(), dep("a", "m"), dep("b", "m"))
	ctx, cancel := context.WithCancel(context.Background())
	calls := 0
	_, err := h.r.Execute(ctx, Request{Model: "m"}, func(context.Context, *core.Deployment, string) error {
		calls++
		cancel()
		e := upErr(502, core.CodeUpstreamError) // transport error caused by the cancellation
		e.Cause = context.Canceled
		return e
	})
	if e := core.AsError(err); e.Status != StatusClientClosed || e.Upstream {
		t.Fatalf("got %+v", e)
	}
	if calls != 1 {
		t.Fatalf("calls = %d", calls)
	}
	for _, s := range h.r.Status() {
		if s.Failures != 0 || s.InFlight != 0 {
			t.Fatalf("cancellation must not count as failure: %+v", s)
		}
	}
	// An already-cancelled context never reaches fn.
	if _, err := h.r.Execute(ctx, Request{Model: "m"}, func(context.Context, *core.Deployment, string) error {
		t.Fatal("fn called with a dead context")
		return nil
	}); core.AsError(err).Status != StatusClientClosed {
		t.Fatalf("got %v", err)
	}
	// A 499 returned by fn is passed through.
	own := core.NewError(StatusClientClosed, "x", "client gone")
	if _, err := h.r.Execute(context.Background(), Request{Model: "m"}, func(context.Context, *core.Deployment, string) error { return own }); err != own {
		t.Fatalf("got %v", err)
	}
}

// ---- fallbacks ----

func TestContextWindowFallback(t *testing.T) {
	cfg := baseCfg()
	cfg.ContextWindowFallbacks = map[string][]string{"small": {"big"}}
	cfg.Fallbacks = map[string][]string{"small": {"generic"}, "lonely": {"generic"}}
	h := newHarness(cfg, dep("s1", "small"), dep("s2", "small"), dep("b", "big"), dep("g", "generic"), dep("l", "lonely"))
	cw := upErr(400, core.CodeContextWindow)
	rc := &recorder{fail: map[string]error{"s1": cw, "s2": cw, "l": cw}}
	l := mustOK(t, h.r, Request{Model: "small"}, rc.fn)
	l.Done(0, nil)
	if l.Dep.ID != "b" || l.Group != "big" || l.FallbackFrom != "small" || l.Attempts != 2 || rc.n() != 2 {
		t.Fatalf("lease=%+v calls=%v", l, rc.calls)
	}
	if h.events.count(EventFallback) != 1 {
		t.Errorf("fallback events = %d", h.events.count(EventFallback))
	}
	// Not configured: return the error; generic fallbacks do not apply.
	rc.calls = nil
	e := mustErr(t, h.r, Request{Model: "lonely"}, rc.fn)
	if e != cw || rc.n() != 1 {
		t.Fatalf("err=%+v calls=%v", e, rc.calls)
	}
	// DisableFallbacks also disables the specialised lists.
	rc.calls = nil
	if e := mustErr(t, h.r, Request{Model: "small", DisableFallbacks: true}, rc.fn); e != cw || rc.n() != 1 {
		t.Fatalf("err=%+v calls=%v", e, rc.calls)
	}
	for _, s := range h.r.Status() {
		if s.Failures != 0 {
			t.Fatalf("context-window errors are not deployment failures: %+v", s)
		}
	}
}

func TestContentPolicyFallback(t *testing.T) {
	cfg := baseCfg()
	cfg.ContentPolicyFallbacks = map[string][]string{"strict": {"lenient"}}
	h := newHarness(cfg, dep("s1", "strict"), dep("s2", "strict"), dep("x", "lenient"), dep("o", "other"))
	cp := upErr(400, core.CodeContentPolicy)
	rc := &recorder{fail: map[string]error{"s1": cp, "s2": cp, "o": cp}}
	l := mustOK(t, h.r, Request{Model: "strict"}, rc.fn)
	l.Done(0, nil)
	if l.Dep.ID != "x" || l.FallbackFrom != "strict" || rc.n() != 2 {
		t.Fatalf("lease=%+v calls=%v", l, rc.calls)
	}
	rc.calls = nil
	if e := mustErr(t, h.r, Request{Model: "other"}, rc.fn); e != cp || rc.n() != 1 {
		t.Fatalf("err=%+v calls=%v", e, rc.calls)
	}
}

func TestGenericFallbacks(t *testing.T) {
	cfg := baseCfg()
	cfg.NumRetries = 1
	cfg.Fallbacks = map[string][]string{"main": {"main", "ghost", "fb1", "fb2"}}
	cfg.DefaultFallbacks = []string{"dflt"}
	cfg.ModelAliases = map[string]string{"fb-alias": "fb2"}
	down := upErr(500, core.CodeUpstreamError)
	newH := func() (*harness, *recorder) {
		h := newHarness(cfg, dep("m", "main"), dep("f1", "fb1"), dep("f2", "fb2"), dep("d", "dflt"), dep("o", "other"), dep("w", "wild/*", func(d *core.Deployment) { d.UpstreamModel = "*" }))
		return h, &recorder{fail: map[string]error{"m": down, "f1": down, "o": down}}
	}

	t.Run("configured chain skips tried and unknown groups", func(t *testing.T) {
		h, rc := newH()
		l := mustOK(t, h.r, Request{Model: "main"}, rc.fn)
		l.Done(0, nil)
		// main x2 (retries), fb1 x2 (own retry loop), fb2 ok
		if l.Dep.ID != "f2" || l.Group != "fb2" || l.FallbackFrom != "main" || l.Attempts != 5 ||
			strings.Join(rc.calls, ",") != "m,m,f1,f1,f2" {
			t.Fatalf("lease=%+v calls=%v", l, rc.calls)
		}
		if h.events.count(EventFallback) != 2 {
			t.Errorf("fallback events = %d", h.events.count(EventFallback))
		}
	})
	t.Run("default fallbacks when none configured for the group", func(t *testing.T) {
		h, rc := newH()
		l := mustOK(t, h.r, Request{Model: "other"}, rc.fn)
		l.Done(0, nil)
		if l.Dep.ID != "d" || l.FallbackFrom != "other" {
			t.Fatalf("lease=%+v calls=%v", l, rc.calls)
		}
	})
	t.Run("per-request fallbacks take precedence and go through Resolve", func(t *testing.T) {
		h, rc := newH()
		l := mustOK(t, h.r, Request{Model: "main", Fallbacks: []string{"fb-alias"}}, rc.fn)
		l.Done(0, nil)
		if l.Dep.ID != "f2" || strings.Join(rc.calls, ",") != "m,m,f2" {
			t.Fatalf("lease=%+v calls=%v", l, rc.calls)
		}
		var up string
		l = mustOK(t, h.r, Request{Model: "main", Fallbacks: []string{"wild/qwen-turbo"}}, func(ctx context.Context, d *core.Deployment, m string) error {
			up = m
			return rc.fn(ctx, d, m)
		})
		l.Done(0, nil)
		if l.Dep.ID != "w" || up != "qwen-turbo" || l.Group != "wild/*" {
			t.Fatalf("lease=%+v upstream=%q", l, up)
		}
	})
	t.Run("DisableFallbacks", func(t *testing.T) {
		h, rc := newH()
		e := mustErr(t, h.r, Request{Model: "main", DisableFallbacks: true, Fallbacks: []string{"fb2"}}, rc.fn)
		if e != down || strings.Join(rc.calls, ",") != "m,m" {
			t.Fatalf("err=%+v calls=%v", e, rc.calls)
		}
	})
	t.Run("no recursion into fallbacks of fallbacks; last upstream error wins", func(t *testing.T) {
		c2 := cfg
		c2.Fallbacks = map[string][]string{"main": {"fb1"}, "fb1": {"fb2"}}
		c2.DefaultFallbacks = nil
		h := newHarness(c2, dep("m", "main"), dep("f1", "fb1"), dep("f2", "fb2"))
		last := upErr(502, core.CodeUpstreamError)
		rc := &recorder{fail: map[string]error{"m": down, "f1": last}}
		e := mustErr(t, h.r, Request{Model: "main"}, rc.fn)
		if e != last || strings.Join(rc.calls, ",") != "m,m,f1,f1" {
			t.Fatalf("err=%+v calls=%v", e, rc.calls)
		}
	})
	t.Run("fallback when the primary has no available deployment", func(t *testing.T) {
		h, rc := newH()
		h.r.MarkHealth("m", false, nil)
		l := mustOK(t, h.r, Request{Model: "main"}, rc.fn)
		l.Done(0, nil)
		if l.Dep.ID != "f2" || strings.Join(rc.calls, ",") != "f1,f1,f2" {
			t.Fatalf("lease=%+v calls=%v", l, rc.calls)
		}
	})
	t.Run("unavailable fallback keeps the real upstream error", func(t *testing.T) {
		c2 := cfg
		c2.Fallbacks = map[string][]string{"main": {"fb2"}}
		h := newHarness(c2, dep("m", "main"), dep("f2", "fb2"))
		h.r.MarkHealth("f2", false, nil)
		rc := &recorder{fail: map[string]error{"m": down}}
		if e := mustErr(t, h.r, Request{Model: "main"}, rc.fn); e != down {
			t.Fatalf("err=%+v", e)
		}
	})
}

// ---- cooldowns ----

func TestCooldownAfterAllowedFails(t *testing.T) {
	cfg := baseCfg()
	cfg.NumRetries = 0
	cfg.AllowedFails = 2
	h := newHarness(cfg,
		dep("a", "m", func(d *core.Deployment) { d.Order = 1 }),
		dep("b", "m", func(d *core.Deployment) { d.Order = 2 }))
	rc := &recorder{fail: map[string]error{"a": upErr(500, core.CodeUpstreamError)}}
	for i := 0; i < 2; i++ {
		mustErr(t, h.r, Request{Model: "m"}, rc.fn)
		if !statusOf(t, h.r, "a").Healthy {
			t.Fatalf("cooled down after only %d failures", i+1)
		}
	}
	mustErr(t, h.r, Request{Model: "m"}, rc.fn) // third failure exceeds AllowedFails=2
	s := statusOf(t, h.r, "a")
	if s.Healthy || !s.CooldownUntil.Equal(h.clock.Now().Add(30*time.Second)) || s.Failures != 3 || s.LastError == "" || s.LastErrorAt.IsZero() {
		t.Fatalf("status = %+v", s)
	}
	if h.events.count(EventCooldownStart) != 1 {
		t.Errorf("cooldown_start events = %d", h.events.count(EventCooldownStart))
	}
	if keys := strings.Join(h.alerts.keys(), ","); keys != "cooldown:a" {
		t.Errorf("alerts = %s", keys)
	}
	// While cooling, traffic goes to the next tier.
	l := mustOK(t, h.r, Request{Model: "m"}, rc.fn)
	l.Done(0, nil)
	if l.Dep.ID != "b" {
		t.Fatalf("picked %s during cooldown", l.Dep.ID)
	}
	// Expiry restores the deployment.
	h.clock.Advance(31 * time.Second)
	rc.fail = nil
	l = mustOK(t, h.r, Request{Model: "m"}, rc.fn)
	l.Done(0, nil)
	if l.Dep.ID != "a" || !statusOf(t, h.r, "a").Healthy {
		t.Fatalf("picked %s after expiry", l.Dep.ID)
	}
	if h.events.count(EventCooldownEnd) != 1 {
		t.Errorf("cooldown_end events = %d", h.events.count(EventCooldownEnd))
	}
}

func TestFailureWindowResetsEachMinute(t *testing.T) {
	cfg := baseCfg()
	cfg.NumRetries = 0
	cfg.AllowedFails = 2
	h := newHarness(cfg, dep("a", "m", func(d *core.Deployment) { d.Order = 1 }), dep("b", "m", func(d *core.Deployment) { d.Order = 2 }))
	rc := &recorder{fail: map[string]error{"a": upErr(500, core.CodeUpstreamError)}}
	for i := 0; i < 6; i++ { // two failures per minute never exceed AllowedFails
		mustErr(t, h.r, Request{Model: "m"}, rc.fn)
		if i%2 == 1 {
			h.clock.Advance(time.Minute)
		}
	}
	if s := statusOf(t, h.r, "a"); !s.Healthy || s.Failures != 6 {
		t.Fatalf("status = %+v", s)
	}
}

func TestImmediateCooldownOnAuthError(t *testing.T) {
	for _, status := range []int{401, 403} {
		h := newHarness(baseCfg(),
			dep("a", "m", func(d *core.Deployment) { d.Order = 1 }),
			dep("b", "m", func(d *core.Deployment) { d.Order = 2 }))
		rc := &recorder{fail: map[string]error{"a": upErr(status, core.CodeInvalidAPIKey)}}
		l := mustOK(t, h.r, Request{Model: "m"}, rc.fn)
		l.Done(0, nil)
		if l.Dep.ID != "b" || l.Attempts != 2 {
			t.Fatalf("%d: lease=%+v", status, l)
		}
		if s := statusOf(t, h.r, "a"); s.Healthy || s.Failures != 1 {
			t.Fatalf("%d: status=%+v", status, s)
		}
	}
}

func TestImmediateCooldownOn429(t *testing.T) {
	cases := []struct {
		retryAfter, want time.Duration
	}{
		{0, 30 * time.Second},              // CooldownTime
		{2 * time.Minute, 2 * time.Minute}, // max(CooldownTime, RetryAfter)
		{time.Hour, 5 * time.Minute},       // capped
	}
	for _, c := range cases {
		h := newHarness(baseCfg(),
			dep("a", "m", func(d *core.Deployment) { d.Order = 1 }),
			dep("b", "m", func(d *core.Deployment) { d.Order = 2 }))
		rl := upErr(429, core.CodeRateLimited)
		rl.RetryAfter = c.retryAfter
		rc := &recorder{fail: map[string]error{"a": rl}}
		l := mustOK(t, h.r, Request{Model: "m"}, rc.fn)
		l.Done(0, nil)
		if l.Dep.ID != "b" {
			t.Fatalf("lease=%+v", l)
		}
		s := statusOf(t, h.r, "a")
		if s.Healthy || !s.CooldownUntil.Equal(h.clock.Now().Add(c.want)) {
			t.Fatalf("RetryAfter=%v: cooldown until %v, want now+%v", c.retryAfter, s.CooldownUntil, c.want)
		}
	}
}

func TestAllDeploymentsDown(t *testing.T) {
	h := newHarness(baseCfg(), dep("a", "m"), dep("b", "m"))
	rl := upErr(429, core.CodeRateLimited)
	rc := &recorder{fail: map[string]error{"a": rl, "b": rl}}
	e := mustErr(t, h.r, Request{Model: "m"}, rc.fn)
	if e != rl || rc.n() != 2 { // both cooled down; the third attempt has no candidate
		t.Fatalf("err=%+v calls=%v", e, rc.calls)
	}
	keys := h.alerts.keys()
	if len(keys) != 3 || keys[2] != "group_down:m" {
		t.Fatalf("alerts = %v", keys)
	}
	// Next request: nothing available, 503 with the earliest expiry as RetryAfter.
	h.clock.Advance(10 * time.Second)
	e = mustErr(t, h.r, Request{Model: "m"}, rc.fn)
	if e.Status != 503 || e.Code != core.CodeNoDeployment || e.RetryAfter != 20*time.Second || rc.n() != 2 {
		t.Fatalf("err=%+v calls=%d", e, rc.n())
	}
}

func TestSingleDeploymentRule(t *testing.T) {
	cfg := baseCfg()
	cfg.AllowedFails = 0
	h := newHarness(cfg, dep("only", "m"))
	rc := &recorder{fail: map[string]error{"only": upErr(500, core.CodeUpstreamError)}}
	for i := 0; i < 5; i++ {
		mustErr(t, h.r, Request{Model: "m"}, rc.fn)
	}
	if rc.n() != 15 { // every request still gets its NumRetries+1 attempts
		t.Fatalf("calls = %d, want 15", rc.n())
	}
	rc.fail["only"] = upErr(429, core.CodeRateLimited)
	mustErr(t, h.r, Request{Model: "m"}, rc.fn)
	if s := statusOf(t, h.r, "only"); !s.Healthy || s.Failures != 18 {
		t.Fatalf("a single deployment must not be cooled down for 5xx/429: %+v", s)
	}
	if len(h.alerts.keys()) != 0 {
		t.Fatalf("alerts = %v", h.alerts.keys())
	}
	// A broken credential does cool it down: retrying cannot help.
	rc.fail["only"] = upErr(401, core.CodeInvalidAPIKey)
	before := rc.n()
	e := mustErr(t, h.r, Request{Model: "m"}, rc.fn)
	if e.Status != 401 || rc.n() != before+1 {
		t.Fatalf("err=%+v calls=%d", e, rc.n()-before)
	}
	if s := statusOf(t, h.r, "only"); s.Healthy {
		t.Fatalf("status=%+v", s)
	}
	e = mustErr(t, h.r, Request{Model: "m"}, rc.fn)
	if e.Status != 503 || e.RetryAfter != 30*time.Second {
		t.Fatalf("err=%+v", e)
	}
}

func TestMarkHealth(t *testing.T) {
	h := newHarness(baseCfg(), dep("a", "m"))
	h.r.MarkHealth("missing", false, nil) // unknown IDs are ignored
	h.r.MarkHealth("a", false, errors.New("probe: connection refused"))
	s := statusOf(t, h.r, "a")
	if s.Healthy || s.LastError == "" || !s.CooldownUntil.Equal(h.clock.Now().Add(30*time.Second)) {
		t.Fatalf("status=%+v", s)
	}
	if e := mustErr(t, h.r, Request{Model: "m"}, okFn); e.Status != 503 {
		t.Fatalf("err=%+v", e)
	}
	h.r.MarkHealth("a", false, nil) // repeated marks do not re-alert
	if n := h.events.count(EventCooldownStart); n != 1 {
		t.Errorf("cooldown_start events = %d", n)
	}
	h.r.MarkHealth("a", true, nil)
	if !statusOf(t, h.r, "a").Healthy || h.events.count(EventCooldownEnd) != 1 {
		t.Fatal("MarkHealth(true) must clear the cooldown")
	}
	mustOK(t, h.r, Request{Model: "m"}, okFn).Done(0, nil)
}

// ---- lease ----

func TestLeaseDone(t *testing.T) {
	cfg := baseCfg()
	cfg.AllowedFails = 0
	h := newHarness(cfg, dep("a", "m"), dep("b", "m", func(d *core.Deployment) { d.Order = 9 }), dep("c", "m", func(d *core.Deployment) { d.Order = 9 }))
	onlyA := Request{Model: "m", EstTokens: 10, Filter: func(d *core.Deployment) bool { return d.ID == "a" }}

	l := mustOK(t, h.r, onlyA, okFn)
	if s := statusOf(t, h.r, "a"); s.InFlight != 1 || s.Successes != 1 {
		t.Fatalf("status=%+v", s)
	}
	l.Done(100, nil)
	l.Done(100, nil) // idempotent
	l.Done(100, upErr(500, core.CodeUpstreamError))
	if s := statusOf(t, h.r, "a"); s.InFlight != 0 || s.TPMUsed != 100 || s.Failures != 0 || !s.Healthy {
		t.Fatalf("status=%+v", s)
	}

	// Client going away mid-stream and gateway-side errors are not deployment failures.
	mustOK(t, h.r, onlyA, okFn).Done(0, context.Canceled)
	mustOK(t, h.r, onlyA, okFn).Done(0, core.NewError(StatusClientClosed, CodeClientClosed, "gone"))
	mustOK(t, h.r, onlyA, okFn).Done(0, core.ErrInternal("write failed", nil))
	if s := statusOf(t, h.r, "a"); s.Failures != 0 || s.InFlight != 0 || s.TPMUsed != 130 { // estimates kept when totalTokens is 0
		t.Fatalf("status=%+v", s)
	}

	// Mid-stream upstream failure is counted and can trip the breaker.
	l = mustOK(t, h.r, onlyA, okFn)
	l.Done(0, upErr(502, core.CodeUpstreamError))
	s := statusOf(t, h.r, "a")
	if s.Failures != 1 || s.InFlight != 0 || s.Healthy || s.LastError == "" {
		t.Fatalf("status=%+v", s)
	}

	var nilLease *Lease
	nilLease.Done(1, nil)
	(&Lease{}).Done(1, nil)
}

// ---- update & status ----

func TestUpdatePreservesStateByID(t *testing.T) {
	h := newHarness(baseCfg(), dep("a", "m"), dep("b", "m"), dep("gone", "old"))
	onlyA := Request{Model: "m", EstTokens: 5, Filter: func(d *core.Deployment) bool { return d.ID == "a" }}
	mustOK(t, h.r, onlyA, func(context.Context, *core.Deployment, string) error {
		h.clock.Advance(50 * time.Millisecond)
		return nil
	}).Done(42, nil)
	inflight := mustOK(t, h.r, onlyA, okFn)
	h.r.MarkHealth("b", false, errors.New("down"))
	before := statusOf(t, h.r, "a")

	cfg := baseCfg()
	cfg.Strategy = "least-busy"
	h.r.Update(cfg, []*core.Deployment{
		dep("a", "m", func(d *core.Deployment) { d.UpstreamModel = "changed" }), // new object, same ID
		dep("b", "m"),
		dep("n", "new"),
	})
	after := statusOf(t, h.r, "a")
	if after.UpstreamModel != "changed" {
		t.Fatalf("deployment definition not replaced: %+v", after)
	}
	after.UpstreamModel = before.UpstreamModel
	if after != before {
		t.Fatalf("state not preserved:\n before %+v\n after  %+v", before, after)
	}
	if after.InFlight != 1 || after.Successes != 2 || after.TPMUsed != 47 || after.AvgLatencyMs == 0 {
		t.Fatalf("unexpected preserved state: %+v", after)
	}
	if statusOf(t, h.r, "b").Healthy {
		t.Fatal("cooldown lost across Update")
	}
	if _, ok := h.r.Resolve("old"); ok {
		t.Fatal("removed group still resolves")
	}
	if _, ok := h.r.Resolve("new"); !ok {
		t.Fatal("new group does not resolve")
	}
	if len(h.r.Status()) != 3 {
		t.Fatalf("status rows = %d", len(h.r.Status()))
	}
	// A lease taken before the swap still releases the shared state.
	inflight.Done(0, nil)
	if s := statusOf(t, h.r, "a"); s.InFlight != 0 {
		t.Fatalf("InFlight = %d", s.InFlight)
	}
}

func TestStatusSnapshot(t *testing.T) {
	h := newHarness(baseCfg(),
		dep("z", "beta", func(d *core.Deployment) { d.Provider = "dashscope"; d.Region = core.RegionPrivate }),
		dep("b", "alpha"), dep("a", "alpha"))
	l := mustOK(t, h.r, Request{Model: "beta", EstTokens: 7}, func(context.Context, *core.Deployment, string) error {
		h.clock.Advance(20 * time.Millisecond)
		return nil
	})
	st := h.r.Status()
	if len(st) != 3 || st[0].ID != "a" || st[1].ID != "b" || st[2].ID != "z" {
		t.Fatalf("order: %+v", st)
	}
	z := st[2]
	want := DeploymentStatus{
		ID: "z", Group: "beta", Provider: "dashscope", UpstreamModel: "up-z", Region: core.RegionPrivate, Mode: core.ModeChat,
		Healthy: true, InFlight: 1, Successes: 1, AvgLatencyMs: 20, RPMUsed: 1, TPMUsed: 7,
	}
	if z != want {
		t.Fatalf("status:\n got  %+v\n want %+v", z, want)
	}
	l.Done(0, nil)
}

func TestConfigSanitizing(t *testing.T) {
	// A zero config must still behave: no retries, default cooldown, simple-shuffle.
	r := New(config.Router{NumRetries: -3}, []*core.Deployment{dep("a", "m")}, Options{})
	calls := 0
	_, err := r.Execute(context.Background(), Request{Model: "m", EstTokens: -5}, func(context.Context, *core.Deployment, string) error {
		calls++
		return upErr(500, core.CodeUpstreamError)
	})
	if err == nil || calls != 1 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
	r.MarkHealth("a", false, nil)
	if s := r.Status()[0]; s.Healthy || time.Until(s.CooldownUntil) < 25*time.Second {
		t.Fatalf("status=%+v", s)
	}
}

// ---- concurrency ----

func TestMaxParallelStrictUnderContention(t *testing.T) {
	r := New(baseCfg(), []*core.Deployment{dep("a", "m", func(d *core.Deployment) { d.MaxParallel = 4 })}, Options{})
	var cur, peak, served atomic.Int64
	var wg sync.WaitGroup
	for g := 0; g < 32; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				l, err := r.Execute(context.Background(), Request{Model: "m"}, func(context.Context, *core.Deployment, string) error {
					n := cur.Add(1)
					for {
						p := peak.Load()
						if n <= p || peak.CompareAndSwap(p, n) {
							break
						}
					}
					return nil
				})
				if err != nil {
					continue
				}
				served.Add(1)
				cur.Add(-1)
				l.Done(0, nil)
			}
		}()
	}
	wg.Wait()
	if peak.Load() > 4 {
		t.Fatalf("MaxParallel exceeded: peak %d", peak.Load())
	}
	if served.Load() == 0 || r.Status()[0].InFlight != 0 {
		t.Fatalf("served=%d status=%+v", served.Load(), r.Status()[0])
	}
}

func TestHammerExecuteWithConcurrentUpdate(t *testing.T) {
	cfg := baseCfg()
	cfg.RetryBackoff = config.Duration(time.Microsecond)
	cfg.MaxRetryBackoff = config.Duration(10 * time.Microsecond)
	cfg.Fallbacks = map[string][]string{"m": {"fb"}}
	cfg.CooldownTime = config.Duration(time.Millisecond)
	stable := func() []*core.Deployment {
		return []*core.Deployment{dep("d0", "m"), dep("d1", "m"), dep("d2", "m"), dep("d3", "m", func(d *core.Deployment) { d.MaxParallel = 8 }), dep("f0", "fb")}
	}
	r := New(cfg, stable(), Options{OnEvent: func(Event) {}})

	const goroutines, perG = 64, 2000
	stop := make(chan struct{})
	var updates atomic.Int64
	var uwg sync.WaitGroup
	uwg.Add(1)
	go func() {
		defer uwg.Done()
		strategies := []string{"simple-shuffle", "least-busy", "latency-based-routing", "usage-based-routing", "cost-based-routing"}
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			c := cfg
			c.Strategy = strategies[i%len(strategies)]
			deps := stable()
			if i%2 == 0 { // extra deployments come and go
				deps = append(deps, dep("x0", "m"), dep("x1", "extra"))
			}
			r.Update(c, deps)
			updates.Add(1)
			time.Sleep(50 * time.Microsecond)
		}
	}()

	var ok, failed, seq atomic.Int64
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perG; i++ {
				l, err := r.Execute(context.Background(), Request{Model: "m", EstTokens: 3}, func(_ context.Context, d *core.Deployment, _ string) error {
					switch n := seq.Add(1); {
					case n%17 == 0:
						return upErr(500, core.CodeUpstreamError)
					case n%101 == 0:
						return upErr(429, core.CodeRateLimited)
					}
					return nil
				})
				if err != nil {
					if _, isCore := err.(*core.Error); !isCore {
						t.Errorf("non-core error: %T", err)
					}
					failed.Add(1)
					continue
				}
				ok.Add(1)
				var derr error
				if i%53 == 0 {
					derr = upErr(502, core.CodeUpstreamError)
				}
				l.Done(5, derr)
				l.Done(5, derr)
			}
		}()
	}
	wg.Wait()
	close(stop)
	uwg.Wait()
	r.Update(cfg, stable())

	if ok.Load()+failed.Load() != goroutines*perG {
		t.Fatalf("lost requests: ok=%d failed=%d", ok.Load(), failed.Load())
	}
	if ok.Load() < goroutines*perG*9/10 {
		t.Errorf("too many failures: ok=%d failed=%d", ok.Load(), failed.Load())
	}
	var successes int64
	for _, s := range r.Status() {
		if s.InFlight != 0 {
			t.Errorf("%s: leaked in-flight slots: %d", s.ID, s.InFlight)
		}
		successes += s.Successes
	}
	if successes == 0 || updates.Load() == 0 {
		t.Fatalf("successes=%d updates=%d", successes, updates.Load())
	}
	t.Logf("ok=%d failed=%d updates=%d", ok.Load(), failed.Load(), updates.Load())
}
