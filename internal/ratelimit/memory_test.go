package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"stllm/internal/core"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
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

func newFakeMemory(t testing.TB) (*memory, *fakeClock) {
	clk := &fakeClock{t: time.Date(2026, 12, 9, 10, 0, 17, 123e6, time.UTC)}
	m := newMemory(Window, time.Hour, AlgorithmSliding)
	m.now = clk.Now
	t.Cleanup(func() { _ = m.Close() })
	return m, clk
}

func TestMemorySuite(t *testing.T) {
	runSuite(t, func(t *testing.T) *harness {
		m, clk := newFakeMemory(t)
		return &harness{lim: m, window: Window, exact: true, now: clk.Now, advance: clk.Advance}
	})
}

func newFakeMemoryFixed(t testing.TB) (*memory, *fakeClock) {
	clk := &fakeClock{t: time.Date(2026, 12, 9, 10, 0, 17, 123e6, time.UTC)}
	m := newMemory(Window, time.Hour, AlgorithmFixed)
	m.now = clk.Now
	t.Cleanup(func() { _ = m.Close() })
	return m, clk
}

func TestMemorySuiteFixed(t *testing.T) {
	runSuite(t, func(t *testing.T) *harness {
		m, clk := newFakeMemoryFixed(t)
		return &harness{lim: m, window: Window, exact: true, fixed: true, now: clk.Now, advance: clk.Advance}
	})
}

// A fixed-window scope is swept once its window lapsed (and nothing is in flight), and a correction that
// arrives for a swept scope is harmless.
func TestMemoryJanitorFixed(t *testing.T) {
	m, clk := newFakeMemoryFixed(t)
	lim := []Limit{{Scope: "key:fx", RPM: 2, TPM: 100}}
	tk := mustAcquire(t, m, lim, 10)
	held := mustAcquire(t, m, []Limit{{Scope: "team:busy", MaxParallel: 1}}, 0)
	clk.Advance(Window - time.Millisecond)
	if n := m.sweep(); n != 0 {
		t.Fatalf("swept %d scopes whose window is still open", n)
	}
	clk.Advance(time.Millisecond)
	if n := m.sweep(); n != 1 { // key:fx lapsed; team:busy still holds a slot
		t.Fatalf("swept %d scopes, want 1", n)
	}
	fresh := mustAcquire(t, m, lim, 10)
	tk.Release(1 << 40) // adjusts the orphaned entry only
	if got := fresh.Info(); got.RemainingTokens != 90 || got.RemainingRequests != 1 || got.Reset != Window {
		t.Fatalf("info after sweep = %+v", got)
	}
	held.Release(0)
	clk.Advance(Window)
	if n := m.sweep(); n != 2 || m.scopes() != 0 {
		t.Fatalf("swept %d, %d scopes left", n, m.scopes())
	}
}

func TestMemoryAllocsFixed(t *testing.T) {
	m, _ := newFakeMemoryFixed(t)
	limits := []Limit{
		{Scope: "key:0123456789abcdef", RPM: 1 << 40, TPM: 1 << 50, MaxParallel: 1 << 30},
		{Scope: "team:alpha", RPM: 1 << 40, TPM: 1 << 50},
		{Scope: "global", RPM: 1 << 40},
	}
	mustAcquire(t, m, limits, 1).Release(1)
	if allocs := testing.AllocsPerRun(1000, func() {
		tk, err := m.Acquire(bg, limits, 100)
		if err != nil {
			t.Fatal(err)
		}
		tk.Release(90)
	}); allocs > 1 {
		t.Fatalf("Acquire+Release allocates %.1f objects, want <= 1 (the ticket)", allocs)
	}
}

func TestParseAlgorithm(t *testing.T) {
	for in, want := range map[string]Algorithm{"": AlgorithmSliding, "sliding": AlgorithmSliding, "fixed": AlgorithmFixed} {
		if got, err := ParseAlgorithm(in); err != nil || got != want {
			t.Errorf("ParseAlgorithm(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"Fixed", "fixed ", "token-bucket", "leaky", "0"} {
		if _, err := ParseAlgorithm(in); err == nil {
			t.Errorf("ParseAlgorithm(%q) must fail", in)
		}
	}
}

func TestFixedLapsed(t *testing.T) {
	const w = 60000
	for _, c := range []struct {
		start, now int64
		want       bool
	}{
		{1000, 1000, false}, {1000, 1000 + w - 1, false}, {1000, 1000 + w, true}, {1000, 1000 + 5*w, true},
		// The clock stepped back: the window is kept (it only gets longer) unless its start is absurd.
		{1000 + w - 1, 1000, false}, {1000 + w, 1000, true},
	} {
		if got := fixedLapsed(c.start, c.now, w); got != c.want {
			t.Errorf("fixedLapsed(%d, %d) = %v", c.start, c.now, got)
		}
	}
}

func TestMemoryJanitor(t *testing.T) {
	m, clk := newFakeMemory(t)
	const n = 100_000
	for i := 0; i < n; i++ {
		mustAcquire(t, m, []Limit{{Scope: "key:" + strconv.Itoa(i), RPM: 10, TPM: 100}}, 1).Release(1)
	}
	held := mustAcquire(t, m, []Limit{{Scope: "team:busy", MaxParallel: 1}}, 0)
	if got := m.scopes(); got != n+1 {
		t.Fatalf("scopes = %d", got)
	}
	// Each of the 100k scopes kept its own counters.
	mustAcquire(t, m, []Limit{{Scope: "key:4242", RPM: 2}}, 0)
	mustReject(t, m, []Limit{{Scope: "key:4242", RPM: 2}}, 0, "RPM")

	if removed := m.sweep(); removed != 0 {
		t.Fatalf("sweep removed %d live scopes", removed)
	}
	clk.Advance(Window) // counters still weigh in as the previous window
	if removed := m.sweep(); removed != 0 {
		t.Fatalf("sweep removed %d scopes that still matter", removed)
	}
	mustAcquire(t, m, []Limit{{Scope: "key:fresh", RPM: 1}}, 0)
	clk.Advance(Window)
	if removed := m.sweep(); removed != n {
		t.Fatalf("sweep removed %d scopes, want %d", removed, n)
	}
	// Survivors: the scope with a request in flight and the one used a window ago.
	if got := m.scopes(); got != 2 {
		t.Fatalf("scopes after sweep = %d, want 2", got)
	}
	mustReject(t, m, []Limit{{Scope: "team:busy", MaxParallel: 1}}, 0, "并发")
	held.Release(0)
	clk.Advance(3 * Window)
	m.sweep()
	if got := m.scopes(); got != 0 {
		t.Fatalf("scopes after final sweep = %d", got)
	}
}

func TestMemoryJanitorGoroutine(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	m := newMemory(Window, 5*time.Millisecond, AlgorithmSliding)
	// The janitor only reads the clock on a tick; install the fake one before any tick can matter.
	m.shards[0].mu.Lock()
	m.now = clk.Now
	m.shards[0].mu.Unlock()
	mustAcquire(t, m, []Limit{{Scope: "key:x", RPM: 1}}, 0).Release(0)
	clk.Advance(5 * Window)
	deadline := time.Now().Add(5 * time.Second)
	for m.scopes() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("janitor did not remove the idle scope")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil { // idempotent
		t.Fatal(err)
	}
	select {
	case <-m.done:
	default:
		t.Fatal("janitor still running after Close")
	}
}

func TestMemoryReleaseAfterSweepIsHarmless(t *testing.T) {
	m, clk := newFakeMemory(t)
	lim := []Limit{{Scope: "key:orphan", TPM: 100}}
	tk := mustAcquire(t, m, lim, 10)
	clk.Advance(3 * Window)
	if m.sweep() != 1 {
		t.Fatal("scope not swept")
	}
	fresh := mustAcquire(t, m, lim, 10)
	tk.Release(1 << 40) // adjusts the orphaned entry only
	if got := fresh.Info().RemainingTokens; got != 90 {
		t.Fatalf("RemainingTokens = %d", got)
	}
	mustAcquire(t, m, lim, 0)
}

func TestMemoryAllocs(t *testing.T) {
	m, _ := newFakeMemory(t)
	limits := []Limit{
		{Scope: "key:0123456789abcdef", RPM: 1 << 40, TPM: 1 << 50, MaxParallel: 1 << 30},
		{Scope: "team:alpha", RPM: 1 << 40, TPM: 1 << 50},
		{Scope: "global", RPM: 1 << 40},
	}
	mustAcquire(t, m, limits, 1).Release(1)
	allocs := testing.AllocsPerRun(1000, func() {
		tk, err := m.Acquire(bg, limits, 100)
		if err != nil {
			t.Fatal(err)
		}
		tk.Release(90)
	})
	if allocs > 1 {
		t.Fatalf("Acquire+Release allocates %.1f objects, want <= 1 (the ticket)", allocs)
	}
	none := []Limit{{Scope: "key:free"}, {Scope: "global"}}
	if allocs := testing.AllocsPerRun(1000, func() {
		tk, _ := m.Acquire(bg, none, 100)
		tk.Release(1)
	}); allocs != 0 {
		t.Fatalf("no-limit Acquire allocates %.1f objects", allocs)
	}
}

func BenchmarkMemoryAcquireParallel(b *testing.B) {
	m := NewMemory()
	defer m.Close()
	const keys = 4096
	scopes := make([]string, keys)
	teams := make([]string, 64)
	for i := range scopes {
		scopes[i] = "key:" + strconv.Itoa(i)
	}
	for i := range teams {
		teams[i] = "team:" + strconv.Itoa(i)
	}
	var seed atomic.Int64
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := int(seed.Add(997))
		limits := make([]Limit, 3)
		for pb.Next() {
			i++
			limits[0] = Limit{Scope: scopes[i%keys], RPM: 1 << 40, TPM: 1 << 50, MaxParallel: 1 << 30}
			limits[1] = Limit{Scope: teams[i%64], RPM: 1 << 40, TPM: 1 << 50}
			limits[2] = Limit{Scope: "global", RPM: 1 << 40}
			tk, err := m.Acquire(bg, limits, 500)
			if err != nil {
				b.Fatal(err)
			}
			tk.Release(450)
		}
	})
}

// BenchmarkMemoryAcquireParallelNoGlobal shows the scaling without the single hot "global" scope.
func BenchmarkMemoryAcquireParallelNoGlobal(b *testing.B) {
	m := NewMemory()
	defer m.Close()
	const keys = 4096
	scopes := make([]string, keys)
	for i := range scopes {
		scopes[i] = "key:" + strconv.Itoa(i)
	}
	var seed atomic.Int64
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := int(seed.Add(997))
		limits := make([]Limit, 1)
		for pb.Next() {
			i++
			limits[0] = Limit{Scope: scopes[i%keys], RPM: 1 << 40, TPM: 1 << 50, MaxParallel: 1 << 30}
			tk, err := m.Acquire(bg, limits, 500)
			if err != nil {
				b.Fatal(err)
			}
			tk.Release(450)
		}
	})
}

// The 429 names the limit that was hit in LiteLLM's terms and on Error.Limit, never the scope id.
func TestLimitErrorDetails(t *testing.T) {
	m := newMemory(Window, time.Hour, AlgorithmSliding)
	defer m.Close()
	ctx := context.Background()
	secret := "key:0123456789abcdef0123456789abcdef"
	cases := []struct {
		limit Limit
		typ   string
		scope string
		n     int64
	}{
		{Limit{Scope: secret, RPM: 1}, "requests", "api_key", 1},
		{Limit{Scope: "team:research", TPM: 10}, "tokens", "team", 10},
		{Limit{Scope: "global", MaxParallel: 1}, "parallel_requests", "global", 1},
		{Limit{Scope: "weird", RPM: 1}, "requests", "caller", 1},
	}
	for _, c := range cases {
		if _, err := m.Acquire(ctx, []Limit{c.limit}, 50); err != nil {
			t.Fatalf("%s first: %v", c.scope, err)
		}
		_, err := m.Acquire(ctx, []Limit{c.limit}, 50)
		var e *core.Error
		if !errors.As(err, &e) || e.Status != 429 || e.Limit == nil {
			t.Fatalf("%s second: %v", c.scope, err)
		}
		if *e.Limit != (core.LimitInfo{Scope: c.scope, Type: c.typ, Limit: c.n, Remaining: 0}) {
			t.Fatalf("%s limit info: %+v", c.scope, *e.Limit)
		}
		want := fmt.Sprintf("Rate limit exceeded for %s. Limit type: %s. Current limit: %d, Remaining: 0.", c.scope, c.typ, c.n)
		if !strings.Contains(e.Message, want) || strings.Contains(e.Message, "0123456789abcdef") || strings.Contains(e.Message, "research") {
			t.Fatalf("%s message: %s", c.scope, e.Message)
		}
		if e.RetryAfter <= 0 {
			t.Fatalf("%s: no RetryAfter", c.scope)
		}
	}
}
