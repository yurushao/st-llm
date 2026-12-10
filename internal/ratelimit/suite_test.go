package ratelimit

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"stllm/internal/core"
)

// harness abstracts a backend and its clock so the same suite runs against memory (fake clock), miniredis
// (SetTime) and a real redis-server (wall clock, short window).
type harness struct {
	lim     Limiter
	window  time.Duration
	exact   bool // the clock is fully controlled: assertions can be exact
	now     func() time.Time
	advance func(d time.Duration)
}

// align moves the clock to the start of the next window.
func (h *harness) align() {
	w := h.window.Milliseconds()
	now := h.now().UnixMilli()
	d := time.Duration(w-now%w) * time.Millisecond
	if !h.exact {
		d += 20 * time.Millisecond
	}
	h.advance(d)
}

var bg = context.Background()

func mustAcquire(t *testing.T, l Limiter, limits []Limit, est int64) Ticket {
	t.Helper()
	tk, err := l.Acquire(bg, limits, est)
	if err != nil {
		t.Fatalf("Acquire: unexpected error: %v", err)
	}
	return tk
}

func mustReject(t *testing.T, l Limiter, limits []Limit, est int64, wantSub string) *core.Error {
	t.Helper()
	tk, err := l.Acquire(bg, limits, est)
	if err == nil {
		tk.Release(est)
		t.Fatalf("Acquire: expected a %s rejection, got a ticket", wantSub)
	}
	var ce *core.Error
	if !errors.As(err, &ce) {
		t.Fatalf("want *core.Error, got %T: %v", err, err)
	}
	if ce.Status != http.StatusTooManyRequests || ce.Code != core.CodeRateLimited || ce.Type != "rate_limit_error" {
		t.Fatalf("wrong error shape: %+v", ce)
	}
	if ce.RetryAfter <= 0 {
		t.Fatalf("RetryAfter must be > 0, got %v", ce.RetryAfter)
	}
	if !strings.Contains(ce.Message, wantSub) {
		t.Fatalf("message %q does not mention %q", ce.Message, wantSub)
	}
	return ce
}

func runSuite(t *testing.T, mk func(t *testing.T) *harness) {
	sub := func(name string, fn func(t *testing.T, h *harness)) {
		t.Run(name, func(t *testing.T) {
			h := mk(t)
			if !h.exact {
				t.Parallel() // wall-clock backends: run the sleeping tests side by side
			}
			fn(t, h)
		})
	}

	sub("RPMExact", func(t *testing.T, h *harness) {
		const n = 50
		lim := []Limit{{Scope: "key:deadbeefcafe", RPM: n}}
		h.align()
		for i := 0; i < n; i++ {
			mustAcquire(t, h.lim, lim, 0).Release(0)
		}
		ce := mustReject(t, h.lim, lim, 0, "RPM")
		if strings.Contains(ce.Message, "deadbeefcafe") {
			t.Fatalf("message leaks the key hash: %q", ce.Message)
		}
		if !strings.Contains(ce.Message, "API 密钥") {
			t.Fatalf("message does not name the scope kind: %q", ce.Message)
		}
		if ce.RetryAfter > 2*h.window {
			t.Fatalf("RetryAfter %v exceeds two windows", ce.RetryAfter)
		}
		if h.exact {
			// RetryAfter is tight: 2ms earlier the request is still rejected.
			h.advance(ce.RetryAfter - 2*time.Millisecond)
			mustReject(t, h.lim, lim, 0, "RPM")
			h.advance(2 * time.Millisecond)
		} else {
			h.advance(ce.RetryAfter)
		}
		mustAcquire(t, h.lim, lim, 0).Release(0)
	})

	sub("BoundaryBurst", func(t *testing.T, h *harness) {
		const n = 100
		lim := []Limit{{Scope: "team:burst", RPM: n}}
		h.align()
		h.advance(h.window * 9 / 10)
		for i := 0; i < n; i++ {
			mustAcquire(t, h.lim, lim, 0).Release(0)
		}
		// 5% into the next window a fixed-window limiter would admit another n requests.
		h.advance(h.window * 15 / 100)
		allowed := 0
		for i := 0; i < n; i++ {
			tk, err := h.lim.Acquire(bg, lim, 0)
			if err != nil {
				break
			}
			tk.Release(0)
			allowed++
		}
		if h.exact {
			if allowed != 5 { // 100*0.95 + cur + 1 <= 100  →  cur <= 4
				t.Fatalf("allowed %d requests right after the boundary, want 5", allowed)
			}
		} else if allowed > n/4 {
			t.Fatalf("allowed %d requests right after the boundary, want <= %d", allowed, n/4)
		}
		// After two full windows everything has decayed.
		h.advance(2 * h.window)
		for i := 0; i < n; i++ {
			mustAcquire(t, h.lim, lim, 0).Release(0)
		}
		mustReject(t, h.lim, lim, 0, "RPM")
	})

	sub("TPMReserveAndCorrect", func(t *testing.T, h *harness) {
		lim := []Limit{{Scope: "user:tpm", TPM: 1000}}
		h.align()
		t1 := mustAcquire(t, h.lim, lim, 400)
		t2 := mustAcquire(t, h.lim, lim, 400)
		// 800 used: still headroom, so a request is admitted even though it overshoots.
		t3 := mustAcquire(t, h.lim, lim, 400)
		if got := t3.Info().RemainingTokens; got != 0 {
			t.Fatalf("RemainingTokens = %d, want 0", got)
		}
		ce := mustReject(t, h.lim, lim, 400, "TPM")
		if !strings.Contains(ce.Message, "用户") {
			t.Fatalf("message does not name the scope kind: %q", ce.Message)
		}
		// Real usage was far below the estimate: 1200 - 300 - 300 = 600.
		t1.Release(100)
		t2.Release(100)
		t1.Release(100000) // idempotent: must be ignored
		t4 := mustAcquire(t, h.lim, lim, 100)
		if got := t4.Info().RemainingTokens; got != 300 {
			t.Fatalf("RemainingTokens after correction = %d, want 300", got)
		}
		// Real usage above the estimate is charged as well: 700 - 400 + 900 = 1200.
		t3.Release(900)
		mustReject(t, h.lim, lim, 1, "TPM")
		t4.Release(100)
	})

	sub("TPMCorrectionAfterRollover", func(t *testing.T, h *harness) {
		if !h.exact {
			t.Skip("needs a controlled clock")
		}
		lim := []Limit{{Scope: "user:roll", TPM: 1000}}
		h.align()
		tk := mustAcquire(t, h.lim, lim, 100)
		h.advance(h.window) // the reservation now sits in the previous window, weight 100%
		tk.Release(5000)
		mustReject(t, h.lim, lim, 1, "TPM")
		h.advance(h.window * 9 / 10) // 5000 * 0.1 = 500 < 1000
		mustAcquire(t, h.lim, lim, 0).Release(0)
		// A correction that arrives two windows late is dropped.
		late := mustAcquire(t, h.lim, lim, 10)
		h.advance(2 * h.window)
		late.Release(1 << 40)
		mustAcquire(t, h.lim, lim, 0).Release(0)
	})

	sub("Parallel", func(t *testing.T, h *harness) {
		lim := []Limit{{Scope: "key:par", MaxParallel: 3}}
		var held []Ticket
		for i := 0; i < 3; i++ {
			held = append(held, mustAcquire(t, h.lim, lim, 0))
		}
		ce := mustReject(t, h.lim, lim, 0, "并发")
		if ce.RetryAfter != parallelRetryAfter {
			t.Fatalf("RetryAfter = %v", ce.RetryAfter)
		}
		held[0].Release(0)
		held[0].Release(0) // idempotent: frees exactly one slot
		held[0] = mustAcquire(t, h.lim, lim, 0)
		mustReject(t, h.lim, lim, 0, "并发")
		for _, tk := range held {
			tk.Release(0)
		}
		for i := 0; i < 3; i++ {
			defer mustAcquire(t, h.lim, lim, 0).Release(0)
		}
		mustReject(t, h.lim, lim, 0, "并发")
	})

	sub("AllOrNothing", func(t *testing.T, h *harness) {
		a := Limit{Scope: "team:a", RPM: 10, TPM: 1000, MaxParallel: 1}
		b := Limit{Scope: "key:b", RPM: 1}
		h.align()
		mustAcquire(t, h.lim, []Limit{a, b}, 100).Release(100)
		for i := 0; i < 5; i++ {
			mustReject(t, h.lim, []Limit{a, b}, 100, "RPM") // b is exhausted; a must not be charged
			mustReject(t, h.lim, []Limit{b, a}, 100, "RPM")
		}
		tk := mustAcquire(t, h.lim, []Limit{a}, 100)
		info := tk.Info()
		if info.RemainingRequests != 8 || info.RemainingTokens != 800 {
			t.Fatalf("scope a was charged by rejected calls: %+v", info)
		}
		// a's only slot is held: the rejection must not consume c either.
		c := Limit{Scope: "user:c", RPM: 3}
		mustReject(t, h.lim, []Limit{c, a}, 0, "并发")
		tk.Release(100)
		for i := 0; i < 3; i++ {
			mustAcquire(t, h.lim, []Limit{c}, 0).Release(0)
		}
		mustReject(t, h.lim, []Limit{c}, 0, "RPM")
		// The slot of a rejected call must not leak either.
		mustReject(t, h.lim, []Limit{a, b}, 0, "RPM")
		mustAcquire(t, h.lim, []Limit{a}, 0).Release(0)
	})

	sub("Info", func(t *testing.T, h *harness) {
		h.align()
		none := mustAcquire(t, h.lim, []Limit{{Scope: "key:none"}, {Scope: "team:neg", RPM: -1, TPM: -5}}, 10)
		if none.Info() != noLimitInfo {
			t.Fatalf("no-limit info = %+v", none.Info())
		}
		none.Release(10)

		one := mustAcquire(t, h.lim, []Limit{{Scope: "key:info", RPM: 10, TPM: 1000}}, 100)
		got := one.Info()
		if got.LimitRequests != 10 || got.RemainingRequests != 9 || got.LimitTokens != 1000 || got.RemainingTokens != 900 {
			t.Fatalf("info = %+v", got)
		}
		if got.Reset <= 0 || got.Reset > h.window {
			t.Fatalf("Reset = %v, want within (0, %v]", got.Reset, h.window)
		}
		one.Release(100)

		// Most restrictive scope wins, independently for requests and tokens.
		limits := []Limit{
			{Scope: "key:info", RPM: 10, TPM: 1000},
			{Scope: "team:info", RPM: 5},
			{Scope: "global", TPM: 500, MaxParallel: 100},
		}
		multi := mustAcquire(t, h.lim, limits, 100)
		got = multi.Info()
		if got.LimitRequests != 5 || got.RemainingRequests != 4 || got.LimitTokens != 500 || got.RemainingTokens != 400 {
			t.Fatalf("multi-scope info = %+v", got)
		}
		multi.Release(100)

		par := mustAcquire(t, h.lim, []Limit{{Scope: "key:onlypar", MaxParallel: 2}}, 0)
		if par.Info() != noLimitInfo {
			t.Fatalf("parallel-only info = %+v", par.Info())
		}
		par.Release(0)
	})

	sub("DuplicateScopesMerged", func(t *testing.T, h *harness) {
		h.align()
		lim := []Limit{{Scope: "key:dup", RPM: 10}, {Scope: "key:dup", RPM: 2, MaxParallel: 5}}
		tk := mustAcquire(t, h.lim, lim, 0)
		if got := tk.Info(); got.LimitRequests != 2 || got.RemainingRequests != 1 {
			t.Fatalf("info = %+v", got)
		}
		mustAcquire(t, h.lim, lim, 0)
		mustReject(t, h.lim, lim, 0, "RPM")
	})

	sub("ManyScopes", func(t *testing.T, h *harness) {
		// More scopes than the inline bookkeeping arrays hold.
		h.align()
		var limits []Limit
		for i := 0; i < 20; i++ {
			limits = append(limits, Limit{Scope: "model:m" + string(rune('a'+i)), RPM: 2, TPM: 100, MaxParallel: 2})
		}
		t1 := mustAcquire(t, h.lim, limits, 1)
		t2 := mustAcquire(t, h.lim, limits, 1)
		mustReject(t, h.lim, limits, 1, "RPM")
		t1.Release(1)
		t2.Release(1)
		mustReject(t, h.lim, limits[19:], 1, "RPM")
	})

	sub("HammerRPM", func(t *testing.T, h *harness) {
		const limit = 100
		lim := []Limit{{Scope: "key:hammer", RPM: limit}, {Scope: "global", RPM: 1 << 30}}
		h.align()
		var allowed, rejected atomic.Int64
		var wg sync.WaitGroup
		for g := 0; g < 64; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 10; i++ {
					tk, err := h.lim.Acquire(bg, lim, 1)
					if err != nil {
						var ce *core.Error
						if !errors.As(err, &ce) || ce.Status != http.StatusTooManyRequests {
							t.Errorf("unexpected error: %v", err)
						}
						rejected.Add(1)
						continue
					}
					allowed.Add(1)
					tk.Release(1)
				}
			}()
		}
		wg.Wait()
		if allowed.Load() != limit {
			t.Fatalf("allowed %d requests, want exactly %d", allowed.Load(), limit)
		}
		if rejected.Load() != 64*10-limit {
			t.Fatalf("rejected %d", rejected.Load())
		}
	})

	sub("HammerParallel", func(t *testing.T, h *harness) {
		const limit = 7
		lim := []Limit{{Scope: "team:hammer", MaxParallel: limit}}
		var inflight, peak, admitted atomic.Int64
		var wg sync.WaitGroup
		for g := 0; g < 64; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 30; i++ {
					tk, err := h.lim.Acquire(bg, lim, 0)
					if err != nil {
						continue
					}
					cur := inflight.Add(1)
					for {
						p := peak.Load()
						if cur <= p || peak.CompareAndSwap(p, cur) {
							break
						}
					}
					admitted.Add(1)
					time.Sleep(200 * time.Microsecond)
					inflight.Add(-1)
					tk.Release(0)
				}
			}()
		}
		wg.Wait()
		if peak.Load() > limit {
			t.Fatalf("observed %d concurrent tickets, limit %d", peak.Load(), limit)
		}
		if admitted.Load() < limit {
			t.Fatalf("only %d admitted", admitted.Load())
		}
		// Everything was released: the full capacity is available again.
		for i := 0; i < limit; i++ {
			defer mustAcquire(t, h.lim, lim, 0).Release(0)
		}
		mustReject(t, h.lim, lim, 0, "并发")
	})
}

func TestScopeKindNeverEchoesID(t *testing.T) {
	for scope, want := range map[string]string{
		"key:abc123": "API 密钥", "team:t1": "团队", "user:u1": "用户", "global": "网关全局",
		"org:o1": "组织", "model:gpt": "模型", "secret-thing:xyz": "当前调用方", "": "当前调用方",
	} {
		if got := scopeKind(scope); got != want {
			t.Errorf("scopeKind(%q) = %q, want %q", scope, got, want)
		}
	}
	for _, kind := range []int{kindRPM, kindTPM, kindParallel} {
		if msg := limitError("weird:supersecret", kind, 5, time.Second).Message; strings.Contains(msg, "supersecret") || strings.Contains(msg, "weird") {
			t.Errorf("message leaks scope: %q", msg)
		}
	}
}

func TestRetryMs(t *testing.T) {
	const w = 60000
	// No previous traffic, current window full: wait for rollover plus the decay of one request.
	if got := retryMs(0, 10, 9, 15000, w); got != 45000+6000 {
		t.Fatalf("got %d", got)
	}
	// Previous window decays within the current one: 100*(1-e/W)+0 <= 50 at e = 30s.
	if got := retryMs(100, 0, 50, 10000, w); got != 20000 {
		t.Fatalf("got %d", got)
	}
	// rpm=1: the single request must decay completely.
	if got := retryMs(0, 1, 0, 0, w); got != 2*w {
		t.Fatalf("got %d", got)
	}
}
