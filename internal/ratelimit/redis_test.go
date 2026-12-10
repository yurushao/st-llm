package ratelimit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"stllm/internal/core"
	"stllm/internal/redisx"
	"stllm/internal/redisx/redistest"
)

// ---- miniredis -----------------------------------------------------------------------------------------

// miniClock drives miniredis' TIME (SetTime) and key TTLs (FastForward) together.
type miniClock struct {
	mu sync.Mutex
	mr *miniredis.Miniredis
	t  time.Time
}

func (c *miniClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *miniClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
	c.mr.SetTime(c.t)
	c.mr.FastForward(d)
}

func newMini(t testing.TB) (*miniredis.Miniredis, *miniClock, *redis.Client) {
	mr := miniredis.RunT(t)
	clk := &miniClock{mr: mr, t: time.Date(2026, 12, 9, 10, 0, 17, 123e6, time.UTC)}
	mr.SetTime(clk.t)
	c := redis.NewClient(&redis.Options{Addr: mr.Addr(), MaxRetries: -1, DialerRetries: 1, DialTimeout: 300 * time.Millisecond})
	t.Cleanup(func() { _ = c.Close() })
	return mr, clk, c
}

func newTestRedis(t testing.TB, c redis.UniversalClient, prefix string, failOpen bool, logger *slog.Logger, window, slotTTL time.Duration) *redisLimiter {
	l := newRedis(c, prefix, failOpen, logger, window, slotTTL, AlgorithmSliding)
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func TestRedisSuiteMiniredis(t *testing.T) {
	runSuite(t, func(t *testing.T) *harness {
		_, clk, c := newMini(t)
		// failOpen=false: a redis/script error must fail the test instead of silently using the memory fallback.
		l := newTestRedis(t, c, "stllm:", false, nil, Window, defaultSlotTTL)
		return &harness{lim: l, window: Window, exact: true, now: clk.Now, advance: clk.Advance}
	})
}

func newTestRedisFixed(t testing.TB, c redis.UniversalClient, prefix string, failOpen bool, window time.Duration) *redisLimiter {
	l := newRedis(c, prefix, failOpen, nil, window, defaultSlotTTL, AlgorithmFixed)
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func TestRedisSuiteMiniredisFixed(t *testing.T) {
	runSuite(t, func(t *testing.T) *harness {
		_, clk, c := newMini(t)
		l := newTestRedisFixed(t, c, "stllm:", false, Window)
		return &harness{lim: l, window: Window, exact: true, fixed: true, now: clk.Now, advance: clk.Advance}
	})
}

func TestRedisFixedKeyLayoutAndTTL(t *testing.T) {
	mr, clk, c := newMini(t)
	l := newTestRedisFixed(t, c, "gw{x}:", false, Window)
	lim := []Limit{{Scope: "team:42", RPM: 5, TPM: 100, MaxParallel: 2}}
	tk := mustAcquire(t, l, lim, 7)
	fk, pk := "gwx:{rl}:f:team:42", "gwx:{rl}:p:team:42"
	if !mr.Exists(fk) || !mr.Exists(pk) || mr.Exists("gwx:{rl}:c:team:42") {
		t.Fatalf("unexpected keys: %v", mr.Keys())
	}
	start := strconv.FormatInt(clk.Now().UnixMilli(), 10)
	if s, r, k := mr.HGet(fk, "s"), mr.HGet(fk, "r"), mr.HGet(fk, "t"); s != start || r != "1" || k != "7" {
		t.Fatalf("hash = s:%q r:%q t:%q, want s:%s r:1 t:7", s, r, k, start)
	}
	if ttl := mr.TTL(fk); ttl != Window+time.Second {
		t.Fatalf("counter ttl = %v", ttl)
	}
	// A later request keeps the anchor and shortens the TTL to what is left of the window.
	clk.Advance(20 * time.Second)
	tk2 := mustAcquire(t, l, lim, 7)
	if s, r := mr.HGet(fk, "s"), mr.HGet(fk, "r"); s != start || r != "2" {
		t.Fatalf("hash after second request = s:%q r:%q", s, r)
	}
	if ttl := mr.TTL(fk); ttl != 41*time.Second {
		t.Fatalf("counter ttl after 20s = %v", ttl)
	}
	tk.Release(3)
	tk2.Release(7)
	if got := mr.HGet(fk, "t"); got != "10" {
		t.Fatalf("t after release = %q", got)
	}
	if mr.Exists(pk) {
		t.Fatal("slot not removed by Release")
	}
	// The window closes: the key is gone on its own, and the next request opens a new window.
	clk.Advance(41 * time.Second)
	if len(mr.Keys()) != 0 {
		t.Fatalf("keys left behind: %v", mr.Keys())
	}
	mustAcquire(t, l, lim, 0).Release(0)
	if s := mr.HGet(fk, "s"); s != strconv.FormatInt(clk.Now().UnixMilli(), 10) {
		t.Fatalf("new window start = %q", s)
	}
}

// Two replicas on one redis share fixed windows; a replica configured with the other algorithm keeps its own
// counters (different key) instead of corrupting them.
func TestRedisFixedSharedAcrossReplicas(t *testing.T) {
	mr, clk, c := newMini(t)
	a := newTestRedisFixed(t, c, "p:", false, Window)
	b := newTestRedisFixed(t, c, "p:", false, Window)
	sliding := newTestRedis(t, c, "p:", false, nil, Window, defaultSlotTTL)
	lim := []Limit{{Scope: "key:shared", RPM: 4, TPM: 1000}}
	var first Ticket
	for i := 0; i < 4; i++ {
		tk := mustAcquire(t, []Limiter{a, b}[i%2], lim, 100)
		if i == 0 {
			first = tk
		}
		clk.Advance(time.Second)
	}
	ceA := mustReject(t, a, lim, 0, "RPM")
	ceB := mustReject(t, b, lim, 0, "RPM")
	if ceA.RetryAfter != 56*time.Second || ceB.RetryAfter != ceA.RetryAfter || ceA.Message != ceB.Message {
		t.Fatalf("replicas disagree: %v %q / %v %q", ceA.RetryAfter, ceA.Message, ceB.RetryAfter, ceB.Message)
	}
	// A token correction made through the other replica's client lands in the shared window.
	first.Release(40)
	if got := mr.HGet("p:{rl}:f:key:shared", "t"); got != "340" {
		t.Fatalf("t = %q", got)
	}
	mustAcquire(t, sliding, lim, 0).Release(0)
	if got := mr.HGet("p:{rl}:f:key:shared", "r"); got != "4" {
		t.Fatalf("a sliding replica touched the fixed counters: r = %q", got)
	}
	clk.Advance(56 * time.Second)
	tk := mustAcquire(t, b, lim, 0)
	if got := tk.Info(); got.RemainingRequests != 3 || got.RemainingTokens != 1000 || got.Reset != Window {
		t.Fatalf("info in the new window = %+v", got)
	}
}

// With redis gone, the fail-open fallback enforces fixed windows per instance as well.
func TestRedisFixedFailOpenUsesFixedWindows(t *testing.T) {
	mr, _, c := newMini(t)
	l := newTestRedisFixed(t, c, "p:", true, Window)
	clk := &fakeClock{t: time.Date(2026, 12, 9, 10, 0, 59, 0, time.UTC)}
	l.mem.now = clk.Now
	lim := []Limit{{Scope: "key:fo", RPM: 1}}
	mr.Close()
	if _, ok := mustAcquire(t, l, lim, 0).(*memTicket); !ok {
		t.Fatal("want a memory fallback ticket")
	}
	clk.Advance(2 * time.Second) // crossed a clock minute: a clock-aligned window would have rolled
	if ce := mustReject(t, l, lim, 0, "RPM"); ce.RetryAfter != 58*time.Second {
		t.Fatalf("RetryAfter = %v, want 58s", ce.RetryAfter)
	}
	clk.Advance(58 * time.Second)
	mustAcquire(t, l, lim, 0).Release(0)
}

func TestRedisKeyLayoutAndTTL(t *testing.T) {
	mr, _, c := newMini(t)
	l := newTestRedis(t, c, "gw{x}:", false, nil, Window, defaultSlotTTL)
	tk := mustAcquire(t, l, []Limit{{Scope: "team:42", RPM: 5, MaxParallel: 2}}, 7)
	ck, pk := "gwx:{rl}:c:team:42", "gwx:{rl}:p:team:42" // braces are stripped from the prefix
	if !mr.Exists(ck) || !mr.Exists(pk) {
		t.Fatalf("unexpected keys: %v", mr.Keys())
	}
	if got := mr.HGet(ck, "cr"); got != "1" {
		t.Fatalf("cr = %q", got)
	}
	if got := mr.HGet(ck, "ct"); got != "7" {
		t.Fatalf("ct = %q", got)
	}
	if ttl := mr.TTL(ck); ttl != 2*Window+time.Second {
		t.Fatalf("counter ttl = %v", ttl)
	}
	if ttl := mr.TTL(pk); ttl != defaultSlotTTL+time.Second {
		t.Fatalf("slot ttl = %v", ttl)
	}
	tk.Release(3)
	if got := mr.HGet(ck, "ct"); got != "3" {
		t.Fatalf("ct after release = %q", got)
	}
	if mr.Exists(pk) {
		t.Fatal("slot not removed by Release")
	}
	// Idle scopes disappear on their own.
	mr.FastForward(2*Window + 2*time.Second)
	if len(mr.Keys()) != 0 {
		t.Fatalf("keys left behind: %v", mr.Keys())
	}
}

func TestRedisSharedAcrossReplicas(t *testing.T) {
	_, clk, c := newMini(t)
	a := newTestRedis(t, c, "p:", false, nil, Window, defaultSlotTTL)
	b := newTestRedis(t, c, "p:", false, nil, Window, defaultSlotTTL)
	other := newTestRedis(t, c, "q:", false, nil, Window, defaultSlotTTL)
	lim := []Limit{{Scope: "key:shared", RPM: 10, MaxParallel: 4}}
	clk.Advance(Window - 17123*time.Millisecond)
	var held []Ticket
	for i := 0; i < 4; i++ {
		held = append(held, mustAcquire(t, []Limiter{a, b}[i%2], lim, 0))
	}
	mustReject(t, a, lim, 0, "并发")
	mustReject(t, b, lim, 0, "并发")
	for _, tk := range held {
		tk.Release(0)
	}
	for i := 0; i < 6; i++ {
		mustAcquire(t, []Limiter{a, b}[i%2], lim, 0).Release(0)
	}
	mustReject(t, a, lim, 0, "RPM")
	mustReject(t, b, lim, 0, "RPM")
	// A different prefix is a different namespace.
	mustAcquire(t, other, lim, 0).Release(0)
}

func TestRedisSlotLeakBoundMiniredis(t *testing.T) {
	_, clk, c := newMini(t)
	crashed := newTestRedis(t, c, "p:", false, nil, Window, defaultSlotTTL)
	alive := newTestRedis(t, c, "p:", false, nil, Window, defaultSlotTTL)
	lim := []Limit{{Scope: "key:leak", MaxParallel: 1}}
	mustAcquire(t, crashed, lim, 0) // never released, never refreshed: the replica "crashed"
	mustReject(t, alive, lim, 0, "并发")
	clk.Advance(defaultSlotTTL - time.Millisecond)
	mustReject(t, alive, lim, 0, "并发")
	clk.Advance(2 * time.Millisecond)
	mustAcquire(t, alive, lim, 0).Release(0)
}

func TestRedisSlotRefresh(t *testing.T) {
	mr, clk, c := newMini(t)
	l := newTestRedis(t, c, "p:", false, nil, Window, defaultSlotTTL)
	other := newTestRedis(t, c, "p:", false, nil, Window, defaultSlotTTL)
	lim := []Limit{{Scope: "key:long", MaxParallel: 1}, {Scope: "team:long", MaxParallel: 1, RPM: 100}}
	tk := mustAcquire(t, l, lim, 0)
	for i := 0; i < 5; i++ { // a request running for 200s keeps its slots
		clk.Advance(40 * time.Second)
		l.refresh(bg)
	}
	mustReject(t, other, lim[:1], 0, "并发")
	mustReject(t, other, lim[1:], 0, "并发")
	tk.Release(0)
	if n := len(l.live); n != 0 {
		t.Fatalf("%d live tickets after release", n)
	}
	mustAcquire(t, other, lim, 0).Release(0)

	// A refresh racing with Release must not resurrect the slot (ZADD XX).
	pk := "p:{rl}:p:key:long"
	if err := refreshScript.Run(bg, c, []string{pk}, defaultSlotTTL.Milliseconds(), "ghost").Err(); err != nil {
		t.Fatal(err)
	}
	if mr.Exists(pk) {
		t.Fatal("refresh resurrected a released slot")
	}
}

func TestRedisScriptCacheFlush(t *testing.T) {
	mr, _, c := newMini(t)
	l := newTestRedis(t, c, "p:", false, nil, Window, defaultSlotTTL)
	lim := []Limit{{Scope: "key:flush", RPM: 100, MaxParallel: 3}}
	tk := mustAcquire(t, l, lim, 0)
	mr.FlushAll()
	if err := c.ScriptFlush(bg).Err(); err != nil {
		t.Fatal(err)
	}
	tk.Release(5) // EVALSHA → NOSCRIPT → EVAL
	mustAcquire(t, l, lim, 0).Release(0)
}

func TestRedisNoLimitsDoesNotTouchRedis(t *testing.T) {
	c := redis.NewClient(&redis.Options{Addr: "127.0.0.1:1", MaxRetries: -1, DialerRetries: 1, DialTimeout: 100 * time.Millisecond})
	defer c.Close()
	l := newTestRedis(t, c, "p:", false, nil, Window, defaultSlotTTL)
	tk, err := l.Acquire(bg, []Limit{{Scope: "key:a"}, {Scope: "global", RPM: 0, TPM: -1}}, 100)
	if err != nil {
		t.Fatalf("no-limit acquire must not need redis: %v", err)
	}
	if tk.Info() != noLimitInfo {
		t.Fatalf("info = %+v", tk.Info())
	}
	tk.Release(1)
	if tk, err = l.Acquire(bg, nil, 0); err != nil {
		t.Fatal(err)
	}
	tk.Release(0)
}

func TestRedisContextCancelled(t *testing.T) {
	_, _, c := newMini(t)
	l := newTestRedis(t, c, "p:", true, nil, Window, defaultSlotTTL)
	ctx, cancel := context.WithCancel(bg)
	cancel()
	_, err := l.Acquire(ctx, []Limit{{Scope: "key:ctx", RPM: 1}}, 0)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
	if l.breaker.Open() {
		t.Fatal("a cancelled request must not trip the breaker")
	}
	mustAcquire(t, l, []Limit{{Scope: "key:ctx", RPM: 1}}, 0) // and consumed nothing
}

type failServer interface {
	client(t *testing.T) *redis.Client
	kill()
}

type miniFail struct{ mr *miniredis.Miniredis }

func (m miniFail) client(t *testing.T) *redis.Client {
	c := redis.NewClient(&redis.Options{Addr: m.mr.Addr(), MaxRetries: -1, DialerRetries: 1, DialTimeout: 300 * time.Millisecond})
	t.Cleanup(func() { _ = c.Close() })
	return c
}
func (m miniFail) kill() { m.mr.Close() }

type realFail struct{ s *redistest.Server }

func (r realFail) client(t *testing.T) *redis.Client { return r.s.Client(t) }
func (r realFail) kill()                             { r.s.Kill() }

func testFailOpen(t *testing.T, srv failServer) {
	var buf bytes.Buffer
	var bufMu sync.Mutex
	logger := slog.New(slog.NewTextHandler(lockedWriter{&bufMu, &buf}, nil))
	l := newTestRedis(t, srv.client(t), "p:", true, logger, Window, defaultSlotTTL)
	lim := []Limit{{Scope: "key:fo", RPM: 3, MaxParallel: 3}}
	held := mustAcquire(t, l, lim, 0)
	if _, ok := held.(*redisTicket); !ok {
		t.Fatalf("healthy redis must serve the ticket, got %T", held)
	}
	srv.kill()

	// Redis is gone: the local memory limiter takes over and still enforces the limits per instance.
	var tickets []Ticket
	for i := 0; i < 3; i++ {
		tk := mustAcquire(t, l, lim, 0)
		if _, ok := tk.(*memTicket); !ok {
			t.Fatalf("want a memory fallback ticket, got %T", tk)
		}
		tickets = append(tickets, tk)
	}
	mustReject(t, l, lim, 0, "RPM")
	for i := 0; i < 20; i++ {
		mustReject(t, l, lim, 0, "RPM")
	}
	if !l.breaker.Open() {
		t.Fatal("breaker should be open after repeated failures")
	}
	// With the breaker open a call must not wait for a dial timeout.
	start := time.Now()
	for i := 0; i < 100; i++ {
		mustReject(t, l, lim, 0, "RPM")
	}
	if d := time.Since(start); d > 200*time.Millisecond {
		t.Fatalf("100 calls with an open breaker took %v", d)
	}
	done := make(chan struct{})
	go func() {
		held.Release(0) // release against a dead redis must neither panic nor hang
		for _, tk := range tickets {
			tk.Release(0)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Release hung on a dead redis")
	}
	bufMu.Lock()
	logs := buf.String()
	bufMu.Unlock()
	if n := strings.Count(logs, "falling back"); n != 1 {
		t.Fatalf("want exactly one rate-limited log line, got %d:\n%s", n, logs)
	}
}

func testFailClosed(t *testing.T, srv failServer) {
	l := newTestRedis(t, srv.client(t), "p:", false, nil, Window, defaultSlotTTL)
	lim := []Limit{{Scope: "key:fc", RPM: 3}}
	mustAcquire(t, l, lim, 0).Release(0)
	srv.kill()
	for i := 0; i < 10; i++ {
		_, err := l.Acquire(bg, lim, 0)
		var ce *core.Error
		if !errors.As(err, &ce) {
			t.Fatalf("want *core.Error, got %v", err)
		}
		if ce.Status != http.StatusServiceUnavailable || ce.Code != core.CodeInternal || ce.RetryAfter <= 0 || ce.Cause == nil {
			t.Fatalf("wrong fail-closed error: %+v", ce)
		}
		if !strings.Contains(ce.Message, "限流服务") || strings.Contains(string(ce.OpenAIBody()), "127.0.0.1") {
			t.Fatalf("bad client-facing message: %s", ce.OpenAIBody())
		}
	}
	if !l.breaker.Open() {
		t.Fatal("breaker should be open")
	}
	// Unlimited requests still pass.
	if _, err := l.Acquire(bg, []Limit{{Scope: "key:fc"}}, 0); err != nil {
		t.Fatal(err)
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	b  *bytes.Buffer
}

func (w lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func TestRedisFailOpenMiniredis(t *testing.T) { testFailOpen(t, miniFail{miniredis.RunT(t)}) }

func TestRedisFailClosedMiniredis(t *testing.T) { testFailClosed(t, miniFail{miniredis.RunT(t)}) }

func TestRedisRecoversAfterOutage(t *testing.T) {
	mr, _, c := newMini(t)
	l := newTestRedis(t, c, "p:", true, nil, Window, defaultSlotTTL)
	l.breaker = redisx.NewBreaker(2, 30*time.Millisecond)
	lim := []Limit{{Scope: "key:rec", RPM: 1000}}
	mustAcquire(t, l, lim, 0).Release(0)
	mr.Close()
	for i := 0; i < 5; i++ {
		if _, ok := mustAcquire(t, l, lim, 0).(*memTicket); !ok {
			t.Fatal("want fallback ticket during the outage")
		}
	}
	if err := mr.Restart(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, ok := mustAcquire(t, l, lim, 0).(*redisTicket); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("limiter never went back to redis")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// ---- real redis-server ---------------------------------------------------------------------------------

// realWindow keeps wall-clock tests short; the algorithm is window-size agnostic.
const realWindow = 2 * time.Second

func serverNow(t testing.TB, c *redis.Client) time.Time {
	now, err := c.Time(bg).Result()
	if err != nil {
		t.Fatalf("TIME: %v", err)
	}
	return now
}

func TestRedisSuiteReal(t *testing.T) {
	s := redistest.Start(t)
	c := s.Client(t)
	var seq atomic.Int64
	runSuite(t, func(t *testing.T) *harness {
		prefix := fmt.Sprintf("t%d:", seq.Add(1))
		l := newTestRedis(t, c, prefix, false, nil, realWindow, defaultSlotTTL)
		return &harness{
			lim: l, window: realWindow, exact: false,
			now:     func() time.Time { return serverNow(t, c) },
			advance: time.Sleep,
		}
	})
}

func TestRedisSuiteRealFixed(t *testing.T) {
	s := redistest.Start(t)
	c := s.Client(t)
	var seq atomic.Int64
	runSuite(t, func(t *testing.T) *harness {
		prefix := fmt.Sprintf("f%d:", seq.Add(1))
		l := newTestRedisFixed(t, c, prefix, false, realWindow)
		return &harness{
			lim: l, window: realWindow, exact: false, fixed: true,
			now:     func() time.Time { return serverNow(t, c) },
			advance: time.Sleep,
		}
	})
}

// The fixed-window scripts on a real redis: EVALSHA → NOSCRIPT → EVAL, key layout, expiry with the window.
func TestRedisRealFixedScriptFlushAndKeys(t *testing.T) {
	s := redistest.Start(t)
	c := s.Client(t)
	l := newTestRedisFixed(t, c, "gw:", false, realWindow)
	lim := []Limit{{Scope: "team:42", RPM: 5, TPM: 100, MaxParallel: 2}}
	before := serverNow(t, c).UnixMilli()
	tk := mustAcquire(t, l, lim, 7)
	if err := c.ScriptFlush(bg).Err(); err != nil {
		t.Fatal(err)
	}
	tk2 := mustAcquire(t, l, lim, 7)
	h, err := c.HGetAll(bg, "gw:{rl}:f:team:42").Result()
	if err != nil {
		t.Fatal(err)
	}
	start, _ := strconv.ParseInt(h["s"], 10, 64)
	if h["r"] != "2" || h["t"] != "14" || start < before || start > serverNow(t, c).UnixMilli() {
		t.Fatalf("hash = %v (acquired after %d)", h, before)
	}
	if pttl := c.PTTL(bg, "gw:{rl}:f:team:42").Val(); pttl <= 0 || pttl > realWindow+time.Second {
		t.Fatalf("pttl = %v", pttl)
	}
	if err := c.ScriptFlush(bg).Err(); err != nil {
		t.Fatal(err)
	}
	tk.Release(1) // release script after a flush as well
	tk2.Release(7)
	if got := c.HGet(bg, "gw:{rl}:f:team:42", "t").Val(); got != "8" {
		t.Fatalf("t after release = %q", got)
	}
	if n := c.ZCard(bg, "gw:{rl}:p:team:42").Val(); n != 0 {
		t.Fatalf("%d slots left", n)
	}
	time.Sleep(realWindow + 1200*time.Millisecond)
	if n := c.Exists(bg, "gw:{rl}:f:team:42").Val(); n != 0 {
		t.Fatal("fixed-window key did not expire with its window")
	}
}

func TestRedisRealScriptFlushAndKeys(t *testing.T) {
	s := redistest.Start(t)
	c := s.Client(t)
	l := newTestRedis(t, c, "gw:", false, nil, Window, defaultSlotTTL)
	lim := []Limit{{Scope: "team:42", RPM: 5, TPM: 100, MaxParallel: 2}}
	tk := mustAcquire(t, l, lim, 7)
	if err := c.ScriptFlush(bg).Err(); err != nil {
		t.Fatal(err)
	}
	tk2 := mustAcquire(t, l, lim, 7) // EVALSHA → NOSCRIPT → EVAL
	h, err := c.HGetAll(bg, "gw:{rl}:c:team:42").Result()
	if err != nil {
		t.Fatal(err)
	}
	if h["cr"] != "2" || h["ct"] != "14" {
		t.Fatalf("counter hash = %v", h)
	}
	if n := c.ZCard(bg, "gw:{rl}:p:team:42").Val(); n != 2 {
		t.Fatalf("slots = %d", n)
	}
	if ttl := c.PTTL(bg, "gw:{rl}:c:team:42").Val(); ttl <= Window || ttl > 2*Window+time.Second {
		t.Fatalf("counter ttl = %v", ttl)
	}
	if ttl := c.PTTL(bg, "gw:{rl}:p:team:42").Val(); ttl <= 0 || ttl > defaultSlotTTL+time.Second {
		t.Fatalf("slot ttl = %v", ttl)
	}
	tk.Release(1)
	tk2.Release(0)
	if n := c.ZCard(bg, "gw:{rl}:p:team:42").Val(); n != 0 {
		t.Fatalf("slots after release = %d", n)
	}
	// Corrections never drive the counter below zero.
	big := mustAcquire(t, l, lim, 0)
	big.Release(0)
	if err := c.HSet(bg, "gw:{rl}:c:team:42", "ct", "3").Err(); err != nil {
		t.Fatal(err)
	}
	neg := mustAcquire(t, l, lim, 50)
	neg.Release(0) // 53 - 50 = 3
	c.HSet(bg, "gw:{rl}:c:team:42", "ct", "1")
	neg2 := mustAcquire(t, l, lim, 0)
	neg2.(*redisTicket).est = 40 // simulate a correction larger than what is left in the window
	neg2.Release(0)
	if v := c.HGet(bg, "gw:{rl}:c:team:42", "ct").Val(); v != "0" {
		t.Fatalf("ct = %q, want clamp to 0", v)
	}
}

func TestRedisRealSlotLeakAndRefresh(t *testing.T) {
	s := redistest.Start(t)
	c := s.Client(t)
	const ttl = 900 * time.Millisecond
	replica := newRedis(c, "p:", false, nil, realWindow, ttl, AlgorithmSliding) // refreshes every 300ms
	other := newTestRedis(t, c, "p:", false, nil, realWindow, ttl)
	lim := []Limit{{Scope: "key:leak", MaxParallel: 1}}
	mustAcquire(t, replica, lim, 0)
	// The request outlives the slot TTL: the refresher keeps the slot.
	time.Sleep(2 * ttl)
	mustReject(t, other, lim, 0, "并发")
	// The replica "crashes": no Release, no more refreshes. The slot is reclaimed within the TTL.
	_ = replica.Close()
	time.Sleep(ttl + 100*time.Millisecond)
	mustAcquire(t, other, lim, 0).Release(0)
}

func TestRedisFailOpenReal(t *testing.T) { testFailOpen(t, realFail{redistest.Start(t)}) }

func TestRedisFailClosedReal(t *testing.T) { testFailClosed(t, realFail{redistest.Start(t)}) }

func benchLimits(i int) []Limit {
	return []Limit{
		{Scope: fmt.Sprintf("key:%d", i%1024), RPM: 1 << 40, TPM: 1 << 50, MaxParallel: 1 << 30},
		{Scope: fmt.Sprintf("team:%d", i%16), RPM: 1 << 40, TPM: 1 << 50},
		{Scope: "global", RPM: 1 << 40},
	}
}

// BenchmarkRedisAcquire measures one Acquire (3 scopes: key RPM+TPM+parallel, team RPM+TPM, global RPM)
// against a real local redis-server, sequentially. Tickets are released outside the timer.
func BenchmarkRedisAcquire(b *testing.B) {
	s := redistest.Start(b)
	l := NewRedis(s.Client(b), "bench:", false, nil)
	defer l.Close()
	sets := make([][]Limit, 1024)
	for i := range sets {
		sets[i] = benchLimits(i)
	}
	tickets := make([]Ticket, 0, 1024)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tk, err := l.Acquire(bg, sets[i%len(sets)], 500)
		if err != nil {
			b.Fatal(err)
		}
		tickets = append(tickets, tk)
		if len(tickets) == cap(tickets) {
			b.StopTimer()
			for _, tk := range tickets {
				tk.Release(450)
			}
			tickets = tickets[:0]
			b.StartTimer()
		}
	}
	b.StopTimer()
	for _, tk := range tickets {
		tk.Release(450)
	}
}

// BenchmarkRedisAcquireReleaseParallel measures a full Acquire+Release cycle (2 round trips) under concurrency.
func BenchmarkRedisAcquireReleaseParallel(b *testing.B) {
	s := redistest.Start(b)
	l := NewRedis(s.Client(b), "bench:", false, nil)
	defer l.Close()
	sets := make([][]Limit, 1024)
	for i := range sets {
		sets[i] = benchLimits(i)
	}
	var seed atomic.Int64
	b.ReportAllocs()
	b.SetParallelism(8)
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := int(seed.Add(997))
		for pb.Next() {
			i++
			tk, err := l.Acquire(bg, sets[i%len(sets)], 500)
			if err != nil {
				b.Fatal(err)
			}
			tk.Release(450)
		}
	})
}
