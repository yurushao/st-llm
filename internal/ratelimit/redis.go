package ratelimit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"

	"stllm/internal/core"
	"stllm/internal/redisx"
)

// Redis data model (all keys carry the hash tag {rl}, so every key of the limiter maps to the same cluster
// slot and the multi-key scripts are cluster-safe; the tag is harmless on single-node and sentinel setups):
//
//	<prefix>{rl}:c:<scope>   hash   w=<window index> pr/cr=<requests prev/cur> pt/ct=<tokens prev/cur>
//	                                 TTL 2 windows + 1s
//	<prefix>{rl}:p:<scope>   zset   member=<ticket id> score=<slot expiry, ms, server clock>
//	                                 TTL slot TTL + 1s
//	<prefix>{rl}:f:<scope>   hash   fixed-window algorithm only (it does not use the c: hash):
//	                                 s=<window start, ms, server clock> r=<requests> t=<tokens>
//	                                 TTL until the window closes + 1s
//
// The two algorithms keep their counters under different keys on purpose: replicas that were (mis)configured
// with different rate_limit.algorithm values then enforce their own view instead of corrupting each other's
// counters. They would not share RPM/TPM counts though, so every replica must use the same algorithm.
//
// Clock: scripts use the redis server clock (TIME), so gateway replicas need no clock synchronisation.
// This requires redis >= 5 (effect replication of scripts). On a redis failover the new master's clock
// applies; a skew between masters only shifts window boundaries by that amount once.
//
// Concurrency slots: a slot expires slotTTL (60s) after its last refresh. While a ticket is alive its
// limiter refreshes the slot every slotTTL/3, so requests may run for any duration. If a replica crashes
// its slots stop being refreshed and are reclaimed at most slotTTL (60s) after their last refresh.
// A redis outage longer than slotTTL also expires the slots of healthy replicas (they are not resurrected),
// which can over-admit until those requests finish.

const (
	defaultSlotTTL  = 60 * time.Second
	releaseTimeout  = 2 * time.Second
	refreshChunk    = 256
	breakerFailures = 5
	breakerCooldown = 2 * time.Second
	logEvery        = 10 * time.Second
)

// acquireScript — KEYS: per scope {counter hash, slot zset}.
// ARGV: window ms, estimated tokens, ticket id, slot ttl ms, then per scope {rpm, tpm, max parallel}.
// Returns {0, scope index, kind, retry ms} or {1, window index, elapsed ms, per scope {used req, used tok}}.
var acquireScript = redis.NewScript(`
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local W = tonumber(ARGV[1])
local est = tonumber(ARGV[2])
local id = ARGV[3]
local ttl = tonumber(ARGV[4])
local n = #KEYS / 2
local win = math.floor(now / W)
local elapsed = now - win * W
local frac = 1 - elapsed / W
local function I(x) return string.format('%.0f', x) end
local function retry(prev, cur, budget)
  if cur <= budget and prev > 0 then
    return W * (1 - (budget - cur) / prev) - elapsed
  end
  local r = W - elapsed
  if cur > budget then r = r + W * (1 - budget / cur) end
  return r
end
local st = {}
for i = 1, n do
  local a = 4 + (i - 1) * 3
  local rpm, tpm, par = tonumber(ARGV[a + 1]), tonumber(ARGV[a + 2]), tonumber(ARGV[a + 3])
  local pr, cr, pt, ct = 0, 0, 0, 0
  if rpm > 0 or tpm > 0 then
    local h = redis.call('HMGET', KEYS[2 * i - 1], 'w', 'pr', 'cr', 'pt', 'ct')
    local w = tonumber(h[1])
    if w == win then
      pr, cr, pt, ct = tonumber(h[2]) or 0, tonumber(h[3]) or 0, tonumber(h[4]) or 0, tonumber(h[5]) or 0
    elseif w == win - 1 then
      pr, pt = tonumber(h[3]) or 0, tonumber(h[5]) or 0
    end
    if rpm > 0 and pr * frac + cr + 1 > rpm then
      return {0, i, 1, math.ceil(retry(pr, cr, rpm - 1))}
    end
    if tpm > 0 and pt * frac + ct >= tpm then
      return {0, i, 2, math.ceil(retry(pt, ct, tpm)) + 1}
    end
  end
  if par > 0 then
    redis.call('ZREMRANGEBYSCORE', KEYS[2 * i], '-inf', I(now))
    if redis.call('ZCARD', KEYS[2 * i]) >= par then
      return {0, i, 3, 1000}
    end
  end
  st[i] = {rpm, tpm, par, pr, cr, pt, ct}
end
local out = {1, win, elapsed}
for i = 1, n do
  local s = st[i]
  if s[1] > 0 or s[2] > 0 then
    local cr, ct = s[5] + 1, s[7] + est
    redis.call('HSET', KEYS[2 * i - 1], 'w', I(win), 'pr', I(s[4]), 'cr', I(cr), 'pt', I(s[6]), 'ct', I(ct))
    redis.call('PEXPIRE', KEYS[2 * i - 1], I(2 * W + 1000))
    out[#out + 1] = math.ceil(s[4] * frac + cr)
    out[#out + 1] = math.ceil(s[6] * frac + ct)
  else
    out[#out + 1] = 0
    out[#out + 1] = 0
  end
  if s[3] > 0 then
    redis.call('ZADD', KEYS[2 * i], I(now + ttl), id)
    redis.call('PEXPIRE', KEYS[2 * i], I(ttl + 1000))
  end
end
return out
`)

// acquireFixedScript is acquireScript for the fixed-window algorithm (see the package comment). KEYS and ARGV
// as acquireScript, with the f: hash in place of the c: hash.
// Returns {0, scope index, kind, retry ms} or {1, now ms, per scope {requests, tokens, window start ms, ms
// until the window closes}}. A window is opened (and charged) only when every scope admits the request.
var acquireFixedScript = redis.NewScript(`
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local W = tonumber(ARGV[1])
local est = tonumber(ARGV[2])
local id = ARGV[3]
local ttl = tonumber(ARGV[4])
local n = #KEYS / 2
local function I(x) return string.format('%.0f', x) end
local st = {}
for i = 1, n do
  local a = 4 + (i - 1) * 3
  local rpm, tpm, par = tonumber(ARGV[a + 1]), tonumber(ARGV[a + 2]), tonumber(ARGV[a + 3])
  local s, r, k = now, 0, 0
  if rpm > 0 or tpm > 0 then
    local h = redis.call('HMGET', KEYS[2 * i - 1], 's', 'r', 't')
    local hs = tonumber(h[1])
    if hs and now - hs < W and hs - now < W then
      s, r, k = hs, tonumber(h[2]) or 0, tonumber(h[3]) or 0
    end
    if rpm > 0 and r + 1 > rpm then
      return {0, i, 1, s + W - now}
    end
    if tpm > 0 and k >= tpm then
      return {0, i, 2, s + W - now}
    end
  end
  if par > 0 then
    redis.call('ZREMRANGEBYSCORE', KEYS[2 * i], '-inf', I(now))
    if redis.call('ZCARD', KEYS[2 * i]) >= par then
      return {0, i, 3, 1000}
    end
  end
  st[i] = {rpm, tpm, par, s, r, k}
end
local out = {1, now}
for i = 1, n do
  local x = st[i]
  if x[1] > 0 or x[2] > 0 then
    local r, k = x[5] + 1, x[6] + est
    local left = x[4] + W - now
    redis.call('HSET', KEYS[2 * i - 1], 's', I(x[4]), 'r', I(r), 't', I(k))
    redis.call('PEXPIRE', KEYS[2 * i - 1], I(left + 1000))
    out[#out + 1] = r
    out[#out + 1] = k
    out[#out + 1] = x[4]
    out[#out + 1] = left
  else
    out[#out + 1] = 0
    out[#out + 1] = 0
    out[#out + 1] = 0
    out[#out + 1] = 0
  end
  if x[3] > 0 then
    redis.call('ZADD', KEYS[2 * i], I(now + ttl), id)
    redis.call('PEXPIRE', KEYS[2 * i], I(ttl + 1000))
  end
end
return out
`)

// releaseFixedScript — KEYS as acquireFixedScript. ARGV: token delta (actual - estimate), ticket id, then per
// scope {flags (1 = counters charged, 2 = slot held), start of the window that was charged}. The correction
// is applied only while that window is still the scope's open one.
var releaseFixedScript = redis.NewScript(`
local delta = tonumber(ARGV[1])
local id = ARGV[2]
local n = #KEYS / 2
for i = 1, n do
  local flags = tonumber(ARGV[2 * i + 1])
  if flags % 2 == 1 and delta ~= 0 then
    local ck = KEYS[2 * i - 1]
    if redis.call('HGET', ck, 's') == ARGV[2 * i + 2] then
      if redis.call('HINCRBY', ck, 't', string.format('%.0f', delta)) < 0 then
        redis.call('HSET', ck, 't', '0')
      end
    end
  end
  if flags >= 2 then
    redis.call('ZREM', KEYS[2 * i], id)
  end
end
return 1
`)

// releaseScript — KEYS as acquireScript. ARGV: token delta (actual - estimate), window index of the
// acquire, ticket id, then per scope flags (1 = counters charged, 2 = slot held).
var releaseScript = redis.NewScript(`
local delta = tonumber(ARGV[1])
local win = tonumber(ARGV[2])
local id = ARGV[3]
local n = #KEYS / 2
for i = 1, n do
  local flags = tonumber(ARGV[3 + i])
  if flags % 2 == 1 and delta ~= 0 then
    local ck = KEYS[2 * i - 1]
    local w = tonumber(redis.call('HGET', ck, 'w'))
    local f = nil
    if w == win then f = 'ct' elseif w == win + 1 then f = 'pt' end
    if f then
      if redis.call('HINCRBY', ck, f, string.format('%.0f', delta)) < 0 then
        redis.call('HSET', ck, f, '0')
      end
    end
  end
  if flags >= 2 then
    redis.call('ZREM', KEYS[2 * i], id)
  end
end
return 1
`)

// refreshScript — KEYS: slot zsets. ARGV: slot ttl ms, then one ticket id per key.
// XX: a slot that was released (or already expired) is never resurrected.
var refreshScript = redis.NewScript(`
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local ttl = tonumber(ARGV[1])
local exp = string.format('%.0f', now + ttl)
local pttl = string.format('%.0f', ttl + 1000)
for i = 1, #KEYS do
  redis.call('ZADD', KEYS[i], 'XX', exp, ARGV[1 + i])
  redis.call('PEXPIRE', KEYS[i], pttl)
end
return 1
`)

type redisLimiter struct {
	client   redis.UniversalClient
	prefix   string
	failOpen bool
	logger   *slog.Logger
	mem      *memory // fail-open fallback
	breaker  *redisx.Breaker
	windowMs int64
	fixed    bool // AlgorithmFixed
	slotTTL  time.Duration

	idPrefix string
	idSeq    atomic.Uint64
	lastLog  atomic.Int64

	mu   sync.Mutex
	live map[*redisTicket]struct{} // tickets holding concurrency slots

	stop    chan struct{}
	done    chan struct{}
	closing sync.Once
}

// NewRedis shares counters across gateway replicas. See the comment at the top of this file for the data
// model, the clock source and the bound on leaked concurrency slots.
//
// One Acquire is one round trip (EVALSHA, falling back to EVAL when the script cache was flushed) and is
// atomic across all scopes of the call; Release is one round trip as well.
//
// If redis errors: failOpen=true falls back to a local memory limiter for that call (each replica then
// enforces the limits on its own, and the failure is logged at most once every 10s); failOpen=false returns
// 503. After 5 consecutive failures a circuit breaker skips redis for 2s at a time, so a dead redis does not
// add latency to every request. A cancelled or expired ctx is returned as is and is not counted as a
// redis failure.
//
// The limiter does not own client: Close stops the background slot refresher but leaves client open.
func NewRedis(client redis.UniversalClient, prefix string, failOpen bool, logger *slog.Logger) Limiter {
	return newRedis(client, prefix, failOpen, logger, Window, defaultSlotTTL, AlgorithmSliding)
}

// NewRedisWith is NewRedis with an explicit windowing algorithm (see the package comment). The fail-open
// memory fallback uses the same algorithm. All replicas sharing a redis must be configured alike.
func NewRedisWith(client redis.UniversalClient, prefix string, failOpen bool, logger *slog.Logger, alg Algorithm) Limiter {
	return newRedis(client, prefix, failOpen, logger, Window, defaultSlotTTL, alg)
}

func newRedis(client redis.UniversalClient, prefix string, failOpen bool, logger *slog.Logger, window, slotTTL time.Duration, alg Algorithm) *redisLimiter {
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	l := &redisLimiter{
		client: client,
		// Braces in the prefix would hijack the hash tag.
		prefix:   strings.NewReplacer("{", "", "}", "").Replace(prefix) + "{rl}:",
		failOpen: failOpen,
		logger:   logger,
		mem:      newMemory(window, defaultJanitorInterval, alg),
		breaker:  redisx.NewBreaker(breakerFailures, breakerCooldown),
		windowMs: window.Milliseconds(),
		fixed:    alg == AlgorithmFixed,
		slotTTL:  slotTTL,
		idPrefix: hex.EncodeToString(rnd[:]) + "-",
		live:     make(map[*redisTicket]struct{}),
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
	}
	go l.refresher()
	return l
}

func (l *redisLimiter) Close() error {
	l.closing.Do(func() {
		close(l.stop)
		<-l.done
		_ = l.mem.Close()
	})
	return nil
}

func (l *redisLimiter) logf(msg string, err error) {
	if l.logger == nil {
		return
	}
	now := time.Now().UnixNano()
	last := l.lastLog.Load()
	if now-last < int64(logEvery) || !l.lastLog.CompareAndSwap(last, now) {
		return
	}
	l.logger.Warn(msg, "component", "ratelimit", "fail_open", l.failOpen, "error", err)
}

var errBreakerOpen = errors.New("ratelimit: redis circuit breaker open")

// fallback handles a redis failure according to the failOpen policy.
func (l *redisLimiter) fallback(ctx context.Context, limits []Limit, estTokens int64, cause error) (Ticket, error) {
	if l.failOpen {
		l.logf("redis rate limiter unavailable, falling back to per-instance limits", cause)
		return l.mem.Acquire(ctx, limits, estTokens)
	}
	l.logf("redis rate limiter unavailable, rejecting requests", cause)
	e := core.NewError(http.StatusServiceUnavailable, core.CodeInternal, "限流服务暂时不可用，请稍后重试")
	e.RetryAfter = time.Second
	e.Cause = cause
	return nil, e
}

type redisTicket struct {
	l        *redisLimiter
	info     Info
	keys     []string
	flags    []uint8 // per scope: 1 = counters charged, 2 = slot held
	starts   []int64 // fixed windows: per scope, start (ms) of the window that was charged
	id       string
	win      int64 // sliding: index of the window that was charged
	est      int64
	slots    bool
	released atomic.Bool
}

func (t *redisTicket) Info() Info { return t.info }

func (t *redisTicket) Release(actualTokens int64) {
	if !t.released.CompareAndSwap(false, true) {
		return
	}
	l := t.l
	if t.slots {
		// Stop refreshing first; from here on the slot disappears either by ZREM below or by its TTL.
		l.mu.Lock()
		delete(l.live, t)
		l.mu.Unlock()
	}
	if actualTokens < 0 {
		actualTokens = 0
	}
	delta := actualTokens - t.est
	if delta == 0 && !t.slots {
		return // nothing to correct, nothing to free
	}
	if !l.breaker.Allow() {
		return // redis is down: the slot expires by TTL, the token correction is dropped
	}
	script := releaseScript
	args := make([]any, 0, 3+2*len(t.flags))
	if l.fixed {
		script = releaseFixedScript
		args = append(args, delta, t.id)
		for i, f := range t.flags {
			args = append(args, int(f), strconv.FormatInt(t.starts[i], 10))
		}
	} else {
		args = append(args, delta, t.win, t.id)
		for _, f := range t.flags {
			args = append(args, int(f))
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), releaseTimeout)
	defer cancel()
	if err := script.Run(ctx, l.client, t.keys, args...).Err(); err != nil {
		l.breaker.Failure()
		l.logf("redis rate limiter release failed", err)
		return
	}
	l.breaker.Success()
}

func (l *redisLimiter) Acquire(ctx context.Context, limits []Limit, estTokens int64) (Ticket, error) {
	var lbuf [inlineScopes]Limit
	ls := normalize(limits, lbuf[:0])
	if len(ls) == 0 {
		return noopTicket{}, nil
	}
	if estTokens < 0 {
		estTokens = 0
	}
	if !l.breaker.Allow() {
		return l.fallback(ctx, limits, estTokens, errBreakerOpen)
	}

	t := &redisTicket{
		l:     l,
		info:  noLimitInfo,
		keys:  make([]string, 0, 2*len(ls)),
		flags: make([]uint8, len(ls)),
		id:    l.idPrefix + strconv.FormatUint(l.idSeq.Add(1), 36),
		est:   estTokens,
	}
	args := make([]any, 0, 4+3*len(ls))
	args = append(args, l.windowMs, estTokens, t.id, l.slotTTL.Milliseconds())
	script, counters := acquireScript, "c:"
	if l.fixed {
		script, counters = acquireFixedScript, "f:"
	}
	for i := range ls {
		s := &ls[i]
		t.keys = append(t.keys, l.prefix+counters+s.Scope, l.prefix+"p:"+s.Scope)
		args = append(args, s.RPM, s.TPM, s.MaxParallel)
		if s.RPM > 0 || s.TPM > 0 {
			t.flags[i] |= 1
		}
		if s.MaxParallel > 0 {
			t.flags[i] |= 2
			t.slots = true
		}
	}

	res, err := script.Run(ctx, l.client, t.keys, args...).Int64Slice()
	if err != nil {
		if cerr := ctx.Err(); cerr != nil {
			return nil, cerr // the caller went away; not redis' fault
		}
		l.breaker.Failure()
		return l.fallback(ctx, limits, estTokens, err)
	}
	l.breaker.Success()

	if len(res) >= 4 && res[0] == 0 {
		idx, kind := int(res[1])-1, int(res[2])
		if idx < 0 || idx >= len(ls) || kind < kindRPM || kind > kindParallel {
			return l.fallback(ctx, limits, estTokens, errors.New("ratelimit: malformed script reply"))
		}
		return nil, limitError(ls[idx].Scope, kind, limitOf(&ls[idx], kind), retryDuration(res[3]))
	}
	if l.fixed {
		if len(res) != 2+4*len(ls) || res[0] != 1 {
			return l.fallback(ctx, limits, estTokens, errors.New("ratelimit: malformed script reply"))
		}
		t.starts = make([]int64, len(ls))
		for i := range ls {
			r := res[2+4*i:]
			t.starts[i] = r[2]
			addInfo(&t.info, &ls[i], r[0], r[1], time.Duration(r[3])*time.Millisecond)
		}
	} else {
		if len(res) != 3+2*len(ls) || res[0] != 1 {
			return l.fallback(ctx, limits, estTokens, errors.New("ratelimit: malformed script reply"))
		}
		t.win = res[1]
		reset := time.Duration(l.windowMs-res[2]) * time.Millisecond
		for i := range ls {
			addInfo(&t.info, &ls[i], res[3+2*i], res[4+2*i], reset)
		}
	}
	if t.slots {
		l.mu.Lock()
		l.live[t] = struct{}{}
		l.mu.Unlock()
	}
	return t, nil
}

func (l *redisLimiter) refresher() {
	defer close(l.done)
	every := l.slotTTL / 3
	if every <= 0 {
		every = time.Second
	}
	tk := time.NewTicker(every)
	defer tk.Stop()
	for {
		select {
		case <-l.stop:
			return
		case <-tk.C:
			ctx, cancel := context.WithTimeout(context.Background(), every)
			l.refresh(ctx)
			cancel()
		}
	}
}

// refresh extends the expiry of the concurrency slots held by live tickets.
func (l *redisLimiter) refresh(ctx context.Context) {
	l.mu.Lock()
	if len(l.live) == 0 {
		l.mu.Unlock()
		return
	}
	keys := make([]string, 0, len(l.live))
	ids := make([]any, 0, len(l.live))
	for t := range l.live {
		for i, f := range t.flags {
			if f&2 != 0 {
				keys = append(keys, t.keys[2*i+1])
				ids = append(ids, t.id)
			}
		}
	}
	l.mu.Unlock()

	if !l.breaker.Allow() {
		return
	}
	ttl := l.slotTTL.Milliseconds()
	for len(keys) > 0 {
		n := min(len(keys), refreshChunk)
		args := make([]any, 0, n+1)
		args = append(args, ttl)
		args = append(args, ids[:n]...)
		if err := refreshScript.Run(ctx, l.client, keys[:n], args...).Err(); err != nil {
			l.breaker.Failure()
			l.logf("redis rate limiter slot refresh failed", err)
			return
		}
		keys, ids = keys[n:], ids[n:]
	}
	l.breaker.Success()
}
