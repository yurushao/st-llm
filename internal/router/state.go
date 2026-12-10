package router

import (
	"math"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"stllm/internal/core"
)

// state is the mutable runtime state of one deployment. It is keyed by Deployment.ID and
// survives Update calls, so cooldowns, counters and latency are preserved across hot reloads.
// Hot-path fields are atomics; mu only guards window rotation, cooldown transitions and lastErr.
type state struct {
	inflight  atomic.Int64
	successes atomic.Int64
	failures  atomic.Int64
	coolUntil atomic.Int64  // unix nanos; 0 = not in cooldown
	ewma      atomic.Uint64 // float64 bits of the latency EWMA in nanoseconds; 0 = no sample yet

	// Fixed one-minute window (rotating counters).
	minute atomic.Int64 // unix minute the counters below belong to
	rpm    atomic.Int64
	tpm    atomic.Int64
	fails  atomic.Int64 // counted failures in the window (reset when a cooldown starts)

	mu        sync.Mutex
	lastErr   string
	lastErrAt time.Time
}

// roll rotates the minute window when the clock moved to another minute.
func (s *state) roll(minute int64) {
	if s.minute.Load() == minute {
		return
	}
	s.mu.Lock()
	if s.minute.Load() != minute {
		s.rpm.Store(0)
		s.tpm.Store(0)
		s.fails.Store(0)
		s.minute.Store(minute)
	}
	s.mu.Unlock()
}

// settle replaces the tokens reserved at attempt start (est) with the actual amount.
// When the window rotated in between, the reservation is already gone and the actual
// tokens are attributed to the current window.
func (s *state) settle(startMinute, nowMinute, est, actual int64) {
	s.roll(nowMinute)
	delta := actual
	if startMinute == nowMinute {
		delta = actual - est
	}
	if delta != 0 {
		s.tpm.Add(delta)
	}
}

func (s *state) tpmUsed() int64 {
	if v := s.tpm.Load(); v > 0 {
		return v
	}
	return 0
}

func (s *state) latency() float64 { return math.Float64frombits(s.ewma.Load()) }

const ewmaAlpha = 0.2

func (s *state) observeLatency(d time.Duration) {
	v := float64(d)
	if v < 1 {
		v = 1 // keep "has a sample" distinguishable from "untested"
	}
	for {
		old := s.ewma.Load()
		nv := v
		if old != 0 {
			nv = math.Float64frombits(old)*(1-ewmaAlpha) + v*ewmaAlpha
		}
		if s.ewma.CompareAndSwap(old, math.Float64bits(nv)) {
			return
		}
	}
}

const maxLastErrBytes = 512

func (s *state) setLastErr(msg string, at time.Time) {
	if len(msg) > maxLastErrBytes {
		n := maxLastErrBytes
		for n > 0 && !utf8.RuneStart(msg[n]) {
			n--
		}
		msg = msg[:n] + "..."
	}
	s.mu.Lock()
	s.lastErr = msg
	s.lastErrAt = at
	s.mu.Unlock()
}

// entry binds an immutable deployment to its long-lived state.
type entry struct {
	dep *core.Deployment
	st  *state
}

// rng wraps the random source. An injected *rand.Rand is not goroutine-safe and is
// guarded by a mutex; without one the lock-free global generator is used.
type rng struct {
	mu sync.Mutex
	r  *rand.Rand
}

func (g *rng) int64n(n int64) int64 {
	if n <= 1 {
		return 0
	}
	if g.r == nil {
		return rand.Int64N(n)
	}
	g.mu.Lock()
	v := g.r.Int64N(n)
	g.mu.Unlock()
	return v
}

func (g *rng) intn(n int) int { return int(g.int64n(int64(n))) }
