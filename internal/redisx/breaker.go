package redisx

import (
	"sync/atomic"
	"time"
)

// Breaker is a minimal lock-free circuit breaker for optional redis dependencies.
//
// After Threshold consecutive failures it opens for Cooldown: Allow returns false so callers skip redis
// entirely (no dial / timeout latency). When the cooldown elapses exactly one caller is let through as a
// probe per cooldown period; its Success closes the breaker, its Failure re-opens it.
// The zero value is not usable; call NewBreaker.
type Breaker struct {
	threshold int32
	cooldown  int64 // nanoseconds
	failures  atomic.Int32
	openUntil atomic.Int64 // unix nanos; 0 = closed
	now       func() time.Time
}

// NewBreaker returns a breaker that opens after threshold consecutive failures for cooldown.
func NewBreaker(threshold int, cooldown time.Duration) *Breaker {
	if threshold < 1 {
		threshold = 1
	}
	if cooldown <= 0 {
		cooldown = time.Second
	}
	return &Breaker{threshold: int32(threshold), cooldown: int64(cooldown), now: time.Now}
}

// Allow reports whether the caller may talk to redis now.
func (b *Breaker) Allow() bool {
	until := b.openUntil.Load()
	if until == 0 {
		return true
	}
	now := b.now().UnixNano()
	if now < until {
		return false
	}
	// Half-open: the caller that wins the CAS becomes the probe, everybody else keeps skipping
	// until the probe reports back (or another cooldown passes).
	return b.openUntil.CompareAndSwap(until, now+b.cooldown)
}

// Success records a successful call and closes the breaker.
func (b *Breaker) Success() {
	if b.failures.Load() != 0 {
		b.failures.Store(0)
	}
	if b.openUntil.Load() != 0 {
		b.openUntil.Store(0)
	}
}

// Failure records a failed call; it returns true when this failure opened (or re-opened) the breaker.
func (b *Breaker) Failure() bool {
	if b.failures.Add(1) >= b.threshold {
		b.openUntil.Store(b.now().UnixNano() + b.cooldown)
		return true
	}
	return false
}

// Open reports whether the breaker is currently rejecting calls.
func (b *Breaker) Open() bool {
	until := b.openUntil.Load()
	return until != 0 && b.now().UnixNano() < until
}
