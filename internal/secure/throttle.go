package secure

import (
	"sync"
	"time"
)

// throttleMaxEntries bounds the memory used by a Throttle (one entry per tracked key).
const throttleMaxEntries = 16384

// Throttle implements login throttling for the admin plane: after maxFails failures within window for
// a given key (client IP), Allow returns false until lockout elapses. Memory is bounded: expired
// entries are swept and, under pressure, the entries closest to expiry are evicted first.
type Throttle struct {
	mu       sync.Mutex
	maxFails int
	window   time.Duration
	lockout  time.Duration
	max      int
	entries  map[string]*throttleEntry
	now      func() time.Time // injectable for tests
	swept    time.Time        // last full sweep of expired entries
}

type throttleEntry struct {
	fails       int
	windowStart time.Time
	lockedUntil time.Time
}

// NewThrottle builds a Throttle. Non-positive arguments fall back to 5 failures / 5 min / 15 min.
func NewThrottle(maxFails int, window, lockout time.Duration) *Throttle {
	if maxFails <= 0 {
		maxFails = 5
	}
	if window <= 0 {
		window = 5 * time.Minute
	}
	if lockout <= 0 {
		lockout = 15 * time.Minute
	}
	return &Throttle{
		maxFails: maxFails, window: window, lockout: lockout,
		max: throttleMaxEntries, entries: make(map[string]*throttleEntry), now: time.Now,
	}
}

// Allow reports whether key may attempt a login now.
func (t *Throttle) Allow(key string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.entries[key]
	if e == nil {
		return true
	}
	now := t.now()
	if now.Before(e.lockedUntil) {
		return false
	}
	if t.expired(e, now) {
		delete(t.entries, key)
	}
	return true
}

// Fail records a failed attempt for key; reaching maxFails within window starts the lockout.
func (t *Throttle) Fail(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	if now.Sub(t.swept) >= t.window { // periodic sweep so idle entries do not linger
		t.swept = now
		for k, e := range t.entries {
			if t.expired(e, now) {
				delete(t.entries, k)
			}
		}
	}
	e := t.entries[key]
	if e == nil {
		if len(t.entries) >= t.max {
			t.evict(now)
		}
		e = &throttleEntry{windowStart: now}
		t.entries[key] = e
	}
	if now.Before(e.lockedUntil) {
		return // already locked; do not extend the lockout indefinitely
	}
	if now.Sub(e.windowStart) > t.window {
		e.fails, e.windowStart = 0, now
	}
	e.fails++
	if e.fails >= t.maxFails {
		e.fails = 0
		e.lockedUntil = now.Add(t.lockout)
	}
}

// Success clears the failure history of key (an active lockout is not lifted: a correct password
// guessed during lockout must not be distinguishable — callers should not even verify while locked).
func (t *Throttle) Success(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if e := t.entries[key]; e != nil && !t.now().Before(e.lockedUntil) {
		delete(t.entries, key)
	}
}

func (t *Throttle) expired(e *throttleEntry, now time.Time) bool {
	return !now.Before(e.lockedUntil) && now.Sub(e.windowStart) > t.window
}

// expiry is the moment an entry stops carrying any state.
func (t *Throttle) expiry(e *throttleEntry) time.Time {
	x := e.windowStart.Add(t.window)
	if e.lockedUntil.After(x) {
		return e.lockedUntil
	}
	return x
}

// evict frees room for ~1/8 of the capacity: expired entries first, then entries that are not locked
// (they hold the least valuable state), then locked entries closest to expiry (picked from a bounded
// random sample so that a flood of distinct keys stays O(1) amortised per insert).
func (t *Throttle) evict(now time.Time) {
	for k, e := range t.entries {
		if t.expired(e, now) {
			delete(t.entries, k)
		}
	}
	if len(t.entries) < t.max {
		return
	}
	target := t.max - t.max/8
	for k, e := range t.entries {
		if len(t.entries) <= target {
			return
		}
		if !now.Before(e.lockedUntil) {
			delete(t.entries, k)
		}
	}
	for len(t.entries) > target {
		var victim string
		var best time.Time
		n := 0
		for k, e := range t.entries { // random sample of up to 64 entries (map iteration order is randomised)
			if x := t.expiry(e); n == 0 || x.Before(best) {
				victim, best = k, x
			}
			if n++; n >= 64 {
				break
			}
		}
		delete(t.entries, victim)
	}
}
