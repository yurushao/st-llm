package ratelimit

import (
	"context"
	"hash/maphash"
	"math"
	"math/bits"
	"sync"
	"sync/atomic"
	"time"
)

const (
	memShards              = 64 // must stay <= 64: the set of shards to lock is a uint64 bitmask
	defaultJanitorInterval = time.Minute
)

// entry is the state of one scope. It is guarded by its shard's mutex.
type entry struct {
	sh *memShard
	// win identifies the window cur* belongs to: its index (sliding) or its start in unix ms (fixed, where
	// prev* stay unused).
	win      int64
	prevReq  int64
	curReq   int64
	prevTok  int64
	curTok   int64
	inflight int64
}

// roll moves the entry forward to window win.
func (e *entry) roll(win int64) {
	if e.win == win {
		return
	}
	if e.win == win-1 {
		e.prevReq, e.prevTok = e.curReq, e.curTok
	} else {
		e.prevReq, e.prevTok = 0, 0
	}
	e.curReq, e.curTok = 0, 0
	e.win = win
}

type memShard struct {
	mu sync.Mutex
	m  map[string]*entry
	_  [40]byte // keep neighbouring shard mutexes on different cache lines
}

type memory struct {
	shards   [memShards]memShard
	seed     maphash.Seed
	windowMs int64
	fixed    bool // AlgorithmFixed
	now      func() time.Time
	stop     chan struct{}
	done     chan struct{}
	closing  sync.Once
}

// NewMemory returns an in-process Limiter.
//
// State lives in 64 shards (scope hash → shard), each with its own mutex; an Acquire locks the shards of
// its scopes in ascending order, so calls on unrelated scopes do not contend and multi-scope calls cannot
// deadlock. A scope costs one small struct; scopes that were idle for two windows and have nothing in
// flight are removed by a janitor goroutine, which Close stops. Acquire allocates only the ticket.
//
// A ticket that is never released keeps its concurrency slot forever: callers must release with defer.
func NewMemory() Limiter { return newMemory(Window, defaultJanitorInterval, AlgorithmSliding) }

// NewMemoryWith is NewMemory with an explicit windowing algorithm (see the package comment).
func NewMemoryWith(alg Algorithm) Limiter { return newMemory(Window, defaultJanitorInterval, alg) }

func newMemory(window, janitorEvery time.Duration, alg Algorithm) *memory {
	m := &memory{
		seed:     maphash.MakeSeed(),
		windowMs: window.Milliseconds(),
		fixed:    alg == AlgorithmFixed,
		now:      time.Now,
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
	}
	for i := range m.shards {
		m.shards[i].m = make(map[string]*entry)
	}
	go m.janitor(janitorEvery)
	return m
}

func (m *memory) Close() error {
	m.closing.Do(func() {
		close(m.stop)
		<-m.done
	})
	return nil
}

func (m *memory) janitor(every time.Duration) {
	defer close(m.done)
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-m.stop:
			return
		case <-t.C:
			m.sweep()
		}
	}
}

// sweep removes scopes whose counters no longer influence any decision. It returns how many were removed.
func (m *memory) sweep() int {
	removed := 0
	for i := range m.shards {
		sh := &m.shards[i]
		sh.mu.Lock()
		// Read the clock under the lock so a concurrent Acquire cannot be ahead of us.
		now := m.now().UnixMilli()
		win := now / m.windowMs
		for k, e := range sh.m {
			stale := e.win < win-1
			if m.fixed {
				stale = fixedLapsed(e.win, now, m.windowMs)
			}
			if e.inflight == 0 && stale {
				delete(sh.m, k)
				removed++
			}
		}
		sh.mu.Unlock()
	}
	return removed
}

// scopes returns the number of tracked scopes (tests, diagnostics).
func (m *memory) scopes() int {
	n := 0
	for i := range m.shards {
		sh := &m.shards[i]
		sh.mu.Lock()
		n += len(sh.m)
		sh.mu.Unlock()
	}
	return n
}

func (m *memory) lock(mask uint64) {
	for mask != 0 {
		i := bits.TrailingZeros64(mask)
		m.shards[i].mu.Lock()
		mask &= mask - 1
	}
}

func (m *memory) unlock(mask uint64) {
	for mask != 0 {
		i := bits.TrailingZeros64(mask)
		m.shards[i].mu.Unlock()
		mask &= mask - 1
	}
}

type memItem struct {
	e       *entry
	win     int64 // fixed windows: start of the window that was charged
	counted bool  // RPM/TPM counters were charged
	slot    bool  // a concurrency slot is held
}

type memTicket struct {
	info     Info
	win      int64 // sliding: index of the window that was charged
	est      int64
	fixed    bool
	released atomic.Bool
	items    []memItem
	inline   [4]memItem
}

func (t *memTicket) Info() Info { return t.info }

func (t *memTicket) Release(actualTokens int64) {
	if !t.released.CompareAndSwap(false, true) {
		return
	}
	if actualTokens < 0 {
		actualTokens = 0
	}
	delta := actualTokens - t.est
	for i := range t.items {
		it := &t.items[i]
		e := it.e
		// The entry may have been swept from the map meanwhile (only possible when it held no slot and its
		// counters were stale); adjusting the orphan is then harmless.
		e.sh.mu.Lock()
		if it.counted && delta != 0 {
			switch {
			case t.fixed:
				// Only the window that was charged is corrected; once it lapsed its usage is forgotten anyway.
				if e.win == it.win {
					e.curTok = max(e.curTok+delta, 0)
				}
			case e.win == t.win:
				e.curTok = max(e.curTok+delta, 0)
			case e.win == t.win+1:
				e.prevTok = max(e.prevTok+delta, 0)
			}
		}
		if it.slot && e.inflight > 0 {
			e.inflight--
		}
		e.sh.mu.Unlock()
	}
}

func (m *memory) Acquire(_ context.Context, limits []Limit, estTokens int64) (Ticket, error) {
	var lbuf [inlineScopes]Limit
	ls := normalize(limits, lbuf[:0])
	if len(ls) == 0 {
		return noopTicket{}, nil
	}
	if estTokens < 0 {
		estTokens = 0
	}

	var sbuf [inlineScopes]*memShard
	shs := sbuf[:0]
	var mask uint64
	for i := range ls {
		idx := maphash.String(m.seed, ls[i].Scope) % memShards
		shs = append(shs, &m.shards[idx])
		mask |= 1 << idx
	}

	m.lock(mask)
	// The clock is read under the locks so that window indexes never go backwards for an entry.
	now := m.now().UnixMilli()
	win := now / m.windowMs
	elapsed := now - win*m.windowMs

	// Phase 1: check everything without charging anything.
	var ebuf [inlineScopes]*entry
	es := ebuf[:0]
	for i := range ls {
		l := &ls[i]
		e := shs[i].m[l.Scope]
		es = append(es, e)
		if e == nil {
			continue // a fresh scope cannot violate a positive limit
		}
		kind, retry := 0, int64(0)
		if m.fixed {
			// Nothing is mutated here: a window is only opened in phase 2, by an admitted request.
			var req, tok int64
			open := !fixedLapsed(e.win, now, m.windowMs)
			if open {
				req, tok = e.curReq, e.curTok
			}
			left := e.win + m.windowMs - now // only meaningful (and then >= 1) while the window is open
			switch {
			case l.RPM > 0 && req+1 > l.RPM:
				kind, retry = kindRPM, left
			case l.TPM > 0 && tok >= l.TPM:
				kind, retry = kindTPM, left
			case l.MaxParallel > 0 && e.inflight >= int64(l.MaxParallel):
				kind, retry = kindParallel, parallelRetryAfter.Milliseconds()
			}
		} else {
			e.roll(win)
			switch {
			case l.RPM > 0 && weighted(e.prevReq, e.curReq, elapsed, m.windowMs)+1 > float64(l.RPM):
				kind, retry = kindRPM, retryMs(e.prevReq, e.curReq, l.RPM-1, elapsed, m.windowMs)
			case l.TPM > 0 && weighted(e.prevTok, e.curTok, elapsed, m.windowMs) >= float64(l.TPM):
				kind, retry = kindTPM, retryMs(e.prevTok, e.curTok, l.TPM, elapsed, m.windowMs)+1
			case l.MaxParallel > 0 && e.inflight >= int64(l.MaxParallel):
				kind, retry = kindParallel, parallelRetryAfter.Milliseconds()
			}
		}
		if kind != 0 {
			m.unlock(mask)
			return nil, limitError(l.Scope, kind, limitOf(l, kind), retryDuration(retry))
		}
	}

	// Phase 2: charge.
	t := &memTicket{info: noLimitInfo, win: win, est: estTokens, fixed: m.fixed}
	t.items = t.inline[:0]
	reset := time.Duration(m.windowMs-elapsed) * time.Millisecond
	for i := range ls {
		l := &ls[i]
		e := es[i]
		if e == nil {
			e = &entry{sh: shs[i], win: win}
			if m.fixed {
				e.win = now
			}
			shs[i].m[l.Scope] = e
		}
		it := memItem{e: e}
		switch {
		case !(l.RPM > 0 || l.TPM > 0):
		case m.fixed:
			if fixedLapsed(e.win, now, m.windowMs) {
				e.win, e.curReq, e.curTok = now, 0, 0 // this request opens the scope's next window
			}
			e.curReq++
			e.curTok += estTokens
			it.counted, it.win = true, e.win
			addInfo(&t.info, l, e.curReq, e.curTok, time.Duration(e.win+m.windowMs-now)*time.Millisecond)
		default:
			e.curReq++
			e.curTok += estTokens
			it.counted = true
			addInfo(&t.info, l,
				int64(math.Ceil(weighted(e.prevReq, e.curReq, elapsed, m.windowMs))),
				int64(math.Ceil(weighted(e.prevTok, e.curTok, elapsed, m.windowMs))), reset)
		}
		if l.MaxParallel > 0 {
			e.inflight++
			it.slot = true
		}
		t.items = append(t.items, it)
	}
	m.unlock(mask)
	return t, nil
}
