package cache

import (
	"context"
	"hash/maphash"
	"sync"
	"time"
)

const (
	defaultMaxEntries = 10000
	defaultMaxBytes   = 256 << 20
	maxShards         = 64
	minShardEntries   = 256     // never split so far that a shard holds fewer entries than this
	minShardBytes     = 8 << 20 // ... or fewer bytes than this
	// entryOverhead approximates the bookkeeping cost of an entry (struct, map slot, slice/string headers)
	// so that the byte cap is honest even for many tiny values.
	entryOverhead   = 128
	janitorInterval = time.Minute
)

type memEntry struct {
	key        string
	val        []byte
	exp        int64 // unix nanoseconds
	size       int64
	prev, next *memEntry
}

type memShard struct {
	mu         sync.Mutex
	m          map[string]*memEntry
	root       memEntry // sentinel of the LRU ring: root.next is the most recently used entry
	bytes      int64
	maxEntries int
	maxBytes   int64
	hits       int64
	misses     int64
	sets       int64
	evictions  int64
	_          [32]byte // avoid false sharing between shards
}

type memCache struct {
	shards  []memShard
	mask    uint64
	seed    maphash.Seed
	now     func() time.Time
	stop    chan struct{}
	done    chan struct{}
	closing sync.Once
}

// NewMemory returns an in-process LRU cache with per-entry TTL, bounded by BOTH an entry count and a total
// byte size (keys + values + a fixed per-entry overhead). Non-positive arguments select the defaults
// (10000 entries, 256 MiB).
//
// For concurrency the cache is split into up to 64 shards, each an independent LRU owning an equal share
// of both budgets; the global bounds are therefore never exceeded, and recency is exact per shard
// (approximate globally). Small caches (fewer than 512 entries or less than 16 MiB) use a single shard
// and behave as one exact LRU. A value larger than one shard's byte budget is not stored.
//
// Values are copied on Set, so callers may reuse their buffers. Get returns the stored slice without
// copying: callers must not modify it. Expired entries are dropped lazily on access and by a janitor
// goroutine (stopped by Close).
func NewMemory(maxEntries int, maxBytes int64) Cache { return newMemory(maxEntries, maxBytes) }

func newMemory(maxEntries int, maxBytes int64) *memCache {
	if maxEntries <= 0 {
		maxEntries = defaultMaxEntries
	}
	if maxBytes <= 0 {
		maxBytes = defaultMaxBytes
	}
	n := 1
	for n < maxShards && maxEntries/(n*2) >= minShardEntries && maxBytes/int64(n*2) >= minShardBytes {
		n *= 2
	}
	c := &memCache{
		shards: make([]memShard, n),
		mask:   uint64(n - 1),
		seed:   maphash.MakeSeed(),
		now:    time.Now,
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
	}
	for i := range c.shards {
		s := &c.shards[i]
		s.m = make(map[string]*memEntry)
		s.root.next, s.root.prev = &s.root, &s.root
		s.maxEntries = maxEntries / n
		s.maxBytes = maxBytes / int64(n)
	}
	go c.janitor()
	return c
}

func (c *memCache) shard(key string) *memShard {
	return &c.shards[maphash.String(c.seed, key)&c.mask]
}

func (s *memShard) unlink(e *memEntry) {
	e.prev.next = e.next
	e.next.prev = e.prev
	e.prev, e.next = nil, nil
}

func (s *memShard) pushFront(e *memEntry) {
	e.prev = &s.root
	e.next = s.root.next
	e.prev.next = e
	e.next.prev = e
}

func (s *memShard) remove(e *memEntry) {
	s.unlink(e)
	delete(s.m, e.key)
	s.bytes -= e.size
	e.val = nil
}

func (c *memCache) Get(_ context.Context, key string) ([]byte, bool) {
	s := c.shard(key)
	s.mu.Lock()
	e := s.m[key]
	if e == nil {
		s.misses++
		s.mu.Unlock()
		return nil, false
	}
	if e.exp <= c.now().UnixNano() {
		s.remove(e)
		s.misses++
		s.mu.Unlock()
		return nil, false
	}
	if s.root.next != e {
		s.unlink(e)
		s.pushFront(e)
	}
	s.hits++
	v := e.val
	s.mu.Unlock()
	return v, true
}

func (c *memCache) Set(_ context.Context, key string, val []byte, ttl time.Duration) {
	if ttl <= 0 {
		return
	}
	size := int64(len(key)) + int64(len(val)) + entryOverhead
	s := c.shard(key)
	if size > s.maxBytes {
		// Can never fit. Drop a stale version rather than keep serving it.
		c.Delete(context.Background(), key)
		return
	}
	cp := make([]byte, len(val))
	copy(cp, val)
	exp := c.now().Add(ttl).UnixNano()

	s.mu.Lock()
	if e := s.m[key]; e != nil {
		s.bytes += size - e.size
		e.val, e.exp, e.size = cp, exp, size
		if s.root.next != e {
			s.unlink(e)
			s.pushFront(e)
		}
	} else {
		e = &memEntry{key: key, val: cp, exp: exp, size: size}
		s.m[key] = e
		s.pushFront(e)
		s.bytes += size
	}
	s.sets++
	for len(s.m) > s.maxEntries || s.bytes > s.maxBytes {
		s.remove(s.root.prev) // least recently used; never the entry just written (it fits on its own)
		s.evictions++
	}
	s.mu.Unlock()
}

func (c *memCache) Delete(_ context.Context, key string) {
	s := c.shard(key)
	s.mu.Lock()
	if e := s.m[key]; e != nil {
		s.remove(e)
	}
	s.mu.Unlock()
}

func (c *memCache) Stats() Stats {
	var st Stats
	for i := range c.shards {
		s := &c.shards[i]
		s.mu.Lock()
		st.Hits += s.hits
		st.Misses += s.misses
		st.Sets += s.sets
		st.Evictions += s.evictions
		st.Entries += len(s.m)
		st.Bytes += s.bytes
		s.mu.Unlock()
	}
	return st
}

func (c *memCache) Close() error {
	c.closing.Do(func() {
		close(c.stop)
		<-c.done
	})
	return nil
}

func (c *memCache) janitor() {
	defer close(c.done)
	t := time.NewTicker(janitorInterval)
	defer t.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-t.C:
			c.purgeExpired()
		}
	}
}

// purgeExpired drops expired entries so they stop occupying memory before the LRU gets to them.
func (c *memCache) purgeExpired() int {
	removed := 0
	for i := range c.shards {
		s := &c.shards[i]
		s.mu.Lock()
		now := c.now().UnixNano()
		for _, e := range s.m {
			if e.exp <= now {
				s.remove(e)
				removed++
			}
		}
		s.mu.Unlock()
	}
	return removed
}
