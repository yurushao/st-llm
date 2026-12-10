package cache

import (
	"bytes"
	"context"
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var bg = context.Background()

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

func newFake(t testing.TB, maxEntries int, maxBytes int64) (*memCache, *fakeClock) {
	clk := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	c := newMemory(maxEntries, maxBytes)
	c.now = clk.Now
	t.Cleanup(func() { _ = c.Close() })
	return c, clk
}

func has(c Cache, key string) bool {
	_, ok := c.Get(bg, key)
	return ok
}

func TestMemoryLRUOrderAndEntryCap(t *testing.T) {
	c, _ := newFake(t, 3, 1<<20)
	if len(c.shards) != 1 {
		t.Fatalf("small cache must use one shard, got %d", len(c.shards))
	}
	c.Set(bg, "a", []byte("1"), time.Minute)
	c.Set(bg, "b", []byte("2"), time.Minute)
	c.Set(bg, "c", []byte("3"), time.Minute)
	if !has(c, "a") { // a becomes most recently used
		t.Fatal("a missing")
	}
	c.Set(bg, "d", []byte("4"), time.Minute) // evicts b, the least recently used
	if has(c, "b") {
		t.Fatal("b should have been evicted")
	}
	c.Set(bg, "c", []byte("33"), time.Minute) // overwrite refreshes recency: order is now c, d, a
	c.Set(bg, "e", []byte("5"), time.Minute)  // evicts a
	if has(c, "a") {
		t.Fatal("a should have been evicted")
	}
	for k, want := range map[string]string{"c": "33", "d": "4", "e": "5"} {
		if v, ok := c.Get(bg, k); !ok || string(v) != want {
			t.Fatalf("%s = %q, %v", k, v, ok)
		}
	}
	st := c.Stats()
	if st.Entries != 3 || st.Evictions != 2 || st.Sets != 6 || st.Hits != 4 || st.Misses != 2 {
		t.Fatalf("stats = %+v", st)
	}
	c.Delete(bg, "d")
	c.Delete(bg, "nope")
	if has(c, "d") || c.Stats().Entries != 2 {
		t.Fatal("delete failed")
	}
}

func TestMemoryTTL(t *testing.T) {
	c, clk := newFake(t, 100, 1<<20)
	c.Set(bg, "short", []byte("x"), time.Second)
	c.Set(bg, "long", []byte("y"), time.Hour)
	c.Set(bg, "zero", []byte("z"), 0)
	c.Set(bg, "neg", []byte("z"), -time.Second)
	if has(c, "zero") || has(c, "neg") {
		t.Fatal("ttl <= 0 must not store")
	}
	clk.Advance(999 * time.Millisecond)
	if !has(c, "short") {
		t.Fatal("expired too early")
	}
	clk.Advance(time.Millisecond)
	if has(c, "short") {
		t.Fatal("entry outlived its ttl")
	}
	if st := c.Stats(); st.Entries != 1 || st.Evictions != 0 {
		t.Fatalf("expiry must free the entry and not count as eviction: %+v", st)
	}
	// Overwriting resets the ttl.
	c.Set(bg, "long", []byte("y2"), time.Second)
	clk.Advance(2 * time.Second)
	if has(c, "long") {
		t.Fatal("overwritten ttl not applied")
	}
	// The janitor pass removes expired entries nobody asks for.
	for i := 0; i < 10; i++ {
		c.Set(bg, "j"+strconv.Itoa(i), []byte("v"), time.Duration(i+1)*time.Second)
	}
	clk.Advance(5 * time.Second)
	if n := c.purgeExpired(); n != 5 {
		t.Fatalf("purged %d, want 5", n)
	}
	if st := c.Stats(); st.Entries != 5 || st.Bytes != 5*(2+1+entryOverhead) {
		t.Fatalf("stats after purge = %+v", st)
	}
}

func TestMemoryByteCap(t *testing.T) {
	const per = 1 + 1000 + entryOverhead // 1-byte keys
	c, _ := newFake(t, 1000, 3*per+10)
	val := bytes.Repeat([]byte("v"), 1000)
	for _, k := range []string{"a", "b", "c"} {
		c.Set(bg, k, val, time.Minute)
	}
	if st := c.Stats(); st.Entries != 3 || st.Bytes != 3*per || st.Evictions != 0 {
		t.Fatalf("stats = %+v", st)
	}
	c.Set(bg, "d", val, time.Minute)
	if has(c, "a") || !has(c, "b") || !has(c, "d") {
		t.Fatal("byte cap must evict the least recently used entry")
	}
	// Growing an existing entry evicts others, not itself.
	c.Set(bg, "d", bytes.Repeat([]byte("v"), 2500), time.Minute)
	if !has(c, "d") {
		t.Fatal("grown entry evicted itself")
	}
	st := c.Stats()
	if st.Bytes > 3*per+10 || st.Entries != 1 {
		t.Fatalf("byte cap exceeded or wrong survivors: %+v", st)
	}
	// A value that can never fit is not stored and removes the stale version.
	c.Set(bg, "d", make([]byte, 4*per), time.Minute)
	if has(c, "d") {
		t.Fatal("oversized value stored (or stale value kept)")
	}
	if st := c.Stats(); st.Bytes != 0 || st.Entries != 0 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestMemoryValueIsolation(t *testing.T) {
	c, _ := newFake(t, 10, 1<<20)
	buf := []byte("original")
	c.Set(bg, "k", buf, time.Minute)
	copy(buf, "XXXXXXXX") // the caller reuses its buffer
	v, ok := c.Get(bg, "k")
	if !ok || string(v) != "original" {
		t.Fatalf("cache shares the caller's buffer: %q", v)
	}
	c.Set(bg, "k", []byte("second"), time.Minute)
	if string(v) != "original" {
		t.Fatalf("a slice handed out earlier changed under the reader: %q", v)
	}
	c.Set(bg, "empty", nil, time.Minute)
	if v, ok := c.Get(bg, "empty"); !ok || len(v) != 0 {
		t.Fatal("empty value must be a hit")
	}
}

func TestMemoryShardingRespectsGlobalBounds(t *testing.T) {
	const maxEntries, maxBytes = 4096, 64 << 20
	c, _ := newFake(t, maxEntries, maxBytes)
	if n := len(c.shards); n != 8 { // min(4096/256, 64MiB/8MiB)
		t.Fatalf("shards = %d", n)
	}
	val := make([]byte, 100)
	for i := 0; i < 50_000; i++ {
		c.Set(bg, "key-"+strconv.Itoa(i), val, time.Minute)
	}
	st := c.Stats()
	if st.Entries > maxEntries || st.Entries < maxEntries*9/10 {
		t.Fatalf("entries = %d, want close to (and never above) %d", st.Entries, maxEntries)
	}
	if st.Evictions != 50_000-int64(st.Entries) {
		t.Fatalf("evictions = %d", st.Evictions)
	}
	big := newMemory(0, 0)
	defer big.Close()
	if len(big.shards) != 32 || big.shards[0].maxEntries != defaultMaxEntries/32 {
		t.Fatalf("defaults: %d shards, %d entries each", len(big.shards), big.shards[0].maxEntries)
	}
}

func TestMemoryConcurrentHammer(t *testing.T) {
	const maxEntries, maxBytes = 2048, 32 << 20
	c := newMemory(maxEntries, maxBytes)
	defer c.Close()
	var wg sync.WaitGroup
	var bad atomic.Int64
	for g := 0; g < 64; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			buf := make([]byte, 0, 64)
			for i := 0; i < 5000; i++ {
				n := (g*7919 + i*31) % 6000
				key := "k" + strconv.Itoa(n)
				switch i % 4 {
				case 0:
					buf = append(buf[:0], "value-of-"...)
					buf = strconv.AppendInt(buf, int64(n), 10)
					c.Set(bg, key, buf, time.Minute)
				case 3:
					if i%97 == 0 {
						c.Delete(bg, key)
					}
				default:
					if v, ok := c.Get(bg, key); ok && string(v) != "value-of-"+strconv.Itoa(n) {
						bad.Add(1)
					}
				}
			}
		}(g)
	}
	wg.Wait()
	if bad.Load() != 0 {
		t.Fatalf("%d reads returned a value belonging to another key", bad.Load())
	}
	st := c.Stats()
	if st.Entries > maxEntries || st.Bytes > maxBytes || st.Bytes < 0 {
		t.Fatalf("bounds violated: %+v", st)
	}
	// The byte accounting must match what is actually stored.
	var entries int
	var total int64
	for i := range c.shards {
		s := &c.shards[i]
		n := 0
		for e := s.root.next; e != &s.root; e = e.next {
			n++
			total += int64(len(e.key)+len(e.val)) + entryOverhead
		}
		if n != len(s.m) {
			t.Fatalf("shard %d: list has %d entries, map has %d", i, n, len(s.m))
		}
		entries += n
	}
	if entries != st.Entries || total != st.Bytes {
		t.Fatalf("accounting drift: list %d/%d, stats %+v", entries, total, st)
	}
}

func TestMemoryCloseIdempotent(t *testing.T) {
	c := NewMemory(10, 1<<20)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
}

func BenchmarkMemoryGetParallel(b *testing.B) {
	c := NewMemory(100_000, 1<<30)
	defer c.Close()
	const n = 50_000
	keys := make([]string, n)
	val := make([]byte, 2048)
	for i := range keys {
		keys[i] = RequestKey("key:bench", "/v1/chat/completions", "gpt", map[string]any{"i": i})
		c.Set(bg, keys[i], val, time.Hour)
	}
	var seed atomic.Int64
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := int(seed.Add(7919))
		for pb.Next() {
			i++
			if _, ok := c.Get(bg, keys[i%n]); !ok {
				b.Fatal("unexpected miss")
			}
		}
	})
}

func BenchmarkMemorySetParallel(b *testing.B) {
	c := NewMemory(100_000, 1<<30)
	defer c.Close()
	const n = 200_000
	keys := make([]string, n)
	for i := range keys {
		keys[i] = fmt.Sprintf("%064d", i)
	}
	val := make([]byte, 2048)
	var seed atomic.Int64
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := int(seed.Add(7919))
		for pb.Next() {
			i++
			c.Set(bg, keys[i%n], val, time.Hour)
		}
	})
}
