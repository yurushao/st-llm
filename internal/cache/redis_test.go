package cache

import (
	"bytes"
	"context"
	"crypto/rand"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"stllm/internal/redisx"
	"stllm/internal/redisx/redistest"
)

type backend struct {
	client *redis.Client
	kill   func()
	// expire makes d of TTL pass.
	expire func(d time.Duration)
}

func miniBackend(t *testing.T) *backend {
	mr := miniredis.RunT(t)
	c := redis.NewClient(&redis.Options{Addr: mr.Addr(), MaxRetries: -1, DialerRetries: 1, DialTimeout: 300 * time.Millisecond})
	t.Cleanup(func() { _ = c.Close() })
	return &backend{client: c, kill: mr.Close, expire: mr.FastForward}
}

func realBackend(t *testing.T) *backend {
	s := redistest.Start(t)
	return &backend{client: s.Client(t), kill: s.Kill, expire: time.Sleep}
}

func runRedisSuite(t *testing.T, mk func(t *testing.T) *backend) {
	t.Run("RoundTrip", func(t *testing.T) {
		b := mk(t)
		c := NewRedis(b.client, "stllm:cache:", nil)
		defer c.Close()
		if _, ok := c.Get(bg, "missing"); ok {
			t.Fatal("unexpected hit")
		}
		small := []byte(`{"id":"chatcmpl-1","choices":[]}`)
		text := bytes.Repeat([]byte(`{"role":"assistant","content":"你好，这是一个可压缩的响应。"}`), 200)
		random := make([]byte, 4096)
		_, _ = rand.Read(random)
		values := map[string][]byte{"small": small, "text": text, "random": random, "empty": {}}
		for k, v := range values {
			buf := append([]byte(nil), v...)
			c.Set(bg, k, buf, time.Minute)
			for i := range buf {
				buf[i] = 'X' // the caller may reuse its buffer
			}
		}
		for k, want := range values {
			got, ok := c.Get(bg, k)
			if !ok || !bytes.Equal(got, want) {
				t.Fatalf("%s: round trip failed (ok=%v, %d bytes, want %d)", k, ok, len(got), len(want))
			}
		}
		// Encoding on the wire: prefix applied, compression only when it helps.
		rawSmall, _ := b.client.Get(bg, "stllm:cache:small").Bytes()
		if len(rawSmall) != len(small)+1 || rawSmall[0] != encRaw {
			t.Fatalf("small value must be stored raw, got %d bytes, tag %d", len(rawSmall), rawSmall[0])
		}
		rawText, _ := b.client.Get(bg, "stllm:cache:text").Bytes()
		if rawText[0] != encGzip || len(rawText) > len(text)/5 {
			t.Fatalf("compressible value not compressed: %d of %d bytes, tag %d", len(rawText), len(text), rawText[0])
		}
		rawRandom, _ := b.client.Get(bg, "stllm:cache:random").Bytes()
		if rawRandom[0] != encRaw || len(rawRandom) != len(random)+1 {
			t.Fatalf("incompressible value must be stored raw, got %d bytes, tag %d", len(rawRandom), rawRandom[0])
		}
		if ttl := b.client.PTTL(bg, "stllm:cache:text").Val(); ttl <= 0 || ttl > time.Minute {
			t.Fatalf("ttl = %v", ttl)
		}
		c.Delete(bg, "text")
		if _, ok := c.Get(bg, "text"); ok {
			t.Fatal("delete failed")
		}
		if st := c.Stats(); st.Hits != 4 || st.Misses != 2 || st.Sets != 4 || st.Entries != 0 {
			t.Fatalf("stats = %+v", st)
		}
	})

	t.Run("TTL", func(t *testing.T) {
		b := mk(t)
		c := NewRedis(b.client, "p:", nil)
		c.Set(bg, "k", []byte("v"), 300*time.Millisecond)
		c.Set(bg, "zero", []byte("v"), 0)
		if _, ok := c.Get(bg, "zero"); ok {
			t.Fatal("ttl <= 0 must not store")
		}
		if _, ok := c.Get(bg, "k"); !ok {
			t.Fatal("expected hit")
		}
		b.expire(400 * time.Millisecond)
		if _, ok := c.Get(bg, "k"); ok {
			t.Fatal("entry outlived its ttl")
		}
	})

	t.Run("CorruptValueIsMiss", func(t *testing.T) {
		b := mk(t)
		c := NewRedis(b.client, "p:", nil)
		for k, raw := range map[string]string{
			"empty":      "",
			"unknowntag": "\x07abc",
			"badgzip":    "\x01not-gzip-at-all",
			"truncated":  string(encode(bytes.Repeat([]byte("abcdefgh"), 1000))[:40]),
		} {
			if err := b.client.Set(bg, "p:"+k, raw, time.Minute).Err(); err != nil {
				t.Fatal(err)
			}
			if v, ok := c.Get(bg, k); ok {
				t.Fatalf("%s: corrupt value served as hit: %q", k, v)
			}
		}
		// Corrupt data is not a redis failure.
		c.Set(bg, "good", []byte("v"), time.Minute)
		if _, ok := c.Get(bg, "good"); !ok {
			t.Fatal("cache unusable after corrupt values")
		}
	})

	t.Run("CancelledContext", func(t *testing.T) {
		b := mk(t)
		rc := NewRedis(b.client, "p:", nil).(*redisCache)
		ctx, cancel := context.WithCancel(bg)
		cancel()
		// A write after the client hung up still lands (detached from cancellation).
		rc.Set(ctx, "late", []byte("v"), time.Minute)
		if _, ok := rc.Get(bg, "late"); !ok {
			t.Fatal("Set with a cancelled ctx was dropped")
		}
		for i := 0; i < 10; i++ {
			if _, ok := rc.Get(ctx, "late"); ok {
				t.Fatal("Get with a cancelled ctx must miss")
			}
		}
		if rc.breaker.Open() {
			t.Fatal("cancelled requests must not trip the breaker")
		}
	})

	t.Run("BreakerWhenRedisDies", func(t *testing.T) {
		b := mk(t)
		var mu sync.Mutex
		var logs bytes.Buffer
		logger := slog.New(slog.NewTextHandler(lockedWriter{&mu, &logs}, nil))
		rc := NewRedis(b.client, "p:", logger).(*redisCache)
		rc.breaker = redisx.NewBreaker(cacheBreakerFailures, 150*time.Millisecond)
		rc.Set(bg, "k", []byte("v"), time.Minute)
		if _, ok := rc.Get(bg, "k"); !ok {
			t.Fatal("expected hit")
		}
		b.kill()

		for i := 0; i < cacheBreakerFailures; i++ {
			if _, ok := rc.Get(bg, "k"); ok {
				t.Fatal("hit from a dead redis")
			}
		}
		if !rc.breaker.Open() {
			t.Fatal("breaker should be open after consecutive failures")
		}
		// Open breaker: no network round trip, so thousands of calls are instantaneous.
		start := time.Now()
		for i := 0; i < 2000; i++ {
			rc.Get(bg, "k")
			rc.Set(bg, "k", []byte("v"), time.Minute)
			rc.Delete(bg, "k")
		}
		if d := time.Since(start); d > 100*time.Millisecond {
			t.Fatalf("6000 calls with an open breaker took %v", d)
		}
		// After the cooldown a single probe goes out, fails, and re-opens the breaker.
		time.Sleep(200 * time.Millisecond)
		rc.Get(bg, "k")
		if !rc.breaker.Open() {
			t.Fatal("failed probe must re-open the breaker")
		}
		mu.Lock()
		out := logs.String()
		mu.Unlock()
		if n := strings.Count(out, "redis cache unavailable"); n != 1 {
			t.Fatalf("want one rate-limited log line, got %d:\n%s", n, out)
		}
		st := rc.Stats()
		if st.Hits != 1 || st.Sets != 1 || st.Misses != int64(cacheBreakerFailures)+2000+1 {
			t.Fatalf("stats = %+v", st)
		}
	})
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

func TestRedisCacheMiniredis(t *testing.T) { runRedisSuite(t, miniBackend) }

func TestRedisCacheReal(t *testing.T) { runRedisSuite(t, realBackend) }

func TestRedisCacheRecovers(t *testing.T) {
	mr := miniredis.RunT(t)
	c := redis.NewClient(&redis.Options{Addr: mr.Addr(), MaxRetries: -1, DialerRetries: 1, DialTimeout: 300 * time.Millisecond})
	defer c.Close()
	rc := NewRedis(c, "p:", nil).(*redisCache)
	rc.breaker = redisx.NewBreaker(2, 30*time.Millisecond)
	mr.Close()
	for i := 0; i < 5; i++ {
		rc.Set(bg, "k", []byte("v"), time.Minute)
	}
	if !rc.breaker.Open() {
		t.Fatal("breaker should be open")
	}
	if err := mr.Restart(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		rc.Set(bg, "k", []byte("v"), time.Minute)
		if _, ok := rc.Get(bg, "k"); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("cache never recovered")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestEncodeDecode(t *testing.T) {
	for _, n := range []int{0, 1, compressThreshold - 1, compressThreshold, 100_000} {
		val := bytes.Repeat([]byte("abc "), n/4+1)[:n]
		enc := encode(val)
		if n >= compressThreshold && enc[0] != encGzip {
			t.Fatalf("%d bytes: expected gzip", n)
		}
		if n < compressThreshold && enc[0] != encRaw {
			t.Fatalf("%d bytes: expected raw", n)
		}
		dec, err := decode(enc)
		if err != nil || !bytes.Equal(dec, val) {
			t.Fatalf("%d bytes: round trip failed: %v", n, err)
		}
	}
}

func BenchmarkRedisCacheGet(b *testing.B) {
	s := redistest.Start(b)
	c := NewRedis(s.Client(b), "bench:", nil)
	val := bytes.Repeat([]byte(`{"role":"assistant","content":"hello world, this is a cached answer"}`), 60) // ~4 KiB
	c.Set(bg, "k", val, time.Hour)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, ok := c.Get(bg, "k"); !ok {
			b.Fatal("miss")
		}
	}
}
