package cache

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"

	"stllm/internal/redisx"
)

const (
	// Values of at least compressThreshold bytes are gzip-compressed (when that actually makes them smaller).
	compressThreshold = 1024
	// maxDecompressed bounds what a single cached value may inflate to (defence against corrupt or hostile data).
	maxDecompressed = 64 << 20

	encRaw  = 0x00
	encGzip = 0x01

	getTimeout   = 500 * time.Millisecond
	writeTimeout = time.Second

	cacheBreakerFailures = 3
	cacheBreakerCooldown = 5 * time.Second
	cacheLogEvery        = 10 * time.Second
)

type redisCache struct {
	client  redis.UniversalClient
	prefix  string
	logger  *slog.Logger
	breaker *redisx.Breaker
	lastLog atomic.Int64

	hits, misses, sets atomic.Int64
}

// NewRedis returns a cache shared by all gateway replicas. Keys are stored as prefix+key with the TTL given
// to Set. A stored value is one encoding byte (0 = raw, 1 = gzip) followed by the payload; values of 1 KiB
// or more are gzip-compressed (fastest level) when that makes them smaller.
//
// Errors never reach the caller: a failed Get is a miss, a failed Set/Delete is dropped (and logged at most
// once every 10s through the optional logger). Each Get is bounded to 500ms and each write to 1s; writes
// are detached from the request's cancellation so a response can still be stored after the client hung up.
// After 3 consecutive failures a circuit breaker skips redis for 5s at a time (one probe per period), so a
// dead redis does not add latency to every request.
//
// The cache does not own client: Close leaves it open.
func NewRedis(client redis.UniversalClient, prefix string, logger *slog.Logger) Cache {
	return &redisCache{
		client:  client,
		prefix:  prefix,
		logger:  logger,
		breaker: redisx.NewBreaker(cacheBreakerFailures, cacheBreakerCooldown),
	}
}

func (c *redisCache) fail(op string, err error) {
	c.breaker.Failure()
	if c.logger == nil {
		return
	}
	now := time.Now().UnixNano()
	last := c.lastLog.Load()
	if now-last < int64(cacheLogEvery) || !c.lastLog.CompareAndSwap(last, now) {
		return
	}
	c.logger.Warn("redis cache unavailable, treating as miss", "component", "cache", "op", op, "error", err)
}

func (c *redisCache) Get(ctx context.Context, key string) ([]byte, bool) {
	if !c.breaker.Allow() {
		c.misses.Add(1)
		return nil, false
	}
	rctx, cancel := context.WithTimeout(ctx, getTimeout)
	raw, err := c.client.Get(rctx, c.prefix+key).Bytes()
	cancel()
	if err != nil {
		switch {
		case errors.Is(err, redis.Nil):
			c.breaker.Success()
		case ctx.Err() != nil:
			// The caller gave up; says nothing about redis' health.
		default:
			c.fail("get", err)
		}
		c.misses.Add(1)
		return nil, false
	}
	c.breaker.Success()
	val, err := decode(raw)
	if err != nil {
		// Corrupt or foreign data under our key: a miss, and the next Set overwrites it.
		c.misses.Add(1)
		return nil, false
	}
	c.hits.Add(1)
	return val, true
}

func (c *redisCache) Set(ctx context.Context, key string, val []byte, ttl time.Duration) {
	if ttl <= 0 || !c.breaker.Allow() {
		return
	}
	if ttl < time.Millisecond {
		ttl = time.Millisecond // redis rejects a zero expiry
	}
	enc := encode(val)
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), writeTimeout)
	err := c.client.Set(wctx, c.prefix+key, enc, ttl).Err()
	cancel()
	if err != nil {
		c.fail("set", err)
		return
	}
	c.breaker.Success()
	c.sets.Add(1)
}

func (c *redisCache) Delete(ctx context.Context, key string) {
	if !c.breaker.Allow() {
		return
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), writeTimeout)
	err := c.client.Del(wctx, c.prefix+key).Err()
	cancel()
	if err != nil {
		c.fail("delete", err)
		return
	}
	c.breaker.Success()
}

func (c *redisCache) Stats() Stats {
	return Stats{Hits: c.hits.Load(), Misses: c.misses.Load(), Sets: c.sets.Load()}
}

func (c *redisCache) Close() error { return nil }

var gzipWriters = sync.Pool{New: func() any {
	w, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
	return w
}}

var gzipReaders sync.Pool

// encode returns a fresh buffer: encoding byte + payload.
func encode(val []byte) []byte {
	if len(val) >= compressThreshold {
		var buf bytes.Buffer
		buf.Grow(len(val)/2 + 64)
		buf.WriteByte(encGzip)
		zw := gzipWriters.Get().(*gzip.Writer)
		zw.Reset(&buf)
		_, werr := zw.Write(val)
		cerr := zw.Close()
		gzipWriters.Put(zw)
		if werr == nil && cerr == nil && buf.Len() < len(val)+1 {
			return buf.Bytes()
		}
	}
	out := make([]byte, len(val)+1)
	out[0] = encRaw
	copy(out[1:], val)
	return out
}

var errCorrupt = errors.New("cache: corrupt value")

func decode(raw []byte) ([]byte, error) {
	if len(raw) == 0 {
		return nil, errCorrupt
	}
	switch raw[0] {
	case encRaw:
		return raw[1:], nil
	case encGzip:
		var zr *gzip.Reader
		src := bytes.NewReader(raw[1:])
		if v := gzipReaders.Get(); v != nil {
			zr = v.(*gzip.Reader)
			if err := zr.Reset(src); err != nil {
				return nil, errCorrupt
			}
		} else {
			var err error
			if zr, err = gzip.NewReader(src); err != nil {
				return nil, errCorrupt
			}
		}
		defer gzipReaders.Put(zr)
		var out bytes.Buffer
		out.Grow(min(len(raw)*4, maxDecompressed))
		n, err := io.Copy(&out, io.LimitReader(zr, maxDecompressed+1))
		if err != nil || n > maxDecompressed {
			return nil, errCorrupt
		}
		return out.Bytes(), nil
	default:
		return nil, errCorrupt
	}
}
