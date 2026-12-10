// Package cache implements the gateway's response cache: an in-process LRU and a redis backend behind one
// interface, plus the helpers that derive a cache key from a request body.
package cache

import (
	"context"
	"time"
)

// Stats is a snapshot of cache counters.
//
// Evictions counts entries removed to respect the entry/byte caps (TTL expirations are not evictions).
// Entries and Bytes are only maintained by the memory backend; the redis backend reports 0 for both
// and for Evictions (redis evicts on its own according to its maxmemory policy).
type Stats struct {
	Hits, Misses, Sets, Evictions int64
	Entries                       int
	Bytes                         int64
}

// Cache stores opaque response bytes under a key (see RequestKey).
//
// A Cache never fails a request: backend errors surface as misses or as silently skipped writes.
type Cache interface {
	// Get returns the cached value. The returned slice is shared with the cache and with other callers:
	// it MUST NOT be modified.
	Get(ctx context.Context, key string) ([]byte, bool)
	// Set stores a copy of val (the caller may reuse its buffer afterwards). A ttl <= 0 stores nothing:
	// entries without expiry are not supported, so a forgotten default TTL fails safe.
	Set(ctx context.Context, key string, val []byte, ttl time.Duration)
	Delete(ctx context.Context, key string)
	Stats() Stats
	Close() error
}
