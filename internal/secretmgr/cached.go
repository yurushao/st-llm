package secretmgr

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultCacheTTL = 5 * time.Minute
	minCacheTTL     = time.Second
	maxCacheEntries = 1024
	refreshTimeout  = 30 * time.Second
)

// fetchFunc reads every field of the secret at path. lease > 0 is the backend's own validity
// hint (Vault lease_duration); the cache keeps the value for min(lease, cacheTTL).
type fetchFunc func(ctx context.Context, path string) (fields map[string]string, lease time.Duration, err error)

// cached adds caching, keep-last-good and background refresh on top of a fetchFunc.
type cached struct {
	scheme string
	fetch  fetchFunc
	ttl    time.Duration
	log    *slog.Logger
	now    func() time.Time

	version atomic.Uint64

	mu      sync.Mutex
	entries map[string]*cacheEntry
	started bool
	closed  bool
	stop    chan struct{}
	done    chan struct{}
}

type cacheEntry struct {
	fields   map[string]string
	expires  time.Time
	lastUsed time.Time
	lastWarn time.Time
	stale    bool // the latest refresh failed; fields are the last good value
}

func newCached(scheme string, ttl time.Duration, log *slog.Logger, fetch fetchFunc) *cached {
	if ttl <= 0 {
		ttl = defaultCacheTTL
	}
	if ttl < minCacheTTL {
		ttl = minCacheTTL
	}
	return &cached{scheme: scheme, fetch: fetch, ttl: ttl, log: log, now: time.Now,
		entries: map[string]*cacheEntry{}, stop: make(chan struct{}), done: make(chan struct{})}
}

// logger returns the configured logger, or the process default AS OF NOW: resolvers are built
// while the configuration is loaded, before the gateway installs its own default logger.
func (c *cached) logger() *slog.Logger {
	if c.log != nil {
		return c.log
	}
	return slog.Default()
}

func (c *cached) Scheme() string  { return c.scheme }
func (c *cached) Version() uint64 { return c.version.Load() }

func (c *cached) Resolve(ctx context.Context, path, field string) (string, error) {
	now := c.now()
	c.mu.Lock()
	e := c.entries[path]
	if e != nil {
		e.lastUsed = now
		if now.Before(e.expires) {
			if v, ok := e.fields[field]; ok && v != "" {
				c.mu.Unlock()
				return v, nil
			}
			// A field missing from a fresh entry may have just been added: fall through and re-read.
		}
	}
	c.mu.Unlock()

	fields, err := c.refresh(ctx, path)
	if err != nil {
		return "", err
	}
	v, ok := fields[field]
	if !ok {
		return "", fmt.Errorf("%s: field %q: %w", c.scheme, field, ErrNotFound)
	}
	if v == "" {
		return "", fmt.Errorf("%s: field %q is empty", c.scheme, field)
	}
	return v, nil
}

// refresh reads path from the backend and updates the cache. On failure it returns the last good
// fields when there are any (logging the failure), otherwise the error.
func (c *cached) refresh(ctx context.Context, path string) (map[string]string, error) {
	fields, lease, err := c.fetch(ctx, path)
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.entries[path]
	if err != nil {
		if e == nil {
			return nil, fmt.Errorf("%s: %s: %w", c.scheme, path, err)
		}
		e.stale = true
		// Do not hammer a failing backend from the request path: the stale value is served until
		// the next background refresh (or a short retry interval) comes around.
		e.expires = now.Add(min(c.ttl, 15*time.Second))
		if now.Sub(e.lastWarn) >= time.Minute {
			e.lastWarn = now
			c.logger().Warn("secret manager read failed, serving the last good value",
				"manager", c.scheme, "path", path, "error", err.Error())
		}
		return e.fields, nil
	}
	ttl := c.ttl
	if lease > 0 && lease < ttl {
		ttl = max(lease, minCacheTTL)
	}
	if e == nil {
		if len(c.entries) >= maxCacheEntries {
			c.evictLocked()
		}
		e = &cacheEntry{lastUsed: now}
		c.entries[path] = e
		c.startLocked()
	} else {
		if !sameFields(e.fields, fields) {
			c.version.Add(1)
		}
		if e.stale {
			c.logger().Info("secret manager read recovered", "manager", c.scheme, "path", path)
		}
	}
	e.fields, e.expires, e.stale = fields, now.Add(ttl), false
	return fields, nil
}

func (c *cached) evictLocked() {
	var oldest string
	var at time.Time
	for p, e := range c.entries {
		if oldest == "" || e.lastUsed.Before(at) {
			oldest, at = p, e.lastUsed
		}
	}
	delete(c.entries, oldest)
}

func sameFields(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
			return false
		}
	}
	return true
}

// startLocked launches the background refresher on first use.
func (c *cached) startLocked() {
	if c.started || c.closed {
		return
	}
	c.started = true
	go c.loop()
}

func (c *cached) loop() {
	defer close(c.done)
	t := time.NewTicker(c.ttl)
	defer t.Stop()
	for {
		select {
		case <-c.stop:
			return
		case <-t.C:
			c.refreshAll()
		}
	}
}

// refreshAll re-reads every cached path, one after another (bounded by maxCacheEntries).
func (c *cached) refreshAll() {
	c.mu.Lock()
	paths := make([]string, 0, len(c.entries))
	for p := range c.entries {
		paths = append(paths, p)
	}
	c.mu.Unlock()
	for _, p := range paths {
		select {
		case <-c.stop:
			return
		default:
		}
		ctx, cancel := context.WithTimeout(context.Background(), refreshTimeout)
		_, _ = c.refresh(ctx, p)
		cancel()
	}
}

func (c *cached) Close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	started := c.started
	close(c.stop)
	c.mu.Unlock()
	if started {
		<-c.done
	}
}
