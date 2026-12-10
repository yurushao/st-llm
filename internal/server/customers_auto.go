package server

import (
	"context"
	"sync"
	"time"

	"stllm/internal/config"
	"stllm/internal/core"
)

// Auto-created customers.
//
// LiteLLM creates a customer (end user) record the first time a request names one, so /customer/info shows
// its spend without anybody declaring it. The gateway does the same for requests that cost something — but
// the `user` value is chosen by the caller, and a caller able to mint unlimited database rows is a problem.
// autoCustomers therefore decides, per request, whether the record may be created:
//
//   - general.auto_create_customers (default true) switches the feature;
//   - general.auto_create_customers_max (default 100000) is a ceiling on the number of customer records
//     beyond which nothing is auto-created (declared customers are never refused). The count is read from
//     the database at most every 30s and advanced locally in between, so with several replicas the
//     ceiling can be overshot by what they create within one refresh interval;
//   - general.auto_create_customers_per_key_hourly (default 1000) bounds the distinct new customers one
//     key (or JWT subject) can cause per hour.
//
// A request beyond a cap is served, billed to its key/team/user and logged with its end_user exactly as
// before; only the customer record (and thus its /customer/info total) is skipped.
type autoCustomers struct {
	store core.Store

	mu       sync.Mutex
	perKey   map[string]*autoWindow
	recent   map[string]time.Time // customers flagged lately: flagged again for free until their record is visible
	total    int                  // customer records known to exist (database count + local creations)
	totalAt  time.Time
	counting bool
	now      func() time.Time
}

type autoWindow struct {
	start time.Time
	n     int
}

const (
	autoCountRefresh = 30 * time.Second
	autoRecentTTL    = 2 * time.Minute
	autoMapMax       = 100_000 // entries per bookkeeping map before it is reset
)

func newAutoCustomers(store core.Store) *autoCustomers {
	return &autoCustomers{store: store, perKey: map[string]*autoWindow{}, recent: map[string]time.Time{}, now: time.Now}
}

// allow reports whether the customer record for endUser may be created on behalf of key.
func (c *autoCustomers) allow(cfg *config.Config, key, endUser string) bool {
	g := &cfg.General
	if c == nil || g.AutoCreateCustomers == nil || !*g.AutoCreateCustomers || endUser == "" {
		return false
	}
	rs, ok := c.store.(core.ReportStore)
	if !ok {
		return false
	}
	if key == "" {
		key = "master"
	}
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.totalAt.IsZero() || (now.Sub(c.totalAt) >= autoCountRefresh && !c.counting) {
		first := c.totalAt.IsZero()
		c.counting = true
		refresh := func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			n, err := rs.CountEndUsers(ctx)
			cancel()
			if !first {
				c.mu.Lock()
				defer c.mu.Unlock()
			}
			c.counting = false
			c.totalAt = c.now()
			if err == nil {
				c.total = n
			}
		}
		if first {
			refresh() // the very first decision needs a real count (the lock is held: callers queue briefly)
		} else {
			go refresh()
		}
	}
	if at, seen := c.recent[endUser]; seen && now.Sub(at) < autoRecentTTL {
		return true // already admitted: the insert is idempotent, nothing new is created
	}
	if g.AutoCreateCustomersMax > 0 && c.total >= g.AutoCreateCustomersMax {
		return false
	}
	w := c.perKey[key]
	if w == nil || now.Sub(w.start) >= time.Hour {
		if len(c.perKey) >= autoMapMax {
			// Forgetting the windows would hand every key a fresh allowance; refuse instead until an hour passed.
			for k, old := range c.perKey {
				if now.Sub(old.start) >= time.Hour {
					delete(c.perKey, k)
				}
			}
			if len(c.perKey) >= autoMapMax {
				return false
			}
		}
		w = &autoWindow{start: now}
		c.perKey[key] = w
	}
	if g.AutoCreateCustomersPerKeyHourly > 0 && w.n >= g.AutoCreateCustomersPerKeyHourly {
		return false
	}
	w.n++
	c.total++
	if len(c.recent) >= autoMapMax {
		for k, at := range c.recent {
			if now.Sub(at) >= autoRecentTTL {
				delete(c.recent, k)
			}
		}
		if len(c.recent) >= autoMapMax {
			c.recent = map[string]time.Time{}
		}
	}
	c.recent[endUser] = now
	return true
}
