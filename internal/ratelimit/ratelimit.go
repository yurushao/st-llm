// Package ratelimit enforces RPM / TPM / concurrency limits for keys, teams, users and the whole gateway.
//
// # Algorithm
//
// Both backends implement the same sliding-window counter. Time is cut into fixed 60s windows aligned to
// the unix epoch; every scope keeps the count of the current window and of the previous one, and the usage
// "now" is estimated as
//
//	used = prev * (1 - elapsed/60s) + cur
//
// where elapsed is the time spent in the current window. Unlike a naive fixed window this cannot be burst
// to 2x the limit around a window boundary: right after a boundary the previous window still weighs ~100%.
// The estimate assumes the previous window's traffic was evenly spread, which is the usual (Cloudflare
// style) trade-off: O(1) state per scope instead of a log of timestamps.
//
//   - RPM: a request is admitted when used + 1 <= RPM.
//   - TPM: a request is admitted when used < TPM (any headroom admits it, so one large request is never
//     starved); it then reserves estTokens, and Ticket.Release replaces the reservation by the real usage.
//   - MaxParallel: number of tickets acquired and not yet released.
//
// Acquire is all-or-nothing: either every scope of the call is charged or none is.
//
// The memory and redis backends run the same arithmetic (IEEE doubles in Go and in Lua) on millisecond
// timestamps, so given the same clock they take identical decisions.
//
// # Fixed windows (opt-in, rate_limit.algorithm: fixed)
//
// AlgorithmFixed is the LiteLLM-compatible alternative: every scope has its own 60s window that opens at the
// first admitted request of the scope and closes exactly one window later; the next admitted request then
// opens a new one. RPM and TPM of a scope share that window. Inside it
//
//   - RPM: a request is admitted when count + 1 <= RPM;
//   - TPM: a request is admitted when tokens < TPM, reserves estTokens, and Release corrects the reservation
//     to the real usage as long as the window it was charged in is still the open one (a later correction is
//     dropped: the window it belongs to no longer counts);
//   - a rejection's RetryAfter is the time until the scope's window closes, which is exact: with no other
//     traffic the retried request is admitted then.
//
// Trade-off: a fixed window forgets everything at its boundary, so a caller can place a full limit at the
// end of one window and another full limit right after the next one opens, i.e. up to 2x the limit within a
// little more than zero seconds (and at most 2x within any 60s span). The sliding-window counter above does
// not allow that, which is why it stays the default; choose fixed when clients rely on "the limit is back
// 60 seconds after my first request" (with sliding, a key with RPM 1 can wait up to ~120s).
//
// Rejected requests never open, extend or charge a window in either algorithm.
package ratelimit

import (
	"context"
	"fmt"
	"math"
	"strings"
	"time"

	"stllm/internal/core"
)

// Window is the accounting window of RPM and TPM limits.
const Window = time.Minute

// Algorithm selects how RPM / TPM usage is windowed (see the package comment).
type Algorithm string

const (
	// AlgorithmSliding is the default sliding-window counter over clock-aligned windows.
	AlgorithmSliding Algorithm = "sliding"
	// AlgorithmFixed is a per-scope fixed window anchored at the scope's first admitted request.
	AlgorithmFixed Algorithm = "fixed"
)

// ParseAlgorithm validates a configured algorithm name. The empty string is the default (sliding).
func ParseAlgorithm(s string) (Algorithm, error) {
	switch Algorithm(s) {
	case "", AlgorithmSliding:
		return AlgorithmSliding, nil
	case AlgorithmFixed:
		return AlgorithmFixed, nil
	}
	return "", fmt.Errorf("ratelimit: unknown algorithm %q (want sliding or fixed)", s)
}

// Limit is the set of limits that applies to one scope.
type Limit struct {
	Scope       string // e.g. "key:<hash>", "team:<id>", "user:<id>", "global"
	RPM         int64  // 0 = unlimited
	TPM         int64  // 0 = unlimited
	MaxParallel int    // 0 = unlimited
}

// Info carries the most restrictive remaining values across the scopes of an Acquire, for response headers.
type Info struct {
	LimitRequests, RemainingRequests int64 // -1 when no RPM limit applies
	LimitTokens, RemainingTokens     int64 // -1 when no TPM limit applies
	// Reset is the time until the current accounting window ends: with the sliding algorithm that is when
	// usage starts to be discounted, with the fixed algorithm when the window of the reported scope (the one
	// behind RemainingRequests, or behind RemainingTokens when no RPM limit applies) closes and its usage is
	// forgotten. Zero when neither an RPM nor a TPM limit applies.
	Reset time.Duration
}

// Ticket represents an admitted request.
type Ticket interface {
	Info() Info
	// Release must be called exactly once when the request finishes (idempotent). actualTokens replaces the
	// estimate reserved at Acquire (so TPM accounting converges to real usage; pass the estimate again if unknown).
	Release(actualTokens int64)
}

// Limiter checks and charges limits.
type Limiter interface {
	// Acquire checks every limit; all-or-nothing (if any scope is exceeded nothing is consumed).
	// On violation it returns *core.Error: Status 429, Code core.CodeRateLimited, RetryAfter set, with a
	// Chinese message naming the scope kind and the limit (RPM/TPM/并发) that was hit. The scope id (for
	// instance a key hash) is never part of the message.
	//
	// Limits with a negative value are treated as unlimited. Entries with the same Scope are merged (the
	// smallest non-zero value of each limit wins). When no effective limit remains a no-op ticket is returned
	// without touching any state.
	Acquire(ctx context.Context, limits []Limit, estTokens int64) (Ticket, error)
	Close() error
}

// inlineScopes is the number of scopes handled without heap allocations for bookkeeping.
const inlineScopes = 8

// normalize drops scopes without effective limits and merges duplicates. It appends to dst.
func normalize(limits []Limit, dst []Limit) []Limit {
outer:
	for i := range limits {
		l := limits[i]
		if l.RPM < 0 {
			l.RPM = 0
		}
		if l.TPM < 0 {
			l.TPM = 0
		}
		if l.MaxParallel < 0 {
			l.MaxParallel = 0
		}
		if l.RPM == 0 && l.TPM == 0 && l.MaxParallel == 0 {
			continue
		}
		for j := range dst {
			if dst[j].Scope == l.Scope {
				dst[j].RPM = minNonZero(dst[j].RPM, l.RPM)
				dst[j].TPM = minNonZero(dst[j].TPM, l.TPM)
				dst[j].MaxParallel = int(minNonZero(int64(dst[j].MaxParallel), int64(l.MaxParallel)))
				continue outer
			}
		}
		dst = append(dst, l)
	}
	return dst
}

func minNonZero(a, b int64) int64 {
	if a == 0 {
		return b
	}
	if b == 0 || a < b {
		return a
	}
	return b
}

// Kinds of limit, shared with the Lua script (do not renumber).
const (
	kindRPM      = 1
	kindTPM      = 2
	kindParallel = 3
)

// parallelRetryAfter is the hint returned when a concurrency limit is hit: there is no way to know when an
// in-flight request will finish.
const parallelRetryAfter = time.Second

// weighted is the sliding-window estimate. elapsed and window are in milliseconds.
func weighted(prev, cur, elapsed, window int64) float64 {
	return float64(prev)*(1-float64(elapsed)/float64(window)) + float64(cur)
}

// retryMs returns after how many milliseconds prev*(1-elapsed/window)+cur <= budget holds again, assuming
// no further traffic. It mirrors the retry() function of the Lua script.
func retryMs(prev, cur, budget, elapsed, window int64) int64 {
	w := float64(window)
	var r float64
	if cur <= budget && prev > 0 {
		// The previous window decays enough within the current window.
		r = w*(1-float64(budget-cur)/float64(prev)) - float64(elapsed)
	} else {
		// Wait for the window to roll over; the current count then becomes the decaying one.
		r = w - float64(elapsed)
		if cur > budget {
			r += w * (1 - float64(budget)/float64(cur))
		}
	}
	return int64(math.Ceil(r))
}

func retryDuration(ms int64) time.Duration {
	if ms < 1 {
		ms = 1
	}
	return time.Duration(ms) * time.Millisecond
}

// scopeKind maps a scope to a human readable kind. The scope id is deliberately dropped.
func scopeKind(scope string) string {
	kind, _, _ := strings.Cut(scope, ":")
	switch kind {
	case "key":
		return "API 密钥"
	case "team":
		return "团队"
	case "user":
		return "用户"
	case "org", "organization":
		return "组织"
	case "project":
		return "项目"
	case "model":
		return "模型"
	case "global":
		return "网关全局"
	default:
		return "当前调用方"
	}
}

// scopeName is the LiteLLM vocabulary for a scope kind ("api_key", "team", ...). The scope id is dropped.
func scopeName(scope string) string {
	kind, _, _ := strings.Cut(scope, ":")
	switch kind {
	case "key":
		return "api_key"
	case "team", "user", "model", "global", "project":
		return kind
	case "org", "organization":
		return "organization"
	default:
		return "caller"
	}
}

// limitError builds the 429. The message has a Chinese sentence for people and, after it, the sentence
// LiteLLM clients and dashboards match on ("Rate limit exceeded for api_key. Limit type: requests.
// Current limit: 3, Remaining: 0."); unlike LiteLLM's it names the scope kind only, never the key hash.
// The same facts are on Error.Limit for programmatic use.
//
// Remaining is always 0 here: a request is only rejected when the window estimate has reached the limit
// (RPM: no whole request left; TPM: no headroom; concurrency: every slot taken).
func limitError(scope string, kind int, limit int64, retryAfter time.Duration) *core.Error {
	who := scopeKind(scope)
	var msg, typ string
	switch kind {
	case kindRPM:
		msg, typ = fmt.Sprintf("%s的请求速率已达上限（RPM %d），请稍后重试", who, limit), "requests"
	case kindTPM:
		msg, typ = fmt.Sprintf("%s的 Token 速率已达上限（TPM %d），请稍后重试", who, limit), "tokens"
	default:
		msg, typ = fmt.Sprintf("%s的并发请求数已达上限（并发 %d），请稍后重试", who, limit), "parallel_requests"
	}
	info := &core.LimitInfo{Scope: scopeName(scope), Type: typ, Limit: limit}
	msg += fmt.Sprintf(" (Rate limit exceeded for %s. Limit type: %s. Current limit: %d, Remaining: %d.)",
		info.Scope, info.Type, info.Limit, info.Remaining)
	e := core.ErrRateLimited(msg, retryAfter)
	e.Limit = info
	return e
}

func limitOf(l *Limit, kind int) int64 {
	switch kind {
	case kindRPM:
		return l.RPM
	case kindTPM:
		return l.TPM
	default:
		return int64(l.MaxParallel)
	}
}

var noLimitInfo = Info{LimitRequests: -1, RemainingRequests: -1, LimitTokens: -1, RemainingTokens: -1}

// addInfo folds one scope into info, keeping the most restrictive remaining values.
// usedReq/usedTok are the (rounded up) window estimates after the request was charged. reset is the time
// until the scope's window ends: the same for every scope with the sliding algorithm, per scope with fixed
// windows, where info.Reset follows the scope reported for requests (for tokens when no RPM limit applies).
func addInfo(info *Info, l *Limit, usedReq, usedTok int64, reset time.Duration) {
	if l.RPM > 0 {
		rem := max(l.RPM-usedReq, 0)
		if info.LimitRequests < 0 || rem < info.RemainingRequests ||
			(rem == info.RemainingRequests && l.RPM < info.LimitRequests) {
			info.LimitRequests, info.RemainingRequests = l.RPM, rem
			info.Reset = reset
		}
	}
	if l.TPM > 0 {
		rem := max(l.TPM-usedTok, 0)
		if info.LimitTokens < 0 || rem < info.RemainingTokens ||
			(rem == info.RemainingTokens && l.TPM < info.LimitTokens) {
			info.LimitTokens, info.RemainingTokens = l.TPM, rem
			if info.LimitRequests < 0 {
				info.Reset = reset
			}
		}
	}
}

// fixedLapsed reports whether a fixed window that opened at start (ms) no longer counts at now (ms). A
// window whose start lies in the future (the clock stepped back: wall-clock correction, redis failover to a
// master with a slower clock) is kept, so a backward step can only lengthen a window, never hand out a fresh
// one; only a start a whole window or more ahead is treated as garbage. It mirrors the Lua condition.
func fixedLapsed(start, now, window int64) bool {
	return now-start >= window || start-now >= window
}

// noopTicket is returned when no limit applies.
type noopTicket struct{}

func (noopTicket) Info() Info    { return noLimitInfo }
func (noopTicket) Release(int64) {}
