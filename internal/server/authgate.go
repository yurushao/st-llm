package server

import (
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"stllm/internal/auth"
	"stllm/internal/config"
	"stllm/internal/core"
	"stllm/internal/secure"
)

// Data-plane throttle for repeated invalid credentials.
//
// Guessing virtual keys or replaying forged JWTs costs the gateway a hash, a database lookup (first sight of
// each value) or a signature check per attempt. After server.auth_fail_limit rejected credentials from one
// client address within authFailWindow, that address is answered 429 + Retry-After for
// server.auth_fail_lockout without looking at the credential at all.
//
// Tuned so that an office behind one NAT address is not locked out by a typo or a few misconfigured clients:
// the default limit is 100 failures in 5 minutes and the lockout is short (60s). Only credentials that were
// presented and are not recognised count — a missing key, an expired or blocked key and an expired (but
// authentic) token are configuration states, not guesses. A success does not clear the count: one valid key
// must not buy an attacker unlimited guesses. IPv6 clients are tracked per /64. Memory is bounded by
// secure.Throttle (16384 addresses, least valuable evicted first).
//
// The management API keeps its own, much stricter throttle (see adminIdentity).
type authGate struct {
	t        *secure.Throttle
	lockout  time.Duration
	lastFail atomic.Int64 // unix nanos of the latest counted failure; lets the healthy path skip the throttle's lock
}

const authFailWindow = 5 * time.Minute

func newAuthGate(cfg *config.Config) *authGate {
	if cfg.Server.AuthFailLimit < 0 {
		return nil
	}
	lockout := cfg.Server.AuthFailLockout.D()
	return &authGate{t: secure.NewThrottle(cfg.Server.AuthFailLimit, authFailWindow, lockout), lockout: lockout}
}

// throttleKey is the address a client is tracked under: the IPv4 address, or the /64 of an IPv6 address.
func throttleKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap()
	if addr.Is6() {
		if p, perr := addr.Prefix(64); perr == nil {
			return p.String()
		}
	}
	return addr.String()
}

// locked reports whether the client address is currently locked out.
func (g *authGate) locked(ip string) bool {
	if g == nil {
		return false
	}
	last := g.lastFail.Load()
	if last == 0 || time.Since(time.Unix(0, last)) > authFailWindow+g.lockout {
		return false // nobody failed recently: no entry can be locked
	}
	return !g.t.Allow(throttleKey(ip))
}

// countable reports whether an authentication error is a rejected credential (as opposed to a missing one
// or a known credential in an unusable state).
func countable(token string, e *core.Error) bool {
	return strings.TrimSpace(token) != "" && e.Status == http.StatusUnauthorized && e.Code == core.CodeInvalidAPIKey
}

func (g *authGate) failed(ip string) {
	if g == nil {
		return
	}
	g.lastFail.Store(time.Now().UnixNano())
	g.t.Fail(throttleKey(ip))
}

// authenticate is the data plane's entry to auth.Service.Authenticate, behind the invalid-credential throttle.
func (a *App) authenticate(r *http.Request) (*auth.Identity, *core.Error) {
	ip := clientIP(r)
	if a.gate.locked(ip) {
		a.metrics.RateLimited("auth")
		e := core.ErrRateLimited("来自该地址的无效凭证过多, 请检查 API Key 后稍后重试 (too many invalid credentials from this address)", a.gate.lockout)
		return nil, e
	}
	token := bearer(r)
	id, err := a.auth.Authenticate(r.Context(), token, ip)
	if err != nil {
		e := core.AsError(err)
		if countable(token, e) {
			a.gate.failed(ip)
		}
		return nil, e
	}
	return id, nil
}
