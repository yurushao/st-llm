package jwtauth

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"
)

// errUnavailable means the identity provider's keys or endpoints could not be obtained, so the token can be
// neither accepted nor declared invalid. errUnknownKid means the provider was reachable (recently enough)
// and does not publish the key the token names.
var (
	errUnavailable = errors.New("identity provider unavailable")
	errUnknownKid  = errors.New("token is signed with a key the issuer does not publish")
	errMissingKid  = errors.New("token has no kid header")
	errThrottled   = errors.New("refresh throttled")
)

const failBackoff = 5 * time.Second

// discovery is the subset of the OIDC provider metadata the gateway uses.
type discovery struct {
	Issuer        string
	JWKSURI       string
	AuthEndpoint  string
	TokenEndpoint string
	fetchedAt     time.Time
}

// keySetOptions configures a keySet.
type keySetOptions struct {
	Issuer      string // expected "issuer" of the discovery document
	JWKSURI     string // explicit key set URL; empty = discover
	AllowHTTP   bool
	TTL         time.Duration // refresh the key set after this age
	MaxStale    time.Duration // keep using a set that could not be refreshed for this long past TTL
	MinInterval time.Duration // minimum gap between fetches
	Client      *http.Client
	Now         func() time.Time
	Log         *slog.Logger
}

// keySet caches the verification keys of one issuer.
//
// Fetch policy: one fetch at a time (singleflight) and never more often than MinInterval (failBackoff after
// a failed attempt), no matter how many tokens with unknown kids arrive. A set older than TTL is refreshed
// in the background while it keeps being served; a refresh that fails or returns no usable key never
// replaces the last good set, which stays valid until TTL+MaxStale.
type keySet struct {
	o keySetOptions

	mu          sync.RWMutex
	keys        map[string]*pubKey
	list        []*pubKey
	fetchedAt   time.Time // last successful fetch
	lastAttempt time.Time
	lastFailed  bool
	disc        *discovery
	discFailAt  time.Time

	sf       singleflight.Group
	bg       atomic.Bool  // a background refresh is running
	fetches  atomic.Int64 // HTTP requests sent to the IdP (tests, diagnostics)
	closed   atomic.Bool
	bgCancel context.CancelFunc
	bgCtx    context.Context
}

func newKeySet(o keySetOptions) *keySet {
	ks := &keySet{o: o, keys: map[string]*pubKey{}}
	ks.bgCtx, ks.bgCancel = context.WithCancel(context.Background())
	return ks
}

func (ks *keySet) close() {
	if ks.closed.CompareAndSwap(false, true) {
		ks.bgCancel()
	}
}

// newIDPClient builds the HTTP client used for discovery, JWKS and token endpoints: bounded time, no
// redirects (an IdP endpoint that redirects is treated as a failure rather than followed somewhere else).
func newIDPClient(timeout time.Duration) *http.Client {
	tr := &http.Transport{
		Proxy:                  http.ProxyFromEnvironment,
		DialContext:            (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    timeout,
		ResponseHeaderTimeout:  timeout,
		MaxResponseHeaderBytes: 64 << 10,
		MaxIdleConns:           4,
		IdleConnTimeout:        60 * time.Second,
		ForceAttemptHTTP2:      true,
	}
	return &http.Client{
		Transport:     tr,
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func checkScheme(raw string, allowHTTP bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return fmt.Errorf("invalid URL %q", truncateForErr(raw))
	}
	if u.Scheme != "https" && !(allowHTTP && u.Scheme == "http") {
		return fmt.Errorf("URL %q must use https", raw)
	}
	return nil
}

// get fetches rawURL and returns at most limit bytes of a 200 response.
func (ks *keySet) get(ctx context.Context, rawURL string, limit int64) ([]byte, error) {
	if err := checkScheme(rawURL, ks.o.AllowHTTP); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	ks.fetches.Add(1)
	res, err := ks.o.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
		return nil, fmt.Errorf("GET %s: HTTP %d", rawURL, res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("GET %s: response larger than %d bytes", rawURL, limit)
	}
	return body, nil
}

// discover returns the provider metadata, fetching it when missing or older than TTL. A cached document is
// returned when the refetch fails.
func (ks *keySet) discover(ctx context.Context) (*discovery, error) {
	ks.mu.RLock()
	d := ks.disc
	ks.mu.RUnlock()
	now := ks.o.Now()
	if d != nil && now.Sub(d.fetchedAt) < ks.o.TTL {
		return d, nil
	}
	// One fetch at a time, and after a failure none for failBackoff: the login endpoint is unauthenticated
	// and must not be usable to make the gateway hammer an IdP that is down.
	v, err, _ := ks.sf.Do("disc", func() (any, error) {
		ks.mu.Lock()
		if at := ks.discFailAt; !at.IsZero() && ks.o.Now().Sub(at) < failBackoff {
			ks.mu.Unlock()
			return nil, errThrottled
		}
		ks.mu.Unlock()
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ks.o.Client.Timeout+time.Second)
		defer cancel()
		nd, ferr := ks.fetchDiscovery(fctx)
		ks.mu.Lock()
		defer ks.mu.Unlock()
		if ferr != nil {
			ks.discFailAt = ks.o.Now()
			return nil, ferr
		}
		ks.disc, ks.discFailAt = nd, time.Time{}
		return nd, nil
	})
	if err != nil {
		if d != nil {
			return d, nil
		}
		return nil, err
	}
	return v.(*discovery), nil
}

func (ks *keySet) fetchDiscovery(ctx context.Context) (*discovery, error) {
	body, err := ks.get(ctx, strings.TrimSuffix(ks.o.Issuer, "/")+"/.well-known/openid-configuration", 256<<10)
	if err != nil {
		return nil, err
	}
	doc, err := decodeObject(body)
	if err != nil {
		return nil, fmt.Errorf("discovery document: %v", err)
	}
	str := func(k string) string { s, _ := doc[k].(string); return s }
	d := &discovery{Issuer: str("issuer"), JWKSURI: str("jwks_uri"), AuthEndpoint: str("authorization_endpoint"),
		TokenEndpoint: str("token_endpoint"), fetchedAt: ks.o.Now()}
	// OIDC Discovery §4.3: the issuer in the metadata must be identical to the one it was requested for,
	// otherwise a document for another issuer could supply the keys.
	if d.Issuer != ks.o.Issuer {
		return nil, fmt.Errorf("discovery document names issuer %q, expected %q", truncateForErr(d.Issuer), ks.o.Issuer)
	}
	if err := checkScheme(d.JWKSURI, ks.o.AllowHTTP); err != nil {
		return nil, fmt.Errorf("discovery jwks_uri: %v", err)
	}
	return d, nil
}

// canAttempt reports whether the fetch rate limit allows a fetch now. Caller holds ks.mu.
func (ks *keySet) canAttempt(now time.Time) bool {
	if ks.lastAttempt.IsZero() {
		return true
	}
	gap := ks.o.MinInterval
	if ks.lastFailed && gap > failBackoff {
		gap = failBackoff
	}
	return now.Sub(ks.lastAttempt) >= gap
}

// refresh fetches the key set unless the rate limit forbids it (errThrottled). Concurrent callers share one fetch.
func (ks *keySet) refresh(ctx context.Context) error {
	_, err, _ := ks.sf.Do("jwks", func() (any, error) {
		ks.mu.Lock()
		now := ks.o.Now()
		if !ks.canAttempt(now) {
			ks.mu.Unlock()
			return nil, errThrottled
		}
		ks.lastAttempt = now
		ks.mu.Unlock()

		// The fetch is shared, so it must not die with the request that happened to start it.
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ks.o.Client.Timeout+time.Second)
		defer cancel()
		keys, ferr := ks.fetch(fctx)

		ks.mu.Lock()
		defer ks.mu.Unlock()
		if ferr != nil {
			ks.lastFailed = true
			ks.o.Log.Warn("jwtauth: 刷新 JWKS 失败", "issuer", ks.o.Issuer, "err", ferr.Error(), "cached_keys", len(ks.list))
			return nil, ferr
		}
		m := make(map[string]*pubKey, len(keys))
		for _, k := range keys {
			if k.kid != "" { // kid-less keys are reachable only through the require_kid=false path
				m[k.kid] = k
			}
		}
		ks.keys, ks.list, ks.fetchedAt, ks.lastFailed = m, keys, ks.o.Now(), false
		return nil, nil
	})
	return err
}

func (ks *keySet) fetch(ctx context.Context) ([]*pubKey, error) {
	uri := ks.o.JWKSURI
	if uri == "" {
		d, err := ks.discover(ctx)
		if err != nil {
			return nil, err
		}
		uri = d.JWKSURI
	}
	body, err := ks.get(ctx, uri, maxJWKSBytes)
	if err != nil {
		return nil, err
	}
	keys, skipped, err := parseJWKS(body)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("key set has no usable signature key (%d skipped)", skipped)
	}
	if skipped > 0 {
		ks.o.Log.Debug("jwtauth: JWKS 中有不可用的密钥被忽略", "issuer", ks.o.Issuer, "skipped", skipped)
	}
	return keys, nil
}

func (ks *keySet) refreshInBackground() {
	if ks.closed.Load() {
		return
	}
	ks.mu.RLock()
	ok := ks.canAttempt(ks.o.Now())
	ks.mu.RUnlock()
	if !ok || !ks.bg.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer ks.bg.Store(false)
		_ = ks.refresh(ks.bgCtx)
	}()
}

// lookup returns the cached key for (kid, alg) and the state of the cache.
func (ks *keySet) lookup(kid, alg string, requireKid bool) (k *pubKey, state int, err error) {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	now := ks.o.Now()
	switch age := now.Sub(ks.fetchedAt); {
	case len(ks.list) == 0:
		state = cacheEmpty
	case age < ks.o.TTL:
		state = cacheFresh
	case age < ks.o.TTL+ks.o.MaxStale:
		state = cacheStale
	default:
		state = cacheExpired
	}
	if kid != "" {
		return ks.keys[kid], state, nil
	}
	if requireKid {
		return nil, state, errMissingKid
	}
	// No kid: acceptable only when the choice of key is unambiguous.
	var match *pubKey
	for _, c := range ks.list {
		if c.fits(alg) {
			if match != nil {
				return nil, state, errMissingKid
			}
			match = c
		}
	}
	return match, state, nil
}

const (
	cacheEmpty = iota
	cacheFresh
	cacheStale
	cacheExpired
)

// key returns the verification key for a token header.
func (ks *keySet) key(ctx context.Context, kid, alg string, requireKid bool) (*pubKey, error) {
	if kid == "" && requireKid {
		return nil, errMissingKid
	}
	k, state, err := ks.lookup(kid, alg, requireKid)
	if err != nil {
		return nil, err
	}
	if k != nil {
		switch state {
		case cacheFresh:
			return k, nil
		case cacheStale:
			ks.refreshInBackground()
			return k, nil
		}
	}
	// Unknown key, nothing cached, or a set too old to trust: the IdP has to be asked (rate limited).
	rerr := ks.refresh(ctx)
	k, state, err = ks.lookup(kid, alg, requireKid)
	if err != nil {
		return nil, err
	}
	usable := state == cacheFresh || state == cacheStale
	if k != nil && usable {
		return k, nil
	}
	if rerr == nil {
		return nil, errUnknownKid
	}
	ks.mu.RLock()
	failed := ks.lastFailed
	ks.mu.RUnlock()
	if errors.Is(rerr, errThrottled) && usable && !failed {
		// The set was fetched successfully moments ago and does not contain this kid.
		return nil, errUnknownKid
	}
	return nil, fmt.Errorf("%w: %v", errUnavailable, rerr)
}
