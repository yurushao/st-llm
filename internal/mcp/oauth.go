package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// OAuth 2.0 client-credentials authentication towards an upstream MCP server (RFC 6749 §4.4; MCP extension
// io.modelcontextprotocol/oauth-client-credentials).
//
// The gateway is the OAuth client: it exchanges a client id + secret at the configured token endpoint for an
// access token and presents it upstream as "Authorization: Bearer …". One token is shared by every request
// to the upstream; it is cached until shortly before it expires, refreshed by a single flight, and thrown
// away when the upstream answers 401 (the request is then retried once with a fresh token).
//
// The token endpoint is dialled through the same guarded transport as the MCP server itself (SSRF policy at
// dial time, no redirects, no environment proxy unless the server is declared in the config file). Neither
// the secret nor the token is ever logged or put into an error; of the authorization server's error body
// only the RFC 6749 "error" code survives, reduced to a safe alphabet.
//
// Not implemented: discovery of the token endpoint (RFC 9728 / RFC 8414 — the endpoint is configured),
// private_key_jwt client authentication, refresh tokens (the grant has none), and the interactive
// authorization-code flow.

// Token endpoint client authentication methods.
const (
	OAuthAuthPost  = "client_secret_post"  // credentials in the form body (the MCP extension's wording); default
	OAuthAuthBasic = "client_secret_basic" // HTTP Basic (RFC 6749 §2.3.1)
)

// OAuthClientCredentials configures the grant for one upstream.
type OAuthClientCredentials struct {
	TokenURL     string
	ClientID     string
	ClientSecret string
	Scopes       []string
	Audience     string // optional "audience" form parameter (Auth0-style authorization servers)
	// Resource is the RFC 8707 resource indicator. The MCP authorization specification has clients send the
	// MCP server's URL; "" omits the parameter (some authorization servers reject it).
	Resource   string
	AuthMethod string // OAuthAuthPost (default) | OAuthAuthBasic
}

func (o *OAuthClientCredentials) signature() string {
	if o == nil {
		return ""
	}
	return fmt.Sprintf("%q|%q|%q|%q|%q|%q|%q", o.TokenURL, o.ClientID, o.ClientSecret, o.Scopes, o.Audience, o.Resource, o.AuthMethod)
}

// OAuthError is a failure to obtain an access token. It never carries the secret, the token or free text of
// the authorization server.
type OAuthError struct {
	Status int    // HTTP status of the token endpoint (0: no usable HTTP answer)
	Code   string // RFC 6749 error code, sanitised ("invalid_client", …); may be empty
	Msg    string
	cause  error
}

func (e *OAuthError) Error() string {
	s := "mcp: 获取 OAuth 访问令牌失败: " + e.Msg
	if e.Status != 0 {
		s += fmt.Sprintf(" (HTTP %d", e.Status)
		if e.Code != "" {
			s += ", " + e.Code
		}
		s += ")"
	}
	return s
}

func (e *OAuthError) Unwrap() error { return e.cause }

const (
	oauthMaxBody       = 64 << 10
	oauthDefaultTTL    = 10 * time.Minute // when the token response has no expires_in
	oauthMinTTL        = 5 * time.Second
	oauthMaxTTL        = 24 * time.Hour
	oauthFailureBackof = 2 * time.Second // a failed fetch is not repeated more often than this
)

// refreshAt is when a token obtained at 'at' with the given lifetime stops being handed out: early enough
// that a request built now still arrives with a valid token (10% of the lifetime, at least 5s, at most 60s).
func refreshAt(at time.Time, ttl time.Duration) time.Time {
	margin := ttl / 10
	if margin < 5*time.Second {
		margin = 5 * time.Second
	}
	if margin > time.Minute {
		margin = time.Minute
	}
	if margin > ttl/2 {
		margin = ttl / 2
	}
	return at.Add(ttl - margin)
}

// tokenSource caches the access token of one upstream.
type tokenSource struct {
	cfg  *OAuthClientCredentials
	hc   *http.Client
	ua   string
	wait time.Duration // bound of one token request

	mu      sync.Mutex
	token   string
	fresh   time.Time // hand the token out until then
	flight  *tokenFlight
	lastErr error
	errAt   time.Time
	fetches int64
}

type tokenFlight struct {
	done  chan struct{}
	token string
	err   error
}

func newTokenSource(cfg *OAuthClientCredentials, hc *http.Client, ua string, wait time.Duration) *tokenSource {
	if wait <= 0 || wait > 30*time.Second {
		wait = 30 * time.Second
	}
	return &tokenSource{cfg: cfg, hc: hc, ua: ua, wait: wait}
}

// Token returns a valid access token, fetching one when none is cached or the cached one is about to expire.
// Concurrent callers share one request to the token endpoint.
func (ts *tokenSource) Token(ctx context.Context) (string, error) {
	ts.mu.Lock()
	now := time.Now()
	if ts.token != "" && now.Before(ts.fresh) {
		tok := ts.token
		ts.mu.Unlock()
		return tok, nil
	}
	if ts.lastErr != nil && now.Sub(ts.errAt) < oauthFailureBackof {
		// The authorization server just refused or failed: do not hammer it from every waiting request.
		err := ts.lastErr
		ts.mu.Unlock()
		return "", err
	}
	f := ts.flight
	if f == nil {
		f = &tokenFlight{done: make(chan struct{})}
		ts.flight = f
		ts.fetches++
		go ts.fetch(f)
	}
	ts.mu.Unlock()
	select {
	case <-f.done:
		return f.token, f.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// Invalidate forgets tok (the upstream rejected it). A newer token that replaced it meanwhile is kept.
func (ts *tokenSource) Invalidate(tok string) {
	ts.mu.Lock()
	if ts.token == tok {
		ts.token = ""
	}
	ts.mu.Unlock()
}

// fetch runs one token request on behalf of every waiter; it is not tied to any single caller's context.
func (ts *tokenSource) fetch(f *tokenFlight) {
	ctx, cancel := context.WithTimeout(context.Background(), ts.wait)
	tok, ttl, err := ts.request(ctx)
	cancel()
	ts.mu.Lock()
	now := time.Now()
	if err == nil {
		ts.token, ts.fresh, ts.lastErr = tok, refreshAt(now, ttl), nil
	} else {
		ts.lastErr, ts.errAt = err, now
	}
	ts.flight = nil
	ts.mu.Unlock()
	f.token, f.err = tok, err
	close(f.done)
}

func sanitizeOAuthCode(s string) string {
	if len(s) > 64 {
		s = s[:64]
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return ""
		}
	}
	return s
}

// validBearer reports whether tok can be sent in an Authorization header (RFC 6750 b64token alphabet, which
// also rules out header injection).
func validBearer(tok string) bool {
	if tok == "" || len(tok) > 8192 {
		return false
	}
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~+/=", c) >= 0) {
			return false
		}
	}
	return true
}

func (ts *tokenSource) request(ctx context.Context) (string, time.Duration, error) {
	cfg := ts.cfg
	form := url.Values{"grant_type": {"client_credentials"}}
	if len(cfg.Scopes) > 0 {
		form.Set("scope", strings.Join(cfg.Scopes, " "))
	}
	if cfg.Audience != "" {
		form.Set("audience", cfg.Audience)
	}
	if cfg.Resource != "" {
		form.Set("resource", cfg.Resource)
	}
	basic := cfg.AuthMethod == OAuthAuthBasic
	if !basic {
		form.Set("client_id", cfg.ClientID)
		form.Set("client_secret", cfg.ClientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, &OAuthError{Msg: "token_url 无效"}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if ts.ua != "" {
		req.Header.Set("User-Agent", ts.ua)
	}
	if basic {
		// RFC 6749 §2.3.1: id and secret are form-urlencoded before they go into the Basic credentials.
		req.SetBasicAuth(url.QueryEscape(cfg.ClientID), url.QueryEscape(cfg.ClientSecret))
	}
	resp, err := ts.hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return "", 0, &OAuthError{Msg: "令牌端点超时", cause: context.DeadlineExceeded}
		}
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // drop the URL
		}
		return "", 0, &OAuthError{Msg: "无法连接令牌端点", cause: err}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, oauthMaxBody+1))
	if len(body) > oauthMaxBody {
		return "", 0, &OAuthError{Status: resp.StatusCode, Msg: "令牌端点的响应过大"}
	}
	var out struct {
		AccessToken string          `json:"access_token"`
		TokenType   string          `json:"token_type"`
		ExpiresIn   json.RawMessage `json:"expires_in"`
		Error       string          `json:"error"`
	}
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	parsed := ct == "application/json" && json.Unmarshal(body, &out) == nil
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		e := &OAuthError{Status: resp.StatusCode, Msg: "令牌端点拒绝了请求"}
		if parsed {
			e.Code = sanitizeOAuthCode(out.Error)
		}
		return "", 0, e
	}
	if !parsed {
		return "", 0, &OAuthError{Status: resp.StatusCode, Msg: "令牌端点的响应不是 JSON"}
	}
	if !strings.EqualFold(out.TokenType, "bearer") {
		return "", 0, &OAuthError{Status: resp.StatusCode, Msg: "令牌类型不是 Bearer"}
	}
	if !validBearer(out.AccessToken) {
		return "", 0, &OAuthError{Status: resp.StatusCode, Msg: "令牌端点未返回可用的 access_token"}
	}
	ttl := oauthDefaultTTL
	if raw := strings.Trim(strings.TrimSpace(string(out.ExpiresIn)), `"`); raw != "" && raw != "null" {
		// expires_in is a number; some servers send it as a string.
		var secs float64
		if _, serr := fmt.Sscanf(raw, "%g", &secs); serr == nil && secs > 0 {
			ttl = time.Duration(secs * float64(time.Second))
		}
	}
	if ttl < oauthMinTTL {
		ttl = oauthMinTTL
	}
	if ttl > oauthMaxTTL {
		ttl = oauthMaxTTL
	}
	return out.AccessToken, ttl, nil
}
