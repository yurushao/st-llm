package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Transports of an upstream MCP server.
const (
	TransportHTTP = "http" // Streamable HTTP (falls back to HTTP+SSE when the server only speaks the old transport)
	TransportSSE  = "sse"  // legacy HTTP+SSE (2024-11-05)
)

// Upstream is the immutable definition of one upstream MCP server as the client needs it.
type Upstream struct {
	ID        string
	Alias     string
	URL       string
	Transport string
	// Headers are the static request headers (credentials included). Never logged, never returned.
	Headers http.Header
	Policy  GuardPolicy
	// Trusted marks servers declared in the config file: only those may be reached through the
	// environment's HTTP proxy (through a proxy the dial-time guard would see the proxy's address).
	Trusted bool
	// OAuth, when set, makes the gateway obtain a bearer token with the client-credentials grant and present
	// it upstream (see oauth.go). A caller-supplied Authorization header for this upstream takes precedence.
	OAuth *OAuthClientCredentials

	CallTimeout      time.Duration
	ConnectTimeout   time.Duration
	MaxResponseBytes int64
	ToolsTTL         time.Duration
	AllowedFails     int
	Cooldown         time.Duration
}

func (u *Upstream) signature() string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%s|%s|%v|%v|%d|%d|%d|%d|%d|%d|", u.ID, u.Alias, u.URL, u.Transport, u.Policy, u.Trusted,
		u.CallTimeout, u.ConnectTimeout, u.MaxResponseBytes, u.ToolsTTL, u.AllowedFails, u.Cooldown)
	keys := make([]string, 0, len(u.Headers))
	for k := range u.Headers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(h, "%s=%q|", k, u.Headers[k])
	}
	fmt.Fprintf(h, "oauth:%s", u.OAuth.signature())
	return hex.EncodeToString(h.Sum(nil))
}

// Event is a health transition or call outcome reported to the owner of the pool.
type Event struct {
	Kind     string // "cooldown_start" | "cooldown_end" | "tools_changed" | "prompts_changed" | "resources_changed"
	ServerID string
	Alias    string
	Err      string
}

// Options configure a Pool.
type Options struct {
	UserAgent     string
	ClientName    string
	ClientVersion string
	OnEvent       func(Event)
}

// Health is the observed state of one upstream.
type Health struct {
	Status        string    `json:"status"` // "healthy" | "unhealthy" | "unknown"
	Fails         int       `json:"consecutive_failures"`
	CooldownUntil time.Time `json:"cooldown_until,omitzero"`
	LastError     string    `json:"last_error,omitempty"`
	LastOK        time.Time `json:"last_ok,omitzero"`
	LastFailure   time.Time `json:"last_failure,omitzero"`
	Transport     string    `json:"negotiated_transport,omitempty"`
	Version       string    `json:"protocol_version,omitempty"`
}

// CallResult is the result of tools/call reduced to the fields the gateway relays.
type CallResult struct {
	Content    []map[string]any
	Structured any  // structuredContent, nil when absent
	HasStruct  bool // structuredContent present (it may legitimately be null-ish in the stateless revision)
	IsError    bool
}

// Errors.
var (
	ErrUnknownServer = errors.New("mcp: 未知的 MCP 服务")
	ErrTooLarge      = errors.New("mcp: 上游响应超过大小上限")
	ErrClosed        = errors.New("mcp: 连接已关闭")
	errSessionGone   = errors.New("mcp: 上游会话已失效")
)

// CooldownError is returned while an upstream is cooling down after repeated failures.
type CooldownError struct{ Until time.Time }

func (e *CooldownError) Error() string { return "mcp: 上游 MCP 服务暂时不可用 (冷却中)" }

// HTTPError is a non-2xx answer of the upstream. Body is never included: it is untrusted and may echo secrets.
type HTTPError struct {
	Status int
	RPC    *RPCError // JSON-RPC error carried in the body, when there was one
}

func (e *HTTPError) Error() string { return fmt.Sprintf("mcp: 上游返回 HTTP %d", e.Status) }

// ProtocolError is an upstream answer that violates the protocol.
type ProtocolError struct{ Msg string }

func (e *ProtocolError) Error() string { return "mcp: 上游协议错误: " + e.Msg }

// ErrorKind classifies an error of ListTools / CallTool for logs, metrics and client messages.
func ErrorKind(err error) string {
	var (
		cd *CooldownError
		he *HTTPError
		re *RPCError
		pe *ProtocolError
		oe *OAuthError
	)
	switch {
	case err == nil:
		return ""
	case errors.As(err, &cd):
		return "cooldown"
	case errors.As(err, &oe):
		return "oauth"
	case errors.As(err, &re):
		return "rpc"
	case errors.As(err, &he):
		if he.Status == http.StatusUnauthorized || he.Status == http.StatusForbidden {
			return "auth"
		}
		return "http"
	case errors.Is(err, ErrTooLarge), errors.Is(err, errSSETooLarge):
		return "too_large"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	case errors.As(err, &pe):
		return "protocol"
	case errors.Is(err, ErrUnknownServer):
		return "unknown_server"
	}
	return "transport"
}

// SafeError renders an error without URLs or upstream-controlled text, for logs and health views.
func SafeError(err error) string {
	if err == nil {
		return ""
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Op + ": " + SafeError(ue.Err)
	}
	var re *RPCError
	if errors.As(err, &re) {
		return fmt.Sprintf("rpc error %d", re.Code)
	}
	s := err.Error()
	if len(s) > 300 {
		s = truncateUTF8(s, 300)
	}
	return s
}

// ---------------------------------------------------------------- pool

// Pool owns the upstream servers: their HTTP transports, sessions, tools caches and health state.
type Pool struct {
	opt Options

	mu         sync.RWMutex
	servers    map[string]*server
	transports map[transportKey]*http.Transport
	closed     bool

	stop chan struct{}
	wg   sync.WaitGroup
}

type transportKey struct {
	policy  GuardPolicy
	trusted bool
}

// NewPool creates an empty pool. Close releases its connections.
func NewPool(opt Options) *Pool {
	if opt.ClientName == "" {
		opt.ClientName = "stllm-mcp-gateway"
	}
	if opt.ClientVersion == "" {
		opt.ClientVersion = "dev"
	}
	p := &Pool{opt: opt, servers: map[string]*server{}, transports: map[transportKey]*http.Transport{}, stop: make(chan struct{})}
	p.wg.Add(1)
	go p.janitor()
	return p
}

const (
	connIdleTTL     = 10 * time.Minute
	maxConnsPerHost = 256 // credential-specific sessions kept per upstream
	staleToolsMax   = 10 * time.Minute
)

func (p *Pool) janitor() {
	defer p.wg.Done()
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-p.stop:
			return
		case <-t.C:
			p.mu.RLock()
			list := make([]*server, 0, len(p.servers))
			for _, s := range p.servers {
				list = append(list, s)
			}
			p.mu.RUnlock()
			cut := time.Now().Add(-connIdleTTL).UnixNano()
			for _, s := range list {
				s.evict(func(c *conn) bool { return c.lastUsed.Load() < cut })
			}
		}
	}
}

func (p *Pool) transport(policy GuardPolicy, trusted bool) *http.Transport {
	key := transportKey{policy, trusted}
	if t := p.transports[key]; t != nil {
		return t
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second, Control: policy.Control}
	t := &http.Transport{
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
	}
	if trusted {
		t.Proxy = http.ProxyFromEnvironment
	}
	p.transports[key] = t
	return t
}

// Set replaces the set of upstream servers. Servers whose definition did not change keep their sessions,
// caches and health state; removed or changed ones are closed.
func (p *Pool) Set(ups []*Upstream) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	next := make(map[string]*server, len(ups))
	var drop []*server
	for _, u := range ups {
		sig := u.signature()
		if old := p.servers[u.ID]; old != nil && old.sig == sig {
			next[u.ID] = old
			continue
		}
		srv := &server{
			pool: p, up: u, sig: sig, conns: map[string]*conn{},
			hc: &http.Client{
				Transport: p.transport(u.Policy, u.Trusted),
				// Redirects are never followed: a redirect could carry the configured credentials to another host.
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			},
		}
		if u.OAuth != nil {
			// The token endpoint is reached through the same guarded, redirect-free client as the server.
			srv.tokens = newTokenSource(u.OAuth, srv.hc, p.opt.UserAgent, u.ConnectTimeout)
		}
		next[u.ID] = srv
	}
	for id, old := range p.servers {
		if next[id] != old {
			drop = append(drop, old)
		}
	}
	p.servers = next
	p.mu.Unlock()
	for _, s := range drop {
		s.close()
	}
}

func (p *Pool) server(id string) (*server, error) {
	p.mu.RLock()
	s := p.servers[id]
	p.mu.RUnlock()
	if s == nil {
		return nil, ErrUnknownServer
	}
	return s, nil
}

// ListTools returns the (cached) tool list of an upstream. cred holds caller-supplied request headers for
// this upstream (nil for the gateway's own credentials); sessions and caches are kept per credential.
func (p *Pool) ListTools(ctx context.Context, serverID string, cred http.Header) ([]Tool, error) {
	s, err := p.server(serverID)
	if err != nil {
		return nil, err
	}
	// A cached list is served without contacting the upstream, also while it is cooling down (then even a
	// stale one): listing stays stable through an outage, calls fail fast.
	if c := s.conn(cred); c != nil {
		if tools, ok := c.cachedTools(s.up.ToolsTTL); ok {
			return tools, nil
		}
		if s.coolingDown() {
			if tools, ok := c.cachedTools(staleToolsMax); ok {
				return tools, nil
			}
		}
	}
	c, err := s.admit(cred)
	if err != nil {
		return nil, err
	}
	return c.listTools(ctx)
}

// CallTool invokes a tool on an upstream. A *RPCError is the upstream's own JSON-RPC error.
func (p *Pool) CallTool(ctx context.Context, serverID, name string, args json.RawMessage, cred http.Header) (*CallResult, error) {
	s, err := p.server(serverID)
	if err != nil {
		return nil, err
	}
	c, err := s.admit(cred)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, s.up.CallTimeout)
	defer cancel()
	params := map[string]any{"name": name}
	if len(bytes.TrimSpace(args)) > 0 && !bytes.Equal(bytes.TrimSpace(args), []byte("null")) {
		params["arguments"] = args
	} else {
		params["arguments"] = map[string]any{}
	}
	raw, err := c.request(cctx, "tools/call", params, name)
	if err == nil {
		var res *CallResult
		if res, err = parseCallResult(raw); err == nil {
			s.report(ctx, nil, len(cred) > 0)
			return res, nil
		}
	}
	s.report(ctx, err, len(cred) > 0)
	return nil, err
}

// Probe forces a fresh tools/list (health check), bypassing the cache and the cooldown.
func (p *Pool) Probe(ctx context.Context, serverID string) (int, error) {
	s, err := p.server(serverID)
	if err != nil {
		return 0, err
	}
	c := s.conn(nil)
	if c == nil {
		return 0, ErrClosed
	}
	c.invalidateTools()
	tools, err := c.listTools(ctx)
	return len(tools), err
}

// Invalidate drops the cached tool lists of an upstream.
func (p *Pool) Invalidate(serverID string) {
	if s, err := p.server(serverID); err == nil {
		s.mu.Lock()
		for _, c := range s.conns {
			c.invalidateTools()
		}
		s.mu.Unlock()
	}
}

// Health reports the observed state of an upstream.
func (p *Pool) Health(serverID string) Health {
	s, err := p.server(serverID)
	if err != nil {
		return Health{Status: "unknown"}
	}
	return s.health()
}

// Close terminates every session and stops background work.
func (p *Pool) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	servers := p.servers
	p.servers = map[string]*server{}
	trs := p.transports
	p.mu.Unlock()
	close(p.stop)
	for _, s := range servers {
		s.close()
	}
	p.wg.Wait()
	for _, t := range trs {
		t.CloseIdleConnections()
	}
}

func (p *Pool) emit(ev Event) {
	if p.opt.OnEvent != nil {
		p.opt.OnEvent(ev)
	}
}

// ---------------------------------------------------------------- server

type server struct {
	pool *Pool
	up   *Upstream
	sig  string
	hc   *http.Client
	// tokens is the OAuth client-credentials token cache (nil without OAuth).
	tokens *tokenSource

	mu        sync.Mutex
	caps      Caps // capabilities last declared on the gateway's own session
	haveCaps  bool
	conns     map[string]*conn
	closed    bool
	fails     int
	cooling   bool
	coolUntil time.Time
	lastErr   string
	lastOK    time.Time
	lastFail  time.Time
}

func credKey(cred http.Header) string {
	if len(cred) == 0 {
		return ""
	}
	keys := make([]string, 0, len(cred))
	for k := range cred {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		fmt.Fprintf(h, "%s=%q|", k, cred[k])
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// admit refuses calls while the upstream is cooling down and returns the session for the credential.
func (s *server) admit(cred http.Header) (*conn, error) {
	s.mu.Lock()
	if s.cooling {
		if now := time.Now(); now.Before(s.coolUntil) {
			until := s.coolUntil
			s.mu.Unlock()
			return nil, &CooldownError{Until: until}
		}
		// Cooldown over: let traffic probe the upstream again. One more failure re-enters the cooldown at once
		// (the failure counter is only reset by a success).
		s.cooling = false
		s.mu.Unlock()
		s.pool.emit(Event{Kind: "cooldown_end", ServerID: s.up.ID, Alias: s.up.Alias})
	} else {
		s.mu.Unlock()
	}
	c := s.conn(cred)
	if c == nil {
		return nil, ErrClosed
	}
	return c, nil
}

func (s *server) coolingDown() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cooling && time.Now().Before(s.coolUntil)
}

func (s *server) conn(cred http.Header) *conn {
	key := credKey(cred)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	c := s.conns[key]
	if c == nil {
		if len(s.conns) >= maxConnsPerHost {
			var oldest *conn
			for _, o := range s.conns {
				if o.key != "" && (oldest == nil || o.lastUsed.Load() < oldest.lastUsed.Load()) {
					oldest = o
				}
			}
			if oldest != nil {
				delete(s.conns, oldest.key)
				go oldest.close()
			}
		}
		c = &conn{srv: s, key: key, cred: cred.Clone(), lock: make(chan struct{}, 1)}
		s.conns[key] = c
	}
	c.lastUsed.Store(time.Now().UnixNano())
	return c
}

func (s *server) evict(match func(*conn) bool) {
	s.mu.Lock()
	var out []*conn
	for k, c := range s.conns {
		if match(c) {
			delete(s.conns, k)
			out = append(out, c)
		}
	}
	s.mu.Unlock()
	for _, c := range out {
		c.close()
	}
}

func (s *server) close() {
	s.mu.Lock()
	s.closed = true
	conns := s.conns
	s.conns = map[string]*conn{}
	s.mu.Unlock()
	for _, c := range conns {
		c.close()
	}
}

// report feeds one outcome into the health state. A caller that went away, an error the upstream itself
// reported over JSON-RPC (it is alive) and a rejected caller-supplied credential do not count as failures.
func (s *server) report(parent context.Context, err error, callerCred bool) {
	kind := ErrorKind(err)
	switch {
	case kind == "cooldown", kind == "unknown_server":
		return
	case kind == "cancelled" || (kind == "timeout" && parent.Err() != nil):
		return // the caller gave up; says nothing about the upstream
	case kind == "auth" && callerCred:
		return
	}
	var ev *Event
	s.mu.Lock()
	if err == nil || kind == "rpc" {
		s.fails, s.lastOK = 0, time.Now()
		s.cooling = false
	} else {
		s.fails++
		s.lastFail, s.lastErr = time.Now(), kind+": "+SafeError(err)
		if s.fails >= s.up.AllowedFails && s.up.Cooldown > 0 {
			started := !s.cooling
			s.cooling, s.coolUntil = true, time.Now().Add(s.up.Cooldown)
			if started {
				ev = &Event{Kind: "cooldown_start", ServerID: s.up.ID, Alias: s.up.Alias, Err: s.lastErr}
			}
		}
	}
	s.mu.Unlock()
	if ev != nil {
		s.pool.emit(*ev)
	}
}

func (s *server) health() Health {
	s.mu.Lock()
	h := Health{Fails: s.fails, LastError: s.lastErr, LastOK: s.lastOK, LastFailure: s.lastFail}
	switch {
	case s.cooling && time.Now().Before(s.coolUntil):
		h.Status, h.CooldownUntil = "unhealthy", s.coolUntil
	case s.fails > 0:
		h.Status = "unhealthy"
	case !s.lastOK.IsZero():
		h.Status = "healthy"
		h.LastError = ""
	default:
		h.Status = "unknown"
	}
	c := s.conns[""]
	s.mu.Unlock()
	if c != nil {
		if st := c.st.Load(); st != nil {
			h.Transport, h.Version = st.modeName(), st.version
		}
	}
	return h
}

// ---------------------------------------------------------------- conn

const (
	modeStreamable = iota + 1 // Streamable HTTP, handshake era
	modeSSE                   // legacy HTTP+SSE
	modeModern                // Streamable HTTP, stateless 2026-07-28
)

// connState is one established session. It is immutable once published.
type connState struct {
	mode        int
	session     string
	version     string
	listChanged bool
	caps        Caps
	sse         *sseSession
	cancel      context.CancelFunc // stops the SSE stream / notification listener
}

func (st *connState) modeName() string {
	switch st.mode {
	case modeStreamable:
		return "streamable-http"
	case modeSSE:
		return "sse"
	case modeModern:
		return "streamable-http-stateless"
	}
	return ""
}

// conn is the session of one (upstream, credential) pair.
type conn struct {
	srv  *server
	key  string
	cred http.Header

	lock     chan struct{} // serialises (re-)initialisation; a channel so waiters honour their context
	st       atomic.Pointer[connState]
	nextID   atomic.Int64
	lastUsed atomic.Int64
	closed   atomic.Bool

	tmu       sync.Mutex
	tools     []Tool
	haveTools bool
	toolsAt   time.Time
	toolsGen  uint64
	flight    *toolsFlight

	prompts   listCache[Prompt]
	resources listCache[Resource]
	templates listCache[ResourceTemplate]
}

type toolsFlight struct {
	done  chan struct{}
	tools []Tool
	err   error
}

func (c *conn) up() *Upstream { return c.srv.up }

// ensure returns the established session, initialising it once (concurrent callers wait for the same handshake).
func (c *conn) ensure(ctx context.Context) (*connState, error) {
	if st := c.st.Load(); st != nil {
		return st, nil
	}
	select {
	case c.lock <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { <-c.lock }()
	if st := c.st.Load(); st != nil {
		return st, nil
	}
	if c.closed.Load() {
		return nil, ErrClosed
	}
	ictx, cancel := context.WithTimeout(ctx, c.up().ConnectTimeout)
	defer cancel()
	st, err := c.handshake(ictx)
	if err != nil {
		return nil, err
	}
	var lctx context.Context
	if st.mode == modeStreamable && st.listChanged && c.key == "" {
		lctx, st.cancel = context.WithCancel(context.Background())
	}
	c.st.Store(st)
	if c.key == "" {
		c.srv.mu.Lock()
		c.srv.caps, c.srv.haveCaps = st.caps, true
		c.srv.mu.Unlock()
	}
	if c.closed.Load() { // closed while the handshake ran
		c.drop(st)
		return nil, ErrClosed
	}
	if lctx != nil {
		go c.listen(lctx, st)
	}
	return st, nil
}

// drop forgets a session (after the upstream reported it gone) so the next request re-initialises.
func (c *conn) drop(st *connState) {
	if c.st.CompareAndSwap(st, nil) {
		if st.cancel != nil {
			st.cancel()
		}
		c.invalidateTools()
		c.prompts.invalidate()
		c.resources.invalidate()
		c.templates.invalidate()
	}
}

func (c *conn) close() {
	if c.closed.Swap(true) {
		return
	}
	st := c.st.Swap(nil)
	if st == nil {
		return
	}
	if st.cancel != nil {
		st.cancel()
	}
	if st.mode == modeStreamable && st.session != "" {
		// Best effort: tell the upstream the session is over (it may answer 405).
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.up().URL, nil)
			if err != nil {
				return
			}
			c.setHeaders(req, st, "", "")
			if c.authorize(ctx, req) != nil {
				return
			}
			if resp, derr := c.srv.hc.Do(req); derr == nil {
				_ = resp.Body.Close()
			}
		}()
	}
}

func (c *conn) handshake(ctx context.Context) (*connState, error) {
	if c.up().Transport == TransportSSE {
		return c.openSSE(ctx)
	}
	st, err := c.initStreamable(ctx)
	if err == nil {
		return st, nil
	}
	// Backwards compatibility as the Streamable HTTP specification describes it: a 400 / 404 / 405 to the
	// initialize POST means the server does not speak this transport era.
	var he *HTTPError
	if !errors.As(err, &he) || (he.Status != http.StatusBadRequest && he.Status != http.StatusNotFound && he.Status != http.StatusMethodNotAllowed) {
		return nil, err
	}
	if he.RPC != nil {
		// A JSON-RPC error body: possibly a server of the stateless revision, which has no initialize.
		if mst, merr := c.discoverModern(ctx); merr == nil {
			return mst, nil
		}
	}
	if sst, serr := c.openSSE(ctx); serr == nil {
		return sst, nil
	}
	return nil, err
}

func (c *conn) clientInfo() map[string]any {
	return map[string]any{"name": c.srv.pool.opt.ClientName, "version": c.srv.pool.opt.ClientVersion}
}

func (c *conn) initParams() map[string]any {
	return map[string]any{"protocolVersion": VersionLatestLegacy, "capabilities": map[string]any{}, "clientInfo": c.clientInfo()}
}

type listChangedCap struct {
	ListChanged bool `json:"listChanged"`
}

type serverCaps struct {
	Tools     *listChangedCap `json:"tools"`
	Prompts   *listChangedCap `json:"prompts"`
	Resources *listChangedCap `json:"resources"`
}

func (sc *serverCaps) caps() Caps {
	return Caps{Tools: sc.Tools != nil, Prompts: sc.Prompts != nil, Resources: sc.Resources != nil}
}

// anyListChanged reports whether the server announces changes of any list the gateway caches.
func (sc *serverCaps) anyListChanged() bool {
	for _, c := range []*listChangedCap{sc.Tools, sc.Prompts, sc.Resources} {
		if c != nil && c.ListChanged {
			return true
		}
	}
	return false
}

type initResult struct {
	ProtocolVersion string     `json:"protocolVersion"`
	Capabilities    serverCaps `json:"capabilities"`
}

func parseInit(raw json.RawMessage) (*initResult, error) {
	var res initResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, &ProtocolError{"initialize 结果无法解析"}
	}
	if !IsLegacyVersion(res.ProtocolVersion) {
		// The server answered with a revision we do not speak: the specification says to disconnect.
		return nil, &ProtocolError{"不支持的协议版本 " + truncateUTF8(res.ProtocolVersion, 32)}
	}
	return &res, nil
}

func (c *conn) initStreamable(ctx context.Context) (*connState, error) {
	st := &connState{mode: modeStreamable}
	raw, hdr, err := c.exchange(ctx, st, "initialize", c.initParams(), "")
	if err != nil {
		return nil, err
	}
	res, err := parseInit(raw)
	if err != nil {
		return nil, err
	}
	st.version = res.ProtocolVersion
	st.caps = res.Capabilities.caps()
	st.listChanged = res.Capabilities.anyListChanged()
	if sid := hdr.Get(HeaderSessionID); sid != "" {
		if !ValidSessionID(sid) {
			return nil, &ProtocolError{"非法的 Mcp-Session-Id"}
		}
		st.session = sid
	}
	if err := c.notify(ctx, st, "notifications/initialized", nil); err != nil {
		return nil, err
	}
	return st, nil
}

func (c *conn) discoverModern(ctx context.Context) (*connState, error) {
	st := &connState{mode: modeModern, version: VersionModern}
	raw, _, err := c.exchange(ctx, st, "server/discover", map[string]any{}, "")
	if err != nil {
		return nil, err
	}
	var res struct {
		SupportedVersions []string   `json:"supportedVersions"`
		Capabilities      serverCaps `json:"capabilities"`
	}
	if json.Unmarshal(raw, &res) != nil {
		return nil, &ProtocolError{"server/discover 结果无法解析"}
	}
	st.caps = res.Capabilities.caps()
	for _, v := range res.SupportedVersions {
		if v == VersionModern {
			return st, nil
		}
	}
	return nil, &ProtocolError{"上游不支持协议版本 " + VersionModern}
}

// setHeaders writes the request headers: static ones, then the caller's for this upstream, then the
// protocol headers (which neither can override).
func (c *conn) setHeaders(req *http.Request, st *connState, method, name string) {
	for k, vs := range c.up().Headers {
		req.Header[k] = append([]string(nil), vs...)
	}
	for k, vs := range c.cred {
		req.Header[k] = append([]string(nil), vs...)
	}
	if ua := c.srv.pool.opt.UserAgent; ua != "" {
		req.Header.Set("User-Agent", ua)
	}
	for _, h := range []string{HeaderSessionID, HeaderProtocolVersion, HeaderMethod, HeaderName} {
		req.Header.Del(h)
	}
	if st == nil {
		return
	}
	if st.session != "" {
		req.Header.Set(HeaderSessionID, st.session)
	}
	switch {
	case st.mode == modeModern:
		req.Header.Set(HeaderProtocolVersion, st.version)
		if method != "" {
			req.Header.Set(HeaderMethod, method)
		}
		if name != "" {
			req.Header.Set(HeaderName, EncodeHeaderValue(name))
		}
	case st.version >= "2025-06-18": // the header exists since that revision (dates compare lexically)
		req.Header.Set(HeaderProtocolVersion, st.version)
	}
}

func (c *conn) newRequest(ctx context.Context, st *connState, target string, msg *Message, name string) (*http.Request, error) {
	body, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	c.setHeaders(req, st, msg.Method, name)
	if err := c.authorize(ctx, req); err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	return req, nil
}

// authorize adds the OAuth access token of the upstream (when it uses the client-credentials grant) unless
// the caller supplied its own Authorization for this upstream.
func (c *conn) authorize(ctx context.Context, req *http.Request) error {
	ts := c.srv.tokens
	if ts == nil || c.cred.Get("Authorization") != "" {
		return nil
	}
	tok, err := ts.Token(ctx)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	return nil
}

// rejected is told the status of every upstream answer: a 401 to a request that carried the gateway's OAuth
// token retires that token, so the next request fetches a fresh one.
func (c *conn) rejected(req *http.Request, status int) {
	if status != http.StatusUnauthorized || c.srv.tokens == nil || c.cred.Get("Authorization") != "" {
		return
	}
	if tok, ok := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer "); ok {
		c.srv.tokens.Invalidate(tok)
	}
}

// oauthRetry reports whether err is the upstream refusing the gateway's OAuth token (worth one retry with a
// new token).
func (c *conn) oauthRetry(err error) bool {
	var he *HTTPError
	return c.srv.tokens != nil && c.cred.Get("Authorization") == "" && errors.As(err, &he) && he.Status == http.StatusUnauthorized
}

func (c *conn) withMeta(st *connState, params map[string]any) map[string]any {
	if st.mode != modeModern {
		return params
	}
	out := make(map[string]any, len(params)+1)
	for k, v := range params {
		out[k] = v
	}
	out["_meta"] = map[string]any{
		MetaProtocolVersion: st.version, MetaClientInfo: c.clientInfo(), MetaClientCapabilities: map[string]any{},
	}
	return out
}

// request performs one JSON-RPC request, re-initialising once when the upstream reports the session gone.
func (c *conn) request(ctx context.Context, method string, params map[string]any, name string) (json.RawMessage, error) {
	reauthorized := false
	for attempt := 0; ; attempt++ {
		st, err := c.ensure(ctx)
		if err != nil {
			if c.oauthRetry(err) && !reauthorized && ctx.Err() == nil {
				reauthorized = true // the handshake ran into a retired token; it has been dropped
				attempt--
				continue
			}
			return nil, err
		}
		c.lastUsed.Store(time.Now().UnixNano())
		raw, _, err := c.exchange(ctx, st, method, params, name)
		if c.oauthRetry(err) && !reauthorized && ctx.Err() == nil {
			reauthorized = true
			attempt--
			continue
		}
		if errors.Is(err, errSessionGone) {
			c.drop(st)
			if attempt == 0 && ctx.Err() == nil {
				continue
			}
			return nil, &ProtocolError{"上游会话反复失效"}
		}
		return raw, err
	}
}

// exchange sends one request on an established (or provisional) session and returns its result.
func (c *conn) exchange(ctx context.Context, st *connState, method string, params map[string]any, name string) (json.RawMessage, http.Header, error) {
	id := c.nextID.Add(1)
	idRaw := json.RawMessage(strconv.FormatInt(id, 10))
	msg := &Message{JSONRPC: "2.0", ID: idRaw, Method: method}
	if p := c.withMeta(st, params); p != nil {
		raw, err := json.Marshal(p)
		if err != nil {
			return nil, nil, err
		}
		msg.Params = raw
	}
	if st.mode == modeSSE {
		res, err := c.exchangeSSE(ctx, st, msg)
		return res, nil, err
	}
	req, err := c.newRequest(ctx, st, c.up().URL, msg, name)
	if err != nil {
		return nil, nil, err
	}
	resp, err := c.srv.hc.Do(req)
	if err != nil {
		c.cancelUpstream(ctx, st, idRaw)
		return nil, nil, err
	}
	defer resp.Body.Close()
	c.rejected(req, resp.StatusCode)
	res, err := c.readResponse(ctx, st, resp, idRaw)
	if err != nil && ctx.Err() != nil {
		c.cancelUpstream(ctx, st, idRaw)
		err = ctx.Err()
	}
	return res, resp.Header, err
}

// cancelUpstream tells a handshake-era upstream that a request was abandoned. (In the stateless revision
// closing the response stream is the cancellation signal.)
func (c *conn) cancelUpstream(ctx context.Context, st *connState, id json.RawMessage) {
	if ctx.Err() == nil || st.mode == modeModern || st.version == "" {
		return
	}
	go func() {
		nctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = c.notify(nctx, st, "notifications/cancelled", map[string]any{"requestId": id, "reason": "client cancelled"})
	}()
}

// notify sends a notification (or, with a response message, an answer to a server request).
func (c *conn) notify(ctx context.Context, st *connState, method string, params map[string]any) error {
	msg := &Message{JSONRPC: "2.0", Method: method}
	if params != nil {
		msg.Params, _ = json.Marshal(params)
	}
	return c.send(ctx, st, msg)
}

func (c *conn) send(ctx context.Context, st *connState, msg *Message) error {
	target := c.up().URL
	if st.mode == modeSSE {
		target = st.sse.endpoint
	}
	req, err := c.newRequest(ctx, st, target, msg, "")
	if err != nil {
		return err
	}
	resp, err := c.srv.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	c.rejected(req, resp.StatusCode)
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode == http.StatusNotFound && st.session != "" {
		return errSessionGone
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return &HTTPError{Status: resp.StatusCode}
	}
	return nil
}

func sameID(a, b json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(a), bytes.TrimSpace(b))
}

// readResponse extracts the response to request id from a POST answer (JSON or an SSE stream).
func (c *conn) readResponse(ctx context.Context, st *connState, resp *http.Response, id json.RawMessage) (json.RawMessage, error) {
	max := c.up().MaxResponseBytes
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		if resp.StatusCode == http.StatusNotFound && st.session != "" {
			return nil, errSessionGone
		}
		he := &HTTPError{Status: resp.StatusCode}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		var m Message
		if json.Unmarshal(body, &m) == nil && m.Error != nil {
			he.RPC = m.Error
		}
		return nil, he
	}
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	switch ct {
	case "text/event-stream":
		rd := newSSEReader(resp.Body, max, int(max))
		for {
			ev, err := rd.next()
			if err != nil {
				if errors.Is(err, errSSETooLarge) {
					return nil, ErrTooLarge
				}
				if errors.Is(err, io.EOF) {
					return nil, &ProtocolError{"响应流在返回结果前结束"}
				}
				return nil, err
			}
			var m Message
			if json.Unmarshal(ev.Data, &m) != nil {
				continue
			}
			if m.IsResponse() {
				if !sameID(m.ID, id) {
					continue
				}
				if m.Error != nil {
					return nil, m.Error
				}
				return m.Result, nil
			}
			c.incoming(st, &m)
		}
	case "application/json":
		body, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
		if err != nil {
			return nil, err
		}
		if int64(len(body)) > max {
			return nil, ErrTooLarge
		}
		var m Message
		if err := json.Unmarshal(body, &m); err != nil {
			return nil, &ProtocolError{"响应不是合法的 JSON-RPC 消息"}
		}
		if !m.IsResponse() || !sameID(m.ID, id) {
			return nil, &ProtocolError{"响应与请求不匹配"}
		}
		if m.Error != nil {
			return nil, m.Error
		}
		return m.Result, nil
	}
	return nil, &ProtocolError{"意外的响应类型 (HTTP " + strconv.Itoa(resp.StatusCode) + ")"}
}

// incoming handles a notification or request that arrived from the upstream.
func (c *conn) incoming(st *connState, m *Message) {
	switch {
	case m.IsNotification():
		switch m.Method {
		case "notifications/tools/list_changed":
			c.invalidateTools()
			c.srv.pool.emit(Event{Kind: "tools_changed", ServerID: c.up().ID, Alias: c.up().Alias})
		case "notifications/prompts/list_changed":
			c.prompts.invalidate()
			c.srv.pool.emit(Event{Kind: "prompts_changed", ServerID: c.up().ID, Alias: c.up().Alias})
		case "notifications/resources/list_changed":
			c.resources.invalidate()
			c.templates.invalidate()
			c.srv.pool.emit(Event{Kind: "resources_changed", ServerID: c.up().ID, Alias: c.up().Alias})
		}
	case m.IsRequest():
		if c.st.Load() != st {
			return // not (or no longer) the established session
		}
		// The gateway declares no client capabilities (no sampling, roots or elicitation): only ping is answered.
		reply := &Message{JSONRPC: "2.0", ID: m.ID}
		if m.Method == "ping" {
			reply.Result = json.RawMessage(`{}`)
		} else {
			reply.Error = NewRPCError(CodeMethodNotFound, "Method not found", nil)
		}
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = c.send(ctx, st, reply)
		}()
	}
}

// listen keeps the optional GET stream of a Streamable HTTP session open to receive list_changed
// notifications. It gives up quietly when the server offers no such stream (405).
func (c *conn) listen(ctx context.Context, st *connState) {
	backoff := time.Second
	for attempt := 0; attempt < 6 && ctx.Err() == nil && c.st.Load() == st; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.up().URL, nil)
		if err != nil {
			return
		}
		c.setHeaders(req, st, "", "")
		if c.authorize(ctx, req) != nil {
			return
		}
		req.Header.Set("Accept", "text/event-stream")
		resp, err := c.srv.hc.Do(req)
		if err == nil {
			c.rejected(req, resp.StatusCode)
			ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
			if resp.StatusCode != http.StatusOK || ct != "text/event-stream" {
				_ = resp.Body.Close()
				return
			}
			started := time.Now()
			rd := newSSEReader(resp.Body, 0, 1<<20)
			for {
				ev, rerr := rd.next()
				if rerr != nil {
					break
				}
				var m Message
				if json.Unmarshal(ev.Data, &m) == nil {
					c.incoming(st, &m)
				}
			}
			_ = resp.Body.Close()
			if time.Since(started) > time.Minute {
				attempt, backoff = 0, time.Second
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
}

// ---------------------------------------------------------------- legacy HTTP+SSE

type sseSession struct {
	endpoint string
	mu       sync.Mutex
	pending  map[string]chan *Message
	done     chan struct{}
}

func (s *sseSession) register(id string) chan *Message {
	ch := make(chan *Message, 1)
	s.mu.Lock()
	s.pending[id] = ch
	s.mu.Unlock()
	return ch
}

func (s *sseSession) unregister(id string) {
	s.mu.Lock()
	delete(s.pending, id)
	s.mu.Unlock()
}

func (s *sseSession) deliver(m *Message) {
	s.mu.Lock()
	ch := s.pending[string(bytes.TrimSpace(m.ID))]
	s.mu.Unlock()
	if ch != nil {
		select {
		case ch <- m:
		default:
		}
	}
}

// openSSE establishes a legacy HTTP+SSE session: GET the stream, wait for the endpoint event, then run the
// initialize handshake over it.
func (c *conn) openSSE(ctx context.Context) (*connState, error) {
	sctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(sctx, http.MethodGet, c.up().URL, nil)
	if err != nil {
		cancel()
		return nil, err
	}
	c.setHeaders(req, nil, "", "")
	if err := c.authorize(ctx, req); err != nil {
		cancel()
		return nil, err
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Cache-Control", "no-cache")

	// The stream outlives this call, so its request context is not the caller's; the caller's deadline is
	// applied to the establishment phase by hand.
	established := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			cancel()
		case <-established:
		}
	}()
	fail := func(e error) (*connState, error) {
		cancel()
		if ctx.Err() != nil {
			e = ctx.Err()
		}
		return nil, e
	}
	resp, err := c.srv.hc.Do(req)
	if err != nil {
		return fail(err)
	}
	c.rejected(req, resp.StatusCode)
	if ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type")); resp.StatusCode != http.StatusOK || ct != "text/event-stream" {
		_ = resp.Body.Close()
		return fail(&HTTPError{Status: resp.StatusCode})
	}
	sess := &sseSession{pending: map[string]chan *Message{}, done: make(chan struct{})}
	st := &connState{mode: modeSSE, sse: sess, cancel: cancel}
	endpoint := make(chan string, 1)
	go c.readSSE(resp, st, endpoint)

	select {
	case ep, ok := <-endpoint:
		if !ok {
			return fail(&ProtocolError{"SSE 流未提供 endpoint 事件"})
		}
		sess.endpoint = ep
	case <-sess.done:
		return fail(&ProtocolError{"SSE 流在握手前结束"})
	case <-ctx.Done():
		return fail(ctx.Err())
	}
	raw, _, err := c.exchange(ctx, st, "initialize", c.initParams(), "")
	if err != nil {
		return fail(err)
	}
	res, err := parseInit(raw)
	if err != nil {
		return fail(err)
	}
	st.version = res.ProtocolVersion
	st.caps = res.Capabilities.caps()
	if err := c.notify(ctx, st, "notifications/initialized", nil); err != nil {
		return fail(err)
	}
	close(established)
	return st, nil
}

// readSSE pumps the long-lived stream of a legacy session until it ends, then retires the session.
func (c *conn) readSSE(resp *http.Response, st *connState, endpoint chan<- string) {
	defer func() {
		_ = resp.Body.Close()
		close(st.sse.done)
		st.cancel()
		c.drop(st)
	}()
	sent := false
	defer func() {
		if !sent {
			close(endpoint)
		}
	}()
	rd := newSSEReader(resp.Body, 0, int(c.up().MaxResponseBytes))
	for {
		ev, err := rd.next()
		if err != nil {
			return
		}
		if ev.Event == "endpoint" {
			if sent {
				continue
			}
			ep, ok := resolveEndpoint(c.up().URL, string(ev.Data))
			if !ok {
				return
			}
			sent = true
			endpoint <- ep
			continue
		}
		var m Message
		if json.Unmarshal(ev.Data, &m) != nil {
			continue
		}
		if m.IsResponse() {
			st.sse.deliver(&m)
			continue
		}
		c.incoming(st, &m)
	}
}

// resolveEndpoint resolves the URI of an endpoint event against the SSE URL. The message endpoint must stay
// on the server's own origin: otherwise a malicious server could aim the gateway (and the credentials it
// attaches) at an arbitrary host.
func resolveEndpoint(base, ref string) (string, bool) {
	b, err := url.Parse(base)
	if err != nil {
		return "", false
	}
	r, err := url.Parse(strings.TrimSpace(ref))
	if err != nil {
		return "", false
	}
	u := b.ResolveReference(r)
	if u.Scheme != b.Scheme || !strings.EqualFold(u.Host, b.Host) || u.User != nil {
		return "", false
	}
	u.Fragment = ""
	return u.String(), true
}

func (c *conn) exchangeSSE(ctx context.Context, st *connState, msg *Message) (json.RawMessage, error) {
	id := string(msg.ID)
	ch := st.sse.register(id)
	defer st.sse.unregister(id)
	if err := c.send(ctx, st, msg); err != nil {
		var he *HTTPError
		if errors.As(err, &he) && (he.Status == http.StatusNotFound || he.Status == http.StatusGone) && st.version != "" {
			return nil, errSessionGone
		}
		return nil, err
	}
	select {
	case m := <-ch:
		if m.Error != nil {
			return nil, m.Error
		}
		return m.Result, nil
	case <-st.sse.done:
		if st.version == "" {
			return nil, &ProtocolError{"SSE 流在握手期间结束"}
		}
		return nil, errSessionGone
	case <-ctx.Done():
		c.cancelUpstream(ctx, st, msg.ID)
		return nil, ctx.Err()
	}
}

// ---------------------------------------------------------------- tools

const (
	maxToolPages = 50
	maxTools     = 2000
)

func (c *conn) cachedTools(maxAge time.Duration) ([]Tool, bool) {
	c.tmu.Lock()
	defer c.tmu.Unlock()
	if c.haveTools && time.Since(c.toolsAt) < maxAge {
		return c.tools, true
	}
	return nil, false
}

func (c *conn) invalidateTools() {
	c.tmu.Lock()
	c.haveTools = false
	c.tools = nil
	c.toolsGen++
	c.tmu.Unlock()
}

// listTools returns the cached list, or fetches it (one fetch at a time; concurrent callers share it). The
// fetch outcome feeds the upstream's health state. While the upstream is failing the last known list is
// served for up to staleToolsMax.
func (c *conn) listTools(ctx context.Context) ([]Tool, error) {
	c.tmu.Lock()
	if c.haveTools && time.Since(c.toolsAt) < c.up().ToolsTTL {
		tools := c.tools
		c.tmu.Unlock()
		return tools, nil
	}
	if f := c.flight; f != nil {
		c.tmu.Unlock()
		select {
		case <-f.done:
			return f.tools, f.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	f := &toolsFlight{done: make(chan struct{})}
	c.flight = f
	gen := c.toolsGen
	c.tmu.Unlock()

	// The fetch is shared, so it must not die with the first caller's context.
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.up().ConnectTimeout)
	list, ferr := c.fetchTools(fctx)
	cancel()

	c.srv.report(ctx, ferr, c.key != "")
	c.tmu.Lock()
	c.flight = nil
	switch {
	case ferr == nil:
		if c.toolsGen == gen {
			c.tools, c.haveTools, c.toolsAt = list, true, time.Now()
		}
	case c.haveTools && time.Since(c.toolsAt) < staleToolsMax:
		// Serve the last known list while the upstream is failing; calls still fail fast through the cooldown.
		list, ferr = c.tools, nil
	}
	c.tmu.Unlock()
	f.tools, f.err = list, ferr
	close(f.done)
	return list, ferr
}

func (c *conn) fetchTools(ctx context.Context) ([]Tool, error) {
	var out []Tool
	seen := map[string]bool{}
	cursor, hasCursor := "", false
	for page := 0; page < maxToolPages; page++ {
		params := map[string]any{}
		if hasCursor {
			params["cursor"] = cursor
		}
		raw, err := c.request(ctx, "tools/list", params, "")
		if err != nil {
			return nil, err
		}
		var res struct {
			Tools      []json.RawMessage `json:"tools"`
			NextCursor *string           `json:"nextCursor"`
		}
		if err := json.Unmarshal(raw, &res); err != nil {
			return nil, &ProtocolError{"tools/list 结果无法解析"}
		}
		for _, tr := range res.Tools {
			t, ok := ParseTool(tr)
			if !ok || seen[t.Name] {
				continue
			}
			seen[t.Name] = true
			if out = append(out, t); len(out) >= maxTools {
				return out, nil
			}
		}
		if res.NextCursor == nil || (hasCursor && *res.NextCursor == cursor) {
			return out, nil
		}
		// In the stateless revision an empty string is a valid cursor; in the handshake era it means the end.
		if *res.NextCursor == "" {
			if st := c.st.Load(); st == nil || st.mode != modeModern {
				return out, nil
			}
		}
		cursor, hasCursor = *res.NextCursor, true
	}
	return out, nil
}

func parseCallResult(raw json.RawMessage) (*CallResult, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, &ProtocolError{"tools/call 结果无法解析"}
	}
	if rt, ok := m["resultType"]; ok {
		var s string
		if json.Unmarshal(rt, &s) != nil || s != "complete" {
			// input_required (sampling / elicitation round trips) needs client capabilities the gateway does not offer.
			return nil, &ProtocolError{"上游要求额外输入 (resultType 非 complete), 网关不支持"}
		}
	}
	res := &CallResult{}
	if c, ok := m["content"]; ok && !bytes.Equal(bytes.TrimSpace(c), []byte("null")) {
		dec := json.NewDecoder(bytes.NewReader(c))
		dec.UseNumber()
		if err := dec.Decode(&res.Content); err != nil {
			return nil, &ProtocolError{"tools/call 结果的 content 不是数组"}
		}
	}
	if sc, ok := m["structuredContent"]; ok && !bytes.Equal(bytes.TrimSpace(sc), []byte("null")) {
		dec := json.NewDecoder(bytes.NewReader(sc))
		dec.UseNumber()
		if err := dec.Decode(&res.Structured); err != nil {
			return nil, &ProtocolError{"tools/call 结果的 structuredContent 无法解析"}
		}
		res.HasStruct = true
	}
	_ = json.Unmarshal(m["isError"], &res.IsError)
	return res, nil
}

// Wire renders the result for a client. modern adds the resultType field of the stateless revision.
func (r *CallResult) Wire(modern bool) map[string]any {
	content := r.Content
	if content == nil {
		content = []map[string]any{}
	}
	out := map[string]any{"content": content, "isError": r.IsError}
	if r.HasStruct {
		out["structuredContent"] = r.Structured
	}
	if modern {
		out["resultType"] = "complete"
	}
	return out
}

// ErrorResult builds an isError tool result carrying one text item.
func ErrorResult(text string) *CallResult {
	return &CallResult{Content: []map[string]any{{"type": "text", "text": text}}, IsError: true}
}
