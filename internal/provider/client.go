// Package provider is the upstream HTTP client of the gateway. It only does transport:
// it builds the URL and auth headers for a deployment, sends the (already translated) body
// verbatim, classifies failures into *core.Error and exposes streaming responses as core.Stream.
package provider

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"stllm/internal/core"
)

const (
	defaultMaxResponseBytes = 64 << 20  // non-stream body cap
	maxErrorBodyBytes       = 64 << 10  // bytes of a non-2xx body kept for classification
	maxErrorDrainBytes      = 256 << 10 // extra bytes drained so the connection can be reused
	defaultAnthropicVersion = "2023-06-01"
	// StatusClientClosed is the (nginx-style) status used when the client went away.
	StatusClientClosed = 499
)

// Options tunes the shared connection pools. Zero values select the documented defaults.
type Options struct {
	MaxIdleConnsPerHost int           // default 256
	MaxConnsPerHost     int           // default 0 (unlimited)
	DialTimeout         time.Duration // default 10s
	TLSHandshakeTimeout time.Duration // default 10s
	IdleConnTimeout     time.Duration // default 90s
	MaxResponseBytes    int64         // cap for non-stream bodies, default 64 MiB
	UserAgent           string        // default "stllm/1.0"
	// GuardControl, when set, is installed as the dialer Control hook for deployments with Guarded=true.
	GuardControl func(network, address string, c syscall.RawConn) error
	// Propagate, when set, may add trace-context headers (W3C traceparent / tracestate) to an outgoing
	// request from its context. It runs after every other header is in place.
	Propagate func(ctx context.Context, h http.Header)
}

// Client sends requests to upstream deployments. It is safe for concurrent use.
type Client struct {
	opts       Options
	transports sync.Map // transportKey -> *http.Transport
	mu         sync.Mutex
	gcp        gcpTokens // Vertex AI access tokens (gcpauth.go)
}

type transportKey struct {
	proxy   string
	skipTLS bool
	guarded bool
}

// New creates a Client. Transports are created lazily per (proxy, skip-TLS-verify) pair.
func New(opts Options) *Client {
	if opts.MaxIdleConnsPerHost <= 0 {
		opts.MaxIdleConnsPerHost = 256
	}
	if opts.MaxConnsPerHost < 0 {
		opts.MaxConnsPerHost = 0
	}
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = 10 * time.Second
	}
	if opts.TLSHandshakeTimeout <= 0 {
		opts.TLSHandshakeTimeout = 10 * time.Second
	}
	if opts.IdleConnTimeout <= 0 {
		opts.IdleConnTimeout = 90 * time.Second
	}
	if opts.MaxResponseBytes <= 0 {
		opts.MaxResponseBytes = defaultMaxResponseBytes
	}
	if opts.UserAgent == "" {
		opts.UserAgent = "stllm/1.0"
	}
	return &Client{opts: opts}
}

// Close closes idle connections of all transports. In-flight requests are not interrupted.
func (c *Client) Close() {
	c.transports.Range(func(_, v any) bool {
		v.(*http.Transport).CloseIdleConnections()
		return true
	})
}

// Call describes one upstream request.
type Call struct {
	Endpoint    string      // core.Endpoint* constant
	Model       string      // upstream model id (used for the Azure deployment path)
	Body        []byte      // forwarded verbatim
	ContentType string      // default "application/json"; multipart for transcriptions
	Stream      bool        // expect text/event-stream
	Header      http.Header // extra headers to forward (e.g. anthropic-beta)

	// The fields below serve resource-style endpoints (responses sub-resources, files, batches).
	Method string // default POST
	Path   string // appended to the endpoint path, e.g. "/resp_123/cancel"; must start with "/" when set
	Query  string // raw query string appended to the URL (already encoded)
	// BodyReader, when set, is streamed to the upstream instead of Body (large uploads). The call is then not
	// repeatable. ContentLength is its size, or <= 0 when unknown (chunked transfer).
	BodyReader    io.Reader
	ContentLength int64
	// RawBody returns the 2xx response body unread as Response.Raw (file downloads): no size cap, no buffering.
	// Deployment.Timeout then only bounds the time to response headers.
	RawBody bool

	// native is set by the native cloud adapters (native.go) on the calls they issue themselves: it replaces
	// the URL, authenticates the request and selects the error classifier and stream framing.
	native *nativeCall
}

// Response is a successful (2xx) upstream response.
//
// For Stream calls Stream is always non-nil. If the upstream answered a stream request with a
// plain JSON document instead of SSE, the document is exposed both as Body and as a
// single-event Stream, and ContentType tells the two cases apart.
type Response struct {
	Status      int
	Header      http.Header
	ContentType string
	Body        []byte        // non-stream (also for binary speech audio)
	Stream      core.Stream   // stream; caller must Close
	Raw         io.ReadCloser // Call.RawBody; caller must Close
}

// transport returns the shared transport for the deployment's (proxy, skip-TLS) pair.
func (c *Client) transport(dep *core.Deployment) (*http.Transport, error) {
	key := transportKey{proxy: strings.TrimSpace(dep.Proxy), skipTLS: dep.SkipTLSVerify}
	key.guarded = dep.Guarded && c.opts.GuardControl != nil && key.proxy == ""
	if v, ok := c.transports.Load(key); ok {
		return v.(*http.Transport), nil
	}
	proxyFn := http.ProxyFromEnvironment
	if key.proxy != "" {
		pu, err := url.Parse(key.proxy)
		if err != nil || pu.Host == "" {
			return nil, errBadProxy
		}
		switch strings.ToLower(pu.Scheme) {
		case "http", "https", "socks5", "socks5h":
		default:
			return nil, errBadProxy
		}
		proxyFn = http.ProxyURL(pu)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if v, ok := c.transports.Load(key); ok {
		return v.(*http.Transport), nil
	}
	dialer := &net.Dialer{Timeout: c.opts.DialTimeout, KeepAlive: 30 * time.Second}
	if key.guarded {
		// Direct connections of admin-defined deployments are validated against the resolved address.
		dialer.Control = c.opts.GuardControl
		proxyFn = nil // an environment proxy would hide the real destination from the check
	}
	tr := &http.Transport{
		Proxy:                 proxyFn,
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          0, // no global cap; the per-host cap governs
		MaxIdleConnsPerHost:   c.opts.MaxIdleConnsPerHost,
		MaxConnsPerHost:       c.opts.MaxConnsPerHost,
		IdleConnTimeout:       c.opts.IdleConnTimeout,
		TLSHandshakeTimeout:   c.opts.TLSHandshakeTimeout,
		ExpectContinueTimeout: time.Second,
		WriteBufferSize:       32 << 10,
		ReadBufferSize:        32 << 10,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: key.skipTLS, //nolint:gosec // opt-in per deployment for self-signed private endpoints
		},
		// Detect dead HTTP/2 connections (silent NAT/firewall drops) instead of hanging on them.
		HTTP2: &http.HTTP2Config{SendPingTimeout: 30 * time.Second, PingTimeout: 15 * time.Second},
	}
	c.transports.Store(key, tr)
	return tr, nil
}

var errBadProxy = &proxyConfigError{}

type proxyConfigError struct{}

func (*proxyConfigError) Error() string { return "invalid proxy url" }

// Do performs one attempt (no retries — the router retries).
// Errors are always *core.Error with Provider set; Upstream is true except for client cancellation (499).
func (c *Client) Do(ctx context.Context, dep *core.Deployment, call Call) (*Response, error) {
	model := call.Model
	if model == "" {
		model = dep.UpstreamModel
	}
	if call.native == nil && isNative(dep) { // Gemini / Vertex AI / Bedrock: translated and sent by native.go
		return c.doNative(ctx, dep, call, model)
	}
	if call.native == nil { // provider presets with a native adapter, and rerank normalisation (adapter.go)
		if resp, err, handled := c.doAdapter(ctx, dep, call, model); handled {
			return resp, err
		}
	}
	var target string
	var err error
	if call.native != nil {
		target = call.native.url
	} else if target, err = URL(dep, call.Endpoint, model); err != nil {
		return nil, err
	}
	if call.Path != "" || call.Query != "" {
		if target, err = extendURL(dep, target, call.Path, call.Query); err != nil {
			return nil, err
		}
	}
	method := call.Method
	if method == "" {
		method = http.MethodPost
	}
	var reqBody io.Reader
	switch {
	case call.BodyReader != nil:
		reqBody = call.BodyReader
	case len(call.Body) > 0 || method == http.MethodPost:
		reqBody = bytes.NewReader(call.Body)
	}
	if e := ctx.Err(); e != nil {
		return nil, ctxError(dep.Provider, e)
	}
	tr, err := c.transport(dep)
	if err != nil {
		e := core.NewError(http.StatusBadGateway, core.CodeUpstreamError, prefix(dep.Provider)+"出站代理地址无效（仅支持 http/https/socks5）")
		e.Provider, e.Upstream, e.Cause = dep.Provider, true, err
		return nil, e
	}

	rctx, cancel := context.WithCancel(ctx)
	req, err := http.NewRequestWithContext(rctx, method, target, reqBody)
	if err != nil {
		cancel()
		e := core.NewError(http.StatusBadGateway, core.CodeUpstreamError, prefix(dep.Provider)+"上游地址无效，请检查 api_base 配置")
		e.Provider, e.Upstream = dep.Provider, true
		return nil, e
	}
	if call.BodyReader != nil {
		// NewRequest cannot size an arbitrary reader: declare the length when the caller knows it, else chunk.
		req.ContentLength = max(call.ContentLength, 0)
		req.GetBody = nil
	}
	c.buildHeader(req, dep, call)
	if c.opts.Propagate != nil {
		c.opts.Propagate(ctx, req.Header)
	}
	if reqBody == nil {
		req.Header.Del("Content-Type")
	}
	if call.native != nil { // provider authentication (API key header, OAuth token, SigV4): last, it may sign headers
		if perr := call.native.prepare(ctx, req); perr != nil {
			cancel()
			return nil, perr
		}
	}

	// dep.Timeout: total deadline for non-stream calls, time-to-headers for stream calls.
	var timedOut atomic.Bool
	var timer *time.Timer
	if dep.Timeout > 0 {
		timer = time.AfterFunc(dep.Timeout, func() {
			timedOut.Store(true)
			cancel()
		})
	}
	finish := func() {
		if timer != nil {
			timer.Stop()
		}
		cancel()
	}

	resp, err := tr.RoundTrip(req)
	if err != nil {
		finish()
		return nil, transportError(ctx, dep, timedOut.Load(), err, phaseConnect)
	}

	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		body, _ := readCapped(resp.Body, -1, maxErrorBodyBytes)
		if len(body) > maxErrorBodyBytes {
			body = body[:maxErrorBodyBytes]
		}
		_, _ = io.CopyN(io.Discard, resp.Body, maxErrorDrainBytes)
		resp.Body.Close()
		finish()
		if e := ctx.Err(); e != nil {
			return nil, ctxError(dep.Provider, e)
		}
		ce := ClassifyError(dep.Provider, resp.StatusCode, resp.Header, body)
		if call.native != nil {
			ce = call.native.classify(ce, resp.StatusCode, resp.Header, body)
		}
		ce.Message = redact(ce.Message, dep.APIKey)
		return nil, ce
	}

	out := &Response{Status: resp.StatusCode, Header: resp.Header, ContentType: resp.Header.Get("Content-Type")}

	if call.RawBody {
		if timer != nil && !timer.Stop() {
			resp.Body.Close()
			cancel()
			if e := ctx.Err(); e != nil {
				return nil, ctxError(dep.Provider, e)
			}
			return nil, timeoutError(dep.Provider, "上游响应超时（等待响应头）", context.DeadlineExceeded)
		}
		out.Raw = &rawBody{ReadCloser: resp.Body, cancel: cancel}
		return out, nil
	}

	if call.Stream && !isJSONContentType(out.ContentType) {
		// Headers are in: the header timeout no longer applies, the idle watchdog takes over.
		if timer != nil && !timer.Stop() {
			resp.Body.Close()
			cancel()
			if e := ctx.Err(); e != nil {
				return nil, ctxError(dep.Provider, e)
			}
			return nil, timeoutError(dep.Provider, "上游响应超时（等待响应头）", context.DeadlineExceeded)
		}
		body := io.ReadCloser(resp.Body)
		if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
			// We asked for identity; some gateways compress anyway.
			if zr, zerr := gzip.NewReader(resp.Body); zerr == nil {
				body = &gzipBody{zr: zr, raw: resp.Body}
			} else {
				resp.Body.Close()
				cancel()
				return nil, transportError(ctx, dep, false, zerr, phaseBody)
			}
		}
		if call.native != nil && call.native.stream != nil { // AWS event-stream framing instead of SSE
			out.Stream = call.native.stream(body, dep.StreamIdle, cancel, ctx)
			return out, nil
		}
		out.Stream = newSSEStream(body, dep.StreamIdle, cancel, ctx, dep.Provider, dep.APIKey)
		return out, nil
	}

	// Non-stream body (or a JSON document answering a stream request): still under the total deadline.
	body, rerr := readCapped(resp.Body, resp.ContentLength, c.opts.MaxResponseBytes)
	if rerr == nil && int64(len(body)) > c.opts.MaxResponseBytes {
		resp.Body.Close() // not drained: the connection is dropped on purpose
		finish()
		e := core.NewError(http.StatusBadGateway, core.CodeUpstreamError, prefix(dep.Provider)+"上游响应体超过大小上限")
		e.Provider, e.Upstream = dep.Provider, true
		return nil, e
	}
	resp.Body.Close()
	to := timedOut.Load()
	finish()
	if rerr != nil {
		return nil, transportError(ctx, dep, to, rerr, phaseBody)
	}
	out.Body = body
	if call.Stream {
		out.Stream = &staticStream{events: []core.StreamEvent{{Data: body}}}
	}
	return out, nil
}

// rawBody releases the request context when the caller is done with an unbuffered response body.
type rawBody struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *rawBody) Close() error {
	err := b.ReadCloser.Close()
	b.cancel()
	return err
}

// extendURL appends a resource path and query to an endpoint URL built by URL.
func extendURL(dep *core.Deployment, target, path, query string) (string, error) {
	if path != "" && (path[0] != '/' || strings.ContainsAny(path, "?#") || strings.Contains(path, "..")) {
		e := core.NewError(http.StatusBadRequest, core.CodeInvalidRequest, prefix(dep.Provider)+"无效的资源路径")
		e.Provider = dep.Provider
		return "", e
	}
	base, q, _ := strings.Cut(target, "?")
	base += path
	switch {
	case q != "" && query != "":
		q += "&" + query
	case query != "":
		q = query
	}
	if q != "" {
		base += "?" + q
	}
	return base, nil
}

// gzipBody decompresses a stream body. Close only touches the raw body so that it stays safe
// to call concurrently with Read (gzip.Reader itself is not).
type gzipBody struct {
	zr  *gzip.Reader
	raw io.ReadCloser
}

func (g *gzipBody) Read(p []byte) (int, error) { return g.zr.Read(p) }
func (g *gzipBody) Close() error               { return g.raw.Close() }

// staticStream replays pre-read events (JSON answer to a stream request).
type staticStream struct {
	mu     sync.Mutex
	events []core.StreamEvent
}

func (s *staticStream) Recv() (core.StreamEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.events) == 0 {
		return core.StreamEvent{}, io.EOF
	}
	ev := s.events[0]
	s.events = s.events[1:]
	return ev, nil
}

func (s *staticStream) Close() error {
	s.mu.Lock()
	s.events = nil
	s.mu.Unlock()
	return nil
}

// readCapped reads r fully but never more than limit+1 bytes; the caller detects overflow by
// len(result) > limit. hint is the Content-Length (or -1).
func readCapped(r io.Reader, hint, limit int64) ([]byte, error) {
	var buf bytes.Buffer
	if hint > 0 && hint <= limit {
		buf.Grow(int(hint) + bytes.MinRead)
	}
	_, err := buf.ReadFrom(io.LimitReader(r, limit+1))
	return buf.Bytes(), err
}

func isJSONContentType(ct string) bool {
	if ct == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		mt = strings.ToLower(strings.TrimSpace(strings.SplitN(ct, ";", 2)[0]))
	}
	return mt == "application/json" || strings.HasSuffix(mt, "+json")
}

// ---- URL building ----

var openAIPaths = map[string]string{
	core.EndpointChat:          "/chat/completions",
	core.EndpointCompletions:   "/completions",
	core.EndpointEmbeddings:    "/embeddings",
	core.EndpointImages:        "/images/generations",
	core.EndpointImageEdits:    "/images/edits",
	core.EndpointRerank:        "/rerank",
	core.EndpointSpeech:        "/audio/speech",
	core.EndpointTranscription: "/audio/transcriptions",
	core.EndpointResponses:     "/responses",
	core.EndpointFiles:         "/files",
	core.EndpointBatches:       "/batches",
}

// azureV1Endpoints are served by Azure OpenAI's resource-level v1 API ({resource}/openai/v1/...): they take the
// model in the body instead of a deployment path segment and need no api-version.
var azureV1Endpoints = map[string]bool{core.EndpointResponses: true, core.EndpointFiles: true, core.EndpointBatches: true}

// azureResourceBase strips a deployment or /openai suffix from an Azure api_base, leaving the resource root.
func azureResourceBase(base string) string {
	lower := strings.ToLower(base)
	if i := strings.Index(lower, "/openai/deployments/"); i >= 0 {
		return base[:i]
	}
	if strings.HasSuffix(lower, "/openai/v1") {
		return base[:len(base)-len("/openai/v1")]
	}
	if strings.HasSuffix(lower, "/openai") {
		return base[:len(base)-len("/openai")]
	}
	return base
}

// URL returns the final URL for a deployment+endpoint. The error is a *core.Error.
func URL(dep *core.Deployment, endpoint, model string) (string, error) {
	base, query := dep.APIBase, ""
	if i := strings.IndexByte(base, '#'); i >= 0 {
		base = base[:i]
	}
	if i := strings.IndexByte(base, '?'); i >= 0 {
		base, query = base[:i], base[i+1:]
	}
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	lower := strings.ToLower(base)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		e := core.NewError(http.StatusBadGateway, core.CodeUpstreamError, prefix(dep.Provider)+"部署未配置有效的 api_base（需以 http:// 或 https:// 开头）")
		e.Provider, e.Upstream = dep.Provider, true
		return "", e
	}
	unsupported := func() (string, error) {
		e := core.NewError(http.StatusBadRequest, core.CodeInvalidRequest,
			prefix(dep.Provider)+"该部署（format="+dep.Format+"）不支持接口 "+endpoint)
		e.Provider, e.Upstream = dep.Provider, true
		return "", e
	}
	var u string
	switch dep.Format {
	case core.FormatAnthropic:
		p := "/messages"
		switch endpoint {
		case core.EndpointMessages:
		case core.EndpointSkills: // Anthropic Skills API (server/skills.go)
			p = "/skills"
		default:
			return unsupported()
		}
		if strings.HasSuffix(lower, "/v1") {
			u = base + p
		} else {
			u = base + "/v1" + p
		}
	case core.FormatAzure:
		p, ok := openAIPaths[endpoint]
		if !ok {
			return unsupported()
		}
		switch {
		case azureV1Endpoints[endpoint]:
			u = azureResourceBase(base) + "/openai/v1" + p
		case azureClassicEndpoints[endpoint]: // resource-level, with api-version (objects.go)
			u = azureResourceBase(base) + "/openai" + p
		case strings.Contains(lower, "/openai/deployments/"):
			u = base + p // api_base already pins the deployment
		case model == "":
			e := core.NewError(http.StatusBadRequest, core.CodeInvalidRequest, prefix(dep.Provider)+"Azure 部署缺少 deployment 名称（model）")
			e.Provider, e.Upstream = dep.Provider, true
			return "", e
		case strings.HasSuffix(lower, "/openai"):
			u = base + "/deployments/" + url.PathEscape(model) + p
		default:
			u = base + "/openai/deployments/" + url.PathEscape(model) + p
		}
		if dep.APIVersion != "" && !hasQueryKey(query, "api-version") && !azureV1Endpoints[endpoint] {
			if query != "" {
				query += "&"
			}
			query += "api-version=" + url.QueryEscape(dep.APIVersion)
		}
	case core.FormatOpenAI, "":
		p, ok := openAIPaths[endpoint]
		if !ok {
			return unsupported()
		}
		u = base + p
	default:
		return unsupported()
	}
	if query != "" {
		u += "?" + query
	}
	return u, nil
}

func hasQueryKey(query, key string) bool {
	for query != "" {
		var kv string
		kv, query, _ = strings.Cut(query, "&")
		k, _, _ := strings.Cut(kv, "=")
		if strings.EqualFold(k, key) {
			return true
		}
	}
	return false
}

// ---- headers ----

// blockedHeaders are never forwarded from Call.Header: hop-by-hop headers, client credentials,
// headers owned by the transport and headers that would leak client network details upstream.
var blockedHeaders = map[string]struct{}{
	// client credentials
	"Authorization": {}, "X-Api-Key": {}, "Api-Key": {}, "Cookie": {}, "Set-Cookie": {},
	"Proxy-Authorization": {}, "X-Goog-Api-Key": {}, "Ocp-Apim-Subscription-Key": {},
	// hop-by-hop (RFC 9110 §7.6.1) and transport-owned
	"Connection": {}, "Keep-Alive": {}, "Proxy-Authenticate": {}, "Proxy-Connection": {},
	"Te": {}, "Trailer": {}, "Transfer-Encoding": {}, "Upgrade": {},
	"Host": {}, "Content-Length": {}, "Content-Type": {}, "Content-Encoding": {},
	"Accept": {}, "Accept-Encoding": {}, "Expect": {}, "User-Agent": {},
	// client network details
	"Forwarded": {}, "X-Forwarded-For": {}, "X-Forwarded-Host": {}, "X-Forwarded-Proto": {},
	"X-Forwarded-Port": {}, "X-Real-Ip": {}, "Via": {},
}

// transportOwned may not be set even by deployment headers.
var transportOwned = map[string]struct{}{
	"Connection": {}, "Keep-Alive": {}, "Proxy-Connection": {}, "Te": {}, "Trailer": {},
	"Transfer-Encoding": {}, "Upgrade": {}, "Content-Length": {}, "Expect": {},
}

// buildHeader applies, in order: forwarded Call.Header (filtered) → gateway defaults and
// provider auth → dep.Headers (admin-configured, may override auth) → stream negotiation.
func (c *Client) buildHeader(req *http.Request, dep *core.Deployment, call Call) {
	h := req.Header
	if len(call.Header) > 0 {
		// Headers named by the client's Connection header are hop-by-hop as well.
		var connTokens map[string]struct{}
		for _, v := range call.Header.Values("Connection") {
			for _, t := range strings.Split(v, ",") {
				if t = strings.TrimSpace(t); t != "" {
					if connTokens == nil {
						connTokens = make(map[string]struct{})
					}
					connTokens[http.CanonicalHeaderKey(t)] = struct{}{}
				}
			}
		}
		for k, vs := range call.Header {
			ck := http.CanonicalHeaderKey(k)
			if _, bad := blockedHeaders[ck]; bad {
				continue
			}
			if _, bad := connTokens[ck]; bad {
				continue
			}
			if !validHeaderName(ck) {
				continue
			}
			for _, v := range vs {
				if validHeaderValue(v) {
					h.Add(ck, v)
				}
			}
		}
	}

	ct := call.ContentType
	if ct == "" {
		ct = "application/json"
	}
	h.Set("Content-Type", ct)
	h.Set("User-Agent", c.opts.UserAgent)

	switch dep.Format {
	case core.FormatAzure:
		if dep.APIKey != "" {
			h.Set("Api-Key", dep.APIKey)
		}
	case core.FormatAnthropic:
		if dep.APIKey != "" {
			h.Set("X-Api-Key", dep.APIKey)
		}
		if h.Get("Anthropic-Version") == "" {
			h.Set("Anthropic-Version", defaultAnthropicVersion)
		}
	default:
		if dep.APIKey != "" {
			h.Set("Authorization", "Bearer "+dep.APIKey)
		}
	}

	for k, v := range dep.Headers {
		ck := http.CanonicalHeaderKey(strings.TrimSpace(k))
		if _, owned := transportOwned[ck]; owned || !validHeaderName(ck) || !validHeaderValue(v) {
			continue
		}
		if ck == "Host" {
			req.Host = v
			continue
		}
		h.Set(ck, v)
	}

	if call.Stream {
		h.Set("Accept", "text/event-stream")
		// Never negotiate compression for streams: compressors buffer and delay events.
		h.Set("Accept-Encoding", "identity")
		h.Set("Cache-Control", "no-cache")
	} else {
		if h.Get("Accept") == "" {
			h.Set("Accept", "*/*")
		}
		// Leave Accept-Encoding to the transport (transparent gzip).
		h.Del("Accept-Encoding")
	}
}

func validHeaderName(k string) bool {
	if k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if c <= ' ' || c >= 0x7f || strings.IndexByte("()<>@,;:\\\"/[]?={}", c) >= 0 {
			return false
		}
	}
	return true
}

func validHeaderValue(v string) bool {
	for i := 0; i < len(v); i++ {
		if c := v[i]; c == '\r' || c == '\n' || c == 0 {
			return false
		}
	}
	return true
}
