package provider

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"stllm/internal/core"
	"stllm/internal/ws"
)

// OpenAI Realtime API upstream calls: the WebSocket session and the HTTP routes around it (client_secrets,
// calls, sessions). Served by OpenAI-format deployments (<api_base>/realtime…) and Azure OpenAI deployments
// (<resource>/openai/v1/realtime…, the GA surface without api-version).
//
// The Azure URL shape and the Azure handling of ephemeral keys follow Microsoft's documentation as read on
// 2026-12-10 and were not verified against a live resource.

// RealtimeSupported reports whether a deployment's format can serve the Realtime API at all.
func RealtimeSupported(dep *core.Deployment) bool {
	if dep.Cloud != nil || hasAdapter(dep) {
		return false
	}
	switch dep.Format {
	case core.FormatOpenAI, core.FormatAzure, "":
		return true
	}
	return false
}

// realtimeURL returns the http(s) URL of <realtime base><sub> for a deployment ("" sub = the session endpoint).
func realtimeURL(dep *core.Deployment, sub, query string) (string, *core.Error) {
	base, depQuery, err := baseAndQuery(dep)
	if err != nil {
		return "", err
	}
	if !RealtimeSupported(dep) {
		return "", unsupportedEndpoint(dep, core.EndpointRealtime)
	}
	if dep.Format == core.FormatAzure {
		base = azureResourceBase(base) + "/openai/v1"
		depQuery = "" // api-version does not apply to the v1 surface
	}
	return addQuery(addQuery(base+"/realtime"+sub, query), depQuery), nil
}

// realtimeAuth sets the upstream credential: the deployment's own key, or — when bearer is set — the ephemeral
// session secret the upstream minted earlier (the long-lived key is then not sent at all).
func realtimeAuth(h http.Header, dep *core.Deployment, bearer string) {
	h.Del("Authorization")
	h.Del("Api-Key")
	switch {
	case bearer != "":
		h.Set("Authorization", "Bearer "+bearer)
	case dep.Format == core.FormatAzure:
		if dep.APIKey != "" {
			h.Set("Api-Key", dep.APIKey)
		}
	default:
		if dep.APIKey != "" {
			h.Set("Authorization", "Bearer "+dep.APIKey)
		}
	}
}

// RealtimeDialOptions describes one upstream realtime WebSocket.
type RealtimeDialOptions struct {
	// Sub is the path below /realtime: "" for a conversation / transcription session, "/translations" for a
	// translation session (and for the event channel of a translation call).
	Sub string
	// Query is the session query, already encoded: "model=<upstream model>", "call_id=<id>", "intent=transcription".
	Query string
	// Bearer replaces the deployment's key with an upstream ephemeral secret.
	Bearer string
	// Beta is forwarded as the OpenAI-Beta header when the client sent one (e.g. "realtime=v1").
	Beta string
	// SafetyIdentifier is forwarded as OpenAI-Safety-Identifier when set.
	SafetyIdentifier string
	Subprotocols     []string
	HandshakeTimeout time.Duration
	MaxMessageBytes  int64
}

// RealtimeDial opens the upstream WebSocket of a realtime session. A refused upgrade (non-101) is classified
// like any upstream HTTP error, so the router can retry another deployment or cool this one down.
//
// Outbound policy is the deployment's: an admin-defined (guarded) deployment is dialed through the SSRF
// address check, skip_tls_verify applies, and a deployment that requires an outbound proxy is refused — the
// WebSocket would otherwise leave the gateway around the proxy the operator mandated.
func (c *Client) RealtimeDial(ctx context.Context, dep *core.Deployment, opt RealtimeDialOptions) (*ws.Conn, error) {
	if opt.Sub != "" && opt.Sub != "/translations" {
		return nil, unsupportedEndpoint(dep, core.EndpointRealtime)
	}
	target, uerr := realtimeURL(dep, opt.Sub, opt.Query)
	if uerr != nil {
		return nil, uerr
	}
	if strings.TrimSpace(dep.Proxy) != "" {
		e := core.NewError(http.StatusBadRequest, core.CodeInvalidRequest, prefix(dep.Provider)+"配置了出站代理的部署暂不支持 Realtime (realtime is not available through a deployment proxy)")
		e.Provider = dep.Provider
		return nil, e
	}
	if e := ctx.Err(); e != nil {
		return nil, ctxError(dep.Provider, e)
	}
	h := http.Header{}
	h.Set("User-Agent", c.opts.UserAgent)
	for k, v := range dep.Headers {
		ck := http.CanonicalHeaderKey(strings.TrimSpace(k))
		if _, owned := transportOwned[ck]; owned || ck == "Host" || strings.HasPrefix(ck, "Sec-Websocket-") || !validHeaderName(ck) || !validHeaderValue(v) {
			continue
		}
		h.Set(ck, v)
	}
	realtimeAuth(h, dep, opt.Bearer)
	if opt.Beta != "" && validHeaderValue(opt.Beta) && len(opt.Beta) <= 128 {
		h.Set("OpenAI-Beta", opt.Beta)
	}
	if opt.SafetyIdentifier != "" && validHeaderValue(opt.SafetyIdentifier) && len(opt.SafetyIdentifier) <= 128 {
		h.Set("OpenAI-Safety-Identifier", opt.SafetyIdentifier)
	}
	if c.opts.Propagate != nil {
		c.opts.Propagate(ctx, h)
	}
	dialer := &net.Dialer{Timeout: c.opts.DialTimeout, KeepAlive: 30 * time.Second}
	if dep.Guarded && c.opts.GuardControl != nil {
		dialer.Control = c.opts.GuardControl
	}
	conn, resp, err := ws.Dial(ctx, target, ws.DialOptions{
		Header: h, Subprotocols: opt.Subprotocols, DialContext: dialer.DialContext,
		TLSConfig:        &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: dep.SkipTLSVerify}, //nolint:gosec // opt-in per deployment
		HandshakeTimeout: opt.HandshakeTimeout, MaxMessageBytes: opt.MaxMessageBytes,
	})
	if err == nil {
		return conn, nil
	}
	if resp != nil { // the upstream answered the upgrade with an HTTP error
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		ce := ClassifyError(dep.Provider, resp.StatusCode, resp.Header, body)
		ce.Message = redact(redact(ce.Message, dep.APIKey), opt.Bearer)
		return nil, ce
	}
	if errors.Is(err, ws.ErrBadHandshake) {
		e := core.NewError(http.StatusBadGateway, core.CodeUpstreamError, prefix(dep.Provider)+"上游未完成 WebSocket 握手 (upstream did not complete the WebSocket handshake)")
		e.Provider, e.Upstream, e.Cause = dep.Provider, true, redactErr(err, dep.APIKey)
		return nil, e
	}
	return nil, transportError(ctx, dep, errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil, err, phaseConnect)
}

// RealtimeHTTPRequest is one call to an HTTP route of the Realtime API.
type RealtimeHTTPRequest struct {
	Method      string // default POST
	Sub         string // path below /realtime: "/client_secrets", "/calls", "/calls/<id>/hangup", "/sessions"
	Query       string
	ContentType string // default application/json
	Accept      string
	Body        []byte
	Bearer      string // upstream ephemeral secret instead of the deployment's key
	Beta        string
}

// RealtimeHTTPResponse is the upstream's answer, whatever its status.
type RealtimeHTTPResponse struct {
	Status int
	Header http.Header
	Body   []byte
}

const realtimeMaxHTTPBody = 4 << 20

// RealtimeHTTP performs one attempt against an HTTP route of the Realtime API and returns the response
// unclassified (the caller relays SDP answers and provider errors as they are). The error is a *core.Error for
// transport failures and misconfiguration only.
func (c *Client) RealtimeHTTP(ctx context.Context, dep *core.Deployment, rr RealtimeHTTPRequest) (*RealtimeHTTPResponse, error) {
	target, uerr := realtimeURL(dep, rr.Sub, rr.Query)
	if uerr != nil {
		return nil, uerr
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
	method := rr.Method
	if method == "" {
		method = http.MethodPost
	}
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if dep.Timeout > 0 {
		var tcancel context.CancelFunc
		rctx, tcancel = context.WithTimeout(rctx, dep.Timeout)
		defer tcancel()
	}
	req, err := http.NewRequestWithContext(rctx, method, target, bytes.NewReader(rr.Body))
	if err != nil {
		e := core.NewError(http.StatusBadGateway, core.CodeUpstreamError, prefix(dep.Provider)+"上游地址无效，请检查 api_base 配置")
		e.Provider, e.Upstream = dep.Provider, true
		return nil, e
	}
	c.buildHeader(req, dep, Call{ContentType: rr.ContentType})
	realtimeAuth(req.Header, dep, rr.Bearer)
	if rr.Accept != "" && validHeaderValue(rr.Accept) {
		req.Header.Set("Accept", rr.Accept)
	}
	if rr.Beta != "" && validHeaderValue(rr.Beta) && len(rr.Beta) <= 128 {
		req.Header.Set("OpenAI-Beta", rr.Beta)
	}
	if c.opts.Propagate != nil {
		c.opts.Propagate(ctx, req.Header)
	}
	resp, rerr := tr.RoundTrip(req)
	if rerr != nil {
		return nil, transportError(ctx, dep, rctx.Err() == context.DeadlineExceeded && ctx.Err() == nil, rerr, phaseConnect)
	}
	defer resp.Body.Close()
	body, berr := io.ReadAll(io.LimitReader(resp.Body, realtimeMaxHTTPBody+1))
	if berr != nil {
		return nil, transportError(ctx, dep, rctx.Err() == context.DeadlineExceeded && ctx.Err() == nil, berr, phaseBody)
	}
	if len(body) > realtimeMaxHTTPBody {
		e := core.NewError(http.StatusBadGateway, core.CodeUpstreamError, prefix(dep.Provider)+"上游响应过大")
		e.Provider, e.Upstream = dep.Provider, true
		return nil, e
	}
	return &RealtimeHTTPResponse{Status: resp.StatusCode, Header: resp.Header, Body: body}, nil
}

// RealtimeCallID extracts the call id from the Location header of a created call
// ("/v1/realtime/calls/rtc_abc" -> "rtc_abc"); "" when the header carries none usable.
func RealtimeCallID(location string) string {
	if u, err := url.Parse(location); err == nil {
		location = u.Path
	}
	location = strings.TrimRight(location, "/")
	i := strings.LastIndexByte(location, '/')
	id := location[i+1:]
	if id == "" || len(id) > 128 {
		return ""
	}
	for j := 0; j < len(id); j++ {
		ch := id[j]
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '_' || ch == '-') {
			return ""
		}
	}
	return id
}
