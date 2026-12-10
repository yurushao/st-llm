package server

import (
	"encoding/json"
	"net/http"
	"strings"

	"stllm/internal/core"
)

// HTTPS enforcement behind a TLS-terminating reverse proxy or tunnel (server.require_https).
//
// A gateway behind Cloudflare Tunnel, an ingress or a load balancer receives plain HTTP from that proxy for
// both http:// and https:// client requests. A client that was configured with an http:// base URL by
// mistake would be served, having sent its virtual key in clear text as far as the edge. With
// server.require_https on, such a request is refused before anything else looks at it (no authentication, no
// body read), so the mistake is noticed on the first call instead of never.
//
// What the client used is learned from the proxy: X-Forwarded-Proto, Cloudflare's Cf-Visitor
// ({"scheme":"http"}) and RFC 7239 Forwarded (proto=http). These headers are honoured ONLY when the
// connection's direct peer is one of server.trusted_proxies; from any other peer they are ignored, so a
// client can neither spoof "https" to get a plain request through nor be confused by them. A request counts
// as insecure when ANY of the three headers (any hop listed in them) says http: a proxy that appends to a
// client-supplied X-Forwarded-Proto instead of overwriting it cannot be talked into "https" that way.
//
// API requests are never redirected: an SDK following a redirect re-sends its bearer token, and the token
// has already crossed the network in clear text — the caller has to notice and fix the base URL. The one
// exception is a browser opening the console (GET / HEAD on /, /ui, /ui/), which carries no credential in
// the request and gets a 308 to the same address over https.
//
// Connections that do not come through a trusted proxy are outside this switch (their scheme is whatever the
// listener speaks: configure server.tls_cert_file, or bind the gateway to an address only the proxy reaches).
//
// HSTS: with the switch on, every response to a request known to have arrived over https (TLS on the
// listener, or a trusted proxy saying so) carries Strict-Transport-Security, so browsers stop trying http.

const (
	codeHTTPSRequired = "https_required"
	hstsValue         = "max-age=31536000"
)

// Client-facing schemes as far as the gateway can tell.
const (
	schemeUnknown = iota
	schemeSecure
	schemeInsecure
)

func protoClass(v string) int {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "http", "ws":
		return schemeInsecure
	case "https", "wss":
		return schemeSecure
	}
	return schemeUnknown
}

// forwardedScheme classifies what the proxy headers of r say about the client's scheme. The caller decides
// whether the headers may be trusted at all. Insecure wins over secure.
func forwardedScheme(h http.Header) int {
	out := schemeUnknown
	note := func(c int) {
		if c == schemeInsecure || (c == schemeSecure && out == schemeUnknown) {
			out = c
		}
	}
	for _, line := range h.Values("X-Forwarded-Proto") {
		for _, part := range strings.Split(line, ",") {
			note(protoClass(part))
		}
	}
	for _, line := range h.Values("Cf-Visitor") {
		var v struct {
			Scheme string `json:"scheme"`
		}
		if len(line) <= 256 && json.Unmarshal([]byte(line), &v) == nil {
			note(protoClass(v.Scheme))
		}
	}
	// RFC 7239: Forwarded: for=192.0.2.60;proto=http;by=203.0.113.43, for=198.51.100.17;proto="https"
	for _, line := range h.Values("Forwarded") {
		for _, element := range strings.Split(line, ",") {
			for _, pair := range strings.Split(element, ";") {
				k, v, ok := strings.Cut(pair, "=")
				if ok && strings.EqualFold(strings.TrimSpace(k), "proto") {
					note(protoClass(strings.Trim(strings.TrimSpace(v), `"`)))
				}
			}
		}
	}
	return out
}

// clientScheme reports how the client reached the deployment's edge, as far as it can be known.
func (a *App) clientScheme(r *http.Request) int {
	if a.trusted.Contains(r.RemoteAddr) {
		// Behind a trusted proxy its report decides (TLS between proxy and gateway says nothing about the client).
		if s := forwardedScheme(r.Header); s != schemeUnknown {
			return s
		}
	}
	if r.TLS != nil {
		return schemeSecure
	}
	return schemeUnknown
}

func httpsRedirectable(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	switch r.URL.Path {
	case "/", "/ui", "/ui/":
		return r.Host != "" && !strings.ContainsAny(r.Host, "/\\@?# \t\r\n")
	}
	return false
}

// enforceHTTPS implements server.require_https. It reports true when the request was answered (refused or
// redirected) and must not be processed further.
func (a *App) enforceHTTPS(w http.ResponseWriter, r *http.Request) bool {
	switch a.clientScheme(r) {
	case schemeSecure:
		w.Header().Set("Strict-Transport-Security", hstsValue)
		return false
	case schemeInsecure:
	default:
		return false
	}
	w.Header().Set("Cache-Control", "no-store")
	if httpsRedirectable(r) {
		// The console page itself: no credential travels with this request. The target is built from the
		// request's own host and path only (never from a forwarded-host header or the query string).
		w.Header().Set("Location", "https://"+r.Host+r.URL.EscapedPath())
		w.WriteHeader(http.StatusPermanentRedirect)
		return true
	}
	writeErr(w, r, core.NewError(http.StatusForbidden, codeHTTPSRequired,
		"此网关只接受 HTTPS 请求: 请把客户端的地址改为 https:// 开头。本次请求经由明文 HTTP 发出, 其中的密钥可能已经泄露, 建议轮换。"+
			" (HTTPS is required: change the base URL to https://. This request travelled over plain HTTP; consider rotating the credential it carried.)"),
		core.FormatOpenAI)
	return true
}
