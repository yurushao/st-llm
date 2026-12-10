package ws

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	handshakeGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

	defaultDialTimeout      = 10 * time.Second
	defaultHandshakeTimeout = 15 * time.Second
	// acceptWriteTimeout bounds writing the 101 response.
	acceptWriteTimeout = 10 * time.Second
	// maxResponseHead limits the upstream response status line + headers.
	maxResponseHead = 64 << 10
	// maxErrorBody limits how much of a non-101 response body is kept.
	maxErrorBody = 64 << 10
)

// ErrBadHandshake is wrapped by the errors Accept returns for an invalid
// client handshake and by the errors Dial returns when the server's HTTP
// answer is not a valid upgrade. Transport failures (TCP, TLS, timeouts,
// context cancellation) do not wrap it.
var ErrBadHandshake = errors.New("websocket: bad handshake")

func badHandshake(msg string) error { return fmt.Errorf("%w: %s", ErrBadHandshake, msg) }

// headerHasToken reports whether any line of the named header contains token
// as an element of its comma separated list, compared case-insensitively.
func headerHasToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for _, t := range strings.Split(v, ",") {
			if strings.EqualFold(strings.Trim(t, " \t"), token) {
				return true
			}
		}
	}
	return false
}

// isToken reports whether s is a non-empty RFC 7230 token.
func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// validHeaderValue rejects values that could break out of a header line.
func validHeaderValue(v string) bool {
	for i := 0; i < len(v); i++ {
		if c := v[i]; c == '\r' || c == '\n' || c == 0 {
			return false
		}
	}
	return true
}

// reservedHeader reports whether the caller may not supply the named header
// through AcceptOptions.Header or DialOptions.Header.
func reservedHeader(name string, client bool) bool {
	n := strings.ToLower(name)
	switch n {
	case "upgrade", "connection", "content-length", "transfer-encoding":
		return true
	case "host":
		return client
	}
	return strings.HasPrefix(n, "sec-websocket-")
}

// appendExtraHeaders validates and appends caller supplied header lines.
func appendExtraHeaders(dst []byte, h http.Header, client bool) ([]byte, error) {
	for name, vals := range h {
		if !isToken(name) {
			return nil, errors.New("websocket: invalid header name")
		}
		if reservedHeader(name, client) {
			return nil, fmt.Errorf("websocket: header %q is managed by the handshake and cannot be set", name)
		}
		for _, v := range vals {
			if !validHeaderValue(v) {
				return nil, fmt.Errorf("websocket: invalid value for header %q", name)
			}
			dst = append(dst, name...)
			dst = append(dst, ": "...)
			dst = append(dst, v...)
			dst = append(dst, "\r\n"...)
		}
	}
	return dst, nil
}

// IsUpgrade reports whether r asks for a WebSocket upgrade: its Connection
// header lists the token "upgrade" and its Upgrade header lists the token
// "websocket" (comma separated lists, compared case-insensitively).
func IsUpgrade(r *http.Request) bool {
	return headerHasToken(r.Header, "Connection", "upgrade") &&
		headerHasToken(r.Header, "Upgrade", "websocket")
}

// Subprotocols returns the subprotocols the client offered, in order: the
// comma separated, trimmed tokens of every Sec-WebSocket-Protocol header
// line.
func Subprotocols(r *http.Request) []string {
	var out []string
	for _, v := range r.Header.Values("Sec-Websocket-Protocol") {
		for _, t := range strings.Split(v, ",") {
			if t = strings.Trim(t, " \t"); t != "" {
				out = append(out, t)
			}
		}
	}
	return out
}

// AcceptKey computes the Sec-WebSocket-Accept value for a client's
// Sec-WebSocket-Key.
func AcceptKey(clientKey string) string {
	h := sha1.New()
	io.WriteString(h, clientKey)
	io.WriteString(h, handshakeGUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// ---------------------------------------------------------------------------
// Server

// AcceptOptions configures Accept.
type AcceptOptions struct {
	// Subprotocol is the subprotocol the server selected. It must be one
	// the client offered (see Subprotocols). Empty means none, in which
	// case the response carries no Sec-WebSocket-Protocol header.
	Subprotocol string
	// Header holds extra response headers; it may be nil. Upgrade,
	// Connection, Content-Length, Transfer-Encoding and Sec-WebSocket-*
	// are managed by the handshake and may not be set here.
	Header http.Header
	// MaxMessageBytes limits the size of an assembled incoming message;
	// zero or negative means 16 MiB.
	MaxMessageBytes int64
}

// Accept upgrades an HTTP request to a WebSocket connection.
//
// It validates the client handshake: a GET over HTTP/1.1 without a body,
// IsUpgrade, Sec-WebSocket-Version 13 and exactly one Sec-WebSocket-Key that
// base64-decodes to 16 bytes. It then hijacks the connection through
// http.NewResponseController (so ResponseWriter wrappers that implement
// Unwrap work), writes the 101 response and clears the deadlines the
// http.Server had set. Bytes the server had already buffered from the client
// are preserved.
//
// On an invalid handshake Accept writes the HTTP error itself, with a fixed
// body that never echoes request data, and returns an error wrapping
// ErrBadHandshake. The status is 400, or 426 with "Sec-WebSocket-Version: 13"
// when the client asked for another protocol version. Invalid options (a
// Subprotocol the client did not offer, a reserved or malformed Header entry)
// are programmer errors: Accept answers 500 and returns an error that does
// not wrap ErrBadHandshake. Extensions are never negotiated.
//
// Accept does not check the Origin header; the caller must do so first.
func Accept(w http.ResponseWriter, r *http.Request, opts AcceptOptions) (*Conn, error) {
	reject := func(status int, msg string) (*Conn, error) {
		http.Error(w, "websocket handshake failed: "+msg, status)
		return nil, badHandshake(msg)
	}
	if r.Method != http.MethodGet {
		return reject(http.StatusBadRequest, "method must be GET")
	}
	if r.ProtoMajor != 1 || r.ProtoMinor < 1 {
		return reject(http.StatusBadRequest, "HTTP/1.1 is required")
	}
	if !IsUpgrade(r) {
		return reject(http.StatusBadRequest, "not a websocket upgrade request")
	}
	if r.ContentLength != 0 || len(r.TransferEncoding) > 0 {
		return reject(http.StatusBadRequest, "upgrade request must not have a body")
	}
	versions := r.Header.Values("Sec-Websocket-Version")
	if len(versions) == 0 {
		return reject(http.StatusBadRequest, "missing Sec-WebSocket-Version")
	}
	if len(versions) != 1 || strings.Trim(versions[0], " \t") != "13" {
		w.Header().Set("Sec-WebSocket-Version", "13")
		return reject(http.StatusUpgradeRequired, "unsupported Sec-WebSocket-Version")
	}
	keys := r.Header.Values("Sec-Websocket-Key")
	if len(keys) != 1 {
		return reject(http.StatusBadRequest, "exactly one Sec-WebSocket-Key is required")
	}
	key := strings.Trim(keys[0], " \t")
	if raw, err := base64.StdEncoding.Strict().DecodeString(key); err != nil || len(raw) != 16 {
		return reject(http.StatusBadRequest, "malformed Sec-WebSocket-Key")
	}

	serverFault := func(err error) (*Conn, error) {
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return nil, err
	}
	if opts.Subprotocol != "" {
		offered := false
		for _, p := range Subprotocols(r) {
			if p == opts.Subprotocol {
				offered = true
				break
			}
		}
		if !offered || !isToken(opts.Subprotocol) {
			return serverFault(errors.New("websocket: selected subprotocol was not offered by the client"))
		}
	}

	resp := make([]byte, 0, 256)
	resp = append(resp, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "...)
	resp = append(resp, AcceptKey(key)...)
	resp = append(resp, "\r\n"...)
	if opts.Subprotocol != "" {
		resp = append(resp, "Sec-WebSocket-Protocol: "...)
		resp = append(resp, opts.Subprotocol...)
		resp = append(resp, "\r\n"...)
	}
	resp, err := appendExtraHeaders(resp, opts.Header, false)
	if err != nil {
		return serverFault(err)
	}
	resp = append(resp, "\r\n"...)

	nc, brw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return serverFault(fmt.Errorf("websocket: hijack: %w", err))
	}
	// From here on the connection is ours: no more HTTP responses.
	_ = nc.SetDeadline(time.Time{})
	_ = nc.SetWriteDeadline(time.Now().Add(acceptWriteTimeout))
	if _, err := nc.Write(resp); err != nil {
		nc.Close()
		return nil, fmt.Errorf("websocket: write handshake response: %w", err)
	}
	_ = nc.SetWriteDeadline(time.Time{})

	var br *bufio.Reader
	if brw != nil {
		// May hold bytes the client sent right behind its request.
		br = brw.Reader
	}
	return newConn(nc, br, true, opts.Subprotocol, opts.MaxMessageBytes), nil
}

// ---------------------------------------------------------------------------
// Client

// DialOptions configures Dial.
type DialOptions struct {
	// Header holds extra request headers (Authorization, OpenAI-Beta,
	// ...). Host, Upgrade, Connection, Content-Length, Transfer-Encoding
	// and Sec-WebSocket-* are managed by the handshake: supplying one of
	// them, or a name or value that is malformed or contains CR or LF,
	// makes Dial fail before connecting.
	Header http.Header
	// Subprotocols lists the subprotocols to offer, in preference order.
	Subprotocols []string
	// TLSConfig is used for wss. Nil means a default configuration. The
	// config is cloned; ServerName defaults to the URL host, MinVersion
	// to TLS 1.2, and ALPN is always forced to "http/1.1".
	TLSConfig *tls.Config
	// DialContext opens the TCP connection. Nil means a net.Dialer with a
	// 10 second timeout.
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// HandshakeTimeout covers TCP connect, TLS and the HTTP upgrade. Zero
	// or negative means 15 seconds.
	HandshakeTimeout time.Duration
	// MaxMessageBytes limits the size of an assembled incoming message;
	// zero or negative means 16 MiB.
	MaxMessageBytes int64
}

// headLimitReader caps the bytes read while the HTTP response is parsed.
// Once the handshake is over the cap is switched off and it is a plain
// pass-through, which keeps bytes bufio read ahead attached to the stream.
type headLimitReader struct {
	r   io.Reader
	n   int64
	off bool
}

var errResponseTooLarge = errors.New("response head too large")

func (l *headLimitReader) Read(p []byte) (int, error) {
	if l.off {
		return l.r.Read(p)
	}
	if l.n <= 0 {
		return 0, errResponseTooLarge
	}
	if int64(len(p)) > l.n {
		p = p[:l.n]
	}
	n, err := l.r.Read(p)
	l.n -= int64(n)
	return n, err
}

// Dial opens a WebSocket connection to rawURL, whose scheme must be ws or wss
// (http and https are accepted as synonyms). Userinfo and fragment in the URL
// are ignored.
//
// It performs the client handshake and verifies the answer: status 101, an
// Upgrade header listing "websocket", a Connection header listing "upgrade",
// a matching Sec-WebSocket-Accept, a selected subprotocol (if any) that was
// among those offered, and no Sec-WebSocket-Extensions.
//
// When the server answers with a complete HTTP response that is not a valid
// upgrade, Dial returns a nil Conn, the response and an error wrapping
// ErrBadHandshake. For a non-101 status the response Body is an in-memory
// reader over at most 64 KiB of the body, so the caller can relay an upstream
// error document; the connection is already closed. Transport failures return
// a nil response and an error that does not wrap ErrBadHandshake.
//
// ctx and HandshakeTimeout govern the handshake only: if either expires
// first the connection is closed and Dial fails. After Dial returns
// successfully ctx no longer affects the connection.
func Dial(ctx context.Context, rawURL string, opts DialOptions) (*Conn, *http.Response, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		// Do not include err: it quotes the URL, which may carry secrets.
		return nil, nil, errors.New("websocket: invalid URL")
	}
	var secure bool
	switch strings.ToLower(u.Scheme) {
	case "ws", "http":
	case "wss", "https":
		secure = true
	default:
		return nil, nil, errors.New("websocket: URL scheme must be ws or wss")
	}
	host := u.Hostname()
	if host == "" || u.Opaque != "" {
		return nil, nil, errors.New("websocket: URL has no host")
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if secure {
			port = "443"
		}
	}
	addr := net.JoinHostPort(host, port)
	// url.Parse already rejects control characters; a space would still
	// break the request line.
	if strings.ContainsAny(u.RequestURI(), " \r\n") || strings.ContainsAny(u.Host, " \r\n") {
		return nil, nil, errors.New("websocket: invalid URL")
	}

	// Build the request before touching the network so that invalid
	// options fail fast.
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, nil, fmt.Errorf("websocket: generate key: %w", err)
	}
	key := base64.StdEncoding.EncodeToString(nonce[:])

	req := make([]byte, 0, 512)
	req = append(req, "GET "...)
	req = append(req, u.RequestURI()...)
	req = append(req, " HTTP/1.1\r\nHost: "...)
	req = append(req, u.Host...)
	req = append(req, "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: "...)
	req = append(req, key...)
	req = append(req, "\r\nSec-WebSocket-Version: 13\r\n"...)
	if len(opts.Subprotocols) > 0 {
		for i, p := range opts.Subprotocols {
			if !isToken(p) {
				return nil, nil, errors.New("websocket: invalid subprotocol token")
			}
			for _, q := range opts.Subprotocols[:i] {
				if p == q {
					return nil, nil, errors.New("websocket: duplicate subprotocol")
				}
			}
		}
		req = append(req, "Sec-WebSocket-Protocol: "...)
		req = append(req, strings.Join(opts.Subprotocols, ", ")...)
		req = append(req, "\r\n"...)
	}
	if req, err = appendExtraHeaders(req, opts.Header, true); err != nil {
		return nil, nil, err
	}
	req = append(req, "\r\n"...)

	timeout := opts.HandshakeTimeout
	if timeout <= 0 {
		timeout = defaultHandshakeTimeout
	}
	hctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// netErr prefers the context's verdict over the I/O error it caused.
	netErr := func(stage string, err error) error {
		if cerr := hctx.Err(); cerr != nil {
			return fmt.Errorf("websocket: %s: %w", stage, cerr)
		}
		return fmt.Errorf("websocket: %s: %w", stage, err)
	}

	dial := opts.DialContext
	if dial == nil {
		dial = (&net.Dialer{Timeout: defaultDialTimeout}).DialContext
	}
	nc, err := dial(hctx, "tcp", addr)
	if err != nil {
		return nil, nil, netErr("dial", err)
	}
	if nc == nil {
		return nil, nil, errors.New("websocket: DialContext returned a nil connection")
	}
	// Closing the raw connection is what interrupts a handshake blocked in
	// I/O when the context ends. No goroutine exists unless that happens.
	raw := nc
	stop := context.AfterFunc(hctx, func() { raw.Close() })
	fail := func(resp *http.Response, err error) (*Conn, *http.Response, error) {
		stop()
		nc.Close()
		return nil, resp, err
	}

	if secure {
		cfg := opts.TLSConfig.Clone()
		if cfg == nil {
			cfg = &tls.Config{}
		}
		if cfg.ServerName == "" {
			cfg.ServerName = host
		}
		if cfg.MinVersion == 0 {
			cfg.MinVersion = tls.VersionTLS12
		}
		// WebSocket upgrades need HTTP/1.1: never negotiate h2.
		cfg.NextProtos = []string{"http/1.1"}
		tc := tls.Client(nc, cfg)
		if err := tc.HandshakeContext(hctx); err != nil {
			return fail(nil, netErr("TLS handshake", err))
		}
		nc = tc
	}

	if _, err := nc.Write(req); err != nil {
		return fail(nil, netErr("write handshake request", err))
	}

	lim := &headLimitReader{r: nc, n: maxResponseHead}
	br := bufio.NewReaderSize(lim, readBufSize)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet, URL: u})
	if err != nil {
		if hctx.Err() == nil && errors.Is(err, errResponseTooLarge) {
			return fail(nil, badHandshake("response head too large"))
		}
		return fail(nil, netErr("read handshake response", err))
	}
	resp.Request = nil // synthetic; never expose it

	if resp.StatusCode != http.StatusSwitchingProtocols {
		// Keep a bounded copy of the body for the caller to relay. The
		// allowance on top covers chunked transfer framing.
		lim.n = maxErrorBody + 4096
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
		resp.Body = io.NopCloser(bytes.NewReader(body))
		return fail(resp, fmt.Errorf("%w: unexpected status %d", ErrBadHandshake, resp.StatusCode))
	}
	resp.Body = http.NoBody

	bad := func(msg string) (*Conn, *http.Response, error) { return fail(resp, badHandshake(msg)) }
	if !headerHasToken(resp.Header, "Upgrade", "websocket") {
		return bad("response Upgrade header is not websocket")
	}
	if !headerHasToken(resp.Header, "Connection", "upgrade") {
		return bad("response Connection header is not upgrade")
	}
	if acc := resp.Header.Values("Sec-Websocket-Accept"); len(acc) != 1 || strings.Trim(acc[0], " \t") != AcceptKey(key) {
		return bad("Sec-WebSocket-Accept mismatch")
	}
	for _, v := range resp.Header.Values("Sec-Websocket-Extensions") {
		if strings.Trim(v, " \t") != "" {
			return bad("server selected an extension that was not offered")
		}
	}
	subprotocol := ""
	if sel := resp.Header.Values("Sec-Websocket-Protocol"); len(sel) > 0 {
		if len(sel) != 1 {
			return bad("server selected more than one subprotocol")
		}
		subprotocol = strings.Trim(sel[0], " \t")
		offered := false
		for _, p := range opts.Subprotocols {
			if p == subprotocol {
				offered = true
				break
			}
		}
		if !offered {
			return bad("server selected a subprotocol that was not offered")
		}
	}

	if !stop() {
		// The context ended while the handshake was completing and the
		// connection has been (or is being) closed.
		nc.Close()
		return nil, nil, netErr("handshake", context.Cause(hctx))
	}
	lim.off = true
	return newConn(nc, br, false, subprotocol, opts.MaxMessageBytes), resp, nil
}
