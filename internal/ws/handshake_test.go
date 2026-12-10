package ws

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestAcceptKey(t *testing.T) {
	// RFC 6455 section 1.3.
	if got := AcceptKey("dGhlIHNhbXBsZSBub25jZQ=="); got != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Fatalf("AcceptKey = %q", got)
	}
}

func TestIsUpgradeAndSubprotocols(t *testing.T) {
	tests := []struct {
		conn, upgrade []string
		want          bool
	}{
		{[]string{"Upgrade"}, []string{"websocket"}, true},
		{[]string{"keep-alive, UPGRADE"}, []string{"WebSocket"}, true},
		{[]string{"keep-alive", " upgrade "}, []string{"h2c, websocket"}, true},
		{[]string{"keep-alive"}, []string{"websocket"}, false},
		{[]string{"upgrade"}, []string{"h2c"}, false},
		{[]string{"upgrades"}, []string{"websocket"}, false},
		{[]string{"upgrade"}, []string{"websockets"}, false},
		{nil, []string{"websocket"}, false},
		{[]string{"upgrade"}, nil, false},
	}
	for i, tc := range tests {
		r := &http.Request{Header: http.Header{}}
		for _, v := range tc.conn {
			r.Header.Add("Connection", v)
		}
		for _, v := range tc.upgrade {
			r.Header.Add("Upgrade", v)
		}
		if got := IsUpgrade(r); got != tc.want {
			t.Errorf("case %d: IsUpgrade = %v, want %v", i, got, tc.want)
		}
	}

	r := &http.Request{Header: http.Header{}}
	if got := Subprotocols(r); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
	r.Header.Add("Sec-WebSocket-Protocol", "realtime, openai-insecure-api-key.sk-123 ,")
	r.Header.Add("Sec-WebSocket-Protocol", " chat")
	got := Subprotocols(r)
	want := []string{"realtime", "openai-insecure-api-key.sk-123", "chat"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("Subprotocols = %q, want %q", got, want)
	}
}

// unwrapWriter is a ResponseWriter wrapper that supports hijacking only
// through Unwrap, as logging middleware typically does.
type unwrapWriter struct{ http.ResponseWriter }

func (u unwrapWriter) Unwrap() http.ResponseWriter { return u.ResponseWriter }

// echoHandler accepts and echoes until the connection ends. pick chooses
// the subprotocol from the client's offer.
func echoHandler(pick func(offered []string) string, acceptErr chan<- error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		opts := AcceptOptions{Header: http.Header{"X-Echo-Server": {"1"}}}
		if pick != nil {
			opts.Subprotocol = pick(Subprotocols(r))
		}
		c, err := Accept(unwrapWriter{w}, r, opts)
		if acceptErr != nil {
			acceptErr <- err
		}
		if err != nil {
			return
		}
		defer c.Close()
		for {
			op, p, err := c.ReadMessage()
			if err != nil {
				return
			}
			if err := c.WriteMessage(op, p); err != nil {
				return
			}
		}
	}
}

func wsURL(srv *httptest.Server) string { return "ws" + strings.TrimPrefix(srv.URL, "http") }

func tlsClientConfig(srv *httptest.Server) *tls.Config {
	return &tls.Config{RootCAs: srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs}
}

func echoRoundTrip(t *testing.T, c *Conn) {
	t.Helper()
	big := make([]byte, 70000)
	for i := range big {
		big[i] = byte(i * 13)
	}
	msgs := []struct {
		op int
		p  []byte
	}{
		{OpText, []byte("hello, wörld")},
		{OpBinary, []byte{0, 1, 2, 0xFF}},
		{OpBinary, big},
		{OpText, []byte{}},
	}
	for _, m := range msgs {
		if err := c.WriteMessage(m.op, m.p); err != nil {
			t.Fatalf("write: %v", err)
		}
		op, p, err := c.ReadMessage()
		if err != nil || op != m.op || !bytes.Equal(p, m.p) {
			t.Fatalf("echo mismatch: op=%d len=%d err=%v", op, len(p), err)
		}
	}
}

func closeCleanly(t *testing.T, c *Conn) {
	t.Helper()
	if err := c.WriteClose(CloseNormal, "done"); err != nil {
		t.Fatalf("WriteClose: %v", err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _, err := c.ReadMessage()
	var ce *CloseError
	if !errors.As(err, &ce) || ce.Code != CloseNormal || ce.Local {
		t.Fatalf("want peer close 1000, got %v", err)
	}
	c.Close()
}

func TestEndToEnd(t *testing.T) {
	for _, secure := range []bool{false, true} {
		name := "ws"
		if secure {
			name = "wss"
		}
		t.Run(name, func(t *testing.T) {
			var gotAuth, gotPath string
			echo := echoHandler(nil, nil)
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotAuth, gotPath = r.Header.Get("Authorization"), r.URL.RequestURI()
				echo(w, r)
			})
			var srv *httptest.Server
			opts := DialOptions{Header: http.Header{"Authorization": {"Bearer secret"}, "OpenAI-Beta": {"realtime=v1"}}}
			if secure {
				srv = httptest.NewTLSServer(h)
				opts.TLSConfig = tlsClientConfig(srv)
			} else {
				srv = httptest.NewServer(h)
			}
			defer srv.Close()

			u := wsURL(srv) + "/v1/realtime?model=gpt-realtime"
			if secure && !strings.HasPrefix(u, "wss://") {
				t.Fatalf("unexpected url %s", u)
			}
			c, resp, err := Dial(context.Background(), u, opts)
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			if resp == nil || resp.StatusCode != 101 || resp.Header.Get("X-Echo-Server") != "1" {
				t.Fatalf("unexpected response %+v", resp)
			}
			if c.IsServer() || c.Subprotocol() != "" {
				t.Fatal("unexpected conn state")
			}
			if gotAuth != "Bearer secret" || gotPath != "/v1/realtime?model=gpt-realtime" {
				t.Fatalf("server saw auth=%q path=%q", gotAuth, gotPath)
			}
			if secure {
				tc, ok := c.NetConn().(*tls.Conn)
				if !ok {
					t.Fatalf("NetConn is %T", c.NetConn())
				}
				if p := tc.ConnectionState().NegotiatedProtocol; p != "http/1.1" {
					t.Fatalf("ALPN negotiated %q", p)
				}
			}
			echoRoundTrip(t, c)
			closeCleanly(t, c)
		})
	}
}

// The http and https schemes are synonyms for ws and wss.
func TestDialHTTPSchemes(t *testing.T) {
	srv := httptest.NewServer(echoHandler(nil, nil))
	defer srv.Close()
	c, _, err := Dial(context.Background(), srv.URL, DialOptions{})
	if err != nil {
		t.Fatal(err)
	}
	closeCleanly(t, c)

	tsrv := httptest.NewTLSServer(echoHandler(nil, nil))
	defer tsrv.Close()
	c, _, err = Dial(context.Background(), tsrv.URL, DialOptions{TLSConfig: tlsClientConfig(tsrv)})
	if err != nil {
		t.Fatal(err)
	}
	closeCleanly(t, c)

	// Without the test CA the certificate is rejected.
	if _, _, err := Dial(context.Background(), tsrv.URL, DialOptions{}); err == nil || errors.Is(err, ErrBadHandshake) {
		t.Fatalf("want a TLS verification error, got %v", err)
	}
}

// The deadlines an http.Server sets must not survive the hijack.
func TestAcceptClearsServerDeadlines(t *testing.T) {
	srv := httptest.NewUnstartedServer(echoHandler(nil, nil))
	srv.Config.ReadTimeout = 150 * time.Millisecond
	srv.Config.WriteTimeout = 150 * time.Millisecond
	srv.Start()
	defer srv.Close()
	c, _, err := Dial(context.Background(), wsURL(srv), DialOptions{})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond)
	echoRoundTrip(t, c)
	closeCleanly(t, c)
}

func TestSubprotocolNegotiation(t *testing.T) {
	pickRealtime := func(offered []string) string {
		for _, p := range offered {
			if p == "realtime" {
				return p
			}
		}
		return ""
	}
	t.Run("selected", func(t *testing.T) {
		srv := httptest.NewServer(echoHandler(pickRealtime, nil))
		defer srv.Close()
		c, resp, err := Dial(context.Background(), wsURL(srv), DialOptions{Subprotocols: []string{"other", "realtime"}})
		if err != nil {
			t.Fatal(err)
		}
		if c.Subprotocol() != "realtime" || resp.Header.Get("Sec-WebSocket-Protocol") != "realtime" {
			t.Fatalf("subprotocol %q", c.Subprotocol())
		}
		echoRoundTrip(t, c)
		closeCleanly(t, c)
	})
	t.Run("unselected", func(t *testing.T) {
		srv := httptest.NewServer(echoHandler(pickRealtime, nil))
		defer srv.Close()
		c, resp, err := Dial(context.Background(), wsURL(srv), DialOptions{Subprotocols: []string{"a", "b"}})
		if err != nil {
			t.Fatal(err)
		}
		if c.Subprotocol() != "" || len(resp.Header.Values("Sec-WebSocket-Protocol")) != 0 {
			t.Fatalf("subprotocol %q", c.Subprotocol())
		}
		closeCleanly(t, c)
	})
	t.Run("none offered", func(t *testing.T) {
		srv := httptest.NewServer(echoHandler(pickRealtime, nil))
		defer srv.Close()
		c, _, err := Dial(context.Background(), wsURL(srv), DialOptions{})
		if err != nil {
			t.Fatal(err)
		}
		closeCleanly(t, c)
	})
	t.Run("Accept refuses to select one not offered", func(t *testing.T) {
		acceptErr := make(chan error, 1)
		srv := httptest.NewServer(echoHandler(func([]string) string { return "bogus" }, acceptErr))
		defer srv.Close()
		c, resp, err := Dial(context.Background(), wsURL(srv), DialOptions{Subprotocols: []string{"a"}})
		if c != nil || !errors.Is(err, ErrBadHandshake) || resp == nil || resp.StatusCode != 500 {
			t.Fatalf("Dial: conn=%v resp=%v err=%v", c, resp, err)
		}
		if aerr := <-acceptErr; aerr == nil || errors.Is(aerr, ErrBadHandshake) {
			t.Fatalf("Accept error: %v", aerr)
		}
	})
	for name, protoHeader := range map[string]string{
		"server selects one not offered": "Sec-WebSocket-Protocol: bogus\r\n",
		"server selects two":             "Sec-WebSocket-Protocol: a, b\r\n",
		"server selects twice":           "Sec-WebSocket-Protocol: a\r\nSec-WebSocket-Protocol: b\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			u := rawServer(t, func(nc net.Conn, r *http.Request) {
				fmt.Fprintf(nc, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n%s\r\n",
					AcceptKey(r.Header.Get("Sec-WebSocket-Key")), protoHeader)
				io.Copy(io.Discard, nc)
			})
			c, resp, err := Dial(context.Background(), u, DialOptions{Subprotocols: []string{"a", "b"}})
			if c != nil || !errors.Is(err, ErrBadHandshake) {
				t.Fatalf("conn=%v err=%v", c, err)
			}
			if resp == nil || resp.StatusCode != 101 {
				t.Fatalf("resp=%v", resp)
			}
		})
	}
}

// rawServer runs a one-connection-at-a-time TCP server that parses the HTTP
// request and hands the socket to fn. It returns the ws:// URL.
func rawServer(t *testing.T, fn func(nc net.Conn, r *http.Request)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			func() {
				defer nc.Close()
				nc.SetDeadline(time.Now().Add(10 * time.Second))
				r, err := http.ReadRequest(bufio.NewReader(nc))
				if err != nil {
					return
				}
				fn(nc, r)
			}()
		}
	}()
	t.Cleanup(func() { ln.Close(); <-done })
	return "ws://" + ln.Addr().String()
}

func TestDialRejectsBadUpgradeResponses(t *testing.T) {
	const ok = "HTTP/1.1 101 Switching Protocols\r\n"
	tests := []struct {
		name string
		resp func(accept string) string
	}{
		{"missing upgrade", func(a string) string { return ok + "Connection: Upgrade\r\nSec-WebSocket-Accept: " + a + "\r\n\r\n" }},
		{"wrong upgrade", func(a string) string {
			return ok + "Upgrade: h2c\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + a + "\r\n\r\n"
		}},
		{"missing connection", func(a string) string { return ok + "Upgrade: websocket\r\nSec-WebSocket-Accept: " + a + "\r\n\r\n" }},
		{"missing accept", func(a string) string { return ok + "Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n" }},
		{"wrong accept", func(a string) string {
			return ok + "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
		}},
		{"duplicate accept", func(a string) string {
			return ok + "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + a + "\r\nSec-WebSocket-Accept: " + a + "\r\n\r\n"
		}},
		{"extension selected", func(a string) string {
			return ok + "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + a + "\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n"
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			u := rawServer(t, func(nc net.Conn, r *http.Request) {
				io.WriteString(nc, tc.resp(AcceptKey(r.Header.Get("Sec-WebSocket-Key"))))
				io.Copy(io.Discard, nc)
			})
			c, resp, err := Dial(context.Background(), u, DialOptions{})
			if c != nil || !errors.Is(err, ErrBadHandshake) || resp == nil {
				t.Fatalf("conn=%v resp=%v err=%v", c, resp, err)
			}
		})
	}

	t.Run("garbage", func(t *testing.T) {
		u := rawServer(t, func(nc net.Conn, r *http.Request) { io.WriteString(nc, "SSH-2.0-nope\r\n\r\n") })
		if c, resp, err := Dial(context.Background(), u, DialOptions{}); c != nil || resp != nil || err == nil {
			t.Fatalf("conn=%v resp=%v err=%v", c, resp, err)
		}
	})
	t.Run("oversized head", func(t *testing.T) {
		u := rawServer(t, func(nc net.Conn, r *http.Request) {
			io.WriteString(nc, ok+"X-Pad: ")
			pad := bytes.Repeat([]byte("a"), 4096)
			for i := 0; i < 64; i++ {
				if _, err := nc.Write(pad); err != nil {
					return
				}
			}
			io.Copy(io.Discard, nc)
		})
		start := time.Now()
		c, _, err := Dial(context.Background(), u, DialOptions{})
		if c != nil || !errors.Is(err, ErrBadHandshake) {
			t.Fatalf("conn=%v err=%v", c, err)
		}
		if time.Since(start) > 5*time.Second {
			t.Fatal("oversized head was not cut off promptly")
		}
	})
}

func TestDialRequestHeaders(t *testing.T) {
	var got *http.Request
	u := rawServer(t, func(nc net.Conn, r *http.Request) {
		got = r
		fmt.Fprintf(nc, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Accept: %s\r\nSec-WebSocket-Protocol: b\r\n\r\n",
			AcceptKey(r.Header.Get("Sec-WebSocket-Key")))
		io.Copy(io.Discard, nc)
	})
	c, _, err := Dial(context.Background(), u+"/path?q=1#frag", DialOptions{
		Subprotocols: []string{"a", "b"},
		Header:       http.Header{"Authorization": {"Bearer x"}, "X-Multi": {"1", "2"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if c.Subprotocol() != "b" {
		t.Fatalf("subprotocol %q", c.Subprotocol())
	}
	if got.Method != "GET" || got.RequestURI != "/path?q=1" || got.Proto != "HTTP/1.1" {
		t.Fatalf("request line: %s %s %s", got.Method, got.RequestURI, got.Proto)
	}
	if got.Host != strings.TrimPrefix(u, "ws://") {
		t.Fatalf("Host %q", got.Host)
	}
	if !IsUpgrade(got) || got.Header.Get("Sec-WebSocket-Version") != "13" {
		t.Fatalf("upgrade headers: %v", got.Header)
	}
	if fmt.Sprint(Subprotocols(got)) != "[a b]" {
		t.Fatalf("subprotocols %v", Subprotocols(got))
	}
	if got.Header.Get("Authorization") != "Bearer x" || fmt.Sprint(got.Header.Values("X-Multi")) != "[1 2]" {
		t.Fatalf("extra headers: %v", got.Header)
	}
	if len(got.Header.Values("Sec-WebSocket-Extensions")) != 0 {
		t.Fatal("an extension was offered")
	}
	key := got.Header.Get("Sec-WebSocket-Key")
	if len(key) != 24 {
		t.Fatalf("key %q", key)
	}
}

func TestDialOptionValidation(t *testing.T) {
	dialed := false
	opts := func(h http.Header, protos ...string) DialOptions {
		return DialOptions{Header: h, Subprotocols: protos, DialContext: func(context.Context, string, string) (net.Conn, error) {
			dialed = true
			return nil, errors.New("must not dial")
		}}
	}
	tests := []struct {
		name string
		url  string
		opts DialOptions
	}{
		{"bad scheme", "ftp://example.com/", opts(nil)},
		{"no scheme", "example.com/x", opts(nil)},
		{"no host", "ws:///path", opts(nil)},
		{"unparsable", "ws://exa mple.com/\x7f", opts(nil)},
		{"space in query", "ws://example.com/?a=b c", opts(nil)},
		{"host override", "ws://example.com/", opts(http.Header{"Host": {"evil"}})},
		{"upgrade override", "ws://example.com/", opts(http.Header{"upgrade": {"h2c"}})},
		{"connection override", "ws://example.com/", opts(http.Header{"Connection": {"close"}})},
		{"key override", "ws://example.com/", opts(http.Header{"Sec-Websocket-Key": {"x"}})},
		{"extensions", "ws://example.com/", opts(http.Header{"Sec-WebSocket-Extensions": {"permessage-deflate"}})},
		{"protocol via header", "ws://example.com/", opts(http.Header{"SEC-WEBSOCKET-PROTOCOL": {"x"}})},
		{"content-length", "ws://example.com/", opts(http.Header{"Content-Length": {"5"}})},
		{"transfer-encoding", "ws://example.com/", opts(http.Header{"Transfer-Encoding": {"chunked"}})},
		{"crlf in value", "ws://example.com/", opts(http.Header{"X-A": {"a\r\nX-Injected: 1"}})},
		{"lf in value", "ws://example.com/", opts(http.Header{"X-A": {"a\nb"}})},
		{"crlf in name", "ws://example.com/", opts(http.Header{"X-A\r\nX-B": {"a"}})},
		{"colon in name", "ws://example.com/", opts(http.Header{"X-A: b": {"a"}})},
		{"empty name", "ws://example.com/", opts(http.Header{"": {"a"}})},
		{"bad subprotocol", "ws://example.com/", opts(nil, "a, b")},
		{"crlf subprotocol", "ws://example.com/", opts(nil, "a\r\nX: y")},
		{"empty subprotocol", "ws://example.com/", opts(nil, "")},
		{"duplicate subprotocol", "ws://example.com/", opts(nil, "a", "a")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, resp, err := Dial(context.Background(), tc.url, tc.opts)
			if c != nil || resp != nil || err == nil {
				t.Fatalf("conn=%v resp=%v err=%v", c, resp, err)
			}
			if dialed {
				t.Fatal("connection attempted despite invalid options")
			}
		})
	}
}

func TestDialDefaultPorts(t *testing.T) {
	for u, want := range map[string]string{
		"ws://example.com/x":       "example.com:80",
		"http://example.com":       "example.com:80",
		"wss://example.com/x":      "example.com:443",
		"https://example.com":      "example.com:443",
		"ws://example.com:8080/x":  "example.com:8080",
		"wss://[::1]/x":            "[::1]:443",
		"WSS://user:pw@[::1]:9/x":  "[::1]:9",
		"ws://127.0.0.1?model=abc": "127.0.0.1:80",
	} {
		var got string
		sentinel := errors.New("stop")
		_, _, err := Dial(context.Background(), u, DialOptions{DialContext: func(_ context.Context, network, addr string) (net.Conn, error) {
			got = network + " " + addr
			return nil, sentinel
		}})
		if !errors.Is(err, sentinel) || errors.Is(err, ErrBadHandshake) || got != "tcp "+want {
			t.Errorf("%s: dialed %q (err %v), want %q", u, got, err, want)
		}
	}
}

func TestDialNon101(t *testing.T) {
	const body = `{"error":{"message":"Incorrect API key provided","type":"invalid_request_error"}}`
	tests := []struct {
		name    string
		handler http.HandlerFunc
		status  int
		check   func(t *testing.T, got []byte)
	}{
		{"401 json", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(401)
			io.WriteString(w, body)
		}, 401, func(t *testing.T, got []byte) {
			if string(got) != body {
				t.Fatalf("body %q", got)
			}
		}},
		{"429 chunked", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", "3")
			w.WriteHeader(429)
			for i := 0; i < 3; i++ {
				io.WriteString(w, "slow down;")
				w.(http.Flusher).Flush()
			}
		}, 429, func(t *testing.T, got []byte) {
			if string(got) != "slow down;slow down;slow down;" {
				t.Fatalf("body %q", got)
			}
		}},
		{"200 plain", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "not a websocket endpoint") }, 200,
			func(t *testing.T, got []byte) {
				if string(got) != "not a websocket endpoint" {
					t.Fatalf("body %q", got)
				}
			}},
		{"large body truncated", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(500)
			w.Write(bytes.Repeat([]byte("x"), 300<<10))
		}, 500, func(t *testing.T, got []byte) {
			if len(got) != maxErrorBody {
				t.Fatalf("body is %d bytes, want %d", len(got), maxErrorBody)
			}
		}},
		{"empty body", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403) }, 403,
			func(t *testing.T, got []byte) {
				if len(got) != 0 {
					t.Fatalf("body %q", got)
				}
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()
			c, resp, err := Dial(context.Background(), wsURL(srv), DialOptions{})
			if c != nil || !errors.Is(err, ErrBadHandshake) {
				t.Fatalf("conn=%v err=%v", c, err)
			}
			if resp == nil || resp.StatusCode != tc.status {
				t.Fatalf("resp=%+v", resp)
			}
			if !strings.Contains(err.Error(), fmt.Sprint(tc.status)) {
				t.Fatalf("error does not name the status: %v", err)
			}
			got, rerr := io.ReadAll(resp.Body)
			if rerr != nil {
				t.Fatal(rerr)
			}
			tc.check(t, got)
			if tc.status == 429 && resp.Header.Get("Retry-After") != "3" {
				t.Fatal("response headers lost")
			}
		})
	}
}

func TestAcceptRejects(t *testing.T) {
	const goodKey = "dGhlIHNhbXBsZSBub25jZQ=="
	const marker = "MARKER-do-not-echo"
	base := func() http.Header {
		return http.Header{
			"Connection":            {"Upgrade"},
			"Upgrade":               {"websocket"},
			"Sec-Websocket-Version": {"13"},
			"Sec-Websocket-Key":     {goodKey},
			"X-Marker":              {marker},
		}
	}
	tests := []struct {
		name   string
		method string
		mod    func(h http.Header)
		body   string
		status int
	}{
		{"missing key", "GET", func(h http.Header) { h.Del("Sec-Websocket-Key") }, "", 400},
		{"empty key", "GET", func(h http.Header) { h.Set("Sec-Websocket-Key", "") }, "", 400},
		{"short key", "GET", func(h http.Header) { h.Set("Sec-Websocket-Key", "c2hvcnQ=") }, "", 400},
		{"long key", "GET", func(h http.Header) { h.Set("Sec-Websocket-Key", "dGhlIHNhbXBsZSBub25jZSBpcyB0b28gbG9uZw==") }, "", 400},
		{"key not base64", "GET", func(h http.Header) { h.Set("Sec-Websocket-Key", marker+"!!!!!!") }, "", 400},
		{"duplicate key", "GET", func(h http.Header) { h.Add("Sec-Websocket-Key", goodKey) }, "", 400},
		{"bad version", "GET", func(h http.Header) { h.Set("Sec-Websocket-Version", "8") }, "", 426},
		{"version list", "GET", func(h http.Header) { h.Set("Sec-Websocket-Version", "13, 8") }, "", 426},
		{"missing version", "GET", func(h http.Header) { h.Del("Sec-Websocket-Version") }, "", 400},
		{"no upgrade header", "GET", func(h http.Header) { h.Del("Upgrade") }, "", 400},
		{"wrong upgrade header", "GET", func(h http.Header) { h.Set("Upgrade", "h2c") }, "", 400},
		{"no connection upgrade", "GET", func(h http.Header) { h.Set("Connection", "keep-alive") }, "", 400},
		{"POST", "POST", func(h http.Header) {}, "", 400},
		{"GET with body", "GET", func(h http.Header) {}, "payload", 400},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			acceptErr := make(chan error, 1)
			srv := httptest.NewServer(echoHandler(nil, acceptErr))
			defer srv.Close()

			var body io.Reader
			if tc.body != "" {
				body = strings.NewReader(tc.body)
			}
			req, err := http.NewRequest(tc.method, srv.URL+"/"+marker, body)
			if err != nil {
				t.Fatal(err)
			}
			req.Header = base()
			tc.mod(req.Header)
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			respBody, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != tc.status {
				t.Fatalf("status %d, want %d (%s)", resp.StatusCode, tc.status, respBody)
			}
			if got := resp.Header.Get("Sec-WebSocket-Version"); (tc.status == 426) != (got == "13") {
				t.Fatalf("Sec-WebSocket-Version response header %q for status %d", got, tc.status)
			}
			if bytes.Contains(respBody, []byte(marker)) || bytes.Contains(respBody, []byte(goodKey)) {
				t.Fatalf("error body echoes request data: %s", respBody)
			}
			if resp.Header.Get("Sec-WebSocket-Accept") != "" || resp.Header.Get("Upgrade") != "" {
				t.Fatal("rejection carries upgrade headers")
			}
			if aerr := <-acceptErr; !errors.Is(aerr, ErrBadHandshake) {
				t.Fatalf("Accept error %v does not wrap ErrBadHandshake", aerr)
			}
		})
	}
}

func TestAcceptRejectsHTTP10AndBadOptions(t *testing.T) {
	newReq := func() *http.Request {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Connection", "Upgrade")
		r.Header.Set("Upgrade", "websocket")
		r.Header.Set("Sec-WebSocket-Version", "13")
		r.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
		return r
	}

	r := newReq()
	r.Proto, r.ProtoMajor, r.ProtoMinor = "HTTP/1.0", 1, 0
	rec := httptest.NewRecorder()
	if _, err := Accept(rec, r, AcceptOptions{}); !errors.Is(err, ErrBadHandshake) || rec.Code != 400 {
		t.Fatalf("HTTP/1.0: code=%d err=%v", rec.Code, err)
	}

	r = newReq()
	r.Proto, r.ProtoMajor, r.ProtoMinor = "HTTP/2.0", 2, 0
	rec = httptest.NewRecorder()
	if _, err := Accept(rec, r, AcceptOptions{}); !errors.Is(err, ErrBadHandshake) || rec.Code != 400 {
		t.Fatalf("HTTP/2: code=%d err=%v", rec.Code, err)
	}

	for name, h := range map[string]http.Header{
		"reserved":      {"Sec-WebSocket-Extensions": {"permessage-deflate"}},
		"connection":    {"Connection": {"close"}},
		"crlf value":    {"X-A": {"a\r\nSet-Cookie: x=y"}},
		"bad name":      {"X A": {"a"}},
		"content-len":   {"Content-Length": {"10"}},
		"accept header": {"Sec-Websocket-Accept": {"x"}},
	} {
		rec = httptest.NewRecorder()
		_, err := Accept(rec, newReq(), AcceptOptions{Header: h})
		if err == nil || errors.Is(err, ErrBadHandshake) || rec.Code != 500 {
			t.Fatalf("%s: code=%d err=%v", name, rec.Code, err)
		}
	}

	// A ResponseWriter that cannot be hijacked.
	rec = httptest.NewRecorder()
	if _, err := Accept(rec, newReq(), AcceptOptions{}); err == nil || errors.Is(err, ErrBadHandshake) || rec.Code != 500 {
		t.Fatalf("no hijacker: code=%d err=%v", rec.Code, err)
	}
}

// Frames the client sends in the same segment as its handshake request end
// up in the http server's bufio.Reader and must not be lost.
func TestAcceptPreservesBufferedBytes(t *testing.T) {
	got := make(chan string, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := Accept(w, r, AcceptOptions{})
		if err != nil {
			got <- "accept: " + err.Error()
			return
		}
		defer c.Close()
		_, p, err := c.ReadMessage()
		if err != nil {
			got <- "read: " + err.Error()
			return
		}
		got <- string(p)
		c.WriteMessage(OpText, p)
	}))
	defer srv.Close()

	nc, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	req := "GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
	wire := AppendFrame([]byte(req), Frame{Fin: true, Opcode: OpText, Masked: true, MaskKey: testKey, Payload: []byte("early bird")})
	if _, err := nc.Write(wire); err != nil {
		t.Fatal(err)
	}
	select {
	case s := <-got:
		if s != "early bird" {
			t.Fatalf("server got %q", s)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server never saw the early frame")
	}
	nc.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(nc)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 101 || resp.Header.Get("Sec-WebSocket-Accept") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" ||
		!strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") || !strings.EqualFold(resp.Header.Get("Connection"), "upgrade") ||
		len(resp.Header.Values("Sec-WebSocket-Protocol")) != 0 || len(resp.Header.Values("Sec-WebSocket-Extensions")) != 0 {
		t.Fatalf("unexpected handshake response: %d %v", resp.StatusCode, resp.Header)
	}
	f, err := ReadFrame(br, 1024)
	if err != nil || f.Masked || string(f.Payload) != "early bird" {
		t.Fatalf("echo frame: %+v %v", f, err)
	}
}

// Frames the server sends right behind its 101 response are read ahead by
// the client's response parser and must not be lost.
func TestDialPreservesBufferedBytes(t *testing.T) {
	u := rawServer(t, func(nc net.Conn, r *http.Request) {
		wire := []byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " +
			AcceptKey(r.Header.Get("Sec-WebSocket-Key")) + "\r\n\r\n")
		wire = AppendFrame(wire, Frame{Fin: true, Opcode: OpText, Payload: []byte("session.created")})
		wire = AppendFrame(wire, Frame{Fin: true, Opcode: OpBinary, Payload: make([]byte, 100000)})
		nc.Write(wire)
		io.Copy(io.Discard, nc)
	})
	c, _, err := Dial(context.Background(), u, DialOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if op, p, err := c.ReadMessage(); err != nil || op != OpText || string(p) != "session.created" {
		t.Fatalf("got %d %q %v", op, p, err)
	}
	// Well past the response head limit: the limit no longer applies.
	if op, p, err := c.ReadMessage(); err != nil || op != OpBinary || len(p) != 100000 {
		t.Fatalf("got %d len=%d %v", op, len(p), err)
	}
}

func TestDialContextAndTimeout(t *testing.T) {
	// A server that accepts the TCP connection and never answers.
	silent := func(t *testing.T) (string, chan struct{}) {
		closed := make(chan struct{}, 4)
		u := rawServer(t, func(nc net.Conn, r *http.Request) {
			io.Copy(io.Discard, nc) // returns when the client closes
			closed <- struct{}{}
		})
		return u, closed
	}
	waitClosed := func(t *testing.T, closed chan struct{}) {
		t.Helper()
		select {
		case <-closed:
		case <-time.After(5 * time.Second):
			t.Fatal("client did not close the connection")
		}
	}

	t.Run("context deadline", func(t *testing.T) {
		u, closed := silent(t)
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		start := time.Now()
		c, resp, err := Dial(ctx, u, DialOptions{})
		if c != nil || resp != nil || !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrBadHandshake) {
			t.Fatalf("conn=%v resp=%v err=%v", c, resp, err)
		}
		if time.Since(start) > 3*time.Second {
			t.Fatal("Dial did not honour the context deadline")
		}
		waitClosed(t, closed)
	})
	t.Run("context cancel", func(t *testing.T) {
		u, closed := silent(t)
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(100*time.Millisecond, cancel)
		start := time.Now()
		c, _, err := Dial(ctx, u, DialOptions{})
		if c != nil || !errors.Is(err, context.Canceled) {
			t.Fatalf("conn=%v err=%v", c, err)
		}
		if time.Since(start) > 3*time.Second {
			t.Fatal("Dial did not honour cancellation")
		}
		waitClosed(t, closed)
	})
	t.Run("handshake timeout", func(t *testing.T) {
		u, closed := silent(t)
		start := time.Now()
		c, _, err := Dial(context.Background(), u, DialOptions{HandshakeTimeout: 100 * time.Millisecond})
		if c != nil || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("conn=%v err=%v", c, err)
		}
		if time.Since(start) > 3*time.Second {
			t.Fatal("Dial did not honour HandshakeTimeout")
		}
		waitClosed(t, closed)
	})
	t.Run("already cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if c, _, err := Dial(ctx, "ws://127.0.0.1:1/", DialOptions{}); c != nil || !errors.Is(err, context.Canceled) {
			t.Fatalf("conn=%v err=%v", c, err)
		}
	})
	t.Run("context does not govern an established connection", func(t *testing.T) {
		srv := httptest.NewServer(echoHandler(nil, nil))
		defer srv.Close()
		ctx, cancel := context.WithCancel(context.Background())
		c, _, err := Dial(ctx, wsURL(srv), DialOptions{HandshakeTimeout: 200 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		cancel()
		time.Sleep(400 * time.Millisecond) // past the handshake timeout as well
		echoRoundTrip(t, c)
		closeCleanly(t, c)
	})
	t.Run("connection refused", func(t *testing.T) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		ln.Close()
		c, resp, err := Dial(context.Background(), "ws://"+addr, DialOptions{})
		if c != nil || resp != nil || err == nil || errors.Is(err, ErrBadHandshake) {
			t.Fatalf("conn=%v resp=%v err=%v", c, resp, err)
		}
	})
}

// A server-initiated close: the client answers and sees the code; the server
// sees the echo.
func TestServerInitiatedClose(t *testing.T) {
	serverSaw := make(chan error, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := Accept(w, r, AcceptOptions{})
		if err != nil {
			serverSaw <- err
			return
		}
		defer c.Close()
		c.WriteMessage(OpText, []byte("bye soon"))
		c.WriteClose(CloseGoingAway, "restarting")
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, _, err = c.ReadMessage()
		serverSaw <- err
	}))
	defer srv.Close()
	c, _, err := Dial(context.Background(), wsURL(srv), DialOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, p, err := c.ReadMessage(); err != nil || string(p) != "bye soon" {
		t.Fatalf("got %q %v", p, err)
	}
	_, _, err = c.ReadMessage()
	var ce *CloseError
	if !errors.As(err, &ce) || ce.Code != CloseGoingAway || ce.Reason != "restarting" || ce.Local {
		t.Fatalf("client got %v", err)
	}
	serr := <-serverSaw
	if !errors.As(serr, &ce) || ce.Code != CloseGoingAway || ce.Local {
		t.Fatalf("server got %v", serr)
	}
}

func TestNoGoroutineLeak(t *testing.T) {
	srv := httptest.NewServer(echoHandler(nil, nil))
	defer srv.Close()
	u := wsURL(srv)

	cycle := func(i int) {
		c, _, err := Dial(context.Background(), u, DialOptions{})
		if err != nil {
			t.Fatalf("cycle %d: Dial: %v", i, err)
		}
		msg := []byte(fmt.Sprintf("message %d", i))
		if err := c.WriteMessage(OpText, msg); err != nil {
			t.Fatalf("cycle %d: write: %v", i, err)
		}
		if _, p, err := c.ReadMessage(); err != nil || !bytes.Equal(p, msg) {
			t.Fatalf("cycle %d: echo %q %v", i, p, err)
		}
		switch i % 3 {
		case 0: // full closing handshake
			c.WriteClose(CloseNormal, "")
			if _, _, err := c.ReadMessage(); err == nil {
				t.Fatalf("cycle %d: expected close", i)
			}
		case 1: // close frame, no wait
			c.WriteClose(CloseGoingAway, "")
		}
		c.Close()
	}

	// Warm up so lazily started runtime goroutines are in the baseline.
	for i := 0; i < 5; i++ {
		cycle(i)
	}
	settle := func() int {
		runtime.GC()
		time.Sleep(20 * time.Millisecond)
		return runtime.NumGoroutine()
	}
	base := settle()
	for i := 0; i < 300; i++ {
		cycle(i)
	}
	deadline := time.Now().Add(2 * time.Second)
	n := settle()
	for n > base+2 && time.Now().Before(deadline) {
		n = settle()
	}
	if n > base+2 {
		buf := make([]byte, 1<<16)
		buf = buf[:runtime.Stack(buf, true)]
		t.Fatalf("goroutines: %d before, %d after 300 cycles\n%s", base, n, buf)
	}
}
