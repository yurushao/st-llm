package provider

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"stllm/internal/core"
)

func dep(base string) *core.Deployment {
	return &core.Deployment{ID: "d1", Provider: "deepseek", Format: core.FormatOpenAI, APIBase: base, APIKey: "sk-secret-key-123", UpstreamModel: "m"}
}

func asCore(t *testing.T, err error) *core.Error {
	t.Helper()
	var ce *core.Error
	if !errors.As(err, &ce) {
		t.Fatalf("want *core.Error, got %T: %v", err, err)
	}
	return ce
}

func TestURL(t *testing.T) {
	oa := &core.Deployment{Format: core.FormatOpenAI, APIBase: "https://api.deepseek.com/v1/"}
	az := &core.Deployment{Format: core.FormatAzure, APIBase: "https://x.openai.azure.com", APIVersion: "2024-10-21"}
	an := &core.Deployment{Format: core.FormatAnthropic, APIBase: "https://api.anthropic.com"}
	cases := []struct {
		dep      *core.Deployment
		endpoint string
		model    string
		want     string
		status   int // expected error status, 0 = ok
	}{
		{oa, core.EndpointChat, "m", "https://api.deepseek.com/v1/chat/completions", 0},
		{oa, core.EndpointCompletions, "m", "https://api.deepseek.com/v1/completions", 0},
		{oa, core.EndpointEmbeddings, "m", "https://api.deepseek.com/v1/embeddings", 0},
		{oa, core.EndpointImages, "m", "https://api.deepseek.com/v1/images/generations", 0},
		{oa, core.EndpointRerank, "m", "https://api.deepseek.com/v1/rerank", 0},
		{oa, core.EndpointSpeech, "m", "https://api.deepseek.com/v1/audio/speech", 0},
		{oa, core.EndpointTranscription, "m", "https://api.deepseek.com/v1/audio/transcriptions", 0},
		{oa, core.EndpointMessages, "m", "", 400},
		{oa, "bogus", "m", "", 400},
		{az, core.EndpointChat, "gpt-4o", "https://x.openai.azure.com/openai/deployments/gpt-4o/chat/completions?api-version=2024-10-21", 0},
		{az, core.EndpointEmbeddings, "emb/3 large", "https://x.openai.azure.com/openai/deployments/emb%2F3%20large/embeddings?api-version=2024-10-21", 0},
		{az, core.EndpointTranscription, "whisper", "https://x.openai.azure.com/openai/deployments/whisper/audio/transcriptions?api-version=2024-10-21", 0},
		{az, core.EndpointImages, "dalle", "https://x.openai.azure.com/openai/deployments/dalle/images/generations?api-version=2024-10-21", 0},
		{az, core.EndpointChat, "", "", 400},
		{az, core.EndpointMessages, "m", "", 400},
		{&core.Deployment{Format: core.FormatAzure, APIBase: "https://x.openai.azure.com/openai", APIVersion: "v"}, core.EndpointChat, "d", "https://x.openai.azure.com/openai/deployments/d/chat/completions?api-version=v", 0},
		{&core.Deployment{Format: core.FormatAzure, APIBase: "https://x/openai/deployments/pinned?api-version=old", APIVersion: "new"}, core.EndpointChat, "d", "https://x/openai/deployments/pinned/chat/completions?api-version=old", 0},
		{an, core.EndpointMessages, "m", "https://api.anthropic.com/v1/messages", 0},
		{&core.Deployment{Format: core.FormatAnthropic, APIBase: "https://proxy.local/anthropic/v1/"}, core.EndpointMessages, "m", "https://proxy.local/anthropic/v1/messages", 0},
		{an, core.EndpointChat, "m", "", 400},
		{an, core.EndpointEmbeddings, "m", "", 400},
		{&core.Deployment{Format: core.FormatOpenAI, APIBase: "http://h/v1?k=v"}, core.EndpointChat, "m", "http://h/v1/chat/completions?k=v", 0},
		{&core.Deployment{Format: core.FormatOpenAI, APIBase: ""}, core.EndpointChat, "m", "", 502},
		{&core.Deployment{Format: core.FormatOpenAI, APIBase: "ftp://x"}, core.EndpointChat, "m", "", 502},
		{&core.Deployment{Format: "weird", APIBase: "http://x"}, core.EndpointChat, "m", "", 400},
	}
	for i, c := range cases {
		c.dep.Provider = "p"
		got, err := URL(c.dep, c.endpoint, c.model)
		if c.status != 0 {
			if err == nil {
				t.Errorf("#%d: want error %d, got %q", i, c.status, got)
				continue
			}
			ce := asCore(t, err)
			if ce.Status != c.status || !ce.Upstream || ce.Provider != "p" {
				t.Errorf("#%d: got %+v", i, ce)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("#%d: got %q, %v; want %q", i, got, err, c.want)
		}
	}
}

func TestHeaders(t *testing.T) {
	var got http.Header
	var gotHost, gotPath, gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, gotHost, gotPath, gotQuery = r.Header.Clone(), r.Host, r.URL.Path, r.URL.RawQuery
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	c := New(Options{})
	defer c.Close()

	client := http.Header{}
	client.Set("Authorization", "Bearer client-virtual-key")
	client.Set("X-Api-Key", "client-key")
	client.Set("Api-Key", "client-key")
	client.Set("Cookie", "a=b")
	client.Set("Host", "evil")
	client.Set("Content-Length", "999")
	client.Set("Connection", "keep-alive, X-Hop")
	client.Set("X-Hop", "1")
	client.Set("Transfer-Encoding", "chunked")
	client.Set("Accept-Encoding", "br")
	client.Set("X-Forwarded-For", "10.0.0.1")
	client.Set("User-Agent", "curl/8")
	client.Set("Anthropic-Beta", "tools-2024")
	client.Set("X-Request-Id", "rid-1")

	// openai
	d := dep(srv.URL)
	d.Headers = map[string]string{"X-Tenant": "t1", "Host": "upstream.internal"}
	if _, err := c.Do(context.Background(), d, Call{Endpoint: core.EndpointChat, Body: []byte(`{}`), Header: client}); err != nil {
		t.Fatal(err)
	}
	if got.Get("Authorization") != "Bearer sk-secret-key-123" {
		t.Errorf("auth = %q", got.Get("Authorization"))
	}
	for _, k := range []string{"X-Api-Key", "Api-Key", "Cookie", "X-Hop", "X-Forwarded-For"} {
		if got.Get(k) != "" {
			t.Errorf("%s leaked: %q", k, got.Get(k))
		}
	}
	if got.Get("Accept-Encoding") != "gzip" { // transport-managed
		t.Errorf("accept-encoding = %q", got.Get("Accept-Encoding"))
	}
	if got.Get("User-Agent") != "stllm/1.0" || got.Get("Content-Type") != "application/json" {
		t.Errorf("ua/ct = %q %q", got.Get("User-Agent"), got.Get("Content-Type"))
	}
	if got.Get("Anthropic-Beta") != "tools-2024" || got.Get("X-Request-Id") != "rid-1" || got.Get("X-Tenant") != "t1" {
		t.Errorf("forwarded headers missing: %v", got)
	}
	if gotHost != "upstream.internal" {
		t.Errorf("host=%q", gotHost)
	}

	// openai without key (local vLLM), dep header may supply custom auth
	d2 := dep(srv.URL)
	d2.APIKey = ""
	if _, err := c.Do(context.Background(), d2, Call{Endpoint: core.EndpointEmbeddings, Body: []byte(`{}`), Header: client}); err != nil {
		t.Fatal(err)
	}
	if _, ok := got["Authorization"]; ok {
		t.Errorf("authorization must be omitted, got %q", got.Get("Authorization"))
	}
	d2.Headers = map[string]string{"authorization": "Custom zzz"}
	c.Do(context.Background(), d2, Call{Endpoint: core.EndpointEmbeddings, Body: []byte(`{}`)})
	if got.Get("Authorization") != "Custom zzz" {
		t.Errorf("dep header override = %q", got.Get("Authorization"))
	}

	// azure
	az := &core.Deployment{Provider: "azure", Format: core.FormatAzure, APIBase: srv.URL, APIKey: "azkey", APIVersion: "2024-10-21"}
	if _, err := c.Do(context.Background(), az, Call{Endpoint: core.EndpointChat, Model: "gpt-4o", Body: []byte(`{}`), Header: client}); err != nil {
		t.Fatal(err)
	}
	if got.Get("Api-Key") != "azkey" || got.Get("Authorization") != "" || gotPath != "/openai/deployments/gpt-4o/chat/completions" || gotQuery != "api-version=2024-10-21" {
		t.Errorf("azure: %v %s %s", got, gotPath, gotQuery)
	}

	// anthropic: default version, override, stream negotiation
	an := &core.Deployment{Provider: "anthropic", Format: core.FormatAnthropic, APIBase: srv.URL, APIKey: "ankey"}
	if _, err := c.Do(context.Background(), an, Call{Endpoint: core.EndpointMessages, Body: []byte(`{}`), Header: client}); err != nil {
		t.Fatal(err)
	}
	if got.Get("X-Api-Key") != "ankey" || got.Get("Anthropic-Version") != "2023-06-01" || got.Get("Authorization") != "" || gotPath != "/v1/messages" {
		t.Errorf("anthropic: %v %s", got, gotPath)
	}
	h2 := client.Clone()
	h2.Set("anthropic-version", "2024-01-01")
	resp, err := c.Do(context.Background(), an, Call{Endpoint: core.EndpointMessages, Body: []byte(`{}`), Header: h2, Stream: true})
	if err != nil {
		t.Fatal(err)
	}
	resp.Stream.Close()
	if got.Get("Anthropic-Version") != "2024-01-01" || got.Get("Accept") != "text/event-stream" || got.Get("Accept-Encoding") != "identity" {
		t.Errorf("anthropic stream: %v", got)
	}

	// unsupported endpoint on anthropic never hits the network
	_, err = c.Do(context.Background(), an, Call{Endpoint: core.EndpointChat, Body: []byte(`{}`)})
	if ce := asCore(t, err); ce.Status != 400 || ce.Provider != "anthropic" {
		t.Errorf("got %+v", ce)
	}

	// multipart content type is preserved
	c.Do(context.Background(), dep(srv.URL), Call{Endpoint: core.EndpointTranscription, Body: []byte("x"), ContentType: "multipart/form-data; boundary=abc"})
	if got.Get("Content-Type") != "multipart/form-data; boundary=abc" || gotPath != "/audio/transcriptions" {
		t.Errorf("multipart: %q %s", got.Get("Content-Type"), gotPath)
	}
}

func TestNonStreamSuccessAndGzip(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/audio/speech":
			w.Header().Set("Content-Type", "audio/mpeg")
			w.Write([]byte{0, 1, 2, 255})
		default:
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Request-Id", "up-1")
			fmt.Fprintf(w, `{"echo":%s}`, b)
		}
	}))
	defer srv.Close()
	c := New(Options{})
	defer c.Close()
	resp, err := c.Do(context.Background(), dep(srv.URL), Call{Endpoint: core.EndpointChat, Body: []byte(`{"a":1}`)})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Status != 200 || string(resp.Body) != `{"echo":{"a":1}}` || resp.ContentType != "application/json" || resp.Header.Get("X-Request-Id") != "up-1" || resp.Stream != nil {
		t.Errorf("got %+v body=%s", resp, resp.Body)
	}
	resp, err = c.Do(context.Background(), dep(srv.URL), Call{Endpoint: core.EndpointSpeech, Body: []byte(`{}`)})
	if err != nil || len(resp.Body) != 4 || resp.Body[3] != 255 || resp.ContentType != "audio/mpeg" {
		t.Errorf("speech: %+v %v", resp, err)
	}
}

func TestBodyCap(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := 1024
		if r.URL.Path == "/embeddings" {
			n = 1025
		}
		w.Write([]byte(strings.Repeat("x", n)))
	}))
	defer srv.Close()
	c := New(Options{MaxResponseBytes: 1024})
	defer c.Close()
	if resp, err := c.Do(context.Background(), dep(srv.URL), Call{Endpoint: core.EndpointChat}); err != nil || len(resp.Body) != 1024 {
		t.Fatalf("at cap: %v", err)
	}
	_, err := c.Do(context.Background(), dep(srv.URL), Call{Endpoint: core.EndpointEmbeddings})
	if ce := asCore(t, err); ce.Status != 502 || ce.Code != core.CodeUpstreamError || !ce.Upstream {
		t.Errorf("over cap: %+v", ce)
	}
}

func TestNon2xx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/chat/completions":
			w.Header().Set("Retry-After", "7")
			w.WriteHeader(429)
			w.Write([]byte(`{"error":{"message":"slow down, key sk-secret-key-123","type":"rate_limit","code":"rate_limit"}}`))
		case "/embeddings":
			w.WriteHeader(500)
			w.Write([]byte(strings.Repeat("y", 300<<10)))
		case "/rerank":
			w.Header().Set("Location", "http://elsewhere.invalid/")
			w.WriteHeader(307)
		}
	}))
	defer srv.Close()
	c := New(Options{})
	defer c.Close()
	for _, stream := range []bool{false, true} {
		resp, err := c.Do(context.Background(), dep(srv.URL), Call{Endpoint: core.EndpointChat, Stream: stream})
		if resp != nil {
			t.Fatal("no response expected")
		}
		ce := asCore(t, err)
		if ce.Status != 429 || ce.Code != core.CodeRateLimited || ce.RetryAfter != 7*time.Second || !ce.Upstream || ce.Provider != "deepseek" {
			t.Errorf("stream=%v: %+v", stream, ce)
		}
		if strings.Contains(ce.Message, "sk-secret") || !strings.HasPrefix(ce.Message, "[deepseek] slow down") {
			t.Errorf("message = %q", ce.Message)
		}
	}
	_, err := c.Do(context.Background(), dep(srv.URL), Call{Endpoint: core.EndpointEmbeddings})
	if ce := asCore(t, err); ce.Status != 500 || len(ce.Message) > 1024 {
		t.Errorf("big error body: %d %d", ce.Status, len(ce.Message))
	}
	// redirects are not followed (credentials must not travel to another host)
	_, err = c.Do(context.Background(), dep(srv.URL), Call{Endpoint: core.EndpointRerank, Body: []byte(`{"query":"q","documents":["d"]}`)})
	if ce := asCore(t, err); ce.Status != 307 || ce.Code != core.CodeUpstreamError {
		t.Errorf("redirect: %+v", ce)
	}
}

func TestTimeoutHeaders(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)
	c := New(Options{})
	defer c.Close()
	d := dep(srv.URL)
	d.Timeout = 80 * time.Millisecond
	for _, stream := range []bool{false, true} {
		start := time.Now()
		_, err := c.Do(context.Background(), d, Call{Endpoint: core.EndpointChat, Stream: stream})
		ce := asCore(t, err)
		if ce.Status != 504 || ce.Code != core.CodeUpstreamTimeout || !ce.Upstream {
			t.Errorf("stream=%v: %+v", stream, ce)
		}
		if el := time.Since(start); el > 2*time.Second {
			t.Errorf("took %v", el)
		}
	}
}

func TestTimeoutTotalBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"partial":`))
		w.(http.Flusher).Flush()
		select {
		case <-time.After(5 * time.Second):
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	c := New(Options{})
	defer c.Close()
	d := dep(srv.URL)
	d.Timeout = 100 * time.Millisecond
	start := time.Now()
	_, err := c.Do(context.Background(), d, Call{Endpoint: core.EndpointChat})
	ce := asCore(t, err)
	if ce.Status != 504 || ce.Code != core.CodeUpstreamTimeout {
		t.Errorf("got %+v", ce)
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Errorf("took %v", el)
	}
}

// sseServer sends `first` immediately, then waits for gate (or client disconnect), then sends rest.
func sseServer(first, rest string, gate <-chan struct{}) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Write([]byte(first))
		w.(http.Flusher).Flush()
		if gate != nil {
			select {
			case <-gate:
			case <-r.Context().Done():
				return
			}
		}
		w.Write([]byte(rest))
	}))
}

func TestStreamSuccessAndHeaderTimeoutNotAppliedAfterHeaders(t *testing.T) {
	gate := make(chan struct{})
	srv := sseServer("data: {\"n\":1}\n\n", "event: x\ndata: {\"n\":2}\n\ndata: [DONE]\n\n", gate)
	defer srv.Close()
	c := New(Options{})
	defer c.Close()
	d := dep(srv.URL)
	d.Timeout = 100 * time.Millisecond // only until headers
	d.StreamIdle = 5 * time.Second
	resp, err := c.Do(context.Background(), d, Call{Endpoint: core.EndpointChat, Stream: true})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Stream.Close()
	if resp.Body != nil || resp.Status != 200 {
		t.Errorf("resp = %+v", resp)
	}
	ev, err := resp.Stream.Recv()
	if err != nil || string(ev.Data) != `{"n":1}` {
		t.Fatalf("ev1 %q %v", ev.Data, err)
	}
	time.AfterFunc(300*time.Millisecond, func() { close(gate) }) // well past dep.Timeout
	ev, err = resp.Stream.Recv()
	if err != nil || string(ev.Data) != `{"n":2}` || ev.Event != "x" {
		t.Fatalf("ev2 %q %q %v", ev.Event, ev.Data, err)
	}
	if _, err = resp.Stream.Recv(); err != io.EOF {
		t.Fatalf("want EOF, got %v", err)
	}
	if err := resp.Stream.Close(); err != nil {
		t.Fatal(err)
	}
	resp.Stream.Close()
}

func TestStreamIdleTimeout(t *testing.T) {
	gate := make(chan struct{})
	defer close(gate)
	srv := sseServer("data: 1\n\n", "", gate)
	defer srv.Close()
	c := New(Options{})
	defer c.Close()
	d := dep(srv.URL)
	d.StreamIdle = 100 * time.Millisecond
	resp, err := c.Do(context.Background(), d, Call{Endpoint: core.EndpointChat, Stream: true})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Stream.Close()
	if _, err := resp.Stream.Recv(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(250 * time.Millisecond) // consumer pause must not count as upstream idleness
	start := time.Now()
	_, err = resp.Stream.Recv()
	ce := asCore(t, err)
	if ce.Status != 504 || ce.Code != core.CodeUpstreamTimeout || !ce.Upstream || ce.Provider != "deepseek" {
		t.Errorf("got %+v", ce)
	}
	if el := time.Since(start); el < 60*time.Millisecond || el > 2*time.Second {
		t.Errorf("idle fired after %v", el)
	}
	if _, err2 := resp.Stream.Recv(); err2 != err {
		t.Errorf("error must be sticky: %v", err2)
	}
}

func TestClientCancel(t *testing.T) {
	gate := make(chan struct{})
	defer close(gate)
	hang := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-gate:
		case <-r.Context().Done():
		}
	}))
	defer hang.Close()
	sse := sseServer("data: 1\n\n", "", gate)
	defer sse.Close()
	c := New(Options{})
	defer c.Close()

	check := func(name string, err error) {
		t.Helper()
		ce := asCore(t, err)
		if ce.Status != 499 || ce.Code != core.CodeInvalidRequest || ce.Upstream || !errors.Is(ce, context.Canceled) || ce.Provider != "deepseek" {
			t.Errorf("%s: got %+v", name, ce)
		}
	}
	// already cancelled
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := c.Do(ctx, dep(hang.URL), Call{Endpoint: core.EndpointChat})
	check("pre", err)

	// waiting for headers (dep.Timeout much longer)
	d := dep(hang.URL)
	d.Timeout = 10 * time.Second
	ctx, cancel = context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	start := time.Now()
	_, err = c.Do(ctx, d, Call{Endpoint: core.EndpointChat})
	check("headers", err)
	if time.Since(start) > 2*time.Second {
		t.Error("cancel not prompt")
	}

	// mid-stream
	d = dep(sse.URL)
	d.StreamIdle = 10 * time.Second
	ctx, cancel = context.WithCancel(context.Background())
	resp, err := c.Do(ctx, d, Call{Endpoint: core.EndpointChat, Stream: true})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Stream.Close()
	resp.Stream.Recv()
	time.AfterFunc(50*time.Millisecond, cancel)
	start = time.Now()
	_, err = resp.Stream.Recv()
	check("stream", err)
	if time.Since(start) > 2*time.Second {
		t.Error("cancel not prompt")
	}

	// client deadline is a timeout, not a cancellation
	ctx, cancel = context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err = c.Do(ctx, dep(hang.URL), Call{Endpoint: core.EndpointChat})
	if ce := asCore(t, err); ce.Status != 504 || ce.Code != core.CodeUpstreamTimeout {
		t.Errorf("deadline: %+v", ce)
	}
}

func TestTransportErrors(t *testing.T) {
	c := New(Options{DialTimeout: time.Second})
	defer c.Close()

	// connection refused
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	d := dep("http://" + addr + "/v1?token=supersecret")
	_, err := c.Do(context.Background(), d, Call{Endpoint: core.EndpointChat})
	ce := asCore(t, err)
	if ce.Status != 502 || ce.Code != core.CodeUpstreamError || !ce.Upstream || ce.Provider != "deepseek" {
		t.Errorf("refused: %+v", ce)
	}
	for _, leak := range []string{"supersecret", "sk-secret", addr} {
		if strings.Contains(ce.Message, leak) {
			t.Errorf("message leaks %q: %s", leak, ce.Message)
		}
		if leak != addr && strings.Contains(ce.Error(), leak) {
			t.Errorf("error leaks %q: %s", leak, ce.Error())
		}
	}

	// connection closed before headers
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, _ := w.(http.Hijacker).Hijack()
		conn.Close()
	}))
	defer srv.Close()
	_, err = c.Do(context.Background(), dep(srv.URL), Call{Endpoint: core.EndpointChat})
	if ce := asCore(t, err); ce.Status != 502 || ce.Code != core.CodeUpstreamError {
		t.Errorf("eof: %+v", ce)
	}

	// body cut short (declared length not delivered)
	cut := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, buf, _ := w.(http.Hijacker).Hijack()
		buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{\"a\":")
		buf.Flush()
		conn.Close()
	}))
	defer cut.Close()
	_, err = c.Do(context.Background(), dep(cut.URL), Call{Endpoint: core.EndpointChat})
	if ce := asCore(t, err); ce.Status != 502 {
		t.Errorf("cut body: %+v", ce)
	}

	// TLS failure: self-signed cert without skip verify, then with it
	tsrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer tsrv.Close()
	_, err = c.Do(context.Background(), dep(tsrv.URL), Call{Endpoint: core.EndpointChat})
	if ce := asCore(t, err); ce.Status != 502 || !strings.Contains(ce.Message, "TLS") {
		t.Errorf("tls: %+v", ce)
	}
	d = dep(tsrv.URL)
	d.SkipTLSVerify = true
	if resp, err := c.Do(context.Background(), d, Call{Endpoint: core.EndpointChat}); err != nil || string(resp.Body) != "ok" {
		t.Errorf("skip verify: %v", err)
	}

	// invalid proxy config
	d = dep(srv.URL)
	d.Proxy = "ftp://user:pw@host:1"
	_, err = c.Do(context.Background(), d, Call{Endpoint: core.EndpointChat})
	if ce := asCore(t, err); ce.Status != 502 || strings.Contains(ce.Error(), "pw") {
		t.Errorf("bad proxy: %+v", ce)
	}
}

func TestStreamMidCutAndJSONFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/completions" { // upstream ignores stream=true and answers JSON
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Write([]byte(`{"error":{"message":"boom"}}`))
			return
		}
		conn, buf, _ := w.(http.Hijacker).Hijack()
		buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
		buf.WriteString("b\r\ndata: 1\n\nda\r\n")
		buf.Flush()
		conn.Close() // no terminating chunk
	}))
	defer srv.Close()
	c := New(Options{})
	defer c.Close()
	resp, err := c.Do(context.Background(), dep(srv.URL), Call{Endpoint: core.EndpointChat, Stream: true})
	if err != nil {
		t.Fatal(err)
	}
	if ev, err := resp.Stream.Recv(); err != nil || string(ev.Data) != "1" {
		t.Fatalf("%q %v", ev.Data, err)
	}
	_, err = resp.Stream.Recv()
	if ce := asCore(t, err); ce.Status != 502 || ce.Code != core.CodeUpstreamError || !ce.Upstream || ce.Provider != "deepseek" {
		t.Errorf("mid cut: %+v", ce)
	}
	resp.Stream.Close()

	resp, err = c.Do(context.Background(), dep(srv.URL), Call{Endpoint: core.EndpointCompletions, Stream: true})
	if err != nil {
		t.Fatal(err)
	}
	if resp.Stream == nil || string(resp.Body) != `{"error":{"message":"boom"}}` {
		t.Fatalf("json fallback: %+v", resp)
	}
	if ev, err := resp.Stream.Recv(); err != nil || string(ev.Data) != `{"error":{"message":"boom"}}` {
		t.Errorf("%q %v", ev.Data, err)
	}
	if _, err := resp.Stream.Recv(); err != io.EOF {
		t.Errorf("want EOF, got %v", err)
	}
	resp.Stream.Close()
}

func TestHTTPProxy(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("via:" + r.Header.Get("Via"))) }))
	defer up.Close()
	var used atomic.Int32
	px := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !r.URL.IsAbs() {
			http.Error(w, "not a proxy request", 400)
			return
		}
		used.Add(1)
		out, _ := http.NewRequest(r.Method, r.URL.String(), r.Body)
		out.Header = r.Header.Clone()
		out.Header.Set("Via", "1.1 testproxy")
		resp, err := http.DefaultTransport.RoundTrip(out)
		if err != nil {
			http.Error(w, err.Error(), 502)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, resp.Body)
	}))
	defer px.Close()
	c := New(Options{})
	defer c.Close()

	d := dep(up.URL)
	d.Proxy = px.URL
	resp, err := c.Do(context.Background(), d, Call{Endpoint: core.EndpointChat, Body: []byte(`{}`)})
	if err != nil || string(resp.Body) != "via:1.1 testproxy" || used.Load() != 1 {
		t.Fatalf("proxy not used: %v body=%s used=%d", err, resp.Body, used.Load())
	}
	// a deployment without proxy must not share the proxied transport
	resp, err = c.Do(context.Background(), dep(up.URL), Call{Endpoint: core.EndpointChat})
	if err != nil || string(resp.Body) != "via:" || used.Load() != 1 {
		t.Fatalf("direct call went through proxy: %v %s", err, resp.Body)
	}
	// transports are cached per (proxy, skipTLS)
	n := 0
	c.transports.Range(func(_, _ any) bool { n++; return true })
	if n != 2 {
		t.Errorf("transports = %d, want 2", n)
	}
	t1, _ := c.transport(d)
	t2, _ := c.transport(d)
	if t1 != t2 {
		t.Error("transport not cached")
	}
}

func TestSOCKS5Proxy(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer up.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var used atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				br := bufio.NewReader(conn)
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 5 {
					return
				}
				io.CopyN(io.Discard, br, int64(hdr[1]))
				conn.Write([]byte{5, 0})
				req := make([]byte, 4)
				if _, err := io.ReadFull(br, req); err != nil || req[1] != 1 {
					return
				}
				var host string
				switch req[3] {
				case 1:
					ip := make([]byte, 4)
					io.ReadFull(br, ip)
					host = net.IP(ip).String()
				case 3:
					l, _ := br.ReadByte()
					name := make([]byte, l)
					io.ReadFull(br, name)
					host = string(name)
				default:
					return
				}
				pb := make([]byte, 2)
				io.ReadFull(br, pb)
				target, err := net.Dial("tcp", net.JoinHostPort(host, fmt.Sprint(binary.BigEndian.Uint16(pb))))
				if err != nil {
					conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				defer target.Close()
				used.Add(1)
				conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				go io.Copy(target, br)
				io.Copy(conn, target)
			}()
		}
	}()
	c := New(Options{})
	defer c.Close()
	d := dep(up.URL)
	d.Proxy = "socks5://" + ln.Addr().String()
	resp, err := c.Do(context.Background(), d, Call{Endpoint: core.EndpointChat})
	if err != nil || string(resp.Body) != "ok" || used.Load() != 1 {
		t.Fatalf("socks5: %v used=%d", err, used.Load())
	}
}

func TestNoGoroutineLeak(t *testing.T) {
	gate := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		if strings.Contains(r.Header.Get("Accept"), "event-stream") {
			w.Header().Set("Content-Type", "text/event-stream")
			for i := 0; i < 3; i++ {
				fmt.Fprintf(w, "data: {\"i\":%d}\n\n", i)
			}
			if r.Header.Get("X-Mode") == "hang" {
				w.(http.Flusher).Flush()
				select {
				case <-gate:
				case <-r.Context().Done():
				}
				return
			}
			io.WriteString(w, "data: [DONE]\n\n")
			return
		}
		w.Write([]byte(`{"ok":true}`))
	})
	mux.HandleFunc("/embeddings", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(503)
		w.Write([]byte(`{"error":{"message":"overloaded"}}`))
	})
	mux.HandleFunc("/completions", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-gate:
		case <-r.Context().Done():
		}
	})
	srv := httptest.NewServer(mux)
	c := New(Options{})

	runtime.GC()
	before := runtime.NumGoroutine()

	hang := http.Header{"X-Mode": {"hang"}}
	for i := 0; i < 30; i++ {
		d := dep(srv.URL)
		d.Timeout = 5 * time.Second
		d.StreamIdle = 5 * time.Second
		// non-stream success and upstream error
		if _, err := c.Do(context.Background(), d, Call{Endpoint: core.EndpointChat}); err != nil {
			t.Fatal(err)
		}
		c.Do(context.Background(), d, Call{Endpoint: core.EndpointEmbeddings})
		// complete stream
		resp, err := c.Do(context.Background(), d, Call{Endpoint: core.EndpointChat, Stream: true})
		if err != nil {
			t.Fatal(err)
		}
		for {
			if _, err := resp.Stream.Recv(); err != nil {
				break
			}
		}
		resp.Stream.Close()
		// stream abandoned early, closed concurrently with a blocked Recv
		resp, err = c.Do(context.Background(), d, Call{Endpoint: core.EndpointChat, Stream: true, Header: hang})
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				if _, err := resp.Stream.Recv(); err != nil {
					return
				}
			}
		}()
		time.Sleep(time.Millisecond)
		resp.Stream.Close()
		resp.Stream.Close()
		<-done
		// idle timeout, header timeout, client cancel
		d2 := dep(srv.URL)
		d2.StreamIdle = 5 * time.Millisecond
		if resp, err = c.Do(context.Background(), d2, Call{Endpoint: core.EndpointChat, Stream: true, Header: hang}); err == nil {
			for {
				if _, err := resp.Stream.Recv(); err != nil {
					break
				}
			}
			resp.Stream.Close()
		}
		d3 := dep(srv.URL)
		d3.Timeout = 5 * time.Millisecond
		c.Do(context.Background(), d3, Call{Endpoint: core.EndpointCompletions})
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(2*time.Millisecond, cancel)
		c.Do(ctx, d, Call{Endpoint: core.EndpointCompletions})
		cancel()
	}
	close(gate)
	c.Close()
	srv.Close()

	var after int
	for i := 0; i < 100; i++ {
		runtime.GC()
		after = runtime.NumGoroutine()
		if after <= before+2 {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	buf := make([]byte, 1<<20)
	t.Fatalf("goroutine leak: before=%d after=%d\n%s", before, after, buf[:runtime.Stack(buf, true)])
}

// A finished stream must hand its HTTP/1.1 connection back to the pool.
func TestStreamConnectionReuse(t *testing.T) {
	var conns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: 1\n\n")
		w.(http.Flusher).Flush()
		io.WriteString(w, "data: [DONE]\n\n")
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()
	c := New(Options{})
	defer c.Close()
	for i := 0; i < 10; i++ {
		resp, err := c.Do(context.Background(), dep(srv.URL), Call{Endpoint: core.EndpointChat, Stream: true})
		if err != nil {
			t.Fatal(err)
		}
		for {
			if _, err := resp.Stream.Recv(); err != nil {
				break
			}
		}
		resp.Stream.Close()
	}
	if n := conns.Load(); n > 2 {
		t.Errorf("opened %d connections for 10 sequential streams", n)
	}
}
