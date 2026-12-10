package provider

import (
	"compress/gzip"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"stllm/internal/core"
)

func TestHTTP2StreamAndIdle(t *testing.T) {
	var proto int
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proto = r.ProtoMajor
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: 1\n\n")
		w.(http.Flusher).Flush()
		if r.Header.Get("X-Mode") == "hang" {
			<-r.Context().Done()
			return
		}
		io.WriteString(w, "data: [DONE]\n\n")
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	c := New(Options{})
	defer c.Close()
	d := dep(srv.URL)
	d.SkipTLSVerify = true
	d.StreamIdle = 80 * time.Millisecond

	resp, err := c.Do(context.Background(), d, Call{Endpoint: core.EndpointChat, Stream: true})
	if err != nil {
		t.Fatal(err)
	}
	if ev, err := resp.Stream.Recv(); err != nil || string(ev.Data) != "1" {
		t.Fatalf("%q %v", ev.Data, err)
	}
	if _, err := resp.Stream.Recv(); err != io.EOF {
		t.Fatalf("want EOF, got %v", err)
	}
	resp.Stream.Close()
	if proto != 2 {
		t.Fatalf("negotiated HTTP/%d, want HTTP/2", proto)
	}

	resp, err = c.Do(context.Background(), d, Call{Endpoint: core.EndpointChat, Stream: true, Header: http.Header{"X-Mode": {"hang"}}})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Stream.Close()
	resp.Stream.Recv()
	_, err = resp.Stream.Recv()
	if ce := asCore(t, err); ce.Status != 504 || ce.Code != core.CodeUpstreamTimeout {
		t.Errorf("h2 idle: %+v", ce)
	}
}

func TestGzip(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		if r.URL.Path == "/chat/completions" { // compresses the stream although we asked for identity
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(zw, "data: a\n\n")
			zw.Flush()
			w.(http.Flusher).Flush()
			io.WriteString(zw, "data: b\n\ndata: [DONE]\n\n")
		} else {
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(zw, `{"ok":true}`)
		}
		zw.Close()
	}))
	defer srv.Close()
	c := New(Options{})
	defer c.Close()
	resp, err := c.Do(context.Background(), dep(srv.URL), Call{Endpoint: core.EndpointEmbeddings})
	if err != nil || string(resp.Body) != `{"ok":true}` {
		t.Fatalf("non-stream gzip: %v %q", err, resp.Body)
	}
	resp, err = c.Do(context.Background(), dep(srv.URL), Call{Endpoint: core.EndpointChat, Stream: true})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Stream.Close()
	var got []string
	for {
		ev, err := resp.Stream.Recv()
		if err != nil {
			if err != io.EOF {
				t.Fatal(err)
			}
			break
		}
		got = append(got, string(ev.Data))
	}
	if len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Errorf("got %v", got)
	}
}
