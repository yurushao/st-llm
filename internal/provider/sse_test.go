package provider

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"stllm/internal/core"
)

type ev struct{ event, data string }

func collect(t *testing.T, s core.Stream) ([]ev, error) {
	t.Helper()
	var out []ev
	for {
		e, err := s.Recv()
		if err != nil {
			return out, err
		}
		out = append(out, ev{e.Event, string(e.Data)})
	}
}

func TestSSEParser(t *testing.T) {
	big := strings.Repeat("0123456789abcdef", 2<<20/16) // 2 MiB
	cases := []struct {
		name  string
		input string
		want  []ev
	}{
		{"openai basic", "data: {\"a\":1}\n\ndata: {\"a\":2}\n\ndata: [DONE]\n\n", []ev{{"", `{"a":1}`}, {"", `{"a":2}`}}},
		{"crlf", "event: message_start\r\ndata: {\"x\":1}\r\n\r\nevent: ping\r\ndata: {}\r\n\r\n", []ev{{"message_start", `{"x":1}`}, {"ping", `{}`}}},
		{"bare cr", "data: a\r\rdata: b\r\r", []ev{{"", "a"}, {"", "b"}}},
		{"multi-line data", "data: line1\ndata: line2\ndata:\ndata: line4\n\n", []ev{{"", "line1\nline2\n\nline4"}}},
		{"comments and pings", ": keep-alive\n\n:\n: OPENROUTER PROCESSING\n\ndata: x\n\n: ping\n", []ev{{"", "x"}}},
		{"done stops stream", "data: a\n\ndata: [DONE]\n\ndata: after\n\n", []ev{{"", "a"}}},
		{"done without blank line", "data: a\n\ndata: [DONE]", []ev{{"", "a"}}},
		{"done crlf", "data: a\r\n\r\ndata: [DONE]\r\n\r\n", []ev{{"", "a"}}},
		{"missing final blank line", "data: a\n\ndata: tail\n", []ev{{"", "a"}, {"", "tail"}}},
		{"missing final newline", "data: a\n\nevent: e\ndata: tail", []ev{{"", "a"}, {"e", "tail"}}},
		{"no space after colon", "data:{\"a\":1}\n\nevent:e\ndata:x\n\n", []ev{{"", `{"a":1}`}, {"e", "x"}}},
		{"only one leading space stripped", "data:  two\n\n", []ev{{"", " two"}}},
		{"ignored fields", "id: 7\nretry: 100\nfoo: bar\ndata: x\n\n", []ev{{"", "x"}}},
		{"event without data is dropped", "event: lonely\n\ndata: x\n\n", []ev{{"", "x"}}},
		{"event name resets", "event: a\ndata: 1\n\ndata: 2\n\n", []ev{{"a", "1"}, {"", "2"}}},
		{"field without colon", "data\n\ndata: x\n\n", []ev{{"", ""}, {"", "x"}}},
		{"bom", "\xef\xbb\xbfdata: x\n\n", []ev{{"", "x"}}},
		{"empty", "", nil},
		{"blank lines only", "\n\n\r\n\n", nil},
		{"error event passes through", "data: {\"error\":{\"message\":\"boom\"}}\n\n", []ev{{"", `{"error":{"message":"boom"}}`}}},
		{"large 2MiB event", "data: " + big + "\n\ndata: small\n\n", []ev{{"", big}, {"", "small"}}},
		{"large multi-line", "data: " + big + "\ndata: " + big + "\n\n", []ev{{"", big + "\n" + big}}},
		{"chinese", "data: {\"content\":\"你好，世界\"}\n\n", []ev{{"", `{"content":"你好，世界"}`}}},
	}
	readers := map[string]func(string) io.Reader{
		"whole":   func(s string) io.Reader { return strings.NewReader(s) },
		"onebyte": func(s string) io.Reader { return iotest.OneByteReader(strings.NewReader(s)) },
		"dataerr": func(s string) io.Reader { return iotest.DataErrReader(strings.NewReader(s)) },
		"chunk7":  func(s string) io.Reader { return &chunkReader{r: strings.NewReader(s), n: 7} },
	}
	for _, c := range cases {
		for rname, mk := range readers {
			if rname == "onebyte" && len(c.input) > 1<<20 {
				continue // too slow, covered by chunk7
			}
			s := NewSSEStream(io.NopCloser(mk(c.input)), 0, nil)
			got, err := collect(t, s)
			if err != io.EOF {
				t.Errorf("%s/%s: want io.EOF, got %v", c.name, rname, err)
			}
			if len(got) != len(c.want) {
				t.Errorf("%s/%s: got %d events, want %d", c.name, rname, len(got), len(c.want))
				continue
			}
			for i := range got {
				if got[i] != c.want[i] {
					g := got[i].data
					if len(g) > 80 {
						g = g[:80] + "..."
					}
					t.Errorf("%s/%s: event %d = {%q %q}", c.name, rname, i, got[i].event, g)
				}
			}
			if _, err := s.Recv(); err != io.EOF {
				t.Errorf("%s/%s: EOF must be sticky, got %v", c.name, rname, err)
			}
			s.Close()
		}
	}
}

type chunkReader struct {
	r io.Reader
	n int
}

func (c *chunkReader) Read(p []byte) (int, error) {
	if len(p) > c.n {
		p = p[:c.n]
	}
	return c.r.Read(p)
}

func TestSSEDataIsFresh(t *testing.T) {
	s := NewSSEStream(io.NopCloser(strings.NewReader("data: first\n\ndata: second\n\ndata: third\n\n")), 0, nil)
	defer s.Close()
	a, _ := s.Recv()
	keep := a.Data
	s.Recv()
	s.Recv()
	if string(keep) != "first" {
		t.Errorf("retained data was overwritten: %q", keep)
	}
}

func TestSSE8MiBEvent(t *testing.T) {
	payload := bytes.Repeat([]byte("x"), 8<<20)
	in := append(append([]byte("data: "), payload...), "\n\n"...)
	s := NewSSEStream(io.NopCloser(bytes.NewReader(in)), 0, nil)
	defer s.Close()
	e, err := s.Recv()
	if err != nil || !bytes.Equal(e.Data, payload) {
		t.Fatalf("8MiB event: len=%d err=%v", len(e.Data), err)
	}
}

func TestSSETooLarge(t *testing.T) {
	s := NewSSEStream(io.NopCloser(&endless{}), 0, nil)
	defer s.Close()
	_, err := s.Recv()
	var ce *core.Error
	if !errors.As(err, &ce) || ce.Status != 502 || !ce.Upstream {
		t.Fatalf("got %v", err)
	}
}

type endless struct{}

func (*endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'a'
	}
	return len(p), nil
}

func TestSSEMidStreamCut(t *testing.T) {
	r := io.MultiReader(strings.NewReader("data: ok\n\ndata: par"), iotest.ErrReader(io.ErrUnexpectedEOF))
	s := NewSSEStream(io.NopCloser(r), 0, nil)
	defer s.Close()
	if e, err := s.Recv(); err != nil || string(e.Data) != "ok" {
		t.Fatal(err)
	}
	_, err := s.Recv()
	var ce *core.Error
	if !errors.As(err, &ce) || ce.Status != 502 || ce.Code != core.CodeUpstreamError || !ce.Upstream || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("got %v", err)
	}
	if _, err2 := s.Recv(); err2 != err {
		t.Errorf("sticky: %v", err2)
	}
}

func TestSSEIdleAndCancelWithoutParent(t *testing.T) {
	// idle timeout on a pipe; cancel func must be invoked
	pr, pw := io.Pipe()
	cancelled := make(chan struct{})
	var once sync.Once
	s := NewSSEStream(pr, 60*time.Millisecond, func() { once.Do(func() { close(cancelled) }) })
	go pw.Write([]byte("data: 1\n\n"))
	if _, err := s.Recv(); err != nil {
		t.Fatal(err)
	}
	_, err := s.Recv()
	var ce *core.Error
	if !errors.As(err, &ce) || ce.Status != 504 || ce.Code != core.CodeUpstreamTimeout || !ce.Upstream {
		t.Fatalf("idle: %v", err)
	}
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("cancel not called")
	}
	s.Close()

	// a read failing with context.Canceled is a client cancellation
	s = NewSSEStream(io.NopCloser(iotest.ErrReader(context.Canceled)), 0, nil)
	_, err = s.Recv()
	if !errors.As(err, &ce) || ce.Status != 499 || ce.Upstream || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancel: %v", err)
	}
	s.Close()

	// steady trickle slower than nothing but faster than idle never trips the watchdog
	pr2, pw2 := io.Pipe()
	s = NewSSEStream(pr2, 80*time.Millisecond, nil)
	go func() {
		for i := 0; i < 6; i++ {
			time.Sleep(30 * time.Millisecond)
			pw2.Write([]byte("data: t\n\n"))
		}
		pw2.Close()
	}()
	got, err := collect(t, s)
	if err != io.EOF || len(got) != 6 {
		t.Fatalf("trickle: %d events, %v", len(got), err)
	}
	s.Close()
}

func TestSSECloseConcurrentWithRecv(t *testing.T) {
	for i := 0; i < 50; i++ {
		pr, pw := io.Pipe()
		s := NewSSEStream(pr, time.Second, nil)
		done := make(chan error, 1)
		go func() {
			for {
				if _, err := s.Recv(); err != nil {
					done <- err
					return
				}
			}
		}()
		go pw.Write([]byte("data: 1\n\n"))
		var wg sync.WaitGroup
		for j := 0; j < 4; j++ {
			wg.Add(1)
			go func() { defer wg.Done(); s.Close() }()
		}
		wg.Wait()
		select {
		case err := <-done:
			var ce *core.Error
			if !errors.As(err, &ce) || ce.Status != 499 {
				t.Fatalf("after close: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("Recv not unblocked by Close")
		}
		pw.Close()
	}
}

// repeatReader serves the same block forever without allocating.
type repeatReader struct {
	block []byte
	off   int
}

func (r *repeatReader) Read(p []byte) (int, error) {
	n := copy(p, r.block[r.off:])
	r.off = (r.off + n) % len(r.block)
	return n, nil
}
func (r *repeatReader) Close() error { return nil }

func BenchmarkSSERecv(b *testing.B) {
	chunk := `data: {"id":"chatcmpl-9x7Yd0aKq1","object":"chat.completion.chunk","created":1733700000,"model":"deepseek-chat","choices":[{"index":0,"delta":{"content":"你好"},"logprobs":null,"finish_reason":null}]}` + "\n\n"
	block := []byte(strings.Repeat(chunk, 64))
	for _, idle := range []time.Duration{0, time.Minute} {
		name := "idle=off"
		if idle > 0 {
			name = "idle=on"
		}
		b.Run(name, func(b *testing.B) {
			s := NewSSEStream(&repeatReader{block: block}, idle, nil)
			defer s.Close()
			b.SetBytes(int64(len(chunk)))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := s.Recv(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
