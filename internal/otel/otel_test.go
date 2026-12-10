package otel

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/hex"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func mustHex16(s string) (o [16]byte) { hex.Decode(o[:], []byte(s)); return }
func mustHex8(s string) (o [8]byte)   { hex.Decode(o[:], []byte(s)); return }

var testRes = Resource{Attrs: []KV{String("service.name", "stllm"), String("service.version", "1.2.3")}}
var testScope = Scope{Name: "stllm", Version: "1.2.3"}

func TestEncodeTracesAgainstIndependentDecoder(t *testing.T) {
	start := time.Unix(1700000000, 123456789)
	root := Span{
		TraceID: mustHex16("4bf92f3577b34da6a3ce929d0e0e4736"), SpanID: mustHex8("00f067aa0ba902b7"),
		ParentSpanID: mustHex8("1111111111111111"), ParentRemote: true, TraceState: "vendor=x", Flags: 1,
		Name: "chat gpt-4o", Kind: KindServer, Start: start, End: start.Add(1500 * time.Millisecond),
		Attrs: []KV{
			String("gen_ai.operation.name", "chat"), Int("gen_ai.usage.input_tokens", 42), Int("neg", -7),
			Double("gen_ai.request.temperature", 0.25), Bool("gen_ai.request.stream", true), Bool("off", false),
			Strings("stllm.tags", []string{"a", "b"}), String("empty", ""), Int("zero", 0), Double("zerof", 0),
		},
		StatusCode: StatusError, StatusMsg: "upstream timeout",
	}
	child := Span{TraceID: root.TraceID, SpanID: mustHex8("2222222222222222"), ParentSpanID: root.SpanID,
		Name: "chat upstream", Kind: KindClient, Start: start, End: start.Add(time.Second)}
	// Enough attributes that the span body exceeds 127 bytes: exercises multi-byte length prefixes.
	buf := EncodeTraces(nil, &testRes, &testScope, []Span{root, child})

	req := parse(t, buf)
	rs := parse(t, one(t, req, 1).data) // ResourceSpans
	res := decodeAttrs(t, all(parse(t, one(t, rs, 1).data), 1))
	if res["service.name"] != "stllm" || res["service.version"] != "1.2.3" {
		t.Fatalf("resource attrs: %v", res)
	}
	ss := parse(t, one(t, rs, 2).data) // ScopeSpans
	sc := parse(t, one(t, ss, 1).data)
	if string(one(t, sc, 1).data) != "stllm" || string(one(t, sc, 2).data) != "1.2.3" {
		t.Fatal("scope mismatch")
	}
	spans := all(ss, 2)
	if len(spans) != 2 {
		t.Fatalf("spans: %d", len(spans))
	}
	s0 := parse(t, spans[0].data)
	if !bytes.Equal(one(t, s0, 1).data, root.TraceID[:]) || !bytes.Equal(one(t, s0, 2).data, root.SpanID[:]) ||
		!bytes.Equal(one(t, s0, 4).data, root.ParentSpanID[:]) {
		t.Fatal("ids mismatch")
	}
	if string(one(t, s0, 3).data) != "vendor=x" || string(one(t, s0, 5).data) != "chat gpt-4o" {
		t.Fatal("trace_state/name mismatch")
	}
	if f := one(t, s0, 6); f.wt != 0 || f.u != KindServer {
		t.Fatalf("kind: %+v", f)
	}
	if f := one(t, s0, 7); f.wt != 1 || f.u != uint64(start.UnixNano()) {
		t.Fatalf("start: %+v", f)
	}
	if f := one(t, s0, 8); f.wt != 1 || f.u != uint64(start.Add(1500*time.Millisecond).UnixNano()) {
		t.Fatalf("end: %+v", f)
	}
	attrs := decodeAttrs(t, all(s0, 9))
	want := map[string]any{
		"gen_ai.operation.name": "chat", "gen_ai.usage.input_tokens": int64(42), "neg": int64(-7),
		"gen_ai.request.temperature": 0.25, "gen_ai.request.stream": true, "off": false,
		"stllm.tags": []string{"a", "b"}, "empty": "", "zero": int64(0), "zerof": float64(0),
	}
	if !reflect.DeepEqual(attrs, want) {
		t.Fatalf("attrs:\n got %#v\nwant %#v", attrs, want)
	}
	st := parse(t, one(t, s0, 15).data)
	if string(one(t, st, 2).data) != "upstream timeout" || one(t, st, 3).u != StatusError {
		t.Fatal("status mismatch")
	}
	if f := one(t, s0, 16); f.wt != 5 || f.u != 0x301 { // sampled | has_is_remote | is_remote
		t.Fatalf("flags: %#x wt=%d", f.u, f.wt)
	}
	s1 := parse(t, spans[1].data)
	if !bytes.Equal(one(t, s1, 4).data, root.SpanID[:]) || one(t, s1, 6).u != KindClient {
		t.Fatal("child parent/kind mismatch")
	}
	if has(s1, 15) || has(s1, 3) || has(s1, 9) {
		t.Fatal("unset status / trace_state / attributes must be omitted")
	}
	if one(t, s1, 16).u != 0x100 {
		t.Fatalf("child flags: %#x", one(t, s1, 16).u)
	}
	// A root span has no parent_span_id field at all.
	rootOnly := EncodeTraces(nil, &testRes, &testScope, []Span{{TraceID: root.TraceID, SpanID: root.SpanID, Name: "x"}})
	sp := parse(t, one(t, parse(t, one(t, parse(t, one(t, parse(t, rootOnly), 1).data), 2).data), 2).data)
	if has(sp, 4) {
		t.Fatal("root span must not carry parent_span_id")
	}
}

func TestEncodeLargeBatchLengthPrefixes(t *testing.T) {
	// > 16 KiB of spans: the ScopeSpans / ResourceSpans prefixes need three bytes.
	spans := make([]Span, 300)
	for i := range spans {
		spans[i] = Span{TraceID: NewTraceID(), SpanID: NewSpanID(), Name: strings.Repeat("n", 100), Kind: KindClient,
			Start: time.Unix(1, 0), End: time.Unix(2, 0), Attrs: []KV{String("k", strings.Repeat("v", 200))}}
	}
	buf := EncodeTraces(nil, &testRes, &testScope, spans)
	got := all(parse(t, one(t, parse(t, one(t, parse(t, buf), 1).data), 2).data), 2)
	if len(got) != 300 {
		t.Fatalf("decoded %d spans", len(got))
	}
	for i, g := range got {
		if !bytes.Equal(one(t, parse(t, g.data), 2).data, spans[i].SpanID[:]) {
			t.Fatalf("span %d id mismatch", i)
		}
	}
}

func TestEncodeLogsAndMetrics(t *testing.T) {
	now := time.Unix(1700000100, 5)
	rec := LogRecord{Time: now, Severity: SeverityError, SevText: "ERROR", Body: "chat failed",
		Attrs: []KV{Int("http.response.status_code", 502)}, TraceID: mustHex16("4bf92f3577b34da6a3ce929d0e0e4736"),
		SpanID: mustHex8("00f067aa0ba902b7"), Flags: 1}
	buf := EncodeLogs(nil, &testRes, &testScope, []LogRecord{rec})
	rl := parse(t, one(t, parse(t, buf), 1).data)
	lr := parse(t, one(t, parse(t, one(t, rl, 2).data), 2).data)
	if f := one(t, lr, 1); f.wt != 1 || f.u != uint64(now.UnixNano()) {
		t.Fatal("log time")
	}
	if one(t, lr, 2).u != SeverityError || string(one(t, lr, 3).data) != "ERROR" {
		t.Fatal("severity")
	}
	if decodeAny(t, one(t, lr, 5).data) != "chat failed" {
		t.Fatal("body")
	}
	if a := decodeAttrs(t, all(lr, 6)); a["http.response.status_code"] != int64(502) {
		t.Fatalf("log attrs %v", a)
	}
	if f := one(t, lr, 8); f.wt != 5 || f.u != 1 {
		t.Fatal("log flags")
	}
	if !bytes.Equal(one(t, lr, 9).data, rec.TraceID[:]) || !bytes.Equal(one(t, lr, 10).data, rec.SpanID[:]) {
		t.Fatal("log trace ids")
	}

	m := NewMeter(0)
	bounds := []float64{0.1, 1, 10}
	at := []KV{String("gen_ai.operation.name", "chat")}
	for _, v := range []float64{0.05, 0.1, 0.5, 20} {
		m.Observe("gen_ai.server.request.duration", "d", "s", bounds, v, at)
	}
	m.AddInt("tokens", "t", "{token}", 30, at)
	m.AddInt("tokens", "t", "{token}", 12, at)
	m.Add("cost", "c", "CNY", 0.5, at)
	ms := m.Collect(now)
	buf = EncodeMetrics(nil, &testRes, &testScope, ms)
	sm := parse(t, one(t, parse(t, one(t, parse(t, buf), 1).data), 2).data)
	metrics := all(sm, 2)
	if len(metrics) != 3 {
		t.Fatalf("metrics: %d", len(metrics))
	}
	h := parse(t, metrics[0].data)
	if string(one(t, h, 1).data) != "gen_ai.server.request.duration" || string(one(t, h, 3).data) != "s" {
		t.Fatal("histogram name/unit")
	}
	hist := parse(t, one(t, h, 9).data)
	if one(t, hist, 2).u != 2 {
		t.Fatal("histogram temporality must be CUMULATIVE(2)")
	}
	dp := parse(t, one(t, hist, 1).data)
	if f := one(t, dp, 4); f.wt != 1 || f.u != 4 {
		t.Fatalf("count %+v", f)
	}
	if got := math.Float64frombits(one(t, dp, 5).u); math.Abs(got-20.65) > 1e-9 {
		t.Fatalf("sum %v", got)
	}
	bc := one(t, dp, 6).data
	var counts []uint64
	for i := 0; i+8 <= len(bc); i += 8 {
		counts = append(counts, uint64(bc[i])|uint64(bc[i+1])<<8) // small values
	}
	if !reflect.DeepEqual(counts, []uint64{2, 1, 0, 1}) { // 0.05 and 0.1 fall in (-inf, 0.1]
		t.Fatalf("bucket counts %v", counts)
	}
	if len(one(t, dp, 7).data) != 24 {
		t.Fatal("explicit bounds")
	}
	if a := decodeAttrs(t, all(dp, 9)); a["gen_ai.operation.name"] != "chat" {
		t.Fatal("histogram attrs")
	}
	sum := parse(t, one(t, parse(t, metrics[1].data), 7).data)
	if one(t, sum, 2).u != 2 || one(t, sum, 3).u != 1 {
		t.Fatal("sum must be cumulative and monotonic")
	}
	sdp := parse(t, one(t, sum, 1).data)
	if f := one(t, sdp, 6); f.wt != 1 || f.u != 42 {
		t.Fatalf("as_int %+v", f)
	}
	fdp := parse(t, one(t, parse(t, one(t, parse(t, metrics[2].data), 7).data), 1).data)
	if got := math.Float64frombits(one(t, fdp, 4).u); got != 0.5 {
		t.Fatalf("as_double %v", got)
	}
}

func TestMeterSeriesCap(t *testing.T) {
	m := NewMeter(2)
	for _, k := range []string{"a", "b", "c", "d"} {
		m.AddInt("n", "", "1", 1, []KV{String("k", k)})
	}
	ms := m.Collect(time.Now())
	if len(ms[0].Sum) != 3 {
		t.Fatalf("want 2 series + overflow, got %d", len(ms[0].Sum))
	}
	if o := ms[0].Sum[2]; o.Attrs[0].Key != "otel.metric.overflow" || o.IntVal != 2 {
		t.Fatalf("overflow series %+v", o)
	}
}

func TestParseTraceparent(t *testing.T) {
	const good = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	sc, ok := ParseTraceparent(good, "rojo=00f067aa0ba902b7,congo=t61rcWkgMzE")
	if !ok || !sc.Sampled() || sc.TraceState != "rojo=00f067aa0ba902b7,congo=t61rcWkgMzE" || sc.Traceparent() != good {
		t.Fatalf("good header: %+v %v", sc, ok)
	}
	bad := []string{
		"", "00", good[:54], good + "-extra", // version 00 must be exactly 55 chars
		"ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		"00-00000000000000000000000000000000-00f067aa0ba902b7-01",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
		"00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
		"00-4bf92f3577b34da6a3ce929d0e0e473g-00f067aa0ba902b7-01",
		"00_4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		"01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01x",
	}
	for _, b := range bad {
		if sc, ok := ParseTraceparent(b, "a=b"); ok || sc.TraceState != "" || sc.Valid() {
			t.Errorf("%q must be rejected together with its tracestate", b)
		}
	}
	// A higher version is read by its 00-compatible prefix; unknown flag bits are dropped.
	sc, ok = ParseTraceparent("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-ff-what-ever", "")
	if !ok || sc.Flags != 1 || sc.Traceparent() != good {
		t.Fatalf("future version: %+v %v", sc, ok)
	}
	// tracestate: invalid → dropped, traceparent kept; oversized → truncated at member boundaries.
	if sc, ok := ParseTraceparent(good, "bad\x01state"); !ok || sc.TraceState != "" {
		t.Fatal("invalid tracestate must not invalidate traceparent")
	}
	var many []string
	for i := 0; i < 40; i++ {
		many = append(many, "k"+strings.Repeat("x", 20)+"=v")
	}
	sc, _ = ParseTraceparent(good, strings.Join(many, ","))
	if n := len(strings.Split(sc.TraceState, ",")); n > 32 || len(sc.TraceState) > 512 || n == 0 {
		t.Fatalf("tracestate not bounded: %d members, %d chars", n, len(sc.TraceState))
	}
}

func TestRatioSampled(t *testing.T) {
	n := 0
	for i := 0; i < 20000; i++ {
		if RatioSampled(NewTraceID(), 0.25) {
			n++
		}
	}
	if n < 4500 || n > 5500 {
		t.Fatalf("ratio 0.25 sampled %d of 20000", n)
	}
	id := NewTraceID()
	if !RatioSampled(id, 1) || RatioSampled(id, 0) || RatioSampled(id, math.NaN()) {
		t.Fatal("edge ratios")
	}
	if RatioSampled(id, 0.3) != RatioSampled(id, 0.3) {
		t.Fatal("must be deterministic")
	}
}

type capture struct {
	mu     sync.Mutex
	bodies [][]byte
	hdrs   []http.Header
}

func (c *capture) handler(status func(n int) (int, http.Header)) http.HandlerFunc {
	n := 0
	return func(w http.ResponseWriter, r *http.Request) {
		var rd io.Reader = r.Body
		if r.Header.Get("Content-Encoding") == "gzip" {
			zr, err := gzip.NewReader(r.Body)
			if err != nil {
				w.WriteHeader(400)
				return
			}
			rd = zr
		}
		b, _ := io.ReadAll(rd)
		c.mu.Lock()
		n++
		k := n
		c.bodies = append(c.bodies, b)
		c.hdrs = append(c.hdrs, r.Header.Clone())
		c.mu.Unlock()
		code, h := 200, http.Header(nil)
		if status != nil {
			code, h = status(k)
		}
		for key, v := range h {
			w.Header()[key] = v
		}
		w.WriteHeader(code)
	}
}

func (c *capture) count() int { c.mu.Lock(); defer c.mu.Unlock(); return len(c.bodies) }

func testSpan(name string) Span {
	return Span{TraceID: NewTraceID(), SpanID: NewSpanID(), Name: name, Kind: KindServer, Start: time.Now(), End: time.Now()}
}

func TestExporterBatchesGzipHeadersAndShutdownFlush(t *testing.T) {
	var c capture
	srv := httptest.NewServer(c.handler(nil))
	defer srv.Close()
	e, err := New(Config{Endpoint: srv.URL + "/", Traces: true, Logs: true, Headers: map[string]string{"Authorization": "Bearer tok"},
		BatchSize: 10, FlushInterval: time.Hour, Resource: testRes, Scope: testScope})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 25; i++ {
		e.EnqueueSpan(testSpan("s"))
	}
	e.EnqueueLog(LogRecord{Time: time.Now(), Body: "x"})
	if err := e.Shutdown(context.Background()); err != nil { // flushes the partial batch and the log record
		t.Fatal(err)
	}
	st := e.Stats()
	if st.SpansExported != 25 || st.LogsExported != 1 || st.SpansDropped != 0 {
		t.Fatalf("stats %+v", st)
	}
	spans, logs := 0, 0
	for i, h := range c.hdrs {
		if h.Get("Content-Type") != "application/x-protobuf" || h.Get("Content-Encoding") != "gzip" || h.Get("Authorization") != "Bearer tok" {
			t.Fatalf("headers %v", h)
		}
		rs := parse(t, one(t, parse(t, c.bodies[i]), 1).data)
		n := len(all(parse(t, one(t, rs, 2).data), 2))
		if n > 10 {
			t.Fatalf("batch of %d exceeds batch size", n)
		}
		if has(parse(t, all(parse(t, one(t, rs, 2).data), 2)[0].data), 5) && string(one(t, parse(t, all(parse(t, one(t, rs, 2).data), 2)[0].data), 5).data) == "s" {
			spans += n
		} else {
			logs += n
		}
	}
	if spans != 25 || logs != 1 {
		t.Fatalf("received %d spans, %d logs", spans, logs)
	}
	e.EnqueueSpan(testSpan("late")) // after shutdown: ignored, no panic
}

func TestExporterRetryAfterAndNonRetryable(t *testing.T) {
	var c capture
	srv := httptest.NewServer(c.handler(func(n int) (int, http.Header) {
		switch n {
		case 1:
			return 503, http.Header{"Retry-After": {"1"}}
		case 2:
			return 429, nil
		}
		return 200, nil
	}))
	defer srv.Close()
	e, _ := New(Config{Endpoint: srv.URL, Traces: true, BatchSize: 1, Compression: "none", Resource: testRes})
	start := time.Now()
	e.EnqueueSpan(testSpan("a"))
	deadline := time.Now().Add(10 * time.Second)
	for e.Stats().SpansExported == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if el := time.Since(start); el < time.Second {
		t.Fatalf("Retry-After: 1 not honoured (delivered after %v)", el)
	}
	if st := e.Stats(); st.SpansExported != 1 || st.Retries != 2 || c.count() != 3 {
		t.Fatalf("stats %+v, requests %d", st, c.count())
	}
	if c.hdrs[0].Get("Content-Encoding") != "" {
		t.Fatal("compression none must not set Content-Encoding")
	}
	_ = e.Shutdown(context.Background())

	// 400 is not retryable: one request, batch dropped.
	var c2 capture
	srv2 := httptest.NewServer(c2.handler(func(int) (int, http.Header) { return 400, nil }))
	defer srv2.Close()
	e2, _ := New(Config{Endpoint: srv2.URL, Traces: true, BatchSize: 1, Resource: testRes})
	e2.EnqueueSpan(testSpan("a"))
	_ = e2.Shutdown(context.Background())
	if st := e2.Stats(); st.SpansDropped != 1 || st.Retries != 0 || c2.count() != 1 {
		t.Fatalf("stats %+v, requests %d", st, c2.count())
	}
}

func TestExporterBoundedQueueNeverBlocks(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
	}))
	defer srv.Close()
	defer once.Do(func() { close(release) })
	e, _ := New(Config{Endpoint: srv.URL, Traces: true, QueueSize: 16, BatchSize: 4, FlushInterval: time.Millisecond, Resource: testRes})
	start := time.Now()
	for i := 0; i < 10000; i++ {
		e.EnqueueSpan(testSpan("x"))
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("enqueue blocked: %v", el)
	}
	if d := e.Stats().SpansDropped; d < 9000 {
		t.Fatalf("expected most spans dropped with a stuck receiver, dropped=%d", d)
	}
	// Shutdown with a deadline returns even though the receiver hangs.
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	err := e.Shutdown(ctx)
	if err == nil || time.Since(t0) > 3*time.Second {
		t.Fatalf("shutdown: err=%v after %v", err, time.Since(t0))
	}
	once.Do(func() { close(release) })
}

func TestExporterRetryGivesUpAndPartialSuccess(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(503)
	}))
	defer srv.Close()
	e, _ := New(Config{Endpoint: srv.URL, Traces: true, BatchSize: 1, MaxRetryElapsed: 700 * time.Millisecond, Resource: testRes})
	e.EnqueueSpan(testSpan("a"))
	deadline := time.Now().Add(5 * time.Second)
	for e.Stats().SpansDropped == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if st := e.Stats(); st.SpansDropped != 1 || hits.Load() < 2 {
		t.Fatalf("stats %+v hits %d", st, hits.Load())
	}
	_ = e.Shutdown(context.Background())

	// partial_success{rejected_spans=3,error_message="bad"} → counted, not retried.
	var pe enc
	pe.msg(1, func() { pe.int64v(1, 3); pe.str(2, "bad") })
	if ps, ok := DecodePartialSuccess(pe.b); !ok || ps.Rejected != 3 || ps.Message != "bad" {
		t.Fatalf("partial success decode: %+v %v", ps, ok)
	}
	if _, ok := DecodePartialSuccess(nil); ok {
		t.Fatal("empty body is full success")
	}
	var n atomic.Int64
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.Write(pe.b)
	}))
	defer srv2.Close()
	e2, _ := New(Config{Endpoint: srv2.URL, Traces: true, BatchSize: 5, Resource: testRes})
	for i := 0; i < 5; i++ {
		e2.EnqueueSpan(testSpan("a"))
	}
	_ = e2.Shutdown(context.Background())
	if st := e2.Stats(); st.Rejected != 3 || n.Load() != 1 {
		t.Fatalf("stats %+v requests %d", st, n.Load())
	}
}

func TestConfigValidation(t *testing.T) {
	for _, c := range []Config{
		{Traces: true},
		{Traces: true, Endpoint: "ftp://x"},
		{Traces: true, Endpoint: "http://x", Compression: "zstd"},
		{Traces: true, Endpoint: "http://x", Headers: map[string]string{"bad name": "v"}},
		{Traces: true, Endpoint: "http://x", Headers: map[string]string{"a": "v\r\nInjected: 1"}},
	} {
		if e, err := New(c); err == nil {
			_ = e.Shutdown(context.Background())
			t.Errorf("config %+v must be rejected", c)
		}
	}
	if d := parseRetryAfter("120", time.Now()); d != maxRetryAfter {
		t.Fatalf("retry-after cap: %v", d)
	}
	now := time.Now()
	if d := parseRetryAfter(now.Add(5*time.Second).UTC().Format(http.TimeFormat), now); d < 3*time.Second || d > 6*time.Second {
		t.Fatalf("retry-after date: %v", d)
	}
}
