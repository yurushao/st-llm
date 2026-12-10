package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"stllm/internal/otel"
	"stllm/internal/otel/oteltest"
)

// headerTap fronts the mock upstream and records the trace headers the gateway sent.
type headerTap struct {
	mu   sync.Mutex
	seen []http.Header
	next http.Handler
}

func (h *headerTap) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	h.seen = append(h.seen, r.Header.Clone())
	h.mu.Unlock()
	h.next.ServeHTTP(w, r)
}

func (h *headerTap) all() []http.Header {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]http.Header(nil), h.seen...)
}

func spansOfTrace(c *oteltest.Collector, traceID string, n int) []oteltest.Span {
	deadline := time.Now().Add(5 * time.Second)
	for {
		var out []oteltest.Span
		for _, s := range c.Spans() {
			if s.TraceID == traceID {
				out = append(out, s)
			}
		}
		if len(out) >= n || time.Now().After(deadline) {
			return out
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestOTelTracesEndToEnd(t *testing.T) {
	col := oteltest.NewCollector()
	defer col.Close()
	tap := &headerTap{}
	tapSrv := httptest.NewServer(tap)
	defer tapSrv.Close()
	extra := fmt.Sprintf(`  - model_name: traced
    params: { model: custom/mock-chat, api_base: %[1]s/v1, api_key: good-key }
    model_info: { input_cost_per_mtok: 1000, output_cost_per_mtok: 2000 }
cache: { enabled: true }
guardrails:
  - { name: pii, type: pii, action: mask }
otel:
  enabled: true
  endpoint: %[2]s
  headers: { Authorization: "Bearer collector-token" }
  flush_interval: 20ms
  resource_attributes: { deployment.environment.name: test }
`, tapSrv.URL, col.URL)
	h := newHarness(t, extra)
	tap.next = h.mock.Handler()
	key, _ := h.genKey(map[string]any{"key_alias": "otel-key"})

	// 1. A request that carries a traceparent joins the caller's trace; the upstream call carries ours.
	const callerTrace, callerSpan = "4bf92f3577b34da6a3ce929d0e0e4736", "00f067aa0ba902b7"
	r := h.do("POST", "/v1/chat/completions", key, chatBody("traced", "我的手机号是 13812345678", "temperature", 0.3, "max_tokens", 64),
		"traceparent", "00-"+callerTrace+"-"+callerSpan+"-01", "tracestate", "vendor=abc")
	if r.Status != 200 {
		t.Fatalf("chat: %d %s", r.Status, r.Body)
	}
	if got := r.Header.Get("X-Stllm-Trace-Id"); got != callerTrace {
		t.Fatalf("X-Stllm-Trace-Id = %q", got)
	}
	spans := spansOfTrace(col, callerTrace, 4)
	if len(spans) != 4 {
		t.Fatalf("want root + guardrail + cache lookup + attempt, got %d: %+v", len(spans), spans)
	}
	var root, attempt, guard, cache oteltest.Span
	for _, s := range spans {
		switch {
		case s.ParentSpanID == callerSpan:
			root = s
		case s.Kind == otel.KindClient:
			attempt = s
		case s.Name == "guardrail input":
			guard = s
		case s.Name == "cache lookup":
			cache = s
		}
	}
	if root.Name != "chat traced" || root.Kind != otel.KindServer || root.TraceState != "vendor=abc" || root.Flags&0x200 == 0 {
		t.Fatalf("root span: %+v", root)
	}
	for k, v := range map[string]any{
		"gen_ai.operation.name": "chat", "gen_ai.request.model": "traced", "gen_ai.response.model": "mock-chat",
		"gen_ai.provider.name": "custom", "gen_ai.request.temperature": 0.3, "gen_ai.request.max_tokens": int64(64),
		"http.response.status_code": int64(200), "stllm.key_alias": "otel-key", "stllm.status": "success", "stllm.attempts": int64(1),
	} {
		if root.Attrs[k] != v {
			t.Errorf("root attr %s = %#v, want %#v", k, root.Attrs[k], v)
		}
	}
	if in, _ := root.Attrs["gen_ai.usage.input_tokens"].(int64); in <= 0 {
		t.Errorf("gen_ai.usage.input_tokens = %v", root.Attrs["gen_ai.usage.input_tokens"])
	}
	if id, _ := root.Attrs["gen_ai.response.id"].(string); !strings.HasPrefix(id, "chatcmpl-") {
		t.Errorf("gen_ai.response.id = %v", root.Attrs["gen_ai.response.id"])
	}
	if root.Attrs["stllm.request_id"] != r.Header.Get("X-Request-Id") {
		t.Errorf("stllm.request_id = %v, response header %q", root.Attrs["stllm.request_id"], r.Header.Get("X-Request-Id"))
	}
	if root.Resource["service.name"] != "stllm" || root.Resource["deployment.environment.name"] != "test" || root.Resource["service.instance.id"] == nil {
		t.Errorf("resource: %v", root.Resource)
	}
	for _, c := range []oteltest.Span{attempt, guard, cache} {
		if c.ParentSpanID != root.SpanID || c.Start.Before(root.Start) || c.End.After(root.End.Add(time.Millisecond)) {
			t.Errorf("child %q must be inside the root: %+v", c.Name, c)
		}
	}
	if attempt.Name != "chat mock-chat" || attempt.Attrs["gen_ai.request.model"] != "mock-chat" || attempt.Attrs["server.address"] != "127.0.0.1" ||
		attempt.Attrs["server.port"] == nil || attempt.StatusCode != otel.StatusUnset {
		t.Errorf("attempt span: %+v", attempt)
	}
	if guard.Attrs["stllm.guardrail.masked"] != int64(1) || guard.Attrs["stllm.guardrail.blocked"] != false {
		t.Errorf("guardrail span: %+v", guard.Attrs)
	}
	if cache.Attrs["stllm.cache.hit"] != false || cache.Attrs["stllm.cache.type"] != "exact" {
		t.Errorf("cache span: %+v", cache.Attrs)
	}
	// Content capture is off: the prompt (even masked) is nowhere in the exported spans.
	for _, s := range spans {
		for k, v := range s.Attrs {
			if sv, ok := v.(string); ok && (strings.Contains(sv, "手机号") || strings.Contains(sv, "138")) {
				t.Errorf("prompt content exported in %s.%s", s.Name, k)
			}
		}
	}
	// The upstream received the attempt's context: same trace, parent = the attempt span, sampled, tracestate kept.
	up := tap.all()
	if len(up) != 1 {
		t.Fatalf("upstream calls: %d", len(up))
	}
	if got, want := up[0].Get("Traceparent"), "00-"+callerTrace+"-"+attempt.SpanID+"-01"; got != want {
		t.Fatalf("upstream traceparent = %q, want %q", got, want)
	}
	if up[0].Get("Tracestate") != "vendor=abc" {
		t.Fatalf("upstream tracestate = %q", up[0].Get("Tracestate"))
	}
	if hs := col.Headers(); len(hs) == 0 || hs[0].Get("Authorization") != "Bearer collector-token" || hs[0].Get("Content-Encoding") != "gzip" {
		t.Fatalf("collector request headers: %v", hs)
	}

	// 2. The same request again is a cache hit: root + guardrail + cache lookup(hit), no attempt span.
	r = h.do("POST", "/v1/chat/completions", key, chatBody("traced", "我的手机号是 13812345678", "temperature", 0.3, "max_tokens", 64))
	tid := r.Header.Get("X-Stllm-Trace-Id")
	if len(tid) != 32 || tid == callerTrace || r.Header.Get("X-Stllm-Cache") != "HIT" {
		t.Fatalf("second request: trace %q cache %q", tid, r.Header.Get("X-Stllm-Cache"))
	}
	spans = spansOfTrace(col, tid, 3)
	if len(spans) != 3 {
		t.Fatalf("cache hit trace: %d spans", len(spans))
	}
	for _, s := range spans {
		if s.Kind == otel.KindClient {
			t.Fatal("a cache hit must not have an upstream attempt span")
		}
		if s.ParentSpanID == "" && (s.Attrs["stllm.cache_hit"] != true || s.Flags&0x200 != 0) {
			t.Fatalf("root of a cache hit: %+v", s)
		}
		if s.Name == "cache lookup" && s.Attrs["stllm.cache.hit"] != true {
			t.Fatalf("cache span: %+v", s.Attrs)
		}
	}

	// 3. Retries and a fallback: always-fail (503 x3) → chat-ok. One span per attempt, errors marked.
	r = h.do("POST", "/v1/chat/completions", key, chatBody("always-fail", "回退"))
	if r.Status != 200 {
		t.Fatalf("fallback request: %d %s", r.Status, r.Body)
	}
	spans = spansOfTrace(col, r.Header.Get("X-Stllm-Trace-Id"), 7)
	var failed, okAttempts int
	var rootF oteltest.Span
	for _, s := range spans {
		switch {
		case s.ParentSpanID == "":
			rootF = s
		case s.Kind == otel.KindClient && s.StatusCode == otel.StatusError:
			failed++
			if s.Attrs["error.type"] == nil || s.Attrs["http.response.status_code"] != int64(503) || s.Attrs["stllm.model_group"] != "always-fail" {
				t.Errorf("failed attempt span: %+v", s.Attrs)
			}
		case s.Kind == otel.KindClient:
			okAttempts++
			if s.Attrs["stllm.model_group"] != "chat-ok" || s.Attrs["stllm.attempt"] != int64(4) {
				t.Errorf("successful attempt span: %+v", s.Attrs)
			}
		}
	}
	if failed != 3 || okAttempts != 1 || rootF.Attrs["stllm.fallback_from"] != "always-fail" || rootF.Attrs["stllm.attempts"] != int64(4) {
		t.Fatalf("fallback trace: %d failed, %d ok, root %+v", failed, okAttempts, rootF.Attrs)
	}

	// 4. A failed request: 5xx → root status ERROR, error.type set. An invalid traceparent starts a new trace.
	r = h.do("POST", "/v1/chat/completions", key, chatBody("bad-request", "x"), "traceparent", "00-00000000000000000000000000000000-00f067aa0ba902b7-01")
	tid = r.Header.Get("X-Stllm-Trace-Id")
	if r.Status < 400 || len(tid) != 32 || tid == strings.Repeat("0", 32) {
		t.Fatalf("failing request: %d trace %q", r.Status, tid)
	}
	spans = spansOfTrace(col, tid, 2)
	for _, s := range spans {
		if s.ParentSpanID == "" && (s.Attrs["error.type"] == nil || s.Attrs["http.response.status_code"] != int64(r.Status)) {
			t.Fatalf("failed root: %+v", s.Attrs)
		}
	}
	if len(spans) < 2 {
		t.Fatalf("failed trace has %d spans", len(spans))
	}

	// 5. Streaming: the trace carries the stream flag and time to first chunk.
	r = h.do("POST", "/v1/chat/completions", key, chatBody("traced", "流式", "stream", true))
	spans = spansOfTrace(col, r.Header.Get("X-Stllm-Trace-Id"), 4)
	found := false
	for _, s := range spans {
		if s.ParentSpanID == "" {
			found = s.Attrs["gen_ai.request.stream"] == true
			// time_to_first_chunk comes from the log row's millisecond TTFT: absent when the mock answered
			// in under a millisecond, a positive number of seconds otherwise.
			if v, present := s.Attrs["gen_ai.response.time_to_first_chunk"]; present {
				if f, ok := v.(float64); !ok || f <= 0 || f > 5 {
					t.Errorf("time_to_first_chunk = %#v", v)
				}
			}
		}
	}
	if !found {
		t.Fatalf("stream root span missing or without gen_ai.request.stream: %+v", spans)
	}
}

func TestOTelSamplingAndCapture(t *testing.T) {
	col := oteltest.NewCollector()
	defer col.Close()
	tap := &headerTap{}
	tapSrv := httptest.NewServer(tap)
	defer tapSrv.Close()
	extra := fmt.Sprintf(`  - model_name: traced
    params: { model: custom/mock-chat, api_base: %[1]s/v1, api_key: good-key }
guardrails:
  - { name: pii, type: pii, action: mask }
otel:
  enabled: true
  endpoint: %[2]s
  flush_interval: 20ms
  sample_ratio: 0
  capture_content: true
`, tapSrv.URL, col.URL)
	h := newHarness(t, extra)
	tap.next = h.mock.Handler()
	key, _ := h.genKey(nil)

	// ratio 0, no parent: not exported, and the upstream is told "not sampled".
	r := h.do("POST", "/v1/chat/completions", key, chatBody("traced", "unsampled"))
	unsampled := r.Header.Get("X-Stllm-Trace-Id")
	if tp := tap.all()[0].Get("Traceparent"); !strings.HasPrefix(tp, "00-"+unsampled+"-") || !strings.HasSuffix(tp, "-00") {
		t.Fatalf("upstream traceparent of an unsampled request: %q", tp)
	}
	// parent says sampled → exported (parent-based), with content captured after masking.
	const trace = "aaaabbbbccccddddeeeeffff00001111"
	h.do("POST", "/v1/chat/completions", key, chatBody("traced", "我的手机号是 13812345678"), "traceparent", "00-"+trace+"-00f067aa0ba902b7-01")
	spans := spansOfTrace(col, trace, 3)
	var root oteltest.Span
	for _, s := range spans {
		if s.ParentSpanID == "00f067aa0ba902b7" {
			root = s
		}
	}
	in, _ := root.Attrs["gen_ai.input.messages"].(string)
	out, _ := root.Attrs["gen_ai.output.messages"].(string)
	if !strings.Contains(in, "138****5678") || strings.Contains(in, "13812345678") || !strings.Contains(in, `"role":"user"`) {
		t.Fatalf("captured input must be the masked prompt: %q", in)
	}
	if !strings.Contains(out, "echo:") || strings.Contains(out, "13812345678") {
		t.Fatalf("captured output: %q", out)
	}
	// parent says not sampled → not exported; an error is exported regardless of sampling.
	const quiet = "1111222233334444555566667777888f"
	h.do("POST", "/v1/chat/completions", key, chatBody("traced", "quiet"), "traceparent", "00-"+quiet+"-00f067aa0ba902b7-00")
	rf := h.do("POST", "/v1/chat/completions", key, chatBody("always-fail", "x", "fallbacks", []string{}), "x-stllm-nothing", "1")
	_ = rf
	rb := h.do("POST", "/v1/chat/completions", key, chatBody("bad-request", "boom"))
	if got := spansOfTrace(col, rb.Header.Get("X-Stllm-Trace-Id"), 1); len(got) == 0 {
		t.Fatal("a failed request must be exported even with sample_ratio 0")
	}
	time.Sleep(150 * time.Millisecond)
	for _, s := range col.Spans() {
		if s.TraceID == unsampled || s.TraceID == quiet {
			t.Fatalf("unsampled trace exported: %+v", s)
		}
	}
}

func TestOTelOffAddsNothing(t *testing.T) {
	h := newHarness(t, "")
	key, _ := h.genKey(nil)
	r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "hi"), "traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	if r.Status != 200 || r.Header.Get("X-Stllm-Trace-Id") != "" || h.app.otel != nil {
		t.Fatalf("otel must be fully off by default: %d %q", r.Status, r.Header.Get("X-Stllm-Trace-Id"))
	}
}

func TestOTelCollectorDownDoesNotAffectRequests(t *testing.T) {
	extra := `
otel:
  enabled: true
  endpoint: http://127.0.0.1:1
  flush_interval: 10ms
  timeout: 200ms
  max_retry_elapsed: 300ms
  metrics: true
  logs: true
`
	h := newHarness(t, extra)
	key, _ := h.genKey(nil)
	t0 := time.Now()
	for i := 0; i < 50; i++ {
		if r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "hi")); r.Status != 200 {
			t.Fatalf("request %d: %d", i, r.Status)
		}
	}
	if el := time.Since(t0); el > 5*time.Second {
		t.Fatalf("requests slowed down by a dead collector: %v", el)
	}
	eventually(t, "export failures counted", func() bool { return h.app.otelSink.Stats().Failures > 0 })
}
