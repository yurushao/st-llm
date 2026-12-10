package observe

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"stllm/internal/config"
	"stllm/internal/core"
	"stllm/internal/otel"
	"stllm/internal/otel/oteltest"
)

func hex16(s string) (o [16]byte) { hex.Decode(o[:], []byte(s)); return }
func hex8(s string) (o [8]byte)   { hex.Decode(o[:], []byte(s)); return }

func otelSinkFor(t *testing.T, c *oteltest.Collector, mod func(*OTelOptions)) *OTelSink {
	t.Helper()
	o := OTelOptions{
		Exporter: otel.Config{Endpoint: c.URL, Traces: true, FlushInterval: 20 * time.Millisecond,
			Resource: otel.Resource{Attrs: []otel.KV{otel.String("service.name", "stllm")}}, Scope: otel.Scope{Name: "stllm"}},
		AlwaysSampleErrors: true, SampleRatio: 1,
	}
	if mod != nil {
		mod(&o)
	}
	s, err := NewOTelSink(o)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func tracedLog() core.SpendLog {
	start := time.Unix(1765000000, 0)
	return core.SpendLog{
		RequestID: "req-1", ResponseID: "chatcmpl-9", StartTime: start, EndTime: start.Add(900 * time.Millisecond),
		KeyAlias: "team-a-key", TeamID: "team-a", UserID: "u1", EndUser: "cust-7", Endpoint: core.EndpointChat,
		ModelGroup: "gpt-4o", DeploymentID: "dep1", Provider: "azure", UpstreamModel: "gpt-4o-2024-08-06",
		PromptTokens: 120, CompletionTokens: 30, CacheReadTokens: 20, TotalTokens: 150, Cost: 0.0123,
		Status: "success", HTTPStatus: 200, LatencyMs: 900, TTFTMs: 150, Stream: true, Attempts: 2,
		FallbackFrom: "gpt-4o-primary", ClientIP: "10.0.0.9", UserAgent: "openai-python", Tags: []string{"prod"},
		SessionID: "sess-1", RequestBody: `{"messages":[{"role":"user","content":"STORED 138****5678"}]}`, ResponseBody: "stored answer",
		Trace: &core.TraceInfo{
			TraceID: hex16("4bf92f3577b34da6a3ce929d0e0e4736"), SpanID: hex8("aaaaaaaaaaaaaaaa"),
			ParentSpanID: hex8("00f067aa0ba902b7"), TraceState: "vendor=1", Sampled: true,
			Attrs: []core.TraceAttr{core.TraceFloat("gen_ai.request.temperature", 0.2), core.TraceInt("gen_ai.request.max_tokens", 256)},
			Spans: []core.TraceSpan{
				{Name: "guardrail input", Kind: core.TraceKindInternal, SpanID: hex8("0000000000000001"), Start: start, End: start.Add(time.Millisecond),
					Attrs: []core.TraceAttr{core.TraceInt("stllm.guardrail.masked", 1)}},
				{Name: "chat gpt-4o-eu", Kind: core.TraceKindClient, SpanID: hex8("0000000000000002"), Start: start.Add(2 * time.Millisecond), End: start.Add(300 * time.Millisecond),
					Attrs: []core.TraceAttr{core.TraceStr("server.address", "eu.example.com"), core.TraceInt("server.port", 443)}, Error: "upstream_timeout"},
				{Name: "chat gpt-4o-2024-08-06", Kind: core.TraceKindClient, SpanID: hex8("0000000000000003"), Start: start.Add(310 * time.Millisecond), End: start.Add(450 * time.Millisecond)},
			},
			Input:  `{"model":"gpt-4o","messages":[{"role":"system","content":"be brief"},{"role":"user","content":[{"type":"text","text":"我的手机号是 138****5678"},{"type":"image_url","image_url":{"url":"data:..."}}]}]}`,
			Output: "好的",
		},
	}
}

func TestOTelSinkSpansStructureAndSemconv(t *testing.T) {
	c := oteltest.NewCollector()
	defer c.Close()
	s := otelSinkFor(t, c, nil)
	l := tracedLog()
	if err := s.Write(context.Background(), []core.SpendLog{l}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	spans := c.Spans()
	if len(spans) != 4 {
		t.Fatalf("want root + 3 children, got %d", len(spans))
	}
	byName := map[string]oteltest.Span{}
	for _, sp := range spans {
		byName[sp.Name] = sp
		if sp.TraceID != "4bf92f3577b34da6a3ce929d0e0e4736" {
			t.Fatalf("span %q has trace id %s", sp.Name, sp.TraceID)
		}
		if sp.Resource["service.name"] != "stllm" || sp.Scope != "stllm" {
			t.Fatalf("resource/scope: %v %q", sp.Resource, sp.Scope)
		}
	}
	root := byName["chat gpt-4o"]
	if root.SpanID != "aaaaaaaaaaaaaaaa" || root.ParentSpanID != "00f067aa0ba902b7" || root.Kind != otel.KindServer ||
		root.TraceState != "vendor=1" || root.Flags&0x200 == 0 {
		t.Fatalf("root: %+v", root)
	}
	if !root.Start.Equal(l.StartTime) || !root.End.Equal(l.EndTime) || root.StatusCode != otel.StatusUnset {
		t.Fatalf("root times/status: %+v", root)
	}
	want := map[string]any{
		"gen_ai.operation.name": "chat", "gen_ai.provider.name": "azure.ai.openai", "gen_ai.request.model": "gpt-4o",
		"gen_ai.response.model": "gpt-4o-2024-08-06", "gen_ai.response.id": "chatcmpl-9",
		"gen_ai.usage.input_tokens": int64(120), "gen_ai.usage.output_tokens": int64(30),
		"gen_ai.usage.cache_read.input_tokens": int64(20), "gen_ai.request.stream": true,
		"gen_ai.response.time_to_first_chunk": 0.15, "gen_ai.conversation.id": "sess-1",
		"gen_ai.request.temperature": 0.2, "gen_ai.request.max_tokens": int64(256),
		"http.response.status_code": int64(200), "stllm.request_id": "req-1", "stllm.key_alias": "team-a-key",
		"stllm.team_id": "team-a", "stllm.cost": 0.0123, "stllm.attempts": int64(2), "stllm.fallback_from": "gpt-4o-primary",
	}
	for k, v := range want {
		if got := root.Attrs[k]; got != v {
			t.Errorf("root attr %s = %#v, want %#v", k, got, v)
		}
	}
	if _, has := root.Attrs["error.type"]; has {
		t.Error("error.type must be absent on success")
	}
	// Content capture is off by default: nothing prompt-like may leave the gateway.
	for k, v := range root.Attrs {
		if strings.Contains(k, "messages") || strings.Contains(k, "input") && k != "gen_ai.usage.input_tokens" && k != "gen_ai.usage.cache_read.input_tokens" {
			t.Errorf("content attribute %s exported with capture off", k)
		}
		if sv, ok := v.(string); ok && (strings.Contains(sv, "138") || strings.Contains(sv, "好的") || strings.Contains(sv, "STORED")) {
			t.Errorf("content leaked through %s", k)
		}
	}
	fail := byName["chat gpt-4o-eu"]
	if fail.ParentSpanID != root.SpanID || fail.Kind != otel.KindClient || fail.StatusCode != otel.StatusError ||
		fail.Attrs["error.type"] != "upstream_timeout" || fail.Attrs["server.address"] != "eu.example.com" || fail.Attrs["server.port"] != int64(443) {
		t.Fatalf("failed attempt span: %+v", fail)
	}
	ok := byName["chat gpt-4o-2024-08-06"]
	if ok.ParentSpanID != root.SpanID || ok.StatusCode != otel.StatusUnset || ok.SpanID != "0000000000000003" {
		t.Fatalf("successful attempt span: %+v", ok)
	}
	g := byName["guardrail input"]
	if g.ParentSpanID != root.SpanID || g.Kind != otel.KindInternal || g.Attrs["stllm.guardrail.masked"] != int64(1) {
		t.Fatalf("guardrail span: %+v", g)
	}
}

func TestOTelSinkContentCaptureUsesMaskedContent(t *testing.T) {
	c := oteltest.NewCollector()
	defer c.Close()
	s := otelSinkFor(t, c, func(o *OTelOptions) { o.CaptureContent = true })
	_ = s.Write(context.Background(), []core.SpendLog{tracedLog()})
	_ = s.Close()
	var root oteltest.Span
	for _, sp := range c.Spans() {
		if sp.Name == "chat gpt-4o" {
			root = sp
		}
	}
	var in []struct {
		Role  string           `json:"role"`
		Parts []map[string]any `json:"parts"`
	}
	raw, _ := root.Attrs["gen_ai.input.messages"].(string)
	if err := json.Unmarshal([]byte(raw), &in); err != nil || len(in) != 2 {
		t.Fatalf("gen_ai.input.messages = %q (%v)", raw, err)
	}
	if in[0].Role != "system" || in[0].Parts[0]["type"] != "text" || in[0].Parts[0]["content"] != "be brief" {
		t.Fatalf("system message: %+v", in[0])
	}
	if in[1].Role != "user" || in[1].Parts[0]["content"] != "我的手机号是 138****5678" || in[1].Parts[1]["type"] != "image_url" || len(in[1].Parts[1]) != 1 {
		t.Fatalf("user message (image payload must be dropped): %+v", in[1])
	}
	if out, _ := root.Attrs["gen_ai.output.messages"].(string); out != `[{"parts":[{"content":"好的","type":"text"}],"role":"assistant"}]` {
		t.Fatalf("gen_ai.output.messages = %q", out)
	}
}

func TestOTelSinkSamplingErrorsAndFallbackIDs(t *testing.T) {
	c := oteltest.NewCollector()
	defer c.Close()
	s := otelSinkFor(t, c, func(o *OTelOptions) { o.SampleRatio = 0 })
	unsampled := tracedLog()
	unsampled.Trace = &core.TraceInfo{TraceID: hex16("11111111111111111111111111111111"), SpanID: hex8("1111111111111111")}
	failed := tracedLog()
	failed.RequestID = "req-fail"
	failed.Trace = &core.TraceInfo{TraceID: hex16("22222222222222222222222222222222"), SpanID: hex8("2222222222222222")}
	failed.Status, failed.HTTPStatus, failed.ErrorCode, failed.ErrorMessage = "failure", 502, "upstream_error", "boom"
	blocked := tracedLog()
	blocked.RequestID, blocked.Trace = "req-blocked", nil // e.g. a row replayed from the disk spool
	blocked.Status, blocked.HTTPStatus, blocked.ErrorCode = "blocked", 400, "content_policy_violation"
	plain := tracedLog()
	plain.RequestID, plain.Trace = "req-plain", nil
	mcp := core.SpendLog{RequestID: "mcp-1", Endpoint: "mcp_tool_call", ModelGroup: "mcp/github-create_issue", Provider: "mcp",
		Status: "failure", HTTPStatus: 502, ErrorCode: "mcp_upstream_error", StartTime: time.Unix(1765000000, 0), EndTime: time.Unix(1765000001, 0)}
	_ = s.Write(context.Background(), []core.SpendLog{unsampled, failed, blocked, plain, mcp})
	_ = s.Close()
	got := map[string]oteltest.Span{}
	for _, sp := range c.Spans() {
		got[sp.Attrs["stllm.request_id"].(string)] = sp
	}
	if len(got) != 3 {
		t.Fatalf("want the failed, blocked and mcp rows only (ratio 0 + always-sample-errors), got %d: %v", len(got), got)
	}
	f := got["req-fail"]
	if f.TraceID != "22222222222222222222222222222222" || f.StatusCode != otel.StatusError || f.StatusMessage != "boom" ||
		f.Attrs["error.type"] != "upstream_error" || f.ParentSpanID != "" {
		t.Fatalf("failed root: %+v", f)
	}
	b := got["req-blocked"]
	if b.StatusCode != otel.StatusUnset || b.Attrs["error.type"] != "content_policy_violation" || len(b.TraceID) != 32 || b.TraceID == strings.Repeat("0", 32) {
		t.Fatalf("blocked root (4xx leaves status unset): %+v", b)
	}
	m := got["mcp-1"]
	if m.Name != "execute_tool github-create_issue" || m.Kind != otel.KindInternal || m.Attrs["gen_ai.operation.name"] != "execute_tool" ||
		m.Attrs["gen_ai.tool.name"] != "github-create_issue" || m.Attrs["mcp.method.name"] != "tools/call" || m.Attrs["gen_ai.request.model"] != nil {
		t.Fatalf("mcp span: %+v", m)
	}
	// derived ids are stable for a request id
	t1, s1, _ := s.identify(&blocked)
	t2, s2, _ := s.identify(&blocked)
	if t1 != t2 || s1 != s2 {
		t.Fatal("derived ids must be deterministic")
	}
}

func TestOTelSinkMetricsAndLogs(t *testing.T) {
	c := oteltest.NewCollector()
	defer c.Close()
	s := otelSinkFor(t, c, func(o *OTelOptions) {
		o.Exporter.Metrics, o.Exporter.Logs = true, true
		o.Exporter.MetricInterval = time.Hour // exported on shutdown
	})
	l := tracedLog()
	bad := tracedLog()
	bad.RequestID, bad.Status, bad.HTTPStatus, bad.ErrorCode = "req-2", "failure", 500, "internal_error"
	_ = s.Write(context.Background(), []core.SpendLog{l, bad})
	_ = s.Close()
	ms := map[string]oteltest.Metric{}
	for _, m := range c.Metrics() {
		ms[m.Name] = m
	}
	d := ms["gen_ai.server.request.duration"]
	if !d.Histogram || d.Unit != "s" || len(d.Points) != 2 {
		t.Fatalf("duration metric: %+v", d)
	}
	if d.Points[0]["gen_ai.operation.name"] != "chat" || d.Points[0]["gen_ai.provider.name"] != "azure.ai.openai" || d.Points[1]["error.type"] != "internal_error" {
		t.Fatalf("duration attrs: %v", d.Points)
	}
	in := ms["gen_ai.client.inference.usage.input_tokens"]
	if in.Histogram || in.Unit != "{token}" || len(in.IntSums) != 2 || in.IntSums[0] != 120 || in.Points[0]["gen_ai.token.modality"] != "unknown" {
		t.Fatalf("input token counter: %+v", in)
	}
	if _, ok := ms["gen_ai.server.time_to_first_token"]; !ok {
		t.Fatal("ttft metric missing")
	}
	if _, ok := ms["stllm.request.cost"]; !ok {
		t.Fatal("cost metric missing")
	}
	logs := c.Logs()
	if len(logs) != 2 || logs[0].Severity != otel.SeverityInfo || logs[1].Severity != otel.SeverityError ||
		logs[0].TraceID != "4bf92f3577b34da6a3ce929d0e0e4736" || logs[0].SpanID != "aaaaaaaaaaaaaaaa" || logs[0].Attrs["stllm.request_id"] != "req-1" {
		t.Fatalf("logs: %+v", logs)
	}
}

func TestLangfuseOTelSink(t *testing.T) {
	c := oteltest.NewCollector()
	defer c.Close()
	sinks, err := NewSinks([]config.Callback{{Type: "langfuse_otel", Host: c.URL, PublicKey: "pk-lf-1", SecretKey: "sk-lf-2",
		CaptureContent: true, FlushInterval: config.Duration(20 * time.Millisecond)}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	l := tracedLog()
	l.Trace.Sampled = false // Langfuse gets every request regardless of head sampling
	_ = sinks[0].Write(context.Background(), []core.SpendLog{l})
	_ = sinks[0].Close()
	if sinks[0].Name() != "langfuse_otel" {
		t.Fatal(sinks[0].Name())
	}
	h := c.Headers()
	if len(h) == 0 || h[0].Get("Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("pk-lf-1:sk-lf-2")) ||
		h[0].Get("X-Langfuse-Ingestion-Version") != "4" || h[0].Get("Content-Type") != "application/x-protobuf" {
		t.Fatalf("headers: %v", h)
	}
	var root oteltest.Span
	for _, sp := range c.Spans() {
		if sp.ParentSpanID == "00f067aa0ba902b7" {
			root = sp
		}
	}
	for k, v := range map[string]any{"langfuse.observation.type": "generation", "langfuse.user.id": "cust-7", "langfuse.session.id": "sess-1",
		"langfuse.observation.model.name": "gpt-4o-2024-08-06", "langfuse.observation.output": "好的", "gen_ai.usage.input_tokens": int64(120)} {
		if root.Attrs[k] != v {
			t.Errorf("langfuse attr %s = %#v, want %#v", k, root.Attrs[k], v)
		}
	}
	// Bearer scheme, and config validation.
	sinks2, err := NewSinks([]config.Callback{{Type: "langfuse_otel", Host: c.URL, SecretKey: "sk", ProjectID: "proj"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = sinks2[0].Write(context.Background(), []core.SpendLog{tracedLog()})
	_ = sinks2[0].Close()
	last := c.Headers()[len(c.Headers())-1]
	if last.Get("Authorization") != "Bearer sk" || last.Get("Langfuse-Project-Id") != "proj" {
		t.Fatalf("bearer headers: %v", last)
	}
	for _, bad := range []config.Callback{{Type: "langfuse_otel", Host: c.URL}, {Type: "langfuse_otel", Host: c.URL, SecretKey: "sk"},
		{Type: "langfuse_otel", Host: "ftp://x", SecretKey: "sk", PublicKey: "pk"}} {
		if _, err := NewSinks([]config.Callback{bad}, nil); err == nil {
			t.Errorf("config %+v must be rejected", bad)
		}
	}
}

func TestOTelSinkNeverBlocksOnDeadCollector(t *testing.T) {
	s, err := NewOTelSink(OTelOptions{Exporter: otel.Config{Endpoint: "http://127.0.0.1:1", Traces: true, QueueSize: 64, BatchSize: 16,
		FlushInterval: 5 * time.Millisecond, MaxRetryElapsed: 200 * time.Millisecond, Timeout: 200 * time.Millisecond}, SampleAll: true})
	if err != nil {
		t.Fatal(err)
	}
	logs := make([]core.SpendLog, 2000)
	for i := range logs {
		logs[i] = tracedLog()
	}
	t0 := time.Now()
	for i := 0; i < 5; i++ {
		if err := s.Write(context.Background(), logs); err != nil {
			t.Fatal(err)
		}
	}
	if el := time.Since(t0); el > 2*time.Second {
		t.Fatalf("Write blocked for %v with an unreachable collector", el)
	}
	if st := s.Stats(); st.SpansDropped == 0 {
		t.Fatalf("expected dropped spans, stats %+v", st)
	}
	_ = s.Close()
}

func TestGenAIInputMessagesShapes(t *testing.T) {
	// tool calls and tool results, Anthropic-style blocks, /completions prompt, invalid JSON.
	got := genAIInputMessages(`{"messages":[{"role":"assistant","content":null,"tool_calls":[{"id":"c1","function":{"name":"f","arguments":"{}"}}]},{"role":"tool","tool_call_id":"c1","content":"42"}]}`, 1<<20)
	if !strings.Contains(got, `"type":"tool_call"`) || !strings.Contains(got, `"name":"f"`) || !strings.Contains(got, `"type":"tool_call_response"`) || !strings.Contains(got, `"response":"42"`) {
		t.Fatalf("tool messages: %s", got)
	}
	if got := genAIInputMessages(`{"prompt":"complete me"}`, 1<<20); got != `[{"role":"user","parts":[{"content":"complete me","type":"text"}]}]` {
		t.Fatalf("prompt: %s", got)
	}
	if got := genAIInputMessages(`{"messages":[{"role":"user","content":"truncated`, 1<<20); got != "" {
		t.Fatalf("invalid JSON must yield nothing, got %s", got)
	}
	if got := genAIInputMessages(`{"messages":[{"role":"user","content":"`+strings.Repeat("字", 1000)+`"}]}`, 100); len(got) > 200 || !strings.HasSuffix(got, `"type":"text"}]}]`) {
		t.Fatalf("budget not applied: %d bytes", len(got))
	}
}
