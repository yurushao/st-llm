package observe

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"stllm/internal/config"
	"stllm/internal/core"
	"stllm/internal/otel"
)

// OTelSink turns spend-log rows into OpenTelemetry signals and hands them to an OTLP/HTTP exporter:
//
//   - traces: one SERVER span per request carrying the GenAI semantic-convention attributes (gen_ai.*), with
//     child spans for each upstream attempt (CLIENT) and for guardrail checks / cache lookups (INTERNAL) when
//     the request path recorded them (core.SpendLog.Trace);
//   - metrics (optional): request duration, time to first token, token and cost counters;
//   - logs (optional): one log record per request, correlated with its span.
//
// Attribute names follow the OpenTelemetry GenAI semantic conventions as published in
// github.com/open-telemetry/semantic-conventions-genai (docs/gen-ai/client-inference.md, client-embeddings.md,
// execute-tool.md, gen-ai-metrics.md, gen-ai-token-metrics.md; status "Development" at the time of writing)
// and the stable HTTP / error conventions. Gateway-specific data uses the stllm.* namespace.
//
// Write never blocks on the network: rows are converted and queued; the exporter batches, retries and drops
// (counted) when its bounded queue is full.
type OTelSink struct {
	name      string
	exp       *otel.Exporter
	meter     *otel.Meter
	opt       OTelOptions
	maxText   int
	langfuse  bool
	sampleAll bool
}

// OTelOptions configures an OTelSink.
type OTelOptions struct {
	Name               string // sink name in /callbacks/list and logs ("otel")
	Exporter           otel.Config
	CaptureContent     bool
	MaxContentBytes    int // per content attribute, default 32 KiB
	AlwaysSampleErrors bool
	// SampleAll ignores the head sampling decision (every row becomes a trace).
	SampleAll bool
	// SampleRatio is applied to rows that carry no trace context (replayed rows, MCP tool calls).
	SampleRatio float64
	// Langfuse adds the langfuse.* attributes Langfuse maps onto traces and observations.
	Langfuse        bool
	MetricMaxSeries int
}

// NewOTelSink starts the exporter.
func NewOTelSink(o OTelOptions) (*OTelSink, error) {
	if o.Name == "" {
		o.Name = "otel"
	}
	if o.MaxContentBytes <= 0 {
		o.MaxContentBytes = 32 << 10
	}
	exp, err := otel.New(o.Exporter)
	if err != nil {
		return nil, err
	}
	s := &OTelSink{name: o.Name, exp: exp, opt: o, maxText: o.MaxContentBytes, langfuse: o.Langfuse, sampleAll: o.SampleAll}
	if exp.MetricsEnabled() {
		s.meter = otel.NewMeter(o.MetricMaxSeries)
		exp.SetMetricSource(s.meter.Collect)
	}
	return s, nil
}

// OTelSinkFromConfig builds the sink for the `otel:` configuration section.
func OTelSinkFromConfig(c config.OTel, version string, logger *slog.Logger) (*OTelSink, error) {
	inst := c.ServiceInstanceID
	if inst == "" {
		inst = otel.InstanceID()
	}
	res := otel.Resource{Attrs: []otel.KV{
		otel.String("service.name", c.ServiceName), otel.String("service.version", version),
		otel.String("service.instance.id", inst),
		otel.String("telemetry.sdk.name", "stllm-otlp"), otel.String("telemetry.sdk.language", "go"),
		otel.String("telemetry.sdk.version", version),
	}}
	for k, v := range c.ResourceAttributes {
		if k = strings.TrimSpace(k); k != "" && k != "service.name" && k != "service.version" && k != "service.instance.id" {
			res.Attrs = append(res.Attrs, otel.String(k, v))
		}
	}
	return NewOTelSink(OTelOptions{
		Name: "otel",
		Exporter: otel.Config{
			Endpoint: c.Endpoint, TracesEndpoint: c.TracesEndpoint, MetricsEndpoint: c.MetricsEndpoint, LogsEndpoint: c.LogsEndpoint,
			Headers: c.Headers, Compression: c.Compression, Timeout: c.Timeout.D(), InsecureSkipTLS: c.InsecureSkipTLS, CAFile: c.CAFile,
			Traces: *c.Traces, Metrics: c.Metrics, Logs: c.Logs,
			QueueSize: c.QueueSize, BatchSize: c.BatchSize, FlushInterval: c.FlushInterval.D(), MetricInterval: c.MetricInterval.D(),
			MaxRetryElapsed: c.MaxRetryElapsed.D(), Resource: res, Scope: otel.Scope{Name: "stllm", Version: version}, Logger: logger,
		},
		CaptureContent: c.CaptureContent, MaxContentBytes: c.MaxContentKB << 10,
		AlwaysSampleErrors: *c.AlwaysSampleErrors, SampleRatio: *c.SampleRatio, MetricMaxSeries: c.MetricMaxSeries,
	})
}

// newLangfuseOTelSink builds the `langfuse_otel` callback: Langfuse's OTLP ingestion endpoint
// ({host}/api/public/otel/v1/traces), protobuf over HTTP. Authentication is HTTP Basic with
// public_key:secret_key when a public key is configured, otherwise `Authorization: Bearer <secret_key>` with
// the `langfuse-project-id` header (the scheme Langfuse's current OpenTelemetry guide shows). Every request is
// exported (Langfuse is a per-request log, not a sampled trace store).
func newLangfuseOTelSink(c config.Callback, logger *slog.Logger) (*OTelSink, error) {
	host := strings.TrimRight(strings.TrimSpace(c.Host), "/")
	if host == "" {
		host = "https://cloud.langfuse.com"
	}
	if !validHTTPURL(host) {
		return nil, errors.New("langfuse_otel 回调的 host 必须以 http:// 或 https:// 开头")
	}
	if c.SecretKey == "" {
		return nil, errors.New("langfuse_otel 回调需要配置 secret_key (以及 public_key 或 project_id)")
	}
	headers := map[string]string{"x-langfuse-ingestion-version": "4"}
	switch {
	case c.PublicKey != "":
		headers["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(c.PublicKey+":"+c.SecretKey))
	case c.ProjectID != "":
		headers["Authorization"] = "Bearer " + c.SecretKey
		headers["langfuse-project-id"] = c.ProjectID
	default:
		return nil, errors.New("langfuse_otel 回调需要 public_key (Basic 认证) 或 project_id (Bearer 认证)")
	}
	for k, v := range c.Headers {
		headers[k] = v
	}
	res := otel.Resource{Attrs: []otel.KV{otel.String("service.name", "stllm"), otel.String("telemetry.sdk.name", "stllm-otlp"),
		otel.String("telemetry.sdk.language", "go")}}
	return NewOTelSink(OTelOptions{
		Name: "langfuse_otel",
		Exporter: otel.Config{TracesEndpoint: host + "/api/public/otel/v1/traces", Headers: headers, Traces: true,
			BatchSize: c.BatchSize, FlushInterval: c.FlushInterval.D(), Resource: res, Scope: otel.Scope{Name: "stllm"}, Logger: logger},
		CaptureContent: c.CaptureContent, SampleAll: true, Langfuse: true,
	})
}

func (s *OTelSink) Name() string { return s.name }

// Stats exposes the exporter counters.
func (s *OTelSink) Stats() otel.Stats { return s.exp.Stats() }

// Close flushes queued telemetry (bounded to 10s) and logs what was exported and what was dropped.
func (s *OTelSink) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := s.exp.Shutdown(ctx)
	st := s.exp.Stats()
	log := s.opt.Exporter.Logger
	if log == nil {
		log = slog.Default()
	}
	level := slog.LevelInfo
	if st.SpansDropped+st.LogsDropped+st.MetricFailures > 0 {
		level = slog.LevelWarn
	}
	log.Log(context.Background(), level, "otel exporter stopped", "sink", s.name, "spans_exported", st.SpansExported,
		"spans_dropped", st.SpansDropped, "logs_exported", st.LogsExported, "logs_dropped", st.LogsDropped,
		"metric_exports", st.MetricExports, "requests", st.Requests, "retries", st.Retries, "failed_batches", st.Failures)
	return err
}

func (s *OTelSink) Write(_ context.Context, logs []core.SpendLog) error {
	for i := range logs {
		l := &logs[i]
		tid, sid, sampled := s.identify(l)
		if s.exp.TracesEnabled() && sampled {
			s.emitSpans(l, tid, sid)
		}
		if s.meter != nil {
			s.recordMetrics(l)
		}
		if s.exp.LogsEnabled() {
			s.exp.EnqueueLog(s.logRecord(l, tid, sid, sampled))
		}
	}
	return nil
}

func isErrorRow(l *core.SpendLog) bool {
	return l.Status == "failure" || l.Status == "blocked" || l.HTTPStatus >= 400
}

// identify returns the trace / span ids of a row and whether its trace is exported. Rows without a trace
// context get ids derived from the request id, so a replayed row maps to the same span.
func (s *OTelSink) identify(l *core.SpendLog) (tid [16]byte, sid [8]byte, sampled bool) {
	if t := l.Trace; t != nil {
		tid, sid, sampled = t.TraceID, t.SpanID, t.Sampled
	} else {
		sum := sha256.Sum256([]byte("stllm-trace\x00" + l.RequestID))
		copy(tid[:], sum[:16])
		copy(sid[:], sum[16:24])
		sampled = otel.RatioSampled(tid, s.opt.SampleRatio)
	}
	if s.sampleAll || (s.opt.AlwaysSampleErrors && isErrorRow(l)) {
		sampled = true
	}
	return
}

// genAIOperation maps a gateway endpoint to gen_ai.operation.name. chat / text_completion / embeddings /
// execute_tool are well-known values; other endpoints use their own name (custom values are allowed).
func genAIOperation(endpoint string) string {
	switch endpoint {
	case core.EndpointChat, core.EndpointMessages, core.EndpointResponses:
		return "chat"
	case core.EndpointCompletions:
		return "text_completion"
	case core.EndpointEmbeddings:
		return "embeddings"
	case "mcp_tool_call":
		return "execute_tool"
	case "":
		return "request"
	}
	return endpoint
}

// genAIProvider maps gateway provider presets to gen_ai.provider.name well-known values where one exists.
func genAIProvider(p string) string {
	switch p {
	case "azure":
		return "azure.ai.openai"
	case "bedrock":
		return "aws.bedrock"
	case "vertex", "vertex_ai":
		return "gcp.vertex_ai"
	}
	return p
}

func errorType(l *core.SpendLog) string {
	if !isErrorRow(l) {
		return ""
	}
	if l.ErrorCode != "" {
		return l.ErrorCode
	}
	if l.HTTPStatus > 0 {
		return strconv.Itoa(l.HTTPStatus)
	}
	return "_OTHER"
}

// baseAttrs are the low-cardinality attributes shared by spans, metrics and logs.
func baseAttrs(l *core.SpendLog, op string, capacity int) []otel.KV {
	kv := make([]otel.KV, 0, capacity)
	kv = append(kv, otel.String("gen_ai.operation.name", op))
	if l.Provider != "" {
		kv = append(kv, otel.String("gen_ai.provider.name", genAIProvider(l.Provider)))
	}
	if l.ModelGroup != "" {
		kv = append(kv, otel.String("gen_ai.request.model", l.ModelGroup))
	}
	if l.UpstreamModel != "" {
		kv = append(kv, otel.String("gen_ai.response.model", l.UpstreamModel))
	}
	if et := errorType(l); et != "" {
		kv = append(kv, otel.String("error.type", et))
	}
	return kv
}

func (s *OTelSink) clip(text string) string {
	if len(text) <= s.maxText {
		return text
	}
	n := s.maxText
	for n > 0 && text[n]&0xC0 == 0x80 {
		n--
	}
	return text[:n]
}

func (s *OTelSink) emitSpans(l *core.SpendLog, tid [16]byte, sid [8]byte) {
	op := genAIOperation(l.Endpoint)
	start, end := l.StartTime, l.EndTime
	if end.Before(start) {
		end = start
	}
	root := otel.Span{TraceID: tid, SpanID: sid, Kind: otel.KindServer, Start: start, End: end, Flags: 1}
	root.Name = op
	if op == "execute_tool" {
		root.Kind = otel.KindInternal
		if tool := strings.TrimPrefix(l.ModelGroup, "mcp/"); tool != "" {
			root.Name = op + " " + tool
		}
	} else if l.ModelGroup != "" {
		root.Name = op + " " + l.ModelGroup
	}
	t := l.Trace
	if t != nil {
		root.ParentSpanID, root.TraceState = t.ParentSpanID, t.TraceState
		root.ParentRemote = t.ParentSpanID != [8]byte{}
	}

	a := baseAttrs(l, op, 40)
	if op == "execute_tool" {
		a = a[:1] // gen_ai.operation.name only: the model attributes do not apply to a tool call
		a = append(a, otel.String("gen_ai.tool.name", strings.TrimPrefix(l.ModelGroup, "mcp/")), otel.String("mcp.method.name", "tools/call"))
		if et := errorType(l); et != "" {
			a = append(a, otel.String("error.type", et))
		}
	}
	if l.ResponseID != "" {
		a = append(a, otel.String("gen_ai.response.id", l.ResponseID))
	}
	if l.PromptTokens > 0 || l.CompletionTokens > 0 {
		a = append(a, otel.Int("gen_ai.usage.input_tokens", l.PromptTokens), otel.Int("gen_ai.usage.output_tokens", l.CompletionTokens))
	}
	if l.CacheReadTokens > 0 {
		a = append(a, otel.Int("gen_ai.usage.cache_read.input_tokens", l.CacheReadTokens))
	}
	if l.Stream {
		a = append(a, otel.Bool("gen_ai.request.stream", true))
		if l.TTFTMs > 0 && l.Status == "success" {
			a = append(a, otel.Double("gen_ai.response.time_to_first_chunk", float64(l.TTFTMs)/1000))
		}
	}
	if l.SessionID != "" {
		a = append(a, otel.String("gen_ai.conversation.id", l.SessionID))
	}
	if l.HTTPStatus > 0 {
		a = append(a, otel.String("http.request.method", "POST"), otel.Int("http.response.status_code", int64(l.HTTPStatus)))
	}
	if l.ClientIP != "" {
		a = append(a, otel.String("client.address", l.ClientIP))
	}
	if l.UserAgent != "" {
		a = append(a, otel.String("user_agent.original", l.UserAgent))
	}
	a = append(a, otel.String("stllm.request_id", l.RequestID), otel.String("stllm.endpoint", l.Endpoint),
		otel.String("stllm.status", l.Status), otel.Double("stllm.cost", l.Cost), otel.String("stllm.cost.currency", "CNY"))
	strAttr := func(k, v string) {
		if v != "" {
			a = append(a, otel.String(k, v))
		}
	}
	strAttr("stllm.key_alias", l.KeyAlias)
	strAttr("stllm.team_id", l.TeamID)
	strAttr("stllm.user_id", l.UserID)
	strAttr("stllm.project_id", l.ProjectID)
	strAttr("stllm.end_user", l.EndUser)
	strAttr("stllm.deployment_id", l.DeploymentID)
	strAttr("stllm.fallback_from", l.FallbackFrom)
	strAttr("stllm.route_info", l.RouteInfo)
	if l.CacheHit {
		a = append(a, otel.Bool("stllm.cache_hit", true))
	}
	if l.Attempts > 0 {
		a = append(a, otel.Int("stllm.attempts", int64(l.Attempts)))
	}
	if len(l.Tags) > 0 {
		a = append(a, otel.Strings("stllm.tags", l.Tags))
	}
	if t != nil {
		for i := range t.Attrs {
			a = append(a, traceAttr(&t.Attrs[i]))
		}
	}

	// Content: only on explicit opt-in, and only what the gateway kept after input guardrails masked it.
	var input, output string
	if s.opt.CaptureContent {
		if t != nil && (t.Input != "" || t.Output != "") {
			input, output = t.Input, t.Output
		} else {
			input, output = l.RequestBody, l.ResponseBody
		}
		if input != "" {
			if msgs := genAIInputMessages(input, s.maxText); msgs != "" {
				a = append(a, otel.String("gen_ai.input.messages", msgs))
			}
		}
		if output != "" {
			a = append(a, otel.String("gen_ai.output.messages", genAIOutputMessages(s.clip(output))))
		}
	}
	if s.langfuse {
		obsType := "generation"
		switch op {
		case "embeddings":
			obsType = "embedding"
		case "execute_tool":
			obsType = "tool"
		}
		a = append(a, otel.String("langfuse.observation.type", obsType), otel.String("langfuse.trace.name", root.Name))
		strAttr("langfuse.user.id", firstNonEmptyStr(l.EndUser, l.UserID))
		strAttr("langfuse.session.id", l.SessionID)
		if len(l.Tags) > 0 {
			a = append(a, otel.Strings("langfuse.trace.tags", l.Tags))
		}
		strAttr("langfuse.observation.model.name", firstNonEmptyStr(l.UpstreamModel, l.ModelGroup))
		if isErrorRow(l) {
			a = append(a, otel.String("langfuse.observation.level", "ERROR"))
			strAttr("langfuse.observation.status_message", firstNonEmptyStr(l.ErrorMessage, l.ErrorCode, l.Status))
		}
		if input != "" {
			a = append(a, otel.String("langfuse.observation.input", s.clip(input)))
		}
		if output != "" {
			a = append(a, otel.String("langfuse.observation.output", s.clip(output)))
		}
		if l.Stream && l.TTFTMs > 0 {
			a = append(a, otel.String("langfuse.observation.completion_start_time", isoTime(start.Add(time.Duration(l.TTFTMs)*time.Millisecond))))
		}
	}
	root.Attrs = a
	// HTTP server semantics: only 5xx marks the span as an error; 4xx (the caller's fault) leaves the status
	// unset and is described by error.type.
	if l.HTTPStatus >= 500 || (l.Status == "failure" && l.HTTPStatus == 0) {
		root.StatusCode, root.StatusMsg = otel.StatusError, truncate(l.ErrorMessage, 200)
	}
	s.exp.EnqueueSpan(root)

	if t == nil {
		return
	}
	for i := range t.Spans {
		c := &t.Spans[i]
		child := otel.Span{TraceID: tid, SpanID: c.SpanID, ParentSpanID: sid, TraceState: root.TraceState, Flags: 1,
			Name: c.Name, Kind: int(c.Kind), Start: c.Start, End: c.End}
		if child.End.Before(child.Start) {
			child.End = child.Start
		}
		child.Attrs = make([]otel.KV, 0, len(c.Attrs)+1)
		for j := range c.Attrs {
			child.Attrs = append(child.Attrs, traceAttr(&c.Attrs[j]))
		}
		if c.Error != "" {
			child.Attrs = append(child.Attrs, otel.String("error.type", c.Error))
			child.StatusCode = otel.StatusError
		}
		if s.langfuse {
			child.Attrs = append(child.Attrs, otel.String("langfuse.observation.type", "span"))
		}
		s.exp.EnqueueSpan(child)
	}
}

func traceAttr(a *core.TraceAttr) otel.KV {
	switch a.Kind {
	case core.TraceAttrInt:
		return otel.Int(a.Key, a.Int)
	case core.TraceAttrFloat:
		return otel.Double(a.Key, a.Num)
	case core.TraceAttrBool:
		return otel.Bool(a.Key, a.Int != 0)
	}
	return otel.String(a.Key, a.Str)
}

// genAIInputMessages converts a stored request body (OpenAI or Anthropic shape) into the
// gen_ai.input.messages structure — [{"role": ..., "parts": [{"type": "text", "content": ...}]}] — serialized
// as JSON. Non-text parts keep only their type. Returns "" when the body has no messages (or was truncated
// into invalid JSON).
func genAIInputMessages(body string, maxBytes int) string {
	var req struct {
		Messages []struct {
			Role       string          `json:"role"`
			Content    json.RawMessage `json:"content"`
			ToolCallID string          `json:"tool_call_id"`
			ToolCalls  []struct {
				ID       string `json:"id"`
				Function struct {
					Name      string `json:"name"`
					Arguments any    `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"messages"`
		Input  json.RawMessage `json:"input"`
		Prompt json.RawMessage `json:"prompt"`
	}
	if json.Unmarshal([]byte(body), &req) != nil {
		return ""
	}
	type part map[string]any
	type msg struct {
		Role  string `json:"role"`
		Parts []part `json:"parts"`
	}
	budget := maxBytes
	text := func(s string) part {
		if len(s) > budget {
			n := max(budget, 0)
			for n > 0 && s[n]&0xC0 == 0x80 {
				n--
			}
			s = s[:n]
		}
		budget -= len(s)
		return part{"type": "text", "content": s}
	}
	parts := func(raw json.RawMessage) []part {
		var str string
		if json.Unmarshal(raw, &str) == nil {
			if str == "" {
				return nil
			}
			return []part{text(str)}
		}
		var arr []map[string]any
		if json.Unmarshal(raw, &arr) != nil {
			return nil
		}
		var out []part
		for _, p := range arr {
			typ, _ := p["type"].(string)
			if t, ok := p["text"].(string); ok && (typ == "text" || typ == "input_text" || typ == "") {
				out = append(out, text(t))
			} else if typ != "" {
				out = append(out, part{"type": typ}) // images, audio, tool blocks: type only, no payload
			}
		}
		return out
	}
	var out []msg
	for _, m := range req.Messages {
		role := m.Role
		if role == "developer" {
			role = "system"
		}
		ps := parts(m.Content)
		for _, tc := range m.ToolCalls {
			ps = append(ps, part{"type": "tool_call", "id": tc.ID, "name": tc.Function.Name, "arguments": tc.Function.Arguments})
		}
		if m.ToolCallID != "" && len(ps) > 0 {
			ps = []part{{"type": "tool_call_response", "id": m.ToolCallID, "response": ps[0]["content"]}}
		}
		out = append(out, msg{Role: role, Parts: ps})
	}
	if len(out) == 0 {
		for _, raw := range []json.RawMessage{req.Input, req.Prompt} { // /responses, /completions, /embeddings
			if ps := parts(raw); len(ps) > 0 {
				out = append(out, msg{Role: "user", Parts: ps})
				break
			}
		}
	}
	if len(out) == 0 {
		return ""
	}
	b, err := json.Marshal(out)
	if err != nil {
		return ""
	}
	return string(b)
}

func genAIOutputMessages(text string) string {
	b, _ := json.Marshal([]map[string]any{{"role": "assistant", "parts": []map[string]any{{"type": "text", "content": text}}}})
	return string(b)
}

// Explicit bucket boundaries from the GenAI metrics conventions.
var (
	durationBounds = []float64{0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60}
	ttftBounds     = []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}
)

func (s *OTelSink) recordMetrics(l *core.SpendLog) {
	op := genAIOperation(l.Endpoint)
	attrs := baseAttrs(l, op, 6)
	dur := float64(l.EndTime.Sub(l.StartTime)) / float64(time.Second)
	if dur < 0 {
		dur = 0
	}
	s.meter.Observe("gen_ai.server.request.duration", "Generative AI server request duration", "s", durationBounds, dur, attrs)
	if l.Stream && l.TTFTMs > 0 && l.Status == "success" {
		s.meter.Observe("gen_ai.server.time_to_first_token", "Time to generate the first token for successful responses", "s",
			ttftBounds, float64(l.TTFTMs)/1000, attrs)
	}
	if l.PromptTokens > 0 || l.CompletionTokens > 0 {
		// The gateway does not know token modalities; the conventions provide "unknown" for that.
		tok := append(attrs[:len(attrs):len(attrs)], otel.String("gen_ai.token.modality", "unknown"))
		s.meter.AddInt("gen_ai.client.inference.usage.input_tokens", "Input tokens used, including cached tokens", "{token}", l.PromptTokens, tok)
		s.meter.AddInt("gen_ai.client.inference.usage.output_tokens", "Output tokens used", "{token}", l.CompletionTokens, tok)
		s.meter.AddInt("gen_ai.client.inference.usage.cache_read.input_tokens", "Input tokens served from a provider cache", "{token}", l.CacheReadTokens, tok)
	}
	s.meter.Add("stllm.request.cost", "Request cost charged by the gateway", "CNY", l.Cost, attrs)
}

func (s *OTelSink) logRecord(l *core.SpendLog, tid [16]byte, sid [8]byte, sampled bool) otel.LogRecord {
	op := genAIOperation(l.Endpoint)
	rec := otel.LogRecord{Time: l.EndTime, Severity: otel.SeverityInfo, SevText: "INFO", TraceID: tid, SpanID: sid}
	if sampled {
		rec.Flags = 1
	}
	switch {
	case l.HTTPStatus >= 500:
		rec.Severity, rec.SevText = otel.SeverityError, "ERROR"
	case isErrorRow(l):
		rec.Severity, rec.SevText = otel.SeverityWarn, "WARN"
	}
	rec.Body = op + " " + l.ModelGroup + " " + l.Status
	a := baseAttrs(l, op, 20)
	a = append(a, otel.String("stllm.request_id", l.RequestID), otel.String("stllm.status", l.Status),
		otel.Int("http.response.status_code", int64(l.HTTPStatus)), otel.Int("stllm.latency_ms", l.LatencyMs),
		otel.Int("gen_ai.usage.input_tokens", l.PromptTokens), otel.Int("gen_ai.usage.output_tokens", l.CompletionTokens),
		otel.Double("stllm.cost", l.Cost))
	for _, kv := range [][2]string{{"stllm.key_alias", l.KeyAlias}, {"stllm.team_id", l.TeamID}, {"stllm.user_id", l.UserID},
		{"stllm.deployment_id", l.DeploymentID}, {"stllm.error_message", truncate(l.ErrorMessage, 300)}} {
		if kv[1] != "" {
			a = append(a, otel.String(kv[0], kv[1]))
		}
	}
	rec.Attrs = a
	return rec
}

// ServerAddr splits an API base URL into server.address / server.port (the port defaults by scheme).
func ServerAddr(apiBase string) (host string, port int64) {
	u, err := url.Parse(apiBase)
	if err != nil || u.Host == "" {
		return "", 0
	}
	host = u.Hostname()
	if p := u.Port(); p != "" {
		n, _ := strconv.ParseInt(p, 10, 64)
		return host, n
	}
	if _, _, err := net.SplitHostPort(u.Host); err == nil {
		return host, 0
	}
	if u.Scheme == "http" {
		return host, 80
	}
	return host, 443
}
