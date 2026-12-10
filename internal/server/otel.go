package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"stllm/internal/config"
	"stllm/internal/core"
	"stllm/internal/guardrail"
	"stllm/internal/observe"
	"stllm/internal/otel"
	"stllm/internal/router"
)

// Request-path half of the OpenTelemetry integration. It only collects: trace context from the caller
// (W3C traceparent), a head sampling decision, the timings of upstream attempts / guardrail checks / cache
// lookups, and the context to propagate upstream. Everything is attached to the request's spend-log row
// (core.SpendLog.Trace); building, batching and exporting spans happens in the recorder's callback goroutines
// (observe.OTelSink). When trace export is off, App.otel is nil and every hook is a nil check.

// otelState holds the request-path settings (fixed at startup).
type otelState struct {
	ratio       float64
	parentBased bool
	accept      bool
	propagate   bool
	capture     bool
	maxContent  int
	// keepAll: some callback exports every request (Langfuse), so unsampled traces keep their details.
	keepAll bool
	// errorsAlways mirrors otel.always_sample_errors.
	errorsAlways bool
}

// maxTraceSpans bounds the child spans recorded for one request.
const maxTraceSpans = 64

// initOTel appends the OpenTelemetry callback configured in the `otel:` section to the recorder's sinks and
// enables request-path trace collection when any trace-exporting callback exists.
func (a *App) initOTel(cfg *config.Config, sinks []observe.Sink) ([]observe.Sink, error) {
	tracing, capture, langfuse := false, false, false
	for _, c := range cfg.Logging.Callbacks {
		if strings.EqualFold(strings.TrimSpace(c.Type), "langfuse_otel") {
			tracing, langfuse = true, true
			capture = capture || c.CaptureContent
		}
	}
	o := cfg.OTel
	if o.Enabled {
		s, err := observe.OTelSinkFromConfig(o, Version, a.log)
		if err != nil {
			for _, x := range sinks {
				_ = x.Close()
			}
			return nil, fmt.Errorf("初始化 OpenTelemetry 导出失败: %w", err)
		}
		sinks = append(sinks, s)
		a.otelSink = s
		if *o.Traces {
			tracing = true
			capture = capture || o.CaptureContent
		}
	}
	if tracing {
		a.otel = &otelState{ratio: *o.SampleRatio, parentBased: *o.ParentBased, accept: *o.AcceptTraceparent,
			propagate: *o.PropagateUpstream, capture: capture, maxContent: o.MaxContentKB << 10,
			keepAll: langfuse, errorsAlways: *o.AlwaysSampleErrors}
		if !o.Enabled || !*o.Traces { // only Langfuse: it records every request
			a.otel.ratio = 1
		}
	}
	return sinks, nil
}

// reqTrace is the trace state of one request.
type reqTrace struct {
	o    *otelState
	info core.TraceInfo
}

// startTrace begins the request's span: it joins the caller's trace when the request carries a valid
// traceparent, otherwise starts a new one, and takes the head sampling decision.
func (a *App) startTrace(w http.ResponseWriter, r *http.Request) *reqTrace {
	o := a.otel
	if o == nil {
		return nil
	}
	t := &reqTrace{o: o}
	t.info.Spans = make([]core.TraceSpan, 0, 4) // guardrail + cache + one or two attempts without regrowing
	decided := false
	if o.accept {
		if tp := r.Header.Get("Traceparent"); tp != "" {
			if sc, ok := otel.ParseTraceparent(tp, r.Header.Get("Tracestate")); ok {
				t.info.TraceID, t.info.ParentSpanID, t.info.TraceState = sc.TraceID, sc.SpanID, sc.TraceState
				if o.parentBased {
					t.info.Sampled, decided = sc.Sampled(), true
				}
			}
		}
	}
	if t.info.TraceID == [16]byte{} {
		t.info.TraceID = otel.NewTraceID()
	}
	if !decided {
		t.info.Sampled = otel.RatioSampled(t.info.TraceID, o.ratio)
	}
	t.info.SpanID = otel.NewSpanID()
	w.Header().Set("X-Stllm-Trace-Id", hex.EncodeToString(t.info.TraceID[:]))
	return t
}

type traceCtxKey struct{}

// propagateTrace is provider.Options.Propagate: it stamps the upstream request with the attempt's context.
func propagateTrace(ctx context.Context, h http.Header) {
	sc, _ := ctx.Value(traceCtxKey{}).(*otel.SpanContext)
	if sc == nil {
		return
	}
	h.Set("Traceparent", sc.Traceparent())
	if sc.TraceState != "" {
		h.Set("Tracestate", sc.TraceState)
	}
}

// addrCache memoizes observe.ServerAddr per api_base (a handful of distinct values; bounded for safety).
var (
	addrCache     sync.Map // api_base -> addrEntry
	addrCacheSize atomic.Int64
)

type addrEntry struct {
	host string
	port int64
}

func serverAddr(apiBase string) (string, int64) {
	if v, ok := addrCache.Load(apiBase); ok {
		e := v.(addrEntry)
		return e.host, e.port
	}
	host, port := observe.ServerAddr(apiBase)
	if addrCacheSize.Load() < 4096 {
		if _, loaded := addrCache.LoadOrStore(apiBase, addrEntry{host, port}); !loaded {
			addrCacheSize.Add(1)
		}
	}
	return host, port
}

// now returns the current time when tracing is on (zero otherwise, without reading the clock).
func (t *reqTrace) now() time.Time {
	if t == nil {
		return time.Time{}
	}
	return time.Now()
}

func (t *reqTrace) add(sp core.TraceSpan) {
	if len(t.info.Spans) < maxTraceSpans {
		t.info.Spans = append(t.info.Spans, sp)
	}
}

// wrapAttempt records one CLIENT span per upstream attempt (retries and fallbacks included) and puts the
// attempt's span context into the context handed to the provider client. For streaming calls the span ends
// when the upstream has answered with headers (the stream itself is covered by the request span).
func (t *reqTrace) wrapAttempt(endpoint string, fn router.Attempt) router.Attempt {
	if t == nil {
		return fn
	}
	op := observe.GenAIOperation(endpoint)
	n := 0
	return func(ctx context.Context, dep *core.Deployment, upModel string) error {
		n++
		sid := otel.NewSpanID()
		if t.o.propagate {
			sc := &otel.SpanContext{TraceID: t.info.TraceID, SpanID: sid, TraceState: t.info.TraceState}
			if t.info.Sampled {
				sc.Flags = 1
			}
			ctx = context.WithValue(ctx, traceCtxKey{}, sc)
		}
		start := time.Now()
		err := fn(ctx, dep, upModel)
		sp := core.TraceSpan{Name: op + " " + upModel, Kind: core.TraceKindClient, SpanID: sid, Start: start, End: time.Now()}
		sp.Attrs = make([]core.TraceAttr, 0, 10)
		sp.Attrs = append(sp.Attrs,
			core.TraceStr("gen_ai.operation.name", op),
			core.TraceStr("gen_ai.provider.name", observe.GenAIProvider(dep.Provider)),
			core.TraceStr("gen_ai.request.model", upModel),
			core.TraceStr("stllm.deployment_id", dep.ID),
			core.TraceStr("stllm.model_group", dep.ModelName),
			core.TraceInt("stllm.attempt", int64(n)))
		if host, port := serverAddr(dep.APIBase); host != "" {
			sp.Attrs = append(sp.Attrs, core.TraceStr("server.address", host))
			if port > 0 {
				sp.Attrs = append(sp.Attrs, core.TraceInt("server.port", port))
			}
		}
		if err != nil {
			ce := core.AsError(err)
			sp.Error = ce.Code
			if sp.Error == "" {
				sp.Error = strconv.Itoa(ce.Status)
			}
			if ce.Status > 0 {
				sp.Attrs = append(sp.Attrs, core.TraceInt("http.response.status_code", int64(ce.Status)))
			}
		}
		t.add(sp)
		return err
	}
}

// guard records a guardrail check as an INTERNAL span.
func (t *reqTrace) guard(stage string, start time.Time, v *guardrail.Verdict) {
	if t == nil {
		return
	}
	name := "guardrail input"
	if stage != "input" {
		name = "guardrail " + stage
	}
	sp := core.TraceSpan{Name: name, Kind: core.TraceKindInternal, SpanID: otel.NewSpanID(), Start: start, End: time.Now()}
	sp.Attrs = []core.TraceAttr{
		core.TraceStr("stllm.guardrail.stage", stage),
		core.TraceBool("stllm.guardrail.blocked", v.Blocked),
		core.TraceInt("stllm.guardrail.masked", int64(v.Masked)),
		core.TraceInt("stllm.guardrail.hits", int64(len(v.Hits))),
	}
	if v.Blocked {
		sp.Attrs = append(sp.Attrs, core.TraceStr("stllm.guardrail.name", v.Guardrail),
			core.TraceStr("stllm.guardrail.category", v.Category))
	}
	t.add(sp)
}

// cache records a cache lookup as an INTERNAL span. similarity < 0 = not a semantic lookup.
func (t *reqTrace) cache(kind string, start time.Time, hit bool, similarity float64) {
	if t == nil {
		return
	}
	sp := core.TraceSpan{Name: "cache lookup", Kind: core.TraceKindInternal, SpanID: otel.NewSpanID(), Start: start, End: time.Now()}
	sp.Attrs = []core.TraceAttr{core.TraceStr("stllm.cache.type", kind), core.TraceBool("stllm.cache.hit", hit)}
	if similarity >= 0 {
		sp.Attrs = append(sp.Attrs, core.TraceFloat("stllm.cache.similarity", similarity))
	}
	t.add(sp)
}

// captures reports whether prompts / completions are exported with the trace.
func (t *reqTrace) captures() bool { return t != nil && t.o.capture }

// wantText reports whether the response text must be kept for the request log or for trace content capture.
func (st *state) wantText() bool { return st.cfg.General.StorePrompts || st.tr.captures() }

// requestParamAttrs maps request parameters to their gen_ai.request.* attributes.
var requestParamAttrs = [...]struct {
	field, attr string
	integer     bool
}{
	{"temperature", "gen_ai.request.temperature", false},
	{"top_p", "gen_ai.request.top_p", false},
	{"frequency_penalty", "gen_ai.request.frequency_penalty", false},
	{"presence_penalty", "gen_ai.request.presence_penalty", false},
	{"max_tokens", "gen_ai.request.max_tokens", true},
	{"max_completion_tokens", "gen_ai.request.max_tokens", true},
	{"max_output_tokens", "gen_ai.request.max_tokens", true},
	{"top_k", "gen_ai.request.top_k", true},
	{"seed", "gen_ai.request.seed", true},
}

// finish completes the trace record for the request's log row.
func (t *reqTrace) finish(st *state) *core.TraceInfo {
	if t == nil {
		return nil
	}
	if !t.info.Sampled && !t.o.keepAll {
		l := &st.log
		if failed := l.Status == "failure" || l.Status == "blocked" || l.HTTPStatus >= 400; !failed || !t.o.errorsAlways {
			// Not exported by anyone: keep only the ids and the decision (for log correlation) and let the
			// step details go now instead of holding them while the row waits in the recorder queue.
			t.info.Spans = nil
			return &t.info
		}
	}
	for _, p := range requestParamAttrs {
		n, ok := st.body[p.field].(json.Number)
		if !ok {
			continue
		}
		if p.integer {
			if i, err := n.Int64(); err == nil {
				t.info.Attrs = append(t.info.Attrs, core.TraceInt(p.attr, i))
			}
		} else if f, err := n.Float64(); err == nil {
			t.info.Attrs = append(t.info.Attrs, core.TraceFloat(p.attr, f))
		}
	}
	if t.o.capture && st.body != nil {
		// st.body is the request after the input guardrails masked it; raw prompts never reach this point.
		in := st.log.RequestBody
		if in == "" {
			if b, err := json.Marshal(st.body); err == nil {
				in = string(b)
			}
		}
		if len(in) <= 4*t.o.maxContent+(64<<10) { // an oversized body would be cut into invalid JSON: skip it
			t.info.Input = in
		}
		t.info.Output = truncate(st.respText, t.o.maxContent)
	}
	return &t.info
}
