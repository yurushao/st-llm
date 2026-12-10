package core

import "time"

// TraceInfo carries a request's trace context and the timings of its internal steps from the request path to
// the trace-exporting callbacks (OpenTelemetry). It is built only when trace export is enabled, is immutable
// once the request is recorded, and is never persisted (rows replayed from the disk spool carry none and are
// exported as a single span).
type TraceInfo struct {
	TraceID      [16]byte
	SpanID       [8]byte // the gateway's span for this request
	ParentSpanID [8]byte // the caller's span from `traceparent` (zero = the gateway starts the trace)
	TraceState   string
	Sampled      bool // head sampling decision (also the flag propagated upstream)
	Route        string
	Spans        []TraceSpan // child spans: upstream attempts, guardrail checks, cache lookups
	Attrs        []TraceAttr // request parameters (gen_ai.request.*)
	// Input / Output are the request body (JSON, after input guardrails masked it) and the response text; set
	// only when content capture is enabled.
	Input, Output string
}

// Span kinds of a TraceSpan (the OTLP SpanKind values).
const (
	TraceKindInternal = 1
	TraceKindClient   = 3
)

// TraceSpan is one finished child span.
type TraceSpan struct {
	Name       string
	Kind       uint8
	SpanID     [8]byte
	Start, End time.Time
	Attrs      []TraceAttr
	Error      string // error.type; "" = no error
}

// TraceAttr is one span attribute. Build it with TraceStr / TraceInt / TraceFloat / TraceBool (a plain struct
// rather than an interface value, so recording attributes on the request path does not allocate per value).
type TraceAttr struct {
	Key  string
	Kind uint8 // TraceAttr* constant
	Str  string
	Int  int64 // also holds a bool (0 / 1)
	Num  float64
}

// Value kinds of a TraceAttr.
const (
	TraceAttrStr = iota
	TraceAttrInt
	TraceAttrFloat
	TraceAttrBool
)

func TraceStr(k, v string) TraceAttr       { return TraceAttr{Key: k, Kind: TraceAttrStr, Str: v} }
func TraceInt(k string, v int64) TraceAttr { return TraceAttr{Key: k, Kind: TraceAttrInt, Int: v} }
func TraceFloat(k string, v float64) TraceAttr {
	return TraceAttr{Key: k, Kind: TraceAttrFloat, Num: v}
}
func TraceBool(k string, v bool) TraceAttr {
	a := TraceAttr{Key: k, Kind: TraceAttrBool}
	if v {
		a.Int = 1
	}
	return a
}
