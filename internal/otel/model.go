package otel

import "time"

// Span kinds (opentelemetry.proto.trace.v1.Span.SpanKind).
const (
	KindInternal = 1
	KindServer   = 2
	KindClient   = 3
)

// Status codes (opentelemetry.proto.trace.v1.Status.StatusCode).
const (
	StatusUnset = 0
	StatusOK    = 1
	StatusError = 2
)

// Severity numbers (opentelemetry.proto.logs.v1.SeverityNumber).
const (
	SeverityInfo  = 9
	SeverityWarn  = 13
	SeverityError = 17
)

type valueKind uint8

const (
	vString valueKind = iota
	vInt
	vDouble
	vBool
	vStrings
)

// KV is one attribute. Build it with String / Int / Double / Bool / Strings.
type KV struct {
	Key  string
	kind valueKind
	s    string
	i    int64
	f    float64
	ss   []string
}

func String(k, v string) KV         { return KV{Key: k, kind: vString, s: v} }
func Int(k string, v int64) KV      { return KV{Key: k, kind: vInt, i: v} }
func Double(k string, v float64) KV { return KV{Key: k, kind: vDouble, f: v} }
func Bool(k string, v bool) KV {
	kv := KV{Key: k, kind: vBool}
	if v {
		kv.i = 1
	}
	return kv
}
func Strings(k string, v []string) KV { return KV{Key: k, kind: vStrings, ss: v} }

// Any converts a Go value (string, bool, int, int64, float64, []string) to an attribute; ok is false for
// unsupported types.
func Any(k string, v any) (KV, bool) {
	switch x := v.(type) {
	case string:
		return String(k, x), true
	case bool:
		return Bool(k, x), true
	case int:
		return Int(k, int64(x)), true
	case int64:
		return Int(k, x), true
	case float64:
		return Double(k, x), true
	case []string:
		return Strings(k, x), true
	}
	return KV{}, false
}

// Span is one finished span.
type Span struct {
	TraceID      [16]byte
	SpanID       [8]byte
	ParentSpanID [8]byte // zero = root
	TraceState   string
	Flags        byte // W3C trace flags
	ParentRemote bool // the parent span lives in another process (propagated context)
	Name         string
	Kind         int
	Start, End   time.Time
	Attrs        []KV
	StatusCode   int
	StatusMsg    string
}

// LogRecord is one OTLP log record.
type LogRecord struct {
	Time     time.Time
	Severity int
	SevText  string
	Body     string
	Attrs    []KV
	TraceID  [16]byte
	SpanID   [8]byte
	Flags    byte
}

// Resource describes the emitting service.
type Resource struct {
	Attrs []KV
}

// Scope is the instrumentation scope stamped on every batch.
type Scope struct{ Name, Version string }

// HistogramPoint / SumPoint are cumulative metric data points.
type HistogramPoint struct {
	Attrs   []KV
	Start   time.Time
	Time    time.Time
	Count   uint64
	Sum     float64
	Buckets []uint64 // len(Bounds)+1
}

type SumPoint struct {
	Attrs  []KV
	Start  time.Time
	Time   time.Time
	Value  float64
	IsInt  bool
	IntVal int64
}

// Metric is one metric with cumulative temporality: either a histogram (Bounds set) or a monotonic sum.
type Metric struct {
	Name, Description, Unit string
	Bounds                  []float64
	Histogram               []HistogramPoint
	Sum                     []SumPoint
}
