package otel

import "time"

// Field numbers below are those of opentelemetry-proto (common/v1/common.proto, resource/v1/resource.proto,
// trace/v1/trace.proto, metrics/v1/metrics.proto, logs/v1/logs.proto and the collector/*/v1 service protos).

func unixNano(t time.Time) uint64 {
	if t.IsZero() {
		return 0
	}
	return uint64(t.UnixNano())
}

// anyValue writes an AnyValue body: string_value=1 bool_value=2 int_value=3 double_value=4 array_value=5.
// oneof members are always written, including zero values, so the receiver sees the intended type.
func (e *enc) anyValue(kv *KV) {
	switch kv.kind {
	case vString:
		e.tag(1, wtBytes)
		e.b = appendLenStr(e.b, kv.s)
	case vBool:
		e.tag(2, wtVarint)
		e.b = append(e.b, byte(kv.i&1))
	case vInt:
		e.tag(3, wtVarint)
		e.b = appendUvarint(e.b, uint64(kv.i))
	case vDouble:
		e.double(4, kv.f)
	case vStrings:
		e.msg(5, func() { // ArrayValue{ repeated AnyValue values = 1 }
			for _, s := range kv.ss {
				e.msg(1, func() {
					e.tag(1, wtBytes)
					e.b = appendLenStr(e.b, s)
				})
			}
		})
	}
}

// keyValues writes repeated KeyValue{ key=1, value=2 } under the given field.
func (e *enc) keyValues(field int, kvs []KV) {
	for i := range kvs {
		kv := &kvs[i]
		e.msg(field, func() {
			e.str(1, kv.Key)
			e.msg(2, func() { e.anyValue(kv) })
		})
	}
}

func (e *enc) resource(field int, r *Resource) {
	e.msg(field, func() { e.keyValues(1, r.Attrs) }) // Resource{ attributes=1 }
}

func (e *enc) scope(field int, s *Scope) {
	e.msg(field, func() { // InstrumentationScope{ name=1, version=2 }
		e.str(1, s.Name)
		e.str(2, s.Version)
	})
}

func isZero8(b [8]byte) bool   { return b == [8]byte{} }
func isZero16(b [16]byte) bool { return b == [16]byte{} }

// EncodeTraces builds an ExportTraceServiceRequest{ resource_spans=1 } holding one ResourceSpans with one
// ScopeSpans. buf is reused when it has capacity.
func EncodeTraces(buf []byte, res *Resource, scope *Scope, spans []Span) []byte {
	e := enc{b: buf[:0]}
	e.msg(1, func() { // ResourceSpans{ resource=1, scope_spans=2, schema_url=3 }
		e.resource(1, res)
		e.msg(2, func() { // ScopeSpans{ scope=1, spans=2, schema_url=3 }
			e.scope(1, scope)
			for i := range spans {
				s := &spans[i]
				e.msg(2, func() { e.span(s) })
			}
		})
	})
	return e.b
}

// span writes Span{ trace_id=1 span_id=2 trace_state=3 parent_span_id=4 name=5 kind=6 start_time_unix_nano=7
// end_time_unix_nano=8 attributes=9 status=15 flags=16 }.
func (e *enc) span(s *Span) {
	e.bytes(1, s.TraceID[:])
	e.bytes(2, s.SpanID[:])
	e.str(3, s.TraceState)
	if !isZero8(s.ParentSpanID) {
		e.bytes(4, s.ParentSpanID[:])
	}
	e.str(5, s.Name)
	e.uvarint(6, uint64(s.Kind))
	e.fixed64(7, unixNano(s.Start))
	e.fixed64(8, unixNano(s.End))
	e.keyValues(9, s.Attrs)
	if s.StatusCode != StatusUnset || s.StatusMsg != "" {
		e.msg(15, func() { // Status{ message=2, code=3 }
			e.str(2, s.StatusMsg)
			e.uvarint(3, uint64(s.StatusCode))
		})
	}
	// flags: bits 0-7 W3C trace flags, 0x100 = "is_remote is known", 0x200 = parent is remote.
	flags := uint32(s.Flags) | 0x100
	if s.ParentRemote {
		flags |= 0x200
	}
	e.fixed32(16, flags)
}

// EncodeLogs builds an ExportLogsServiceRequest{ resource_logs=1 }.
func EncodeLogs(buf []byte, res *Resource, scope *Scope, recs []LogRecord) []byte {
	e := enc{b: buf[:0]}
	e.msg(1, func() { // ResourceLogs{ resource=1, scope_logs=2 }
		e.resource(1, res)
		e.msg(2, func() { // ScopeLogs{ scope=1, log_records=2 }
			e.scope(1, scope)
			for i := range recs {
				r := &recs[i]
				e.msg(2, func() {
					// LogRecord{ time_unix_nano=1 severity_number=2 severity_text=3 body=5 attributes=6 flags=8
					// trace_id=9 span_id=10 observed_time_unix_nano=11 }
					e.fixed64(1, unixNano(r.Time))
					e.uvarint(2, uint64(r.Severity))
					e.str(3, r.SevText)
					if r.Body != "" {
						e.msg(5, func() {
							e.tag(1, wtBytes)
							e.b = appendLenStr(e.b, r.Body)
						})
					}
					e.keyValues(6, r.Attrs)
					e.fixed32(8, uint32(r.Flags))
					if !isZero16(r.TraceID) {
						e.bytes(9, r.TraceID[:])
						e.bytes(10, r.SpanID[:])
					}
					e.fixed64(11, unixNano(r.Time))
				})
			}
		})
	})
	return e.b
}

const temporalityCumulative = 2

// EncodeMetrics builds an ExportMetricsServiceRequest{ resource_metrics=1 } with cumulative temporality.
func EncodeMetrics(buf []byte, res *Resource, scope *Scope, metrics []Metric) []byte {
	e := enc{b: buf[:0]}
	e.msg(1, func() { // ResourceMetrics{ resource=1, scope_metrics=2 }
		e.resource(1, res)
		e.msg(2, func() { // ScopeMetrics{ scope=1, metrics=2 }
			e.scope(1, scope)
			for i := range metrics {
				m := &metrics[i]
				e.msg(2, func() { e.metric(m) })
			}
		})
	})
	return e.b
}

// metric writes Metric{ name=1 description=2 unit=3 sum=7 histogram=9 }.
func (e *enc) metric(m *Metric) {
	e.str(1, m.Name)
	e.str(2, m.Description)
	e.str(3, m.Unit)
	if m.Bounds != nil {
		e.msg(9, func() { // Histogram{ data_points=1, aggregation_temporality=2 }
			for i := range m.Histogram {
				p := &m.Histogram[i]
				e.msg(1, func() {
					// HistogramDataPoint{ start_time_unix_nano=2 time_unix_nano=3 count=4 sum=5
					// bucket_counts=6 explicit_bounds=7 attributes=9 }
					e.fixed64(2, unixNano(p.Start))
					e.fixed64(3, unixNano(p.Time))
					e.fixed64(4, p.Count)
					e.double(5, p.Sum)
					e.packedFixed64(6, p.Buckets)
					e.packedDouble(7, m.Bounds)
					e.keyValues(9, p.Attrs)
				})
			}
			e.uvarint(2, temporalityCumulative)
		})
		return
	}
	e.msg(7, func() { // Sum{ data_points=1, aggregation_temporality=2, is_monotonic=3 }
		for i := range m.Sum {
			p := &m.Sum[i]
			e.msg(1, func() {
				// NumberDataPoint{ start_time_unix_nano=2 time_unix_nano=3 as_double=4 as_int=6 attributes=7 }
				e.fixed64(2, unixNano(p.Start))
				e.fixed64(3, unixNano(p.Time))
				if p.IsInt {
					e.tag(6, wtFixed64) // sfixed64
					e.b = appendFixed64(e.b, uint64(p.IntVal))
				} else {
					e.double(4, p.Value)
				}
				e.keyValues(7, p.Attrs)
			})
		}
		e.uvarint(2, temporalityCumulative)
		e.boolv(3, true)
	})
}

// PartialSuccess is the partial_success member of an Export*ServiceResponse.
type PartialSuccess struct {
	Rejected int64
	Message  string
}

// DecodePartialSuccess reads Export{Trace,Metrics,Logs}ServiceResponse{ partial_success=1{ rejected_*=1,
// error_message=2 } }. ok is false when the body carries none (full success) or cannot be parsed.
func DecodePartialSuccess(body []byte) (ps PartialSuccess, ok bool) {
	inner, found := findBytesField(body, 1)
	if !found {
		return ps, false
	}
	for len(inner) > 0 {
		tag, n := uvarint(inner)
		if n <= 0 {
			return ps, false
		}
		inner = inner[n:]
		switch tag & 7 {
		case wtVarint:
			v, m := uvarint(inner)
			if m <= 0 {
				return ps, false
			}
			inner = inner[m:]
			if tag>>3 == 1 {
				ps.Rejected = int64(v)
			}
		case wtBytes:
			l, m := uvarint(inner)
			if m <= 0 || uint64(len(inner)-m) < l {
				return ps, false
			}
			if tag>>3 == 2 {
				ps.Message = string(inner[m : m+int(l)])
			}
			inner = inner[m+int(l):]
		default:
			return ps, false
		}
	}
	return ps, ps.Rejected != 0 || ps.Message != ""
}

func findBytesField(b []byte, field uint64) ([]byte, bool) {
	for len(b) > 0 {
		tag, n := uvarint(b)
		if n <= 0 {
			return nil, false
		}
		b = b[n:]
		switch tag & 7 {
		case wtVarint:
			_, m := uvarint(b)
			if m <= 0 {
				return nil, false
			}
			b = b[m:]
		case wtFixed64:
			if len(b) < 8 {
				return nil, false
			}
			b = b[8:]
		case wtFixed32:
			if len(b) < 4 {
				return nil, false
			}
			b = b[4:]
		case wtBytes:
			l, m := uvarint(b)
			if m <= 0 || uint64(len(b)-m) < l {
				return nil, false
			}
			if tag>>3 == field {
				return b[m : m+int(l)], true
			}
			b = b[m+int(l):]
		default:
			return nil, false
		}
	}
	return nil, false
}
