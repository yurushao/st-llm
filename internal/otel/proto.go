// Package otel is a dependency-free OpenTelemetry OTLP/HTTP exporter: W3C trace-context parsing, a small span /
// metric / log data model, a hand-written protobuf encoder for the OTLP messages and a batching exporter with
// a bounded queue, gzip, retry (honouring Retry-After) and shutdown flush.
//
// Encoding choice: OTLP/HTTP with binary protobuf ("application/x-protobuf"). Every OTLP receiver must accept
// it (JSON is optional for several vendor endpoints), it is the smallest and cheapest encoding, and the few
// messages needed are simple enough to encode by hand from the .proto field numbers (opentelemetry-proto
// v1.x: common/v1, resource/v1, trace/v1, metrics/v1, logs/v1). The encoder is verified by an independent
// decoder in the tests and against a real OpenTelemetry Collector.
package otel

import (
	"encoding/binary"
	"math"
)

// protobuf wire types.
const (
	wtVarint  = 0
	wtFixed64 = 1
	wtBytes   = 2
	wtFixed32 = 5
)

// enc is an append-only protobuf writer. Zero values of scalar fields are omitted (proto3 semantics).
type enc struct{ b []byte }

func (e *enc) tag(field, wt int) { e.b = binary.AppendUvarint(e.b, uint64(field)<<3|uint64(wt)) }

func (e *enc) uvarint(field int, v uint64) {
	if v == 0 {
		return
	}
	e.tag(field, wtVarint)
	e.b = binary.AppendUvarint(e.b, v)
}

// int64v encodes a signed int64 as a plain varint (two's complement, 10 bytes when negative).
func (e *enc) int64v(field int, v int64) { e.uvarint(field, uint64(v)) }

func (e *enc) boolv(field int, v bool) {
	if v {
		e.uvarint(field, 1)
	}
}

func (e *enc) fixed64(field int, v uint64) {
	if v == 0 {
		return
	}
	e.tag(field, wtFixed64)
	e.b = binary.LittleEndian.AppendUint64(e.b, v)
}

func (e *enc) fixed32(field int, v uint32) {
	if v == 0 {
		return
	}
	e.tag(field, wtFixed32)
	e.b = binary.LittleEndian.AppendUint32(e.b, v)
}

// double always writes the field (used for oneof / optional members where 0 is meaningful).
func (e *enc) double(field int, v float64) {
	e.tag(field, wtFixed64)
	e.b = binary.LittleEndian.AppendUint64(e.b, math.Float64bits(v))
}

func (e *enc) str(field int, s string) {
	if s == "" {
		return
	}
	e.tag(field, wtBytes)
	e.b = binary.AppendUvarint(e.b, uint64(len(s)))
	e.b = append(e.b, s...)
}

func (e *enc) bytes(field int, p []byte) {
	if len(p) == 0 {
		return
	}
	e.tag(field, wtBytes)
	e.b = binary.AppendUvarint(e.b, uint64(len(p)))
	e.b = append(e.b, p...)
}

// msg writes a length-delimited sub-message produced by fn. The body is written in place and then shifted
// right by the size of its length prefix, so no temporary buffer is needed. Empty messages are still emitted
// (presence matters for oneof members such as AnyValue / Sum / Histogram).
func (e *enc) msg(field int, fn func()) {
	e.tag(field, wtBytes)
	pos := len(e.b)
	fn()
	n := len(e.b) - pos
	var tmp [binary.MaxVarintLen64]byte
	k := binary.PutUvarint(tmp[:], uint64(n))
	e.b = append(e.b, tmp[:k]...)
	copy(e.b[pos+k:], e.b[pos:pos+n])
	copy(e.b[pos:], tmp[:k])
}

// packedFixed64 / packedDouble write packed repeated fields.
func (e *enc) packedFixed64(field int, vs []uint64) {
	if len(vs) == 0 {
		return
	}
	e.tag(field, wtBytes)
	e.b = binary.AppendUvarint(e.b, uint64(8*len(vs)))
	for _, v := range vs {
		e.b = binary.LittleEndian.AppendUint64(e.b, v)
	}
}

func (e *enc) packedDouble(field int, vs []float64) {
	if len(vs) == 0 {
		return
	}
	e.tag(field, wtBytes)
	e.b = binary.AppendUvarint(e.b, uint64(8*len(vs)))
	for _, v := range vs {
		e.b = binary.LittleEndian.AppendUint64(e.b, math.Float64bits(v))
	}
}
