package otel

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"math"
	mrand "math/rand/v2"
	"strings"
)

// SpanContext is a W3C trace context (https://www.w3.org/TR/trace-context/).
type SpanContext struct {
	TraceID    [16]byte
	SpanID     [8]byte
	Flags      byte // only bit 0 (sampled) is defined
	TraceState string
}

// Valid reports whether both ids are non-zero.
func (sc SpanContext) Valid() bool { return !isZero16(sc.TraceID) && !isZero8(sc.SpanID) }

// Sampled reports the sampled flag.
func (sc SpanContext) Sampled() bool { return sc.Flags&1 == 1 }

const (
	maxTraceStateLen     = 512
	maxTraceStateMembers = 32
)

// ParseTraceparent parses a `traceparent` header (and the accompanying `tracestate`). Per the specification an
// invalid traceparent is ignored together with its tracestate: ok is false and the caller starts a new trace.
// Versions above 00 are parsed by their 00-compatible prefix; version ff, all-zero ids, uppercase hex and
// malformed lengths are rejected.
func ParseTraceparent(tp, ts string) (sc SpanContext, ok bool) {
	tp = strings.TrimSpace(tp)
	if len(tp) < 55 || tp[2] != '-' || tp[35] != '-' || tp[52] != '-' {
		return sc, false
	}
	if !lowerHex(tp[:2]) || tp[:2] == "ff" {
		return sc, false
	}
	if tp[:2] == "00" && len(tp) != 55 {
		return sc, false
	}
	if len(tp) > 55 && tp[55] != '-' { // future versions may append fields after another dash
		return sc, false
	}
	if !lowerHex(tp[3:35]) || !lowerHex(tp[36:52]) || !lowerHex(tp[53:55]) {
		return sc, false
	}
	if _, err := hex.Decode(sc.TraceID[:], []byte(tp[3:35])); err != nil {
		return SpanContext{}, false
	}
	if _, err := hex.Decode(sc.SpanID[:], []byte(tp[36:52])); err != nil {
		return SpanContext{}, false
	}
	var fl [1]byte
	if _, err := hex.Decode(fl[:], []byte(tp[53:55])); err != nil {
		return SpanContext{}, false
	}
	if !sc.Valid() {
		return SpanContext{}, false
	}
	sc.Flags = fl[0] & 1 // unknown flag bits are not propagated
	sc.TraceState = sanitizeTraceState(ts)
	return sc, true
}

func lowerHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// sanitizeTraceState keeps a tracestate that is safe to forward: printable ASCII, at most 32 list members and
// 512 characters (whole members are dropped from the end to fit). Anything else is discarded; tracestate
// problems never invalidate the traceparent.
func sanitizeTraceState(ts string) string {
	ts = strings.TrimSpace(ts)
	if ts == "" {
		return ""
	}
	for i := 0; i < len(ts); i++ {
		if c := ts[i]; c < 0x20 || c > 0x7e {
			return ""
		}
	}
	members := strings.Split(ts, ",")
	out := make([]string, 0, len(members))
	total := 0
	for _, m := range members {
		m = strings.TrimSpace(m)
		if m == "" {
			continue
		}
		if !strings.Contains(m, "=") {
			return ""
		}
		if len(out) == maxTraceStateMembers || total+len(m)+1 > maxTraceStateLen {
			break
		}
		out = append(out, m)
		total += len(m) + 1
	}
	return strings.Join(out, ",")
}

// Traceparent renders the context as a version-00 header value.
func (sc SpanContext) Traceparent() string {
	var b [55]byte
	b[0], b[1], b[2] = '0', '0', '-'
	hex.Encode(b[3:35], sc.TraceID[:])
	b[35] = '-'
	hex.Encode(b[36:52], sc.SpanID[:])
	b[52] = '-'
	hex.Encode(b[53:55], []byte{sc.Flags & 1})
	return string(b[:])
}

// NewTraceID / NewSpanID return random non-zero ids. They use the runtime's fast CSPRNG-seeded generator
// (ids need uniqueness, not secrecy), falling back to crypto/rand never being necessary.
func NewTraceID() (id [16]byte) {
	for isZero16(id) {
		binary.LittleEndian.PutUint64(id[:8], mrand.Uint64())
		binary.LittleEndian.PutUint64(id[8:], mrand.Uint64())
	}
	return id
}

func NewSpanID() (id [8]byte) {
	for isZero8(id) {
		binary.LittleEndian.PutUint64(id[:], mrand.Uint64())
	}
	return id
}

// InstanceID returns a random identifier for service.instance.id.
func InstanceID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		binary.LittleEndian.PutUint64(b[:], mrand.Uint64())
	}
	return hex.EncodeToString(b[:])
}

// RatioSampled is the TraceIdRatioBased decision: deterministic in the trace id, so every participant that
// uses the same ratio makes the same choice. ratio >= 1 samples everything, <= 0 nothing.
func RatioSampled(traceID [16]byte, ratio float64) bool {
	if ratio >= 1 {
		return true
	}
	if ratio <= 0 || math.IsNaN(ratio) {
		return false
	}
	// The low 8 bytes, as in the OpenTelemetry SDKs: sampled when below ratio * 2^63.
	x := binary.BigEndian.Uint64(traceID[8:]) >> 1
	return x < uint64(ratio*float64(1<<63))
}
