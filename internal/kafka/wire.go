// Package kafka is a minimal Apache Kafka producer on the standard library: bootstrap and Metadata, ApiVersions
// negotiation, Produce with record batch v2 (CRC32C, varints, optional gzip), partition-leader routing with
// retries, TLS and SASL (PLAIN, SCRAM-SHA-256/512). It is deliberately produce-only and NOT idempotent: delivery
// is at-least-once (a request whose answer was lost is sent again, which can duplicate its records).
//
// Only the non-flexible ("pre-KIP-482") versions of each API are spoken, which every broker since 0.11 and
// Kafka 4.x still serve: ApiVersions v0, Metadata v1–v8, Produce v3–v8, SaslHandshake v0–v1, SaslAuthenticate v0–v1.
package kafka

import (
	"encoding/binary"
	"errors"
	"math"
)

// API keys used by the producer.
const (
	apiProduce          int16 = 0
	apiMetadata         int16 = 3
	apiSaslHandshake    int16 = 17
	apiApiVersions      int16 = 18
	apiSaslAuthenticate int16 = 36
)

// errShort reports a truncated or malformed message.
var errShort = errors.New("kafka: malformed message (truncated)")

// errTooLarge reports a length field beyond what the message can hold.
var errTooLarge = errors.New("kafka: malformed message (length out of range)")

// buf is an append-only big-endian encoder.
type buf struct{ b []byte }

func (w *buf) int8(v int8)   { w.b = append(w.b, byte(v)) }
func (w *buf) int16(v int16) { w.b = binary.BigEndian.AppendUint16(w.b, uint16(v)) }
func (w *buf) int32(v int32) { w.b = binary.BigEndian.AppendUint32(w.b, uint32(v)) }
func (w *buf) int64(v int64) { w.b = binary.BigEndian.AppendUint64(w.b, uint64(v)) }
func (w *buf) bool(v bool) {
	if v {
		w.b = append(w.b, 1)
	} else {
		w.b = append(w.b, 0)
	}
}

// str writes a non-nullable STRING (int16 length).
func (w *buf) str(s string) {
	w.int16(int16(len(s)))
	w.b = append(w.b, s...)
}

// nullStr writes a NULLABLE_STRING; nil is encoded as length -1.
func (w *buf) nullStr(s *string) {
	if s == nil {
		w.int16(-1)
		return
	}
	w.str(*s)
}

// bytes writes BYTES (int32 length).
func (w *buf) bytes(p []byte) {
	w.int32(int32(len(p)))
	w.b = append(w.b, p...)
}

// varint appends a zig-zag encoded signed varint (the encoding of record fields).
func (w *buf) varint(v int64) { w.b = appendVarint(w.b, v) }

func appendVarint(b []byte, v int64) []byte {
	u := uint64(v<<1) ^ uint64(v>>63)
	for u >= 0x80 {
		b = append(b, byte(u)|0x80)
		u >>= 7
	}
	return append(b, byte(u))
}

// varintLen is the encoded size of v.
func varintLen(v int64) int {
	u := uint64(v<<1) ^ uint64(v>>63)
	n := 1
	for u >= 0x80 {
		u >>= 7
		n++
	}
	return n
}

// rd is a big-endian decoder over one message. The first failure sticks in err; later reads return zero values.
type rd struct {
	b   []byte
	off int
	err error
}

func (r *rd) fail(err error) {
	if r.err == nil {
		r.err = err
	}
}

func (r *rd) remaining() int { return len(r.b) - r.off }

func (r *rd) take(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || n > r.remaining() {
		r.fail(errShort)
		return nil
	}
	p := r.b[r.off : r.off+n]
	r.off += n
	return p
}

func (r *rd) int8() int8 {
	p := r.take(1)
	if p == nil {
		return 0
	}
	return int8(p[0])
}

func (r *rd) int16() int16 {
	p := r.take(2)
	if p == nil {
		return 0
	}
	return int16(binary.BigEndian.Uint16(p))
}

func (r *rd) int32() int32 {
	p := r.take(4)
	if p == nil {
		return 0
	}
	return int32(binary.BigEndian.Uint32(p))
}

func (r *rd) int64() int64 {
	p := r.take(8)
	if p == nil {
		return 0
	}
	return int64(binary.BigEndian.Uint64(p))
}

func (r *rd) bool() bool { return r.int8() != 0 }

// str reads a STRING; a null (-1) string decodes as "".
func (r *rd) str() string {
	n := r.int16()
	if n < 0 {
		if n != -1 {
			r.fail(errTooLarge)
		}
		return ""
	}
	return string(r.take(int(n)))
}

// bytes reads BYTES; null (-1) decodes as nil. The result aliases the message.
func (r *rd) bytes() []byte {
	n := r.int32()
	if n < 0 {
		if n != -1 {
			r.fail(errTooLarge)
		}
		return nil
	}
	return r.take(int(n))
}

// arrayLen reads an ARRAY length and checks that count elements of at least minElem bytes can still follow, so
// a hostile length can never drive an allocation larger than the message itself. Null (-1) decodes as 0.
func (r *rd) arrayLen(minElem int) int {
	n := r.int32()
	if r.err != nil {
		return 0
	}
	if n < 0 {
		if n != -1 {
			r.fail(errTooLarge)
		}
		return 0
	}
	if minElem < 1 {
		minElem = 1
	}
	if int64(n)*int64(minElem) > int64(r.remaining()) {
		r.fail(errTooLarge)
		return 0
	}
	return int(n)
}

// varint reads a zig-zag signed varint of at most 10 bytes.
func (r *rd) varint() int64 {
	if r.err != nil {
		return 0
	}
	var u uint64
	for shift := uint(0); shift < 70; shift += 7 {
		if r.off >= len(r.b) {
			r.fail(errShort)
			return 0
		}
		c := r.b[r.off]
		r.off++
		if shift == 63 && c > 1 {
			r.fail(errTooLarge)
			return 0
		}
		u |= uint64(c&0x7f) << shift
		if c < 0x80 {
			return int64(u>>1) ^ -int64(u&1)
		}
	}
	r.fail(errTooLarge)
	return 0
}

// varintInt32 reads a varint that must fit an int32 (lengths and counts inside records).
func (r *rd) varintInt32() int32 {
	v := r.varint()
	if v < math.MinInt32 || v > math.MaxInt32 {
		r.fail(errTooLarge)
		return 0
	}
	return int32(v)
}
