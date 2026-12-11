package kafka

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"sync"
)

// Record is one message. Timestamp is in Unix milliseconds. A nil Key is encoded as a null key.
type Record struct {
	Key       []byte
	Value     []byte
	Timestamp int64
	Headers   []Header
}

// Header is a record header.
type Header struct {
	Key   string
	Value []byte
}

// Compression codecs of the record batch attributes (bits 0–2). Only the two the standard library can produce.
const (
	CompressionNone int8 = 0
	CompressionGzip int8 = 1
)

const (
	batchMagic       = 2
	batchHeaderLen   = 61 // through recordsCount
	batchLenFieldEnd = 12 // baseOffset(8) + batchLength(4)
	batchCRCStart    = 21 // the CRC covers attributes … end
	// maxDecodedBatch bounds what DecodeBatches inflates from one compressed batch.
	maxDecodedBatch = 64 << 20
)

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

var gzipWriters = sync.Pool{New: func() any { return gzip.NewWriter(io.Discard) }}

// recordSize is the encoded size of a record's body (everything after its own length varint).
func recordSize(r *Record, offsetDelta int, tsDelta int64) int {
	n := 1 + varintLen(tsDelta) + varintLen(int64(offsetDelta))
	if r.Key == nil {
		n += varintLen(-1)
	} else {
		n += varintLen(int64(len(r.Key))) + len(r.Key)
	}
	n += varintLen(int64(len(r.Value))) + len(r.Value)
	n += varintLen(int64(len(r.Headers)))
	for i := range r.Headers {
		h := &r.Headers[i]
		n += varintLen(int64(len(h.Key))) + len(h.Key)
		if h.Value == nil {
			n += varintLen(-1)
		} else {
			n += varintLen(int64(len(h.Value))) + len(h.Value)
		}
	}
	return n
}

// EncodedRecordSize is an upper bound of the bytes a record adds to an (uncompressed) batch. Producers use it
// to size batches before encoding.
func EncodedRecordSize(r *Record) int {
	const worstDeltas = 5 + 10 // offset delta + timestamp delta varints at their widest
	n := recordSize(r, 0, 0) + worstDeltas
	return n + varintLen(int64(n))
}

func appendRecord(b []byte, r *Record, offsetDelta int, tsDelta int64) []byte {
	b = appendVarint(b, int64(recordSize(r, offsetDelta, tsDelta)))
	b = append(b, 0) // record attributes: unused
	b = appendVarint(b, tsDelta)
	b = appendVarint(b, int64(offsetDelta))
	if r.Key == nil {
		b = appendVarint(b, -1)
	} else {
		b = appendVarint(b, int64(len(r.Key)))
		b = append(b, r.Key...)
	}
	b = appendVarint(b, int64(len(r.Value)))
	b = append(b, r.Value...)
	b = appendVarint(b, int64(len(r.Headers)))
	for i := range r.Headers {
		h := &r.Headers[i]
		b = appendVarint(b, int64(len(h.Key)))
		b = append(b, h.Key...)
		if h.Value == nil {
			b = appendVarint(b, -1)
		} else {
			b = appendVarint(b, int64(len(h.Value)))
			b = append(b, h.Value...)
		}
	}
	return b
}

// EncodeBatch encodes records as one record batch (magic 2) without producer id / sequence (non-idempotent,
// non-transactional). It returns an error for an empty or oversized record set and for an unknown codec.
func EncodeBatch(records []Record, compression int8) ([]byte, error) {
	if len(records) == 0 {
		return nil, errors.New("kafka: empty record batch")
	}
	if compression != CompressionNone && compression != CompressionGzip {
		return nil, fmt.Errorf("kafka: unsupported compression codec %d", compression)
	}
	baseTS, maxTS := records[0].Timestamp, records[0].Timestamp
	size := 0
	for i := range records {
		if records[i].Timestamp > maxTS {
			maxTS = records[i].Timestamp
		}
		size += EncodedRecordSize(&records[i])
	}
	if size > 1<<30 || len(records) > 1<<24 {
		return nil, errTooLarge
	}
	body := make([]byte, 0, size)
	for i := range records {
		body = appendRecord(body, &records[i], i, records[i].Timestamp-baseTS)
	}
	if compression == CompressionGzip {
		var z bytes.Buffer
		z.Grow(len(body)/3 + 64)
		zw := gzipWriters.Get().(*gzip.Writer)
		zw.Reset(&z)
		_, _ = zw.Write(body)
		_ = zw.Close()
		gzipWriters.Put(zw)
		body = z.Bytes()
	}
	out := make([]byte, batchHeaderLen, batchHeaderLen+len(body))
	be := binary.BigEndian
	be.PutUint64(out[0:], 0)                                                 // baseOffset (assigned by the broker)
	be.PutUint32(out[8:], uint32(batchHeaderLen-batchLenFieldEnd+len(body))) // batchLength
	be.PutUint32(out[12:], 0xffffffff)                                       // partitionLeaderEpoch = -1
	out[16] = batchMagic
	be.PutUint16(out[21:], uint16(compression)) // attributes: codec, CreateTime, not transactional / control
	be.PutUint32(out[23:], uint32(len(records)-1))
	be.PutUint64(out[27:], uint64(baseTS))
	be.PutUint64(out[35:], uint64(maxTS))
	be.PutUint64(out[43:], ^uint64(0)) // producerId = -1
	be.PutUint16(out[51:], 0xffff)     // producerEpoch = -1
	be.PutUint32(out[53:], 0xffffffff) // baseSequence = -1
	be.PutUint32(out[57:], uint32(len(records)))
	out = append(out, body...)
	be.PutUint32(out[17:], crc32.Checksum(out[batchCRCStart:], castagnoli))
	return out, nil
}

// Batch is a decoded record batch.
type Batch struct {
	BaseOffset      int64
	Attributes      int16
	LastOffsetDelta int32
	BaseTimestamp   int64
	MaxTimestamp    int64
	ProducerID      int64
	ProducerEpoch   int16
	BaseSequence    int32
	Records         []Record
}

// DecodeBatches decodes a RECORDS field (a sequence of record batches), verifying magic, lengths and CRC32C of
// each. It is used by tests and the in-process broker fake; the producer itself never reads records.
func DecodeBatches(data []byte) ([]Batch, error) {
	var out []Batch
	for len(data) > 0 {
		if len(data) < batchHeaderLen {
			return nil, errShort
		}
		be := binary.BigEndian
		blen := int64(int32(be.Uint32(data[8:])))
		if blen < batchHeaderLen-batchLenFieldEnd || blen > int64(len(data)-batchLenFieldEnd) {
			return nil, errTooLarge
		}
		total := batchLenFieldEnd + int(blen)
		raw := data[:total]
		data = data[total:]
		if raw[16] != batchMagic {
			return nil, fmt.Errorf("kafka: unsupported record batch magic %d", raw[16])
		}
		if crc32.Checksum(raw[batchCRCStart:], castagnoli) != be.Uint32(raw[17:]) {
			return nil, errors.New("kafka: record batch CRC mismatch")
		}
		b := Batch{
			BaseOffset:      int64(be.Uint64(raw[0:])),
			Attributes:      int16(be.Uint16(raw[21:])),
			LastOffsetDelta: int32(be.Uint32(raw[23:])),
			BaseTimestamp:   int64(be.Uint64(raw[27:])),
			MaxTimestamp:    int64(be.Uint64(raw[35:])),
			ProducerID:      int64(be.Uint64(raw[43:])),
			ProducerEpoch:   int16(be.Uint16(raw[51:])),
			BaseSequence:    int32(be.Uint32(raw[53:])),
		}
		count := int32(be.Uint32(raw[57:]))
		body := raw[batchHeaderLen:]
		switch int8(b.Attributes & 0x07) {
		case CompressionNone:
		case CompressionGzip:
			zr, err := gzip.NewReader(bytes.NewReader(body))
			if err != nil {
				return nil, fmt.Errorf("kafka: gzip batch: %w", err)
			}
			inflated, err := io.ReadAll(io.LimitReader(zr, maxDecodedBatch+1))
			if err != nil {
				return nil, fmt.Errorf("kafka: gzip batch: %w", err)
			}
			if len(inflated) > maxDecodedBatch {
				return nil, errTooLarge
			}
			body = inflated
		default:
			return nil, fmt.Errorf("kafka: unsupported compression codec %d", b.Attributes&0x07)
		}
		// Every record takes at least 7 bytes (length + attributes + 5 one-byte varints).
		if count < 0 || int64(count)*7 > int64(len(body)) {
			return nil, errTooLarge
		}
		r := &rd{b: body}
		b.Records = make([]Record, 0, count)
		for i := int32(0); i < count; i++ {
			rlen := r.varintInt32()
			if r.err != nil {
				return nil, r.err
			}
			if rlen < 0 || int(rlen) > r.remaining() {
				return nil, errTooLarge
			}
			rr := &rd{b: body[r.off : r.off+int(rlen)]}
			r.off += int(rlen)
			_ = rr.int8() // attributes
			rec := Record{Timestamp: b.BaseTimestamp + rr.varint()}
			if delta := rr.varintInt32(); rr.err == nil && delta != i {
				return nil, fmt.Errorf("kafka: record %d has offset delta %d", i, delta)
			}
			if kl := rr.varintInt32(); kl >= 0 {
				rec.Key = append([]byte{}, rr.take(int(kl))...)
			} else if kl != -1 {
				rr.fail(errTooLarge)
			}
			if vl := rr.varintInt32(); vl >= 0 {
				rec.Value = append([]byte{}, rr.take(int(vl))...)
			} else if vl != -1 {
				rr.fail(errTooLarge)
			}
			hn := rr.varintInt32()
			if hn < 0 || int(hn)*2 > rr.remaining() {
				rr.fail(errTooLarge)
				hn = 0
			}
			for j := int32(0); j < hn && rr.err == nil; j++ {
				kl := rr.varintInt32()
				if kl < 0 {
					rr.fail(errTooLarge)
					break
				}
				h := Header{Key: string(rr.take(int(kl)))}
				if vl := rr.varintInt32(); vl >= 0 {
					h.Value = append([]byte{}, rr.take(int(vl))...)
				} else if vl != -1 {
					rr.fail(errTooLarge)
				}
				rec.Headers = append(rec.Headers, h)
			}
			if rr.err != nil {
				return nil, rr.err
			}
			if rr.remaining() != 0 {
				return nil, errors.New("kafka: record has trailing bytes")
			}
			b.Records = append(b.Records, rec)
		}
		if r.remaining() != 0 {
			return nil, errors.New("kafka: record batch has trailing bytes")
		}
		if b.LastOffsetDelta != count-1 {
			return nil, fmt.Errorf("kafka: lastOffsetDelta %d does not match %d records", b.LastOffsetDelta, count)
		}
		out = append(out, b)
	}
	return out, nil
}
