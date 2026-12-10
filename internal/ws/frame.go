package ws

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

// Frame opcodes (RFC 6455 section 5.2).
const (
	OpContinuation = 0x0
	OpText         = 0x1
	OpBinary       = 0x2
	OpClose        = 0x8
	OpPing         = 0x9
	OpPong         = 0xA
)

// maxControlPayload is the largest payload a control frame may carry.
const maxControlPayload = 125

// maxHeaderSize is the largest possible frame header: 2 fixed bytes, 8 bytes
// of extended length and a 4 byte masking key.
const maxHeaderSize = 14

// allocChunk bounds how much memory is committed on the strength of a
// declared length alone. Payloads up to this size are allocated in one go;
// larger ones grow geometrically as bytes actually arrive, so a peer cannot
// pin a full maxPayload allocation per connection by sending only a header.
const allocChunk = 1 << 20

var (
	// ErrFrameTooLarge is returned by ReadFrame when a frame declares a
	// payload longer than the caller's limit. Nothing is allocated for it.
	ErrFrameTooLarge = errors.New("websocket: frame payload exceeds limit")
	// ErrProtocol is wrapped by every framing violation ReadFrame detects.
	ErrProtocol = errors.New("websocket: protocol error")
)

// Frame is a single decoded WebSocket frame.
//
// Rsv holds the three reserved bits as a value 0..7 (RSV1 is 0x4, RSV2 is
// 0x2, RSV3 is 0x1). Payload is always the UNMASKED application data; Masked
// and MaskKey describe how the frame is (or was) encoded on the wire.
type Frame struct {
	Fin     bool
	Rsv     byte
	Opcode  byte
	Masked  bool
	MaskKey [4]byte
	Payload []byte
}

// header is a decoded frame header.
type header struct {
	fin    bool
	rsv    byte
	opcode byte
	masked bool
	key    [4]byte
	length int64
}

func isControl(opcode byte) bool { return opcode&0x8 != 0 }

func protoErr(msg string) error { return fmt.Errorf("%w: %s", ErrProtocol, msg) }

// readHeader reads and validates one frame header. It enforces the control
// frame rules, minimal length encoding and a clear most significant bit on
// 64-bit lengths. An io.EOF is returned only when the stream ends exactly on
// a frame boundary; a header cut short yields io.ErrUnexpectedEOF.
func readHeader(r io.Reader, scratch *[maxHeaderSize]byte) (header, error) {
	var h header
	b := scratch[:]
	if _, err := io.ReadFull(r, b[:2]); err != nil {
		return h, err
	}
	h.fin = b[0]&0x80 != 0
	h.rsv = (b[0] >> 4) & 0x7
	h.opcode = b[0] & 0x0F
	h.masked = b[1]&0x80 != 0
	len7 := b[1] & 0x7F

	if isControl(h.opcode) {
		if !h.fin {
			return h, protoErr("fragmented control frame")
		}
		if len7 > maxControlPayload {
			return h, protoErr("control frame payload exceeds 125 bytes")
		}
	}

	ext := 0
	switch len7 {
	case 126:
		ext = 2
	case 127:
		ext = 8
	}
	need := ext
	if h.masked {
		need += 4
	}
	if need > 0 {
		if _, err := io.ReadFull(r, b[2:2+need]); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return h, err
		}
	}
	switch ext {
	case 0:
		h.length = int64(len7)
	case 2:
		n := binary.BigEndian.Uint16(b[2:4])
		if n < 126 {
			return h, protoErr("non-minimal 16-bit length encoding")
		}
		h.length = int64(n)
	case 8:
		n := binary.BigEndian.Uint64(b[2:10])
		if n&(1<<63) != 0 {
			return h, protoErr("64-bit length has the most significant bit set")
		}
		if n < 1<<16 {
			return h, protoErr("non-minimal 64-bit length encoding")
		}
		h.length = int64(n)
	}
	if h.masked {
		copy(h.key[:], b[2+ext:2+ext+4])
	}
	return h, nil
}

// readPayload reads exactly n payload bytes into a freshly allocated slice.
// The caller must already have checked n against its limit.
func readPayload(r io.Reader, n int64) ([]byte, error) {
	if n == 0 {
		return nil, nil
	}
	first := n
	if first > allocChunk {
		first = allocChunk
	}
	p := make([]byte, first)
	read := 0
	for {
		if _, err := io.ReadFull(r, p[read:]); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
		read = len(p)
		if int64(read) == n {
			return p, nil
		}
		next := int64(read) * 2
		if next > n {
			next = n
		}
		np := make([]byte, next)
		copy(np, p)
		p = np
	}
}

// ReadFrame reads exactly one frame from r and returns it with the payload
// unmasked.
//
// It enforces minimal length encoding, a clear most significant bit on 64-bit
// lengths and the control frame rules (FIN set, payload <= 125 bytes); these
// violations return an error wrapping ErrProtocol. A declared payload length
// above maxPayload returns ErrFrameTooLarge before anything is allocated or
// read (maxPayload <= 0 admits only empty frames). It does NOT check the
// reserved bits, the opcode value, the masking direction or frame sequencing;
// Conn does.
//
// io.EOF is returned only when r ends exactly on a frame boundary; a frame
// cut short returns io.ErrUnexpectedEOF.
func ReadFrame(r io.Reader, maxPayload int64) (Frame, error) {
	var scratch [maxHeaderSize]byte
	h, err := readHeader(r, &scratch)
	if err != nil {
		return Frame{}, err
	}
	if maxPayload < 0 {
		maxPayload = 0
	}
	if h.length > maxPayload || uint64(h.length) > uint64(math.MaxInt) {
		return Frame{}, ErrFrameTooLarge
	}
	p, err := readPayload(r, h.length)
	if err != nil {
		return Frame{}, err
	}
	if h.masked {
		maskBytes(h.key, 0, p)
	}
	return Frame{
		Fin:     h.fin,
		Rsv:     h.rsv,
		Opcode:  h.opcode,
		Masked:  h.masked,
		MaskKey: h.key,
		Payload: p,
	}, nil
}

// appendHeader appends a frame header for a payload of n bytes.
func appendHeader(dst []byte, fin bool, rsv, opcode byte, masked bool, key [4]byte, n int) []byte {
	b0 := opcode&0x0F | (rsv&0x7)<<4
	if fin {
		b0 |= 0x80
	}
	var mb byte
	if masked {
		mb = 0x80
	}
	switch {
	case n < 126:
		dst = append(dst, b0, mb|byte(n))
	case n < 1<<16:
		dst = append(dst, b0, mb|126, byte(n>>8), byte(n))
	default:
		dst = append(dst, b0, mb|127)
		dst = binary.BigEndian.AppendUint64(dst, uint64(n))
	}
	if masked {
		dst = append(dst, key[:]...)
	}
	return dst
}

// AppendFrame appends the wire encoding of f to dst and returns the extended
// slice. The length is always minimally encoded. When f.Masked is set the
// payload is masked with f.MaskKey in the output; f.Payload itself is never
// modified. AppendFrame performs no validation, so tests can use it to
// produce deliberately invalid frames (for example an oversized ping).
func AppendFrame(dst []byte, f Frame) []byte {
	dst = appendHeader(dst, f.Fin, f.Rsv, f.Opcode, f.Masked, f.MaskKey, len(f.Payload))
	start := len(dst)
	dst = append(dst, f.Payload...)
	if f.Masked {
		maskBytes(f.MaskKey, 0, dst[start:])
	}
	return dst
}

// maskBytes XORs b in place with the masking key, treating b[0] as the byte
// at offset pos of the masked stream, and returns the offset (mod 4) that
// follows b. Masking and unmasking are the same operation.
func maskBytes(key [4]byte, pos int, b []byte) int {
	end := (pos + len(b)) & 3
	// Byte steps until the key is aligned to offset 0.
	for len(b) > 0 && pos&3 != 0 {
		b[0] ^= key[pos&3]
		b = b[1:]
		pos++
	}
	if len(b) >= 8 {
		k32 := binary.LittleEndian.Uint32(key[:])
		k64 := uint64(k32)<<32 | uint64(k32)
		for len(b) >= 8 {
			binary.LittleEndian.PutUint64(b, binary.LittleEndian.Uint64(b)^k64)
			b = b[8:]
		}
	}
	for i := range b {
		b[i] ^= key[i&3]
	}
	return end
}
