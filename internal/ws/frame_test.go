package ws

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math/rand"
	"net"
	"testing"
	"time"
	"unicode/utf8"
)

func naiveMask(key [4]byte, pos int, b []byte) {
	for i := range b {
		b[i] ^= key[(pos+i)&3]
	}
}

func TestMaskBytes(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	key := [4]byte{0xDE, 0xAD, 0xBE, 0xEF}
	for n := 0; n < 70; n++ {
		for pos := 0; pos < 4; pos++ {
			src := make([]byte, n)
			rng.Read(src)
			want := bytes.Clone(src)
			naiveMask(key, pos, want)
			got := bytes.Clone(src)
			next := maskBytes(key, pos, got)
			if !bytes.Equal(got, want) {
				t.Fatalf("n=%d pos=%d: mismatch", n, pos)
			}
			if next != (pos+n)&3 {
				t.Fatalf("n=%d pos=%d: next=%d", n, pos, next)
			}
		}
	}
	// Chunked masking must equal one-shot masking.
	src := make([]byte, 1000)
	rng.Read(src)
	want := bytes.Clone(src)
	naiveMask(key, 0, want)
	got := bytes.Clone(src)
	pos := 0
	for _, cut := range [][2]int{{0, 3}, {3, 10}, {10, 501}, {501, 1000}} {
		pos = maskBytes(key, pos, got[cut[0]:cut[1]])
	}
	if !bytes.Equal(got, want) {
		t.Fatal("chunked masking mismatch")
	}
}

func TestAppendFrameDoesNotMutate(t *testing.T) {
	payload := []byte("do not touch this payload, please")
	orig := bytes.Clone(payload)
	f := Frame{Fin: true, Opcode: OpText, Masked: true, MaskKey: [4]byte{9, 8, 7, 6}, Payload: payload}
	enc := AppendFrame(nil, f)
	if !bytes.Equal(payload, orig) {
		t.Fatal("AppendFrame mutated the payload")
	}
	if bytes.Contains(enc, orig) {
		t.Fatal("masked frame contains the plaintext payload")
	}
	got, err := ReadFrame(bytes.NewReader(enc), 1024)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Masked || got.MaskKey != f.MaskKey || !bytes.Equal(got.Payload, orig) {
		t.Fatalf("round trip mismatch: %+v", got)
	}
	// Appending to an existing prefix keeps the prefix.
	enc2 := AppendFrame([]byte("prefix"), f)
	if !bytes.Equal(enc2[:6], []byte("prefix")) || !bytes.Equal(enc2[6:], enc) {
		t.Fatal("AppendFrame did not append")
	}
}

func TestFrameRoundTripLengths(t *testing.T) {
	for _, n := range []int{0, 1, 125, 126, 127, 65535, 65536, 70000, allocChunk, allocChunk + 1, 3*allocChunk + 17} {
		for _, masked := range []bool{false, true} {
			p := make([]byte, n)
			for i := range p {
				p[i] = byte(i * 31)
			}
			f := Frame{Fin: true, Opcode: OpBinary, Masked: masked, Payload: p}
			if masked {
				f.MaskKey = [4]byte{1, 2, 3, 4}
			}
			enc := AppendFrame(nil, f)
			wantHdr := 2
			switch {
			case n >= 65536:
				wantHdr += 8
			case n >= 126:
				wantHdr += 2
			}
			if masked {
				wantHdr += 4
			}
			if len(enc) != wantHdr+n {
				t.Fatalf("n=%d masked=%v: encoded len %d, want %d", n, masked, len(enc), wantHdr+n)
			}
			got, err := ReadFrame(bytes.NewReader(enc), int64(n))
			if err != nil {
				t.Fatalf("n=%d masked=%v: %v", n, masked, err)
			}
			if !got.Fin || got.Opcode != OpBinary || got.Masked != masked || !bytes.Equal(got.Payload, p) {
				t.Fatalf("n=%d masked=%v: round trip mismatch", n, masked)
			}
			if n > 0 {
				if _, err := ReadFrame(bytes.NewReader(enc), int64(n-1)); !errors.Is(err, ErrFrameTooLarge) {
					t.Fatalf("n=%d: want ErrFrameTooLarge, got %v", n, err)
				}
			}
		}
	}
}

func len64Header(b0 byte, masked bool, n uint64) []byte {
	mb := byte(127)
	if masked {
		mb |= 0x80
	}
	out := []byte{b0, mb}
	out = binary.BigEndian.AppendUint64(out, n)
	if masked {
		out = append(out, 1, 2, 3, 4)
	}
	return out
}

func TestReadFrameErrors(t *testing.T) {
	tests := []struct {
		name string
		data []byte
		max  int64
		want error
	}{
		{"empty stream", nil, 100, io.EOF},
		{"one byte", []byte{0x81}, 100, io.ErrUnexpectedEOF},
		{"truncated ext length", []byte{0x82, 126, 0x01}, 100, io.ErrUnexpectedEOF},
		{"truncated mask", []byte{0x82, 0x81, 1, 2}, 100, io.ErrUnexpectedEOF},
		{"truncated payload", []byte{0x82, 0x05, 1, 2}, 100, io.ErrUnexpectedEOF},
		{"missing payload", []byte{0x82, 0x05}, 100, io.ErrUnexpectedEOF},
		{"non-minimal 16", []byte{0x82, 126, 0x00, 0x7D}, 1 << 20, ErrProtocol},
		{"non-minimal 64", len64Header(0x82, false, 65535), 1 << 20, ErrProtocol},
		{"msb set", len64Header(0x82, false, 1<<63|5), 1 << 20, ErrProtocol},
		{"fragmented ping", []byte{0x09, 0x00}, 100, ErrProtocol},
		{"fragmented close", []byte{0x08, 0x00}, 100, ErrProtocol},
		{"ping 126", []byte{0x89, 126, 0x00, 0x7E}, 1 << 20, ErrProtocol},
		{"pong 64-bit", len64Header(0x8A, false, 70000), 1 << 20, ErrProtocol},
		{"too large 7-bit", []byte{0x82, 0x05, 1, 2, 3, 4, 5}, 4, ErrFrameTooLarge},
		{"too large 64-bit", len64Header(0x82, true, 1<<40), 1 << 20, ErrFrameTooLarge},
		{"too large max int63", len64Header(0x82, false, 1<<63-1), 1 << 20, ErrFrameTooLarge},
		{"negative max", []byte{0x82, 0x01, 1}, -5, ErrFrameTooLarge},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ReadFrame(bytes.NewReader(tc.data), tc.max)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	// Empty frame is fine with a zero limit.
	if f, err := ReadFrame(bytes.NewReader([]byte{0x82, 0x00}), 0); err != nil || len(f.Payload) != 0 {
		t.Fatalf("empty frame with zero limit: %v", err)
	}
}

// A huge declared length under the cap must not be allocated up front when
// the bytes never arrive.
func TestReadFrameLazyAllocation(t *testing.T) {
	hdr := len64Header(0x82, false, 1<<30)
	if _, err := ReadFrame(bytes.NewReader(hdr), 1<<31); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("got %v", err)
	}
	var before, after memStats
	before.read()
	for i := 0; i < 8; i++ {
		ReadFrame(bytes.NewReader(hdr), 1<<31)
	}
	after.read()
	if d := after.total - before.total; d > 8*(allocChunk+64<<10) {
		t.Fatalf("allocated %d bytes for 8 truncated frames", d)
	}
}

// ---------------------------------------------------------------------------
// Fuzzing

func fuzzSeeds() [][]byte {
	k := [4]byte{0x11, 0x22, 0x33, 0x44}
	big := make([]byte, 70000)
	for i := range big {
		big[i] = byte(i)
	}
	seeds := [][]byte{
		AppendFrame(nil, Frame{Fin: true, Opcode: OpText, Payload: []byte("hello")}),
		AppendFrame(nil, Frame{Fin: true, Opcode: OpText, Masked: true, MaskKey: k, Payload: []byte("hello")}),
		AppendFrame(nil, Frame{Fin: false, Opcode: OpText, Masked: true, MaskKey: k, Payload: []byte("he")}),
		AppendFrame(nil, Frame{Fin: true, Opcode: OpContinuation, Masked: true, MaskKey: k, Payload: []byte("llo")}),
		AppendFrame(nil, Frame{Fin: true, Opcode: OpBinary, Masked: true, MaskKey: k, Payload: make([]byte, 300)}),
		AppendFrame(nil, Frame{Fin: true, Opcode: OpBinary, Masked: true, MaskKey: k, Payload: big}),
		AppendFrame(nil, Frame{Fin: true, Opcode: OpBinary, Payload: big}),
		AppendFrame(nil, Frame{Fin: true, Opcode: OpPing, Masked: true, MaskKey: k, Payload: []byte("ping")}),
		AppendFrame(nil, Frame{Fin: true, Opcode: OpPong, Masked: true, MaskKey: k}),
		AppendFrame(nil, Frame{Fin: true, Opcode: OpClose, Masked: true, MaskKey: k, Payload: []byte{0x03, 0xE8, 'b', 'y', 'e'}}),
		AppendFrame(nil, Frame{Fin: true, Opcode: OpClose, Masked: true, MaskKey: k, Payload: []byte{0x03}}),
		AppendFrame(nil, Frame{Fin: true, Rsv: 4, Opcode: OpText, Masked: true, MaskKey: k, Payload: []byte("x")}),
		AppendFrame(nil, Frame{Fin: true, Opcode: 0x3, Masked: true, MaskKey: k}),
		AppendFrame(nil, Frame{Fin: false, Opcode: OpPing, Masked: true, MaskKey: k}),
		AppendFrame(nil, Frame{Fin: true, Opcode: OpPing, Masked: true, MaskKey: k, Payload: make([]byte, 126)}),
		AppendFrame(nil, Frame{Fin: true, Opcode: OpText, Masked: true, MaskKey: k, Payload: []byte{0xFF, 0xFE}}),
		{0x82, 126, 0x00, 0x05, 1, 2, 3, 4, 5},
		len64Header(0x82, true, 1<<63),
		len64Header(0x82, true, 1<<40),
		len64Header(0x82, false, 100),
		{0x81},
		{},
	}
	// A multi-frame stream.
	var stream []byte
	stream = AppendFrame(stream, Frame{Fin: false, Opcode: OpText, Masked: true, MaskKey: k, Payload: []byte("a")})
	stream = AppendFrame(stream, Frame{Fin: true, Opcode: OpPing, Masked: true, MaskKey: k, Payload: []byte("p")})
	stream = AppendFrame(stream, Frame{Fin: true, Opcode: OpContinuation, Masked: true, MaskKey: k, Payload: []byte("b")})
	stream = AppendFrame(stream, Frame{Fin: true, Opcode: OpClose, Masked: true, MaskKey: k, Payload: []byte{0x03, 0xE9}})
	return append(seeds, stream)
}

func FuzzReadFrame(f *testing.F) {
	for _, s := range fuzzSeeds() {
		f.Add(s, uint32(1<<17))
		f.Add(s, uint32(4))
	}
	f.Fuzz(func(t *testing.T, data []byte, limit uint32) {
		max := int64(limit % (1 << 18))
		fr, err := ReadFrame(bytes.NewReader(data), max)
		if err != nil {
			return
		}
		if int64(len(fr.Payload)) > max {
			t.Fatalf("payload %d exceeds cap %d", len(fr.Payload), max)
		}
		if int64(cap(fr.Payload)) > max {
			t.Fatalf("payload capacity %d exceeds cap %d", cap(fr.Payload), max)
		}
		if isControl(fr.Opcode) && (!fr.Fin || len(fr.Payload) > 125) {
			t.Fatalf("invalid control frame accepted: %+v", fr)
		}
		if !fr.Masked && fr.MaskKey != [4]byte{} {
			t.Fatal("unmasked frame with a mask key")
		}
		enc := AppendFrame(nil, fr)
		// Only minimal encodings are accepted, so re-encoding must
		// reproduce the consumed input byte for byte.
		if len(enc) > len(data) || !bytes.Equal(enc, data[:len(enc)]) {
			t.Fatal("re-encoding differs from the input")
		}
		fr2, err := ReadFrame(bytes.NewReader(enc), max)
		if err != nil {
			t.Fatalf("re-parse failed: %v", err)
		}
		if fr2.Fin != fr.Fin || fr2.Rsv != fr.Rsv || fr2.Opcode != fr.Opcode ||
			fr2.Masked != fr.Masked || fr2.MaskKey != fr.MaskKey || !bytes.Equal(fr2.Payload, fr.Payload) {
			t.Fatalf("re-parsed frame differs: %+v vs %+v", fr, fr2)
		}
	})
}

// memConn is an in-memory net.Conn: reads come from a fixed byte stream and
// writes are discarded.
type memConn struct {
	r      *bytes.Reader
	wrote  int
	closed bool
}

func (m *memConn) Read(p []byte) (int, error) {
	if m.closed {
		return 0, net.ErrClosed
	}
	return m.r.Read(p)
}

func (m *memConn) Write(p []byte) (int, error) {
	if m.closed {
		return 0, net.ErrClosed
	}
	m.wrote += len(p)
	return len(p), nil
}
func (m *memConn) Close() error                     { m.closed = true; return nil }
func (m *memConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (m *memConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (m *memConn) SetDeadline(time.Time) error      { return nil }
func (m *memConn) SetReadDeadline(time.Time) error  { return nil }
func (m *memConn) SetWriteDeadline(time.Time) error { return nil }

func FuzzConnRead(f *testing.F) {
	for _, s := range fuzzSeeds() {
		f.Add(s, true)
		f.Add(s, false)
	}
	f.Fuzz(func(t *testing.T, data []byte, server bool) {
		const max = 1 << 16
		mc := &memConn{r: bytes.NewReader(data)}
		c := newConn(mc, nil, server, "", max)
		for i := 0; ; i++ {
			if i > len(data) {
				t.Fatal("ReadMessage returned more messages than input bytes")
			}
			op, p, err := c.ReadMessage()
			if err != nil {
				_, _, err2 := c.ReadMessage()
				if err2 != err {
					t.Fatalf("error not sticky: %v then %v", err, err2)
				}
				var ce *CloseError
				if errors.As(err, &ce) {
					if ce.Local && ce.Code != CloseProtocolError && ce.Code != CloseInvalidPayload && ce.Code != CloseMessageTooBig {
						t.Fatalf("unexpected local close code %d", ce.Code)
					}
					if !ce.Local && ce.Code != CloseNoStatus && !validWireCode(ce.Code) {
						t.Fatalf("invalid peer close code surfaced: %d", ce.Code)
					}
					if !utf8.ValidString(ce.Reason) {
						t.Fatal("close reason is not valid UTF-8")
					}
					if mc.wrote == 0 {
						t.Fatal("no close frame written")
					}
				}
				return
			}
			if op != OpText && op != OpBinary {
				t.Fatalf("unexpected opcode %d", op)
			}
			if len(p) > max {
				t.Fatalf("message of %d bytes exceeds the limit", len(p))
			}
			if op == OpText && !utf8.Valid(p) {
				t.Fatal("invalid UTF-8 text message delivered")
			}
		}
	})
}

func BenchmarkMaskBytes(b *testing.B) {
	buf := make([]byte, 16<<10)
	key := [4]byte{1, 2, 3, 4}
	b.SetBytes(int64(len(buf)))
	for i := 0; i < b.N; i++ {
		maskBytes(key, 0, buf)
	}
}
