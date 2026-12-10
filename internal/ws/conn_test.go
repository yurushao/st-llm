package ws

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

type memStats struct{ total uint64 }

func (m *memStats) read() {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	m.total = ms.TotalAlloc
}

// tcpPair returns two ends of a loopback TCP connection.
func tcpPair(t testing.TB) (a, b net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type res struct {
		c   net.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() {
		c, err := ln.Accept()
		ch <- res{c, err}
	}()
	a, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	r := <-ch
	if r.err != nil {
		t.Fatal(r.err)
	}
	t.Cleanup(func() { a.Close(); r.c.Close() })
	return a, r.c
}

// connPair returns a Conn under test and the raw peer socket that plays the
// other endpoint by writing and reading frames by hand.
func connPair(t testing.TB, isServer bool, maxMsg int64) (*Conn, net.Conn) {
	t.Helper()
	a, b := tcpPair(t)
	return newConn(a, nil, isServer, "", maxMsg), b
}

var testKey = [4]byte{0xA1, 0xB2, 0xC3, 0xD4}

// peerFrame builds a frame as the peer of a Conn must send it: masked when
// the Conn under test is a server.
func peerFrame(connIsServer bool, fin bool, op byte, payload []byte) Frame {
	f := Frame{Fin: fin, Opcode: op, Payload: payload}
	if connIsServer {
		f.Masked = true
		f.MaskKey = testKey
	}
	return f
}

func encode(frames ...Frame) []byte {
	var out []byte
	for _, f := range frames {
		out = AppendFrame(out, f)
	}
	return out
}

func mustWrite(t testing.TB, nc net.Conn, b []byte) {
	t.Helper()
	nc.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := nc.Write(b); err != nil {
		t.Fatalf("peer write: %v", err)
	}
}

func readPeerFrame(t testing.TB, nc net.Conn, max int64) Frame {
	t.Helper()
	nc.SetReadDeadline(time.Now().Add(5 * time.Second))
	f, err := ReadFrame(nc, max)
	if err != nil {
		t.Fatalf("peer read frame: %v", err)
	}
	return f
}

// expectClose reads the next frame on the raw peer socket and checks that it
// is a close frame with the given code, masked as the Conn's role demands.
func expectClose(t testing.TB, nc net.Conn, connIsServer bool, code int) Frame {
	t.Helper()
	f := readPeerFrame(t, nc, 125)
	if f.Opcode != OpClose || !f.Fin {
		t.Fatalf("want close frame, got opcode %#x", f.Opcode)
	}
	if f.Masked == connIsServer {
		t.Fatalf("close frame masked=%v from a Conn with isServer=%v", f.Masked, connIsServer)
	}
	if code == CloseNoStatus {
		if len(f.Payload) != 0 {
			t.Fatalf("want empty close body, got %d bytes", len(f.Payload))
		}
		return f
	}
	if len(f.Payload) < 2 {
		t.Fatalf("close body too short: %d", len(f.Payload))
	}
	if got := int(binary.BigEndian.Uint16(f.Payload)); got != code {
		t.Fatalf("close code %d, want %d", got, code)
	}
	if !utf8.Valid(f.Payload[2:]) {
		t.Fatal("close reason is not UTF-8")
	}
	return f
}

func closeBody(code int, reason string) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(code)), reason...)
}

func TestCloseErrorString(t *testing.T) {
	var err error = &CloseError{Code: 1000, Reason: "bye"}
	if !strings.Contains(err.Error(), "1000") || !strings.Contains(err.Error(), "bye") {
		t.Fatal(err.Error())
	}
	err = &CloseError{Code: 1002, Local: true}
	if !strings.Contains(err.Error(), "1002") {
		t.Fatal(err.Error())
	}
}

func TestProtocolViolations(t *testing.T) {
	sf := func(fin bool, op byte, p []byte) Frame { return peerFrame(true, fin, op, p) } // to a server Conn
	rsv := sf(true, OpText, []byte("x"))
	rsv.Rsv = 0x4
	rsv3 := sf(true, OpBinary, []byte("x"))
	rsv3.Rsv = 0x1
	maskedHdr64 := func(n uint64) []byte { return len64Header(0x82, true, n) }

	tests := []struct {
		name     string
		isServer bool
		maxMsg   int64
		raw      []byte
		code     int
	}{
		{"unmasked client frame", true, 0, encode(Frame{Fin: true, Opcode: OpText, Payload: []byte("hi")}), 1002},
		{"unmasked empty client frame", true, 0, encode(Frame{Fin: true, Opcode: OpBinary}), 1002},
		{"unmasked client ping", true, 0, encode(Frame{Fin: true, Opcode: OpPing}), 1002},
		{"masked server frame", false, 0, encode(Frame{Fin: true, Opcode: OpText, Masked: true, MaskKey: testKey, Payload: []byte("hi")}), 1002},
		{"masked server close", false, 0, encode(Frame{Fin: true, Opcode: OpClose, Masked: true, MaskKey: testKey}), 1002},
		{"rsv1", true, 0, encode(rsv), 1002},
		{"rsv3", true, 0, encode(rsv3), 1002},
		{"fragmented ping", true, 0, encode(sf(false, OpPing, nil)), 1002},
		{"126 byte ping", true, 0, encode(sf(true, OpPing, make([]byte, 126))), 1002},
		{"126 byte close", true, 0, encode(sf(true, OpClose, make([]byte, 126))), 1002},
		{"continuation without start", true, 0, encode(sf(true, OpContinuation, []byte("x"))), 1002},
		{"text mid fragmentation", true, 0, encode(sf(false, OpText, []byte("a")), sf(true, OpText, []byte("b"))), 1002},
		{"binary mid fragmentation", true, 0, encode(sf(false, OpText, nil), sf(true, OpBinary, []byte("b"))), 1002},
		{"unknown data opcode", true, 0, encode(sf(true, 0x3, []byte("x"))), 1002},
		{"unknown control opcode", true, 0, encode(sf(true, 0xB, nil)), 1002},
		{"64-bit length msb set", true, 0, maskedHdr64(1<<63 | 10), 1002},
		{"non-minimal 16-bit length", true, 0, []byte{0x82, 0x80 | 126, 0x00, 0x05, 1, 2, 3, 4, 0, 0, 0, 0, 0}, 1002},
		{"non-minimal 64-bit length", true, 0, maskedHdr64(65535), 1002},
		{"non-minimal 64-bit length client side", false, 0, len64Header(0x82, false, 200), 1002},
		{"declared length over limit", true, 10, encode(sf(true, OpBinary, make([]byte, 11))), 1009},
		{"declared length 1<<40", true, 1024, maskedHdr64(1 << 40), 1009},
		{"declared length max int63", true, 1024, maskedHdr64(1<<63 - 1), 1009},
		{"fragments exceed limit", true, 10, encode(sf(false, OpBinary, make([]byte, 6)), sf(true, OpContinuation, make([]byte, 6))), 1009},
		{"fragments exceed limit, third", true, 10, encode(sf(false, OpText, []byte("aaaaa")), sf(false, OpContinuation, []byte("bbbbb")), sf(false, OpContinuation, []byte("c"))), 1009},
		{"invalid utf8 text", true, 0, encode(sf(true, OpText, []byte{'a', 0xFF, 'b'})), 1007},
		{"invalid utf8 fragmented text", true, 0, encode(sf(false, OpText, []byte{0xE2, 0x82}), sf(true, OpContinuation, []byte{0x28})), 1007},
		{"truncated code point at end", true, 0, encode(sf(true, OpText, []byte{0xE2, 0x82})), 1007},
		{"close 1 byte body", true, 0, encode(sf(true, OpClose, []byte{0x03})), 1002},
		{"close code 1005", true, 0, encode(sf(true, OpClose, closeBody(1005, ""))), 1002},
		{"close code 1006", true, 0, encode(sf(true, OpClose, closeBody(1006, ""))), 1002},
		{"close code 1004", true, 0, encode(sf(true, OpClose, closeBody(1004, ""))), 1002},
		{"close code 1015", true, 0, encode(sf(true, OpClose, closeBody(1015, ""))), 1002},
		{"close code 999", true, 0, encode(sf(true, OpClose, closeBody(999, ""))), 1002},
		{"close code 0", true, 0, encode(sf(true, OpClose, closeBody(0, ""))), 1002},
		{"close code 2999", true, 0, encode(sf(true, OpClose, closeBody(2999, ""))), 1002},
		{"close code 1016", true, 0, encode(sf(true, OpClose, closeBody(1016, ""))), 1002},
		{"close code 5000", true, 0, encode(sf(true, OpClose, closeBody(5000, ""))), 1002},
		{"close invalid utf8 reason", true, 0, encode(sf(true, OpClose, append(closeBody(1000, ""), 0xFF, 0xFE))), 1007},
		{"close invalid utf8 reason client side", false, 0, encode(Frame{Fin: true, Opcode: OpClose, Payload: append(closeBody(1000, ""), 0xC0)}), 1007},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, peer := connPair(t, tc.isServer, tc.maxMsg)
			defer c.Close()
			mustWrite(t, peer, tc.raw)

			var before, after memStats
			before.read()
			start := time.Now()
			_, _, err := c.ReadMessage()
			elapsed := time.Since(start)
			after.read()

			var ce *CloseError
			if !errors.As(err, &ce) {
				t.Fatalf("want *CloseError, got %v", err)
			}
			if !ce.Local || ce.Code != tc.code {
				t.Fatalf("got %+v, want local code %d", ce, tc.code)
			}
			if elapsed > 2*time.Second {
				t.Fatalf("took %v", elapsed)
			}
			if tc.code == CloseMessageTooBig {
				if d := after.total - before.total; d > 256<<10 {
					t.Fatalf("allocated %d bytes while rejecting an oversized frame", d)
				}
			}
			expectClose(t, peer, tc.isServer, tc.code)

			// The error is sticky and writes are refused.
			if _, _, err2 := c.ReadMessage(); err2 != err {
				t.Fatalf("second ReadMessage: %v, want the same error", err2)
			}
			if err := c.WriteMessage(OpText, []byte("x")); !errors.Is(err, ErrCloseSent) {
				t.Fatalf("write after failure: %v", err)
			}
		})
	}
}

func TestFragmentedMessageWithInterleavedPing(t *testing.T) {
	for _, isServer := range []bool{true, false} {
		c, peer := connPair(t, isServer, 0)
		pf := func(fin bool, op byte, p string) Frame { return peerFrame(isServer, fin, op, []byte(p)) }
		mustWrite(t, peer, encode(
			pf(false, OpText, "Hel"),
			pf(true, OpPing, "p1"),
			pf(false, OpContinuation, "lo, "),
			pf(true, OpPong, "unsolicited"),
			pf(false, OpContinuation, ""),
			pf(true, OpContinuation, "world"),
			pf(true, OpBinary, "next"),
		))
		op, p, err := c.ReadMessage()
		if err != nil || op != OpText || string(p) != "Hello, world" {
			t.Fatalf("isServer=%v: got %d %q %v", isServer, op, p, err)
		}
		pong := readPeerFrame(t, peer, 125)
		if pong.Opcode != OpPong || string(pong.Payload) != "p1" || pong.Masked == isServer {
			t.Fatalf("isServer=%v: unexpected pong %+v", isServer, pong)
		}
		op, p, err = c.ReadMessage()
		if err != nil || op != OpBinary || string(p) != "next" {
			t.Fatalf("isServer=%v: got %d %q %v", isServer, op, p, err)
		}
		c.Close()
	}
}

func TestSplitCodePointAcrossFragments(t *testing.T) {
	c, peer := connPair(t, true, 0)
	defer c.Close()
	euro := []byte("€") // E2 82 AC
	mustWrite(t, peer, encode(
		peerFrame(true, false, OpText, append([]byte("price: "), euro[0])),
		peerFrame(true, false, OpContinuation, euro[1:2]),
		peerFrame(true, true, OpContinuation, append(euro[2:3], '!')),
	))
	op, p, err := c.ReadMessage()
	if err != nil || op != OpText || string(p) != "price: €!" {
		t.Fatalf("got %d %q %v", op, p, err)
	}
}

func TestEmptyMessages(t *testing.T) {
	c, peer := connPair(t, true, 0)
	defer c.Close()
	mustWrite(t, peer, encode(
		peerFrame(true, true, OpText, nil),
		peerFrame(true, false, OpBinary, nil),
		peerFrame(true, true, OpContinuation, nil),
	))
	for _, want := range []int{OpText, OpBinary} {
		op, p, err := c.ReadMessage()
		if err != nil || op != want || len(p) != 0 {
			t.Fatalf("got %d %q %v", op, p, err)
		}
	}
}

func TestLengthEncodingsRoundTrip(t *testing.T) {
	sizes := []int{0, 1, 125, 126, 300, 65535, 65536, 70000, writeBufPayload - 1, writeBufPayload, writeBufPayload + 1, 3*writeBufPayload + 5}
	for _, isServer := range []bool{true, false} {
		c, peer := connPair(t, isServer, 0)
		for _, n := range sizes {
			payload := make([]byte, n)
			for i := range payload {
				payload[i] = byte(i*7 + n)
			}
			// Peer -> Conn.
			done := make(chan struct{})
			go func() {
				defer close(done)
				peer.SetWriteDeadline(time.Now().Add(5 * time.Second))
				peer.Write(encode(peerFrame(isServer, true, OpBinary, payload)))
			}()
			op, got, err := c.ReadMessage()
			if err != nil || op != OpBinary || !bytes.Equal(got, payload) {
				t.Fatalf("isServer=%v n=%d: read mismatch (%v)", isServer, n, err)
			}
			<-done

			// Conn -> peer.
			orig := bytes.Clone(payload)
			werr := make(chan error, 1)
			go func() { werr <- c.WriteMessage(OpBinary, payload) }()
			f := readPeerFrame(t, peer, int64(n))
			if err := <-werr; err != nil {
				t.Fatalf("n=%d: write: %v", n, err)
			}
			if !f.Fin || f.Opcode != OpBinary || f.Masked == isServer || !bytes.Equal(f.Payload, payload) {
				t.Fatalf("isServer=%v n=%d: written frame mismatch", isServer, n)
			}
			if !bytes.Equal(payload, orig) {
				t.Fatalf("isServer=%v n=%d: WriteMessage mutated the caller's slice", isServer, n)
			}
		}
		c.Close()
	}
}

func TestFragmentedLargeMessage(t *testing.T) {
	c, peer := connPair(t, true, 0)
	defer c.Close()
	want := make([]byte, 0, 3*allocChunk)
	var frames []Frame
	for i, n := range []int{allocChunk + 100, 5, 70000, allocChunk * 3 / 2} {
		part := bytes.Repeat([]byte{byte('a' + i)}, n)
		want = append(want, part...)
		op := byte(OpContinuation)
		if i == 0 {
			op = OpBinary
		}
		frames = append(frames, peerFrame(true, i == 3, op, part))
	}
	go func() {
		peer.SetWriteDeadline(time.Now().Add(10 * time.Second))
		peer.Write(encode(frames...))
	}()
	op, got, err := c.ReadMessage()
	if err != nil || op != OpBinary || !bytes.Equal(got, want) {
		t.Fatalf("mismatch: op=%d len=%d err=%v", op, len(got), err)
	}
}

func TestMessageExactlyAtLimit(t *testing.T) {
	c, peer := connPair(t, true, 10)
	defer c.Close()
	mustWrite(t, peer, encode(
		peerFrame(true, true, OpBinary, make([]byte, 10)),
		peerFrame(true, false, OpBinary, make([]byte, 4)),
		peerFrame(true, true, OpContinuation, make([]byte, 6)),
	))
	for i := 0; i < 2; i++ {
		if _, p, err := c.ReadMessage(); err != nil || len(p) != 10 {
			t.Fatalf("message %d: len=%d err=%v", i, len(p), err)
		}
	}
}

func TestPeerClose(t *testing.T) {
	tests := []struct {
		name       string
		isServer   bool
		body       []byte
		wantCode   int
		wantReason string
	}{
		{"no body", true, nil, CloseNoStatus, ""},
		{"code only", true, closeBody(1000, ""), 1000, ""},
		{"code and reason", true, closeBody(1000, "bye €"), 1000, "bye €"},
		{"going away", true, closeBody(1001, "shutting down"), 1001, "shutting down"},
		{"going away, client side", false, closeBody(1001, "restart"), 1001, "restart"},
		{"application code", false, closeBody(4001, "app"), 4001, "app"},
		{"registered code", true, closeBody(3000, ""), 3000, ""},
		{"1012", true, closeBody(1012, ""), 1012, ""},
		{"max reason", true, closeBody(1008, strings.Repeat("r", 123)), 1008, strings.Repeat("r", 123)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, peer := connPair(t, tc.isServer, 0)
			defer c.Close()
			mustWrite(t, peer, encode(peerFrame(tc.isServer, true, OpClose, tc.body)))
			_, _, err := c.ReadMessage()
			var ce *CloseError
			if !errors.As(err, &ce) {
				t.Fatalf("want *CloseError, got %v", err)
			}
			if ce.Local || ce.Code != tc.wantCode || ce.Reason != tc.wantReason {
				t.Fatalf("got %+v", ce)
			}
			// The handshake is completed with an echo of the code.
			expectClose(t, peer, tc.isServer, tc.wantCode)
			if _, _, err2 := c.ReadMessage(); err2 != err {
				t.Fatalf("not sticky: %v", err2)
			}
			if err := c.WriteMessage(OpText, nil); !errors.Is(err, ErrCloseSent) {
				t.Fatalf("write after close: %v", err)
			}
			if err := c.WriteClose(CloseNormal, ""); err != nil {
				t.Fatalf("WriteClose after echo: %v", err)
			}
			// Nothing but the single close frame was written.
			c.Close()
			peer.SetReadDeadline(time.Now().Add(5 * time.Second))
			if rest, err := io.ReadAll(peer); len(rest) != 0 {
				t.Fatalf("extra bytes after the close frame: %x (%v)", rest, err)
			}
		})
	}
}

// When this side initiated the close, the peer's answer must not trigger a
// second close frame.
func TestLocalCloseThenPeerClose(t *testing.T) {
	c, peer := connPair(t, false, 0)
	if err := c.WriteClose(CloseNormal, "done"); err != nil {
		t.Fatal(err)
	}
	f := expectClose(t, peer, false, CloseNormal)
	if string(f.Payload[2:]) != "done" {
		t.Fatalf("reason %q", f.Payload[2:])
	}
	// Data frames still in flight before the peer's close are delivered.
	mustWrite(t, peer, encode(Frame{Fin: true, Opcode: OpText, Payload: []byte("late")}, Frame{Fin: true, Opcode: OpClose, Payload: closeBody(1000, "")}))
	if _, p, err := c.ReadMessage(); err != nil || string(p) != "late" {
		t.Fatalf("got %q %v", p, err)
	}
	_, _, err := c.ReadMessage()
	var ce *CloseError
	if !errors.As(err, &ce) || ce.Code != CloseNormal || ce.Local {
		t.Fatalf("got %v", err)
	}
	c.Close()
	peer.SetReadDeadline(time.Now().Add(5 * time.Second))
	if rest, _ := io.ReadAll(peer); len(rest) != 0 {
		t.Fatalf("second close frame written: %x", rest)
	}
}

func TestWriteClose(t *testing.T) {
	t.Run("idempotent and write after close errors", func(t *testing.T) {
		c, peer := connPair(t, true, 0)
		for i := 0; i < 3; i++ {
			if err := c.WriteClose(CloseGoingAway, "bye"); err != nil {
				t.Fatalf("WriteClose #%d: %v", i, err)
			}
		}
		if err := c.WriteMessage(OpText, []byte("x")); !errors.Is(err, ErrCloseSent) {
			t.Fatalf("WriteMessage: %v", err)
		}
		if err := c.WritePing(nil); !errors.Is(err, ErrCloseSent) {
			t.Fatalf("WritePing: %v", err)
		}
		if err := c.WritePong(nil); !errors.Is(err, ErrCloseSent) {
			t.Fatalf("WritePong: %v", err)
		}
		expectClose(t, peer, true, CloseGoingAway)
		c.Close()
		peer.SetReadDeadline(time.Now().Add(5 * time.Second))
		if rest, _ := io.ReadAll(peer); len(rest) != 0 {
			t.Fatalf("more than one close frame: %x", rest)
		}
	})
	t.Run("no status sends empty body", func(t *testing.T) {
		c, peer := connPair(t, false, 0)
		defer c.Close()
		if err := c.WriteClose(CloseNoStatus, "ignored"); err != nil {
			t.Fatal(err)
		}
		expectClose(t, peer, false, CloseNoStatus)
	})
	t.Run("non-wire code becomes 1011", func(t *testing.T) {
		c, peer := connPair(t, true, 0)
		defer c.Close()
		if err := c.WriteClose(CloseAbnormal, ""); err != nil {
			t.Fatal(err)
		}
		expectClose(t, peer, true, CloseInternalError)
	})
	t.Run("reason truncated at a rune boundary", func(t *testing.T) {
		c, peer := connPair(t, true, 0)
		defer c.Close()
		reason := strings.Repeat("a", 122) + "€€€" // 122 + 9 bytes
		if err := c.WriteClose(ClosePolicyViolation, reason); err != nil {
			t.Fatal(err)
		}
		f := expectClose(t, peer, true, ClosePolicyViolation)
		if got := string(f.Payload[2:]); got != strings.Repeat("a", 122) {
			t.Fatalf("reason %q (%d bytes)", got, len(got))
		}
	})
	t.Run("invalid utf8 reason sanitised", func(t *testing.T) {
		c, peer := connPair(t, true, 0)
		defer c.Close()
		if err := c.WriteClose(CloseNormal, "bad\xff"); err != nil {
			t.Fatal(err)
		}
		expectClose(t, peer, true, CloseNormal) // checks UTF-8 validity
	})
}

func TestWriteValidation(t *testing.T) {
	c, _ := connPair(t, true, 0)
	defer c.Close()
	for _, op := range []int{OpContinuation, OpClose, OpPing, OpPong, 3, -1, 256 + OpText} {
		if err := c.WriteMessage(op, nil); err == nil {
			t.Fatalf("WriteMessage accepted opcode %d", op)
		}
	}
	if err := c.WritePing(make([]byte, 126)); err == nil {
		t.Fatal("WritePing accepted 126 bytes")
	}
	if err := c.WritePong(make([]byte, 126)); err == nil {
		t.Fatal("WritePong accepted 126 bytes")
	}
	if err := c.WritePing(make([]byte, 125)); err != nil {
		t.Fatal(err)
	}
}

func TestPingPongHandlers(t *testing.T) {
	c, peer := connPair(t, true, 0)
	defer c.Close()
	var pings, pongs []string
	c.SetPingHandler(func(p []byte) error {
		pings = append(pings, string(p))
		return c.WritePong(append([]byte("custom:"), p...))
	})
	c.SetPongHandler(func(p []byte) error {
		pongs = append(pongs, string(p))
		return nil
	})
	mustWrite(t, peer, encode(
		peerFrame(true, true, OpPing, []byte("a")),
		peerFrame(true, true, OpPong, []byte("b")),
		peerFrame(true, true, OpText, []byte("msg")),
	))
	if _, p, err := c.ReadMessage(); err != nil || string(p) != "msg" {
		t.Fatalf("got %q %v", p, err)
	}
	if len(pings) != 1 || pings[0] != "a" || len(pongs) != 1 || pongs[0] != "b" {
		t.Fatalf("pings=%v pongs=%v", pings, pongs)
	}
	if f := readPeerFrame(t, peer, 125); f.Opcode != OpPong || string(f.Payload) != "custom:a" {
		t.Fatalf("unexpected frame %+v", f)
	}

	// Handler errors surface from ReadMessage and stick; nil restores the
	// default pong.
	boom := errors.New("boom")
	c.SetPongHandler(func([]byte) error { return boom })
	c.SetPingHandler(nil)
	mustWrite(t, peer, encode(peerFrame(true, true, OpPing, []byte("z")), peerFrame(true, true, OpPong, nil)))
	if _, _, err := c.ReadMessage(); err != boom {
		t.Fatalf("got %v", err)
	}
	if f := readPeerFrame(t, peer, 125); f.Opcode != OpPong || string(f.Payload) != "z" {
		t.Fatalf("unexpected frame %+v", f)
	}
	if _, _, err := c.ReadMessage(); err != boom {
		t.Fatalf("not sticky: %v", err)
	}
}

func TestUnexpectedEOF(t *testing.T) {
	tests := map[string][]byte{
		"at frame boundary": nil,
		"mid header":        {0x81},
		"mid payload":       encode(peerFrame(true, true, OpText, []byte("hello")))[:8],
		"mid message":       encode(peerFrame(true, false, OpText, []byte("hello"))),
	}
	for name, raw := range tests {
		t.Run(name, func(t *testing.T) {
			c, peer := connPair(t, true, 0)
			defer c.Close()
			mustWrite(t, peer, raw)
			peer.Close()
			if _, _, err := c.ReadMessage(); err != io.ErrUnexpectedEOF {
				t.Fatalf("got %v", err)
			}
		})
	}
}

func TestCloseUnblocksReadMessage(t *testing.T) {
	for _, pipe := range []bool{false, true} {
		var c *Conn
		if pipe {
			a, b := net.Pipe()
			defer b.Close()
			c = newConn(a, nil, true, "", 0)
		} else {
			c, _ = connPair(t, true, 0)
		}
		errc := make(chan error, 1)
		go func() {
			_, _, err := c.ReadMessage()
			errc <- err
		}()
		time.Sleep(50 * time.Millisecond)
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		if err := c.Close(); err != nil {
			t.Fatalf("second Close: %v", err)
		}
		select {
		case err := <-errc:
			if err == nil {
				t.Fatal("ReadMessage returned nil after Close")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("ReadMessage still blocked after Close")
		}
		if err := c.WriteMessage(OpText, []byte("x")); err == nil {
			t.Fatal("write after Close succeeded")
		}
	}
}

func TestCloseUnblocksWrite(t *testing.T) {
	a, b := net.Pipe() // nobody reads b: writes block
	defer b.Close()
	c := newConn(a, nil, true, "", 0)
	errc := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() { errc <- c.WriteMessage(OpBinary, make([]byte, 1024)) }()
	}
	time.Sleep(50 * time.Millisecond)
	c.Close()
	for i := 0; i < 2; i++ {
		select {
		case err := <-errc:
			if err == nil {
				t.Fatal("blocked write returned nil after Close")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("write still blocked after Close")
		}
	}
}

func TestConcurrentWriters(t *testing.T) {
	for _, isServer := range []bool{true, false} {
		c, peer := connPair(t, isServer, 0)
		const writers, perWriter = 8, 150
		sizes := []int{0, 1, 125, 126, 4000, 70000}

		var wg sync.WaitGroup
		for w := 0; w < writers; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				for i := 0; i < perWriter; i++ {
					n := sizes[(w+i)%len(sizes)]
					p := bytes.Repeat([]byte{byte(w)}, n)
					op := OpBinary
					if i%2 == 0 {
						op = OpText
					}
					if err := c.WriteMessage(op, p); err != nil {
						t.Errorf("writer %d: %v", w, err)
						return
					}
					if i%10 == 0 {
						if err := c.WritePing([]byte{byte(w)}); err != nil {
							t.Errorf("writer %d ping: %v", w, err)
							return
						}
					}
				}
			}(w)
		}
		go func() {
			wg.Wait()
			c.WriteClose(CloseNormal, "")
		}()

		data, pings := 0, 0
		keys := map[[4]byte]bool{}
	loop:
		for {
			f := readPeerFrame(t, peer, 1<<20)
			if !f.Fin || f.Rsv != 0 || f.Masked == isServer {
				t.Fatalf("isServer=%v: bad frame header %+v", isServer, f)
			}
			keys[f.MaskKey] = true
			switch f.Opcode {
			case OpClose:
				break loop
			case OpPing:
				pings++
				if len(f.Payload) != 1 {
					t.Fatalf("corrupt ping")
				}
			case OpText, OpBinary:
				data++
				valid := false
				for _, s := range sizes {
					valid = valid || len(f.Payload) == s
				}
				if !valid {
					t.Fatalf("unexpected payload size %d", len(f.Payload))
				}
				for _, b := range f.Payload {
					if b != f.Payload[0] {
						t.Fatal("interleaved frame payload")
					}
				}
			default:
				t.Fatalf("unexpected opcode %#x", f.Opcode)
			}
		}
		if data != writers*perWriter || pings != writers*perWriter/10 {
			t.Fatalf("isServer=%v: data=%d pings=%d", isServer, data, pings)
		}
		if isServer && len(keys) != 1 {
			t.Fatal("server frames carried mask keys")
		}
		if !isServer && len(keys) < data/2 {
			t.Fatalf("client mask keys not varying: %d distinct over %d frames", len(keys), data)
		}
		c.Close()
	}
}

func TestMaskingOnTheWire(t *testing.T) {
	payload := []byte("the same payload every time, long enough to be visible")

	// Client frames are masked, with a different key each time.
	c, peer := connPair(t, false, 0)
	keys := map[[4]byte]bool{}
	for i := 0; i < 20; i++ {
		if err := c.WriteMessage(OpText, payload); err != nil {
			t.Fatal(err)
		}
		// Inspect the raw bytes: mask bit set, plaintext absent.
		raw := make([]byte, 2+4+len(payload))
		peer.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.ReadFull(peer, raw); err != nil {
			t.Fatal(err)
		}
		if raw[0] != 0x81 || raw[1] != 0x80|byte(len(payload)) {
			t.Fatalf("unexpected header % x", raw[:2])
		}
		if bytes.Contains(raw, payload[:16]) {
			t.Fatal("client frame carries plaintext")
		}
		f, err := ReadFrame(bytes.NewReader(raw), 1024)
		if err != nil || !bytes.Equal(f.Payload, payload) {
			t.Fatalf("unmask mismatch: %v", err)
		}
		keys[f.MaskKey] = true
	}
	if len(keys) < 18 {
		t.Fatalf("only %d distinct mask keys in 20 frames", len(keys))
	}
	c.Close()

	// Server frames are not masked.
	s, peer2 := connPair(t, true, 0)
	defer s.Close()
	if err := s.WriteMessage(OpText, payload); err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 2+len(payload))
	peer2.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(peer2, raw); err != nil {
		t.Fatal(err)
	}
	if raw[0] != 0x81 || raw[1] != byte(len(payload)) || !bytes.Equal(raw[2:], payload) {
		t.Fatalf("server frame is not plain: % x", raw[:2])
	}
}

func TestWriteTimeout(t *testing.T) {
	c, peer := connPair(t, true, 0)
	_ = peer // never reads
	c.SetWriteTimeout(150 * time.Millisecond)

	readErr := make(chan error, 1)
	go func() {
		_, _, err := c.ReadMessage()
		readErr <- err
	}()

	msg := make([]byte, 1<<20)
	start := time.Now()
	var err error
	for i := 0; i < 4096 && err == nil; i++ {
		err = c.WriteMessage(OpBinary, msg)
	}
	if err == nil {
		t.Fatal("writes to a non-reading peer never failed")
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("want a timeout error, got %v", err)
	}
	if el := time.Since(start); el > 10*time.Second {
		t.Fatalf("took %v", el)
	}
	// The failure is permanent and tears the connection down, which also
	// releases the reader.
	if err2 := c.WriteMessage(OpBinary, []byte("x")); err2 == nil {
		t.Fatal("write after a failed write succeeded")
	}
	select {
	case err := <-readErr:
		if err == nil {
			t.Fatal("ReadMessage returned nil")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ReadMessage not released after the write failure")
	}
}

func TestWriteDeadline(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	c := newConn(a, nil, false, "", 0)
	defer c.Close()
	if err := c.SetWriteDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	err := c.WriteMessage(OpText, []byte("nobody reads this"))
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("want a timeout error, got %v", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("deadline not honoured")
	}
}

// A protocol failure must not hang ReadMessage when the peer does not read
// and another writer is holding the write lock.
func TestFailDoesNotHangBehindBlockedWriter(t *testing.T) {
	a, b := net.Pipe()
	c := newConn(a, nil, true, "", 0)
	defer c.Close()
	defer b.Close()

	writeErr := make(chan error, 1)
	go func() { writeErr <- c.WriteMessage(OpBinary, make([]byte, 16)) }() // blocks: nobody reads yet
	time.Sleep(50 * time.Millisecond)

	go b.Write(encode(Frame{Fin: true, Opcode: OpText, Payload: []byte("unmasked")}))
	start := time.Now()
	_, _, err := c.ReadMessage()
	var ce *CloseError
	if !errors.As(err, &ce) || !ce.Local || ce.Code != CloseProtocolError {
		t.Fatalf("got %v", err)
	}
	if el := time.Since(start); el > closeWriteTimeout+3*time.Second {
		t.Fatalf("ReadMessage took %v", el)
	}
	c.Close()
	if err := <-writeErr; err == nil {
		t.Fatal("blocked write returned nil")
	}
}

func TestReadDeadline(t *testing.T) {
	c, _ := connPair(t, true, 0)
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	_, _, err := c.ReadMessage()
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("got %v", err)
	}
}

func TestAccessors(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	c := newConn(a, nil, true, "proto", 0)
	defer c.Close()
	if !c.IsServer() || c.Subprotocol() != "proto" || c.NetConn() != a || c.maxMsg != defaultMaxMessageBytes {
		t.Fatal("accessor mismatch")
	}
}

// BenchmarkRelay measures one hop of a relay: a client Conn writes masked
// frames over loopback TCP and a server Conn reads them.
func BenchmarkRelay(b *testing.B) {
	for _, size := range []int{256, 4096, 65536} {
		b.Run(sizeName(size), func(b *testing.B) {
			ca, sa := tcpPair(b)
			client := newConn(ca, nil, false, "", 0)
			server := newConn(sa, nil, true, "", 0)
			defer client.Close()
			defer server.Close()
			msg := make([]byte, size)
			done := make(chan struct{})
			go func() {
				defer close(done)
				for i := 0; i < b.N; i++ {
					if _, _, err := server.ReadMessage(); err != nil {
						b.Error(err)
						return
					}
				}
			}()
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := client.WriteMessage(OpBinary, msg); err != nil {
					b.Fatal(err)
				}
			}
			<-done
		})
	}
}

func sizeName(n int) string {
	if n >= 1024 {
		return strconv.Itoa(n/1024) + "KiB"
	}
	return strconv.Itoa(n) + "B"
}

// A peer must not be able to keep ReadMessage busy forever with empty fragments.
func TestFragmentFloodIsRejected(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	c := newConn(server, bufio.NewReader(server), true, "", 1<<20)
	defer c.Close()
	go func() {
		key := [4]byte{1, 2, 3, 4}
		buf := AppendFrame(nil, Frame{Fin: false, Opcode: OpText, Masked: true, MaskKey: key})
		cont := AppendFrame(nil, Frame{Fin: false, Opcode: OpContinuation, Masked: true, MaskKey: key})
		for i := 0; i < maxFragments+8; i++ {
			buf = append(buf, cont...)
		}
		_, _ = client.Write(buf)
	}()
	go func() { _, _ = io.Copy(io.Discard, client) }()
	_, _, err := c.ReadMessage()
	var ce *CloseError
	if !errors.As(err, &ce) || ce.Code != ClosePolicyViolation || !ce.Local {
		t.Fatalf("want a local 1008 close, got %v", err)
	}
}
