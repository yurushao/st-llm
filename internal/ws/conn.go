// Package ws is a dependency-free RFC 6455 WebSocket implementation: the
// server-side opening handshake (Accept), the client-side opening handshake
// (Dial) and message I/O on the resulting Conn.
//
// No extensions are supported. permessage-deflate is never offered and never
// accepted, and a frame with any reserved bit set fails the connection with
// close code 1002.
//
// A Conn owns no goroutines. The caller runs one reader goroutine calling
// ReadMessage, may write from any number of goroutines, and must always call
// Close when done with the connection (also after ReadMessage has returned a
// *CloseError): the Conn itself closes the underlying connection only when a
// write fails.
package ws

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// Close codes (RFC 6455 section 7.4.1).
const (
	CloseNormal          = 1000
	CloseGoingAway       = 1001
	CloseProtocolError   = 1002
	CloseUnsupportedData = 1003
	CloseNoStatus        = 1005
	CloseAbnormal        = 1006
	CloseInvalidPayload  = 1007
	ClosePolicyViolation = 1008
	CloseMessageTooBig   = 1009
	CloseInternalError   = 1011
	CloseTryAgainLater   = 1013
)

const (
	// defaultMaxMessageBytes is the message size limit used when the
	// caller does not set one.
	defaultMaxMessageBytes = 16 << 20
	// readBufSize is the bufio.Reader size used for connections that do
	// not inherit a reader from the HTTP server.
	readBufSize = 8 << 10
	// writeBufPayload is the most payload sent together with the frame
	// header in the first write of a frame.
	writeBufPayload = 32 << 10
	// closeWriteTimeout bounds the close frames the read side sends on its
	// own (close echo, protocol failure), including the wait for the
	// write lock.
	closeWriteTimeout = 2 * time.Second
	// maxCloseReason is the longest close reason that fits a control
	// frame next to the two byte status code.
	maxCloseReason = maxControlPayload - 2
)

// maxFragments bounds the number of frames one message may be split into.
const maxFragments = 1 << 16

// ErrCloseSent is returned by WriteMessage, WritePing and WritePong once a
// close frame has been sent on the connection.
var ErrCloseSent = errors.New("websocket: close frame already sent")

// errWriteBusy reports that the write lock could not be obtained in time.
var errWriteBusy = errors.New("websocket: write lock busy")

// CloseError is returned by ReadMessage when the peer sent a close frame
// (Code as received; CloseNoStatus when the frame had no body) or when this
// side failed the connection because the peer violated the protocol (Code is
// the code this side sent and Local is true).
type CloseError struct {
	Code   int
	Reason string
	Local  bool
}

// Error implements error.
func (e *CloseError) Error() string {
	s := "websocket: close " + strconv.Itoa(e.Code)
	if e.Local {
		s = "websocket: connection failed locally with close " + strconv.Itoa(e.Code)
	}
	if e.Reason != "" {
		s += ": " + e.Reason
	}
	return s
}

var writeBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, maxHeaderSize+writeBufPayload)
		return &b
	},
}

// Conn is a WebSocket connection produced by Accept or Dial.
type Conn struct {
	conn        net.Conn
	br          *bufio.Reader
	isServer    bool
	subprotocol string
	maxMsg      int64

	// Read side: touched only by the single reader goroutine.
	readErr error
	hdr     [maxHeaderSize]byte
	ctl     [maxControlPayload]byte

	pingHandler atomic.Pointer[func([]byte) error]
	pongHandler atomic.Pointer[func([]byte) error]

	// Write side. wlock is a mutex that can be acquired with a timeout;
	// the fields below it are guarded by it.
	wlock     chan struct{}
	writeErr  error
	closeSent bool
	maskBuf   [128]byte
	maskOff   int

	writeTimeout atomic.Int64

	// dmu guards the write deadline bookkeeping. It is separate from wlock
	// so SetWriteDeadline can interrupt a write that is in flight.
	dmu          sync.Mutex
	userDeadline time.Time
	deadlineSet  bool

	closeOnce sync.Once
	closeErr  error
}

func newConn(nc net.Conn, br *bufio.Reader, isServer bool, subprotocol string, maxMsg int64) *Conn {
	if maxMsg <= 0 {
		maxMsg = defaultMaxMessageBytes
	}
	if uint64(maxMsg) > uint64(math.MaxInt) {
		maxMsg = math.MaxInt
	}
	if br == nil {
		br = bufio.NewReaderSize(nc, readBufSize)
	}
	c := &Conn{
		conn:        nc,
		br:          br,
		isServer:    isServer,
		subprotocol: subprotocol,
		maxMsg:      maxMsg,
		wlock:       make(chan struct{}, 1),
	}
	c.maskOff = len(c.maskBuf)
	return c
}

// Subprotocol returns the negotiated subprotocol, or "" when there is none.
func (c *Conn) Subprotocol() string { return c.subprotocol }

// IsServer reports whether this is the server end of the connection (the one
// produced by Accept).
func (c *Conn) IsServer() bool { return c.isServer }

// NetConn returns the underlying network connection. Reading from or writing
// to it directly corrupts the WebSocket stream; it is exposed for tests.
func (c *Conn) NetConn() net.Conn { return c.conn }

// SetPingHandler installs a function called from inside ReadMessage for every
// ping received. It replaces the default behaviour of answering with a pong
// carrying the same payload, so a handler that wants the peer answered must
// call WritePong itself. The payload is a private copy. A non-nil error fails
// ReadMessage with that error. Passing nil restores the default.
func (c *Conn) SetPingHandler(h func(payload []byte) error) {
	if h == nil {
		c.pingHandler.Store(nil)
		return
	}
	c.pingHandler.Store(&h)
}

// SetPongHandler installs a function called from inside ReadMessage for every
// pong received (the default is to ignore pongs). The payload is a private
// copy. A non-nil error fails ReadMessage with that error. Passing nil
// restores the default.
func (c *Conn) SetPongHandler(h func(payload []byte) error) {
	if h == nil {
		c.pongHandler.Store(nil)
		return
	}
	c.pongHandler.Store(&h)
}

// SetReadDeadline sets the deadline for reads on the underlying connection.
// A read that times out leaves the frame stream in an undefined position, so
// the resulting error is permanent: every later ReadMessage returns it.
func (c *Conn) SetReadDeadline(t time.Time) error { return c.conn.SetReadDeadline(t) }

// SetWriteDeadline sets an absolute deadline that applies to subsequent
// writes (and interrupts one in flight). The zero time removes it. When a
// write timeout is also set (SetWriteTimeout), each write uses whichever
// deadline comes first.
func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.dmu.Lock()
	defer c.dmu.Unlock()
	c.userDeadline = t
	c.deadlineSet = !t.IsZero()
	return c.conn.SetWriteDeadline(t)
}

// SetWriteTimeout sets a per-write timeout: every frame written afterwards
// (including the automatic pong and close replies sent by ReadMessage) must
// complete within d or the write fails. Zero or a negative value disables it.
// This is what bounds backpressure from a peer that stops reading.
//
// A write that fails, by timeout or otherwise, may have put a partial frame
// on the wire, so the Conn then closes the underlying connection; this also
// unblocks a pending ReadMessage.
func (c *Conn) SetWriteTimeout(d time.Duration) {
	if d < 0 {
		d = 0
	}
	c.writeTimeout.Store(int64(d))
}

// Close closes the underlying connection immediately, without sending a close
// frame. It is idempotent and safe to call concurrently with ReadMessage and
// the Write methods, which it unblocks.
func (c *Conn) Close() error {
	c.closeOnce.Do(func() { c.closeErr = c.conn.Close() })
	return c.closeErr
}

// ---------------------------------------------------------------------------
// Reading

// ReadMessage returns the next complete data message (OpText or OpBinary)
// with its fragments assembled. It must not be called concurrently with
// itself. The returned payload is owned by the caller; no internal buffer is
// reused across calls.
//
// Control frames, including ones interleaved between the fragments of a
// message, are handled internally. A ping is answered with a pong carrying
// the same payload unless a ping handler is set. A pong is passed to the pong
// handler if one is set and ignored otherwise. A close frame completes the
// closing handshake (the peer's code is echoed in a close frame unless this
// side already sent one) and yields a *CloseError carrying the peer's code
// and reason, with Code set to CloseNoStatus when the frame had no body.
//
// When the peer violates the protocol this side sends a close frame with the
// matching code (best effort, bounded by a short deadline) and returns a
// *CloseError with Local set:
//
//   - 1002: a reserved bit set; an unknown opcode; an unmasked frame received
//     by a server or a masked frame received by a client; a control frame
//     that is fragmented or longer than 125 bytes; a continuation frame with
//     no message in progress or a new data frame while one is; a 64-bit
//     length with the most significant bit set or a non-minimal length
//     encoding; a close frame with a 1 byte body or with a status code that
//     may not appear on the wire (below 1000, 1004, 1005, 1006, 1015,
//     1016-2999, 5000 and above).
//   - 1007: a text message that is not valid UTF-8 (the assembled message is
//     validated, so a code point may span fragments), or a close frame whose
//     reason is not valid UTF-8.
//   - 1009: a message whose assembled size, or a frame whose declared length,
//     exceeds the configured maximum. The declared length is checked before
//     anything is allocated.
//
// Every error is permanent: once ReadMessage has returned an error, later
// calls return the same one. A connection that ends without a close frame
// returns io.ErrUnexpectedEOF. The caller still has to call Close.
func (c *Conn) ReadMessage() (op int, payload []byte, err error) {
	if c.readErr != nil {
		return 0, nil, c.readErr
	}
	op, payload, err = c.readMessage()
	if err != nil {
		c.readErr = err
		return 0, nil, err
	}
	return op, payload, nil
}

func (c *Conn) readMessage() (int, []byte, error) {
	var (
		msgOp   int
		buf     []byte
		started bool
		frames  int
	)
	for {
		h, err := readHeader(c.br, &c.hdr)
		if err != nil {
			if errors.Is(err, ErrProtocol) {
				return 0, nil, c.fail(CloseProtocolError, "malformed frame header")
			}
			return 0, nil, readIOErr(err)
		}
		if h.rsv != 0 {
			return 0, nil, c.fail(CloseProtocolError, "reserved bits set")
		}
		if h.masked != c.isServer {
			if c.isServer {
				return 0, nil, c.fail(CloseProtocolError, "unmasked client frame")
			}
			return 0, nil, c.fail(CloseProtocolError, "masked server frame")
		}

		switch h.opcode {
		case OpPing, OpPong, OpClose:
			if err := c.handleControl(h); err != nil {
				return 0, nil, err
			}
			continue
		case OpContinuation:
			if !started {
				return 0, nil, c.fail(CloseProtocolError, "continuation without a message")
			}
		case OpText, OpBinary:
			if started {
				return 0, nil, c.fail(CloseProtocolError, "data frame inside a fragmented message")
			}
			started = true
			msgOp = int(h.opcode)
		default:
			return 0, nil, c.fail(CloseProtocolError, "unknown opcode")
		}

		// A message cannot be made of an unbounded number of (possibly empty) fragments: that would keep
		// this call busy forever without ever delivering anything or tripping the size limit.
		if frames++; frames > maxFragments {
			return 0, nil, c.fail(ClosePolicyViolation, "too many fragments")
		}

		// Checked before any allocation; maxMsg fits an int.
		if h.length > c.maxMsg-int64(len(buf)) {
			return 0, nil, c.fail(CloseMessageTooBig, "message too big")
		}

		if h.fin && buf == nil {
			// Unfragmented message: read straight into the result.
			buf, err = readPayload(c.br, h.length)
			if err != nil {
				return 0, nil, readIOErr(err)
			}
			if h.masked {
				maskBytes(h.key, 0, buf)
			}
		} else {
			start := len(buf)
			buf, err = appendPayload(c.br, buf, int(h.length))
			if err != nil {
				return 0, nil, readIOErr(err)
			}
			if h.masked {
				maskBytes(h.key, 0, buf[start:])
			}
		}

		if h.fin {
			if msgOp == OpText && !utf8.Valid(buf) {
				return 0, nil, c.fail(CloseInvalidPayload, "invalid UTF-8 in text message")
			}
			if buf == nil {
				buf = []byte{}
			}
			return msgOp, buf, nil
		}
		if buf == nil {
			// Marks "a fragment has been consumed" for the fast path
			// check above even when that fragment was empty.
			buf = []byte{}
		}
	}
}

// appendPayload reads n more bytes onto buf, committing at most allocChunk
// bytes of new capacity ahead of the data that has actually arrived.
func appendPayload(r io.Reader, buf []byte, n int) ([]byte, error) {
	for n > 0 {
		step := n
		if step > allocChunk {
			step = allocChunk
		}
		buf = slices.Grow(buf, step)
		l := len(buf)
		buf = buf[:l+step]
		if _, err := io.ReadFull(r, buf[l:]); err != nil {
			return nil, err
		}
		n -= step
	}
	return buf, nil
}

// readIOErr normalises a transport error seen while reading frames. The
// stream ending without a close frame is never a clean end.
func readIOErr(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

// handleControl consumes and processes the control frame described by h. A
// nil result means reading continues.
func (c *Conn) handleControl(h header) error {
	p := c.ctl[:h.length]
	if _, err := io.ReadFull(c.br, p); err != nil {
		return readIOErr(err)
	}
	if h.masked {
		maskBytes(h.key, 0, p)
	}
	switch h.opcode {
	case OpPing:
		if hp := c.pingHandler.Load(); hp != nil {
			return (*hp)(bytes.Clone(p))
		}
		if err := c.writeFrame(OpPong, p, 0); err != nil && !errors.Is(err, ErrCloseSent) {
			return err
		}
		return nil
	case OpPong:
		if hp := c.pongHandler.Load(); hp != nil {
			return (*hp)(bytes.Clone(p))
		}
		return nil
	}

	// Close.
	code, reason := CloseNoStatus, ""
	switch {
	case len(p) == 1:
		return c.fail(CloseProtocolError, "close frame with a 1 byte body")
	case len(p) >= 2:
		code = int(binary.BigEndian.Uint16(p))
		if !validWireCode(code) {
			return c.fail(CloseProtocolError, "invalid close code")
		}
		if !utf8.Valid(p[2:]) {
			return c.fail(CloseInvalidPayload, "invalid UTF-8 in close reason")
		}
		reason = string(p[2:])
	}
	// Complete the closing handshake by echoing the status code. This is
	// a no-op when this side already sent its close frame.
	_ = c.writeClose(code, "", closeWriteTimeout)
	return &CloseError{Code: code, Reason: reason}
}

// fail sends a close frame for a protocol violation (best effort) and
// returns the error ReadMessage reports from then on.
func (c *Conn) fail(code int, reason string) error {
	_ = c.writeClose(code, reason, closeWriteTimeout)
	return &CloseError{Code: code, Reason: reason, Local: true}
}

// validWireCode reports whether a close status code may appear in a close
// frame.
func validWireCode(code int) bool {
	switch {
	case code >= 1000 && code <= 1014:
		return code != 1004 && code != CloseNoStatus && code != CloseAbnormal
	case code >= 3000 && code <= 4999:
		return true
	}
	return false
}

// ---------------------------------------------------------------------------
// Writing

// WriteMessage writes payload as one unfragmented data frame; op must be
// OpText or OpBinary. It is safe for concurrent use with every other Write
// method. On the client side the frame is masked with a fresh random key and
// the masking is applied to an internal buffer: payload is never modified.
// It returns ErrCloseSent once a close frame has been sent.
//
// Text payloads are not validated; sending valid UTF-8 is the caller's
// responsibility.
func (c *Conn) WriteMessage(op int, payload []byte) error {
	if op != OpText && op != OpBinary {
		return fmt.Errorf("websocket: WriteMessage: invalid opcode %d", op)
	}
	return c.writeFrame(byte(op), payload, 0)
}

// WritePing writes a ping frame. The payload must not exceed 125 bytes.
func (c *Conn) WritePing(payload []byte) error {
	if len(payload) > maxControlPayload {
		return errors.New("websocket: ping payload exceeds 125 bytes")
	}
	return c.writeFrame(OpPing, payload, 0)
}

// WritePong writes a pong frame. The payload must not exceed 125 bytes.
func (c *Conn) WritePong(payload []byte) error {
	if len(payload) > maxControlPayload {
		return errors.New("websocket: pong payload exceeds 125 bytes")
	}
	return c.writeFrame(OpPong, payload, 0)
}

// WriteClose sends a close frame. Only the first close frame on a connection
// is sent: later calls, and calls made after ReadMessage already answered the
// peer's close, are no-ops that return nil.
//
// CloseNoStatus sends a frame with an empty body. Any other code that may not
// appear on the wire (for example CloseAbnormal) is sent as
// CloseInternalError. The reason is truncated to 123 bytes at a UTF-8
// boundary and invalid UTF-8 in it is replaced.
//
// WriteClose does not close the connection: keep calling ReadMessage until it
// reports the peer's close (or a deadline expires), then call Close.
func (c *Conn) WriteClose(code int, reason string) error {
	return c.writeClose(code, reason, 0)
}

func (c *Conn) writeClose(code int, reason string, bound time.Duration) error {
	var arr [maxControlPayload]byte
	body := arr[:0]
	if code != CloseNoStatus {
		if !validWireCode(code) {
			code = CloseInternalError
		}
		body = binary.BigEndian.AppendUint16(body, uint16(code))
		body = append(body, truncateReason(reason)...)
	}
	err := c.writeFrame(OpClose, body, bound)
	if errors.Is(err, errWriteBusy) {
		return nil
	}
	return err
}

// truncateReason returns reason as valid UTF-8 of at most 123 bytes, cut at a
// code point boundary.
func truncateReason(reason string) string {
	if !utf8.ValidString(reason) {
		reason = string(bytes.ToValidUTF8([]byte(reason), []byte("�")))
	}
	if len(reason) <= maxCloseReason {
		return reason
	}
	n := maxCloseReason
	for n > 0 && !utf8.RuneStart(reason[n]) {
		n--
	}
	return reason[:n]
}

// lock acquires the write lock. With bound > 0 it gives up after that long
// and returns false.
func (c *Conn) lock(bound time.Duration) bool {
	select {
	case c.wlock <- struct{}{}:
		return true
	default:
	}
	if bound <= 0 {
		c.wlock <- struct{}{}
		return true
	}
	t := time.NewTimer(bound)
	defer t.Stop()
	select {
	case c.wlock <- struct{}{}:
		return true
	case <-t.C:
		return false
	}
}

func (c *Conn) unlock() { <-c.wlock }

// writeFrame writes one complete frame under the write lock. bound, when
// positive, additionally limits both the wait for the lock and the write
// itself; it is used for the frames the read side sends on its own.
func (c *Conn) writeFrame(opcode byte, payload []byte, bound time.Duration) error {
	if !c.lock(bound) {
		return errWriteBusy
	}
	defer c.unlock()

	if c.writeErr != nil {
		return c.writeErr
	}
	if c.closeSent {
		if opcode == OpClose {
			return nil
		}
		return ErrCloseSent
	}
	if opcode == OpClose {
		c.closeSent = true
	}
	c.armWriteDeadline(bound)
	if err := c.writeLocked(opcode, payload); err != nil {
		// Part of a frame may be on the wire: the stream is unusable.
		c.writeErr = err
		_ = c.Close()
		return err
	}
	return nil
}

// armWriteDeadline sets the deadline for the write about to happen.
func (c *Conn) armWriteDeadline(bound time.Duration) {
	d := time.Duration(c.writeTimeout.Load())
	if bound > 0 && (d <= 0 || bound < d) {
		d = bound
	}
	c.dmu.Lock()
	defer c.dmu.Unlock()
	var dl time.Time
	if d > 0 {
		dl = time.Now().Add(d)
	}
	if !c.userDeadline.IsZero() && (dl.IsZero() || c.userDeadline.Before(dl)) {
		dl = c.userDeadline
	}
	if dl.IsZero() && !c.deadlineSet {
		return // nothing set, nothing to clear
	}
	_ = c.conn.SetWriteDeadline(dl)
	c.deadlineSet = !dl.IsZero()
}

// nextMaskKey returns four fresh random bytes, drawing from crypto/rand in
// batches to keep the per-frame cost low.
func (c *Conn) nextMaskKey() (key [4]byte, err error) {
	if c.maskOff+4 > len(c.maskBuf) {
		if _, err = rand.Read(c.maskBuf[:]); err != nil {
			return key, err
		}
		c.maskOff = 0
	}
	copy(key[:], c.maskBuf[c.maskOff:])
	c.maskOff += 4
	return key, nil
}

// writeLocked encodes and writes one frame. The header always travels in the
// same write as the start of the payload. Small and medium frames are a
// single write from a pooled buffer. A large unmasked frame writes the rest
// of the payload straight from the caller's slice; a large masked frame is
// masked chunk by chunk through the pooled buffer.
func (c *Conn) writeLocked(opcode byte, payload []byte) error {
	masked := !c.isServer
	var key [4]byte
	if masked {
		var err error
		if key, err = c.nextMaskKey(); err != nil {
			return err
		}
	}

	bp := writeBufPool.Get().(*[]byte)
	defer writeBufPool.Put(bp)
	buf := appendHeader((*bp)[:0], true, 0, opcode, masked, key, len(payload))
	hl := len(buf)
	first := len(payload)
	if room := cap(buf) - hl; first > room {
		first = room
	}
	buf = append(buf, payload[:first]...)
	pos := 0
	if masked {
		pos = maskBytes(key, 0, buf[hl:])
	}
	if _, err := c.conn.Write(buf); err != nil {
		return err
	}
	rest := payload[first:]
	if len(rest) == 0 {
		return nil
	}
	if !masked {
		_, err := c.conn.Write(rest)
		return err
	}
	for len(rest) > 0 {
		n := len(rest)
		if n > cap(buf) {
			n = cap(buf)
		}
		buf = buf[:n]
		copy(buf, rest[:n])
		pos = maskBytes(key, pos, buf)
		if _, err := c.conn.Write(buf); err != nil {
			return err
		}
		rest = rest[n:]
	}
	return nil
}
