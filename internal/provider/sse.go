package provider

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"stllm/internal/core"
)

const (
	sseInitialBuf = 4 << 10
	// maxSSEEventBytes bounds one line / one event so a broken upstream cannot exhaust memory.
	maxSSEEventBytes = 32 << 20
	// sseDrainWait bounds the attempt in Close to read the end-of-body marker after [DONE] so
	// that an HTTP/1.1 connection goes back to the pool instead of being torn down.
	sseDrainWait = 50 * time.Millisecond
)

var (
	doneSentinel = []byte("[DONE]")
	errIdle      = errors.New("provider: stream idle timeout")
	errTooLarge  = errors.New("provider: sse event exceeds size limit")
)

// NewSSEStream wraps a response body as a core.Stream.
//
// idle > 0 arms a watchdog that aborts the stream when a read from the upstream blocks for
// longer than idle (time the consumer spends between Recv calls is not counted). cancel may be
// nil; when set it is called on Close and on idle timeout and should abort the underlying
// request. Recv must be called from one goroutine at a time; Close is idempotent and may be
// called concurrently with Recv.
func NewSSEStream(body io.ReadCloser, idle time.Duration, cancel context.CancelFunc) core.Stream {
	return newSSEStream(body, idle, cancel, nil, "", "")
}

func newSSEStream(body io.ReadCloser, idle time.Duration, cancel context.CancelFunc, parent context.Context, provider, secret string) *sseStream {
	s := &sseStream{
		body: body, cancel: cancel, parent: parent, provider: provider, secret: secret,
		idle: idle, base: time.Now(), first: true,
	}
	if idle > 0 {
		s.timer = time.AfterFunc(time.Hour, s.onIdle)
		s.timer.Reset(idle)
	}
	return s
}

type sseStream struct {
	body     io.ReadCloser
	cancel   context.CancelFunc
	parent   context.Context // client context, nil when unknown
	provider string
	secret   string

	// idle watchdog
	idle      time.Duration
	base      time.Time
	timer     *time.Timer
	readStart atomic.Int64 // 0: no read in flight; >0: start of the in-flight read; -1: timed out

	closed    atomic.Bool
	closeOnce sync.Once
	bodyOnce  sync.Once
	sawDone   atomic.Bool // [DONE] seen while the body was not yet at EOF

	// parser state (owned by the Recv goroutine)
	buf       []byte
	r, w      int // unread window is buf[r:w]
	scanned   int // bytes of the window already searched for a line terminator
	skipLF    bool
	first     bool
	rerr      error // pending read error, surfaced once the window is consumed
	err       error // sticky terminal error
	lastEvent string
}

func (s *sseStream) now() int64 { return int64(time.Since(s.base)) + 1 }

func (s *sseStream) closeBody() { s.bodyOnce.Do(func() { _ = s.body.Close() }) }

// onIdle runs on the timer goroutine.
func (s *sseStream) onIdle() {
	if s.closed.Load() {
		return
	}
	rs := s.readStart.Load()
	switch {
	case rs < 0:
		return
	case rs == 0: // consumer is busy, nothing is blocked on the upstream
		s.timer.Reset(s.idle)
		return
	}
	if elapsed := time.Duration(s.now() - rs); elapsed < s.idle {
		s.timer.Reset(s.idle - elapsed)
		return
	}
	if !s.readStart.CompareAndSwap(rs, -1) { // the read finished just now
		s.timer.Reset(s.idle)
		return
	}
	if s.cancel != nil {
		s.cancel()
	}
	s.closeBody() // unblocks the reader even when there is no cancel func
}

func (s *sseStream) read(p []byte) (int, error) {
	if s.idle <= 0 {
		return s.body.Read(p)
	}
	st := s.now()
	s.readStart.Store(st)
	n, err := s.body.Read(p)
	if !s.readStart.CompareAndSwap(st, 0) {
		return 0, errIdle
	}
	return n, err
}

// fill reads more bytes into the window, compacting or growing the buffer as needed.
func (s *sseStream) fill() error {
	if s.rerr != nil {
		return s.rerr
	}
	if s.r == s.w {
		s.r, s.w, s.scanned = 0, 0, 0
	}
	if s.w == len(s.buf) {
		switch {
		case s.r > 0:
			copy(s.buf, s.buf[s.r:s.w])
			s.w -= s.r
			s.r = 0
		case len(s.buf) == 0:
			s.buf = make([]byte, sseInitialBuf)
		case len(s.buf) >= maxSSEEventBytes:
			return errTooLarge
		default:
			nb := make([]byte, min(len(s.buf)*2, maxSSEEventBytes))
			copy(nb, s.buf[:s.w])
			s.buf = nb
		}
	}
	for tries := 0; ; tries++ {
		n, err := s.read(s.buf[s.w:])
		s.w += n
		if err != nil {
			s.rerr = err
			if n > 0 {
				return nil
			}
			return err
		}
		if n > 0 {
			return nil
		}
		if tries >= 100 {
			s.rerr = io.ErrNoProgress
			return s.rerr
		}
	}
}

// readLine returns the next line without its terminator (LF, CRLF or CR). The slice is only
// valid until the next call. At a clean EOF an unterminated last line is returned once.
func (s *sseStream) readLine() ([]byte, error) {
	for {
		if s.skipLF && s.r < s.w {
			if s.buf[s.r] == '\n' {
				s.r++
			}
			s.skipLF = false
		}
		start := s.r + s.scanned
		seg := s.buf[start:s.w]
		nl := bytes.IndexByte(seg, '\n')
		lim := seg
		if nl >= 0 {
			lim = seg[:nl]
		}
		if cr := bytes.IndexByte(lim, '\r'); cr >= 0 {
			line := s.buf[s.r : start+cr]
			s.r, s.scanned, s.skipLF = start+cr+1, 0, true
			return line, nil
		}
		if nl >= 0 {
			line := s.buf[s.r : start+nl]
			s.r, s.scanned = start+nl+1, 0
			return line, nil
		}
		s.scanned = s.w - s.r
		if err := s.fill(); err != nil {
			if err == io.EOF && s.r < s.w {
				line := s.buf[s.r:s.w]
				s.r, s.scanned = s.w, 0
				return line, nil
			}
			return nil, err
		}
	}
}

// Recv returns the next event. Data is a fresh slice the caller may retain.
func (s *sseStream) Recv() (core.StreamEvent, error) {
	if s.err != nil {
		return core.StreamEvent{}, s.err
	}
	if s.closed.Load() {
		return core.StreamEvent{}, s.fail(io.ErrClosedPipe)
	}
	var (
		data    []byte
		hasData bool
		event   string
	)
	for {
		line, err := s.readLine()
		if err != nil {
			if err == io.EOF {
				s.err = io.EOF
				if hasData && !bytes.Equal(data, doneSentinel) {
					// Trailing event without the final blank line.
					return core.StreamEvent{Event: event, Data: data}, nil
				}
				return core.StreamEvent{}, io.EOF
			}
			return core.StreamEvent{}, s.fail(err)
		}
		if s.first {
			s.first = false
			line = bytes.TrimPrefix(line, []byte("\xef\xbb\xbf"))
		}
		if len(line) == 0 { // blank line: dispatch
			if !hasData {
				event = ""
				continue
			}
			if bytes.Equal(data, doneSentinel) {
				s.err = io.EOF
				if s.rerr == nil {
					s.sawDone.Store(true)
				}
				return core.StreamEvent{}, io.EOF
			}
			return core.StreamEvent{Event: event, Data: data}, nil
		}
		if line[0] == ':' { // comment / keep-alive ping
			continue
		}
		name, value := line, []byte(nil)
		if i := bytes.IndexByte(line, ':'); i >= 0 {
			name, value = line[:i], line[i+1:]
			if len(value) > 0 && value[0] == ' ' {
				value = value[1:]
			}
		}
		switch string(name) {
		case "data":
			if len(data)+len(value)+1 > maxSSEEventBytes {
				return core.StreamEvent{}, s.fail(errTooLarge)
			}
			if !hasData {
				hasData = true
				data = make([]byte, len(value))
				copy(data, value)
			} else {
				data = append(data, '\n')
				data = append(data, value...)
			}
		case "event":
			if string(value) != s.lastEvent { // avoids an allocation for repeated names
				s.lastEvent = string(value)
			}
			event = s.lastEvent
		}
		// "id", "retry" and unknown fields are ignored.
	}
}

// fail records and returns the terminal error for a failed read.
func (s *sseStream) fail(err error) error {
	var out *core.Error
	switch {
	case errors.Is(err, errIdle):
		out = timeoutError(s.provider, "上游流式响应空闲超时", errIdle)
	case s.closed.Load():
		out = core.NewError(StatusClientClosed, core.CodeInvalidRequest, "流已关闭")
		out.Provider = s.provider
		out.Cause = context.Canceled
	case errors.Is(err, errTooLarge):
		out = core.NewError(http.StatusBadGateway, core.CodeUpstreamError, prefix(s.provider)+"上游流式事件超过大小上限")
		out.Provider, out.Upstream, out.Cause = s.provider, true, err
	default:
		out = classifyTransport(s.parent, s.provider, s.secret, false, err, phaseStream)
	}
	s.err = out
	return out
}

// Close releases the connection. It is idempotent and safe to call concurrently with Recv.
func (s *sseStream) Close() error {
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		if s.timer != nil {
			s.timer.Stop()
		}
		if s.sawDone.Load() {
			// The parser stopped at [DONE] and will not read again; give the upstream a moment
			// to deliver the end-of-body marker so the connection can be reused.
			abort := time.AfterFunc(sseDrainWait, func() {
				if s.cancel != nil {
					s.cancel()
				}
				s.closeBody()
			})
			var scratch [512]byte
			for i := 0; i < 8; i++ {
				if _, err := s.body.Read(scratch[:]); err != nil {
					break
				}
			}
			abort.Stop()
		}
		if s.cancel != nil {
			s.cancel()
		}
		s.closeBody()
	})
	return nil
}
