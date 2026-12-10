package provider

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash/crc32"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"stllm/internal/core"
)

// AWS event-stream framing ("application/vnd.amazon.eventstream"), the binary envelope of Bedrock's
// ConverseStream and InvokeModelWithResponseStream responses. One message is
//
//	total length  uint32 BE   (whole message, including this field and both CRCs)
//	headers len   uint32 BE
//	prelude CRC   uint32 BE   CRC-32 (IEEE, the gzip one) of the 8 bytes above
//	headers       name len (1 byte) | name | value type (1 byte) | value
//	payload
//	message CRC   uint32 BE   CRC-32 of everything before it
//
// Header value types: 0 true, 1 false, 2 byte, 3 int16, 4 int32, 5 int64, 6 bytes (uint16 length), 7 string
// (uint16 length), 8 timestamp (int64 ms), 9 uuid (16 bytes). Layout and type codes as documented in
// https://docs.aws.amazon.com/transcribe/latest/dg/streaming-setting-up.html (the encoding is shared by all
// AWS event-stream APIs); the standard headers are :message-type (event | exception | error), :event-type,
// :exception-type, :content-type.

const (
	esPreludeLen  = 12
	esMinMessage  = 16       // prelude + message CRC
	esMaxMessage  = 24 << 20 // AWS caps messages at 16 MiB; allow some slack
	esMaxHeaders  = 128 << 10
	esReadBufSize = 32 << 10
)

var (
	errESPreludeCRC = errors.New("eventstream: prelude checksum mismatch")
	errESMessageCRC = errors.New("eventstream: message checksum mismatch")
	errESLength     = errors.New("eventstream: invalid message length")
	errESHeaders    = errors.New("eventstream: malformed headers")
	errESTruncated  = errors.New("eventstream: stream ended inside a message")
)

// EventStreamMessage is one decoded frame. Header values are rendered as strings whatever their wire type.
type EventStreamMessage struct {
	Headers map[string]string
	Payload []byte
}

// EventStreamDecoder is an incremental (push) decoder: Write bytes as they arrive, call Next until it reports
// no complete message. A checksum or framing error is terminal. The zero value is ready to use.
type EventStreamDecoder struct {
	buf []byte
	off int
	err error
}

// Write appends received bytes. It never fails; errors surface from Next.
func (d *EventStreamDecoder) Write(p []byte) (int, error) {
	if d.err != nil {
		return len(p), nil
	}
	if d.off > 0 && d.off == len(d.buf) {
		d.buf, d.off = d.buf[:0], 0
	} else if d.off > esReadBufSize && d.off > len(d.buf)/2 { // compact once the consumed prefix dominates
		n := copy(d.buf, d.buf[d.off:])
		d.buf, d.off = d.buf[:n], 0
	}
	d.buf = append(d.buf, p...)
	return len(p), nil
}

// Buffered reports how many received bytes are not yet part of a returned message.
func (d *EventStreamDecoder) Buffered() int { return len(d.buf) - d.off }

// Next returns the next complete message. ok is false when more bytes are needed. The payload is a copy.
func (d *EventStreamDecoder) Next() (msg EventStreamMessage, ok bool, err error) {
	if d.err != nil {
		return msg, false, d.err
	}
	avail := d.buf[d.off:]
	if len(avail) < esPreludeLen {
		return msg, false, nil
	}
	total := binary.BigEndian.Uint32(avail[0:4])
	hlen := binary.BigEndian.Uint32(avail[4:8])
	// The prelude checksum is verified before the lengths are trusted, so a corrupted length can neither make
	// the decoder wait for gigabytes nor allocate them.
	if crc32.ChecksumIEEE(avail[:8]) != binary.BigEndian.Uint32(avail[8:12]) {
		d.err = errESPreludeCRC
		return msg, false, d.err
	}
	if total < esMinMessage || total > esMaxMessage || hlen > esMaxHeaders || uint64(hlen)+esMinMessage > uint64(total) {
		d.err = errESLength
		return msg, false, d.err
	}
	if uint64(len(avail)) < uint64(total) {
		return msg, false, nil
	}
	frame := avail[:total]
	if crc32.ChecksumIEEE(frame[:total-4]) != binary.BigEndian.Uint32(frame[total-4:]) {
		d.err = errESMessageCRC
		return msg, false, d.err
	}
	headers, herr := esParseHeaders(frame[esPreludeLen : esPreludeLen+hlen])
	if herr != nil {
		d.err = herr
		return msg, false, d.err
	}
	payload := frame[esPreludeLen+hlen : total-4]
	msg = EventStreamMessage{Headers: headers, Payload: append([]byte(nil), payload...)}
	d.off += int(total)
	return msg, true, nil
}

func esParseHeaders(b []byte) (map[string]string, error) {
	out := make(map[string]string, 4)
	for len(b) > 0 {
		nlen := int(b[0])
		if nlen == 0 || len(b) < 1+nlen+1 {
			return nil, errESHeaders
		}
		name := string(b[1 : 1+nlen])
		typ := b[1+nlen]
		b = b[2+nlen:]
		var val string
		need := func(n int) bool { return len(b) >= n }
		switch typ {
		case 0:
			val = "true"
		case 1:
			val = "false"
		case 2:
			if !need(1) {
				return nil, errESHeaders
			}
			val, b = strconv.Itoa(int(int8(b[0]))), b[1:]
		case 3:
			if !need(2) {
				return nil, errESHeaders
			}
			val, b = strconv.Itoa(int(int16(binary.BigEndian.Uint16(b)))), b[2:]
		case 4:
			if !need(4) {
				return nil, errESHeaders
			}
			val, b = strconv.Itoa(int(int32(binary.BigEndian.Uint32(b)))), b[4:]
		case 5, 8:
			if !need(8) {
				return nil, errESHeaders
			}
			val, b = strconv.FormatInt(int64(binary.BigEndian.Uint64(b)), 10), b[8:]
		case 6, 7:
			if !need(2) {
				return nil, errESHeaders
			}
			l := int(binary.BigEndian.Uint16(b))
			if !need(2 + l) {
				return nil, errESHeaders
			}
			if typ == 7 {
				val = string(b[2 : 2+l])
			} else {
				val = base64.StdEncoding.EncodeToString(b[2 : 2+l])
			}
			b = b[2+l:]
		case 9:
			if !need(16) {
				return nil, errESHeaders
			}
			val, b = base64.StdEncoding.EncodeToString(b[:16]), b[16:]
		default:
			return nil, errESHeaders
		}
		out[name] = val
	}
	return out, nil
}

// EncodeEventStreamMessage frames one message with string-typed headers (used by tests and tools; the gateway
// itself only decodes).
func EncodeEventStreamMessage(headers [][2]string, payload []byte) []byte {
	var hb []byte
	for _, h := range headers {
		hb = append(hb, byte(len(h[0])))
		hb = append(hb, h[0]...)
		hb = append(hb, 7)
		hb = binary.BigEndian.AppendUint16(hb, uint16(len(h[1])))
		hb = append(hb, h[1]...)
	}
	total := esPreludeLen + len(hb) + len(payload) + 4
	out := make([]byte, 0, total)
	out = binary.BigEndian.AppendUint32(out, uint32(total))
	out = binary.BigEndian.AppendUint32(out, uint32(len(hb)))
	out = binary.BigEndian.AppendUint32(out, crc32.ChecksumIEEE(out))
	out = append(out, hb...)
	out = append(out, payload...)
	return binary.BigEndian.AppendUint32(out, crc32.ChecksumIEEE(out))
}

// ---- idle watchdog ----

// idleReader aborts a body whose Read blocks longer than idle (time between Reads is not counted).
type idleReader struct {
	body   io.ReadCloser
	idle   time.Duration
	cancel context.CancelFunc
	timer  *time.Timer
	// state: 0 = no read in flight, 1 = reading, 2 = timed out
	state     atomic.Int32
	closeOnce sync.Once
}

func newIdleReader(body io.ReadCloser, idle time.Duration, cancel context.CancelFunc) *idleReader {
	r := &idleReader{body: body, idle: idle, cancel: cancel}
	if idle > 0 {
		r.timer = time.AfterFunc(time.Hour, r.onIdle)
		r.timer.Stop()
	}
	return r
}

func (r *idleReader) onIdle() {
	if r.state.CompareAndSwap(1, 2) {
		if r.cancel != nil {
			r.cancel()
		}
		r.closeBody()
	}
}

func (r *idleReader) closeBody() { r.closeOnce.Do(func() { _ = r.body.Close() }) }

func (r *idleReader) Read(p []byte) (int, error) {
	if r.timer == nil {
		return r.body.Read(p)
	}
	if !r.state.CompareAndSwap(0, 1) {
		return 0, errIdle
	}
	r.timer.Reset(r.idle)
	n, err := r.body.Read(p)
	r.timer.Stop()
	if !r.state.CompareAndSwap(1, 0) {
		return 0, errIdle
	}
	return n, err
}

func (r *idleReader) Close() error {
	if r.timer != nil {
		r.timer.Stop()
	}
	if r.cancel != nil {
		r.cancel()
	}
	r.closeBody()
	return nil
}

// ---- Bedrock streams ----

// bedrockStream exposes a Bedrock event-stream response as a core.Stream.
//
// ConverseStream: every event frame becomes StreamEvent{Event: <:event-type>, Data: <JSON payload>}.
// InvokeModelWithResponseStream (invoke=true): a "chunk" event carries {"bytes": base64(<model event JSON>)};
// the decoded model event is surfaced as StreamEvent{Event: <its "type">, Data: <JSON>} — for Anthropic models
// exactly the events of the Messages SSE stream.
// Exception frames (:message-type exception / error) end the stream with a classified *core.Error.
type bedrockStream struct {
	rd       *idleReader
	dec      EventStreamDecoder
	invoke   bool
	parent   context.Context
	provider string
	secrets  []string
	buf      []byte
	err      error
	closed   atomic.Bool
}

func newBedrockStream(body io.ReadCloser, idle time.Duration, cancel context.CancelFunc, parent context.Context, provider string, invoke bool, secrets []string) *bedrockStream {
	return &bedrockStream{rd: newIdleReader(body, idle, cancel), invoke: invoke, parent: parent, provider: provider, secrets: secrets}
}

func (s *bedrockStream) Close() error {
	s.closed.Store(true)
	return s.rd.Close()
}

func (s *bedrockStream) fail(err error) error {
	var out *core.Error
	switch {
	case errors.Is(err, errIdle):
		out = timeoutError(s.provider, "上游流式响应空闲超时", errIdle)
	case s.closed.Load():
		out = core.NewError(StatusClientClosed, core.CodeInvalidRequest, "流已关闭")
		out.Provider, out.Cause = s.provider, context.Canceled
	case errors.Is(err, errESPreludeCRC), errors.Is(err, errESMessageCRC), errors.Is(err, errESLength), errors.Is(err, errESHeaders):
		out = core.NewError(http.StatusBadGateway, core.CodeUpstreamError, prefix(s.provider)+"上游流式响应帧校验失败")
		out.Provider, out.Upstream, out.Cause = s.provider, true, err
	case errors.Is(err, errESTruncated):
		out = core.NewError(http.StatusBadGateway, core.CodeUpstreamError, prefix(s.provider)+"上游流式响应中断")
		out.Provider, out.Upstream, out.Cause = s.provider, true, err
	default:
		out = classifyTransport(s.parent, s.provider, "", false, err, phaseStream)
	}
	s.err = out
	return out
}

func (s *bedrockStream) Recv() (core.StreamEvent, error) {
	for {
		if s.err != nil {
			return core.StreamEvent{}, s.err
		}
		if s.closed.Load() {
			return core.StreamEvent{}, s.fail(io.ErrClosedPipe)
		}
		msg, ok, err := s.dec.Next()
		if err != nil {
			return core.StreamEvent{}, s.fail(err)
		}
		if ok {
			ev, skip, eerr := s.event(msg)
			if eerr != nil {
				s.err = eerr
				return core.StreamEvent{}, eerr
			}
			if skip {
				continue
			}
			return ev, nil
		}
		if s.buf == nil {
			s.buf = make([]byte, esReadBufSize)
		}
		n, rerr := s.rd.Read(s.buf)
		if n > 0 {
			_, _ = s.dec.Write(s.buf[:n])
			continue
		}
		if rerr == nil {
			continue
		}
		if rerr == io.EOF {
			if s.dec.Buffered() > 0 {
				return core.StreamEvent{}, s.fail(errESTruncated)
			}
			s.err = io.EOF
			return core.StreamEvent{}, io.EOF
		}
		return core.StreamEvent{}, s.fail(rerr)
	}
}

// event maps one frame to a stream event (skip=true for frames that carry nothing).
func (s *bedrockStream) event(msg EventStreamMessage) (core.StreamEvent, bool, *core.Error) {
	switch msg.Headers[":message-type"] {
	case "exception", "error":
		name := msg.Headers[":exception-type"]
		if name == "" {
			name = msg.Headers[":error-code"]
		}
		text := msg.Headers[":error-message"]
		var doc struct {
			Message  string `json:"message"`
			Message2 string `json:"Message"`
		}
		if json.Unmarshal(msg.Payload, &doc) == nil {
			if doc.Message != "" {
				text = doc.Message
			} else if doc.Message2 != "" {
				text = doc.Message2
			}
		}
		return core.StreamEvent{}, false, awsStreamError(s.provider, name, text, s.secrets)
	}
	typ := msg.Headers[":event-type"]
	if !s.invoke {
		if typ == "" || len(msg.Payload) == 0 {
			return core.StreamEvent{}, true, nil
		}
		return core.StreamEvent{Event: typ, Data: msg.Payload}, false, nil
	}
	if typ != "chunk" {
		return core.StreamEvent{}, true, nil
	}
	var chunk struct {
		Bytes string `json:"bytes"`
	}
	if err := json.Unmarshal(msg.Payload, &chunk); err != nil || chunk.Bytes == "" {
		return core.StreamEvent{}, true, nil
	}
	data, err := base64.StdEncoding.DecodeString(chunk.Bytes)
	if err != nil {
		e := core.NewError(http.StatusBadGateway, core.CodeUpstreamError, prefix(s.provider)+"上游流式响应帧校验失败")
		e.Provider, e.Upstream, e.Cause = s.provider, true, err
		return core.StreamEvent{}, false, e
	}
	var head struct {
		Type string `json:"type"`
	}
	_ = json.Unmarshal(data, &head)
	return core.StreamEvent{Event: head.Type, Data: data}, false, nil
}

// awsStreamError classifies an exception delivered inside an event stream (":exception-type" is the lower
// camel case exception name, e.g. "throttlingException").
func awsStreamError(provider, name, msg string, secrets []string) *core.Error {
	if msg == "" {
		msg = "上游流式响应返回异常"
		if name != "" {
			msg += ": " + name
		}
	}
	status := http.StatusBadGateway
	switch strings.ToLower(name) {
	case "throttlingexception", "toomanyrequestsexception", "servicequotaexceededexception", "modelnotreadyexception":
		status = http.StatusTooManyRequests
	case "validationexception":
		status = http.StatusBadRequest
	case "modeltimeoutexception":
		status = http.StatusRequestTimeout
	case "serviceunavailableexception":
		status = http.StatusServiceUnavailable
	case "internalserverexception":
		status = http.StatusInternalServerError
	case "accessdeniedexception":
		status = http.StatusForbidden
	}
	h := http.Header{}
	if name != "" {
		h.Set("X-Amzn-Errortype", name)
	}
	body, _ := json.Marshal(map[string]string{"message": msg})
	return awsClassify(provider, secrets)(ClassifyError(provider, status, h, body), status, h, body)
}
