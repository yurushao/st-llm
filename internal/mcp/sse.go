package mcp

import (
	"bufio"
	"bytes"
	"errors"
	"io"
)

// sseEvent is one server-sent event.
type sseEvent struct {
	Event string
	Data  []byte
}

// errSSETooLarge is returned when one event (or the whole stream, for bounded readers) exceeds the limit.
var errSSETooLarge = errors.New("mcp: 上游响应超过大小上限")

// sseReader parses a text/event-stream body. budget bounds the bytes read in total (<= 0: only maxEvent
// applies, used for long-lived streams); maxEvent bounds one event.
type sseReader struct {
	br       *bufio.Reader
	budget   int64
	bounded  bool
	maxEvent int
}

func newSSEReader(r io.Reader, budget int64, maxEvent int) *sseReader {
	return &sseReader{br: bufio.NewReaderSize(r, 16<<10), budget: budget, bounded: budget > 0, maxEvent: maxEvent}
}

// next returns the next event that carries data. io.EOF at a clean end of stream.
func (s *sseReader) next() (sseEvent, error) {
	var ev sseEvent
	var data bytes.Buffer
	hasData := false
	for {
		line, err := s.line(data.Len())
		if err != nil {
			return sseEvent{}, err
		}
		if len(line) == 0 { // dispatch
			if !hasData {
				ev = sseEvent{}
				continue
			}
			ev.Data = bytes.TrimSuffix(data.Bytes(), []byte{'\n'})
			return ev, nil
		}
		if line[0] == ':' {
			continue // comment / keep-alive
		}
		field, value := line, []byte(nil)
		if i := bytes.IndexByte(line, ':'); i >= 0 {
			field, value = line[:i], line[i+1:]
			if len(value) > 0 && value[0] == ' ' {
				value = value[1:]
			}
		}
		switch string(field) {
		case "event":
			ev.Event = string(value)
		case "data":
			hasData = true
			data.Write(value)
			data.WriteByte('\n')
		}
	}
}

// line reads one line without its terminator (LF, CRLF), enforcing the size limits.
func (s *sseReader) line(pending int) ([]byte, error) {
	var out []byte
	for {
		frag, err := s.br.ReadSlice('\n')
		if s.bounded {
			s.budget -= int64(len(frag))
			if s.budget < 0 {
				return nil, errSSETooLarge
			}
		}
		if pending+len(out)+len(frag) > s.maxEvent {
			return nil, errSSETooLarge
		}
		switch {
		case err == nil:
			if out == nil {
				out = frag
			} else {
				out = append(out, frag...)
			}
			out = bytes.TrimSuffix(out, []byte{'\n'})
			return bytes.TrimSuffix(out, []byte{'\r'}), nil
		case errors.Is(err, bufio.ErrBufferFull):
			out = append(out, frag...)
		default:
			if errors.Is(err, io.EOF) && len(out)+len(frag) > 0 {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
	}
}
