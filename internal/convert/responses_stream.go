package convert

import (
	"errors"
	"io"

	"stllm/internal/core"
)

// respTool is one function call being assembled from chat tool_call deltas.
type respTool struct {
	chatIndex   int64
	outputIndex int
	itemID      string
	callID      string
	name        string
	args        []byte
	pending     []byte // argument bytes received before the item could be announced (name still unknown)
	announced   bool
}

// ResponsesStream converts an OpenAI chat.completion.chunk stream into Responses API stream events.
// It is not safe for concurrent use (Close may be called concurrently with Recv, like every core.Stream).
type ResponsesStream struct {
	src core.Stream
	rc  *ResponsesContext
	q   eventQueue
	seq int64

	// UsageFallback supplies usage when the upstream stream reported none (called once, at the end).
	UsageFallback func() core.Usage

	started   bool
	done      bool
	err       error
	output    []any // finished and in-flight items, by output_index
	finish    string
	usage     *core.Usage
	final     map[string]any
	nextIndex int

	// open items
	reasonIdx  int // -1 when no reasoning item is open
	reasonID   string
	reasonText []byte
	msgIdx     int // -1 when no message item is open
	msgID      string
	msgText    []byte
	tools      []*respTool
}

// ChatToResponsesStream wraps an OpenAI-format chat stream. rc.ID / rc.CreatedAt identify the response.
func ChatToResponsesStream(src core.Stream, rc *ResponsesContext) *ResponsesStream {
	if rc.ID == "" {
		rc.ID = NewResponseID()
	}
	return &ResponsesStream{src: src, rc: rc, reasonIdx: -1, msgIdx: -1}
}

func (s *ResponsesStream) Close() error { return s.src.Close() }

// Response returns the final Response object once the stream completed (response.completed / response.incomplete
// was produced), else nil. The map must not be modified.
func (s *ResponsesStream) Response() map[string]any { return s.final }

func (s *ResponsesStream) Recv() (core.StreamEvent, error) {
	for {
		if ev, ok := s.q.pop(); ok {
			return ev, nil
		}
		if s.err != nil {
			return core.StreamEvent{}, s.err
		}
		if s.done {
			return core.StreamEvent{}, io.EOF
		}
		ev, err := s.src.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) {
				s.finalize()
				s.done = true
				continue
			}
			s.err = err
			continue
		}
		if herr := s.handle(ev); herr != nil {
			s.err = herr
		}
	}
}

// emit queues one event, stamping type and sequence_number.
func (s *ResponsesStream) emit(typ string, fields map[string]any) {
	fields["type"] = typ
	fields["sequence_number"] = s.seq
	s.seq++
	s.q.push(typ, fields)
}

func (s *ResponsesStream) snapshot(status string) map[string]any {
	r := s.rc.skeleton(status)
	out := make([]any, 0, len(s.output))
	for _, it := range s.output {
		if it != nil {
			out = append(out, it)
		}
	}
	r["output"] = out
	return r
}

func (s *ResponsesStream) start() {
	if s.started {
		return
	}
	s.started = true
	s.emit("response.created", map[string]any{"response": s.rc.skeleton("in_progress")})
	s.emit("response.in_progress", map[string]any{"response": s.rc.skeleton("in_progress")})
}

func (s *ResponsesStream) allocIndex() int {
	i := s.nextIndex
	s.nextIndex++
	s.output = append(s.output, nil)
	return i
}

func (s *ResponsesStream) closeReasoning() {
	if s.reasonIdx < 0 {
		return
	}
	text := string(s.reasonText)
	part := map[string]any{"type": "summary_text", "text": text}
	s.emit("response.reasoning_summary_text.done", map[string]any{"item_id": s.reasonID, "output_index": s.reasonIdx, "summary_index": 0, "text": text})
	s.emit("response.reasoning_summary_part.done", map[string]any{"item_id": s.reasonID, "output_index": s.reasonIdx, "summary_index": 0, "part": part})
	item := reasoningItem(s.reasonID, text)
	s.output[s.reasonIdx] = item
	s.emit("response.output_item.done", map[string]any{"output_index": s.reasonIdx, "item": item})
	s.reasonIdx, s.reasonText = -1, nil
}

func (s *ResponsesStream) closeMessage(status string) {
	if s.msgIdx < 0 {
		return
	}
	text := string(s.msgText)
	part := map[string]any{"type": "output_text", "text": text, "annotations": []any{}, "logprobs": []any{}}
	s.emit("response.output_text.done", map[string]any{"item_id": s.msgID, "output_index": s.msgIdx, "content_index": 0, "text": text, "logprobs": []any{}})
	s.emit("response.content_part.done", map[string]any{"item_id": s.msgID, "output_index": s.msgIdx, "content_index": 0, "part": part})
	item := map[string]any{"id": s.msgID, "type": "message", "status": status, "role": "assistant", "content": []any{part}}
	s.output[s.msgIdx] = item
	s.emit("response.output_item.done", map[string]any{"output_index": s.msgIdx, "item": item})
	s.msgIdx, s.msgText = -1, nil
}

func (s *ResponsesStream) announceTool(t *respTool) {
	if t.announced {
		return
	}
	t.announced = true
	s.closeReasoning()
	s.closeMessage("completed")
	t.outputIndex = s.allocIndex()
	t.itemID = newItemID("fc_")
	if t.callID == "" {
		t.callID = "call_" + randHex(12)
	}
	item := functionCallItem(t.itemID, "in_progress", t.callID, t.name, "")
	s.output[t.outputIndex] = item
	s.emit("response.output_item.added", map[string]any{"output_index": t.outputIndex, "item": item})
	if len(t.pending) > 0 {
		s.emit("response.function_call_arguments.delta", map[string]any{"item_id": t.itemID, "output_index": t.outputIndex, "delta": string(t.pending)})
		t.pending = nil
	}
}

func (s *ResponsesStream) closeTools(status string) {
	for _, t := range s.tools {
		s.announceTool(t)
		args := string(t.args)
		if args == "" {
			args = "{}"
		}
		s.emit("response.function_call_arguments.done", map[string]any{"item_id": t.itemID, "output_index": t.outputIndex, "arguments": args})
		item := functionCallItem(t.itemID, status, t.callID, t.name, args)
		s.output[t.outputIndex] = item
		s.emit("response.output_item.done", map[string]any{"output_index": t.outputIndex, "item": item})
	}
	s.tools = nil
}

func (s *ResponsesStream) tool(tc *oaToolCallIn) *respTool {
	idx := int64(-1)
	if tc.Index != nil {
		idx = int64(*tc.Index)
	}
	for _, t := range s.tools {
		if idx >= 0 && t.chatIndex == idx {
			return t
		}
	}
	if idx < 0 {
		// No index: a delta carrying an id starts a new call, anything else continues the latest one.
		if tc.ID == "" && len(s.tools) > 0 {
			return s.tools[len(s.tools)-1]
		}
		idx = int64(len(s.tools))
	}
	if len(s.tools) >= 128 {
		return nil // hostile or broken upstream: stop growing
	}
	t := &respTool{chatIndex: idx}
	s.tools = append(s.tools, t)
	return t
}

func (s *ResponsesStream) handle(ev core.StreamEvent) error {
	var c oaChunkIn
	if err := lenientUnmarshal(ev.Data, &c); err != nil {
		return badUpstream("upstream sent an unparseable stream chunk", err)
	}
	if c.Error != nil {
		return c.Error.toCore()
	}
	if s.rc.Model == "" && c.Model != "" {
		s.rc.Model = string(c.Model)
	}
	s.start()
	if c.Usage != nil {
		u := c.Usage.toCore()
		s.usage = &u
	}
	if len(c.Choices) == 0 {
		return nil
	}
	ch := &c.Choices[0]
	if d := ch.Delta; d != nil {
		if r := d.reasoning(); r != "" && s.msgIdx < 0 && len(s.tools) == 0 {
			if s.reasonIdx < 0 {
				s.reasonIdx, s.reasonID = s.allocIndex(), newItemID("rs_")
				item := reasoningItem(s.reasonID, "")
				s.output[s.reasonIdx] = item
				s.emit("response.output_item.added", map[string]any{"output_index": s.reasonIdx, "item": item})
				s.emit("response.reasoning_summary_part.added", map[string]any{"item_id": s.reasonID, "output_index": s.reasonIdx,
					"summary_index": 0, "part": map[string]any{"type": "summary_text", "text": ""}})
			}
			s.reasonText = append(s.reasonText, r...)
			s.emit("response.reasoning_summary_text.delta", map[string]any{"item_id": s.reasonID, "output_index": s.reasonIdx, "summary_index": 0, "delta": r})
		}
		if d.Content != "" {
			if s.msgIdx < 0 {
				s.closeReasoning()
				s.msgIdx, s.msgID = s.allocIndex(), newItemID("msg_")
				item := map[string]any{"id": s.msgID, "type": "message", "status": "in_progress", "role": "assistant", "content": []any{}}
				s.output[s.msgIdx] = item
				s.emit("response.output_item.added", map[string]any{"output_index": s.msgIdx, "item": item})
				s.emit("response.content_part.added", map[string]any{"item_id": s.msgID, "output_index": s.msgIdx, "content_index": 0,
					"part": map[string]any{"type": "output_text", "text": "", "annotations": []any{}, "logprobs": []any{}}})
			}
			s.msgText = append(s.msgText, d.Content...)
			s.emit("response.output_text.delta", map[string]any{"item_id": s.msgID, "output_index": s.msgIdx, "content_index": 0,
				"delta": string(d.Content), "logprobs": []any{}})
		}
		for i := range d.ToolCalls {
			tc := &d.ToolCalls[i]
			t := s.tool(tc)
			if t == nil {
				continue
			}
			if tc.ID != "" && t.callID == "" {
				t.callID = string(tc.ID)
			}
			if tc.Function.Name != "" && !t.announced {
				t.name += string(tc.Function.Name)
			}
			args := string(tc.Function.Arguments)
			t.args = append(t.args, args...)
			if !t.announced {
				// Announce once the name is known and arguments start flowing (or immediately when both arrive).
				if t.name != "" {
					t.pending = append(t.pending, args...)
					s.announceTool(t)
				} else {
					t.pending = append(t.pending, args...)
				}
				continue
			}
			if args != "" {
				s.emit("response.function_call_arguments.delta", map[string]any{"item_id": t.itemID, "output_index": t.outputIndex, "delta": args})
			}
		}
	}
	if ch.FinishReason != "" {
		s.finish = string(ch.FinishReason)
	}
	return nil
}

// closeOpen finishes every open item with the given item status.
func (s *ResponsesStream) closeOpen(status string) {
	s.closeReasoning()
	s.closeMessage(status)
	s.closeTools(status)
}

func (s *ResponsesStream) finalUsage() core.Usage {
	if s.usage != nil {
		return *s.usage
	}
	if s.UsageFallback != nil {
		return s.UsageFallback()
	}
	return core.Usage{}
}

func (s *ResponsesStream) finalize() {
	if s.final != nil {
		return
	}
	s.start()
	status, incomplete := finishToResponses(s.finish)
	s.closeOpen(status)
	r := s.snapshot(status)
	r["incomplete_details"] = incomplete
	r["usage"] = ResponsesUsage(s.finalUsage())
	s.final = r
	if status == "incomplete" {
		s.emit("response.incomplete", map[string]any{"response": r})
	} else {
		s.emit("response.completed", map[string]any{"response": r})
	}
}

// SetNextSequence overrides the sequence_number of the next event. Callers that withheld already produced events
// from the client use it before Abort so the numbers the client sees stay contiguous.
func (s *ResponsesStream) SetNextSequence(n int64) {
	if n >= 0 && n < s.seq {
		s.seq = n
	}
}

// Abort ends the stream early and returns the events the client must still receive, ending with the terminal one.
// With a nil error the response ends as incomplete with the given reason (e.g. "content_filter"): events not yet
// delivered are discarded and the terminal response carries no output, so withheld text cannot leak. Otherwise
// pending events are kept and the response ends as failed. Recv returns io.EOF afterwards.
func (s *ResponsesStream) Abort(e *core.Error, incompleteReason string) []core.StreamEvent {
	var r map[string]any
	if e != nil {
		s.start()
		r = s.snapshot("failed")
		code := "server_error"
		if e.Status == 429 {
			code = "rate_limit_exceeded"
		}
		r["error"] = map[string]any{"code": code, "message": e.Message}
		r["usage"] = ResponsesUsage(s.finalUsage())
		s.emit("response.failed", map[string]any{"response": r})
	} else {
		s.q = eventQueue{}
		s.start()
		r = s.rc.skeleton("incomplete")
		r["incomplete_details"] = map[string]any{"reason": incompleteReason}
		r["usage"] = ResponsesUsage(s.finalUsage())
		s.emit("response.incomplete", map[string]any{"response": r})
	}
	s.done, s.err = true, nil
	var out []core.StreamEvent
	for {
		ev, ok := s.q.pop()
		if !ok {
			break
		}
		out = append(out, ev)
	}
	return out
}

// ---- native passthrough metering ----

// ResponsesMeter observes a native Responses API event stream: usage, visible text, the response id and in-band
// failures. It never fails; unparseable events are ignored.
type ResponsesMeter struct {
	captureText bool
	maxText     int
	text        []byte
	chars       int
	usage       core.Usage
	hasUsage    bool
	id          string
	status      string
	seq         int64
	err         *core.Error
	response    map[string]any // last response object seen (created / terminal)
}

// NewResponsesMeter creates a meter; captured text is capped at maxTextBytes.
func NewResponsesMeter(captureText bool, maxTextBytes int) *ResponsesMeter {
	return &ResponsesMeter{captureText: captureText, maxText: maxTextBytes}
}

type respEventIn struct {
	Type     flexString `json:"type"`
	Delta    flexString `json:"delta"`
	Sequence num        `json:"sequence_number"`
	Message  flexString `json:"message"`
	Code     rawScalar  `json:"code"`
	Response *struct {
		ID     flexString   `json:"id"`
		Status flexString   `json:"status"`
		Usage  *respUsageIn `json:"usage"`
		Error  *oaErrorIn   `json:"error"`
	} `json:"response"`
}

func respEventType(ev core.StreamEvent) string {
	if ev.Event != "" {
		return ev.Event
	}
	var t struct {
		Type flexString `json:"type"`
	}
	_ = lenientUnmarshal(ev.Data, &t)
	return string(t.Type)
}

// ResponsesDeltaText returns the visible text delta carried by a Responses stream event ("" for anything else).
func ResponsesDeltaText(ev core.StreamEvent) string {
	if respEventType(ev) != "response.output_text.delta" {
		return ""
	}
	var d struct {
		Delta flexString `json:"delta"`
	}
	_ = lenientUnmarshal(ev.Data, &d)
	return string(d.Delta)
}

// Observe feeds one upstream event.
func (m *ResponsesMeter) Observe(ev core.StreamEvent) {
	var e respEventIn
	if lenientUnmarshal(ev.Data, &e) != nil {
		return
	}
	if int64(e.Sequence) >= m.seq {
		m.seq = int64(e.Sequence) + 1
	}
	typ := string(e.Type)
	if typ == "" {
		typ = ev.Event
	}
	switch typ {
	case "response.output_text.delta":
		m.chars += len(e.Delta)
		if m.captureText && len(m.text) < m.maxText {
			room := m.maxText - len(m.text)
			d := string(e.Delta)
			if len(d) > room {
				d = d[:room]
			}
			m.text = append(m.text, d...)
		}
	case "response.function_call_arguments.delta", "response.reasoning_summary_text.delta", "response.reasoning_text.delta",
		"response.refusal.delta", "response.custom_tool_call_input.delta":
		m.chars += len(e.Delta)
	case "error":
		if m.err == nil {
			m.err = inBandError("", string(e.Code), string(e.Message))
		}
	}
	if e.Response != nil {
		if e.Response.ID != "" {
			m.id = string(e.Response.ID)
		}
		if e.Response.Status != "" {
			m.status = string(e.Response.Status)
		}
		if e.Response.Usage != nil {
			m.usage, m.hasUsage = e.Response.Usage.toCore(), true
		}
		if typ == "response.failed" && m.err == nil {
			if e.Response.Error != nil {
				m.err = e.Response.Error.toCore()
			} else {
				m.err = inBandError("", "", "upstream response failed")
			}
		}
		if typ == "response.created" || typ == "response.completed" || typ == "response.incomplete" {
			var full struct {
				Response map[string]any `json:"response"`
			}
			if lenientUnmarshal(ev.Data, &full) == nil && full.Response != nil {
				m.response = full.Response
			}
		}
	}
}

// Usage returns the usage reported by the terminal event.
func (m *ResponsesMeter) Usage() (core.Usage, bool) { return m.usage, m.hasUsage }

// Text returns the captured visible output text.
func (m *ResponsesMeter) Text() string { return string(m.text) }

// OutputChars is the number of output bytes seen in deltas (text, tool arguments, reasoning summaries).
func (m *ResponsesMeter) OutputChars() int { return m.chars }

// ID is the upstream response id ("" until response.created was seen).
func (m *ResponsesMeter) ID() string { return m.id }

// Status is the last response status seen (in_progress, completed, incomplete, failed ...).
func (m *ResponsesMeter) Status() string { return m.status }

// StreamError is the failure the upstream reported in-band (error / response.failed events), if any.
func (m *ResponsesMeter) StreamError() *core.Error { return m.err }

// NextSequence is the sequence_number a gateway-generated event appended to the stream should carry.
func (m *ResponsesMeter) NextSequence() int64 { return m.seq }

// Response returns a copy of the last full response object seen (response.created or a terminal event), or nil.
func (m *ResponsesMeter) Response() map[string]any {
	if m.response == nil {
		return nil
	}
	return deepCopy(m.response).(map[string]any)
}

// ResponsesErrorEvent builds the Responses stream `error` event.
func ResponsesErrorEvent(e *core.Error, seq int64) core.StreamEvent {
	code := e.Code
	if code == "" {
		code = "server_error"
	}
	return core.StreamEvent{Event: "error", Data: toJSON(map[string]any{
		"type": "error", "code": code, "message": e.Message, "param": nil, "sequence_number": seq,
	})}
}

// ResponsesTerminalEvent builds a response.incomplete event from a response object (the caller owns the map).
func ResponsesTerminalEvent(typ string, response map[string]any, seq int64) core.StreamEvent {
	return core.StreamEvent{Event: typ, Data: toJSON(map[string]any{"type": typ, "response": response, "sequence_number": seq})}
}
