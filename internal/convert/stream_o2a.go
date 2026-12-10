package convert

import (
	"io"
	"strings"

	"stllm/internal/core"
)

type o2aTool struct {
	id, name   string
	blockIndex int
	started    bool
	closed     bool
	pending    strings.Builder // argument fragments received before the block could be started
}

// o2aStream converts an OpenAI chat.completion.chunk stream into Anthropic Messages stream events.
type o2aStream struct {
	src   core.Stream
	model string

	q   eventQueue
	err error

	started bool
	done    bool
	id      string

	open      int // blockOther (= nothing open), blockText, blockThinking, blockTool
	openIndex int
	nblocks   int
	tools     map[int64]*o2aTool
	cur       *o2aTool
	sawTool   bool

	finish   string
	usage    core.Usage
	hasUsage bool
}

// OpenAIToAnthropicStream wraps an OpenAI-format stream and yields Anthropic-format events (Event holds the
// event name, Data always contains "type"). message_delta/message_stop are emitted only once the source ends so
// that usage from a trailing usage-only chunk is included. An in-band {"error":{...}} chunk is returned from Recv
// as a *core.Error. Content blocks are strictly sequential; a provider that interleaves argument fragments of
// different tool calls after moving on to another block makes Recv fail rather than corrupt tool input.
// The stream is not safe for concurrent Recv calls. Close closes the source.
func OpenAIToAnthropicStream(src core.Stream, model string) core.Stream {
	return &o2aStream{src: src, model: model, tools: make(map[int64]*o2aTool, 2)}
}

func (s *o2aStream) Close() error { return s.src.Close() }

func (s *o2aStream) Recv() (core.StreamEvent, error) {
	for {
		if ev, ok := s.q.pop(); ok {
			return ev, nil
		}
		if s.err != nil {
			return core.StreamEvent{}, s.err
		}
		ev, err := s.src.Recv()
		if err != nil {
			if err == io.EOF {
				s.finalize()
			}
			s.err = err
			continue
		}
		if e := s.handle(ev); e != nil {
			s.err = e
		}
	}
}

func (s *o2aStream) start(id, model string) {
	if s.started {
		return
	}
	s.started = true
	s.id = anthropicID(id)
	if s.model == "" {
		s.model = model
	}
	u := usageToAnthropic(s.usage)
	u.OutputTokens = 0
	s.q.push("message_start", map[string]any{
		"type": "message_start",
		"message": map[string]any{
			"id": s.id, "type": "message", "role": "assistant", "model": s.model,
			"content": []any{}, "stop_reason": nil, "stop_sequence": nil, "usage": u,
		},
	})
}

func (s *o2aStream) startBlock(kind int, block any) {
	s.open = kind
	s.openIndex = s.nblocks
	s.nblocks++
	s.q.push("content_block_start", anBlockStartOut{Type: "content_block_start", Index: s.openIndex, ContentBlock: block})
}

func (s *o2aStream) delta(index int, d anDeltaOut) {
	s.q.push("content_block_delta", anBlockDeltaOut{Type: "content_block_delta", Index: index, Delta: d})
}

func (s *o2aStream) startTool(t *o2aTool) {
	if t.id == "" {
		t.id = "call_" + randHex(8)
	}
	s.startBlock(blockTool, map[string]any{"type": "tool_use", "id": t.id, "name": t.name, "input": map[string]any{}})
	t.started = true
	t.blockIndex = s.openIndex
	s.sawTool = true
	if t.pending.Len() > 0 {
		p := t.pending.String()
		t.pending.Reset()
		s.delta(t.blockIndex, anDeltaOut{Type: "input_json_delta", PartialJSON: &p})
	}
}

// closeOpen ends whatever block is currently open.
func (s *o2aStream) closeOpen() {
	if t := s.cur; t != nil {
		s.cur = nil
		t.closed = true
		if !t.started {
			if t.name == "" && t.pending.Len() == 0 && t.id == "" {
				s.open = blockOther
				return // an empty placeholder delta never became a real tool call
			}
			s.startTool(t)
		}
	}
	if s.open != blockOther {
		s.q.push("content_block_stop", anBlockStopOut{Type: "content_block_stop", Index: s.openIndex})
		s.open = blockOther
	}
}

// resolveTool finds the tool call a delta belongs to, creating a new one when it starts a new call.
func (s *o2aStream) resolveTool(tc *oaToolCallIn) *o2aTool {
	id := string(tc.ID)
	if tc.Index != nil {
		idx := int64(*tc.Index)
		if t := s.tools[idx]; t != nil && (id == "" || t.id == "" || id == t.id) {
			return t
		}
		// Unknown index, or a provider reusing index 0 for every call (distinguished by a new id).
		t := &o2aTool{id: id}
		s.tools[idx] = t
		return t
	}
	// Providers omitting index: a new non-empty id starts a new call, anything else continues the current one.
	if s.cur != nil && (id == "" || id == s.cur.id) {
		return s.cur
	}
	return &o2aTool{id: id}
}

func (s *o2aStream) handle(ev core.StreamEvent) error {
	var in oaChunkIn
	if err := lenientUnmarshal(ev.Data, &in); err != nil {
		return badUpstream("上游流事件无法解析", err)
	}
	if in.Error != nil {
		return in.Error.toCore()
	}
	if in.Usage != nil {
		if u := in.Usage.toCore(); !s.hasUsage || u.PromptTokens > 0 || u.CompletionTokens > 0 {
			s.usage, s.hasUsage = u, true
		}
	}
	s.start(string(in.ID), string(in.Model))
	for i := range in.Choices {
		c := &in.Choices[i]
		if c.Index != 0 {
			continue // n > 1 has no Anthropic representation
		}
		if d := c.Delta; d != nil {
			if r := d.reasoning(); r != "" {
				if s.open != blockThinking {
					s.closeOpen()
					s.startBlock(blockThinking, map[string]any{"type": "thinking", "thinking": "", "signature": ""})
				}
				s.delta(s.openIndex, anDeltaOut{Type: "thinking_delta", Thinking: &r})
			}
			if t := string(d.Content); t != "" {
				if s.open != blockText {
					s.closeOpen()
					s.startBlock(blockText, map[string]any{"type": "text", "text": ""})
				}
				s.delta(s.openIndex, anDeltaOut{Type: "text_delta", Text: &t})
			}
			for j := range d.ToolCalls {
				if err := s.toolDelta(&d.ToolCalls[j]); err != nil {
					return err
				}
			}
		}
		if c.FinishReason != "" {
			s.finish = string(c.FinishReason)
		}
	}
	return nil
}

func (s *o2aStream) toolDelta(tc *oaToolCallIn) error {
	t := s.resolveTool(tc)
	if t.closed {
		return badUpstream("上游交错发送多个工具调用的参数片段，无法转换为 Anthropic 流", nil)
	}
	if s.cur != t {
		s.closeOpen()
		s.cur = t
		s.open = blockTool // logically open; content_block_start is deferred until the name is known
		s.openIndex = -1
	}
	if t.id == "" {
		t.id = string(tc.ID)
	}
	if t.name == "" {
		t.name = string(tc.Function.Name)
	}
	args := string(tc.Function.Arguments)
	if !t.started {
		if t.name == "" {
			t.pending.WriteString(args)
			return nil
		}
		t.pending.WriteString(args)
		s.startTool(t)
		return nil
	}
	if args != "" {
		s.delta(t.blockIndex, anDeltaOut{Type: "input_json_delta", PartialJSON: &args})
	}
	return nil
}

// finalize runs when the source ends cleanly: close the open block, then message_delta + message_stop.
func (s *o2aStream) finalize() {
	if !s.started || s.done {
		return
	}
	s.done = true
	s.closeOpen()
	md := anMessageDeltaOut{Type: "message_delta", Usage: usageToAnthropic(s.usage)}
	md.Delta.StopReason = finishToAnthropic(s.finish, s.sawTool)
	s.q.push("message_delta", md)
	s.q.push("message_stop", anTypeOnly{Type: "message_stop"})
}
