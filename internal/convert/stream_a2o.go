package convert

import (
	"io"
	"time"

	"stllm/internal/core"
)

const (
	blockOther = iota
	blockText
	blockThinking
	blockTool
)

type a2oBlock struct {
	kind       int
	toolIndex  int
	startInput string // complete input carried by content_block_start (normally "{}")
	gotDelta   bool
}

// a2oStream converts an Anthropic Messages stream into OpenAI chat.completion.chunk events.
type a2oStream struct {
	src          core.Stream
	model        string
	includeUsage bool

	q   eventQueue
	err error // sticky terminal state (io.EOF or a failure)

	id         string
	created    int64
	started    bool
	blocks     map[int]*a2oBlock
	toolCount  int
	usage      anUsageAcc
	finishSent bool
	usageSent  bool
}

// AnthropicToOpenAIStream wraps an Anthropic-format stream and yields OpenAI-format chunks (Event is always "").
// When includeUsage is set a final usage-only chunk (choices: []) is emitted, like stream_options.include_usage.
// An in-band Anthropic "error" event is returned from Recv as a *core.Error. The stream is not safe for
// concurrent Recv calls. Close closes the source.
func AnthropicToOpenAIStream(src core.Stream, model string, includeUsage bool) core.Stream {
	return &a2oStream{src: src, model: model, includeUsage: includeUsage, blocks: make(map[int]*a2oBlock, 4)}
}

func (s *a2oStream) Close() error { return s.src.Close() }

func (s *a2oStream) Recv() (core.StreamEvent, error) {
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
				s.emitUsage()
			}
			s.err = err
			continue
		}
		if e := s.handle(ev); e != nil {
			s.err = e
		}
	}
}

func (s *a2oStream) chunk(delta oaDeltaOut, finish *string) {
	s.q.push("", oaChunkOut{
		ID: s.id, Object: "chat.completion.chunk", Created: s.created, Model: s.model,
		Choices: []oaChoiceOut{{Index: 0, Delta: delta, FinishReason: finish}},
	})
}

func (s *a2oStream) start(id, model string) {
	if s.started {
		return
	}
	s.started = true
	s.id = openAIID(id)
	s.created = time.Now().Unix()
	if s.model == "" {
		s.model = model
	}
	empty := ""
	s.chunk(oaDeltaOut{Role: "assistant", Content: &empty}, nil)
}

func (s *a2oStream) emitUsage() {
	if !s.includeUsage || s.usageSent || !s.started || !s.usage.seen {
		return
	}
	s.usageSent = true
	s.q.push("", oaChunkOut{
		ID: s.id, Object: "chat.completion.chunk", Created: s.created, Model: s.model,
		Choices: []oaChoiceOut{}, Usage: usageToOpenAI(s.usage.toCore()),
	})
}

func (s *a2oStream) handle(ev core.StreamEvent) error {
	var in anEventIn
	if err := lenientUnmarshal(ev.Data, &in); err != nil {
		return badUpstream("上游流事件无法解析", err)
	}
	typ := in.Type
	if typ == "" {
		typ = ev.Event
	}
	switch typ {
	case "message_start":
		var id, model string
		if in.Message != nil {
			id, model = string(in.Message.ID), string(in.Message.Model)
			s.usage.add(in.Message.Usage)
		}
		s.start(id, model)
	case "content_block_start":
		s.start("", "")
		b := &a2oBlock{}
		s.blocks[in.Index] = b
		if in.ContentBlock == nil {
			return nil
		}
		switch in.ContentBlock.Type {
		case "text":
			b.kind = blockText
			if t := string(in.ContentBlock.Text); t != "" {
				s.chunk(oaDeltaOut{Content: &t}, nil)
			}
		case "thinking":
			b.kind = blockThinking
			if t := string(in.ContentBlock.Thinking); t != "" {
				s.chunk(oaDeltaOut{ReasoningContent: &t}, nil)
			}
		case "tool_use":
			b.kind = blockTool
			b.toolIndex = s.toolCount
			s.toolCount++
			b.startInput = string(in.ContentBlock.Input)
			s.chunk(oaDeltaOut{ToolCalls: []oaToolCallOut{{
				Index: b.toolIndex, ID: string(in.ContentBlock.ID), Type: "function",
				Function: oaFuncOut{Name: string(in.ContentBlock.Name)},
			}}}, nil)
		}
	case "content_block_delta":
		if in.Delta == nil {
			return nil
		}
		s.start("", "")
		b := s.blocks[in.Index]
		switch in.Delta.Type {
		case "text_delta":
			if t := string(in.Delta.Text); t != "" {
				s.chunk(oaDeltaOut{Content: &t}, nil)
			}
		case "thinking_delta":
			if t := string(in.Delta.Thinking); t != "" {
				s.chunk(oaDeltaOut{ReasoningContent: &t}, nil)
			}
		case "input_json_delta":
			if b == nil || b.kind != blockTool {
				return nil // server tool input or a delta for an unknown block: nothing to map it to
			}
			b.gotDelta = true
			if j := string(in.Delta.PartialJSON); j != "" {
				s.chunk(oaDeltaOut{ToolCalls: []oaToolCallOut{{Index: b.toolIndex, Function: oaFuncOut{Arguments: j}}}}, nil)
			}
		}
	case "content_block_stop":
		b := s.blocks[in.Index]
		if b == nil {
			return nil
		}
		delete(s.blocks, in.Index)
		if b.kind == blockTool && !b.gotDelta {
			// No input_json_delta was streamed: the arguments are whatever content_block_start carried.
			args := b.startInput
			if args == "" {
				args = "{}"
			}
			s.chunk(oaDeltaOut{ToolCalls: []oaToolCallOut{{Index: b.toolIndex, Function: oaFuncOut{Arguments: args}}}}, nil)
		}
	case "message_delta":
		s.start("", "")
		s.usage.add(in.Usage)
		if in.Delta != nil && in.Delta.StopReason != "" && !s.finishSent {
			s.finishSent = true
			fr := finishToOpenAI(string(in.Delta.StopReason))
			s.chunk(oaDeltaOut{}, &fr)
		}
	case "message_stop":
		s.emitUsage()
	case "error":
		var et, msg string
		if in.Error != nil {
			et, msg = string(in.Error.Type), string(in.Error.Message)
		}
		return inBandError(et, "", msg)
	}
	// ping and unknown event types are ignored.
	return nil
}
