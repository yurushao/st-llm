package convert

import (
	"io"
	"strings"
	"time"

	"stllm/internal/core"
)

// ConverseStream events
// (https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_ConverseStream.html):
//
//	messageStart      {"role":"assistant"}
//	contentBlockStart {"contentBlockIndex":1,"start":{"toolUse":{"toolUseId":"..","name":".."}}}   (tool blocks only)
//	contentBlockDelta {"contentBlockIndex":0,"delta":{"text":".."}}
//	                  {"contentBlockIndex":1,"delta":{"toolUse":{"input":"<json fragment>"}}}
//	                  {"contentBlockIndex":0,"delta":{"reasoningContent":{"text":".."|"signature":".."|"redactedContent":".."}}}
//	contentBlockStop  {"contentBlockIndex":0}
//	messageStop       {"stopReason":"end_turn"}
//	metadata          {"usage":{...},"metrics":{"latencyMs":1}}

const (
	brBlockOther = iota
	brBlockTool
	brBlockJSON // the synthetic json_tool_call tool: its input is streamed as content
)

type brStreamBlock struct {
	kind      int
	toolIndex int
	gotInput  bool
	reasoning strings.Builder
}

var brStreamEvents = map[string]bool{
	"messageStart": true, "contentBlockStart": true, "contentBlockDelta": true,
	"contentBlockStop": true, "messageStop": true, "metadata": true,
}

type brStream struct {
	src          core.Stream
	model        string
	includeUsage bool

	q   eventQueue
	err error // sticky terminal state (io.EOF or a failure)

	id         string
	created    int64
	started    bool
	blocks     map[int64]*brStreamBlock
	toolCount  int
	jsonTool   bool
	usage      core.Usage
	hasUsage   bool
	finishSent bool
	usageSent  bool
}

// BedrockToOpenAIStream converts ConverseStream events into chat.completion.chunk events (Event is always "").
// Each source event has Event = the event-stream `:event-type` and Data = its JSON payload; a payload wrapped
// in its event name ({"contentBlockDelta": {...}}) is accepted too. Exception frames are expected to surface
// as a Recv error of the source, which is returned as is. When includeUsage is set a final usage-only chunk
// (choices: []) follows the finish chunk. Not safe for concurrent Recv calls. Close closes the source.
func BedrockToOpenAIStream(src core.Stream, model string, includeUsage bool) core.Stream {
	return &brStream{src: src, model: model, includeUsage: includeUsage, blocks: make(map[int64]*brStreamBlock, 4)}
}

func (s *brStream) Close() error { return s.src.Close() }

func (s *brStream) Recv() (core.StreamEvent, error) {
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
		s.handle(ev)
	}
}

func (s *brStream) chunk(delta oaDeltaOut, finish *string) {
	s.q.push("", oaChunkOut{
		ID: s.id, Object: "chat.completion.chunk", Created: s.created, Model: s.model,
		Choices: []oaChoiceOut{{Index: 0, Delta: delta, FinishReason: finish}},
	})
}

func (s *brStream) start() {
	if s.started {
		return
	}
	s.started = true
	s.id = "chatcmpl-" + randHex(12)
	s.created = time.Now().Unix()
	empty := ""
	s.chunk(oaDeltaOut{Role: "assistant", Content: &empty}, nil)
}

func (s *brStream) emitUsage() {
	if !s.includeUsage || s.usageSent || !s.started || !s.hasUsage {
		return
	}
	s.usageSent = true
	s.q.push("", oaChunkOut{
		ID: s.id, Object: "chat.completion.chunk", Created: s.created, Model: s.model,
		Choices: []oaChoiceOut{}, Usage: usageToOpenAI(s.usage),
	})
}

// thinkingBlock emits a delta carrying one finished (signed or redacted) reasoning block, in the
// thinking_blocks convention the non-stream converter uses.
func (s *brStream) thinkingBlock(block map[string]any) {
	s.q.push("", map[string]any{
		"id": s.id, "object": "chat.completion.chunk", "created": s.created, "model": s.model,
		"choices": []any{map[string]any{
			"index": 0, "delta": map[string]any{"thinking_blocks": []any{block}}, "finish_reason": nil,
		}},
	})
}

func (s *brStream) block(idx int64) *brStreamBlock {
	b := s.blocks[idx]
	if b == nil {
		b = &brStreamBlock{}
		s.blocks[idx] = b
	}
	return b
}

func (s *brStream) handle(ev core.StreamEvent) {
	p, err := decodeObject(ev.Data)
	if err != nil {
		return // not an object: nothing to map
	}
	typ := ev.Event
	if len(p) == 1 { // {"<eventName>": {...}} wrapping
		for k, v := range p {
			if inner := asMap(v); inner != nil && brStreamEvents[k] && (typ == "" || typ == k) {
				typ, p = k, inner
			}
		}
	}
	idx, _ := toInt(p["contentBlockIndex"])
	switch typ {
	case "messageStart":
		s.start()
	case "contentBlockStart":
		s.start()
		tu := asMap(asMap(p["start"])["toolUse"])
		if tu == nil {
			return
		}
		b := &brStreamBlock{kind: brBlockTool}
		s.blocks[idx] = b
		if str(tu["name"]) == brJSONToolName {
			b.kind = brBlockJSON
			s.jsonTool = true
			return
		}
		b.toolIndex = s.toolCount
		s.toolCount++
		s.chunk(oaDeltaOut{ToolCalls: []oaToolCallOut{{
			Index: b.toolIndex, ID: str(tu["toolUseId"]), Type: "function",
			Function: oaFuncOut{Name: str(tu["name"])},
		}}}, nil)
	case "contentBlockDelta":
		d := asMap(p["delta"])
		if d == nil {
			return
		}
		s.start()
		if t, ok := d["text"].(string); ok && t != "" {
			s.chunk(oaDeltaOut{Content: &t}, nil)
		}
		if tu := asMap(d["toolUse"]); tu != nil {
			b := s.blocks[idx]
			in, _ := tu["input"].(string)
			if b == nil || in == "" {
				return // input for a block that never started: nothing to attach it to
			}
			switch b.kind {
			case brBlockTool:
				b.gotInput = true
				s.chunk(oaDeltaOut{ToolCalls: []oaToolCallOut{{Index: b.toolIndex, Function: oaFuncOut{Arguments: in}}}}, nil)
			case brBlockJSON:
				b.gotInput = true
				s.chunk(oaDeltaOut{Content: &in}, nil)
			}
		}
		if rc := asMap(d["reasoningContent"]); rc != nil {
			b := s.block(idx)
			if t, ok := rc["text"].(string); ok && t != "" {
				b.reasoning.WriteString(t)
				s.chunk(oaDeltaOut{ReasoningContent: &t}, nil)
			}
			if sig, ok := rc["signature"].(string); ok && sig != "" {
				s.thinkingBlock(map[string]any{"type": "thinking", "thinking": b.reasoning.String(), "signature": sig})
				b.reasoning.Reset()
			}
			if data, ok := rc["redactedContent"].(string); ok && data != "" {
				s.thinkingBlock(map[string]any{"type": "redacted_thinking", "data": data})
			}
		}
	case "contentBlockStop":
		b := s.blocks[idx]
		if b == nil {
			return
		}
		delete(s.blocks, idx)
		if !b.gotInput {
			args := "{}" // a tool called without arguments streams no input fragment
			switch b.kind {
			case brBlockTool:
				s.chunk(oaDeltaOut{ToolCalls: []oaToolCallOut{{Index: b.toolIndex, Function: oaFuncOut{Arguments: args}}}}, nil)
			case brBlockJSON:
				s.chunk(oaDeltaOut{Content: &args}, nil)
			}
		}
	case "messageStop":
		s.start()
		if s.finishSent {
			return
		}
		s.finishSent = true
		fr := brFinish(str(p["stopReason"]))
		if fr == "tool_calls" && s.jsonTool && s.toolCount == 0 {
			fr = "stop"
		}
		s.chunk(oaDeltaOut{}, &fr)
		s.emitUsage() // metadata normally follows messageStop; this covers the reverse order
	case "metadata":
		if u, ok := UsageFromBedrock(ev.Data); ok {
			s.usage, s.hasUsage = u, true
		} else if u := asMap(p["usage"]); u != nil {
			if uu, ok := UsageFromBedrock(toJSON(map[string]any{"usage": u})); ok {
				s.usage, s.hasUsage = uu, true
			}
		}
		if s.finishSent {
			s.emitUsage()
		}
	}
	// unknown event names are ignored.
}
