package convert

import (
	"time"

	"stllm/internal/core"
)

// SynthesizeStream turns a complete non-stream response body into an equivalent stream in the same format
// (used to answer stream=true requests from the response cache).
//
// OpenAI: per choice a role chunk, then reasoning_content, content and tool_calls chunks when present, then the
// finish chunk; finally a usage-only chunk when includeUsage is set and the body carries usage.
// Anthropic: message_start, start/delta/stop per content block, message_delta (always with usage), message_stop;
// includeUsage is ignored because Anthropic streams always carry usage.
func SynthesizeStream(format string, resp []byte, includeUsage bool) (core.Stream, error) {
	m, err := decodeObject(resp)
	if err != nil {
		return nil, core.ErrInternal("响应体无法解析", err)
	}
	var q eventQueue
	if isAnthropic(format) {
		synthAnthropic(&q, m, resp)
	} else {
		synthOpenAI(&q, m, resp, includeUsage)
	}
	return NewSliceStream(q.items), nil
}

func synthOpenAI(q *eventQueue, m map[string]any, resp []byte, includeUsage bool) {
	id := str(m["id"])
	if id == "" {
		id = openAIID("")
	}
	created, ok := toInt(m["created"])
	if !ok {
		created = time.Now().Unix()
	}
	base := oaChunkOut{ID: id, Object: "chat.completion.chunk", Created: created, Model: str(m["model"])}
	for i, rc := range asSlice(m["choices"]) {
		c := asMap(rc)
		if c == nil {
			continue
		}
		idx := i
		if n, ok := toInt(c["index"]); ok {
			idx = int(n)
		}
		emit := func(d oaDeltaOut, finish *string) {
			ch := base
			ch.Choices = []oaChoiceOut{{Index: idx, Delta: d, FinishReason: finish}}
			q.push("", ch)
		}
		msg := asMap(c["message"])
		empty := ""
		emit(oaDeltaOut{Role: "assistant", Content: &empty}, nil)
		if r := oaReasoning(msg); r != "" {
			emit(oaDeltaOut{ReasoningContent: &r}, nil)
		}
		text := oaMessageText(msg)
		if text == "" {
			text = str(c["text"]) // legacy completion body
		}
		if text != "" {
			emit(oaDeltaOut{Content: &text}, nil)
		}
		var calls []oaToolCallOut
		for _, rt := range asSlice(msg["tool_calls"]) {
			tc := asMap(rt)
			fn := asMap(tc["function"])
			if fn == nil {
				continue
			}
			args, isStr := fn["arguments"].(string)
			if !isStr {
				args = string(toJSON(parseToolArguments(fn["arguments"])))
			}
			calls = append(calls, oaToolCallOut{Index: len(calls), ID: str(tc["id"]), Type: "function",
				Function: oaFuncOut{Name: str(fn["name"]), Arguments: args}})
		}
		if len(calls) > 0 {
			emit(oaDeltaOut{ToolCalls: calls}, nil)
		}
		finish := str(c["finish_reason"])
		if finish == "" {
			finish = "stop"
		}
		emit(oaDeltaOut{}, &finish)
	}
	if includeUsage {
		if u, ok := UsageFromOpenAI(resp); ok {
			ch := base
			ch.Choices = []oaChoiceOut{}
			ch.Usage = usageToOpenAI(u)
			q.push("", ch)
		}
	}
}

func synthAnthropic(q *eventQueue, m map[string]any, resp []byte) {
	u, _ := UsageFromAnthropic(resp)
	startUsage := usageToAnthropic(u)
	startUsage.OutputTokens = 0
	id := str(m["id"])
	if id == "" {
		id = anthropicID("")
	}
	q.push("message_start", map[string]any{
		"type": "message_start",
		"message": map[string]any{
			"id": id, "type": "message", "role": "assistant", "model": str(m["model"]),
			"content": []any{}, "stop_reason": nil, "stop_sequence": nil, "usage": startUsage,
		},
	})
	index := 0
	for _, rb := range asSlice(m["content"]) {
		b := asMap(rb)
		if b == nil {
			continue
		}
		start := func(block any) {
			q.push("content_block_start", anBlockStartOut{Type: "content_block_start", Index: index, ContentBlock: block})
		}
		delta := func(d anDeltaOut) {
			q.push("content_block_delta", anBlockDeltaOut{Type: "content_block_delta", Index: index, Delta: d})
		}
		switch str(b["type"]) {
		case "text":
			start(map[string]any{"type": "text", "text": ""})
			if t := str(b["text"]); t != "" {
				delta(anDeltaOut{Type: "text_delta", Text: &t})
			}
		case "thinking":
			start(map[string]any{"type": "thinking", "thinking": "", "signature": ""})
			if t := str(b["thinking"]); t != "" {
				delta(anDeltaOut{Type: "thinking_delta", Thinking: &t})
			}
			if sig := str(b["signature"]); sig != "" {
				delta(anDeltaOut{Type: "signature_delta", Signature: &sig})
			}
		case "tool_use":
			start(map[string]any{"type": "tool_use", "id": str(b["id"]), "name": str(b["name"]), "input": map[string]any{}})
			args := "{}"
			if in := asMap(b["input"]); in != nil {
				if j := toJSON(in); j != nil {
					args = string(j)
				}
			}
			delta(anDeltaOut{Type: "input_json_delta", PartialJSON: &args})
		default:
			start(b) // redacted_thinking, server tool blocks...: carried whole by content_block_start
		}
		q.push("content_block_stop", anBlockStopOut{Type: "content_block_stop", Index: index})
		index++
	}
	md := anMessageDeltaOut{Type: "message_delta", Usage: usageToAnthropic(u)}
	md.Delta.StopReason = str(m["stop_reason"])
	if md.Delta.StopReason == "" {
		md.Delta.StopReason = "end_turn"
	}
	if seq, ok := m["stop_sequence"].(string); ok {
		md.Delta.StopSequence = &seq
	}
	q.push("message_delta", md)
	q.push("message_stop", anTypeOnly{Type: "message_stop"})
}
