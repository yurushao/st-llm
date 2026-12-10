package convert

import (
	"strings"
	"time"
)

// AnthropicToOpenAIResponse converts a non-stream Anthropic Messages response into an OpenAI chat completion.
// model overrides the "model" field when non-empty. An Anthropic error body yields a *core.Error.
func AnthropicToOpenAIResponse(resp []byte, model string) ([]byte, error) {
	m, err := decodeObject(resp)
	if err != nil {
		return nil, badUpstream("上游返回了无法解析的响应", err)
	}
	if e := asMap(m["error"]); e != nil && m["content"] == nil {
		return nil, inBandError(str(e["type"]), "", str(e["message"]))
	}
	if model == "" {
		model = str(m["model"])
	}
	var text, reasoning strings.Builder
	var calls, thinkingBlocks []any
	for _, rb := range asSlice(m["content"]) {
		b := asMap(rb)
		switch str(b["type"]) {
		case "text":
			text.WriteString(str(b["text"]))
		case "thinking":
			reasoning.WriteString(str(b["thinking"]))
			thinkingBlocks = append(thinkingBlocks, b)
		case "redacted_thinking":
			thinkingBlocks = append(thinkingBlocks, b)
		case "tool_use":
			args := "{}"
			if in := asMap(b["input"]); in != nil {
				if j := toJSON(in); j != nil {
					args = string(j)
				}
			}
			calls = append(calls, map[string]any{
				"id":       str(b["id"]),
				"type":     "function",
				"function": map[string]any{"name": str(b["name"]), "arguments": args},
			})
		}
	}
	msg := map[string]any{"role": "assistant"}
	if text.Len() > 0 || len(calls) == 0 {
		msg["content"] = text.String()
	} else {
		msg["content"] = nil
	}
	if reasoning.Len() > 0 {
		msg["reasoning_content"] = reasoning.String()
	}
	if len(thinkingBlocks) > 0 {
		// Non-standard (LiteLLM convention): lets OpenAI-format clients replay signed thinking blocks.
		msg["thinking_blocks"] = thinkingBlocks
	}
	if len(calls) > 0 {
		msg["tool_calls"] = calls
	}
	out := map[string]any{
		"id":      openAIID(str(m["id"])),
		"object":  "chat.completion",
		"created": time.Now().Unix(),
		"model":   model,
		"choices": []any{map[string]any{
			"index":         0,
			"message":       msg,
			"finish_reason": finishToOpenAI(str(m["stop_reason"])),
			"logprobs":      nil,
		}},
	}
	if u, ok := UsageFromAnthropic(resp); ok {
		out["usage"] = usageToOpenAI(u)
	}
	return toJSON(out), nil
}

// OpenAIToAnthropicResponse converts a non-stream OpenAI chat completion into an Anthropic Messages response.
// Only the first choice is represented. An OpenAI error body yields a *core.Error.
func OpenAIToAnthropicResponse(resp []byte, model string) ([]byte, error) {
	m, err := decodeObject(resp)
	if err != nil {
		return nil, badUpstream("上游返回了无法解析的响应", err)
	}
	choices := asSlice(m["choices"])
	if len(choices) == 0 {
		if e := asMap(m["error"]); e != nil {
			code := str(e["code"])
			if n, ok := toInt(e["code"]); ok && code == "" {
				code = itoa(n)
			}
			return nil, inBandError(str(e["type"]), code, str(e["message"]))
		}
		return nil, badUpstream("上游响应缺少 choices", nil)
	}
	if model == "" {
		model = str(m["model"])
	}
	choice := asMap(choices[0])
	msg := asMap(choice["message"])
	content := make([]any, 0, 3)
	if r := oaReasoning(msg); r != "" {
		content = append(content, map[string]any{"type": "thinking", "thinking": r, "signature": ""})
	}
	if t := oaMessageText(msg); t != "" {
		content = append(content, map[string]any{"type": "text", "text": t})
	}
	hasTools := false
	for _, rc := range asSlice(msg["tool_calls"]) {
		tc := asMap(rc)
		fn := asMap(tc["function"])
		if fn == nil {
			continue
		}
		id := str(tc["id"])
		if id == "" {
			id = "call_" + randHex(8)
		}
		content = append(content, map[string]any{"type": "tool_use", "id": id, "name": str(fn["name"]), "input": parseToolArguments(fn["arguments"])})
		hasTools = true
	}
	if fc := asMap(msg["function_call"]); fc != nil && !hasTools { // legacy function calling
		content = append(content, map[string]any{"type": "tool_use", "id": "call_" + randHex(8), "name": str(fc["name"]), "input": parseToolArguments(fc["arguments"])})
		hasTools = true
	}
	out := map[string]any{
		"id":            anthropicID(str(m["id"])),
		"type":          "message",
		"role":          "assistant",
		"model":         model,
		"content":       content,
		"stop_reason":   finishToAnthropic(str(choice["finish_reason"]), hasTools),
		"stop_sequence": nil,
	}
	// vLLM-style extension: the matched stop string is reported in choice.stop_reason.
	if seq, ok := choice["stop_reason"].(string); ok && seq != "" && str(choice["finish_reason"]) == "stop" && !hasTools {
		out["stop_reason"] = "stop_sequence"
		out["stop_sequence"] = seq
	}
	u, _ := UsageFromOpenAI(resp)
	out["usage"] = usageToAnthropic(u)
	return toJSON(out), nil
}

// oaMessageText returns the visible text of an OpenAI message (string content, text parts, or a refusal).
func oaMessageText(msg map[string]any) string {
	switch c := msg["content"].(type) {
	case string:
		if c != "" {
			return c
		}
	case []any:
		var sb strings.Builder
		for _, rp := range c {
			if p := asMap(rp); str(p["type"]) == "text" || str(p["type"]) == "output_text" {
				sb.WriteString(str(p["text"]))
			}
		}
		if sb.Len() > 0 {
			return sb.String()
		}
	}
	return str(msg["refusal"])
}

// oaReasoning reads the reasoning text under either of the two field names OpenAI-compatible providers use.
func oaReasoning(msg map[string]any) string {
	if r := str(msg["reasoning_content"]); r != "" {
		return r
	}
	return str(msg["reasoning"])
}

func itoa(n int64) string {
	return string(appendInt(nil, n))
}
