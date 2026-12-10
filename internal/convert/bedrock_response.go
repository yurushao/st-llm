package convert

import (
	"strings"
	"time"

	"stllm/internal/core"
)

// brUsageIn is the Converse TokenUsage object
// (https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_TokenUsage.html).
type brUsageIn struct {
	InputTokens  num `json:"inputTokens"`
	OutputTokens num `json:"outputTokens"`
	TotalTokens  num `json:"totalTokens"`
	CacheRead    num `json:"cacheReadInputTokens"`
	CacheWrite   num `json:"cacheWriteInputTokens"`
}

// toCore applies the normalization rule: Converse inputTokens EXCLUDES cache read/write tokens (the Anthropic
// convention), core.Usage.PromptTokens INCLUDES them.
func (u *brUsageIn) toCore() core.Usage {
	out := core.Usage{
		PromptTokens:     brNonNeg(int64(u.InputTokens)) + brNonNeg(int64(u.CacheRead)) + brNonNeg(int64(u.CacheWrite)),
		CompletionTokens: brNonNeg(int64(u.OutputTokens)),
		CacheReadTokens:  brNonNeg(int64(u.CacheRead)),
		CacheWriteTokens: brNonNeg(int64(u.CacheWrite)),
	}
	if u.OutputTokens == 0 && u.TotalTokens > u.InputTokens && u.InputTokens > 0 {
		out.CompletionTokens = int64(u.TotalTokens - u.InputTokens)
	}
	return out
}

func brNonNeg(n int64) int64 {
	if n < 0 {
		return 0
	}
	return n
}

// UsageFromBedrock extracts usage from a Converse response body or a ConverseStream `metadata` event payload.
// Normalization: Bedrock inputTokens EXCLUDES cacheReadInputTokens/cacheWriteInputTokens (same convention as
// Anthropic); core.Usage.PromptTokens INCLUDES them.
func UsageFromBedrock(resp []byte) (core.Usage, bool) {
	var body struct {
		Usage *brUsageIn `json:"usage"`
	}
	if err := lenientUnmarshal(resp, &body); err != nil || body.Usage == nil {
		return core.Usage{}, false
	}
	return body.Usage.toCore(), true
}

// brFinish maps a Converse stopReason onto an OpenAI finish_reason.
func brFinish(stopReason string) string {
	switch stopReason {
	case "tool_use":
		return "tool_calls"
	case "max_tokens", "model_context_window_exceeded":
		return "length"
	case "guardrail_intervened", "content_filtered":
		return "content_filter"
	default: // end_turn, stop_sequence, malformed_model_output, malformed_tool_use, unknown
		return "stop"
	}
}

// brErrorDoc recognizes an AWS error document ({"message": "..."} / {"Message": "..."}, optionally with
// "__type") delivered where a result was expected.
func brErrorDoc(m map[string]any) *core.Error {
	msg := str(m["message"])
	if msg == "" {
		msg = str(m["Message"])
	}
	typ := str(m["__type"])
	if msg == "" && typ == "" {
		return nil
	}
	return inBandError(typ, "", msg)
}

// BedrockToOpenAIResponse converts a Converse response body into a chat.completion body. model overrides
// nothing upstream reports (Converse responses carry no model id); it is used as the "model" field.
// A toolUse named "json_tool_call" (see OpenAIToBedrockRequest, response_format) is unwrapped into content.
func BedrockToOpenAIResponse(resp []byte, model string) ([]byte, error) {
	m, err := decodeObject(resp)
	if err != nil {
		return nil, badUpstream("上游返回了无法解析的响应", err)
	}
	message := asMap(asMap(m["output"])["message"])
	if message == nil {
		if e := brErrorDoc(m); e != nil {
			return nil, e
		}
		return nil, badUpstream("上游响应缺少 output.message", nil)
	}
	var text, reasoning strings.Builder
	var calls, thinkingBlocks []any
	unwrapped := false
	for _, rb := range asSlice(message["content"]) {
		b := asMap(rb)
		if t, ok := b["text"].(string); ok {
			text.WriteString(t)
		}
		if tu := asMap(b["toolUse"]); tu != nil {
			args := "{}"
			if in := asMap(tu["input"]); in != nil {
				if j := toJSON(in); j != nil {
					args = string(j)
				}
			}
			if str(tu["name"]) == brJSONToolName {
				text.WriteString(args)
				unwrapped = true
			} else {
				calls = append(calls, map[string]any{
					"id":       str(tu["toolUseId"]),
					"type":     "function",
					"function": map[string]any{"name": str(tu["name"]), "arguments": args},
				})
			}
		}
		if rc := asMap(b["reasoningContent"]); rc != nil {
			if rt := asMap(rc["reasoningText"]); rt != nil {
				reasoning.WriteString(str(rt["text"]))
				thinkingBlocks = append(thinkingBlocks, map[string]any{
					"type": "thinking", "thinking": str(rt["text"]), "signature": str(rt["signature"])})
			}
			if data := str(rc["redactedContent"]); data != "" {
				thinkingBlocks = append(thinkingBlocks, map[string]any{"type": "redacted_thinking", "data": data})
			}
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
		msg["thinking_blocks"] = thinkingBlocks
	}
	if len(calls) > 0 {
		msg["tool_calls"] = calls
	}
	finish := brFinish(str(m["stopReason"]))
	if finish == "tool_calls" && unwrapped && len(calls) == 0 {
		finish = "stop"
	}
	out := map[string]any{
		"id":      "chatcmpl-" + randHex(12),
		"object":  "chat.completion",
		"created": time.Now().Unix(),
		"model":   model,
		"choices": []any{map[string]any{
			"index":         0,
			"message":       msg,
			"finish_reason": finish,
			"logprobs":      nil,
		}},
	}
	if u, ok := UsageFromBedrock(resp); ok {
		out["usage"] = usageToOpenAI(u)
	}
	return toJSON(out), nil
}
