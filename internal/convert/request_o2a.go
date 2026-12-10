package convert

import (
	"strings"

	"stllm/internal/core"
)

// fallbackMaxTokens is used when neither the client nor the caller supplies a limit
// (Anthropic requires max_tokens).
const fallbackMaxTokens = 4096

// reasoningBudgets maps OpenAI reasoning_effort onto an Anthropic extended-thinking budget.
// Anthropic requires budget_tokens >= 1024 and < max_tokens.
var reasoningBudgets = map[string]int64{
	"low":    1024,
	"medium": 4096,
	"high":   16384,
	"xhigh":  32768,
	"max":    32768,
}

const jsonObjectInstruction = "Respond with a single valid JSON object only. Do not add any text, explanation or markdown code fences around it."

// OpenAIToAnthropicRequest converts an OpenAI chat completions request into an Anthropic Messages request.
//
// Notable behaviour:
//   - system/developer messages are hoisted into the top-level "system" (joined with blank lines; emitted as a
//     block array only when a part carries cache_control).
//   - consecutive same-role messages are merged; tool messages become tool_result blocks of one user message.
//   - response_format json_object/json_schema is best effort: an instruction is appended to the system prompt.
//   - reasoning_effort maps to thinking{type:"enabled",budget_tokens}; if max_tokens would not exceed the budget it
//     is raised by the budget. With thinking on, temperature/top_k are dropped, top_p is kept only within [0.95,1]
//     and a forced tool_choice is downgraded to auto (Anthropic rejects those combinations).
//   - only fields Anthropic accepts are emitted; OpenAI-only params are dropped.
func OpenAIToAnthropicRequest(body map[string]any, defaultMaxTokens int) (map[string]any, error) {
	rawMsgs, ok := body["messages"].([]any)
	if !ok {
		return nil, core.ErrBadRequest("messages 必须是数组")
	}
	out := make(map[string]any, 12)
	if m, ok := body["model"].(string); ok {
		out["model"] = m
	}

	// ---- max_tokens ----
	maxTokens := int64(0)
	if v, ok := toInt(body["max_completion_tokens"]); ok && v > 0 {
		maxTokens = v
	} else if v, ok := toInt(body["max_tokens"]); ok && v > 0 {
		maxTokens = v
	}
	if maxTokens <= 0 {
		maxTokens = int64(defaultMaxTokens)
	}
	if maxTokens <= 0 {
		maxTokens = fallbackMaxTokens
	}

	// ---- messages ----
	var system []any
	var msgs []any
	appendBlocks := func(role string, blocks []any) {
		if len(blocks) == 0 {
			return
		}
		if n := len(msgs); n > 0 {
			last := msgs[n-1].(map[string]any)
			if last["role"] == role {
				last["content"] = append(last["content"].([]any), blocks...)
				return
			}
		}
		msgs = append(msgs, map[string]any{"role": role, "content": blocks})
	}
	for _, rm := range rawMsgs {
		m := asMap(rm)
		if m == nil {
			continue
		}
		switch str(m["role"]) {
		case "system", "developer":
			blocks, err := oaContentToBlocks(m["content"], false)
			if err != nil {
				return nil, err
			}
			system = append(system, blocks...)
		case "assistant":
			var blocks []any
			for _, tb := range asSlice(m["thinking_blocks"]) { // LiteLLM convention: signed thinking blocks round trip
				if t := str(asMap(tb)["type"]); t == "thinking" || t == "redacted_thinking" {
					blocks = append(blocks, deepCopy(tb))
				}
			}
			cb, err := oaContentToBlocks(m["content"], false)
			if err != nil {
				return nil, err
			}
			blocks = append(blocks, cb...)
			for _, rc := range asSlice(m["tool_calls"]) {
				tc := asMap(rc)
				fn := asMap(tc["function"])
				if tc == nil || fn == nil {
					continue
				}
				id := str(tc["id"])
				if id == "" {
					id = "call_" + randHex(8)
				}
				blocks = append(blocks, map[string]any{
					"type":  "tool_use",
					"id":    sanitizeToolID(id),
					"name":  str(fn["name"]),
					"input": parseToolArguments(fn["arguments"]),
				})
			}
			appendBlocks("assistant", blocks)
		case "tool":
			tr := map[string]any{"type": "tool_result", "tool_use_id": sanitizeToolID(str(m["tool_call_id"]))}
			if s, ok := m["content"].(string); ok {
				tr["content"] = s
			} else {
				blocks, err := oaContentToBlocks(m["content"], true)
				if err != nil {
					return nil, err
				}
				if len(blocks) == 0 {
					tr["content"] = ""
				} else {
					tr["content"] = blocks
				}
			}
			appendBlocks("user", []any{tr})
		default: // user and anything unknown is treated as user input
			blocks, err := oaContentToBlocks(m["content"], true)
			if err != nil {
				return nil, err
			}
			appendBlocks("user", blocks)
		}
	}
	// A message holding exactly one plain text block is emitted in the compact string form.
	for _, rm := range msgs {
		m := rm.(map[string]any)
		blocks := m["content"].([]any)
		if len(blocks) == 1 {
			if b := blocks[0].(map[string]any); b["type"] == "text" && len(b) == 2 {
				m["content"] = b["text"]
			}
		}
	}
	if msgs == nil {
		msgs = []any{}
	}
	out["messages"] = msgs

	// ---- response_format (best effort) ----
	if rf := asMap(body["response_format"]); rf != nil {
		switch str(rf["type"]) {
		case "json_object":
			system = append(system, map[string]any{"type": "text", "text": jsonObjectInstruction})
		case "json_schema":
			text := jsonObjectInstruction
			js := asMap(rf["json_schema"])
			if schema, ok := js["schema"]; ok && schema != nil {
				if b := toJSON(schema); b != nil {
					text += " The JSON object must conform to this JSON Schema:\n" + string(b)
				}
			}
			system = append(system, map[string]any{"type": "text", "text": text})
		}
	}
	if len(system) > 0 {
		plain := true
		for _, b := range system {
			if len(b.(map[string]any)) != 2 {
				plain = false
				break
			}
		}
		if plain {
			parts := make([]string, len(system))
			for i, b := range system {
				parts[i] = str(b.(map[string]any)["text"])
			}
			out["system"] = strings.Join(parts, "\n\n")
		} else {
			out["system"] = system
		}
	}

	// ---- thinking ----
	thinkingOn := false
	if th := asMap(body["thinking"]); th != nil {
		out["thinking"] = deepCopy(th)
		t := str(th["type"])
		thinkingOn = t == "enabled" || t == "adaptive"
	} else if budget, ok := reasoningBudgets[strings.ToLower(str(body["reasoning_effort"]))]; ok {
		if maxTokens <= budget {
			maxTokens += budget
		}
		out["thinking"] = map[string]any{"type": "enabled", "budget_tokens": budget}
		thinkingOn = true
	}
	if oc := asMap(body["output_config"]); oc != nil { // Anthropic-native escape hatch (effort etc.)
		out["output_config"] = deepCopy(oc)
	}
	out["max_tokens"] = maxTokens

	// ---- sampling ----
	if f, ok := toFloat(body["temperature"]); ok && !thinkingOn {
		switch {
		case f < 0:
			out["temperature"] = 0
		case f > 1:
			out["temperature"] = 1
		default:
			out["temperature"] = body["temperature"]
		}
	}
	if f, ok := toFloat(body["top_p"]); ok && (!thinkingOn || (f >= 0.95 && f <= 1)) {
		out["top_p"] = body["top_p"]
	}
	if _, ok := toInt(body["top_k"]); ok && !thinkingOn {
		out["top_k"] = body["top_k"]
	}
	switch s := body["stop"].(type) {
	case string:
		if strings.TrimSpace(s) != "" {
			out["stop_sequences"] = []any{s}
		}
	case []any:
		var seqs []any
		for _, e := range s {
			if es, ok := e.(string); ok && strings.TrimSpace(es) != "" {
				seqs = append(seqs, es)
			}
		}
		if len(seqs) > 0 {
			out["stop_sequences"] = seqs
		}
	}
	if b, ok := body["stream"].(bool); ok {
		out["stream"] = b
	}
	if u, ok := body["user"].(string); ok && u != "" {
		out["metadata"] = map[string]any{"user_id": u}
	}

	// ---- tools ----
	var tools []any
	for _, rt := range asSlice(body["tools"]) {
		t := asMap(rt)
		fn := asMap(t["function"])
		if fn == nil || str(fn["name"]) == "" {
			continue // non-function tool types have no Anthropic equivalent
		}
		at := map[string]any{"name": fn["name"]}
		if d, ok := fn["description"].(string); ok && d != "" {
			at["description"] = d
		}
		if p := asMap(fn["parameters"]); p != nil {
			at["input_schema"] = deepCopy(p)
		} else {
			at["input_schema"] = map[string]any{"type": "object", "properties": map[string]any{}}
		}
		if cc := asMap(t["cache_control"]); cc != nil {
			at["cache_control"] = deepCopy(cc)
		}
		tools = append(tools, at)
	}
	if len(tools) > 0 {
		out["tools"] = tools
		var choice map[string]any
		switch tc := body["tool_choice"].(type) {
		case string:
			switch tc {
			case "auto":
				choice = map[string]any{"type": "auto"}
			case "none":
				choice = map[string]any{"type": "none"}
			case "required":
				choice = map[string]any{"type": "any"}
			}
		case map[string]any:
			if name := str(asMap(tc["function"])["name"]); name != "" {
				choice = map[string]any{"type": "tool", "name": name}
			}
		}
		if thinkingOn && choice != nil && (choice["type"] == "any" || choice["type"] == "tool") {
			choice = map[string]any{"type": "auto"}
		}
		if p, ok := body["parallel_tool_calls"].(bool); ok && !p {
			if choice == nil {
				choice = map[string]any{"type": "auto"}
			}
			if choice["type"] != "none" {
				choice["disable_parallel_tool_use"] = true
			}
		}
		if choice != nil {
			out["tool_choice"] = choice
		}
	}
	return out, nil
}

// parseToolArguments turns OpenAI function arguments (a JSON string) into the object Anthropic expects.
// Empty, invalid or non-object arguments become {}.
func parseToolArguments(v any) map[string]any {
	switch a := v.(type) {
	case map[string]any:
		return deepCopy(a).(map[string]any)
	case string:
		if strings.TrimSpace(a) != "" {
			if m, err := decodeObject([]byte(a)); err == nil {
				return m
			}
		}
	}
	return map[string]any{}
}

// oaContentToBlocks converts OpenAI message content (string or parts) to Anthropic content blocks.
// Blank text is dropped because Anthropic rejects empty text blocks. Media parts are only kept when allowMedia.
func oaContentToBlocks(content any, allowMedia bool) ([]any, error) {
	switch c := content.(type) {
	case string:
		if strings.TrimSpace(c) == "" {
			return nil, nil
		}
		return []any{map[string]any{"type": "text", "text": c}}, nil
	case []any:
		var blocks []any
		for _, rp := range c {
			p := asMap(rp)
			if p == nil {
				if s, ok := rp.(string); ok && strings.TrimSpace(s) != "" {
					blocks = append(blocks, map[string]any{"type": "text", "text": s})
				}
				continue
			}
			switch str(p["type"]) {
			case "text", "input_text":
				text := str(p["text"])
				if strings.TrimSpace(text) == "" {
					continue
				}
				b := map[string]any{"type": "text", "text": text}
				if cc := asMap(p["cache_control"]); cc != nil {
					b["cache_control"] = deepCopy(cc)
				}
				blocks = append(blocks, b)
			case "refusal":
				if text := str(p["refusal"]); strings.TrimSpace(text) != "" {
					blocks = append(blocks, map[string]any{"type": "text", "text": text})
				}
			case "image_url":
				if !allowMedia {
					continue
				}
				url := str(p["image_url"])
				if iu := asMap(p["image_url"]); iu != nil {
					url = str(iu["url"])
				}
				src, err := imageSource(url)
				if err != nil {
					return nil, err
				}
				b := map[string]any{"type": "image", "source": src}
				if cc := asMap(p["cache_control"]); cc != nil {
					b["cache_control"] = deepCopy(cc)
				}
				blocks = append(blocks, b)
			case "file":
				if !allowMedia {
					continue
				}
				// OpenAI file part with inline data: only PDFs map onto an Anthropic document block.
				mime, data, ok := parseDataURL(str(asMap(p["file"])["file_data"]))
				if ok && mime == "application/pdf" {
					blocks = append(blocks, map[string]any{"type": "document", "source": map[string]any{
						"type": "base64", "media_type": mime, "data": data,
					}})
				}
			case "image", "document":
				// Anthropic-native block sent through the OpenAI surface: pass through.
				if allowMedia && asMap(p["source"]) != nil {
					blocks = append(blocks, deepCopy(p))
				}
			}
		}
		return blocks, nil
	}
	return nil, nil
}

// imageSource maps an OpenAI image_url onto an Anthropic image source.
func imageSource(url string) (map[string]any, error) {
	if strings.HasPrefix(url, "http://") || strings.HasPrefix(url, "https://") {
		return map[string]any{"type": "url", "url": url}, nil
	}
	mime, data, ok := parseDataURL(url)
	if !ok {
		return nil, core.ErrBadRequest("image_url 仅支持 http(s) 链接或 base64 data URL")
	}
	if mime == "" {
		mime = sniffImageMIME(data)
	}
	return map[string]any{"type": "base64", "media_type": mime, "data": data}, nil
}

// parseDataURL splits "data:<mime>[;param];base64,<data>". Only base64 payloads are accepted.
func parseDataURL(url string) (mime, data string, ok bool) {
	if !strings.HasPrefix(url, "data:") {
		return "", "", false
	}
	meta, payload, found := strings.Cut(url[5:], ",")
	if !found || !strings.HasSuffix(meta, ";base64") {
		return "", "", false
	}
	mime, _, _ = strings.Cut(meta, ";")
	return strings.TrimSpace(mime), payload, true
}

// sniffImageMIME guesses the media type from the base64 magic prefix when the data URL omitted it.
func sniffImageMIME(b64 string) string {
	switch {
	case strings.HasPrefix(b64, "iVBOR"):
		return "image/png"
	case strings.HasPrefix(b64, "R0lGOD"):
		return "image/gif"
	case strings.HasPrefix(b64, "UklGR"):
		return "image/webp"
	}
	return "image/jpeg"
}
