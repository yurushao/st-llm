package convert

import (
	"strings"

	"stllm/internal/core"
)

// AnthropicToOpenAIRequest converts an Anthropic Messages request into an OpenAI chat completions request.
//
// Notable behaviour:
//   - top-level system (string or text blocks) becomes one leading system message; cache_control is dropped.
//   - tool_result blocks become "tool" role messages placed before the remaining user content; images inside a
//     tool_result are moved to the following user message (OpenAI tool messages are text only).
//   - text-only content is emitted as a plain string (many OpenAI-compatible upstreams reject part arrays);
//     user text blocks are joined with blank lines, assistant text blocks are concatenated.
//   - thinking / redacted_thinking blocks and Anthropic server tools are dropped; "thinking" has no portable
//     OpenAI equivalent and is dropped too (use the deployment's extra body for provider-specific switches).
//   - top_k is forwarded as-is (accepted by most OpenAI-compatible Chinese providers, not by OpenAI itself).
func AnthropicToOpenAIRequest(body map[string]any) (map[string]any, error) {
	rawMsgs, ok := body["messages"].([]any)
	if !ok {
		return nil, core.ErrBadRequest("messages 必须是数组")
	}
	out := make(map[string]any, 12)
	if m, ok := body["model"].(string); ok {
		out["model"] = m
	}
	msgs := make([]any, 0, len(rawMsgs)+1)

	if sys := anTextOf(body["system"], "\n\n"); sys != "" {
		msgs = append(msgs, map[string]any{"role": "system", "content": sys})
	}

	for _, rm := range rawMsgs {
		m := asMap(rm)
		if m == nil {
			continue
		}
		role := str(m["role"])
		switch role {
		case "assistant":
			msg := map[string]any{"role": "assistant"}
			var text strings.Builder
			var calls []any
			switch c := m["content"].(type) {
			case string:
				text.WriteString(c)
			case []any:
				for _, rb := range c {
					b := asMap(rb)
					switch str(b["type"]) {
					case "text":
						text.WriteString(str(b["text"]))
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
			}
			if text.Len() > 0 || len(calls) == 0 {
				msg["content"] = text.String()
			} else {
				msg["content"] = nil
			}
			if len(calls) > 0 {
				msg["tool_calls"] = calls
			}
			msgs = append(msgs, msg)
		case "system": // mid-conversation system message
			if t := anTextOf(m["content"], "\n\n"); t != "" {
				msgs = append(msgs, map[string]any{"role": "system", "content": t})
			}
		default: // user
			switch c := m["content"].(type) {
			case string:
				msgs = append(msgs, map[string]any{"role": "user", "content": c})
			case []any:
				var parts []any
				textOnly := true
				for _, rb := range c {
					b := asMap(rb)
					switch str(b["type"]) {
					case "text":
						parts = append(parts, map[string]any{"type": "text", "text": str(b["text"])})
					case "image":
						if p := anImageToPart(b); p != nil {
							parts = append(parts, p)
							textOnly = false
						}
					case "document":
						if t := anDocumentText(b); t != "" {
							parts = append(parts, map[string]any{"type": "text", "text": t})
						}
					case "tool_result":
						text, images := anToolResultContent(b["content"])
						msgs = append(msgs, map[string]any{
							"role":         "tool",
							"tool_call_id": str(b["tool_use_id"]),
							"content":      text,
						})
						if len(images) > 0 {
							parts = append(parts, images...)
							textOnly = false
						}
					}
				}
				if len(parts) == 0 {
					continue
				}
				if textOnly {
					texts := make([]string, len(parts))
					for i, p := range parts {
						texts[i] = str(p.(map[string]any)["text"])
					}
					msgs = append(msgs, map[string]any{"role": "user", "content": strings.Join(texts, "\n\n")})
				} else {
					msgs = append(msgs, map[string]any{"role": "user", "content": parts})
				}
			}
		}
	}
	out["messages"] = msgs

	if v, ok := toInt(body["max_tokens"]); ok && v > 0 {
		out["max_tokens"] = v
	}
	for _, k := range []string{"temperature", "top_p", "top_k"} {
		if _, ok := toFloat(body[k]); ok {
			out[k] = body[k]
		}
	}
	if seqs := asSlice(body["stop_sequences"]); len(seqs) > 0 {
		stop := make([]any, 0, len(seqs))
		for _, s := range seqs {
			if ss, ok := s.(string); ok && ss != "" {
				stop = append(stop, ss)
			}
		}
		if len(stop) > 0 {
			out["stop"] = stop
		}
	}
	if b, ok := body["stream"].(bool); ok {
		out["stream"] = b
	}
	if u := str(asMap(body["metadata"])["user_id"]); u != "" {
		out["user"] = u
	}

	var tools []any
	for _, rt := range asSlice(body["tools"]) {
		t := asMap(rt)
		if t == nil || str(t["name"]) == "" {
			continue
		}
		if typ := str(t["type"]); typ != "" && typ != "custom" {
			continue // Anthropic server/built-in tool: no OpenAI equivalent
		}
		fn := map[string]any{"name": t["name"]}
		if d, ok := t["description"].(string); ok && d != "" {
			fn["description"] = d
		}
		if s := asMap(t["input_schema"]); s != nil {
			fn["parameters"] = deepCopy(s)
		} else {
			fn["parameters"] = map[string]any{"type": "object", "properties": map[string]any{}}
		}
		tools = append(tools, map[string]any{"type": "function", "function": fn})
	}
	if len(tools) > 0 {
		out["tools"] = tools
		if tc := asMap(body["tool_choice"]); tc != nil {
			switch str(tc["type"]) {
			case "auto":
				out["tool_choice"] = "auto"
			case "any":
				out["tool_choice"] = "required"
			case "none":
				out["tool_choice"] = "none"
			case "tool":
				if name := str(tc["name"]); name != "" {
					out["tool_choice"] = map[string]any{"type": "function", "function": map[string]any{"name": name}}
				}
			}
			if d, ok := tc["disable_parallel_tool_use"].(bool); ok && d {
				out["parallel_tool_calls"] = false
			}
		}
	}
	return out, nil
}

// anTextOf flattens Anthropic text content (string or block array) into one string; non-text blocks are skipped.
func anTextOf(content any, sep string) string {
	switch c := content.(type) {
	case string:
		return c
	case []any:
		var parts []string
		for _, rb := range c {
			if b := asMap(rb); str(b["type"]) == "text" {
				if t := str(b["text"]); t != "" {
					parts = append(parts, t)
				}
			}
		}
		return strings.Join(parts, sep)
	}
	return ""
}

// anImageToPart converts an Anthropic image block into an OpenAI image_url part (nil when not representable).
func anImageToPart(b map[string]any) map[string]any {
	src := asMap(b["source"])
	var url string
	switch str(src["type"]) {
	case "base64":
		mt, data := str(src["media_type"]), str(src["data"])
		if data == "" {
			return nil
		}
		if mt == "" {
			mt = sniffImageMIME(data)
		}
		url = "data:" + mt + ";base64," + data
	case "url":
		url = str(src["url"])
	}
	if url == "" {
		return nil
	}
	return map[string]any{"type": "image_url", "image_url": map[string]any{"url": url}}
}

// anDocumentText extracts the text of a text-based document block ("" for PDFs, URLs and files, which are dropped).
func anDocumentText(b map[string]any) string {
	src := asMap(b["source"])
	switch str(src["type"]) {
	case "text":
		return str(src["data"])
	case "content":
		return anTextOf(src["content"], "\n\n")
	}
	return ""
}

// anToolResultContent splits tool_result content into its text and its images (as OpenAI parts).
func anToolResultContent(content any) (string, []any) {
	switch c := content.(type) {
	case string:
		return c, nil
	case []any:
		var texts []string
		var images []any
		for _, rb := range c {
			b := asMap(rb)
			switch str(b["type"]) {
			case "text":
				texts = append(texts, str(b["text"]))
			case "image":
				if p := anImageToPart(b); p != nil {
					images = append(images, p)
				}
			case "document":
				if t := anDocumentText(b); t != "" {
					texts = append(texts, t)
				}
			}
		}
		return strings.Join(texts, "\n"), images
	}
	return "", nil
}
