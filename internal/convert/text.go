package convert

import (
	"strings"
	"unicode/utf8"

	"stllm/internal/core"
)

// walkInputTexts visits every input text of a request body. When fn returns a different string the value is
// replaced IN PLACE (callers that must not mutate pass a copy, or an fn that returns its input).
// It returns the number of replaced texts.
func walkInputTexts(body map[string]any, format string, fn func(role, text string) string) int {
	changed := 0
	visit := func(holder map[string]any, key, role string) {
		s, ok := holder[key].(string)
		if !ok || s == "" {
			return
		}
		if n := fn(role, s); n != s {
			holder[key] = n
			changed++
		}
	}
	visitList := func(holder map[string]any, key, role string) {
		list, ok := holder[key].([]any)
		if !ok {
			visit(holder, key, role)
			return
		}
		for i, e := range list {
			if s, ok := e.(string); ok && s != "" {
				if n := fn(role, s); n != s {
					list[i] = n
					changed++
				}
			}
		}
	}

	if isAnthropic(format) {
		var blocks func(content any, role string)
		blocks = func(content any, role string) {
			for _, rb := range asSlice(content) {
				b := asMap(rb)
				switch str(b["type"]) {
				case "text":
					visit(b, "text", role)
				case "tool_result":
					if _, ok := b["content"].(string); ok {
						visit(b, "content", "tool")
					} else {
						blocks(b["content"], "tool")
					}
				case "document":
					if src := asMap(b["source"]); str(src["type"]) == "text" {
						visit(src, "data", RoleDocument)
					} else if str(src["type"]) == "content" {
						blocks(src["content"], role)
					}
				}
			}
		}
		if _, ok := body["system"].(string); ok {
			visit(body, "system", "system")
		} else {
			blocks(body["system"], "system")
		}
		for _, rm := range asSlice(body["messages"]) {
			m := asMap(rm)
			if m == nil {
				continue
			}
			role := str(m["role"])
			if _, ok := m["content"].(string); ok {
				visit(m, "content", role)
			} else {
				blocks(m["content"], role)
			}
		}
		return changed
	}

	for _, rm := range asSlice(body["messages"]) {
		m := asMap(rm)
		if m == nil {
			continue
		}
		role := str(m["role"])
		if _, ok := m["content"].(string); ok {
			visit(m, "content", role)
			continue
		}
		for _, rp := range asSlice(m["content"]) {
			p := asMap(rp)
			if t := str(p["type"]); t == "text" || t == "input_text" {
				visit(p, "text", role)
			}
		}
	}
	// Legacy completions ("prompt") and embeddings ("input") bodies: string or array of strings.
	visitList(body, "prompt", "user")
	visitList(body, "input", "user")
	return changed
}

// MapInputTexts walks every piece of INPUT text in a request body of the given format — system prompts, message
// string content, text parts and tool results (plus "prompt"/"input" of completions/embeddings bodies); tool and
// function descriptions, tool-call arguments and reasoning are NOT included — and replaces it with fn's result when
// different. role is the message role ("system", "user", "assistant", "tool"), or RoleDocument for the text of an
// attached document (Anthropic text documents and inline base64 files of a text media type, see files_text.go). It returns a new body if anything
// changed (the input is never mutated) and the number of changed texts; otherwise the original body and 0.
func MapInputTexts(body map[string]any, format string, fn func(role, text string) string) (map[string]any, int) {
	if body == nil {
		return body, 0
	}
	cp := make(map[string]any, len(body))
	for k, v := range body {
		switch k {
		case "messages", "system", "prompt", "input":
			cp[k] = deepCopy(v) // only structure is copied; strings are shared
		default:
			cp[k] = v
		}
	}
	n := walkInputTexts(cp, format, fn) + walkInlineFiles(cp, format, fn)
	if n == 0 {
		return body, 0
	}
	return cp, n
}

// InputText concatenates all input text of a request body, one text per line (for token estimation / moderation).
func InputText(body map[string]any, format string) string {
	var sb strings.Builder
	walkInputTexts(body, format, func(_, text string) string {
		if sb.Len() > 0 {
			sb.WriteByte('\n')
		}
		sb.WriteString(text)
		return text
	})
	return sb.String()
}

// ResponseText returns the visible output text of a non-stream response body: all choices' message content
// (or legacy completion text) for OpenAI, all text blocks for Anthropic. Reasoning is excluded.
func ResponseText(format string, resp []byte) string {
	m, err := decodeObject(resp)
	if err != nil {
		return ""
	}
	var sb strings.Builder
	walkResponseTexts(m, format, func(text string) string {
		sb.WriteString(text)
		return text
	})
	return sb.String()
}

// MapResponseTexts rewrites the visible output text of a non-stream response (for output masking). It returns
// the original bytes when nothing changed, otherwise a re-encoded body (object key order is not preserved).
func MapResponseTexts(format string, resp []byte, fn func(text string) string) ([]byte, int, error) {
	m, err := decodeObject(resp)
	if err != nil {
		return nil, 0, core.ErrInternal("响应体无法解析", err)
	}
	n := walkResponseTexts(m, format, fn)
	if n == 0 {
		return resp, 0, nil
	}
	return toJSON(m), n, nil
}

func walkResponseTexts(m map[string]any, format string, fn func(text string) string) int {
	changed := 0
	visit := func(holder map[string]any, key string) {
		s, ok := holder[key].(string)
		if !ok || s == "" {
			return
		}
		if n := fn(s); n != s {
			holder[key] = n
			changed++
		}
	}
	if isAnthropic(format) {
		for _, rb := range asSlice(m["content"]) {
			if b := asMap(rb); str(b["type"]) == "text" {
				visit(b, "text")
			}
		}
		return changed
	}
	for _, rc := range asSlice(m["choices"]) {
		c := asMap(rc)
		if c == nil {
			continue
		}
		visit(c, "text") // legacy completions
		msg := asMap(c["message"])
		if msg == nil {
			continue
		}
		if _, ok := msg["content"].(string); ok {
			visit(msg, "content")
			continue
		}
		for _, rp := range asSlice(msg["content"]) {
			if p := asMap(rp); str(p["type"]) == "text" || str(p["type"]) == "output_text" {
				visit(p, "text")
			}
		}
	}
	return changed
}

// ---- token estimation ----

const (
	tokensPerMessage = 4    // role / separators overhead per message
	tokensPerRequest = 3    // reply priming
	tokensPerImage   = 1000 // flat cost per image (real cost depends on resolution and provider)
	tokensPerPDFMin  = 1500 // floor for an inline PDF document
)

// IsCJK is isCJK for other packages (the chunker of gateway-managed vector stores counts tokens with the same
// rule as EstimateTokens).
func IsCJK(r rune) bool { return isCJK(r) }

// isCJK reports whether r is a CJK ideograph, kana, hangul or full-width form — scripts where tokenizers
// produce roughly one token per character.
func isCJK(r rune) bool {
	switch {
	case r < 0x2E80:
		return false
	case r <= 0x9FFF: // CJK radicals, punctuation, kana, bopomofo, unified ideographs (+ext A)
		return true
	case r >= 0xAC00 && r <= 0xD7AF: // hangul syllables
		return true
	case r >= 0xF900 && r <= 0xFAFF: // compatibility ideographs
		return true
	case r >= 0xFF00 && r <= 0xFFEF: // full-width forms
		return true
	case r >= 0x20000 && r <= 0x3FFFF: // ideograph extensions B+
		return true
	}
	return false
}

// EstimateTokens is a fast tokenizer-free heuristic: every CJK character counts as 1 token (ratio 1.0 token/char,
// a deliberately conservative upper-range figure — real tokenizers land between ~0.6 and ~1.5 depending on the
// model), all other text counts 1 token per 4 UTF-8 bytes (rounded up).
func EstimateTokens(text string) int64 {
	var cjk, other int64
	for i := 0; i < len(text); {
		c := text[i]
		if c < 0x80 {
			other++
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(text[i:])
		if isCJK(r) {
			cjk++
		} else {
			other += int64(size)
		}
		i += size
	}
	return cjk + (other+3)/4
}

// EstimateRequestTokens estimates the prompt tokens of a request body: all texts, a fixed overhead per message,
// tool-call arguments in the history, the serialized tool schemas and a flat cost per image/document.
func EstimateRequestTokens(body map[string]any, format string) int64 {
	if body == nil {
		return 0
	}
	total := int64(tokensPerRequest)
	walkInputTexts(body, format, func(_, text string) string {
		total += EstimateTokens(text)
		return text
	})
	msgs := asSlice(body["messages"])
	total += int64(len(msgs)) * tokensPerMessage
	if tools := asSlice(body["tools"]); len(tools) > 0 {
		total += EstimateTokens(string(toJSON(tools)))
	}
	anth := isAnthropic(format)
	var media func(content any)
	media = func(content any) {
		for _, rb := range asSlice(content) {
			b := asMap(rb)
			switch str(b["type"]) {
			case "image_url", "image", "input_image":
				total += tokensPerImage
			case "document", "file":
				src := asMap(b["source"])
				if t := str(src["type"]); t == "text" || t == "content" {
					continue // already counted as text
				}
				n := int64(len(str(src["data"]))+len(str(asMap(b["file"])["file_data"]))) / 16
				if n < tokensPerPDFMin {
					n = tokensPerPDFMin
				}
				total += n
			case "tool_use":
				total += EstimateTokens(str(b["name"])) + EstimateTokens(string(toJSON(b["input"])))
			case "thinking":
				total += EstimateTokens(str(b["thinking"]))
			case "tool_result":
				media(b["content"])
			}
		}
	}
	for _, rm := range msgs {
		m := asMap(rm)
		if m == nil {
			continue
		}
		media(m["content"])
		if !anth {
			for _, rc := range asSlice(m["tool_calls"]) {
				fn := asMap(asMap(rc)["function"])
				total += EstimateTokens(str(fn["name"])) + EstimateTokens(str(fn["arguments"]))
			}
		}
	}
	return total
}
