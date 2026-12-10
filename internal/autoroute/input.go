package autoroute

import "strings"

// Request shapes ExtractInput understands.
const (
	ShapeChat      = "chat"      // OpenAI Chat Completions: messages[]
	ShapeMessages  = "messages"  // Anthropic Messages: system + messages[]
	ShapeResponses = "responses" // OpenAI Responses: instructions + input (string or item list)
)

// Input is what a router looks at: the caller's current ask, never the system prompt (a per-session
// constant that says nothing about how requests differ and would saturate every keyword threshold).
type Input struct {
	// Ask is the newest user turn that carries human text, with harness reminder blocks removed.
	// "" when the request has none (for instance an agent loop's tool-result turn).
	Ask string
	// EstTokens is the estimated size of the whole prompt (set by the caller of ExtractInput).
	EstTokens int64
	HasImages bool
	HasTools  bool
}

// maxAskBytes bounds how much text is collected from one turn.
const maxAskBytes = 256 << 10

// ExtractInput reads the routing-relevant facts out of a decoded request body.
func ExtractInput(body map[string]any, shape string) Input {
	var in Input
	if tools, ok := body["tools"].([]any); ok && len(tools) > 0 {
		in.HasTools = true
	}
	if fns, ok := body["functions"].([]any); ok && len(fns) > 0 {
		in.HasTools = true
	}
	var turns []any
	switch shape {
	case ShapeResponses:
		switch v := body["input"].(type) {
		case string:
			in.Ask = cleanAsk(v)
			return in
		case []any:
			turns = v
		}
	default:
		turns, _ = body["messages"].([]any)
	}
	for i := len(turns) - 1; i >= 0; i-- {
		m, ok := turns[i].(map[string]any)
		if !ok {
			continue
		}
		role, _ := m["role"].(string)
		if contentHasImage(m["content"]) {
			in.HasImages = true
		}
		if role != "user" || in.Ask != "" {
			continue
		}
		// Responses input items without a role (function_call_output, reasoning ...) are plumbing.
		in.Ask = cleanAsk(contentText(m["content"]))
	}
	return in
}

// contentText flattens message content to its human text: a string, or the text parts of a part list
// (OpenAI "text", Anthropic "text", Responses "input_text"). Tool results and images contribute nothing.
func contentText(c any) string {
	switch v := c.(type) {
	case string:
		return v
	case []any:
		var b strings.Builder
		for _, p := range v {
			pm, ok := p.(map[string]any)
			if !ok {
				continue
			}
			switch pm["type"] {
			case "text", "input_text":
				if t, ok := pm["text"].(string); ok && t != "" {
					if b.Len() > 0 {
						b.WriteByte(' ')
					}
					if b.Len()+len(t) > maxAskBytes {
						t = cutUTF8(t, maxAskBytes-b.Len())
					}
					b.WriteString(t)
				}
			}
			if b.Len() >= maxAskBytes {
				break
			}
		}
		return b.String()
	}
	return ""
}

func contentHasImage(c any) bool {
	parts, ok := c.([]any)
	if !ok {
		return false
	}
	for _, p := range parts {
		if pm, ok := p.(map[string]any); ok {
			switch pm["type"] {
			case "image_url", "image", "input_image":
				return true
			}
		}
	}
	return false
}

func cleanAsk(s string) string {
	if len(s) > maxAskBytes {
		s = cutUTF8(s, maxAskBytes)
	}
	return strings.TrimSpace(stripBlocks(s, "<system-reminder>", "</system-reminder>"))
}

// stripBlocks removes complete open…close blocks (ASCII case-insensitive). Agent harnesses inject such
// blocks into user turns; they are plumbing, not something a human asked for. An unclosed opener is not a
// block and stays, so prose that merely mentions the tag is not eaten.
func stripBlocks(s, open, closeTag string) string {
	if len(s) < len(open)+len(closeTag) {
		return s
	}
	lower := asciiLower(s) // only A-Z change, so byte offsets of matches are valid in s as well
	if !strings.Contains(lower, open) {
		return s
	}
	var b strings.Builder
	pos := 0
	for {
		i := strings.Index(lower[pos:], open)
		if i < 0 {
			break
		}
		start := pos + i
		j := strings.Index(lower[start+len(open):], closeTag)
		if j < 0 {
			break
		}
		b.WriteString(s[pos:start])
		pos = start + len(open) + j + len(closeTag)
	}
	b.WriteString(s[pos:])
	return b.String()
}

// asciiLower lowers A-Z only, keeping every byte offset.
func asciiLower(s string) string {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 'A' && c <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if c := b[j]; c >= 'A' && c <= 'Z' {
					b[j] = c + 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

// cutUTF8 truncates s to at most n bytes without splitting a UTF-8 sequence.
func cutUTF8(s string, n int) string {
	if n <= 0 {
		return ""
	}
	if len(s) <= n {
		return s
	}
	for n > 0 && s[n]&0xC0 == 0x80 {
		n--
	}
	return s[:n]
}

// cutRunes truncates s to at most n runes.
func cutRunes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	count := 0
	for i := range s {
		if count == n {
			return s[:i]
		}
		count++
	}
	return s
}

// askTokens estimates the token count of an ask: one token per four ASCII characters (LiteLLM's
// len/4 heuristic, identical for Latin text) plus one per CJK character, which len/4 would undercount
// roughly fourfold for Chinese.
func askTokens(s string) int {
	other, cjk := 0, 0
	for _, r := range s {
		if isCJK(r) {
			cjk++
		} else {
			other++
		}
	}
	return other/4 + cjk
}
