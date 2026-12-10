package convert

import (
	"bytes"
	"strings"

	"stllm/internal/core"
)

// OpenAI Realtime API events, as far as the gateway reads them: usage for metering (server events) and the
// text a client sends, for input guardrails (client events). Everything else is relayed untouched.
// Event reference: https://platform.openai.com/docs/api-reference/realtime-server-events and
// .../realtime-client-events (GA schema; read on 2026-12-10).

// RealtimeEventType returns the "type" of an event without decoding the rest ("" when the message is not a
// JSON object with a string type). Events are large (base64 audio): the type is found by a bounded scan when
// it leads the object, which is how every known client and server writes it.
func RealtimeEventType(data []byte) string {
	if t, ok := leadingType(data); ok {
		return t
	}
	var head struct {
		Type flexString `json:"type"`
	}
	if lenientUnmarshal(data, &head) != nil {
		return ""
	}
	return string(head.Type)
}

// leadingType reads `{"type":"<plain ascii>"` at the very start of data.
func leadingType(data []byte) (string, bool) {
	i := 0
	skip := func() {
		for i < len(data) && (data[i] == ' ' || data[i] == '\n' || data[i] == '\t' || data[i] == '\r') {
			i++
		}
	}
	skip()
	if i >= len(data) || data[i] != '{' {
		return "", false
	}
	i++
	skip()
	const key = `"type"`
	if !bytes.HasPrefix(data[i:], []byte(key)) {
		return "", false
	}
	i += len(key)
	skip()
	if i >= len(data) || data[i] != ':' {
		return "", false
	}
	i++
	skip()
	if i >= len(data) || data[i] != '"' {
		return "", false
	}
	i++
	start := i
	for i < len(data) && i-start <= 128 {
		c := data[i]
		if c == '"' {
			return string(data[start:i]), true
		}
		if c == '\\' || c < 0x20 || c >= 0x7f {
			return "", false
		}
		i++
	}
	return "", false
}

// rtUsageIn is the usage object of a realtime response (response.done) and, with Type "tokens", of an input
// transcription (conversation.item.input_audio_transcription.completed).
type rtUsageIn struct {
	Type         flexString `json:"type"` // transcription only: "tokens" | "duration"
	TotalTokens  num        `json:"total_tokens"`
	InputTokens  num        `json:"input_tokens"`
	OutputTokens num        `json:"output_tokens"`
	Seconds      float64    `json:"seconds"`
	InputDetails *struct {
		TextTokens    num `json:"text_tokens"`
		AudioTokens   num `json:"audio_tokens"`
		ImageTokens   num `json:"image_tokens"`
		CachedTokens  num `json:"cached_tokens"`
		CachedDetails *struct {
			TextTokens  num `json:"text_tokens"`
			AudioTokens num `json:"audio_tokens"`
			ImageTokens num `json:"image_tokens"`
		} `json:"cached_tokens_details"`
	} `json:"input_token_details"`
	OutputDetails *struct {
		TextTokens  num `json:"text_tokens"`
		AudioTokens num `json:"audio_tokens"`
	} `json:"output_token_details"`
}

// toCore normalizes realtime usage. input_tokens is taken to include the cached tokens (cached_tokens is a
// detail of it, as in the Chat Completions usage) and input_token_details.audio_tokens to include the cached
// audio tokens; OpenAI's reference does not state either explicitly.
func (u *rtUsageIn) toCore() core.Usage {
	pos := func(n num) int64 { return max(int64(n), 0) }
	out := core.Usage{PromptTokens: pos(u.InputTokens), CompletionTokens: pos(u.OutputTokens)}
	if d := u.InputDetails; d != nil {
		out.CacheReadTokens = min(pos(d.CachedTokens), out.PromptTokens)
		out.AudioInputTokens = min(pos(d.AudioTokens), out.PromptTokens)
		if c := d.CachedDetails; c != nil {
			out.AudioCacheReadTokens = min(pos(c.AudioTokens), out.CacheReadTokens, out.AudioInputTokens)
		}
	}
	if d := u.OutputDetails; d != nil {
		out.AudioOutputTokens = min(pos(d.AudioTokens), out.CompletionTokens)
	}
	return out
}

// RealtimeResponse is what the gateway reads from a response.done server event.
type RealtimeResponse struct {
	ID     string
	Status string // completed | cancelled | failed | incomplete
	Usage  core.Usage
	// HasUsage is false when the event carried no usage (a cancelled response may not).
	HasUsage bool
	// Text is the text the model produced: output text parts and the transcripts of audio parts.
	Text string
}

// ParseRealtimeResponseDone decodes a response.done event.
func ParseRealtimeResponseDone(data []byte, captureText bool, maxText int) (RealtimeResponse, bool) {
	var in struct {
		Response *struct {
			ID     flexString `json:"id"`
			Status flexString `json:"status"`
			Usage  *rtUsageIn `json:"usage"`
			Output []struct {
				Content []struct {
					Type       flexString `json:"type"`
					Text       flexString `json:"text"`
					Transcript flexString `json:"transcript"`
				} `json:"content"`
			} `json:"output"`
		} `json:"response"`
	}
	if lenientUnmarshal(data, &in) != nil || in.Response == nil {
		return RealtimeResponse{}, false
	}
	out := RealtimeResponse{ID: string(in.Response.ID), Status: string(in.Response.Status)}
	if u := in.Response.Usage; u != nil && (u.InputTokens != 0 || u.OutputTokens != 0 || u.TotalTokens != 0) {
		out.Usage, out.HasUsage = u.toCore(), true
	}
	if captureText {
		var sb strings.Builder
		for _, item := range in.Response.Output {
			for _, c := range item.Content {
				for _, s := range []string{string(c.Text), string(c.Transcript)} {
					if s != "" && sb.Len() < maxText {
						sb.WriteString(s)
					}
				}
			}
		}
		out.Text = sb.String()
		if len(out.Text) > maxText {
			out.Text = out.Text[:maxText]
		}
	}
	return out, true
}

// ParseRealtimeTranscriptionUsage decodes the usage of a conversation.item.input_audio_transcription.completed
// event. ok is true only for token-based usage; duration-based usage (seconds) is returned in seconds.
func ParseRealtimeTranscriptionUsage(data []byte) (u core.Usage, seconds float64, ok bool) {
	var in struct {
		Usage *rtUsageIn `json:"usage"`
	}
	if lenientUnmarshal(data, &in) != nil || in.Usage == nil {
		return core.Usage{}, 0, false
	}
	if strings.EqualFold(string(in.Usage.Type), "duration") {
		return core.Usage{}, in.Usage.Seconds, false
	}
	if in.Usage.InputTokens == 0 && in.Usage.OutputTokens == 0 {
		return core.Usage{}, 0, false
	}
	return in.Usage.toCore(), 0, true
}

// RealtimeSessionID reads session.id from a session.created / session.updated event.
func RealtimeSessionID(data []byte) string {
	var in struct {
		Session struct {
			ID flexString `json:"id"`
		} `json:"session"`
	}
	if lenientUnmarshal(data, &in) != nil {
		return ""
	}
	return string(in.Session.ID)
}

// realtimeCarriesText reports whether a client event type can carry caller-written text.
func realtimeCarriesText(typ string) bool {
	switch typ {
	case "conversation.item.create", "session.update", "response.create", "transcription_session.update":
		return true
	}
	return false
}

// MapRealtimeClientTexts applies fn to the text a client event carries and returns the rewritten event with the
// number of texts visited. The input is never mutated; events of other types are returned as they are with 0.
//
// Visited: conversation.item.create — item.content[].text of input_text / text parts and item.output of a
// function_call_output; session.update — session.instructions; response.create — response.instructions and the
// items of response.input. Not visited: audio (input_audio_buffer.append, input_audio parts), images, function
// call arguments, tool definitions.
func MapRealtimeClientTexts(event map[string]any, fn func(text string) string) (map[string]any, int) {
	typ := str(event["type"])
	if !realtimeCarriesText(typ) {
		return event, 0
	}
	n := 0
	mapItem := func(v any) any {
		item := asMap(v)
		if item == nil {
			return v
		}
		out := item
		copied := false
		set := func(k string, val any) {
			if !copied {
				out = make(map[string]any, len(item))
				for kk, vv := range item {
					out[kk] = vv
				}
				copied = true
			}
			out[k] = val
		}
		if parts := asSlice(item["content"]); len(parts) > 0 {
			np := make([]any, len(parts))
			changed := false
			for i, rp := range parts {
				p := asMap(rp)
				np[i] = rp
				if p == nil {
					continue
				}
				switch str(p["type"]) {
				case "input_text", "text", "output_text":
					if s, ok := p["text"].(string); ok && s != "" {
						n++
						if r := fn(s); r != s {
							cp := make(map[string]any, len(p))
							for kk, vv := range p {
								cp[kk] = vv
							}
							cp["text"] = r
							np[i], changed = cp, true
						}
					}
				}
			}
			if changed {
				set("content", np)
			}
		}
		if str(item["type"]) == "function_call_output" {
			if s, ok := item["output"].(string); ok && s != "" {
				n++
				if r := fn(s); r != s {
					set("output", r)
				}
			}
		}
		return out
	}
	out := make(map[string]any, len(event))
	for k, v := range event {
		out[k] = v
	}
	instructions := func(key string) {
		obj := asMap(event[key])
		if obj == nil {
			return
		}
		cp := make(map[string]any, len(obj))
		for kk, vv := range obj {
			cp[kk] = vv
		}
		if s, ok := obj["instructions"].(string); ok && s != "" {
			n++
			cp["instructions"] = fn(s)
		}
		if key == "response" {
			if items := asSlice(obj["input"]); len(items) > 0 {
				ni := make([]any, len(items))
				for i, it := range items {
					ni[i] = mapItem(it)
				}
				cp["input"] = ni
			}
		}
		out[key] = cp
	}
	switch typ {
	case "conversation.item.create":
		out["item"] = mapItem(event["item"])
	case "session.update", "transcription_session.update":
		instructions("session")
	case "response.create":
		instructions("response")
	}
	return out, n
}
