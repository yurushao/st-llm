package convert

import (
	"io"
	"time"

	"stllm/internal/core"
)

// vendorStream is the shared skeleton of the converters that turn one provider's chat stream into OpenAI
// chat.completion.chunk events (Cohere, DashScope native, Hunyuan native, watsonx, Replicate): the provider
// part is a handle function that reads one source event and calls the emit helpers.
type vendorStream struct {
	src          core.Stream
	model        string
	includeUsage bool
	handle       func(s *vendorStream, ev core.StreamEvent)
	// atEOF runs once when the source ends cleanly, before the stream reports io.EOF (flush a pending finish).
	atEOF func(s *vendorStream)

	q   eventQueue
	err error // sticky terminal state (io.EOF or a failure)

	id         string
	created    int64
	started    bool
	finishSent bool
	usageSent  bool
	usage      core.Usage
	hasUsage   bool
	state      any // provider-specific
}

func (s *vendorStream) Close() error { return s.src.Close() }

func (s *vendorStream) Recv() (core.StreamEvent, error) {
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
				if s.atEOF != nil {
					s.atEOF(s)
				}
				if s.err != nil { // atEOF failed the stream
					continue
				}
				s.emitUsage()
			}
			s.err = err
			continue
		}
		s.handle(s, ev)
	}
}

// fail ends the stream with an error after whatever is already queued.
func (s *vendorStream) fail(e error) {
	if s.err == nil {
		s.err = e
	}
}

func (s *vendorStream) start(upstreamID string) {
	if s.started {
		return
	}
	s.started = true
	s.id = openAIID(upstreamID)
	s.created = time.Now().Unix()
	empty := ""
	s.chunk(oaDeltaOut{Role: "assistant", Content: &empty}, nil)
}

func (s *vendorStream) chunk(delta oaDeltaOut, finish *string) {
	s.q.push("", oaChunkOut{
		ID: s.id, Object: "chat.completion.chunk", Created: s.created, Model: s.model,
		Choices: []oaChoiceOut{{Index: 0, Delta: delta, FinishReason: finish}},
	})
}

func (s *vendorStream) text(t string) {
	if t == "" {
		return
	}
	s.start("")
	s.chunk(oaDeltaOut{Content: &t}, nil)
}

func (s *vendorStream) reasoning(t string) {
	if t == "" {
		return
	}
	s.start("")
	s.chunk(oaDeltaOut{ReasoningContent: &t}, nil)
}

func (s *vendorStream) tool(index int, id, name, args string) {
	s.start("")
	tc := oaToolCallOut{Index: index, ID: id, Function: oaFuncOut{Name: name, Arguments: args}}
	if id != "" || name != "" {
		tc.Type = "function"
	}
	s.chunk(oaDeltaOut{ToolCalls: []oaToolCallOut{tc}}, nil)
}

func (s *vendorStream) finish(reason string) {
	if s.finishSent {
		return
	}
	s.start("")
	s.finishSent = true
	s.chunk(oaDeltaOut{}, &reason)
}

func (s *vendorStream) setUsage(u core.Usage) { s.usage, s.hasUsage = u, true }

func (s *vendorStream) emitUsage() {
	if !s.includeUsage || s.usageSent || !s.started || !s.hasUsage {
		return
	}
	s.usageSent = true
	s.q.push("", oaChunkOut{
		ID: s.id, Object: "chat.completion.chunk", Created: s.created, Model: s.model,
		Choices: []oaChoiceOut{}, Usage: usageToOpenAI(s.usage),
	})
}

// oaChatOut renders a non-stream chat.completion.
func oaChatOut(id, model, content, reasoning string, toolCalls []any, finish string, u core.Usage, hasUsage bool) []byte {
	msg := map[string]any{"role": "assistant", "content": content}
	if reasoning != "" {
		msg["reasoning_content"] = reasoning
	}
	if len(toolCalls) > 0 {
		msg["tool_calls"] = toolCalls
		if content == "" {
			msg["content"] = nil
		}
	}
	out := map[string]any{
		"id": openAIID(id), "object": "chat.completion", "created": time.Now().Unix(), "model": model,
		"choices": []any{map[string]any{"index": 0, "message": msg, "finish_reason": finish}},
	}
	if hasUsage {
		out["usage"] = usageToOpenAI(u)
	}
	return toJSON(out)
}

// oaTextOf flattens OpenAI message content (a string, or an array of text parts) into text. ok is false when
// the content holds a part that is not text.
func oaTextOf(content any) (string, bool) {
	switch v := content.(type) {
	case nil:
		return "", true
	case string:
		return v, true
	case []any:
		out := ""
		for _, p := range v {
			m := asMap(p)
			switch str(m["type"]) {
			case "text", "input_text":
				out += str(m["text"])
			default:
				return "", false
			}
		}
		return out, true
	}
	return "", false
}

// oaStops reads the OpenAI "stop" parameter (a string or an array of strings).
func oaStops(v any) []any {
	switch t := v.(type) {
	case string:
		if t != "" {
			return []any{t}
		}
	case []any:
		var out []any
		for _, e := range t {
			if s, ok := e.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// copyParams copies the listed request parameters that are present and non-null, renaming them (pairs of
// OpenAI name, provider name).
func copyParams(dst, src map[string]any, pairs ...string) {
	for i := 0; i+1 < len(pairs); i += 2 {
		if v, ok := src[pairs[i]]; ok && v != nil {
			dst[pairs[i+1]] = v
		}
	}
}

// oaMaxTokens returns max_completion_tokens, else max_tokens (nil when neither is set).
func oaMaxTokens(body map[string]any) any {
	if v, ok := body["max_completion_tokens"]; ok && v != nil {
		return v
	}
	if v, ok := body["max_tokens"]; ok && v != nil {
		return v
	}
	return nil
}
