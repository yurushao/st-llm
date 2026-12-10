package convert

import (
	"encoding/json"
	"io"
	"strings"
	"time"

	"stllm/internal/core"
)

// Gemini generateContent responses -> OpenAI chat completions (non-stream and SSE stream).
// Wire reference: https://ai.google.dev/api/generate-content#v1beta.GenerateContentResponse

// gmResponseIn is the tolerant decoding shape of a GenerateContentResponse (also one streamed chunk).
type gmResponseIn struct {
	Candidates []struct {
		Index   num `json:"index"`
		Content *struct {
			Parts []gmPartIn `json:"parts"`
		} `json:"content"`
		FinishReason  flexString `json:"finishReason"`
		FinishMessage flexString `json:"finishMessage"`
	} `json:"candidates"`
	PromptFeedback *struct {
		BlockReason        flexString `json:"blockReason"`
		BlockReasonMessage flexString `json:"blockReasonMessage"`
	} `json:"promptFeedback"`
	Usage        *gmUsageIn `json:"usageMetadata"`
	ResponseID   flexString `json:"responseId"`
	ModelVersion flexString `json:"modelVersion"`
	Error        *gmErrorIn `json:"error"`
}

type gmPartIn struct {
	Text             *flexString `json:"text"`
	Thought          bool        `json:"thought"`
	ThoughtSignature flexString  `json:"thoughtSignature"`
	FunctionCall     *struct {
		ID   flexString      `json:"id"`
		Name flexString      `json:"name"`
		Args json.RawMessage `json:"args"`
	} `json:"functionCall"`
	InlineData *struct {
		MimeType flexString `json:"mimeType"`
		Data     flexString `json:"data"`
	} `json:"inlineData"`
}

type gmUsageIn struct {
	PromptTokenCount        num `json:"promptTokenCount"`
	CachedContentTokenCount num `json:"cachedContentTokenCount"`
	CandidatesTokenCount    num `json:"candidatesTokenCount"`
	ToolUsePromptTokenCount num `json:"toolUsePromptTokenCount"`
	ThoughtsTokenCount      num `json:"thoughtsTokenCount"`
	TotalTokenCount         num `json:"totalTokenCount"`
}

// toCore normalizes usageMetadata. Google documents totalTokenCount as prompt + tool-use prompt + thoughts +
// candidates, i.e. candidatesTokenCount EXCLUDES thinking tokens while promptTokenCount INCLUDES cached ones:
// completion = candidates + thoughts, prompt = prompt + tool-use prompt.
func (u *gmUsageIn) toCore() core.Usage {
	clamp := func(n num) int64 {
		if n < 0 {
			return 0
		}
		return int64(n)
	}
	out := core.Usage{
		PromptTokens:     clamp(u.PromptTokenCount) + clamp(u.ToolUsePromptTokenCount),
		CompletionTokens: clamp(u.CandidatesTokenCount) + clamp(u.ThoughtsTokenCount),
		CacheReadTokens:  clamp(u.CachedContentTokenCount),
		ReasoningTokens:  clamp(u.ThoughtsTokenCount),
	}
	if out.CacheReadTokens > out.PromptTokens {
		out.CacheReadTokens = out.PromptTokens
	}
	return out
}

func (u *gmUsageIn) empty() bool {
	return u == nil || (u.PromptTokenCount == 0 && u.CandidatesTokenCount == 0 && u.ThoughtsTokenCount == 0 && u.TotalTokenCount == 0)
}

// gmErrorIn is a google.rpc.Status carried in a body ({"error": {"code", "message", "status"}}).
type gmErrorIn struct {
	Code    rawScalar  `json:"code"`
	Message flexString `json:"message"`
	Status  flexString `json:"status"`
}

func (e *gmErrorIn) toCore() *core.Error {
	return inBandError(strings.ToLower(string(e.Status)), string(e.Code), string(e.Message))
}

// UsageFromGemini extracts usage from a generateContent response body or a streamed chunk.
func UsageFromGemini(resp []byte) (core.Usage, bool) {
	var in struct {
		Usage *gmUsageIn `json:"usageMetadata"`
	}
	if err := lenientUnmarshal(resp, &in); err != nil || in.Usage.empty() {
		return core.Usage{}, false
	}
	return in.Usage.toCore(), true
}

// geminiFinish maps a Gemini FinishReason to the OpenAI vocabulary. Everything that withholds or cuts the
// answer for policy reasons is "content_filter".
func geminiFinish(reason string, hasCalls bool) string {
	switch strings.ToUpper(reason) {
	case "MAX_TOKENS":
		return "length"
	case "SAFETY", "RECITATION", "BLOCKLIST", "PROHIBITED_CONTENT", "SPII", "LANGUAGE",
		"IMAGE_SAFETY", "IMAGE_PROHIBITED_CONTENT", "IMAGE_RECITATION":
		return "content_filter"
	}
	if hasCalls { // Gemini reports STOP for a turn that ends in function calls
		return "tool_calls"
	}
	return "stop"
}

func geminiID(responseID string) string {
	if responseID == "" {
		return "chatcmpl-" + randHex(12)
	}
	return "chatcmpl-" + responseID
}

// geminiCallArgs renders functionCall.args as the JSON string OpenAI tool calls carry.
func geminiCallArgs(raw json.RawMessage) string {
	if len(raw) == 0 || raw[0] != '{' || !json.Valid(raw) {
		return "{}"
	}
	return string(raw)
}

// GeminiToOpenAIResponse converts a generateContent response body into a chat.completion body.
//
// Thought parts become reasoning_content, function calls become tool_calls whose ids carry the thought
// signature (see geminiEncodeCallID), inline images become message.images (LiteLLM convention). A prompt blocked
// by safety (promptFeedback.blockReason, no candidates) yields one choice with finish_reason "content_filter".
func GeminiToOpenAIResponse(resp []byte, model string) ([]byte, error) {
	var in gmResponseIn
	if err := lenientUnmarshal(resp, &in); err != nil {
		return nil, badUpstream("上游返回了无法解析的响应", err)
	}
	if in.Error != nil && len(in.Candidates) == 0 {
		return nil, in.Error.toCore()
	}
	choices := make([]any, 0, max(len(in.Candidates), 1))
	for i, c := range in.Candidates {
		var text, reasoning strings.Builder
		var calls, images []any
		if c.Content != nil {
			for _, p := range c.Content.Parts {
				switch {
				case p.FunctionCall != nil && p.FunctionCall.Name != "":
					calls = append(calls, map[string]any{
						"id":   geminiEncodeCallID(string(p.FunctionCall.ID), string(p.ThoughtSignature)),
						"type": "function",
						"function": map[string]any{
							"name": string(p.FunctionCall.Name), "arguments": geminiCallArgs(p.FunctionCall.Args),
						},
					})
				case p.InlineData != nil && p.InlineData.Data != "":
					images = append(images, map[string]any{"type": "image_url", "index": len(images),
						"image_url": map[string]any{"url": "data:" + string(p.InlineData.MimeType) + ";base64," + string(p.InlineData.Data)}})
				case p.Text != nil && p.Thought:
					reasoning.WriteString(string(*p.Text))
				case p.Text != nil:
					text.WriteString(string(*p.Text))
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
		if len(calls) > 0 {
			msg["tool_calls"] = calls
		}
		if len(images) > 0 {
			msg["images"] = images
		}
		idx := int(c.Index)
		if idx < 0 || idx > 1024 || len(in.Candidates) == 1 {
			idx = i
		}
		choices = append(choices, map[string]any{"index": idx, "message": msg, "finish_reason": geminiFinish(string(c.FinishReason), len(calls) > 0)})
	}
	if len(choices) == 0 {
		if in.PromptFeedback == nil || in.PromptFeedback.BlockReason == "" {
			return nil, badUpstream("上游响应中没有 candidates", nil)
		}
		choices = append(choices, map[string]any{"index": 0, "finish_reason": "content_filter",
			"message": map[string]any{"role": "assistant", "content": ""}})
	}
	out := map[string]any{
		"id": geminiID(string(in.ResponseID)), "object": "chat.completion", "created": time.Now().Unix(),
		"model": model, "choices": choices,
	}
	if !in.Usage.empty() {
		out["usage"] = usageToOpenAI(in.Usage.toCore())
	}
	b := toJSON(out)
	if b == nil {
		return nil, badUpstream("上游返回了无法解析的响应", nil)
	}
	return b, nil
}

// g2oStream converts a streamGenerateContent (alt=sse) stream into OpenAI chat.completion.chunk events.
type g2oStream struct {
	src          core.Stream
	model        string
	includeUsage bool

	q   eventQueue
	err error

	id        string
	created   int64
	started   bool
	usage     *gmUsageIn
	usageSent bool
	cands     map[int]*g2oCand
}

type g2oCand struct {
	toolCount  int
	finishSent bool
}

// GeminiToOpenAIStream wraps a Gemini stream (each event's Data is one GenerateContentResponse chunk) and yields
// OpenAI-format chunks. Function calls arrive whole from Gemini and are emitted as one tool_calls delta each.
// When includeUsage is set a final usage-only chunk (choices: []) follows the finish chunk. An in-band
// {"error": ...} document is returned from Recv as a *core.Error. Not safe for concurrent Recv; Close closes the source.
func GeminiToOpenAIStream(src core.Stream, model string, includeUsage bool) core.Stream {
	return &g2oStream{src: src, model: model, includeUsage: includeUsage, cands: make(map[int]*g2oCand, 1)}
}

func (s *g2oStream) Close() error { return s.src.Close() }

func (s *g2oStream) Recv() (core.StreamEvent, error) {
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
		if e := s.handle(ev); e != nil {
			s.err = e
		}
	}
}

func (s *g2oStream) chunk(index int, delta oaDeltaOut, finish *string) {
	s.q.push("", oaChunkOut{
		ID: s.id, Object: "chat.completion.chunk", Created: s.created, Model: s.model,
		Choices: []oaChoiceOut{{Index: index, Delta: delta, FinishReason: finish}},
	})
}

func (s *g2oStream) start(responseID string) {
	if s.started {
		return
	}
	s.started = true
	s.id = geminiID(responseID)
	s.created = time.Now().Unix()
	empty := ""
	s.chunk(0, oaDeltaOut{Role: "assistant", Content: &empty}, nil)
}

func (s *g2oStream) emitUsage() {
	if !s.includeUsage || s.usageSent || !s.started || s.usage.empty() {
		return
	}
	s.usageSent = true
	s.q.push("", oaChunkOut{
		ID: s.id, Object: "chat.completion.chunk", Created: s.created, Model: s.model,
		Choices: []oaChoiceOut{}, Usage: usageToOpenAI(s.usage.toCore()),
	})
}

func (s *g2oStream) handle(ev core.StreamEvent) error {
	var in gmResponseIn
	if err := lenientUnmarshal(ev.Data, &in); err != nil {
		return badUpstream("上游流事件无法解析", err)
	}
	if in.Error != nil && len(in.Candidates) == 0 {
		return in.Error.toCore()
	}
	if !in.Usage.empty() { // cumulative: the last one seen is the total
		u := *in.Usage
		s.usage = &u
	}
	if len(in.Candidates) == 0 {
		if in.PromptFeedback != nil && in.PromptFeedback.BlockReason != "" {
			s.start(string(in.ResponseID))
			if c := s.cand(0); !c.finishSent {
				c.finishSent = true
				fr := "content_filter"
				s.chunk(0, oaDeltaOut{}, &fr)
			}
		}
		return nil
	}
	s.start(string(in.ResponseID))
	for i, c := range in.Candidates {
		idx := int(c.Index)
		if idx < 0 || idx > 1024 {
			idx = i
		}
		st := s.cand(idx)
		if c.Content != nil {
			for _, p := range c.Content.Parts {
				switch {
				case p.FunctionCall != nil && p.FunctionCall.Name != "":
					s.chunk(idx, oaDeltaOut{ToolCalls: []oaToolCallOut{{
						Index: st.toolCount, ID: geminiEncodeCallID(string(p.FunctionCall.ID), string(p.ThoughtSignature)), Type: "function",
						Function: oaFuncOut{Name: string(p.FunctionCall.Name), Arguments: geminiCallArgs(p.FunctionCall.Args)},
					}}}, nil)
					st.toolCount++
				case p.Text != nil && *p.Text != "":
					t := string(*p.Text)
					if p.Thought {
						s.chunk(idx, oaDeltaOut{ReasoningContent: &t}, nil)
					} else {
						s.chunk(idx, oaDeltaOut{Content: &t}, nil)
					}
				}
			}
		}
		if c.FinishReason != "" && !st.finishSent {
			st.finishSent = true
			fr := geminiFinish(string(c.FinishReason), st.toolCount > 0)
			s.chunk(idx, oaDeltaOut{}, &fr)
		}
	}
	return nil
}

func (s *g2oStream) cand(idx int) *g2oCand {
	c := s.cands[idx]
	if c == nil {
		c = &g2oCand{}
		s.cands[idx] = c
	}
	return c
}

// GeminiResponseText returns the visible (non-thought) text of a generateContent response or streamed chunk.
func GeminiResponseText(resp []byte) string {
	var in gmResponseIn
	if lenientUnmarshal(resp, &in) != nil {
		return ""
	}
	var b strings.Builder
	for _, c := range in.Candidates {
		if c.Content == nil {
			continue
		}
		for _, p := range c.Content.Parts {
			if p.Text != nil && !p.Thought {
				b.WriteString(string(*p.Text))
			}
		}
	}
	return b.String()
}
