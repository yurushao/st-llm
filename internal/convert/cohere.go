package convert

import (
	"encoding/json"
	"strings"

	"stllm/internal/core"
)

// Cohere v2 API (https://docs.cohere.com/reference/chat, /chat-stream, /embed; read on 2026-12-10).
//
// Chat: OpenAI chat.completions <-> POST /v2/chat. Differences handled here: sampling names (top_p -> p,
// top_k -> k, stop -> stop_sequences), tool_choice (REQUIRED | NONE only), response_format (json_schema sits
// directly under "json_schema"), finish reasons (COMPLETE / STOP_SEQUENCE / MAX_TOKENS / TOOL_CALL / ERROR /
// TIMEOUT), content as typed parts (text | thinking), the tool plan (text the model writes before calling
// tools, mapped to content) and usage (billed_units is what Cohere charges; tokens includes its injected prompt).

// OpenAIToCohereChat converts an OpenAI chat request into a Cohere v2 chat request.
func OpenAIToCohereChat(body map[string]any, model string, stream bool) (map[string]any, error) {
	if n, ok := toInt(body["n"]); ok && n > 1 {
		return nil, core.ErrBadRequest("Cohere 不支持 n > 1")
	}
	msgs := asSlice(body["messages"])
	if len(msgs) == 0 {
		return nil, core.ErrBadRequest("messages 不能为空")
	}
	out := map[string]any{"model": model, "stream": stream}
	converted := make([]any, 0, len(msgs))
	for _, raw := range msgs {
		m := asMap(raw)
		role := str(m["role"])
		switch role {
		case "system", "developer":
			text, ok := oaTextOf(m["content"])
			if !ok {
				return nil, core.ErrBadRequest("Cohere 的 system 消息只支持文本")
			}
			converted = append(converted, map[string]any{"role": "system", "content": text})
		case "user":
			content, err := cohereUserContent(m["content"])
			if err != nil {
				return nil, err
			}
			converted = append(converted, map[string]any{"role": "user", "content": content})
		case "assistant":
			am := map[string]any{"role": "assistant"}
			text, ok := oaTextOf(m["content"])
			if !ok {
				return nil, core.ErrBadRequest("Cohere 的 assistant 消息只支持文本")
			}
			var calls []any
			for _, tc := range asSlice(m["tool_calls"]) {
				t := asMap(tc)
				fn := asMap(t["function"])
				args := fn["arguments"]
				if _, isStr := args.(string); !isStr {
					args = string(toJSON(args))
				}
				calls = append(calls, map[string]any{"id": str(t["id"]), "type": "function",
					"function": map[string]any{"name": str(fn["name"]), "arguments": args}})
			}
			if len(calls) > 0 {
				am["tool_calls"] = calls
				if text != "" {
					am["tool_plan"] = text
				}
			} else {
				am["content"] = text
			}
			converted = append(converted, am)
		case "tool", "function":
			text, ok := oaTextOf(m["content"])
			if !ok {
				return nil, core.ErrBadRequest("Cohere 的工具结果只支持文本")
			}
			id := str(m["tool_call_id"])
			if id == "" {
				return nil, core.ErrBadRequest("tool 消息缺少 tool_call_id")
			}
			converted = append(converted, map[string]any{"role": "tool", "tool_call_id": id, "content": text})
		default:
			return nil, core.ErrBadRequest("不支持的消息角色: " + role)
		}
	}
	out["messages"] = converted

	if tools := asSlice(body["tools"]); len(tools) > 0 {
		ct := make([]any, 0, len(tools))
		strict := false
		for _, raw := range tools {
			t := asMap(raw)
			if typ := str(t["type"]); typ != "" && typ != "function" {
				return nil, core.ErrBadRequest("Cohere 只支持 function 类型的工具")
			}
			fn := asMap(t["function"])
			name := str(fn["name"])
			if name == "" {
				return nil, core.ErrBadRequest("工具缺少 function.name")
			}
			params := fn["parameters"]
			if params == nil {
				params = map[string]any{"type": "object", "properties": map[string]any{}}
			}
			f := map[string]any{"name": name, "parameters": params}
			if d := str(fn["description"]); d != "" {
				f["description"] = d
			}
			if b, _ := fn["strict"].(bool); b {
				strict = true
			}
			ct = append(ct, map[string]any{"type": "function", "function": f})
		}
		out["tools"] = ct
		if strict {
			out["strict_tools"] = true
		}
		switch tc := body["tool_choice"].(type) {
		case string:
			switch tc {
			case "required":
				out["tool_choice"] = "REQUIRED"
			case "none":
				out["tool_choice"] = "NONE"
			}
		case map[string]any:
			// Cohere cannot force one named tool; the closest it offers is "some tool must be called".
			out["tool_choice"] = "REQUIRED"
		}
	}
	if v := oaMaxTokens(body); v != nil {
		out["max_tokens"] = v
	}
	copyParams(out, body, "temperature", "temperature", "top_p", "p", "top_k", "k", "seed", "seed",
		"frequency_penalty", "frequency_penalty", "presence_penalty", "presence_penalty",
		"documents", "documents", "citation_options", "citation_options", "safety_mode", "safety_mode",
		"priority", "priority", "thinking", "thinking")
	if stops := oaStops(body["stop"]); len(stops) > 0 {
		out["stop_sequences"] = stops
	}
	if b, ok := body["logprobs"].(bool); ok && b {
		out["logprobs"] = true
	}
	if rf := asMap(body["response_format"]); rf != nil {
		switch str(rf["type"]) {
		case "json_object":
			out["response_format"] = map[string]any{"type": "json_object"}
		case "json_schema":
			f := map[string]any{"type": "json_object"}
			if schema := asMap(asMap(rf["json_schema"])["schema"]); schema != nil {
				f["json_schema"] = schema
			}
			out["response_format"] = f
		}
	}
	return out, nil
}

func cohereUserContent(content any) (any, error) {
	switch v := content.(type) {
	case string:
		return v, nil
	case []any:
		parts := make([]any, 0, len(v))
		for _, p := range v {
			m := asMap(p)
			switch str(m["type"]) {
			case "text", "input_text":
				parts = append(parts, map[string]any{"type": "text", "text": str(m["text"])})
			case "image_url":
				iu := asMap(m["image_url"])
				url := str(iu["url"])
				if url == "" {
					url = str(m["image_url"])
				}
				if url == "" {
					return nil, core.ErrBadRequest("image_url 缺少 url")
				}
				img := map[string]any{"url": url}
				if d := str(iu["detail"]); d != "" {
					img["detail"] = d
				}
				parts = append(parts, map[string]any{"type": "image_url", "image_url": img})
			default:
				return nil, core.ErrBadRequest("Cohere 不支持该类型的消息内容: " + str(m["type"]))
			}
		}
		return parts, nil
	case nil:
		return "", nil
	}
	return nil, core.ErrBadRequest("消息 content 必须是字符串或数组")
}

type cohereUsageIn struct {
	BilledUnits *struct {
		InputTokens  *float64 `json:"input_tokens"`
		OutputTokens *float64 `json:"output_tokens"`
	} `json:"billed_units"`
	Tokens *struct {
		InputTokens  *float64 `json:"input_tokens"`
		OutputTokens *float64 `json:"output_tokens"`
	} `json:"tokens"`
	CachedTokens *float64 `json:"cached_tokens"`
}

// toCore prefers billed_units (what Cohere charges) over tokens (which counts Cohere's own injected prompt).
func (u *cohereUsageIn) toCore() (core.Usage, bool) {
	if u == nil {
		return core.Usage{}, false
	}
	var out core.Usage
	ok := false
	if b := u.BilledUnits; b != nil && (b.InputTokens != nil || b.OutputTokens != nil) {
		if b.InputTokens != nil {
			out.PromptTokens = int64(*b.InputTokens)
		}
		if b.OutputTokens != nil {
			out.CompletionTokens = int64(*b.OutputTokens)
		}
		ok = true
	} else if t := u.Tokens; t != nil && (t.InputTokens != nil || t.OutputTokens != nil) {
		if t.InputTokens != nil {
			out.PromptTokens = int64(*t.InputTokens)
		}
		if t.OutputTokens != nil {
			out.CompletionTokens = int64(*t.OutputTokens)
		}
		ok = true
	}
	if u.CachedTokens != nil && *u.CachedTokens > 0 {
		out.CacheReadTokens = min(int64(*u.CachedTokens), out.PromptTokens)
	}
	return out, ok
}

func cohereFinish(reason string) (finish string, failed bool) {
	switch strings.ToUpper(reason) {
	case "COMPLETE", "STOP_SEQUENCE", "":
		return "stop", false
	case "MAX_TOKENS":
		return "length", false
	case "TOOL_CALL":
		return "tool_calls", false
	}
	return "", true // ERROR, TIMEOUT
}

type cohereMessageIn struct {
	Content []struct {
		Type     string `json:"type"`
		Text     string `json:"text"`
		Thinking string `json:"thinking"`
	} `json:"content"`
	ToolPlan  string `json:"tool_plan"`
	ToolCalls []struct {
		ID       string `json:"id"`
		Function struct {
			Name      string   `json:"name"`
			Arguments flexArgs `json:"arguments"`
		} `json:"function"`
	} `json:"tool_calls"`
}

// CohereToOpenAIChat converts a Cohere v2 chat response into an OpenAI chat.completion.
func CohereToOpenAIChat(resp []byte, model string) ([]byte, error) {
	var in struct {
		ID           string          `json:"id"`
		FinishReason string          `json:"finish_reason"`
		Message      cohereMessageIn `json:"message"`
		Usage        *cohereUsageIn  `json:"usage"`
	}
	if err := json.Unmarshal(resp, &in); err != nil {
		return nil, badUpstream("上游返回了无法解析的响应", err)
	}
	finish, failed := cohereFinish(in.FinishReason)
	if failed {
		if strings.EqualFold(in.FinishReason, "TIMEOUT") {
			e := core.NewError(504, core.CodeUpstreamTimeout, "Cohere 报告生成超时 (finish_reason TIMEOUT)")
			e.Upstream = true
			return nil, e
		}
		return nil, badUpstream("Cohere 报告生成失败 (finish_reason "+in.FinishReason+")", nil)
	}
	var text, thinking strings.Builder
	for _, p := range in.Message.Content {
		switch p.Type {
		case "text":
			text.WriteString(p.Text)
		case "thinking":
			thinking.WriteString(p.Thinking)
		}
	}
	var calls []any
	for _, tc := range in.Message.ToolCalls {
		calls = append(calls, map[string]any{"id": tc.ID, "type": "function",
			"function": map[string]any{"name": tc.Function.Name, "arguments": string(tc.Function.Arguments)}})
	}
	content := text.String()
	if content == "" && len(calls) > 0 {
		content = in.Message.ToolPlan
	}
	if len(calls) > 0 {
		finish = "tool_calls"
	}
	u, ok := in.Usage.toCore()
	return oaChatOut(in.ID, model, content, thinking.String(), calls, finish, u, ok), nil
}

type cohereStreamState struct {
	tools map[int]int // Cohere tool-call index -> OpenAI tool_calls index
}

// CohereToOpenAIStream converts the v2 chat SSE stream into chat.completion.chunk events. Source events carry
// their type both as the SSE event name and as the "type" field of the data; the field wins.
func CohereToOpenAIStream(src core.Stream, model string, includeUsage bool) core.Stream {
	return &vendorStream{src: src, model: model, includeUsage: includeUsage, handle: cohereHandle,
		state: &cohereStreamState{tools: map[int]int{}},
		atEOF: func(s *vendorStream) {
			if s.started && !s.finishSent { // the stream ended without message-end
				s.fail(badUpstream("上游流式响应在结束事件之前中断", nil))
			}
		}}
}

func cohereHandle(s *vendorStream, ev core.StreamEvent) {
	var in struct {
		Type  string `json:"type"`
		ID    string `json:"id"`
		Index int    `json:"index"`
		Delta struct {
			FinishReason string         `json:"finish_reason"`
			Error        flexString     `json:"error"`
			Usage        *cohereUsageIn `json:"usage"`
			Message      struct {
				Content struct {
					Type     string `json:"type"`
					Text     string `json:"text"`
					Thinking string `json:"thinking"`
				} `json:"content"`
				ToolPlan  string `json:"tool_plan"`
				ToolCalls struct {
					ID       string `json:"id"`
					Function struct {
						Name      string `json:"name"`
						Arguments string `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"message"`
		} `json:"delta"`
	}
	if lenientUnmarshal(ev.Data, &in) != nil {
		return
	}
	typ := in.Type
	if typ == "" {
		typ = ev.Event
	}
	st := s.state.(*cohereStreamState)
	switch typ {
	case "message-start":
		s.start(in.ID)
	case "content-start", "content-delta":
		s.text(in.Delta.Message.Content.Text)
		s.reasoning(in.Delta.Message.Content.Thinking)
	case "tool-plan-delta":
		s.text(in.Delta.Message.ToolPlan)
	case "tool-call-start":
		idx, ok := st.tools[in.Index]
		if !ok {
			idx = len(st.tools)
			st.tools[in.Index] = idx
		}
		tc := in.Delta.Message.ToolCalls
		s.tool(idx, tc.ID, tc.Function.Name, tc.Function.Arguments)
	case "tool-call-delta":
		if idx, ok := st.tools[in.Index]; ok && in.Delta.Message.ToolCalls.Function.Arguments != "" {
			s.tool(idx, "", "", in.Delta.Message.ToolCalls.Function.Arguments)
		}
	case "message-end":
		finish, failed := cohereFinish(in.Delta.FinishReason)
		if failed || in.Delta.Error != "" {
			msg := string(in.Delta.Error)
			if msg == "" {
				msg = "finish_reason " + in.Delta.FinishReason
			}
			s.fail(inBandError(strings.ToLower(in.Delta.FinishReason), "", "Cohere 流式响应报告了错误: "+msg))
			return
		}
		if len(st.tools) > 0 {
			finish = "tool_calls"
		}
		if u, ok := in.Delta.Usage.toCore(); ok {
			s.setUsage(u)
		}
		s.finish(finish)
	}
}

// OpenAIToCohereEmbed converts an OpenAI embeddings request into a Cohere v2 embed request. input_type is
// Cohere's required field: the client's "input_type" (an extension) is used when present, else "search_document".
func OpenAIToCohereEmbed(body map[string]any, model string) ([]byte, error) {
	inputs, err := geminiEmbedInputs(body)
	if err != nil {
		return nil, err
	}
	if len(inputs) > 96 {
		return nil, core.ErrBadRequest("Cohere 单次最多 96 条输入")
	}
	texts := make([]any, len(inputs))
	for i, t := range inputs {
		texts[i] = t
	}
	out := map[string]any{"model": model, "texts": texts, "embedding_types": []any{"float"}, "input_type": "search_document"}
	if t := str(body["input_type"]); t != "" {
		out["input_type"] = t
	}
	if d, ok := toInt(body["dimensions"]); ok && d > 0 {
		out["output_dimension"] = d
	}
	copyParams(out, body, "truncate", "truncate", "max_tokens", "max_tokens", "priority", "priority")
	return toJSON(out), nil
}

// CohereEmbedResponse converts a Cohere v2 embed response into an OpenAI embeddings response.
func CohereEmbedResponse(resp []byte, model string, asBase64 bool) ([]byte, error) {
	var in struct {
		Embeddings struct {
			Float [][]float64 `json:"float"`
		} `json:"embeddings"`
		Meta *struct {
			BilledUnits *struct {
				InputTokens *float64 `json:"input_tokens"`
			} `json:"billed_units"`
		} `json:"meta"`
	}
	if err := json.Unmarshal(resp, &in); err != nil {
		return nil, badUpstream("上游返回了无法解析的向量响应", err)
	}
	if len(in.Embeddings.Float) == 0 {
		return nil, badUpstream("上游向量响应中没有 embeddings.float", nil)
	}
	var tokens int64
	if in.Meta != nil && in.Meta.BilledUnits != nil && in.Meta.BilledUnits.InputTokens != nil {
		tokens = int64(*in.Meta.BilledUnits.InputTokens)
	}
	return geminiEmbedOut(model, in.Embeddings.Float, tokens, asBase64), nil
}
