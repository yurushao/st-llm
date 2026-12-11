package convert

import (
	"encoding/json"
	"sort"

	"stllm/internal/core"
)

// 阿里云百炼 DashScope native API (https://help.aliyun.com/zh/model-studio/qwen-api-via-dashscope, .../stream,
// .../text-embedding-synchronous-api; read on 2026-12-10).
//
//	POST {base}/services/aigc/text-generation/generation          text models
//	POST {base}/services/aigc/multimodal-generation/generation    messages whose content is a list of
//	                                                              {"text"} / {"image"} / {"audio"} / {"video"}
//	POST {base}/services/embeddings/text-embedding/text-embedding
//
// The body is {"model", "input": {"messages"}, "parameters": {...}}; the answer
// {"output": {"choices": [{"message", "finish_reason"}]}, "usage": {"input_tokens", "output_tokens"},
// "request_id"}. Streaming is SSE requested with the header X-DashScope-SSE: enable; with
// parameters.incremental_output each event carries only the new text, finish_reason is the string "null" until
// the last event, usage is on every event (cumulative) and there is no [DONE].
//
// The native API exists next to compatible-mode for what the latter does not offer (per the same docs: sparse
// and multimodal embeddings, gte-rerank-v2 / qwen3-vl-rerank, the OCR "processed_text" field) and for
// DashScope-only parameters, which are forwarded from the request as they are (see dashscopeParams).
//
// Not verified on an official page and implemented by analogy with the OpenAI shape the response uses: the
// request-side form of assistant tool_calls and of tool-result messages; the shape of a mid-stream error event.

// dashscopeParams are request fields copied into "parameters" unchanged (OpenAI name, DashScope name).
var dashscopeParams = []string{
	"temperature", "temperature", "top_p", "top_p", "top_k", "top_k", "seed", "seed", "n", "n",
	"presence_penalty", "presence_penalty", "frequency_penalty", "frequency_penalty",
	"repetition_penalty", "repetition_penalty", "logprobs", "logprobs", "top_logprobs", "top_logprobs",
	"tools", "tools", "tool_choice", "tool_choice", "parallel_tool_calls", "parallel_tool_calls",
	"response_format", "response_format", "reasoning_effort", "reasoning_effort",
	"enable_search", "enable_search", "search_options", "search_options",
	"enable_thinking", "enable_thinking", "thinking_budget", "thinking_budget", "preserve_thinking", "preserve_thinking",
	"enable_code_interpreter", "enable_code_interpreter", "tool_stream", "tool_stream",
	"vl_high_resolution_images", "vl_high_resolution_images", "vl_enable_image_hw_output", "vl_enable_image_hw_output",
	"translation_options", "translation_options", "ocr_options", "ocr_options",
}

// OpenAIToDashScope converts an OpenAI chat request into a native generation request. multimodal reports
// whether the multimodal-generation endpoint must be used (some message carries non-text content).
func OpenAIToDashScope(body map[string]any, model string, stream bool) (out map[string]any, multimodal bool, err error) {
	msgs := asSlice(body["messages"])
	if len(msgs) == 0 {
		return nil, false, core.ErrBadRequest("messages 不能为空")
	}
	for _, raw := range msgs {
		if parts, ok := asMap(raw)["content"].([]any); ok {
			for _, p := range parts {
				if t := str(asMap(p)["type"]); t != "text" && t != "input_text" {
					multimodal = true
				}
			}
		}
	}
	converted := make([]any, 0, len(msgs))
	for _, raw := range msgs {
		m := asMap(raw)
		role := str(m["role"])
		if role == "developer" {
			role = "system"
		}
		switch role {
		case "system", "user", "assistant", "tool":
		default:
			return nil, false, core.ErrBadRequest("不支持的消息角色: " + role)
		}
		dm := map[string]any{"role": role}
		if multimodal {
			parts, cerr := dashscopeParts(m["content"])
			if cerr != nil {
				return nil, false, cerr
			}
			dm["content"] = parts
		} else {
			text, ok := oaTextOf(m["content"])
			if !ok {
				return nil, false, core.ErrBadRequest("消息 content 必须是文本")
			}
			dm["content"] = text
		}
		if calls := asSlice(m["tool_calls"]); len(calls) > 0 {
			dm["tool_calls"] = calls
		}
		if id := str(m["tool_call_id"]); id != "" {
			dm["tool_call_id"] = id
		}
		if name := str(m["name"]); name != "" && role == "tool" {
			dm["name"] = name
		}
		converted = append(converted, dm)
	}
	params := map[string]any{"result_format": "message"}
	copyParams(params, body, dashscopeParams...)
	if v := oaMaxTokens(body); v != nil {
		params["max_tokens"] = v
	}
	if stops := oaStops(body["stop"]); len(stops) > 0 {
		params["stop"] = stops
	}
	if stream {
		params["incremental_output"] = true
	}
	return map[string]any{"model": model, "input": map[string]any{"messages": converted}, "parameters": params}, multimodal, nil
}

// dashscopeParts converts OpenAI content into the multimodal content list.
func dashscopeParts(content any) ([]any, error) {
	switch v := content.(type) {
	case nil:
		return []any{}, nil
	case string:
		return []any{map[string]any{"text": v}}, nil
	case []any:
		out := make([]any, 0, len(v))
		for _, p := range v {
			m := asMap(p)
			switch str(m["type"]) {
			case "text", "input_text":
				out = append(out, map[string]any{"text": str(m["text"])})
			case "image_url":
				url := str(asMap(m["image_url"])["url"])
				if url == "" {
					url = str(m["image_url"])
				}
				if url == "" {
					return nil, core.ErrBadRequest("image_url 缺少 url")
				}
				out = append(out, map[string]any{"image": url})
			case "video_url":
				url := str(asMap(m["video_url"])["url"])
				if url == "" {
					return nil, core.ErrBadRequest("video_url 缺少 url")
				}
				out = append(out, map[string]any{"video": url})
			case "audio_url":
				url := str(asMap(m["audio_url"])["url"])
				if url == "" {
					return nil, core.ErrBadRequest("audio_url 缺少 url")
				}
				out = append(out, map[string]any{"audio": url})
			case "input_audio":
				ia := asMap(m["input_audio"])
				data, format := str(ia["data"]), str(ia["format"])
				if data == "" {
					return nil, core.ErrBadRequest("input_audio 缺少 data")
				}
				if format == "" {
					format = "wav"
				}
				out = append(out, map[string]any{"audio": "data:audio/" + format + ";base64," + data})
			default:
				return nil, core.ErrBadRequest("DashScope 原生接口不支持该类型的消息内容: " + str(m["type"]))
			}
		}
		return out, nil
	}
	return nil, core.ErrBadRequest("消息 content 必须是字符串或数组")
}

type dashscopeUsageIn struct {
	InputTokens  num `json:"input_tokens"`
	OutputTokens num `json:"output_tokens"`
	TotalTokens  num `json:"total_tokens"`
	PromptDetail *struct {
		CachedTokens num `json:"cached_tokens"`
	} `json:"prompt_tokens_details"`
	InputDetail *struct {
		CachedTokens num `json:"cached_tokens"`
	} `json:"input_tokens_details"`
	OutputDetail *struct {
		ReasoningTokens num `json:"reasoning_tokens"`
	} `json:"output_tokens_details"`
}

func (u *dashscopeUsageIn) toCore() (core.Usage, bool) {
	if u == nil || (u.InputTokens == 0 && u.OutputTokens == 0 && u.TotalTokens == 0) {
		return core.Usage{}, false
	}
	out := core.Usage{PromptTokens: int64(u.InputTokens), CompletionTokens: int64(u.OutputTokens)}
	if out.PromptTokens == 0 && out.CompletionTokens == 0 {
		out.PromptTokens = int64(u.TotalTokens)
	}
	switch {
	case u.PromptDetail != nil && u.PromptDetail.CachedTokens > 0:
		out.CacheReadTokens = int64(u.PromptDetail.CachedTokens)
	case u.InputDetail != nil && u.InputDetail.CachedTokens > 0:
		out.CacheReadTokens = int64(u.InputDetail.CachedTokens)
	}
	out.CacheReadTokens = min(out.CacheReadTokens, out.PromptTokens)
	if u.OutputDetail != nil {
		out.ReasoningTokens = int64(u.OutputDetail.ReasoningTokens)
	}
	return out, true
}

type dashscopeRespIn struct {
	RequestID string     `json:"request_id"`
	Code      flexString `json:"code"`
	Message   flexString `json:"message"`
	Output    struct {
		Text         flexString `json:"text"`
		FinishReason flexString `json:"finish_reason"`
		Choices      []struct {
			FinishReason flexString `json:"finish_reason"`
			Message      struct {
				Content          json.RawMessage `json:"content"`
				ReasoningContent flexString      `json:"reasoning_content"`
				ToolCalls        []struct {
					Index    *int   `json:"index"`
					ID       string `json:"id"`
					Function struct {
						Name      string   `json:"name"`
						Arguments flexArgs `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
	} `json:"output"`
	Usage *dashscopeUsageIn `json:"usage"`
}

// dashscopeText reads message content: a string, or (multimodal) a list of {"text": ...} items.
func dashscopeText(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	if raw[0] == '"' {
		var s string
		_ = json.Unmarshal(raw, &s)
		return s
	}
	var parts []struct {
		Text string `json:"text"`
	}
	if json.Unmarshal(raw, &parts) != nil {
		return ""
	}
	out := ""
	for _, p := range parts {
		out += p.Text
	}
	return out
}

func dashscopeFinish(reason string, hasCalls bool) string {
	switch reason {
	case "length":
		return "length"
	case "tool_calls":
		return "tool_calls"
	case "content_filter", "data_inspection_failed":
		return "content_filter"
	}
	if hasCalls {
		return "tool_calls"
	}
	return "stop"
}

// DashScopeToOpenAI converts a native generation response into an OpenAI chat.completion.
func DashScopeToOpenAI(resp []byte, model string) ([]byte, error) {
	var in dashscopeRespIn
	if err := lenientUnmarshal(resp, &in); err != nil {
		return nil, badUpstream("上游返回了无法解析的响应", err)
	}
	if in.Code != "" && len(in.Output.Choices) == 0 && in.Output.Text == "" {
		return nil, inBandError("", string(in.Code), "DashScope: "+string(in.Message))
	}
	content, reasoning, finish := string(in.Output.Text), "", string(in.Output.FinishReason)
	var calls []any
	if len(in.Output.Choices) > 0 {
		c := in.Output.Choices[0]
		content, reasoning, finish = dashscopeText(c.Message.Content), string(c.Message.ReasoningContent), string(c.FinishReason)
		for _, tc := range c.Message.ToolCalls {
			calls = append(calls, map[string]any{"id": tc.ID, "type": "function",
				"function": map[string]any{"name": tc.Function.Name, "arguments": string(tc.Function.Arguments)}})
		}
	} else if in.Output.Text == "" && in.Usage == nil {
		return nil, badUpstream("上游响应中没有 output", nil)
	}
	u, ok := in.Usage.toCore()
	return oaChatOut(in.RequestID, model, content, reasoning, calls, dashscopeFinish(finish, len(calls) > 0), u, ok), nil
}

type dashscopeStreamState struct {
	tools    map[int]bool // tool-call indexes already announced
	hasCalls bool
}

// DashScopeToOpenAIStream converts the native SSE stream (incremental_output) into chat.completion.chunk events.
func DashScopeToOpenAIStream(src core.Stream, model string, includeUsage bool) core.Stream {
	return &vendorStream{src: src, model: model, includeUsage: includeUsage, handle: dashscopeHandle,
		state: &dashscopeStreamState{tools: map[int]bool{}},
		atEOF: func(s *vendorStream) {
			if s.started && !s.finishSent { // no event carried a finish reason: the stream was cut
				s.fail(badUpstream("上游流式响应在结束事件之前中断", nil))
			}
		}}
}

func dashscopeHandle(s *vendorStream, ev core.StreamEvent) {
	var in dashscopeRespIn
	if lenientUnmarshal(ev.Data, &in) != nil {
		return
	}
	if ev.Event == "error" || (in.Code != "" && len(in.Output.Choices) == 0) {
		s.fail(inBandError("", string(in.Code), "DashScope 流式响应报告了错误: "+string(in.Message)))
		return
	}
	s.start(in.RequestID)
	if u, ok := in.Usage.toCore(); ok {
		s.setUsage(u)
	}
	st := s.state.(*dashscopeStreamState)
	finish := string(in.Output.FinishReason)
	if len(in.Output.Choices) > 0 {
		c := in.Output.Choices[0]
		finish = string(c.FinishReason)
		s.reasoning(string(c.Message.ReasoningContent))
		s.text(dashscopeText(c.Message.Content))
		for i, tc := range c.Message.ToolCalls {
			idx := i
			if tc.Index != nil {
				idx = *tc.Index
			}
			st.hasCalls = true
			id, name := tc.ID, tc.Function.Name
			if st.tools[idx] { // later fragments of a call carry only more arguments
				id, name = "", ""
			}
			st.tools[idx] = true
			s.tool(idx, id, name, string(tc.Function.Arguments))
		}
	} else {
		s.text(string(in.Output.Text))
	}
	if finish != "" && finish != "null" {
		s.finish(dashscopeFinish(finish, st.hasCalls))
	}
}

// OpenAIToDashScopeEmbed converts an OpenAI embeddings request into a native text-embedding request.
func OpenAIToDashScopeEmbed(body map[string]any, model string) ([]byte, error) {
	inputs, err := geminiEmbedInputs(body)
	if err != nil {
		return nil, err
	}
	texts := make([]any, len(inputs))
	for i, t := range inputs {
		texts[i] = t
	}
	out := map[string]any{"model": model, "input": map[string]any{"texts": texts}}
	params := map[string]any{}
	if d, ok := toInt(body["dimensions"]); ok && d > 0 {
		params["dimension"] = d
	}
	copyParams(params, body, "text_type", "text_type", "output_type", "output_type", "instruct", "instruct")
	if len(params) > 0 {
		out["parameters"] = params
	}
	return toJSON(out), nil
}

// DashScopeEmbedResponse converts a native text-embedding response into an OpenAI embeddings response. Only
// dense vectors are representable in the OpenAI shape; an item's order is its "text_index" (or "index").
func DashScopeEmbedResponse(resp []byte, model string, asBase64 bool) ([]byte, error) {
	var in struct {
		Code    flexString `json:"code"`
		Message flexString `json:"message"`
		Output  struct {
			Embeddings []struct {
				Embedding []float64 `json:"embedding"`
				TextIndex *int      `json:"text_index"`
				Index     *int      `json:"index"`
			} `json:"embeddings"`
		} `json:"output"`
		Usage *struct {
			TotalTokens  num `json:"total_tokens"`
			PromptTokens num `json:"prompt_tokens"`
		} `json:"usage"`
	}
	if err := lenientUnmarshal(resp, &in); err != nil {
		return nil, badUpstream("上游返回了无法解析的向量响应", err)
	}
	if len(in.Output.Embeddings) == 0 {
		if in.Code != "" {
			return nil, inBandError("", string(in.Code), "DashScope: "+string(in.Message))
		}
		return nil, badUpstream("上游向量响应中没有 output.embeddings", nil)
	}
	items := in.Output.Embeddings
	pos := func(i int) int {
		switch {
		case items[i].TextIndex != nil:
			return *items[i].TextIndex
		case items[i].Index != nil:
			return *items[i].Index
		}
		return i
	}
	order := make([]int, len(items))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool { return pos(order[a]) < pos(order[b]) })
	vecs := make([][]float64, len(items))
	for i, o := range order {
		if items[o].Embedding == nil {
			return nil, badUpstream("上游向量响应中缺少稠密向量 (output_type 为 sparse 时无法用 OpenAI 格式表示)", nil)
		}
		vecs[i] = items[o].Embedding
	}
	var tokens int64
	if in.Usage != nil {
		tokens = int64(max(in.Usage.TotalTokens, in.Usage.PromptTokens))
	}
	return geminiEmbedOut(model, vecs, tokens, asBase64), nil
}
