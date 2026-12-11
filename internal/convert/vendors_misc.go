package convert

import (
	"encoding/json"
	"strings"

	"stllm/internal/core"
)

// Conversions of the smaller native adapters: IBM watsonx.ai, Replicate, SageMaker (TGI payload).

// ---- IBM watsonx.ai (https://cloud.ibm.com/apidocs/watsonx-ai; read on 2026-12-10) ----
//
// POST /ml/v1/text/chat and /ml/v1/text/chat_stream take an OpenAI-like body with "model_id" instead of
// "model", a required "project_id" or "space_id", and "tool_choice_option" for the string form of tool_choice.
// The answer has OpenAI's choices / usage with "model_id". The stream is SSE of chat-chunk-like objects; the
// reference shows no terminal marker and does not say which event carries usage, so both are handled loosely.

var watsonxParams = []string{
	"messages", "messages", "tools", "tools", "max_tokens", "max_tokens", "max_completion_tokens", "max_completion_tokens",
	"temperature", "temperature", "top_p", "top_p", "n", "n", "seed", "seed", "stop", "stop",
	"frequency_penalty", "frequency_penalty", "presence_penalty", "presence_penalty", "logit_bias", "logit_bias",
	"logprobs", "logprobs", "top_logprobs", "top_logprobs", "response_format", "response_format",
	"reasoning_effort", "reasoning_effort", "time_limit", "time_limit", "project_id", "project_id", "space_id", "space_id",
}

// OpenAIToWatsonxChat converts an OpenAI chat request into a watsonx.ai text/chat request.
func OpenAIToWatsonxChat(body map[string]any, model string) (map[string]any, error) {
	if len(asSlice(body["messages"])) == 0 {
		return nil, core.ErrBadRequest("messages 不能为空")
	}
	out := map[string]any{"model_id": model}
	copyParams(out, body, watsonxParams...)
	switch tc := body["tool_choice"].(type) {
	case string:
		out["tool_choice_option"] = tc
	case map[string]any:
		out["tool_choice"] = tc
	}
	if str(out["project_id"]) == "" && str(out["space_id"]) == "" {
		return nil, core.ErrBadRequest("watsonx 需要 project_id 或 space_id (在部署的 extra_body 中配置)")
	}
	return out, nil
}

// WatsonxToOpenAIChat converts a text/chat response into an OpenAI chat.completion.
func WatsonxToOpenAIChat(resp []byte, model string) ([]byte, error) {
	m, err := decodeObject(resp)
	if err != nil {
		return nil, badUpstream("上游返回了无法解析的响应", err)
	}
	if len(asSlice(m["choices"])) == 0 {
		return nil, badUpstream("上游响应中没有 choices", nil)
	}
	out := map[string]any{"id": openAIID(str(m["id"])), "object": "chat.completion", "created": m["created"], "model": model, "choices": m["choices"]}
	if u := asMap(m["usage"]); u != nil {
		out["usage"] = u
	}
	return toJSON(out), nil
}

// WatsonxToOpenAIStream converts the text/chat_stream SSE into chat.completion.chunk events.
func WatsonxToOpenAIStream(src core.Stream, model string, includeUsage bool) core.Stream {
	return &vendorStream{src: src, model: model, includeUsage: includeUsage, handle: watsonxHandle,
		atEOF: func(s *vendorStream) {
			if s.started && !s.finishSent {
				s.fail(badUpstream("上游流式响应在结束事件之前中断", nil))
			}
		}}
}

func watsonxHandle(s *vendorStream, ev core.StreamEvent) {
	if len(ev.Data) == 0 || string(ev.Data) == "[DONE]" {
		return
	}
	var in struct {
		ID      string `json:"id"`
		Choices []struct {
			FinishReason flexString `json:"finish_reason"`
			Delta        struct {
				Content   flexString `json:"content"`
				ToolCalls []struct {
					Index    int    `json:"index"`
					ID       string `json:"id"`
					Function struct {
						Name      string   `json:"name"`
						Arguments flexArgs `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"delta"`
		} `json:"choices"`
		Usage  *oaUsageIn `json:"usage"`
		Errors []struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"errors"`
	}
	if lenientUnmarshal(ev.Data, &in) != nil {
		return
	}
	if len(in.Errors) > 0 {
		s.fail(inBandError("", in.Errors[0].Code, "watsonx 流式响应报告了错误: "+in.Errors[0].Message))
		return
	}
	s.start(in.ID)
	if in.Usage != nil {
		s.setUsage(in.Usage.toCore())
	}
	for _, c := range in.Choices {
		s.text(string(c.Delta.Content))
		for _, tc := range c.Delta.ToolCalls {
			s.tool(tc.Index, tc.ID, tc.Function.Name, string(tc.Function.Arguments))
		}
		switch fr := string(c.FinishReason); fr {
		case "":
		case "stop", "length", "tool_calls":
			s.finish(fr)
		case "time_limit":
			s.finish("length")
		case "error", "cancelled":
			s.fail(badUpstream("watsonx 报告生成失败 (finish_reason "+fr+")", nil))
		default:
			s.finish("stop")
		}
	}
}

// OpenAIToWatsonxEmbed converts an OpenAI embeddings request into a text/embeddings request.
func OpenAIToWatsonxEmbed(body map[string]any, model string) ([]byte, error) {
	inputs, err := geminiEmbedInputs(body)
	if err != nil {
		return nil, err
	}
	in := make([]any, len(inputs))
	for i, t := range inputs {
		in[i] = t
	}
	out := map[string]any{"model_id": model, "inputs": in}
	copyParams(out, body, "project_id", "project_id", "space_id", "space_id")
	if str(out["project_id"]) == "" && str(out["space_id"]) == "" {
		return nil, core.ErrBadRequest("watsonx 需要 project_id 或 space_id (在部署的 extra_body 中配置)")
	}
	return toJSON(out), nil
}

// WatsonxEmbedResponse converts a text/embeddings response into an OpenAI embeddings response.
func WatsonxEmbedResponse(resp []byte, model string, asBase64 bool) ([]byte, error) {
	var in struct {
		Results []struct {
			Embedding []float64 `json:"embedding"`
		} `json:"results"`
		InputTokenCount num `json:"input_token_count"`
	}
	if err := json.Unmarshal(resp, &in); err != nil {
		return nil, badUpstream("上游返回了无法解析的向量响应", err)
	}
	if len(in.Results) == 0 {
		return nil, badUpstream("上游向量响应中没有 results", nil)
	}
	vecs := make([][]float64, len(in.Results))
	for i, r := range in.Results {
		vecs[i] = r.Embedding
	}
	return geminiEmbedOut(model, vecs, int64(in.InputTokenCount), asBase64), nil
}

// ---- prompt rendering for text-in / text-out APIs ----

// renderPrompt flattens a chat into a system prompt and one prompt text: a lone user message is passed as it
// is, a conversation becomes a "User: … / Assistant: …" transcript that ends with "Assistant:".
func renderPrompt(body map[string]any) (system, prompt string, err error) {
	msgs := asSlice(body["messages"])
	if len(msgs) == 0 {
		return "", "", core.ErrBadRequest("messages 不能为空")
	}
	type turn struct{ role, text string }
	var turns []turn
	var sys []string
	for _, raw := range msgs {
		m := asMap(raw)
		text, ok := oaTextOf(m["content"])
		if !ok {
			return "", "", core.ErrBadRequest("该厂商的适配只支持文本消息")
		}
		switch role := str(m["role"]); role {
		case "system", "developer":
			sys = append(sys, text)
		case "user", "assistant":
			turns = append(turns, turn{role, text})
		case "tool", "function":
			return "", "", core.ErrBadRequest("该厂商的适配不支持工具调用")
		default:
			return "", "", core.ErrBadRequest("不支持的消息角色: " + role)
		}
	}
	system = strings.Join(sys, "\n\n")
	if len(turns) == 1 && turns[0].role == "user" {
		return system, turns[0].text, nil
	}
	var b strings.Builder
	for _, t := range turns {
		if t.role == "user" {
			b.WriteString("User: ")
		} else {
			b.WriteString("Assistant: ")
		}
		b.WriteString(t.text)
		b.WriteString("\n\n")
	}
	b.WriteString("Assistant:")
	return system, b.String(), nil
}

// ---- Replicate (https://replicate.com/docs/reference/http, https://api.replicate.com/openapi.json) ----
//
// A prediction's "input" is defined by each model. The common schema of Replicate's language models is used:
// prompt, system_prompt, max_tokens, temperature, top_p; anything else a model needs can be given in the
// request's "replicate_input" object, which is merged last.

// OpenAIToReplicateInput builds the "input" object of a prediction.
func OpenAIToReplicateInput(body map[string]any) (map[string]any, error) {
	if len(asSlice(body["tools"])) > 0 {
		return nil, core.ErrBadRequest("Replicate 适配不支持工具调用")
	}
	system, prompt, err := renderPrompt(body)
	if err != nil {
		return nil, err
	}
	in := map[string]any{"prompt": prompt}
	if system != "" {
		in["system_prompt"] = system
	}
	if v := oaMaxTokens(body); v != nil {
		in["max_tokens"] = v
	}
	copyParams(in, body, "temperature", "temperature", "top_p", "top_p")
	for k, v := range asMap(body["replicate_input"]) {
		in[k] = v
	}
	return in, nil
}

// ReplicatePrediction is what the adapter reads of a prediction object.
type ReplicatePrediction struct {
	ID      string          `json:"id"`
	Status  string          `json:"status"`
	Output  json.RawMessage `json:"output"`
	Error   json.RawMessage `json:"error"`
	Metrics *struct {
		InputTokenCount  *num `json:"input_token_count"`
		OutputTokenCount *num `json:"output_token_count"`
	} `json:"metrics"`
}

// ParseReplicatePrediction decodes a prediction object.
func ParseReplicatePrediction(resp []byte) (*ReplicatePrediction, error) {
	var p ReplicatePrediction
	if err := json.Unmarshal(resp, &p); err != nil || p.Status == "" {
		return nil, badUpstream("上游返回了无法解析的 prediction", err)
	}
	return &p, nil
}

// Terminal reports whether the prediction will not change any more.
func (p *ReplicatePrediction) Terminal() bool {
	switch p.Status {
	case "succeeded", "failed", "canceled", "aborted":
		return true
	}
	return false
}

// ToOpenAI converts a finished prediction into an OpenAI chat.completion. The output of a language model is a
// string or an array of string pieces. Token counts are only present when the model reports them in "metrics"
// (the field names are not part of Replicate's documented schema); otherwise the caller estimates.
func (p *ReplicatePrediction) ToOpenAI(model string) ([]byte, error) {
	if p.Status != "succeeded" {
		msg := strings.Trim(string(p.Error), `"`)
		if msg == "" || msg == "null" {
			msg = "status " + p.Status
		}
		return nil, badUpstream("Replicate prediction 未成功: "+msg, nil)
	}
	text := ""
	switch {
	case len(p.Output) == 0 || string(p.Output) == "null":
	case p.Output[0] == '"':
		_ = json.Unmarshal(p.Output, &text)
	case p.Output[0] == '[':
		var parts []any
		_ = json.Unmarshal(p.Output, &parts)
		for _, part := range parts {
			if s, ok := part.(string); ok {
				text += s
			}
		}
	default:
		text = string(p.Output)
	}
	var u core.Usage
	has := false
	if m := p.Metrics; m != nil && m.InputTokenCount != nil && m.OutputTokenCount != nil {
		u.PromptTokens, u.CompletionTokens, has = int64(*m.InputTokenCount), int64(*m.OutputTokenCount), true
	}
	return oaChatOut(p.ID, model, text, "", nil, "stop", u, has), nil
}

// ---- SageMaker endpoints with the TGI payload ({"inputs", "parameters"} -> [{"generated_text"}]) ----

// OpenAIToTGI builds the Hugging Face text-generation-inference request body.
func OpenAIToTGI(body map[string]any) ([]byte, error) {
	if len(asSlice(body["tools"])) > 0 {
		return nil, core.ErrBadRequest("TGI 载荷不支持工具调用")
	}
	system, prompt, err := renderPrompt(body)
	if err != nil {
		return nil, err
	}
	if system != "" {
		prompt = system + "\n\n" + prompt
	}
	params := map[string]any{"return_full_text": false}
	if v := oaMaxTokens(body); v != nil {
		params["max_new_tokens"] = v
	}
	copyParams(params, body, "temperature", "temperature", "top_p", "top_p", "top_k", "top_k", "seed", "seed")
	if stops := oaStops(body["stop"]); len(stops) > 0 {
		params["stop"] = stops
	}
	return toJSON(map[string]any{"inputs": prompt, "parameters": params}), nil
}

// TGIToOpenAI converts [{"generated_text": ...}] (or the bare object) into an OpenAI chat.completion without
// usage (the payload carries none).
func TGIToOpenAI(resp []byte, model string) ([]byte, error) {
	type gen struct {
		GeneratedText *string `json:"generated_text"`
	}
	var one gen
	var many []gen
	trimmed := strings.TrimSpace(string(resp))
	switch {
	case strings.HasPrefix(trimmed, "["):
		if json.Unmarshal(resp, &many) == nil && len(many) > 0 {
			one = many[0]
		}
	default:
		_ = json.Unmarshal(resp, &one)
	}
	if one.GeneratedText == nil {
		return nil, badUpstream("上游响应中没有 generated_text", nil)
	}
	return oaChatOut("", model, *one.GeneratedText, "", nil, "stop", core.Usage{}, false), nil
}

// PassOpenAIChat normalises an OpenAI-shaped chat.completion answered by a non-OpenAI host (SageMaker
// "Messages API" containers): the model name is the gateway's, "object" is set, everything else is kept.
func PassOpenAIChat(resp []byte, model string) ([]byte, error) {
	m, err := decodeObject(resp)
	if err != nil {
		return nil, badUpstream("上游返回了无法解析的响应", err)
	}
	if len(asSlice(m["choices"])) == 0 {
		return nil, badUpstream("上游响应中没有 choices", nil)
	}
	m["object"], m["model"] = "chat.completion", model
	if str(m["id"]) == "" {
		m["id"] = openAIID("")
	}
	return toJSON(m), nil
}
