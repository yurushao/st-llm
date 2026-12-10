package convert

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strconv"
	"strings"

	"stllm/internal/core"
)

// The Google-native client surface: a client speaks the Gemini API (generateContent / streamGenerateContent,
// embedContent / batchEmbedContents) to the gateway, and the model behind it may be served by any upstream
// format. This file is the client side of that translation:
//
//	GeminiToOpenAIRequest      GenerateContentRequest      -> chat.completions request (the gateway's pivot)
//	OpenAIToGeminiResponse     chat.completion             -> GenerateContentResponse
//	OpenAIToGeminiStream       chat.completion.chunk SSE   -> stream of GenerateContentResponse chunks
//	GeminiEmbedToOpenAIRequest embedContent / batchEmbedContents -> embeddings request
//	OpenAIToGeminiEmbedResponse embeddings response        -> embedContent / batchEmbedContents response
//
// (The other direction — the gateway calling a Gemini upstream — is gemini_request.go / gemini_response.go.)
// Wire reference: https://ai.google.dev/api/generate-content, https://ai.google.dev/api/embeddings.

// GeminiRequestInfo is what the request converter learned beyond the pivot body.
type GeminiRequestInfo struct {
	// IncludeThoughts: generationConfig.thinkingConfig.includeThoughts. Google returns thought summaries only
	// when asked; the response converters drop reasoning text otherwise.
	IncludeThoughts bool
	// NativeTools names Gemini built-in tools the request uses (googleSearch, codeExecution, ...). They are kept
	// in the pivot body in their native shape, which only a Gemini upstream understands.
	NativeTools []string
	// CachedContent is set when the request refers to a cachedContents resource (meaningful to a Gemini upstream only).
	CachedContent bool
	// Candidates is generationConfig.candidateCount (0 when unset).
	Candidates int
}

// GeminiNativeOnlyKeys are the pivot-body fields the request converters carry through for Gemini upstreams
// (OpenAIToGeminiRequest / GeminiEmbedRequest read them back). They must be removed before the body goes to
// any other upstream.
var GeminiNativeOnlyKeys = []string{"safetySettings", "cachedContent", "thinkingConfig", "task_type", "title"}

const (
	maxGeminiContents = 10000
	maxGeminiParts    = 10000
)

// geminiField reads a field that Google's JSON mapping accepts in camelCase or snake_case.
func geminiField(m map[string]any, camel, snake string) any {
	if v, ok := m[camel]; ok && v != nil {
		return v
	}
	if snake != "" {
		if v, ok := m[snake]; ok && v != nil {
			return v
		}
	}
	return nil
}

// GeminiToOpenAIRequest converts a GenerateContentRequest into an OpenAI chat.completions body (without
// "model" and "stream": the caller sets them).
//
// Mapping:
//   - systemInstruction text parts -> one system message
//   - contents[].role "user" | "model" -> user | assistant; text parts -> text; a model "thought" part ->
//     reasoning_content; inlineData -> image_url data URI (image/*), input_audio (wav / mp3) or a file part;
//     fileData -> image_url (image/* or an http(s) URI); anything else is refused with a 400 rather than
//     silently dropped
//   - functionCall parts -> assistant tool_calls; functionResponse parts -> tool messages, matched to their call
//     by id when the client sends one, else by function name in call order
//   - tools[].functionDeclarations -> function tools (Gemini Schema types are lower-cased into JSON Schema);
//     toolConfig.functionCallingConfig -> tool_choice
//   - generationConfig -> max_tokens, temperature, top_p, top_k, stop, n, seed, penalties, response_format,
//     logprobs; thinkingConfig -> reasoning_effort (and kept natively for Gemini upstreams)
func GeminiToOpenAIRequest(body map[string]any) (map[string]any, GeminiRequestInfo, error) {
	var info GeminiRequestInfo
	bad := func(msg string) (map[string]any, GeminiRequestInfo, error) {
		return nil, info, core.ErrBadRequest(msg)
	}
	rawContents, ok := body["contents"].([]any)
	if !ok {
		if c := asMap(body["contents"]); c != nil { // a single Content object is accepted by Google's SDKs' REST layer
			rawContents = []any{c}
		} else if s, isStr := body["contents"].(string); isStr && s != "" {
			rawContents = []any{map[string]any{"role": "user", "parts": []any{map[string]any{"text": s}}}}
		} else {
			return bad("contents 必须是非空数组 (contents is required)")
		}
	}
	if len(rawContents) == 0 {
		return bad("contents 必须是非空数组 (contents is required)")
	}
	if len(rawContents) > maxGeminiContents {
		return bad("contents 条目过多")
	}
	out := make(map[string]any, 12)
	var msgs []any

	if si := geminiField(body, "systemInstruction", "system_instruction"); si != nil {
		var sys strings.Builder
		switch t := si.(type) {
		case string:
			sys.WriteString(t)
		case map[string]any:
			for _, rp := range asSlice(t["parts"]) {
				if s, ok := asMap(rp)["text"].(string); ok {
					if sys.Len() > 0 && s != "" {
						sys.WriteString("\n")
					}
					sys.WriteString(s)
				}
			}
		}
		if sys.Len() > 0 {
			msgs = append(msgs, map[string]any{"role": "system", "content": sys.String()})
		}
	}

	// Tool-call ids. Gemini identifies a call by name (newer API versions add an id); OpenAI needs an id on
	// both the call and its result. pending holds, per function name, the ids of calls not answered yet.
	pending := map[string][]string{}
	nextCall := 0
	for ci, rc := range rawContents {
		c := asMap(rc)
		if c == nil {
			return bad("contents[" + strconv.Itoa(ci) + "] 必须是对象")
		}
		role := strings.ToLower(str(c["role"]))
		parts := asSlice(c["parts"])
		if len(parts) > maxGeminiParts {
			return bad("contents[" + strconv.Itoa(ci) + "].parts 条目过多")
		}
		if role == "model" {
			var text, reasoning strings.Builder
			var calls []any
			for _, rp := range parts {
				p := asMap(rp)
				if p == nil {
					continue
				}
				if fc := asMap(geminiField(p, "functionCall", "function_call")); fc != nil {
					name := str(fc["name"])
					if name == "" {
						return bad("functionCall.name 不能为空")
					}
					gid := str(fc["id"])
					sig := str(geminiField(p, "thoughtSignature", "thought_signature"))
					id := "call_g" + strconv.Itoa(nextCall)
					nextCall++
					if gid != "" && len(gid) <= 256 {
						id += geminiIDMark + base64.RawURLEncoding.EncodeToString([]byte(gid))
					}
					if sig != "" && len(sig) <= maxGeminiSignature {
						id += geminiSigMark + base64.RawURLEncoding.EncodeToString([]byte(sig))
					}
					pending[name] = append(pending[name], id)
					args := "{}"
					if a := asMap(fc["args"]); a != nil {
						if b := toJSON(a); b != nil {
							args = string(b)
						}
					}
					calls = append(calls, map[string]any{"id": id, "type": "function",
						"function": map[string]any{"name": name, "arguments": args}})
					continue
				}
				if s, ok := p["text"].(string); ok {
					if th, _ := p["thought"].(bool); th {
						reasoning.WriteString(s)
					} else {
						text.WriteString(s)
					}
					continue
				}
				if t := geminiCodePartText(p); t != "" {
					text.WriteString(t)
				}
				// Media produced by the model in an earlier turn has no OpenAI assistant-message form: left out.
			}
			if text.Len() == 0 && len(calls) == 0 && reasoning.Len() == 0 {
				continue
			}
			m := map[string]any{"role": "assistant"}
			if text.Len() > 0 || len(calls) == 0 {
				m["content"] = text.String()
			} else {
				m["content"] = nil
			}
			if reasoning.Len() > 0 {
				m["reasoning_content"] = reasoning.String()
			}
			if len(calls) > 0 {
				m["tool_calls"] = calls
			}
			msgs = append(msgs, m)
			continue
		}
		if role != "" && role != "user" && role != "function" && role != "tool" {
			return bad("contents[" + strconv.Itoa(ci) + "].role 只能是 user 或 model")
		}
		// user (and the legacy "function" role): tool results first, then whatever else the turn carries.
		var userParts []any
		for pi, rp := range parts {
			p := asMap(rp)
			if p == nil {
				continue
			}
			if fr := asMap(geminiField(p, "functionResponse", "function_response")); fr != nil {
				name := str(fr["name"])
				id := ""
				if gid := str(fr["id"]); gid != "" { // match by the API's own call id when the client echoes it
					want := geminiIDMark + base64.RawURLEncoding.EncodeToString([]byte(gid))
					for i, cand := range pending[name] {
						if strings.Contains(cand, want) {
							id = cand
							pending[name] = append(pending[name][:i:i], pending[name][i+1:]...)
							break
						}
					}
				}
				if id == "" && len(pending[name]) > 0 {
					id, pending[name] = pending[name][0], pending[name][1:]
				}
				if id == "" {
					return bad("functionResponse (" + truncateRunes(name, 64) + ") 没有对应的 functionCall")
				}
				msgs = append(msgs, map[string]any{"role": "tool", "tool_call_id": id, "content": geminiResponseContent(fr["response"])})
				continue
			}
			part, err := geminiPartToOpenAI(p)
			if err != nil {
				return bad("contents[" + strconv.Itoa(ci) + "].parts[" + strconv.Itoa(pi) + "]: " + err.Error())
			}
			if part != nil {
				userParts = append(userParts, part)
			}
		}
		if len(userParts) == 0 {
			continue
		}
		// A turn of plain text becomes a string content (what every OpenAI-compatible upstream accepts).
		allText := true
		var sb strings.Builder
		for _, up := range userParts {
			m := up.(map[string]any)
			if m["type"] != "text" {
				allText = false
				break
			}
			sb.WriteString(str(m["text"]))
		}
		if allText {
			msgs = append(msgs, map[string]any{"role": "user", "content": sb.String()})
		} else {
			msgs = append(msgs, map[string]any{"role": "user", "content": userParts})
		}
	}
	if len(msgs) == 0 || (len(msgs) == 1 && asMap(msgs[0])["role"] == "system") {
		return bad("contents 中没有可发送的内容 (contents carries no usable part)")
	}
	out["messages"] = msgs

	// ---- tools ----
	var tools []any
	declared := 0
	for _, rt := range asSlice(body["tools"]) {
		t := asMap(rt)
		if t == nil {
			continue
		}
		for _, rd := range asSlice(geminiField(t, "functionDeclarations", "function_declarations")) {
			d := asMap(rd)
			name := str(d["name"])
			if name == "" {
				continue
			}
			fn := map[string]any{"name": name}
			if desc := str(d["description"]); desc != "" {
				fn["description"] = desc
			}
			params := asMap(geminiField(d, "parametersJsonSchema", "parameters_json_schema"))
			if params == nil {
				params = jsonSchemaFromGemini(asMap(d["parameters"]), 0)
			}
			if params == nil {
				params = map[string]any{"type": "object", "properties": map[string]any{}}
			}
			fn["parameters"] = params
			tools = append(tools, map[string]any{"type": "function", "function": fn})
			declared++
		}
		for k, v := range t {
			switch k {
			case "functionDeclarations", "function_declarations":
			default:
				if v != nil { // a Gemini built-in tool, in its native shape
					tools = append(tools, map[string]any{geminiCamel(k): deepCopy(v)})
					info.NativeTools = append(info.NativeTools, geminiCamel(k))
				}
			}
		}
	}
	sort.Strings(info.NativeTools)
	if len(tools) > 0 {
		out["tools"] = tools
	}
	if fcc := asMap(geminiField(asMap(geminiField(body, "toolConfig", "tool_config")), "functionCallingConfig", "function_calling_config")); fcc != nil && declared > 0 {
		switch strings.ToUpper(str(fcc["mode"])) {
		case "AUTO", "VALIDATED":
			out["tool_choice"] = "auto"
		case "NONE":
			out["tool_choice"] = "none"
		case "ANY":
			out["tool_choice"] = "required"
			if names := asSlice(geminiField(fcc, "allowedFunctionNames", "allowed_function_names")); len(names) == 1 {
				if n, _ := names[0].(string); n != "" {
					out["tool_choice"] = map[string]any{"type": "function", "function": map[string]any{"name": n}}
				}
			}
		}
	}

	// ---- generationConfig ----
	gc := asMap(geminiField(body, "generationConfig", "generation_config"))
	if gc != nil {
		if v, ok := toInt(geminiField(gc, "maxOutputTokens", "max_output_tokens")); ok && v > 0 {
			out["max_tokens"] = v
		}
		for _, f := range [][3]string{{"temperature", "", "temperature"}, {"topP", "top_p", "top_p"},
			{"presencePenalty", "presence_penalty", "presence_penalty"}, {"frequencyPenalty", "frequency_penalty", "frequency_penalty"}} {
			if v := geminiField(gc, f[0], f[1]); v != nil {
				if _, ok := toFloat(v); ok {
					out[f[2]] = v
				}
			}
		}
		for _, f := range [][3]string{{"topK", "top_k", "top_k"}, {"seed", "", "seed"}} {
			if v, ok := toInt(geminiField(gc, f[0], f[1])); ok {
				out[f[2]] = v
			}
		}
		if v, ok := toInt(geminiField(gc, "candidateCount", "candidate_count")); ok && v > 0 {
			info.Candidates = int(min(v, 64))
			if v > 1 {
				out["n"] = v
			}
		}
		if stops := asSlice(geminiField(gc, "stopSequences", "stop_sequences")); len(stops) > 0 {
			var ss []any
			for _, e := range stops {
				if s, _ := e.(string); s != "" && len(ss) < 16 {
					ss = append(ss, s)
				}
			}
			if len(ss) > 0 {
				out["stop"] = ss
			}
		}
		if lp, _ := geminiField(gc, "responseLogprobs", "response_logprobs").(bool); lp {
			out["logprobs"] = true
			if v, ok := toInt(gc["logprobs"]); ok && v > 0 {
				out["top_logprobs"] = v
			}
		}
		mime := strings.ToLower(str(geminiField(gc, "responseMimeType", "response_mime_type")))
		schema := asMap(geminiField(gc, "responseJsonSchema", "response_json_schema"))
		if schema == nil {
			schema = jsonSchemaFromGemini(asMap(geminiField(gc, "responseSchema", "response_schema")), 0)
		}
		switch {
		case schema != nil:
			out["response_format"] = map[string]any{"type": "json_schema",
				"json_schema": map[string]any{"name": "response", "schema": schema}}
		case mime == "application/json":
			out["response_format"] = map[string]any{"type": "json_object"}
		}
		if tc := asMap(geminiField(gc, "thinkingConfig", "thinking_config")); tc != nil {
			info.IncludeThoughts, _ = geminiField(tc, "includeThoughts", "include_thoughts").(bool)
			native := map[string]any{}
			if info.IncludeThoughts {
				native["includeThoughts"] = true
			}
			if level := strings.ToLower(str(geminiField(tc, "thinkingLevel", "thinking_level"))); level != "" {
				native["thinkingLevel"] = level
				switch level {
				case "minimal", "low", "medium", "high":
					out["reasoning_effort"] = level
				}
			}
			if b, ok := toInt(geminiField(tc, "thinkingBudget", "thinking_budget")); ok {
				native["thinkingBudget"] = b
				// A budget of 0 (off) and -1 (dynamic) say nothing an OpenAI reasoning_effort can carry:
				// the upstream's default applies. A positive budget maps onto the nearest effort.
				switch {
				case b > reasoningBudgets["medium"]:
					out["reasoning_effort"] = "high"
				case b > reasoningBudgets["low"]:
					out["reasoning_effort"] = "medium"
				case b > 0:
					out["reasoning_effort"] = "low"
				}
			}
			if len(native) > 0 {
				out["thinkingConfig"] = native
			}
		}
	}

	if v := geminiField(body, "safetySettings", "safety_settings"); v != nil {
		out["safetySettings"] = deepCopy(v)
	}
	if v, _ := geminiField(body, "cachedContent", "cached_content").(string); v != "" {
		out["cachedContent"] = v
		info.CachedContent = true
	}
	return out, info, nil
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

// geminiCodePartText renders the code-execution parts as text (they have no OpenAI message form).
func geminiCodePartText(p map[string]any) string {
	if ec := asMap(geminiField(p, "executableCode", "executable_code")); ec != nil {
		return "```" + strings.ToLower(str(ec["language"])) + "\n" + str(ec["code"]) + "\n```\n"
	}
	if cr := asMap(geminiField(p, "codeExecutionResult", "code_execution_result")); cr != nil {
		return str(cr["output"])
	}
	return ""
}

// geminiResponseContent renders functionResponse.response as the string content of a tool message: the bare
// string of the single-field wrappers SDKs produce ({"content": "..."}, {"output": "..."}, {"result": "..."}),
// otherwise the JSON document.
func geminiResponseContent(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case map[string]any:
		if len(t) == 1 {
			for _, k := range []string{"content", "output", "result"} {
				if s, ok := t[k].(string); ok {
					return s
				}
			}
		}
	}
	if b := toJSON(v); b != nil {
		return string(b)
	}
	return ""
}

// geminiPartToOpenAI converts one non-function part of a user turn. nil, nil = nothing to send (empty part).
func geminiPartToOpenAI(p map[string]any) (map[string]any, error) {
	if s, ok := p["text"].(string); ok {
		return map[string]any{"type": "text", "text": s}, nil
	}
	if d := asMap(geminiField(p, "inlineData", "inline_data")); d != nil {
		mime := strings.ToLower(str(geminiField(d, "mimeType", "mime_type")))
		data := str(d["data"])
		if data == "" {
			return nil, errors.New("inlineData.data 不能为空")
		}
		switch {
		case strings.HasPrefix(mime, "image/"):
			return map[string]any{"type": "image_url", "image_url": map[string]any{"url": "data:" + mime + ";base64," + data}}, nil
		case mime == "audio/wav" || mime == "audio/x-wav" || mime == "audio/wave":
			return map[string]any{"type": "input_audio", "input_audio": map[string]any{"data": data, "format": "wav"}}, nil
		case mime == "audio/mp3" || mime == "audio/mpeg":
			return map[string]any{"type": "input_audio", "input_audio": map[string]any{"data": data, "format": "mp3"}}, nil
		case mime == "":
			return nil, errors.New("inlineData.mimeType 不能为空")
		}
		return map[string]any{"type": "file", "file": map[string]any{"file_data": "data:" + mime + ";base64," + data}}, nil
	}
	if f := asMap(geminiField(p, "fileData", "file_data")); f != nil {
		uri := str(geminiField(f, "fileUri", "file_uri"))
		mime := strings.ToLower(str(geminiField(f, "mimeType", "mime_type")))
		lower := strings.ToLower(uri)
		if uri != "" && (strings.HasPrefix(mime, "image/") || (mime == "" && (strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")))) {
			return map[string]any{"type": "image_url", "image_url": map[string]any{"url": uri}}, nil
		}
		return nil, errors.New("fileData 仅支持图片 (image/*); 其他文件引用只有 Gemini 上游能解析 (fileData is only supported for images on this model)")
	}
	if t := geminiCodePartText(p); t != "" {
		return map[string]any{"type": "text", "text": t}, nil
	}
	if len(p) == 0 {
		return nil, nil
	}
	for k := range p {
		switch k {
		case "thought", "thoughtSignature", "thought_signature", "videoMetadata", "video_metadata", "mediaResolution", "media_resolution":
			continue
		}
		return nil, errors.New("不支持的 part 类型 " + truncateRunes(k, 32) + " (unsupported part)")
	}
	return nil, nil
}

// jsonSchemaFromGemini turns a Gemini Schema (OpenAPI 3.0 subset, upper-case type names, "nullable") into JSON
// Schema as OpenAI / Anthropic tools expect it. nil for a nil input.
func jsonSchemaFromGemini(n map[string]any, depth int) map[string]any {
	if n == nil || depth > geminiSchemaMaxDepth {
		return nil
	}
	out := make(map[string]any, len(n))
	for k, v := range n {
		switch k {
		case "type":
			if s, ok := v.(string); ok {
				t := strings.ToLower(s)
				if t == "type_unspecified" {
					continue
				}
				out["type"] = t
			} else {
				out[k] = v
			}
		case "properties":
			props := asMap(v)
			np := make(map[string]any, len(props))
			for name, pv := range props {
				if c := jsonSchemaFromGemini(asMap(pv), depth+1); c != nil {
					np[name] = c
				}
			}
			out[k] = np
		case "items":
			if c := jsonSchemaFromGemini(asMap(v), depth+1); c != nil {
				out[k] = c
			}
		case "anyOf", "any_of":
			var list []any
			for _, e := range asSlice(v) {
				if c := jsonSchemaFromGemini(asMap(e), depth+1); c != nil {
					list = append(list, c)
				}
			}
			if len(list) > 0 {
				out["anyOf"] = list
			}
		case "nullable", "propertyOrdering", "property_ordering":
			// handled below / no JSON Schema counterpart
		case "minItems", "maxItems", "minLength", "maxLength", "minProperties", "maxProperties":
			// Google's JSON mapping writes int64 fields as strings.
			if s, ok := v.(string); ok {
				if i, err := strconv.ParseInt(s, 10, 64); err == nil {
					out[k] = i
					continue
				}
			}
			out[k] = v
		default:
			out[k] = v
		}
	}
	if nullable, _ := n["nullable"].(bool); nullable {
		if t, ok := out["type"].(string); ok {
			out["type"] = []any{t, "null"}
		}
	}
	return out
}

// ---- responses ----

// GeminiResponseOptions controls the response converters.
type GeminiResponseOptions struct {
	// ModelVersion is reported as modelVersion (the model that answered).
	ModelVersion string
	// IncludeThoughts keeps reasoning text as thought parts (GeminiRequestInfo.IncludeThoughts).
	IncludeThoughts bool
}

// geminiFinishFromOpenAI maps an OpenAI finish_reason to Gemini's FinishReason. A turn that ends in tool calls
// is STOP in Gemini; a filtered one SAFETY.
func geminiFinishFromOpenAI(reason string) string {
	switch reason {
	case "length":
		return "MAX_TOKENS"
	case "content_filter":
		return "SAFETY"
	case "", "stop", "tool_calls", "function_call":
		return "STOP"
	}
	return "OTHER"
}

// geminiUsageOut renders usageMetadata. Google's promptTokenCount includes cached tokens and its
// candidatesTokenCount excludes thinking tokens, which are reported separately (see gmUsageIn.toCore).
func geminiUsageOut(u core.Usage) map[string]any {
	reasoning := min(max(u.ReasoningTokens, 0), max(u.CompletionTokens, 0))
	out := map[string]any{
		"promptTokenCount":     u.PromptTokens,
		"candidatesTokenCount": u.CompletionTokens - reasoning,
		"totalTokenCount":      u.PromptTokens + u.CompletionTokens,
	}
	if reasoning > 0 {
		out["thoughtsTokenCount"] = reasoning
	}
	if u.CacheReadTokens > 0 {
		out["cachedContentTokenCount"] = u.CacheReadTokens
	}
	return out
}

// geminiCallPart renders one OpenAI tool call as a functionCall part. The thought signature and Gemini call id
// a Gemini upstream attached (carried inside the OpenAI id, see geminiEncodeCallID) are restored; for any other
// upstream the OpenAI id is passed as functionCall.id so the client can echo it in its functionResponse.
func geminiCallPart(id, name, args string) map[string]any {
	var a any = map[string]any{}
	if args != "" {
		dec := json.NewDecoder(strings.NewReader(args))
		dec.UseNumber()
		var m map[string]any
		if dec.Decode(&m) == nil && m != nil {
			a = m
		}
	}
	fc := map[string]any{"name": name, "args": a}
	part := map[string]any{"functionCall": fc}
	gid, sig := geminiDecodeCallID(id)
	switch {
	case gid != "":
		fc["id"] = gid
	case id != "" && !strings.Contains(id, geminiSigMark) && !strings.Contains(id, geminiIDMark):
		fc["id"] = id
	}
	if sig != "" {
		part["thoughtSignature"] = sig
	}
	return part
}

// OpenAIToGeminiResponse converts a chat.completion body into a GenerateContentResponse.
func OpenAIToGeminiResponse(resp []byte, opt GeminiResponseOptions) ([]byte, error) {
	var in struct {
		ID      flexString `json:"id"`
		Model   flexString `json:"model"`
		Choices []struct {
			Index   num `json:"index"`
			Message *struct {
				Content          json.RawMessage `json:"content"`
				ReasoningContent flexString      `json:"reasoning_content"`
				Reasoning        flexString      `json:"reasoning"`
				Refusal          flexString      `json:"refusal"`
				ToolCalls        []oaToolCallIn  `json:"tool_calls"`
				Images           []struct {
					ImageURL struct {
						URL flexString `json:"url"`
					} `json:"image_url"`
				} `json:"images"`
			} `json:"message"`
			FinishReason flexString `json:"finish_reason"`
		} `json:"choices"`
		Usage *oaUsageIn `json:"usage"`
		Error *oaErrorIn `json:"error"`
	}
	if err := lenientUnmarshal(resp, &in); err != nil {
		return nil, badUpstream("上游返回了无法解析的响应", err)
	}
	if in.Error != nil && len(in.Choices) == 0 {
		return nil, in.Error.toCore()
	}
	if len(in.Choices) == 0 {
		return nil, badUpstream("上游响应中没有 choices", nil)
	}
	cands := make([]any, 0, len(in.Choices))
	for i, c := range in.Choices {
		var parts []any
		if m := c.Message; m != nil {
			reasoning := string(m.ReasoningContent)
			if reasoning == "" {
				reasoning = string(m.Reasoning)
			}
			if reasoning != "" && opt.IncludeThoughts {
				parts = append(parts, map[string]any{"text": reasoning, "thought": true})
			}
			text := openAIContentText(m.Content)
			if text == "" && m.Refusal != "" {
				text = string(m.Refusal)
			}
			if text != "" {
				parts = append(parts, map[string]any{"text": text})
			}
			for _, img := range m.Images {
				if mime, data, ok := splitDataURI(string(img.ImageURL.URL)); ok {
					parts = append(parts, map[string]any{"inlineData": map[string]any{"mimeType": mime, "data": data}})
				}
			}
			for _, tc := range m.ToolCalls {
				if tc.Function.Name == "" {
					continue
				}
				parts = append(parts, geminiCallPart(string(tc.ID), string(tc.Function.Name), string(tc.Function.Arguments)))
			}
		}
		if len(parts) == 0 {
			parts = []any{map[string]any{"text": ""}}
		}
		idx := int(c.Index)
		if idx < 0 || idx > 1024 || len(in.Choices) == 1 {
			idx = i
		}
		cands = append(cands, map[string]any{
			"content":      map[string]any{"role": "model", "parts": parts},
			"finishReason": geminiFinishFromOpenAI(string(c.FinishReason)),
			"index":        idx,
		})
	}
	out := map[string]any{"candidates": cands}
	if in.Usage != nil {
		out["usageMetadata"] = geminiUsageOut(in.Usage.toCore())
	}
	if mv := geminiFirstNonEmpty(opt.ModelVersion, string(in.Model)); mv != "" {
		out["modelVersion"] = mv
	}
	if in.ID != "" {
		out["responseId"] = string(in.ID)
	}
	b := toJSON(out)
	if b == nil {
		return nil, badUpstream("上游返回了无法解析的响应", nil)
	}
	return b, nil
}

func geminiFirstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// openAIContentText reads message.content: a string, or an array of {"type":"text","text":...} parts.
func openAIContentText(raw json.RawMessage) string {
	if len(raw) == 0 || raw[0] == 'n' {
		return ""
	}
	if raw[0] == '"' {
		var s string
		if json.Unmarshal(raw, &s) == nil {
			return s
		}
		return ""
	}
	if raw[0] == '[' {
		var parts []struct {
			Type string     `json:"type"`
			Text flexString `json:"text"`
		}
		if lenientUnmarshal(raw, &parts) != nil {
			return ""
		}
		var sb strings.Builder
		for _, p := range parts {
			if p.Type == "" || p.Type == "text" || p.Type == "output_text" {
				sb.WriteString(string(p.Text))
			}
		}
		return sb.String()
	}
	return ""
}

// splitDataURI splits "data:<mime>;base64,<data>".
func splitDataURI(u string) (mime, data string, ok bool) {
	rest, found := strings.CutPrefix(u, "data:")
	if !found {
		return "", "", false
	}
	head, data, found := strings.Cut(rest, ",")
	if !found || !strings.HasSuffix(head, ";base64") || data == "" {
		return "", "", false
	}
	return strings.TrimSuffix(head, ";base64"), data, true
}

// ---- stream ----

// o2gStream converts OpenAI chat.completion.chunk events into GenerateContentResponse chunks (one JSON document
// per event, Event name empty — the framing, SSE or JSON array, is the server's).
//
// Text and reasoning deltas are forwarded as they arrive. Function calls are assembled and emitted whole (Gemini
// never streams partial arguments), together with the finish reason. OpenAI reports usage in a trailing chunk
// after the finish reason, Gemini inside the last chunk: the chunk carrying finishReason is therefore held back
// until the usage arrived or the stream ended.
type o2gStream struct {
	src  core.Stream
	opt  GeminiResponseOptions
	q    eventQueue
	done bool
	err  error

	id, model string
	cands     map[int]*o2gCand
	order     []int
	usage     *core.Usage
	finished  bool // every candidate seen so far has its finish reason
}

type o2gCand struct {
	calls   []*o2gCall
	byIndex map[int]*o2gCall
	finish  string
	final   bool // the closing chunk was emitted
}

type o2gCall struct {
	id, name string
	args     strings.Builder
}

// OpenAIToGeminiStream wraps an OpenAI-format stream.
func OpenAIToGeminiStream(src core.Stream, opt GeminiResponseOptions) core.Stream {
	return &o2gStream{src: src, opt: opt, cands: map[int]*o2gCand{}}
}

func (s *o2gStream) Close() error { return s.src.Close() }

func (s *o2gStream) Recv() (core.StreamEvent, error) {
	for {
		if ev, ok := s.q.pop(); ok {
			return ev, nil
		}
		if s.err != nil {
			return core.StreamEvent{}, s.err
		}
		if s.done {
			return core.StreamEvent{}, io.EOF
		}
		ev, err := s.src.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) {
				s.flush()
				s.done = true
				continue
			}
			s.err = err
			continue
		}
		if herr := s.handle(ev); herr != nil {
			s.err = herr
		}
	}
}

func (s *o2gStream) cand(idx int) *o2gCand {
	c := s.cands[idx]
	if c == nil {
		c = &o2gCand{byIndex: map[int]*o2gCall{}}
		s.cands[idx] = c
		s.order = append(s.order, idx)
	}
	return c
}

func (s *o2gStream) envelope(cands []any, withUsage bool) map[string]any {
	out := map[string]any{"candidates": cands}
	if withUsage && s.usage != nil {
		out["usageMetadata"] = geminiUsageOut(*s.usage)
	}
	if mv := geminiFirstNonEmpty(s.opt.ModelVersion, s.model); mv != "" {
		out["modelVersion"] = mv
	}
	if s.id != "" {
		out["responseId"] = s.id
	}
	return out
}

func (s *o2gStream) emitParts(idx int, parts []any) {
	s.q.push("", s.envelope([]any{map[string]any{"content": map[string]any{"role": "model", "parts": parts}, "index": idx}}, false))
}

func (s *o2gStream) handle(ev core.StreamEvent) error {
	if len(ev.Data) == 0 || string(ev.Data) == "[DONE]" {
		return nil
	}
	var in oaChunkIn
	if err := lenientUnmarshal(ev.Data, &in); err != nil {
		return nil // a chunk this converter cannot read is skipped, like the other stream converters do
	}
	if in.Error != nil && len(in.Choices) == 0 {
		return in.Error.toCore()
	}
	if s.id == "" && in.ID != "" {
		s.id = string(in.ID)
	}
	if s.model == "" && in.Model != "" {
		s.model = string(in.Model)
	}
	if in.Usage != nil {
		u := in.Usage.toCore()
		s.usage = &u
	}
	for _, ch := range in.Choices {
		idx := int(ch.Index)
		if idx < 0 || idx > 1024 {
			idx = 0
		}
		c := s.cand(idx)
		if d := ch.Delta; d != nil {
			var parts []any
			if r := d.reasoning(); r != "" && s.opt.IncludeThoughts {
				parts = append(parts, map[string]any{"text": r, "thought": true})
			}
			if d.Content != "" {
				parts = append(parts, map[string]any{"text": string(d.Content)})
			}
			if len(parts) > 0 && !c.final {
				s.emitParts(idx, parts)
			}
			for _, tc := range d.ToolCalls {
				ti := len(c.calls)
				if tc.Index != nil {
					ti = int(*tc.Index)
				} else if tc.ID == "" && len(c.calls) > 0 {
					ti = len(c.calls) - 1 // a continuation without index: the call being built
				}
				call := c.byIndex[ti]
				if call == nil {
					if len(c.calls) >= 256 {
						continue
					}
					call = &o2gCall{}
					c.byIndex[ti] = call
					c.calls = append(c.calls, call)
				}
				if tc.ID != "" {
					call.id = string(tc.ID)
				}
				if tc.Function.Name != "" {
					call.name = string(tc.Function.Name)
				}
				if call.args.Len() < 4<<20 {
					call.args.WriteString(string(tc.Function.Arguments))
				}
			}
		}
		if ch.FinishReason != "" {
			c.finish = string(ch.FinishReason)
		}
	}
	// Every candidate finished and the usage is known: close the stream's content now instead of at EOF.
	if s.usage != nil && s.allFinished() {
		s.flush()
	}
	return nil
}

func (s *o2gStream) allFinished() bool {
	if len(s.order) == 0 {
		return false
	}
	for _, idx := range s.order {
		if s.cands[idx].finish == "" {
			return false
		}
	}
	return true
}

// flush emits the closing chunk of every candidate that has none yet: pending function calls, finishReason and
// (on the last one) usageMetadata.
func (s *o2gStream) flush() {
	var open []int
	for _, idx := range s.order {
		if !s.cands[idx].final {
			open = append(open, idx)
		}
	}
	if len(open) == 0 {
		if s.usage != nil && !s.finished && len(s.order) == 0 {
			// A stream that carried only usage (no choice at all): still report it.
			s.q.push("", s.envelope([]any{}, true))
			s.finished = true
		}
		return
	}
	cands := make([]any, 0, len(open))
	for _, idx := range open {
		c := s.cands[idx]
		c.final = true
		parts := []any{}
		for _, call := range c.calls {
			if call.name != "" {
				parts = append(parts, geminiCallPart(call.id, call.name, call.args.String()))
			}
		}
		if len(parts) == 0 {
			parts = append(parts, map[string]any{"text": ""})
		}
		cands = append(cands, map[string]any{
			"content":      map[string]any{"role": "model", "parts": parts},
			"finishReason": geminiFinishFromOpenAI(c.finish),
			"index":        idx,
		})
	}
	s.q.push("", s.envelope(cands, true))
	s.finished = true
}

// ---- embeddings ----

// GeminiEmbedToOpenAIRequest converts an embedContent request ({"content": {...}}) or a batchEmbedContents
// request ({"requests": [{"content": {...}}, ...]}) into an OpenAI embeddings body (without "model"). batch is
// true for the batch form (the response shape differs).
func GeminiEmbedToOpenAIRequest(body map[string]any) (out map[string]any, batch bool, err error) {
	text := func(c map[string]any) (string, error) {
		content := asMap(c["content"])
		if content == nil {
			return "", core.ErrBadRequest("缺少必填参数 content (content is required)")
		}
		var sb strings.Builder
		for _, rp := range asSlice(content["parts"]) {
			p := asMap(rp)
			s, ok := p["text"].(string)
			if !ok {
				return "", core.ErrBadRequest("embedContent 仅支持文本 part (only text parts can be embedded on this model)")
			}
			sb.WriteString(s)
		}
		if sb.Len() == 0 {
			return "", core.ErrBadRequest("content 不能为空 (content must carry text)")
		}
		return sb.String(), nil
	}
	out = map[string]any{}
	// outputDimensionality -> dimensions; taskType / title ride along under the names the Gemini adapter reads
	// back (GeminiEmbedRequest). One value per call: the OpenAI form has no per-input settings.
	dims := func(c map[string]any) {
		if v, ok := toInt(geminiField(c, "outputDimensionality", "output_dimensionality")); ok && v > 0 {
			out["dimensions"] = v
		}
		if t := str(geminiField(c, "taskType", "task_type")); t != "" {
			out["task_type"] = t
		}
		if t := str(c["title"]); t != "" {
			out["title"] = t
		}
	}
	if reqs, isBatch := body["requests"].([]any); isBatch {
		if len(reqs) == 0 || len(reqs) > 2048 {
			return nil, true, core.ErrBadRequest("requests 必须包含 1 到 2048 个条目")
		}
		inputs := make([]any, 0, len(reqs))
		for _, rr := range reqs {
			r := asMap(rr)
			if r == nil {
				return nil, true, core.ErrBadRequest("requests 的条目必须是对象")
			}
			t, terr := text(r)
			if terr != nil {
				return nil, true, terr
			}
			inputs = append(inputs, t)
			dims(r)
		}
		out["input"] = inputs
		return out, true, nil
	}
	t, terr := text(body)
	if terr != nil {
		return nil, false, terr
	}
	out["input"] = t
	dims(body)
	return out, false, nil
}

// OpenAIToGeminiEmbedResponse converts an OpenAI embeddings response into {"embedding": {"values": [...]}}
// (batch false) or {"embeddings": [{"values": [...]}, ...]} (batch true), ordered by the response's index.
func OpenAIToGeminiEmbedResponse(resp []byte, batch bool) ([]byte, error) {
	var in struct {
		Data []struct {
			Index     num             `json:"index"`
			Embedding json.RawMessage `json:"embedding"`
		} `json:"data"`
		Error *oaErrorIn `json:"error"`
	}
	if err := lenientUnmarshal(resp, &in); err != nil {
		return nil, badUpstream("上游返回了无法解析的响应", err)
	}
	if in.Error != nil && len(in.Data) == 0 {
		return nil, in.Error.toCore()
	}
	if len(in.Data) == 0 {
		return nil, badUpstream("上游响应中没有向量", nil)
	}
	sort.SliceStable(in.Data, func(i, j int) bool { return in.Data[i].Index < in.Data[j].Index })
	vecs := make([]any, 0, len(in.Data))
	for _, d := range in.Data {
		if len(d.Embedding) == 0 || d.Embedding[0] != '[' {
			return nil, badUpstream("上游返回的向量不是数值数组", nil)
		}
		vecs = append(vecs, map[string]any{"values": d.Embedding})
	}
	var out any
	if batch {
		out = map[string]any{"embeddings": vecs}
	} else {
		out = map[string]any{"embedding": vecs[0]}
	}
	b := toJSON(out)
	if b == nil {
		return nil, badUpstream("上游返回了无法解析的响应", nil)
	}
	return b, nil
}
