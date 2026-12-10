package convert

import (
	"encoding/base64"
	"encoding/json"
	"math"
	"mime"
	"path"
	"regexp"
	"strconv"
	"strings"

	"stllm/internal/core"
)

// This file translates OpenAI Chat Completions requests into Google Gemini generateContent requests
// (Gemini API and Vertex AI share the body). Wire reference:
//
//	https://ai.google.dev/api/generate-content   (GenerateContentRequest, GenerationConfig, ToolConfig)
//	https://ai.google.dev/api/caching#Content    (Content, Part, FunctionCall, FunctionResponse, Schema)
//	https://ai.google.dev/gemini-api/docs/thinking, .../thought-signatures
//
// The gateway pivots through the OpenAI format: /v1/messages (Anthropic) clients reach Gemini through
// AnthropicToOpenAIRequest first, and the answer travels back the same way.

// GeminiOptions selects the API flavour.
type GeminiOptions struct {
	// Vertex marks Vertex AI: function-call ids are never sent (its documented FunctionCall has only name
	// and args) and `labels` is forwarded.
	Vertex bool
}

// Tool-call ids the gateway hands to OpenAI / Anthropic clients for Gemini function calls. Gemini identifies a
// call by position and name; what it needs back is the thought signature of the call (Gemini 3 rejects a
// function call replayed without it) and, when the API issued one, its own call id. Both ride inside the id
// the client echoes anyway, base64url-encoded so the id stays within ^[a-zA-Z0-9_-]+$ (Anthropic's rule):
//
//	call_<24 hex>[__id__<base64url(gemini call id)>][__ts__<base64url(thoughtSignature)>]
const (
	geminiIDMark  = "__id__"
	geminiSigMark = "__ts__"
)

// geminiBypassSignature is base64("skip_thought_signature_validator"): the value Google documents for function
// calls that were not produced by the model in this conversation (history from another model, injected calls).
// thoughtSignature is a protobuf bytes field, hence base64 on the wire.
// Not verifiable without a real endpoint; LiteLLM sends the same value.
const geminiBypassSignature = "c2tpcF90aG91Z2h0X3NpZ25hdHVyZV92YWxpZGF0b3I="

// maxGeminiSignature bounds a thought signature carried in a tool-call id.
const maxGeminiSignature = 64 << 10

func geminiEncodeCallID(geminiID, signature string) string {
	id := "call_" + randHex(12)
	if geminiID != "" && len(geminiID) <= 256 {
		id += geminiIDMark + base64.RawURLEncoding.EncodeToString([]byte(geminiID))
	}
	if signature != "" && len(signature) <= maxGeminiSignature {
		id += geminiSigMark + base64.RawURLEncoding.EncodeToString([]byte(signature))
	}
	return id
}

// geminiDecodeCallID recovers the Gemini call id and thought signature from a tool-call id ("" when the id
// carries none, e.g. an id minted by another provider).
func geminiDecodeCallID(id string) (geminiID, signature string) {
	if i := strings.Index(id, geminiSigMark); i >= 0 {
		if b, err := base64.RawURLEncoding.DecodeString(id[i+len(geminiSigMark):]); err == nil {
			signature = string(b)
		}
		id = id[:i]
	}
	if i := strings.Index(id, geminiIDMark); i >= 0 {
		if b, err := base64.RawURLEncoding.DecodeString(id[i+len(geminiIDMark):]); err == nil {
			geminiID = string(b)
		}
	}
	return geminiID, signature
}

var geminiVersionRe = regexp.MustCompile(`gemini-(\d+)`)

// geminiMajor returns the major version in a Gemini model name ("gemini-3-pro-preview" -> 3), 0 when unknown.
func geminiMajor(model string) int {
	m := geminiVersionRe.FindStringSubmatch(strings.ToLower(model))
	if m == nil {
		return 0
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// OpenAIToGeminiRequest converts an OpenAI chat-completions request (decoded with UseNumber; never mutated) into
// a generateContent request body. model is the upstream model name (model-family rules only; it is not put in
// the body: the model is part of the URL).
//
// Notable behaviour:
//   - system / developer messages become systemInstruction; consecutive same-role messages are merged; the
//     conversation is made to start with a user turn.
//   - images, audio and files given as data: URLs become inlineData; other URLs become fileData (the upstream
//     fetches them; the gateway never does).
//   - tool results become functionResponse parts of one user turn, matched to their call by tool_call_id.
//   - tool parameter schemas and response_format schemas are reduced to the Schema subset Gemini accepts.
//   - reasoning_effort / thinking map to thinkingConfig (thinkingLevel for Gemini 3+, thinkingBudget before) and
//     ask for thought summaries, which come back as reasoning_content.
//   - safetySettings, cachedContent, labels (Vertex) and a generationConfig object are passed through.
//   - every other OpenAI parameter (user, metadata, logit_bias, parallel_tool_calls, ...) is dropped: Gemini
//     rejects unknown fields.
func OpenAIToGeminiRequest(body map[string]any, model string, opt GeminiOptions) (map[string]any, error) {
	rawMsgs, ok := body["messages"].([]any)
	if !ok {
		return nil, core.ErrBadRequest("messages 必须是数组")
	}
	major := geminiMajor(model)
	out := make(map[string]any, 8)

	// Names of the functions behind each tool_call_id (functionResponse needs the name, OpenAI only the id).
	callNames := map[string]string{}
	for _, rm := range rawMsgs {
		for _, rc := range asSlice(asMap(rm)["tool_calls"]) {
			c := asMap(rc)
			if id := str(c["id"]); id != "" {
				callNames[id] = str(asMap(c["function"])["name"])
			}
		}
	}

	var sysParts []any
	var contents []any
	appendParts := func(role string, parts []any) {
		if len(parts) == 0 {
			return
		}
		if n := len(contents); n > 0 {
			if last := contents[n-1].(map[string]any); last["role"] == role {
				last["parts"] = append(last["parts"].([]any), parts...)
				return
			}
		}
		contents = append(contents, map[string]any{"role": role, "parts": parts})
	}

	for _, rm := range rawMsgs {
		m := asMap(rm)
		if m == nil {
			continue
		}
		switch str(m["role"]) {
		case "system", "developer":
			if t := geminiPlainText(m["content"]); t != "" {
				sysParts = append(sysParts, map[string]any{"text": t})
			}
		case "assistant":
			var parts []any
			if t := geminiPlainText(m["content"]); strings.TrimSpace(t) != "" {
				parts = append(parts, map[string]any{"text": t})
			}
			for _, rc := range asSlice(m["tool_calls"]) {
				c := asMap(rc)
				fn := asMap(c["function"])
				name := str(fn["name"])
				if name == "" {
					continue
				}
				fc := map[string]any{"name": name, "args": geminiArgs(fn["arguments"])}
				gid, sig := geminiDecodeCallID(str(c["id"]))
				if gid != "" && !opt.Vertex {
					fc["id"] = gid
				}
				if sig == "" {
					sig = geminiExtraSignature(c)
				}
				part := map[string]any{"functionCall": fc}
				if sig != "" {
					part["thoughtSignature"] = sig
				}
				parts = append(parts, part)
			}
			if fc := asMap(m["function_call"]); fc != nil && str(fc["name"]) != "" { // legacy single call
				parts = append(parts, map[string]any{"functionCall": map[string]any{"name": str(fc["name"]), "args": geminiArgs(fc["arguments"])}})
			}
			appendParts("model", parts)
		case "tool", "function":
			id := str(m["tool_call_id"])
			name := callNames[id]
			if name == "" {
				name = str(m["name"])
			}
			if name == "" {
				name = "tool"
			}
			fr := map[string]any{"name": name, "response": map[string]any{"content": geminiPlainText(m["content"])}}
			if gid, _ := geminiDecodeCallID(id); gid != "" && !opt.Vertex {
				fr["id"] = gid
			}
			appendParts("user", []any{map[string]any{"functionResponse": fr}})
		default: // user
			parts, err := geminiUserParts(m["content"])
			if err != nil {
				return nil, err
			}
			appendParts("user", parts)
		}
	}
	if len(contents) == 0 {
		return nil, core.ErrBadRequest("messages 至少需要一条 user 消息 (Gemini 不接受只有 system 的请求)")
	}
	if contents[0].(map[string]any)["role"] != "user" {
		contents = append([]any{map[string]any{"role": "user", "parts": []any{map[string]any{"text": "."}}}}, contents...)
	}
	if major >= 3 {
		geminiFillSignatures(contents)
	}
	out["contents"] = contents
	if len(sysParts) > 0 {
		out["systemInstruction"] = map[string]any{"parts": sysParts}
	}

	// ---- tools ----
	var decls, builtins []any
	for _, rt := range asSlice(body["tools"]) {
		t := asMap(rt)
		if t == nil {
			continue
		}
		if typ := str(t["type"]); typ == "function" || (typ == "" && t["function"] != nil) {
			fn := asMap(t["function"])
			name := str(fn["name"])
			if name == "" {
				continue
			}
			d := map[string]any{"name": name}
			if desc := str(fn["description"]); desc != "" {
				d["description"] = desc
			}
			if schema := geminiSchema(fn["parameters"]); schema != nil && len(asMap(schema["properties"])) > 0 {
				d["parameters"] = schema // Gemini rejects an OBJECT schema without properties: omit it instead
			}
			decls = append(decls, d)
			continue
		}
		// Gemini's own tools given in their native shape ({"googleSearch": {}}, ...) pass through.
		for _, k := range []string{"googleSearch", "google_search", "codeExecution", "code_execution", "urlContext", "url_context", "googleSearchRetrieval"} {
			if v, has := t[k]; has {
				builtins = append(builtins, map[string]any{geminiCamel(k): deepCopy(v)})
			}
		}
	}
	choice := body["tool_choice"]
	if s, _ := choice.(string); s == "none" && len(decls) > 0 && !geminiHasCalls(contents) {
		decls = nil // nothing may be called and nothing was: simplest to not declare the functions at all
	}
	var tools []any
	if len(decls) > 0 {
		tools = append(tools, map[string]any{"functionDeclarations": decls})
	}
	tools = append(tools, builtins...)
	if len(tools) > 0 {
		out["tools"] = tools
	}
	if len(decls) > 0 {
		switch c := choice.(type) {
		case string:
			switch c {
			case "auto":
				out["toolConfig"] = map[string]any{"functionCallingConfig": map[string]any{"mode": "AUTO"}}
			case "required":
				out["toolConfig"] = map[string]any{"functionCallingConfig": map[string]any{"mode": "ANY"}}
			case "none":
				out["toolConfig"] = map[string]any{"functionCallingConfig": map[string]any{"mode": "NONE"}}
			}
		case map[string]any:
			if name := str(asMap(c["function"])["name"]); name != "" {
				out["toolConfig"] = map[string]any{"functionCallingConfig": map[string]any{"mode": "ANY", "allowedFunctionNames": []any{name}}}
			}
		}
	}

	// ---- generationConfig ----
	gc := map[string]any{}
	if g := asMap(body["generationConfig"]); g != nil { // native passthrough; the mapped OpenAI fields below win
		for k, v := range g {
			gc[k] = deepCopy(v)
		}
	}
	if v, ok := toInt(body["max_completion_tokens"]); ok && v > 0 {
		gc["maxOutputTokens"] = v
	} else if v, ok := toInt(body["max_tokens"]); ok && v > 0 {
		gc["maxOutputTokens"] = v
	}
	for from, to := range map[string]string{"temperature": "temperature", "top_p": "topP", "presence_penalty": "presencePenalty", "frequency_penalty": "frequencyPenalty"} {
		if _, ok := toFloat(body[from]); ok {
			gc[to] = body[from]
		}
	}
	for from, to := range map[string]string{"top_k": "topK", "seed": "seed"} {
		if v, ok := toInt(body[from]); ok {
			gc[to] = v
		}
	}
	if v, ok := toInt(body["n"]); ok && v > 1 {
		gc["candidateCount"] = v
	}
	if lp, _ := body["logprobs"].(bool); lp {
		gc["responseLogprobs"] = true
		if v, ok := toInt(body["top_logprobs"]); ok && v > 0 {
			gc["logprobs"] = v
		}
	}
	switch s := body["stop"].(type) {
	case string:
		if s != "" {
			gc["stopSequences"] = []any{s}
		}
	case []any:
		var stops []any
		for _, e := range s {
			if t, _ := e.(string); t != "" && len(stops) < 5 { // Gemini accepts at most 5
				stops = append(stops, t)
			}
		}
		if len(stops) > 0 {
			gc["stopSequences"] = stops
		}
	}
	if rf := asMap(body["response_format"]); rf != nil {
		switch str(rf["type"]) {
		case "json_object":
			gc["responseMimeType"] = "application/json"
		case "json_schema":
			gc["responseMimeType"] = "application/json"
			if schema := geminiSchema(asMap(rf["json_schema"])["schema"]); schema != nil {
				gc["responseSchema"] = schema
			}
		}
	}
	if mods := asSlice(body["modalities"]); len(mods) > 0 {
		var rm []any
		for _, e := range mods {
			if s, _ := e.(string); s != "" {
				rm = append(rm, strings.ToUpper(s))
			}
		}
		if len(rm) > 0 {
			gc["responseModalities"] = rm
		}
	}
	if tc := geminiThinking(body, model, major); tc != nil {
		gc["thinkingConfig"] = tc
	}
	if len(gc) > 0 {
		out["generationConfig"] = gc
	}

	// ---- native passthrough ----
	for _, pair := range [][2]string{{"safetySettings", "safety_settings"}, {"cachedContent", "cached_content"}} {
		if v, ok := body[pair[0]]; ok && v != nil {
			out[pair[0]] = deepCopy(v)
		} else if v, ok := body[pair[1]]; ok && v != nil {
			out[pair[0]] = deepCopy(v)
		}
	}
	if opt.Vertex {
		if l := asMap(body["labels"]); len(l) > 0 {
			out["labels"] = deepCopy(l)
		}
	}
	return out, nil
}

func geminiCamel(k string) string {
	switch k {
	case "google_search":
		return "googleSearch"
	case "code_execution":
		return "codeExecution"
	case "url_context":
		return "urlContext"
	}
	return k
}

func geminiHasCalls(contents []any) bool {
	for _, c := range contents {
		for _, p := range asSlice(asMap(c)["parts"]) {
			pm := asMap(p)
			if pm["functionCall"] != nil || pm["functionResponse"] != nil {
				return true
			}
		}
	}
	return false
}

// geminiFillSignatures gives the first function call of every model turn a thought signature when it has none
// (Gemini 3 validates exactly that part); see geminiBypassSignature.
func geminiFillSignatures(contents []any) {
	for _, c := range contents {
		cm := asMap(c)
		if cm["role"] != "model" {
			continue
		}
		for _, p := range asSlice(cm["parts"]) {
			pm := asMap(p)
			if pm["functionCall"] == nil {
				continue
			}
			if str(pm["thoughtSignature"]) == "" {
				pm["thoughtSignature"] = geminiBypassSignature
			}
			break
		}
	}
}

// geminiExtraSignature reads a thought signature attached to a tool call the way Google's OpenAI-compatible
// endpoint (extra_content.google.thought_signature) and LiteLLM (provider_specific_fields.thought_signature) do.
func geminiExtraSignature(call map[string]any) string {
	if s := str(asMap(asMap(call["extra_content"])["google"])["thought_signature"]); s != "" {
		return s
	}
	if s := str(asMap(call["provider_specific_fields"])["thought_signature"]); s != "" {
		return s
	}
	return str(asMap(asMap(call["function"])["provider_specific_fields"])["thought_signature"])
}

// geminiArgs turns OpenAI tool-call arguments (a JSON string, or an object from lenient clients) into the args
// object Gemini expects. Anything that is not a JSON object is wrapped.
func geminiArgs(v any) map[string]any {
	switch a := v.(type) {
	case map[string]any:
		return deepCopy(a).(map[string]any)
	case string:
		if strings.TrimSpace(a) == "" {
			return map[string]any{}
		}
		if m, err := decodeObject([]byte(a)); err == nil {
			return m
		}
		return map[string]any{"value": a}
	}
	return map[string]any{}
}

// geminiPlainText flattens string or text-part content (system, assistant and tool messages).
func geminiPlainText(v any) string {
	switch c := v.(type) {
	case string:
		return c
	case []any:
		var b strings.Builder
		for _, rp := range c {
			p := asMap(rp)
			if t := str(p["type"]); t == "text" || t == "input_text" || t == "output_text" || (t == "" && p["text"] != nil) {
				if b.Len() > 0 {
					b.WriteString("\n")
				}
				b.WriteString(str(p["text"]))
			}
		}
		return b.String()
	}
	return ""
}

// geminiUserParts converts user content (string or OpenAI content parts) into Gemini parts.
func geminiUserParts(v any) ([]any, error) {
	switch c := v.(type) {
	case string:
		if c == "" {
			return nil, nil
		}
		return []any{map[string]any{"text": c}}, nil
	case []any:
		var parts []any
		for _, rp := range c {
			p := asMap(rp)
			if p == nil {
				continue
			}
			switch str(p["type"]) {
			case "text", "input_text":
				if t := str(p["text"]); t != "" {
					parts = append(parts, map[string]any{"text": t})
				}
			case "image_url":
				u := str(asMap(p["image_url"])["url"])
				if u == "" {
					u = str(p["image_url"])
				}
				part, err := geminiMediaPart(u, "image/jpeg", "")
				if err != nil {
					return nil, err
				}
				if part != nil {
					parts = append(parts, part)
				}
			case "input_audio":
				a := asMap(p["input_audio"])
				if data := str(a["data"]); data != "" {
					format := strings.ToLower(str(a["format"]))
					if format == "" {
						format = "wav"
					}
					if format == "mp3" {
						format = "mpeg"
					}
					parts = append(parts, map[string]any{"inlineData": map[string]any{"mimeType": "audio/" + format, "data": data}})
				}
			case "file":
				f := asMap(p["file"])
				u := str(f["file_data"])
				if u == "" {
					u = str(f["file_id"]) // a Files API / gs:// / https URI
				}
				part, err := geminiMediaPart(u, "application/pdf", str(f["format"]))
				if err != nil {
					return nil, err
				}
				if part != nil {
					parts = append(parts, part)
				}
			case "video_url":
				part, err := geminiMediaPart(str(asMap(p["video_url"])["url"]), "video/mp4", "")
				if err != nil {
					return nil, err
				}
				if part != nil {
					parts = append(parts, part)
				}
			}
		}
		return parts, nil
	}
	return nil, nil
}

// geminiMediaPart maps a media reference to inlineData (data: URL) or fileData (any other URI).
func geminiMediaPart(u, defaultMime, mimeOverride string) (map[string]any, error) {
	if u == "" {
		return nil, nil
	}
	if rest, ok := strings.CutPrefix(u, "data:"); ok {
		meta, data, found := strings.Cut(rest, ",")
		if !found || !strings.HasSuffix(meta, ";base64") {
			return nil, core.ErrBadRequest("仅支持 base64 编码的 data: URL")
		}
		mt := strings.TrimSuffix(meta, ";base64")
		if i := strings.IndexByte(mt, ';'); i >= 0 {
			mt = mt[:i]
		}
		if mimeOverride != "" {
			mt = mimeOverride
		}
		if mt == "" {
			mt = defaultMime
		}
		return map[string]any{"inlineData": map[string]any{"mimeType": mt, "data": data}}, nil
	}
	mt := mimeOverride
	if mt == "" {
		clean := u
		if i := strings.IndexAny(clean, "?#"); i >= 0 {
			clean = clean[:i]
		}
		if mt = mime.TypeByExtension(strings.ToLower(path.Ext(clean))); mt == "" {
			mt = defaultMime
		}
		if i := strings.IndexByte(mt, ';'); i >= 0 {
			mt = mt[:i]
		}
	}
	return map[string]any{"fileData": map[string]any{"mimeType": mt, "fileUri": u}}, nil
}

// geminiThinking maps reasoning_effort / thinking onto thinkingConfig (nil = leave the model default).
//
// Gemini 3 and later take a thinkingLevel and cannot switch thinking off; earlier thinking models take a token
// budget (0 = off where the model allows it, -1 = dynamic). A native thinkingConfig in the request wins.
func geminiThinking(body map[string]any, model string, major int) map[string]any {
	if tc := asMap(body["thinkingConfig"]); tc != nil {
		return deepCopy(tc).(map[string]any)
	}
	if tc := asMap(asMap(body["generationConfig"])["thinkingConfig"]); tc != nil {
		return deepCopy(tc).(map[string]any)
	}
	lower := strings.ToLower(model)
	if th := asMap(body["thinking"]); th != nil {
		switch str(th["type"]) {
		case "disabled":
			return geminiThinkingOff(lower, major)
		case "enabled":
			if b, ok := toInt(th["budget_tokens"]); ok && b > 0 {
				return map[string]any{"thinkingBudget": b, "includeThoughts": true}
			}
			return map[string]any{"includeThoughts": true}
		case "adaptive":
			if major >= 3 || major == 0 {
				return map[string]any{"includeThoughts": true}
			}
			return map[string]any{"thinkingBudget": int64(-1), "includeThoughts": true}
		}
		return nil
	}
	effort := strings.ToLower(str(body["reasoning_effort"]))
	if effort == "" {
		return nil
	}
	if effort == "none" || effort == "disable" || effort == "disabled" {
		return geminiThinkingOff(lower, major)
	}
	if major >= 3 {
		level := ""
		switch effort {
		case "minimal":
			level = "minimal"
			if !strings.Contains(lower, "flash") { // Pro models have no "minimal"
				level = "low"
			}
		case "low", "medium", "high":
			level = effort
		case "xhigh", "max":
			level = "high"
		}
		if level == "" {
			return nil
		}
		return map[string]any{"thinkingLevel": level, "includeThoughts": true}
	}
	budget, ok := reasoningBudgets[effort]
	if effort == "minimal" {
		budget, ok = 512, true
	}
	if !ok {
		return nil
	}
	return map[string]any{"thinkingBudget": budget, "includeThoughts": true}
}

func geminiThinkingOff(lowerModel string, major int) map[string]any {
	if major >= 3 {
		if strings.Contains(lowerModel, "flash") {
			return map[string]any{"thinkingLevel": "minimal"}
		}
		return map[string]any{"thinkingLevel": "low"}
	}
	if strings.Contains(lowerModel, "pro") {
		return map[string]any{"thinkingBudget": int64(128)} // 2.5 Pro cannot disable thinking; 128 is its minimum
	}
	return map[string]any{"thinkingBudget": int64(0)}
}

// ---- JSON Schema -> Gemini Schema ----

// geminiSchemaKeys is the Schema subset generateContent accepts for function parameters and responseSchema
// (https://ai.google.dev/api/caching#Schema); everything else ($schema, additionalProperties, default, strict,
// examples, ...) is dropped because the API answers unknown fields with 400.
var geminiSchemaKeys = map[string]bool{
	"type": true, "format": true, "title": true, "description": true, "nullable": true, "enum": true,
	"maxItems": true, "minItems": true, "properties": true, "required": true, "minProperties": true,
	"maxProperties": true, "minLength": true, "maxLength": true, "pattern": true, "anyOf": true,
	"propertyOrdering": true, "items": true, "minimum": true, "maximum": true,
}

const geminiSchemaMaxDepth = 32

// geminiSchema reduces a JSON Schema to Gemini's Schema: local $ref are inlined, ["T","null"] types and
// const are rewritten, unsupported keywords removed. Returns nil when v is not an object.
func geminiSchema(v any) map[string]any {
	root := asMap(v)
	if root == nil {
		return nil
	}
	return geminiSchemaNode(root, root, 0)
}

func geminiSchemaNode(n, root map[string]any, depth int) map[string]any {
	if n == nil || depth > geminiSchemaMaxDepth {
		return map[string]any{"type": "object"}
	}
	if ref := str(n["$ref"]); ref != "" {
		if target := geminiResolveRef(root, ref); target != nil {
			merged := geminiSchemaNode(target, root, depth+1)
			if d := str(n["description"]); d != "" {
				merged["description"] = d
			}
			return merged
		}
		return map[string]any{"type": "object"}
	}
	out := make(map[string]any, len(n))
	for k, val := range n {
		if !geminiSchemaKeys[k] {
			continue
		}
		switch k {
		case "properties":
			props := asMap(val)
			if props == nil {
				continue
			}
			np := make(map[string]any, len(props))
			for name, ps := range props {
				if pm := asMap(ps); pm != nil {
					np[name] = geminiSchemaNode(pm, root, depth+1)
				}
			}
			out[k] = np
		case "items":
			if im := asMap(val); im != nil {
				out[k] = geminiSchemaNode(im, root, depth+1)
			}
		case "anyOf":
			out[k] = geminiSchemaList(asSlice(val), root, depth)
		case "type":
			switch t := val.(type) {
			case string:
				out[k] = t
			case []any: // ["string", "null"] -> string + nullable
				for _, e := range t {
					if s, _ := e.(string); s == "null" {
						out["nullable"] = true
					} else if s != "" && out[k] == nil {
						out[k] = s
					}
				}
			}
		default:
			out[k] = deepCopy(val)
		}
	}
	if c, has := n["const"]; has && out["enum"] == nil {
		if s, ok := c.(string); ok {
			out["enum"] = []any{s}
		}
	}
	if alts := asSlice(n["oneOf"]); len(alts) > 0 && out["anyOf"] == nil {
		out["anyOf"] = geminiSchemaList(alts, root, depth)
	}
	// Gemini only knows string enums: a numeric/boolean enum is described instead of enforced.
	if en := asSlice(out["enum"]); len(en) > 0 {
		for _, e := range en {
			if _, ok := e.(string); !ok {
				delete(out, "enum")
				break
			}
		}
	}
	// "required" may only name declared properties.
	if req := asSlice(out["required"]); len(req) > 0 {
		props := asMap(out["properties"])
		kept := make([]any, 0, len(req))
		for _, r := range req {
			if s, _ := r.(string); s != "" && props[s] != nil {
				kept = append(kept, s)
			}
		}
		if len(kept) > 0 {
			out["required"] = kept
		} else {
			delete(out, "required")
		}
	}
	if out["type"] == nil && out["anyOf"] == nil {
		switch {
		case out["properties"] != nil:
			out["type"] = "object"
		case out["items"] != nil:
			out["type"] = "array"
		case out["enum"] != nil:
			out["type"] = "string"
		}
	}
	return out
}

func geminiSchemaList(list []any, root map[string]any, depth int) []any {
	out := make([]any, 0, len(list))
	for _, e := range list {
		if em := asMap(e); em != nil {
			out = append(out, geminiSchemaNode(em, root, depth+1))
		}
	}
	return out
}

// geminiResolveRef follows a local JSON pointer reference ("#/$defs/Name", "#/definitions/Name").
func geminiResolveRef(root map[string]any, ref string) map[string]any {
	p, ok := strings.CutPrefix(ref, "#/")
	if !ok {
		return nil
	}
	cur := root
	for _, seg := range strings.Split(p, "/") {
		seg = strings.NewReplacer("~1", "/", "~0", "~").Replace(seg)
		if cur = asMap(cur[seg]); cur == nil {
			return nil
		}
	}
	return cur
}

// ---- embeddings ----

// geminiEmbedInputs reads the OpenAI embeddings `input` (a string or an array of strings).
func geminiEmbedInputs(body map[string]any) ([]string, error) {
	switch in := body["input"].(type) {
	case string:
		return []string{in}, nil
	case []any:
		out := make([]string, 0, len(in))
		for _, e := range in {
			s, ok := e.(string)
			if !ok {
				return nil, core.ErrBadRequest("该模型的 input 仅支持字符串或字符串数组 (不支持 token 数组)")
			}
			out = append(out, s)
		}
		if len(out) == 0 {
			return nil, core.ErrBadRequest("input 不能为空")
		}
		return out, nil
	}
	return nil, core.ErrBadRequest("缺少必填参数 input")
}

// GeminiEmbedRequest converts an OpenAI embeddings request into a Gemini API batchEmbedContents body
// (https://ai.google.dev/api/embeddings): one EmbedContentRequest per input, each naming "models/<model>".
// `dimensions` maps to outputDimensionality; task_type / title are forwarded when the caller sets them.
func GeminiEmbedRequest(body map[string]any, model string) ([]byte, error) {
	inputs, err := geminiEmbedInputs(body)
	if err != nil {
		return nil, err
	}
	reqs := make([]any, len(inputs))
	for i, in := range inputs {
		r := map[string]any{"model": "models/" + strings.TrimPrefix(model, "models/"), "content": map[string]any{"parts": []any{map[string]any{"text": in}}}}
		if d, ok := toInt(body["dimensions"]); ok && d > 0 {
			r["outputDimensionality"] = d
		}
		if t := str(body["task_type"]); t != "" {
			r["taskType"] = t
		}
		if t := str(body["title"]); t != "" {
			r["title"] = t
		}
		reqs[i] = r
	}
	return toJSON(map[string]any{"requests": reqs}), nil
}

// VertexEmbedRequest converts an OpenAI embeddings request into a Vertex AI text-embeddings :predict body
// (https://cloud.google.com/vertex-ai/generative-ai/docs/model-reference/text-embeddings-api).
func VertexEmbedRequest(body map[string]any) ([]byte, error) {
	inputs, err := geminiEmbedInputs(body)
	if err != nil {
		return nil, err
	}
	instances := make([]any, len(inputs))
	for i, in := range inputs {
		inst := map[string]any{"content": in}
		if t := str(body["task_type"]); t != "" {
			inst["task_type"] = t
		}
		if t := str(body["title"]); t != "" {
			inst["title"] = t
		}
		instances[i] = inst
	}
	out := map[string]any{"instances": instances}
	if d, ok := toInt(body["dimensions"]); ok && d > 0 {
		out["parameters"] = map[string]any{"outputDimensionality": d}
	}
	return toJSON(out), nil
}

// geminiEmbedOut is the OpenAI embeddings response the embedding converters emit.
func geminiEmbedOut(model string, vectors [][]float64, promptTokens int64, asBase64 bool) []byte {
	data := make([]any, len(vectors))
	for i, v := range vectors {
		var emb any = v
		if v == nil {
			emb = []float64{}
		}
		if asBase64 {
			emb = float32Base64(v)
		}
		data[i] = map[string]any{"object": "embedding", "index": i, "embedding": emb}
	}
	out := map[string]any{"object": "list", "data": data, "model": model}
	if promptTokens > 0 {
		out["usage"] = map[string]any{"prompt_tokens": promptTokens, "total_tokens": promptTokens}
	}
	return toJSON(out)
}

// float32Base64 encodes a vector the way OpenAI's encoding_format "base64" does (little-endian float32).
func float32Base64(v []float64) string {
	buf := make([]byte, 4*len(v))
	for i, f := range v {
		bits := math.Float32bits(float32(f))
		buf[4*i], buf[4*i+1], buf[4*i+2], buf[4*i+3] = byte(bits), byte(bits>>8), byte(bits>>16), byte(bits>>24)
	}
	return base64.StdEncoding.EncodeToString(buf)
}

// GeminiEmbedResponse converts a batchEmbedContents (or embedContent) response into an OpenAI embeddings response.
func GeminiEmbedResponse(resp []byte, model string, asBase64 bool) ([]byte, error) {
	var in struct {
		Embeddings []struct {
			Values []float64 `json:"values"`
		} `json:"embeddings"`
		Embedding *struct {
			Values []float64 `json:"values"`
		} `json:"embedding"`
		Usage *struct {
			PromptTokenCount num `json:"promptTokenCount"`
		} `json:"usageMetadata"`
	}
	if err := json.Unmarshal(resp, &in); err != nil {
		return nil, badUpstream("上游返回了无法解析的向量响应", err)
	}
	var vecs [][]float64
	for _, e := range in.Embeddings {
		vecs = append(vecs, e.Values)
	}
	if in.Embedding != nil && len(vecs) == 0 {
		vecs = append(vecs, in.Embedding.Values)
	}
	if len(vecs) == 0 {
		return nil, badUpstream("上游向量响应中没有 embeddings", nil)
	}
	var tokens int64
	if in.Usage != nil {
		tokens = int64(in.Usage.PromptTokenCount)
	}
	return geminiEmbedOut(model, vecs, tokens, asBase64), nil
}

// VertexEmbedResponse converts a Vertex AI :predict text-embeddings response into an OpenAI embeddings response.
func VertexEmbedResponse(resp []byte, model string, asBase64 bool) ([]byte, error) {
	var in struct {
		Predictions []struct {
			Embeddings struct {
				Values     []float64 `json:"values"`
				Statistics struct {
					TokenCount num `json:"token_count"`
				} `json:"statistics"`
			} `json:"embeddings"`
		} `json:"predictions"`
	}
	if err := json.Unmarshal(resp, &in); err != nil {
		return nil, badUpstream("上游返回了无法解析的向量响应", err)
	}
	if len(in.Predictions) == 0 {
		return nil, badUpstream("上游向量响应中没有 predictions", nil)
	}
	vecs := make([][]float64, len(in.Predictions))
	var tokens int64
	for i, p := range in.Predictions {
		vecs[i] = p.Embeddings.Values
		tokens += int64(p.Embeddings.Statistics.TokenCount)
	}
	return geminiEmbedOut(model, vecs, tokens, asBase64), nil
}
