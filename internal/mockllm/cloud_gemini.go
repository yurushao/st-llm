package mockllm

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// This file holds the state shared by the cloud fakes (cloud_*.go) and the fake of the Gemini Developer API
// (generativelanguage.googleapis.com, v1beta): generateContent, streamGenerateContent (SSE with alt=sse, a JSON
// array otherwise), embedContent, batchEmbedContents and countTokens. The same request handling backs the Vertex AI
// publisher endpoints (cloud_vertex.go). Behaviour is selected by the API key exactly like the OpenAI fake
// (fail-500, fail-429, cut-stream, ...), answered in Google's error shape.
//
// Scripting (taken from the last user text): "call_tool" (with tools) → one functionCall; "use_tool:<name>" → calls
// that tool, then quotes the functionResponse; "loop_tool:<name>" → calls it every round; "two_tools" → two parallel
// functionCalls; "UNSAFE_OUTPUT" → finishReason SAFETY without content; "RECITE" → finishReason RECITATION.

// cloudState is the per-Server state of the cloud fakes. Server's own struct cannot grow from here, so the state is
// attached through a package-level map.
type cloudState struct {
	mu      sync.Mutex
	headers map[string]http.Header
	queries map[string]string
	paths   map[string]string
	seq     int

	// Vertex AI (cloud_vertex.go)
	rsaOnce  sync.Once
	rsaKey   *rsa.PrivateKey
	accounts map[string]*gcpAccount // client_email -> account
	tokens   map[string]*gcpToken
	minted   int
	tokenTTL int

	// Bedrock (cloud_bedrock.go)
	sigFailures int
	cacheSeen   map[string]bool
}

var cloudStates sync.Map // *Server -> *cloudState

func (s *Server) cloud() *cloudState {
	if v, ok := cloudStates.Load(s); ok {
		return v.(*cloudState)
	}
	v, _ := cloudStates.LoadOrStore(s, newCloudState())
	return v.(*cloudState)
}

func newCloudState() *cloudState {
	return &cloudState{headers: map[string]http.Header{}, queries: map[string]string{}, paths: map[string]string{},
		accounts: map[string]*gcpAccount{}, tokens: map[string]*gcpToken{}, tokenTTL: 3600, cacheSeen: map[string]bool{}}
}

// ResetCloud clears what the cloud fakes recorded (headers, queries, paths, minted tokens, counters). Service
// accounts handed out by ServiceAccountJSON stay valid.
func (s *Server) ResetCloud() {
	c := s.cloud()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.headers, c.queries, c.paths = map[string]http.Header{}, map[string]string{}, map[string]string{}
	c.tokens, c.minted, c.sigFailures, c.cacheSeen = map[string]*gcpToken{}, 0, 0, map[string]bool{}
}

// LastHeader returns the request headers of the last request on a recorded path key such as
// "/gemini/generateContent", "/vertex/rawPredict" or "/bedrock/converse-stream" (nil when none).
func (s *Server) LastHeader(pathKey string) http.Header {
	c := s.cloud()
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.headers[pathKey]
}

// LastQuery returns the raw query string of the last request on a recorded path key.
func (s *Server) LastQuery(pathKey string) string {
	c := s.cloud()
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.queries[pathKey]
}

// LastPath returns the escaped request path of the last request on a recorded path key (project, location and
// model id exactly as they were encoded on the wire).
func (s *Server) LastPath(pathKey string) string {
	c := s.cloud()
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.paths[pathKey]
}

func (c *cloudState) next() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seq++
	return c.seq
}

// cloudRecord counts the request under its behaviour key and remembers body, headers, query and path.
func (s *Server) cloudRecord(pathKey, key string, r *http.Request, body map[string]any) {
	s.mu.Lock()
	s.hits[key]++
	s.last[pathKey] = body
	s.mu.Unlock()
	c := s.cloud()
	c.mu.Lock()
	c.headers[pathKey] = r.Header.Clone()
	c.queries[pathKey] = r.URL.RawQuery
	c.paths[pathKey] = r.URL.EscapedPath()
	c.mu.Unlock()
	if s.minLatency > 0 {
		time.Sleep(s.minLatency)
	}
	if d, ok := strings.CutPrefix(key, "slow-"); ok {
		if dur, err := time.ParseDuration(d); err == nil {
			time.Sleep(dur)
		}
	}
}

// cloudFailKind maps a behaviour key onto the failure it selects: "500", "503", "429", "401", "context", "policy"
// or "" (same vocabulary as failFor).
func cloudFailKind(key string) string {
	if strings.HasPrefix(key, "sk-invalid") || strings.HasPrefix(key, "sk-not-a-real") {
		return "401"
	}
	if k, ok := strings.CutPrefix(key, "fail-"); ok {
		switch k {
		case "500", "503", "429", "401", "context", "policy":
			return k
		}
	}
	return ""
}

func flush(w http.ResponseWriter) {
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
}

// pick returns the first present key of m (camelCase and snake_case spellings of one field).
func pick(m map[string]any, names ...string) (any, bool) {
	for _, n := range names {
		if v, ok := m[n]; ok {
			return v, true
		}
	}
	return nil, false
}

func pickMap(m map[string]any, names ...string) map[string]any {
	v, _ := pick(m, names...)
	out, _ := v.(map[string]any)
	return out
}

func isInt(v any) (int, bool) {
	f, ok := v.(float64)
	if !ok || f != math.Trunc(f) || math.Abs(f) > 1e15 {
		return 0, false
	}
	return int(f), true
}

// ---------------------------------------------------------------------------------------------------------------
// Google error shape
// ---------------------------------------------------------------------------------------------------------------

func googleErr(w http.ResponseWriter, status int, name, msg string, details ...any) {
	e := map[string]any{"code": status, "message": msg, "status": name}
	if len(details) > 0 {
		e["details"] = details
	}
	writeJSON(w, status, map[string]any{"error": e})
}

func googleBadRequest(w http.ResponseWriter, msg string) {
	googleErr(w, 400, "INVALID_ARGUMENT", msg)
}

// googleFail writes the key-selected failure. "policy" is not an HTTP error for Gemini (it is a 200 with
// promptFeedback) and is handled by the caller. Returns true when it wrote a response.
func googleFail(w http.ResponseWriter, key string) bool {
	switch cloudFailKind(key) {
	case "500":
		googleErr(w, 500, "INTERNAL", "An internal error has occurred. Please retry or report in https://developers.generativeai.google/guide/troubleshooting")
	case "503":
		googleErr(w, 503, "UNAVAILABLE", "The model is overloaded. Please try again later.")
	case "429":
		w.Header().Set("Retry-After", "1")
		googleErr(w, 429, "RESOURCE_EXHAUSTED", "Resource has been exhausted (e.g. check quota). Please retry in 1s.",
			map[string]any{"@type": "type.googleapis.com/google.rpc.RetryInfo", "retryDelay": "1s"})
	case "401":
		googleErr(w, 400, "INVALID_ARGUMENT", "API key not valid. Please pass a valid API key.",
			map[string]any{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": "API_KEY_INVALID", "domain": "googleapis.com"})
	case "context":
		googleErr(w, 400, "INVALID_ARGUMENT", "The input token count (9000) exceeds the maximum number of tokens allowed (8192).")
	default:
		return false
	}
	return true
}

// ---------------------------------------------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------------------------------------------

// registerCloud wires the Gemini, Vertex AI and Bedrock fakes into the mock mux.
func (s *Server) registerCloud(mux *http.ServeMux) {
	for _, v := range []string{"v1beta", "v1"} {
		mux.HandleFunc("POST /"+v+"/models/{modelAction}", s.geminiRoute)
	}
	s.registerVertex(mux)
	s.registerBedrock(mux)
	s.registerGuardrailFakes(mux) // Bedrock ApplyGuardrail (guardrail_fakes.go)
}

// splitModelAction splits "gemini-2.5-flash:generateContent" on the LAST colon.
func splitModelAction(seg string) (model, action string) {
	i := strings.LastIndexByte(seg, ':')
	if i < 0 {
		return seg, ""
	}
	return seg[:i], seg[i+1:]
}

func readJSONBody(r *http.Request) (map[string]any, []byte, error) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, raw, err
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, raw, err
	}
	if body == nil {
		return nil, raw, fmt.Errorf("body is not a JSON object")
	}
	return body, raw, nil
}

func (s *Server) geminiRoute(w http.ResponseWriter, r *http.Request) {
	model, action := splitModelAction(r.PathValue("modelAction"))
	key := r.Header.Get("X-Goog-Api-Key")
	if key == "" {
		key = r.URL.Query().Get("key")
	}
	body, _, err := readJSONBody(r)
	switch action {
	case "generateContent", "streamGenerateContent", "embedContent", "batchEmbedContents", "countTokens":
	default:
		googleErr(w, 404, "NOT_FOUND", "Requested entity was not found.")
		return
	}
	s.cloudRecord("/gemini/"+action, key, r, body)
	if key == "" {
		googleErr(w, 403, "PERMISSION_DENIED", "Method doesn't allow unregistered callers (callers without established identity). Please use API Key or other form of API consumer identity to call this API.")
		return
	}
	if err != nil {
		googleBadRequest(w, "Invalid JSON payload received. "+err.Error())
		return
	}
	s.geminiServe(w, r, false, key, model, action, body)
}

// geminiServe handles one Gemini-format call after authentication (vertex selects the Vertex AI dialect).
func (s *Server) geminiServe(w http.ResponseWriter, r *http.Request, vertex bool, key, model, action string, body map[string]any) {
	if googleFail(w, key) {
		return
	}
	switch action {
	case "generateContent", "streamGenerateContent":
		if msg := geminiValidate(body, model, vertex); msg != "" {
			googleBadRequest(w, msg)
			return
		}
		s.geminiGenerate(w, r, key, model, action == "streamGenerateContent", body)
	case "embedContent":
		s.geminiEmbed(w, key, body)
	case "batchEmbedContents":
		s.geminiBatchEmbed(w, key, model, body)
	case "countTokens":
		s.geminiCountTokens(w, model, vertex, body)
	default:
		googleErr(w, 404, "NOT_FOUND", "Requested entity was not found.")
	}
}

// ---------------------------------------------------------------------------------------------------------------
// Request validation
// ---------------------------------------------------------------------------------------------------------------

func unknownName(name, at string) string {
	if at != "" {
		return fmt.Sprintf("Invalid JSON payload received. Unknown name %q at '%s': Cannot find field.", name, at)
	}
	return fmt.Sprintf("Invalid JSON payload received. Unknown name %q: Cannot find field.", name)
}

func checkKeys(m map[string]any, at string, allowed ...string) string {
	for k := range m {
		ok := false
		for _, a := range allowed {
			if a == k {
				ok = true
				break
			}
		}
		if !ok {
			return unknownName(k, at)
		}
	}
	return ""
}

var geminiMajorRe = regexp.MustCompile(`gemini-(\d+)`)

// geminiNeedsSignature reports whether the model validates thought signatures on function calls (Gemini 3 and later).
func geminiNeedsSignature(model string) bool {
	m := geminiMajorRe.FindStringSubmatch(model)
	if m == nil {
		return false
	}
	n, _ := strconv.Atoi(m[1])
	return n >= 3
}

const mockSigPrefix = "mock-sig-"

func (c *cloudState) newThoughtSignature() string {
	return base64.StdEncoding.EncodeToString([]byte(mockSigPrefix + strconv.Itoa(c.next())))
}

func validThoughtSignature(sig string) bool {
	if sig == "skip_thought_signature_validator" || sig == "context_engineering_is_the_way_to_go" {
		return true
	}
	// thoughtSignature is a protobuf bytes field (base64 on the wire): the bypass strings are also accepted encoded.
	raw, err := base64.StdEncoding.DecodeString(sig)
	if err != nil {
		return false
	}
	d := string(raw)
	return strings.HasPrefix(d, mockSigPrefix) || d == "skip_thought_signature_validator" || d == "context_engineering_is_the_way_to_go"
}

var (
	geminiFuncNameRe = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_.:-]{0,63}$`)
	// schemaUnknown are JSON Schema keywords the classic Gemini Schema message does not have.
	schemaUnknown = map[string]bool{"additionalProperties": true, "$schema": true, "$ref": true, "$defs": true, "strict": true, "default": true}
)

// schemaViolation walks a `parameters` schema and returns the first keyword the Gemini schema subset rejects.
// Keys of a "properties" object are property names, not keywords.
func schemaViolation(v any) string {
	switch t := v.(type) {
	case map[string]any:
		for k, e := range t {
			if schemaUnknown[k] {
				return k
			}
			if k == "properties" {
				if props, ok := e.(map[string]any); ok {
					for _, pv := range props {
						if bad := schemaViolation(pv); bad != "" {
							return bad
						}
					}
					continue
				}
			}
			if bad := schemaViolation(e); bad != "" {
				return bad
			}
		}
	case []any:
		for _, e := range t {
			if bad := schemaViolation(e); bad != "" {
				return bad
			}
		}
	}
	return ""
}

type geminiCall struct{ name, id string }

// geminiValidate returns "" when the GenerateContentRequest is acceptable, else the INVALID_ARGUMENT message.
func geminiValidate(body map[string]any, model string, vertex bool) string {
	if msg := checkKeys(body, "", "contents", "systemInstruction", "system_instruction", "tools", "toolConfig", "tool_config",
		"safetySettings", "safety_settings", "generationConfig", "generation_config", "cachedContent", "cached_content", "labels", "model"); msg != "" {
		return msg
	}
	contents, ok := body["contents"].([]any)
	if !ok || len(contents) == 0 {
		return "GenerateContentRequest.contents: contents is not specified"
	}
	needSig := geminiNeedsSignature(model)
	allowIDs := !vertex || strings.Contains(model, "-withid")
	var prevCalls []geminiCall // function calls of the previous content when it was a model turn
	for i, rc := range contents {
		c, ok := rc.(map[string]any)
		if !ok {
			return fmt.Sprintf("Invalid value at 'contents[%d]' (type.googleapis.com/google.ai.generativelanguage.v1beta.Content)", i)
		}
		if msg := checkKeys(c, fmt.Sprintf("contents[%d]", i), "role", "parts"); msg != "" {
			return msg
		}
		role, hasRole := c["role"].(string)
		if _, present := c["role"]; present && !hasRole {
			return fmt.Sprintf("Invalid value at 'contents[%d].role' (TYPE_STRING)", i)
		}
		switch {
		case !hasRole || role == "":
			if vertex || len(contents) != 1 {
				return "Please use a valid role: user, model."
			}
			role = "user"
		case role != "user" && role != "model":
			return "Please use a valid role: user, model."
		}
		if i == 0 && role != "user" {
			return "Please ensure that the first content is a user turn (multiturn requests must start with the user role)."
		}
		parts, ok := c["parts"].([]any)
		if !ok || len(parts) == 0 {
			return fmt.Sprintf("GenerateContentRequest.contents[%d].parts: contents.parts must not be empty", i)
		}
		var calls []geminiCall
		firstCall := true
		for j, rp := range parts {
			p, ok := rp.(map[string]any)
			at := fmt.Sprintf("contents[%d].parts[%d]", i, j)
			if !ok {
				return "Invalid value at '" + at + "' (type.googleapis.com/google.ai.generativelanguage.v1beta.Part)"
			}
			if msg := checkKeys(p, at, "text", "inlineData", "inline_data", "fileData", "file_data", "functionCall", "function_call",
				"functionResponse", "function_response", "thought", "thoughtSignature", "thought_signature"); msg != "" {
				return msg
			}
			n := 0
			for _, pair := range [][2]string{{"text", "text"}, {"inlineData", "inline_data"}, {"fileData", "file_data"},
				{"functionCall", "function_call"}, {"functionResponse", "function_response"}} {
				if _, ok := pick(p, pair[0], pair[1]); ok {
					n++
				}
			}
			if n != 1 {
				return "Invalid value at '" + at + "': a Part must have exactly one of text, inlineData, fileData, functionCall, functionResponse (oneof field 'data')"
			}
			if v, ok := p["thought"]; ok {
				if _, isBool := v.(bool); !isBool {
					return "Invalid value at '" + at + ".thought' (TYPE_BOOL)"
				}
			}
			sig, hasSig := "", false
			if v, ok := pick(p, "thoughtSignature", "thought_signature"); ok {
				if sig, hasSig = v.(string); !hasSig {
					return "Invalid value at '" + at + ".thought_signature' (TYPE_BYTES)"
				}
			}
			if hasSig && needSig && !validThoughtSignature(sig) {
				return "Thought signature is not valid"
			}
			if v, ok := p["text"]; ok {
				if _, isStr := v.(string); !isStr {
					return "Invalid value at '" + at + ".text' (TYPE_STRING)"
				}
			}
			if v, ok := pick(p, "inlineData", "inline_data"); ok {
				d, _ := v.(map[string]any)
				mt, _ := pick(d, "mimeType", "mime_type")
				data, _ := d["data"].(string)
				if s, _ := mt.(string); d == nil || s == "" {
					return "Invalid value at '" + at + ".inline_data': mime_type is required"
				}
				if _, err := base64.StdEncoding.DecodeString(data); err != nil || data == "" {
					return "Invalid value at '" + at + ".inline_data.data' (TYPE_BYTES), Base64 decoding failed"
				}
				if msg := checkKeys(d, at+".inline_data", "mimeType", "mime_type", "data", "displayName", "display_name"); msg != "" {
					return msg
				}
			}
			if v, ok := pick(p, "fileData", "file_data"); ok {
				d, _ := v.(map[string]any)
				uri, _ := pick(d, "fileUri", "file_uri")
				if s, _ := uri.(string); d == nil || s == "" {
					return "Invalid value at '" + at + ".file_data': file_uri is required"
				}
				if msg := checkKeys(d, at+".file_data", "mimeType", "mime_type", "fileUri", "file_uri", "displayName", "display_name"); msg != "" {
					return msg
				}
			}
			if v, ok := pick(p, "functionCall", "function_call"); ok {
				fc, _ := v.(map[string]any)
				if fc == nil {
					return "Invalid value at '" + at + ".function_call'"
				}
				if msg := checkKeys(fc, at+".function_call", "name", "args", "id"); msg != "" {
					return msg
				}
				name, _ := fc["name"].(string)
				if name == "" {
					return "Invalid value at '" + at + ".function_call': name is required"
				}
				if a, present := fc["args"]; present && a != nil {
					if _, isObj := a.(map[string]any); !isObj {
						return "Invalid value at '" + at + ".function_call.args' (type.googleapis.com/google.protobuf.Struct)"
					}
				}
				id, hasID := fc["id"].(string)
				if _, present := fc["id"]; present && (!hasID || !allowIDs) {
					return unknownName("id", at+".function_call")
				}
				if role != "model" {
					return "Invalid value at '" + at + "': function_call parts belong to a model turn"
				}
				if needSig && firstCall && !hasSig {
					return "Function call is missing a thought_signature in functionCall parts. This is required for tools to work correctly, and missing thought_signature may lead to degraded model performance. Additional data, function call `default_api:" + name + "` , position " + strconv.Itoa(j+1) + ". Please refer to https://ai.google.dev/gemini-api/docs/thought-signatures for more details."
				}
				firstCall = false
				calls = append(calls, geminiCall{name, id})
			}
			if v, ok := pick(p, "functionResponse", "function_response"); ok {
				fr, _ := v.(map[string]any)
				if fr == nil {
					return "Invalid value at '" + at + ".function_response'"
				}
				if msg := checkKeys(fr, at+".function_response", "name", "response", "id", "parts", "willContinue", "scheduling"); msg != "" {
					return msg
				}
				name, _ := fr["name"].(string)
				if name == "" {
					return "Invalid value at '" + at + ".function_response': name is required"
				}
				if _, isObj := fr["response"].(map[string]any); !isObj {
					return "Invalid value at '" + at + ".function_response.response' (type.googleapis.com/google.protobuf.Struct)"
				}
				id, hasID := fr["id"].(string)
				if _, present := fr["id"]; present && (!hasID || !allowIDs) {
					return unknownName("id", at+".function_response")
				}
				matched := false
				for k, pc := range prevCalls {
					if pc.name == name && pc.id == id {
						prevCalls = append(prevCalls[:k:k], prevCalls[k+1:]...)
						matched = true
						break
					}
				}
				if role != "user" || !matched {
					return "Please ensure that function response turn comes immediately after a function call turn."
				}
			}
		}
		prevCalls = nil
		if role == "model" {
			prevCalls = calls
		}
	}

	if v, ok := pick(body, "systemInstruction", "system_instruction"); ok {
		si, _ := v.(map[string]any)
		if si == nil {
			return "Invalid value at 'system_instruction' (type.googleapis.com/google.ai.generativelanguage.v1beta.Content)"
		}
		if msg := checkKeys(si, "system_instruction", "role", "parts"); msg != "" {
			return msg
		}
		parts, _ := si["parts"].([]any)
		if len(parts) == 0 {
			return "GenerateContentRequest.system_instruction.parts: must not be empty"
		}
		for j, rp := range parts {
			p, _ := rp.(map[string]any)
			if _, isStr := p["text"].(string); !isStr || len(p) != 1 {
				return fmt.Sprintf("Invalid value at 'system_instruction.parts[%d]': only text parts are supported", j)
			}
		}
	}

	if v, ok := pick(body, "generationConfig", "generation_config"); ok {
		gc, _ := v.(map[string]any)
		if gc == nil {
			return "Invalid value at 'generation_config'"
		}
		if msg := checkKeys(gc, "generation_config", "stopSequences", "responseMimeType", "responseSchema", "responseJsonSchema",
			"candidateCount", "maxOutputTokens", "temperature", "topP", "topK", "seed", "presencePenalty", "frequencyPenalty",
			"responseLogprobs", "logprobs", "thinkingConfig", "responseModalities", "mediaResolution"); msg != "" {
			return msg
		}
		if mv, present := gc["maxOutputTokens"]; present {
			if n, isN := isInt(mv); !isN || n <= 0 {
				return "Invalid value at 'generation_config.max_output_tokens' (TYPE_INT32): max_output_tokens must be positive"
			}
		}
		for _, f := range []string{"temperature", "topP", "presencePenalty", "frequencyPenalty"} {
			if fv, present := gc[f]; present {
				if _, isNum := fv.(float64); !isNum {
					return "Invalid value at 'generation_config." + f + "' (TYPE_FLOAT)"
				}
			}
		}
		for _, f := range []string{"topK", "seed", "candidateCount", "logprobs"} {
			if fv, present := gc[f]; present {
				if _, isN := isInt(fv); !isN {
					return "Invalid value at 'generation_config." + f + "' (TYPE_INT32)"
				}
			}
		}
		if sv, present := gc["stopSequences"]; present {
			arr, isArr := sv.([]any)
			if !isArr || len(arr) > 5 {
				return "Invalid value at 'generation_config.stop_sequences': at most 5 strings"
			}
			for _, e := range arr {
				if _, isStr := e.(string); !isStr {
					return "Invalid value at 'generation_config.stop_sequences' (TYPE_STRING)"
				}
			}
		}
		if mv, present := gc["responseMimeType"]; present {
			if _, isStr := mv.(string); !isStr {
				return "Invalid value at 'generation_config.response_mime_type' (TYPE_STRING)"
			}
		}
		if tv, present := gc["thinkingConfig"]; present {
			tc, _ := tv.(map[string]any)
			if tc == nil {
				return "Invalid value at 'generation_config.thinking_config'"
			}
			if msg := checkKeys(tc, "generation_config.thinking_config", "includeThoughts", "thinkingBudget", "thinkingLevel"); msg != "" {
				return msg
			}
			if iv, present := tc["includeThoughts"]; present {
				if _, isBool := iv.(bool); !isBool {
					return "Invalid value at 'generation_config.thinking_config.include_thoughts' (TYPE_BOOL)"
				}
			}
			_, hasBudget := tc["thinkingBudget"]
			if hasBudget {
				if _, isN := isInt(tc["thinkingBudget"]); !isN {
					return "Invalid value at 'generation_config.thinking_config.thinking_budget' (TYPE_INT32)"
				}
			}
			if lv, present := tc["thinkingLevel"]; present {
				level, _ := lv.(string)
				switch strings.ToUpper(level) {
				case "MINIMAL", "LOW", "MEDIUM", "HIGH":
				default:
					return "Invalid value at 'generation_config.thinking_config.thinking_level' (type.googleapis.com/google.ai.generativelanguage.v1beta.ThinkingConfig.ThinkingLevel), \"" + level + "\""
				}
				if hasBudget {
					return "You can only set only one of thinking budget and thinking level."
				}
			}
		}
	}

	if tv, present := body["tools"]; present {
		tools, isArr := tv.([]any)
		if !isArr {
			return "Invalid value at 'tools'"
		}
		for i, rt := range tools {
			t, _ := rt.(map[string]any)
			at := fmt.Sprintf("tools[%d]", i)
			if t == nil {
				return "Invalid value at '" + at + "' (type.googleapis.com/google.ai.generativelanguage.v1beta.Tool)"
			}
			if msg := checkKeys(t, at, "functionDeclarations", "function_declarations", "googleSearch", "google_search", "codeExecution",
				"code_execution", "urlContext", "url_context", "googleSearchRetrieval", "google_search_retrieval"); msg != "" {
				return msg
			}
			dv, present := pick(t, "functionDeclarations", "function_declarations")
			if !present {
				continue
			}
			decls, isArr := dv.([]any)
			if !isArr {
				return "Invalid value at '" + at + ".function_declarations'"
			}
			for j, rd := range decls {
				d, _ := rd.(map[string]any)
				dat := fmt.Sprintf("%s.function_declarations[%d]", at, j)
				if d == nil {
					return "Invalid value at '" + dat + "'"
				}
				if msg := checkKeys(d, dat, "name", "description", "parameters", "parametersJsonSchema", "response", "responseJsonSchema", "behavior"); msg != "" {
					return msg
				}
				name, _ := d["name"].(string)
				if !geminiFuncNameRe.MatchString(name) {
					return fmt.Sprintf("Invalid function name %q at '%s.name'. Must start with a letter or an underscore. Must be alphameric (a-z, A-Z, 0-9), underscores (_), dots (.), colons (:) or dashes (-), with a maximum length of 64.", name, dat)
				}
				_, hasP := d["parameters"]
				_, hasPJ := d["parametersJsonSchema"]
				if hasP && hasPJ {
					return "Invalid value at '" + dat + "': parameters and parameters_json_schema are mutually exclusive"
				}
				if hasP {
					if _, isObj := d["parameters"].(map[string]any); !isObj {
						return "Invalid value at '" + dat + ".parameters' (type.googleapis.com/google.ai.generativelanguage.v1beta.Schema)"
					}
					if bad := schemaViolation(d["parameters"]); bad != "" {
						return unknownName(bad, dat+".parameters")
					}
				}
			}
		}
	}

	if v, ok := pick(body, "toolConfig", "tool_config"); ok {
		tc, _ := v.(map[string]any)
		if tc == nil {
			return "Invalid value at 'tool_config'"
		}
		if msg := checkKeys(tc, "tool_config", "functionCallingConfig", "function_calling_config", "retrievalConfig"); msg != "" {
			return msg
		}
		if fv, present := pick(tc, "functionCallingConfig", "function_calling_config"); present {
			fc, _ := fv.(map[string]any)
			if fc == nil {
				return "Invalid value at 'tool_config.function_calling_config'"
			}
			if msg := checkKeys(fc, "tool_config.function_calling_config", "mode", "allowedFunctionNames", "allowed_function_names"); msg != "" {
				return msg
			}
			mode := "AUTO"
			if mv, present := fc["mode"]; present {
				ms, _ := mv.(string)
				mode = strings.ToUpper(ms)
				switch mode {
				case "AUTO", "ANY", "NONE", "VALIDATED":
				default:
					return "Invalid value at 'tool_config.function_calling_config.mode' (type.googleapis.com/google.ai.generativelanguage.v1beta.FunctionCallingConfig.Mode), \"" + ms + "\""
				}
			}
			if av, present := pick(fc, "allowedFunctionNames", "allowed_function_names"); present {
				if _, isArr := av.([]any); !isArr {
					return "Invalid value at 'tool_config.function_calling_config.allowed_function_names'"
				}
				if mode != "ANY" && mode != "VALIDATED" {
					return "Allowed function names can only be set when function calling mode is ANY or VALIDATED."
				}
			}
		}
	}
	if v, ok := pick(body, "safetySettings", "safety_settings"); ok {
		if _, isArr := v.([]any); !isArr {
			return "Invalid value at 'safety_settings'"
		}
	}
	if v, ok := pick(body, "cachedContent", "cached_content"); ok {
		if _, isStr := v.(string); !isStr {
			return "Invalid value at 'cached_content' (TYPE_STRING)"
		}
	}
	return ""
}

// ---------------------------------------------------------------------------------------------------------------
// generateContent / streamGenerateContent
// ---------------------------------------------------------------------------------------------------------------

func partsOf(content any) []map[string]any {
	c, _ := content.(map[string]any)
	raw, _ := c["parts"].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, rp := range raw {
		if p, ok := rp.(map[string]any); ok {
			out = append(out, p)
		}
	}
	return out
}

// geminiLastUserText returns the text of the last user content that has text parts.
func geminiLastUserText(contents []any) string {
	for i := len(contents) - 1; i >= 0; i-- {
		c, _ := contents[i].(map[string]any)
		if r, _ := c["role"].(string); r == "model" {
			continue
		}
		var sb strings.Builder
		for _, p := range partsOf(c) {
			if t, ok := p["text"].(string); ok {
				sb.WriteString(t)
			}
		}
		if sb.Len() > 0 {
			return sb.String()
		}
	}
	return ""
}

// geminiToolResult returns the text of the functionResponse in the last content, if there is one.
func geminiToolResult(contents []any) (string, bool) {
	if len(contents) == 0 {
		return "", false
	}
	for _, p := range partsOf(contents[len(contents)-1]) {
		v, ok := pick(p, "functionResponse", "function_response")
		if !ok {
			continue
		}
		fr, _ := v.(map[string]any)
		resp, _ := fr["response"].(map[string]any)
		for _, f := range []string{"content", "output", "result"} {
			if s, ok := resp[f].(string); ok {
				return s, true
			}
		}
		b, _ := json.Marshal(resp)
		return string(b), true
	}
	return "", false
}

func geminiDeclaredFunctions(body map[string]any) []string {
	var names []string
	tools, _ := body["tools"].([]any)
	for _, rt := range tools {
		t, _ := rt.(map[string]any)
		dv, _ := pick(t, "functionDeclarations", "function_declarations")
		decls, _ := dv.([]any)
		for _, rd := range decls {
			d, _ := rd.(map[string]any)
			if n, _ := d["name"].(string); n != "" {
				names = append(names, n)
			}
		}
	}
	return names
}

var mockSafetyRatings = []any{
	map[string]any{"category": "HARM_CATEGORY_DANGEROUS_CONTENT", "probability": "HIGH", "blocked": true},
	map[string]any{"category": "HARM_CATEGORY_HARASSMENT", "probability": "NEGLIGIBLE"},
}

// truncateToTokens cuts text so that countTokens(text) <= n.
func truncateToTokens(text string, n int) string {
	r := []rune(text)
	keep := max((n-1)*2+1, 0)
	if n <= 0 {
		keep = 0
	}
	if keep < len(r) {
		r = r[:keep]
	}
	return string(r)
}

type scriptedCall struct {
	name string
	args map[string]any
}

// scriptReply decides what the fake model answers: text or tool calls (shared by the Gemini and Converse fakes).
func scriptReply(user string, declared []string, toolResult string, hasResult bool) (reply string, calls []scriptedCall) {
	reply = "echo: " + user
	hasTools := len(declared) > 0
	if !hasTools {
		return reply, nil
	}
	weather := "get_weather"
	found := false
	for _, n := range declared {
		if n == weather {
			found = true
		}
	}
	if !found {
		weather = declared[0]
	}
	if _, rest, ok := strings.Cut(user, "loop_tool:"); ok {
		return "", []scriptedCall{{strings.Fields(rest + " ")[0], map[string]any{"text": "again"}}}
	}
	if hasResult {
		return "tool said: " + toolResult, nil
	}
	if _, rest, ok := strings.Cut(user, "use_tool:"); ok {
		return "", []scriptedCall{{strings.Fields(rest + " ")[0], map[string]any{"text": "from-model"}}}
	}
	if strings.Contains(user, "two_tools") {
		return "", []scriptedCall{{weather, map[string]any{"city": "北京"}}, {weather, map[string]any{"city": "上海"}}}
	}
	if strings.Contains(user, "call_tool") {
		return "", []scriptedCall{{weather, map[string]any{"city": "北京"}}}
	}
	return reply, nil
}

func (s *Server) geminiGenerate(w http.ResponseWriter, r *http.Request, key, model string, stream bool, body map[string]any) {
	c := s.cloud()
	contents, _ := body["contents"].([]any)
	user := geminiLastUserText(contents)
	promptTok := countTokens(fmt.Sprint(contents))
	gc := pickMap(body, "generationConfig", "generation_config")
	tc, _ := gc["thinkingConfig"].(map[string]any)
	includeThoughts, _ := tc["includeThoughts"].(bool)
	budget, _ := isInt(tc["thinkingBudget"])
	_, hasLevel := tc["thinkingLevel"]
	needSig := geminiNeedsSignature(model)
	respID := "mock-resp-" + strconv.Itoa(c.next())

	usage := func(candTok, thoughtTok int, final bool) map[string]any {
		u := map[string]any{"promptTokenCount": promptTok, "totalTokenCount": promptTok}
		if final {
			u["candidatesTokenCount"] = candTok
			u["totalTokenCount"] = promptTok + candTok + thoughtTok
			if thoughtTok > 0 {
				u["thoughtsTokenCount"] = thoughtTok
			}
		}
		if _, ok := pick(body, "cachedContent", "cached_content"); ok {
			u["cachedContentTokenCount"] = promptTok / 2
		}
		return u
	}
	envelope := func(m map[string]any, u map[string]any) map[string]any {
		m["modelVersion"], m["responseId"] = model, respID
		if u != nil && key != "no-usage" {
			m["usageMetadata"] = u
		}
		return m
	}

	// Prompt blocked by safety: HTTP 200, no candidates.
	if cloudFailKind(key) == "policy" {
		out := map[string]any{"promptFeedback": map[string]any{"blockReason": "SAFETY", "safetyRatings": mockSafetyRatings},
			"usageMetadata": map[string]any{"promptTokenCount": promptTok, "totalTokenCount": promptTok}, "modelVersion": model, "responseId": respID}
		if stream {
			s.geminiStream(w, r, key, []map[string]any{out})
		} else {
			writeJSON(w, 200, out)
		}
		return
	}

	toolResult, hasResult := geminiToolResult(contents)
	reply, calls := scriptReply(user, geminiDeclaredFunctions(body), toolResult, hasResult)
	if mt, _ := gc["responseMimeType"].(string); mt == "application/json" && len(calls) == 0 {
		b, _ := json.Marshal(map[string]any{"echo": user})
		reply = string(b)
	}

	finish := "STOP"
	var parts []map[string]any // one entry per stream chunk
	thoughtTok := 0
	if includeThoughts {
		thought := "mock thinking about: " + user
		thoughtTok = countTokens(thought)
		parts = append(parts, map[string]any{"text": thought, "thought": true})
	} else if budget > 0 || hasLevel {
		thoughtTok = 7
	}
	candTok := 0
	noContent := false
	switch {
	case len(calls) > 0:
		for i, call := range calls {
			fc := map[string]any{"name": call.name, "args": call.args}
			if strings.Contains(model, "-withid") {
				fc["id"] = "fc_mock" + strconv.Itoa(i+1)
			}
			p := map[string]any{"functionCall": fc}
			if needSig && i == 0 {
				p["thoughtSignature"] = c.newThoughtSignature()
			}
			b, _ := json.Marshal(call.args)
			candTok += countTokens(string(b))
			parts = append(parts, p)
		}
	case strings.Contains(user, "UNSAFE_OUTPUT"):
		finish, noContent = "SAFETY", true
		parts = nil
	default:
		if strings.Contains(user, "RECITE") {
			finish = "RECITATION"
			rr := []rune(reply)
			reply = string(rr[:len(rr)/2])
		}
		candTok = countTokens(reply)
		if mx, ok := isInt(gc["maxOutputTokens"]); ok && mx < candTok {
			reply = truncateToTokens(reply, mx)
			candTok, finish = mx, "MAX_TOKENS"
		}
		if stream {
			for _, piece := range splitPieces(reply, 4) {
				parts = append(parts, map[string]any{"text": piece})
			}
			if needSig {
				parts = append(parts, map[string]any{"text": "", "thoughtSignature": c.newThoughtSignature()})
			}
		} else {
			p := map[string]any{"text": reply}
			if needSig {
				p["thoughtSignature"] = c.newThoughtSignature()
			}
			parts = append(parts, p)
		}
	}

	candidate := func(ps []any, final bool) map[string]any {
		cand := map[string]any{"index": 0}
		if len(ps) > 0 {
			cand["content"] = map[string]any{"role": "model", "parts": ps}
		}
		if final {
			cand["finishReason"] = finish
			if noContent {
				cand["safetyRatings"] = mockSafetyRatings
			}
		}
		return cand
	}

	if !stream {
		all := make([]any, len(parts))
		for i, p := range parts {
			all[i] = p
		}
		writeJSON(w, 200, envelope(map[string]any{"candidates": []any{candidate(all, true)}}, usage(candTok, thoughtTok, true)))
		return
	}
	var chunks []map[string]any
	for i, p := range parts {
		final := i == len(parts)-1
		chunks = append(chunks, envelope(map[string]any{"candidates": []any{candidate([]any{p}, final)}}, usage(candTok, thoughtTok, final)))
	}
	if len(chunks) == 0 {
		chunks = append(chunks, envelope(map[string]any{"candidates": []any{candidate(nil, true)}}, usage(candTok, thoughtTok, true)))
	}
	s.geminiStream(w, r, key, chunks)
}

// geminiStream writes the chunks as SSE (alt=sse; CRLF line endings, no terminator event) or as one JSON array
// written incrementally.
func (s *Server) geminiStream(w http.ResponseWriter, r *http.Request, key string, chunks []map[string]any) {
	sseMode := r.URL.Query().Get("alt") == "sse"
	if sseMode {
		w.Header().Set("Content-Type", "text/event-stream")
	} else {
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	}
	w.WriteHeader(200)
	delay := chunkDelay(key)
	for i, ch := range chunks {
		if key == "cut-stream" && i == 2 {
			panic(http.ErrAbortHandler)
		}
		if i > 0 {
			time.Sleep(delay)
		}
		b, _ := json.Marshal(ch)
		if sseMode {
			fmt.Fprintf(w, "data: %s\r\n\r\n", b)
		} else {
			if i == 0 {
				fmt.Fprint(w, "[")
			} else {
				fmt.Fprint(w, ",\n")
			}
			fmt.Fprintf(w, "%s\n", b)
		}
		flush(w)
	}
	if !sseMode {
		fmt.Fprint(w, "]")
		flush(w)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// embeddings and countTokens
// ---------------------------------------------------------------------------------------------------------------

func contentText(v any) (string, bool) {
	c, ok := v.(map[string]any)
	if !ok {
		return "", false
	}
	parts := partsOf(c)
	if len(parts) == 0 {
		return "", false
	}
	var sb strings.Builder
	for _, p := range parts {
		t, ok := p["text"].(string)
		if !ok {
			return "", false
		}
		sb.WriteString(t)
	}
	return sb.String(), true
}

// embedParams validates one EmbedContentRequest and returns its text and requested dimensionality (0 = default).
func embedParams(req map[string]any, at string) (text string, dim int, msg string) {
	if m := checkKeys(req, at, "model", "content", "taskType", "task_type", "title", "outputDimensionality", "output_dimensionality", "embedContentConfig"); m != "" {
		return "", 0, m
	}
	text, ok := contentText(req["content"])
	if !ok {
		return "", 0, "Invalid value at '" + strings.TrimPrefix(at+".content", ".") + "': content with text parts is required"
	}
	cfg, _ := req["embedContentConfig"].(map[string]any)
	if cfg != nil {
		if m := checkKeys(cfg, at+".embedContentConfig", "taskType", "title", "outputDimensionality", "autoTruncate"); m != "" {
			return "", 0, m
		}
	}
	for _, m := range []map[string]any{req, cfg} {
		if v, ok := pick(m, "outputDimensionality", "output_dimensionality"); ok {
			n, isN := isInt(v)
			if !isN || n <= 0 {
				return "", 0, "Invalid value at 'output_dimensionality' (TYPE_INT32)"
			}
			dim = n
		}
		if v, ok := pick(m, "taskType", "task_type"); ok {
			if _, isStr := v.(string); !isStr {
				return "", 0, "Invalid value at 'task_type'"
			}
		}
	}
	return text, dim, ""
}

func embedVector(key, text string, dim int) []float64 {
	if key == "embed-empty" {
		return []float64{}
	}
	vec := Embed(text)
	if dim > 0 && dim < len(vec) {
		vec = vec[:dim]
	}
	return vec
}

func (s *Server) geminiEmbed(w http.ResponseWriter, key string, body map[string]any) {
	text, dim, msg := embedParams(body, "")
	if msg != "" {
		googleBadRequest(w, msg)
		return
	}
	writeJSON(w, 200, map[string]any{"embedding": map[string]any{"values": embedVector(key, text, dim)},
		"usageMetadata": map[string]any{"promptTokenCount": countTokens(text)}})
}

func (s *Server) geminiBatchEmbed(w http.ResponseWriter, key, model string, body map[string]any) {
	if msg := checkKeys(body, "", "requests"); msg != "" {
		googleBadRequest(w, msg)
		return
	}
	reqs, ok := body["requests"].([]any)
	if !ok || len(reqs) == 0 {
		googleBadRequest(w, "BatchEmbedContentsRequest.requests: at least one request is required")
		return
	}
	out := make([]any, 0, len(reqs))
	tokens := 0
	for i, rr := range reqs {
		req, _ := rr.(map[string]any)
		at := fmt.Sprintf("requests[%d]", i)
		if req == nil {
			googleBadRequest(w, "Invalid value at '"+at+"'")
			return
		}
		if m, _ := req["model"].(string); m != "models/"+model {
			googleBadRequest(w, fmt.Sprintf("Requested model %q at '%s.model' does not match the model in the URL (models/%s). The model field is required.", m, at, model))
			return
		}
		text, dim, msg := embedParams(req, at)
		if msg != "" {
			googleBadRequest(w, msg)
			return
		}
		tokens += countTokens(text)
		if key == "embed-short" && i == len(reqs)-1 {
			break
		}
		out = append(out, map[string]any{"values": embedVector(key, text, dim)})
	}
	writeJSON(w, 200, map[string]any{"embeddings": out, "usageMetadata": map[string]any{"promptTokenCount": tokens}})
}

func (s *Server) geminiCountTokens(w http.ResponseWriter, model string, vertex bool, body map[string]any) {
	allowed := []string{"contents", "generateContentRequest", "generate_content_request", "model"}
	if vertex {
		allowed = append(allowed, "systemInstruction", "tools", "generationConfig", "instances")
	}
	if msg := checkKeys(body, "", allowed...); msg != "" {
		googleBadRequest(w, msg)
		return
	}
	_, hasContents := body["contents"]
	gv, hasReq := pick(body, "generateContentRequest", "generate_content_request")
	if hasContents == hasReq {
		googleBadRequest(w, "CountTokensRequest: exactly one of contents and generate_content_request must be set.")
		return
	}
	target := body
	if hasReq {
		target, _ = gv.(map[string]any)
		if target == nil {
			googleBadRequest(w, "Invalid value at 'generate_content_request'")
			return
		}
	}
	if msg := geminiValidate(target, model, vertex); msg != "" && !strings.Contains(msg, "thought_signature") {
		googleBadRequest(w, msg)
		return
	}
	n := countTokens(fmt.Sprint(target["contents"]))
	if si, ok := pick(target, "systemInstruction", "system_instruction"); ok {
		n += countTokens(fmt.Sprint(si))
	}
	writeJSON(w, 200, map[string]any{"totalTokens": n})
}
