package mockllm

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// This file fakes the Amazon Bedrock Runtime API: Converse, ConverseStream, InvokeModel and
// InvokeModelWithResponseStream. Requests are authenticated with a Bedrock API key (Authorization: Bearer) or with
// AWS Signature Version 4, verified by cloud_sigv4.go; the behaviour key is the bearer key or the access key id.
// Streams use the real "application/vnd.amazon.eventstream" framing (cloud_eventstream.go).
//
// Extra behaviour keys for streams: "cut-stream" sends an exception frame (modelStreamErrorException) after two
// delta frames, "cut-conn" aborts the connection in the middle of a frame, "bad-crc" corrupts the message CRC of
// the third frame. Model ids starting with "missing." / "notready." / "timeout." answer 404 / 429 / 408.

func (s *Server) registerBedrock(mux *http.ServeMux) {
	for _, op := range []string{"converse", "converse-stream", "invoke", "invoke-with-response-stream"} {
		mux.HandleFunc("POST /model/{modelId}/"+op, s.bedrockRoute(op))
	}
}

// SigV4Failures counts Bedrock requests rejected for a bad or missing signature.
func (s *Server) SigV4Failures() int {
	c := s.cloud()
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sigFailures
}

func awsErr(w http.ResponseWriter, status int, name, msg string) {
	w.Header().Set("X-Amzn-Errortype", name)
	w.Header().Set("X-Amzn-Requestid", fmt.Sprintf("mock-%d-%d", time.Now().UnixNano(), idSeq.Add(1)))
	writeJSON(w, status, map[string]any{"message": msg})
}

func awsValidation(w http.ResponseWriter, msg string) { awsErr(w, 400, "ValidationException", msg) }

// awsFail writes the key-selected failure ("policy" is a 200 with stopReason guardrail_intervened and is left to
// the caller). Returns true when it wrote a response.
func awsFail(w http.ResponseWriter, key string) bool {
	switch cloudFailKind(key) {
	case "500":
		awsErr(w, 500, "InternalServerException", "An internal server error occurred. Retry your request.")
	case "503":
		awsErr(w, 503, "ServiceUnavailableException", "Bedrock is unable to process your request.")
	case "429":
		w.Header().Set("Retry-After", "1")
		awsErr(w, 429, "ThrottlingException", "Too many requests, please wait before trying again.")
	case "401":
		awsErr(w, 403, "UnrecognizedClientException", "The security token included in the request is invalid.")
	case "context":
		awsErr(w, 400, "ValidationException", "Input is too long for requested model.")
	default:
		return false
	}
	return true
}

// bedrockBaseModel strips an ARN wrapper and a cross-region inference-profile prefix from a model id.
func bedrockBaseModel(id string) string {
	if strings.HasPrefix(id, "arn:") {
		if i := strings.LastIndexByte(id, '/'); i >= 0 {
			id = id[i+1:]
		}
	}
	if head, rest, ok := strings.Cut(id, "."); ok {
		switch head {
		case "us", "eu", "apac", "global", "us-gov", "au", "jp", "ca":
			return rest
		}
	}
	return id
}

func (s *Server) bedrockRoute(op string) http.HandlerFunc {
	pathKey := "/bedrock/" + op
	return func(w http.ResponseWriter, r *http.Request) {
		c := s.cloud()
		modelID := r.PathValue("modelId")
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		jerr := json.Unmarshal(raw, &body)

		// ---- authentication: Bedrock API key (bearer) or SigV4 ----
		authz := r.Header.Get("Authorization")
		key := ""
		switch {
		case strings.HasPrefix(authz, "Bearer ") && len(authz) > 7:
			key = authz[7:]
		case strings.HasPrefix(authz, sigV4Algorithm):
			akid, err := verifySigV4(r.Method, r.URL.EscapedPath(), r.URL.RawQuery, r.Header, r.Host, raw,
				func(id string) (string, bool) { return BedrockSecret(id), true }, "bedrock", time.Now())
			if err == nil && strings.HasPrefix(akid, "ASIA") && r.Header.Get("X-Amz-Security-Token") != BedrockSessionToken(akid) {
				err = fmt.Errorf("invalid or missing session token")
			}
			if err != nil {
				c.mu.Lock()
				c.sigFailures++
				c.mu.Unlock()
				s.cloudRecord(pathKey, akid, r, body)
				w.Header().Set("X-Mock-Sigv4-Reason", err.Error()) // diagnostics for tests; the real service gives no detail
				awsErr(w, 403, "InvalidSignatureException", "The request signature we calculated does not match the signature you provided. Check your AWS Secret Access Key and signing method. Consult the service documentation for details.")
				return
			}
			key = akid
		default:
			c.mu.Lock()
			c.sigFailures++
			c.mu.Unlock()
			s.cloudRecord(pathKey, "", r, body)
			awsErr(w, 403, "MissingAuthenticationTokenException", "Missing Authentication Token")
			return
		}
		s.cloudRecord(pathKey, key, r, body)

		if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			awsValidation(w, "Content-Type must be application/json")
			return
		}
		if awsFail(w, key) {
			return
		}
		base := bedrockBaseModel(modelID)
		switch {
		case strings.HasPrefix(base, "missing."):
			awsErr(w, 404, "ResourceNotFoundException", "Could not resolve the foundation model from the provided model identifier.")
			return
		case strings.HasPrefix(base, "notready."):
			awsErr(w, 429, "ModelNotReadyException", "Model is not ready for inference. Wait and try your request again.")
			return
		case strings.HasPrefix(base, "timeout."):
			awsErr(w, 408, "ModelTimeoutException", "Model has timed out in processing the request. Try your request again.")
			return
		}
		if jerr != nil || body == nil {
			awsValidation(w, "Malformed input request: the request body is not a valid JSON object, please reformat your input and try again.")
			return
		}
		switch op {
		case "converse", "converse-stream":
			s.converse(w, key, modelID, op == "converse-stream", body)
		case "invoke":
			s.invoke(w, r, key, modelID, base, body)
		default:
			s.invokeStream(w, r, key, modelID, base, body)
		}
	}
}

// ---------------------------------------------------------------------------------------------------------------
// Converse
// ---------------------------------------------------------------------------------------------------------------

var toolUseIDRe = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,64}$`)

func awsKeys(m map[string]any, at string, allowed ...string) string {
	for k := range m {
		ok := false
		for _, a := range allowed {
			if a == k {
				ok = true
				break
			}
		}
		if !ok {
			return fmt.Sprintf("Malformed input request: #%s: extraneous key [%s] is not permitted, please reformat your input and try again.", at, k)
		}
	}
	return ""
}

func validBase64(v any) bool {
	s, ok := v.(string)
	if !ok || s == "" {
		return false
	}
	_, err := base64.StdEncoding.DecodeString(s)
	return err == nil
}

func validImageBlock(v any) string {
	img, _ := v.(map[string]any)
	if img == nil {
		return "image must be an object"
	}
	switch f, _ := img["format"].(string); f {
	case "png", "jpeg", "gif", "webp":
	default:
		return fmt.Sprintf("Value '%s' at 'image.format' failed to satisfy constraint: Member must satisfy enum value set: [png, jpeg, gif, webp]", f)
	}
	src, _ := img["source"].(map[string]any)
	if _, isS3 := src["s3Location"]; isS3 {
		return ""
	}
	if !validBase64(src["bytes"]) {
		return "image.source.bytes must be base64-encoded bytes"
	}
	return ""
}

// converseValidate returns "" when the Converse request is acceptable, else the ValidationException message.
func converseValidate(body map[string]any) string {
	if msg := awsKeys(body, "", "messages", "system", "inferenceConfig", "toolConfig", "guardrailConfig", "additionalModelRequestFields",
		"additionalModelResponseFieldPaths", "promptVariables", "requestMetadata", "performanceConfig", "serviceTier", "outputConfig"); msg != "" {
		return msg
	}
	msgs, ok := body["messages"].([]any)
	if !ok || len(msgs) == 0 {
		return "1 validation error detected: Value at 'messages' failed to satisfy constraint: Member must have length greater than or equal to 1"
	}
	usesTools := false
	prevRole := ""
	var prevUses []string // toolUse ids of the previous assistant message
	for i, rm := range msgs {
		m, _ := rm.(map[string]any)
		at := fmt.Sprintf("messages.%d", i)
		if m == nil {
			return "Malformed input request: " + at + " must be an object"
		}
		if msg := awsKeys(m, "/"+at, "role", "content"); msg != "" {
			return msg
		}
		role, _ := m["role"].(string)
		if role != "user" && role != "assistant" {
			return fmt.Sprintf("1 validation error detected: Value '%s' at '%s.role' failed to satisfy constraint: Member must satisfy enum value set: [user, assistant]", role, at)
		}
		if i == 0 && role != "user" {
			return "A conversation must start with a user message. Try again with a conversation that starts with a user message."
		}
		if role == prevRole {
			return "A conversation must alternate between user and assistant roles. Make sure the conversation alternates between user and assistant roles and try again."
		}
		blocks, ok := m["content"].([]any)
		if !ok || len(blocks) == 0 {
			return "The content field in the Message object at " + at + " is empty. Add a ContentBlock object to the content field and try again."
		}
		var uses, results []string
		for j, rb := range blocks {
			b, _ := rb.(map[string]any)
			bat := fmt.Sprintf("%s.content.%d", at, j)
			if b == nil || len(b) != 1 {
				return "Malformed input request: the ContentBlock at " + bat + " must have exactly one member, please reformat your input and try again."
			}
			for kind, v := range b {
				switch kind {
				case "text":
					t, isStr := v.(string)
					if !isStr {
						return "Malformed input request: " + bat + ".text must be a string"
					}
					if strings.TrimSpace(t) == "" {
						return "The text field in the ContentBlock object at " + bat + " is blank. Add text to the text field, and try again."
					}
				case "image":
					if msg := validImageBlock(v); msg != "" {
						return bat + ": " + msg
					}
				case "document":
					d, _ := v.(map[string]any)
					name, _ := d["name"].(string)
					src, _ := d["source"].(map[string]any)
					if d == nil || name == "" || (!validBase64(src["bytes"]) && src["text"] == nil && src["s3Location"] == nil) {
						return bat + ": document requires name and source.bytes"
					}
				case "toolUse":
					tu, _ := v.(map[string]any)
					if tu == nil {
						return "Malformed input request: " + bat + ".toolUse must be an object"
					}
					if msg := awsKeys(tu, "/"+bat+"/toolUse", "toolUseId", "name", "input", "type"); msg != "" {
						return msg
					}
					id, _ := tu["toolUseId"].(string)
					if !toolUseIDRe.MatchString(id) {
						return fmt.Sprintf("1 validation error detected: Value '%s' at '%s.toolUse.toolUseId' failed to satisfy constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9_.:-]+ and have length less than or equal to 64", id, bat)
					}
					if n, _ := tu["name"].(string); n == "" {
						return bat + ".toolUse.name is required"
					}
					if _, isObj := tu["input"].(map[string]any); !isObj {
						return "Malformed input request: " + bat + ".toolUse.input must be a JSON object"
					}
					if role != "assistant" {
						return bat + ": toolUse blocks are only allowed in assistant messages"
					}
					uses = append(uses, id)
				case "toolResult":
					tr, _ := v.(map[string]any)
					if tr == nil {
						return "Malformed input request: " + bat + ".toolResult must be an object"
					}
					if msg := awsKeys(tr, "/"+bat+"/toolResult", "toolUseId", "content", "status", "type"); msg != "" {
						return msg
					}
					id, _ := tr["toolUseId"].(string)
					if !toolUseIDRe.MatchString(id) {
						return bat + ".toolResult.toolUseId is invalid"
					}
					content, isArr := tr["content"].([]any)
					if !isArr {
						return bat + ".toolResult.content must be an array"
					}
					for _, rc := range content {
						cb, _ := rc.(map[string]any)
						if len(cb) != 1 {
							return bat + ".toolResult.content entries must have exactly one member"
						}
						for ck, cv := range cb {
							switch ck {
							case "text":
								if _, isStr := cv.(string); !isStr {
									return bat + ".toolResult.content.text must be a string"
								}
							case "json":
								if _, isObj := cv.(map[string]any); !isObj {
									return bat + ".toolResult.content.json must be a JSON object"
								}
							case "image":
								if msg := validImageBlock(cv); msg != "" {
									return bat + ".toolResult.content: " + msg
								}
							case "document", "video":
							default:
								return fmt.Sprintf("Malformed input request: #/%s/toolResult/content: extraneous key [%s] is not permitted, please reformat your input and try again.", bat, ck)
							}
						}
					}
					if st, present := tr["status"]; present && st != "success" && st != "error" {
						return fmt.Sprintf("Value '%v' at '%s.toolResult.status' failed to satisfy constraint: Member must satisfy enum value set: [success, error]", st, bat)
					}
					if role != "user" {
						return bat + ": toolResult blocks are only allowed in user messages"
					}
					results = append(results, id)
				case "reasoningContent":
					rc, _ := v.(map[string]any)
					rt, _ := rc["reasoningText"].(map[string]any)
					_, redacted := rc["redactedContent"]
					if len(rc) != 1 || (rt == nil && !redacted) {
						return bat + ".reasoningContent must have exactly one of reasoningText, redactedContent"
					}
					if rt != nil {
						if _, isStr := rt["text"].(string); !isStr {
							return bat + ".reasoningContent.reasoningText.text is required"
						}
						if sig, has := rt["signature"]; has && sig != "bedrock-sig-1" {
							return "Invalid signature in thinking block"
						}
					}
					if role != "assistant" {
						return bat + ": reasoningContent blocks are only allowed in assistant messages"
					}
				case "cachePoint":
					cp, _ := v.(map[string]any)
					if t, _ := cp["type"].(string); t != "default" {
						return fmt.Sprintf("Value '%s' at '%s.cachePoint.type' failed to satisfy constraint: Member must satisfy enum value set: [default]", t, bat)
					}
				case "guardContent":
				default:
					return fmt.Sprintf("Malformed input request: #/%s: extraneous key [%s] is not permitted, please reformat your input and try again.", bat, kind)
				}
			}
		}
		if len(uses) > 0 || len(results) > 0 {
			usesTools = true
		}
		// Every toolUse of the previous assistant turn must be answered here, and nothing else may be answered.
		if role == "user" {
			var missing []string
			for _, id := range prevUses {
				found := false
				for _, r := range results {
					if r == id {
						found = true
					}
				}
				if !found {
					missing = append(missing, id)
				}
			}
			if len(missing) > 0 {
				return fmt.Sprintf("Expected toolResult blocks at %s.content for the following Ids: %s", at, strings.Join(missing, ", "))
			}
			for _, id := range results {
				found := false
				for _, u := range prevUses {
					if u == id {
						found = true
					}
				}
				if !found {
					return fmt.Sprintf("The number of toolResult blocks at %s.content exceeds the number of toolUse blocks of previous turn.", at)
				}
			}
		}
		prevRole, prevUses = role, uses
	}

	if sv, present := body["system"]; present {
		sys, isArr := sv.([]any)
		if !isArr {
			return "Malformed input request: system must be an array of SystemContentBlock"
		}
		for i, rb := range sys {
			b, _ := rb.(map[string]any)
			if len(b) != 1 {
				return fmt.Sprintf("Malformed input request: system.%d must have exactly one member", i)
			}
			for k, v := range b {
				switch k {
				case "text":
					if t, isStr := v.(string); !isStr || strings.TrimSpace(t) == "" {
						return fmt.Sprintf("The text field in the SystemContentBlock object at system.%d is blank. Add text to the text field, and try again.", i)
					}
				case "cachePoint", "guardContent":
				default:
					return fmt.Sprintf("Malformed input request: #/system/%d: extraneous key [%s] is not permitted, please reformat your input and try again.", i, k)
				}
			}
		}
	}

	if iv, present := body["inferenceConfig"]; present {
		ic, _ := iv.(map[string]any)
		if ic == nil {
			return "Malformed input request: inferenceConfig must be an object"
		}
		if msg := awsKeys(ic, "/inferenceConfig", "maxTokens", "temperature", "topP", "stopSequences"); msg != "" {
			return msg
		}
		if mv, has := ic["maxTokens"]; has {
			if n, isN := isInt(mv); !isN || n < 1 {
				return "1 validation error detected: Value at 'inferenceConfig.maxTokens' failed to satisfy constraint: Member must have value greater than or equal to 1"
			}
		}
		for _, f := range []string{"temperature", "topP"} {
			if fv, has := ic[f]; has {
				if x, isNum := fv.(float64); !isNum || x < 0 || x > 1 {
					return fmt.Sprintf("1 validation error detected: Value at 'inferenceConfig.%s' failed to satisfy constraint: Member must have value between 0 and 1", f)
				}
			}
		}
		if sv, has := ic["stopSequences"]; has {
			arr, isArr := sv.([]any)
			if !isArr {
				return "Malformed input request: inferenceConfig.stopSequences must be an array of strings"
			}
			for _, e := range arr {
				if _, isStr := e.(string); !isStr {
					return "Malformed input request: inferenceConfig.stopSequences must be an array of strings"
				}
			}
		}
	}

	tv, hasToolConfig := body["toolConfig"]
	if usesTools && !hasToolConfig {
		return "The toolConfig field must be defined when using toolUse and toolResult content blocks."
	}
	if hasToolConfig {
		tc, _ := tv.(map[string]any)
		if tc == nil {
			return "Malformed input request: toolConfig must be an object"
		}
		if msg := awsKeys(tc, "/toolConfig", "tools", "toolChoice"); msg != "" {
			return msg
		}
		tools, _ := tc["tools"].([]any)
		if len(tools) == 0 {
			return "1 validation error detected: Value at 'toolConfig.tools' failed to satisfy constraint: Member must have length greater than or equal to 1"
		}
		for i, rt := range tools {
			t, _ := rt.(map[string]any)
			if len(t) != 1 {
				return fmt.Sprintf("Malformed input request: toolConfig.tools.%d must have exactly one member", i)
			}
			for k, v := range t {
				switch k {
				case "toolSpec":
					spec, _ := v.(map[string]any)
					if spec == nil {
						return fmt.Sprintf("Malformed input request: toolConfig.tools.%d.toolSpec must be an object", i)
					}
					if msg := awsKeys(spec, fmt.Sprintf("/toolConfig/tools/%d/toolSpec", i), "name", "description", "inputSchema", "strict"); msg != "" {
						return msg
					}
					if n, _ := spec["name"].(string); !regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`).MatchString(n) {
						return fmt.Sprintf("1 validation error detected: Value '%s' at 'toolConfig.tools.%d.member.toolSpec.name' failed to satisfy constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9_-]+", n, i)
					}
					if d, has := spec["description"]; has {
						if ds, isStr := d.(string); !isStr || ds == "" {
							return fmt.Sprintf("1 validation error detected: Value at 'toolConfig.tools.%d.member.toolSpec.description' failed to satisfy constraint: Member must have length greater than or equal to 1", i)
						}
					}
					schema, _ := spec["inputSchema"].(map[string]any)
					if _, isObj := schema["json"].(map[string]any); !isObj || len(schema) != 1 {
						return fmt.Sprintf("Malformed input request: toolConfig.tools.%d.toolSpec.inputSchema.json must be a JSON object", i)
					}
				case "cachePoint":
				default:
					return fmt.Sprintf("Malformed input request: #/toolConfig/tools/%d: extraneous key [%s] is not permitted, please reformat your input and try again.", i, k)
				}
			}
		}
		if cv, has := tc["toolChoice"]; has {
			ch, _ := cv.(map[string]any)
			if len(ch) != 1 {
				return "Malformed input request: toolConfig.toolChoice must have exactly one of auto, any, tool"
			}
			for k, v := range ch {
				vm, isObj := v.(map[string]any)
				switch {
				case !isObj:
					return "Malformed input request: toolConfig.toolChoice." + k + " must be an object"
				case k == "auto" || k == "any":
					if len(vm) != 0 {
						return "Malformed input request: toolConfig.toolChoice." + k + " takes no members"
					}
				case k == "tool":
					if n, _ := vm["name"].(string); n == "" {
						return "Malformed input request: toolConfig.toolChoice.tool.name is required"
					}
				default:
					return fmt.Sprintf("Malformed input request: #/toolConfig/toolChoice: extraneous key [%s] is not permitted, please reformat your input and try again.", k)
				}
			}
		}
	}
	if v, has := body["additionalModelRequestFields"]; has {
		if _, isObj := v.(map[string]any); !isObj {
			return "Malformed input request: additionalModelRequestFields must be a JSON object"
		}
	}
	if v, has := body["guardrailConfig"]; has {
		g, _ := v.(map[string]any)
		if id, _ := g["guardrailIdentifier"].(string); id == "" {
			return "1 validation error detected: Value at 'guardrailConfig.guardrailIdentifier' failed to satisfy constraint: Member must not be null"
		}
		if ver, _ := g["guardrailVersion"].(string); ver == "" {
			return "1 validation error detected: Value at 'guardrailConfig.guardrailVersion' failed to satisfy constraint: Member must not be null"
		}
		if msg := awsKeys(g, "/guardrailConfig", "guardrailIdentifier", "guardrailVersion", "trace", "streamProcessingMode"); msg != "" {
			return msg
		}
	}
	return ""
}

func blocksOf(msg any) []map[string]any {
	m, _ := msg.(map[string]any)
	raw, _ := m["content"].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, rb := range raw {
		if b, ok := rb.(map[string]any); ok {
			out = append(out, b)
		}
	}
	return out
}

func converseLastUserText(msgs []any) string {
	for i := len(msgs) - 1; i >= 0; i-- {
		m, _ := msgs[i].(map[string]any)
		if m["role"] != "user" {
			continue
		}
		var sb strings.Builder
		for _, b := range blocksOf(m) {
			if t, ok := b["text"].(string); ok {
				sb.WriteString(t)
			}
		}
		if sb.Len() > 0 {
			return sb.String()
		}
	}
	return ""
}

func converseToolResult(msgs []any) (string, bool) {
	if len(msgs) == 0 {
		return "", false
	}
	for _, b := range blocksOf(msgs[len(msgs)-1]) {
		tr, ok := b["toolResult"].(map[string]any)
		if !ok {
			continue
		}
		content, _ := tr["content"].([]any)
		var sb strings.Builder
		for _, rc := range content {
			cb, _ := rc.(map[string]any)
			if t, ok := cb["text"].(string); ok {
				sb.WriteString(t)
			} else if j, ok := cb["json"]; ok {
				raw, _ := json.Marshal(j)
				sb.Write(raw)
			}
		}
		return sb.String(), true
	}
	return "", false
}

func converseDeclaredTools(body map[string]any) []string {
	var names []string
	tc, _ := body["toolConfig"].(map[string]any)
	tools, _ := tc["tools"].([]any)
	for _, rt := range tools {
		t, _ := rt.(map[string]any)
		spec, _ := t["toolSpec"].(map[string]any)
		if n, _ := spec["name"].(string); n != "" {
			names = append(names, n)
		}
	}
	return names
}

// hasCachePoint reports whether a cachePoint block appears anywhere in the request.
func hasCachePoint(v any) bool {
	switch t := v.(type) {
	case map[string]any:
		if _, ok := t["cachePoint"]; ok {
			return true
		}
		for _, e := range t {
			if hasCachePoint(e) {
				return true
			}
		}
	case []any:
		for _, e := range t {
			if hasCachePoint(e) {
				return true
			}
		}
	}
	return false
}

func (s *Server) converse(w http.ResponseWriter, key, modelID string, stream bool, body map[string]any) {
	if msg := converseValidate(body); msg != "" {
		awsValidation(w, msg)
		return
	}
	c := s.cloud()
	msgs, _ := body["messages"].([]any)
	user := converseLastUserText(msgs)
	toolResult, hasResult := converseToolResult(msgs)
	reply, calls := scriptReply(user, converseDeclaredTools(body), toolResult, hasResult)
	stop := "end_turn"
	inTok := countTokens(fmt.Sprint(msgs))

	var blocks []map[string]any
	extra, _ := body["additionalModelRequestFields"].(map[string]any)
	thinking, _ := extra["thinking"].(map[string]any)
	if _, has := extra["reasoning_config"]; thinking["type"] == "enabled" || has {
		blocks = append(blocks, map[string]any{"reasoningContent": map[string]any{
			"reasoningText": map[string]any{"text": "mock reasoning", "signature": "bedrock-sig-1"}}})
	}
	outTok := 0
	switch {
	case cloudFailKind(key) == "policy":
		reply, stop = "Sorry, the model cannot answer this question.", "guardrail_intervened"
		outTok = countTokens(reply)
		blocks = []map[string]any{{"text": reply}}
	case len(calls) > 0:
		stop = "tool_use"
		for i, call := range calls {
			raw, _ := json.Marshal(call.args)
			outTok += countTokens(string(raw))
			blocks = append(blocks, map[string]any{"toolUse": map[string]any{
				"toolUseId": "tooluse_mock" + strconv.Itoa(i+1), "name": call.name, "input": call.args}})
		}
	default:
		outTok = countTokens(reply)
		ic, _ := body["inferenceConfig"].(map[string]any)
		if mx, ok := isInt(ic["maxTokens"]); ok && mx < outTok {
			reply = truncateToTokens(reply, mx)
			outTok, stop = mx, "max_tokens"
		}
		if seqs, _ := ic["stopSequences"].([]any); stop == "end_turn" {
			for _, sv := range seqs {
				if sq, _ := sv.(string); sq != "" {
					if i := strings.Index(reply, sq); i >= 0 {
						reply, stop = reply[:i], "stop_sequence"
						outTok = countTokens(reply)
					}
				}
			}
		}
		if reply == "" {
			reply = " "
		}
		blocks = append(blocks, map[string]any{"text": reply})
	}

	usage := map[string]any{"inputTokens": inTok, "outputTokens": outTok, "totalTokens": inTok + outTok}
	if hasCachePoint(body) {
		cacheKey := fmt.Sprint(body["system"])
		c.mu.Lock()
		seen := c.cacheSeen[cacheKey]
		c.cacheSeen[cacheKey] = true
		c.mu.Unlock()
		half := inTok / 2
		usage["inputTokens"] = inTok - half
		if seen {
			usage["cacheReadInputTokens"], usage["cacheWriteInputTokens"] = half, 0
		} else {
			usage["cacheReadInputTokens"], usage["cacheWriteInputTokens"] = 0, half
		}
	}
	metrics := map[string]any{"latencyMs": 12}

	if !stream {
		content := make([]any, len(blocks))
		for i, b := range blocks {
			content[i] = b
		}
		out := map[string]any{"output": map[string]any{"message": map[string]any{"role": "assistant", "content": content}},
			"stopReason": stop, "metrics": metrics}
		if key != "no-usage" {
			out["usage"] = usage
		}
		w.Header().Set("X-Amzn-Requestid", "mock-"+strconv.Itoa(c.next()))
		writeJSON(w, 200, out)
		return
	}

	fw := newFrameWriter(w, key)
	fw.event("messageStart", map[string]any{"role": "assistant"}, false)
	for i, b := range blocks {
		switch {
		case b["toolUse"] != nil:
			tu := b["toolUse"].(map[string]any)
			fw.event("contentBlockStart", map[string]any{"contentBlockIndex": i,
				"start": map[string]any{"toolUse": map[string]any{"toolUseId": tu["toolUseId"], "name": tu["name"]}}}, false)
			raw, _ := json.Marshal(tu["input"])
			cut := len(raw) / 2
			for cut < len(raw) && raw[cut]&0xC0 == 0x80 { // do not split a UTF-8 sequence
				cut++
			}
			for _, frag := range []string{string(raw[:cut]), string(raw[cut:])} {
				fw.event("contentBlockDelta", map[string]any{"contentBlockIndex": i,
					"delta": map[string]any{"toolUse": map[string]any{"input": frag}}}, true)
			}
		case b["reasoningContent"] != nil:
			rt := b["reasoningContent"].(map[string]any)["reasoningText"].(map[string]any)
			fw.event("contentBlockDelta", map[string]any{"contentBlockIndex": i,
				"delta": map[string]any{"reasoningContent": map[string]any{"text": rt["text"]}}}, true)
			fw.event("contentBlockDelta", map[string]any{"contentBlockIndex": i,
				"delta": map[string]any{"reasoningContent": map[string]any{"signature": rt["signature"]}}}, true)
		default:
			text, _ := b["text"].(string)
			for _, piece := range splitPieces(text, 4) {
				fw.event("contentBlockDelta", map[string]any{"contentBlockIndex": i, "delta": map[string]any{"text": piece}}, true)
			}
		}
		fw.event("contentBlockStop", map[string]any{"contentBlockIndex": i}, false)
	}
	fw.event("messageStop", map[string]any{"stopReason": stop}, false)
	if key != "no-usage" {
		fw.event("metadata", map[string]any{"usage": usage, "metrics": metrics}, false)
	}
}

// frameWriter writes event-stream frames and applies the stream misbehaviours selected by the key.
type frameWriter struct {
	w      http.ResponseWriter
	key    string
	delay  time.Duration
	frames int
	deltas int
	dead   bool // an exception frame ended the stream
}

func newFrameWriter(w http.ResponseWriter, key string) *frameWriter {
	w.Header().Set("Content-Type", "application/vnd.amazon.eventstream")
	w.Header().Set("X-Amzn-Requestid", fmt.Sprintf("mock-%d-%d", time.Now().UnixNano(), idSeq.Add(1)))
	w.WriteHeader(200)
	flush(w)
	return &frameWriter{w: w, key: key, delay: chunkDelay(key)}
}

// event writes one event frame; delta marks the content frames that count towards "cut-stream".
func (f *frameWriter) event(eventType string, payload any, delta bool) {
	if f.dead {
		return
	}
	if delta && f.key == "cut-stream" && f.deltas == 2 {
		_, _ = f.w.Write(exceptionFrame("modelStreamErrorException", []byte(`{"message":"mock model stream error"}`)))
		flush(f.w)
		f.dead = true
		return
	}
	if f.frames > 0 {
		time.Sleep(f.delay)
	}
	raw, _ := json.Marshal(payload)
	frame := eventFrame(eventType, raw)
	f.frames++
	if delta {
		f.deltas++
	}
	if f.key == "cut-conn" && f.frames == 3 {
		_, _ = f.w.Write(frame[:len(frame)/2])
		flush(f.w)
		panic(http.ErrAbortHandler)
	}
	if f.key == "bad-crc" && f.frames == 3 {
		frame[len(frame)-1] ^= 0xFF
	}
	_, _ = f.w.Write(frame)
	flush(f.w)
}

// ---------------------------------------------------------------------------------------------------------------
// InvokeModel / InvokeModelWithResponseStream
// ---------------------------------------------------------------------------------------------------------------

// bufferWriter captures what the Anthropic fake writes so it can be re-framed.
type bufferWriter struct {
	header http.Header
	status int
	buf    bytes.Buffer
}

func (b *bufferWriter) Header() http.Header         { return b.header }
func (b *bufferWriter) WriteHeader(status int)      { b.status = status }
func (b *bufferWriter) Write(p []byte) (int, error) { return b.buf.Write(p) }
func (b *bufferWriter) Flush()                      {}

// anthropicOnBedrock validates a Claude Messages body for Bedrock and returns the body the Anthropic fake gets.
func anthropicOnBedrock(body map[string]any, modelID string) (map[string]any, string) {
	for _, k := range []string{"model", "stream"} {
		if _, has := body[k]; has {
			return nil, "Malformed input request: #: extraneous key [" + k + "] is not permitted, please reformat your input and try again."
		}
	}
	if v, _ := body["anthropic_version"].(string); v != bedrockVersion {
		return nil, "Malformed input request: #/anthropic_version: anthropic_version must be '" + bedrockVersion + "', please reformat your input and try again."
	}
	if n, ok := isInt(body["max_tokens"]); !ok || n <= 0 {
		return nil, "Malformed input request: #: required key [max_tokens] not found, please reformat your input and try again."
	}
	if msgs, ok := body["messages"].([]any); !ok || len(msgs) == 0 {
		return nil, "Malformed input request: #: required key [messages] not found, please reformat your input and try again."
	}
	if v, has := body["anthropic_beta"]; has {
		if _, isArr := v.([]any); !isArr {
			return nil, "Malformed input request: #/anthropic_beta: expected type: JSONArray, please reformat your input and try again."
		}
	}
	fwd := make(map[string]any, len(body)+1)
	for k, v := range body {
		fwd[k] = v
	}
	fwd["model"] = modelID
	return fwd, ""
}

func (s *Server) invoke(w http.ResponseWriter, r *http.Request, key, modelID, base string, body map[string]any) {
	switch {
	case strings.Contains(base, "anthropic."):
		fwd, msg := anthropicOnBedrock(body, modelID)
		if msg != "" {
			awsValidation(w, msg)
			return
		}
		rec := &bufferWriter{header: http.Header{}, status: 200}
		s.messages(rec, r, "bedrock-inner", fwd)
		var out struct {
			Usage struct {
				In  int `json:"input_tokens"`
				Out int `json:"output_tokens"`
			} `json:"usage"`
		}
		_ = json.Unmarshal(rec.buf.Bytes(), &out)
		w.Header().Set("X-Amzn-Bedrock-Input-Token-Count", strconv.Itoa(out.Usage.In))
		w.Header().Set("X-Amzn-Bedrock-Output-Token-Count", strconv.Itoa(out.Usage.Out))
		w.Header().Set("X-Amzn-Bedrock-Invocation-Latency", "12")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(rec.status)
		_, _ = w.Write(rec.buf.Bytes())
	case strings.Contains(base, "amazon.titan-embed"):
		if msg := awsKeys(body, "", "inputText", "dimensions", "normalize", "embeddingTypes"); msg != "" {
			awsValidation(w, msg)
			return
		}
		text, ok := body["inputText"].(string)
		if !ok || text == "" {
			awsValidation(w, "Malformed input request: #: required key [inputText] not found, please reformat your input and try again.")
			return
		}
		v2 := strings.Contains(base, "v2")
		dim := 0
		if dv, has := body["dimensions"]; has {
			n, isN := isInt(dv)
			if !v2 || !isN || (n != 256 && n != 512 && n != 1024) {
				awsValidation(w, "Malformed input request: #/dimensions: dimensions must be one of 256, 512, 1024 (Titan Text Embeddings V2 only), please reformat your input and try again.")
				return
			}
			dim = n
		}
		if !v2 && (body["normalize"] != nil || body["embeddingTypes"] != nil) {
			awsValidation(w, "Malformed input request: #: extraneous key [normalize] is not permitted, please reformat your input and try again.")
			return
		}
		vec := embedVector(key, text, dim)
		out := map[string]any{"embedding": vec, "inputTextTokenCount": countTokens(text)}
		if v2 {
			out["embeddingsByType"] = map[string]any{"float": vec}
		}
		w.Header().Set("X-Amzn-Bedrock-Input-Token-Count", strconv.Itoa(countTokens(text)))
		writeJSON(w, 200, out)
	case strings.Contains(base, "cohere.embed"):
		if msg := awsKeys(body, "", "texts", "input_type", "truncate", "embedding_types", "images", "output_dimension", "max_tokens", "inputs"); msg != "" {
			awsValidation(w, msg)
			return
		}
		texts, ok := body["texts"].([]any)
		if !ok || len(texts) == 0 || len(texts) > 96 {
			awsValidation(w, "Malformed input request: #/texts: expected between 1 and 96 texts, please reformat your input and try again.")
			return
		}
		switch it, _ := body["input_type"].(string); it {
		case "search_document", "search_query", "classification", "clustering":
		default:
			awsValidation(w, "Malformed input request: #: required key [input_type] not found or invalid, please reformat your input and try again.")
			return
		}
		embs := make([]any, 0, len(texts))
		tokens := 0
		for i, tv := range texts {
			t, isStr := tv.(string)
			if !isStr {
				awsValidation(w, "Malformed input request: #/texts/"+strconv.Itoa(i)+": expected type: String, please reformat your input and try again.")
				return
			}
			tokens += countTokens(t)
			if key == "embed-short" && i == len(texts)-1 {
				break
			}
			embs = append(embs, embedVector(key, t, 0))
		}
		w.Header().Set("X-Amzn-Bedrock-Input-Token-Count", strconv.Itoa(tokens))
		writeJSON(w, 200, map[string]any{"id": "mock-embed-" + strconv.Itoa(s.cloud().next()), "response_type": "embeddings_floats",
			"embeddings": embs, "texts": texts})
	default:
		awsValidation(w, "The provided model identifier is invalid.")
	}
}

func (s *Server) invokeStream(w http.ResponseWriter, r *http.Request, key, modelID, base string, body map[string]any) {
	if !strings.Contains(base, "anthropic.") {
		awsValidation(w, "The provided model identifier is invalid.")
		return
	}
	fwd, msg := anthropicOnBedrock(body, modelID)
	if msg != "" {
		awsValidation(w, msg)
		return
	}
	fwd["stream"] = true
	rec := &bufferWriter{header: http.Header{}, status: 200}
	s.messages(rec, r, "bedrock-inner", fwd)

	// Re-frame every SSE event of the Anthropic fake as a "chunk" event carrying the event JSON base64-encoded.
	var events [][]byte
	for _, line := range strings.Split(rec.buf.String(), "\n") {
		if data, ok := strings.CutPrefix(line, "data: "); ok {
			events = append(events, []byte(data))
		}
	}
	in, out := 0, 0
	fw := newFrameWriter(w, key)
	for _, ev := range events {
		var m map[string]any
		if json.Unmarshal(ev, &m) != nil {
			continue
		}
		typ, _ := m["type"].(string)
		switch typ {
		case "ping":
			continue
		case "message_start":
			msg, _ := m["message"].(map[string]any)
			u, _ := msg["usage"].(map[string]any)
			n, _ := u["input_tokens"].(float64)
			in = int(n)
		case "message_delta":
			u, _ := m["usage"].(map[string]any)
			n, _ := u["output_tokens"].(float64)
			out = int(n)
		case "message_stop":
			m["amazon-bedrock-invocationMetrics"] = map[string]any{"inputTokenCount": in, "outputTokenCount": out,
				"invocationLatency": 12, "firstByteLatency": 5}
		}
		raw, _ := json.Marshal(m)
		fw.event("chunk", map[string]any{"bytes": base64.StdEncoding.EncodeToString(raw)}, typ == "content_block_delta")
	}
}
