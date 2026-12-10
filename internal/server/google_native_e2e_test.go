package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"stllm/internal/core"
)

func gemBody(text string, kv ...any) map[string]any {
	b := map[string]any{"contents": []any{map[string]any{"role": "user", "parts": []any{map[string]any{"text": text}}}}}
	for i := 0; i+1 < len(kv); i += 2 {
		b[kv[i].(string)] = kv[i+1]
	}
	return b
}

// goog sends a request authenticated the way Google SDKs do (x-goog-api-key).
func (h *harness) goog(method, path, key string, body any, hdr ...string) resp {
	h.t.Helper()
	return h.do(method, path, "", body, append([]string{"x-goog-api-key", key}, hdr...)...)
}

func gemText(t *testing.T, doc map[string]any) string {
	t.Helper()
	var sb strings.Builder
	cands, _ := doc["candidates"].([]any)
	for _, c := range cands {
		content, _ := c.(map[string]any)["content"].(map[string]any)
		parts, _ := content["parts"].([]any)
		for _, p := range parts {
			if th, _ := p.(map[string]any)["thought"].(bool); th {
				continue
			}
			s, _ := p.(map[string]any)["text"].(string)
			sb.WriteString(s)
		}
	}
	return sb.String()
}

func TestGoogleNativeTranslatedToOpenAIUpstream(t *testing.T) {
	h := newCloudHarness(t)
	key, hash := h.genKey(map[string]any{"models": []string{"chat-ok", "claude"}})
	body := gemBody("你好", "systemInstruction", map[string]any{"parts": []any{map[string]any{"text": "be brief"}}},
		"generationConfig", map[string]any{"maxOutputTokens": 64, "temperature": 0.2, "topP": 0.9, "stopSequences": []any{"END"}},
		"safetySettings", []any{map[string]any{"category": "HARM_CATEGORY_HARASSMENT", "threshold": "BLOCK_NONE"}})
	r := h.goog("POST", "/v1beta/models/chat-ok:generateContent", key, body)
	if r.Status != 200 {
		t.Fatalf("generateContent: %d %s", r.Status, r.Body)
	}
	doc := r.JSON(t)
	if got := gemText(t, doc); got != "echo: 你好" {
		t.Fatalf("text %q in %s", got, r.Body)
	}
	cand := doc["candidates"].([]any)[0].(map[string]any)
	um := doc["usageMetadata"].(map[string]any)
	if cand["finishReason"] != "STOP" || cand["content"].(map[string]any)["role"] != "model" ||
		um["totalTokenCount"].(float64) != um["promptTokenCount"].(float64)+um["candidatesTokenCount"].(float64) || doc["modelVersion"] != "mock-chat" {
		t.Fatalf("response shape: %s", r.Body)
	}
	if r.Header.Get("X-Litellm-Response-Cost") == "" || r.Header.Get("X-Litellm-Call-Id") == "" {
		t.Fatalf("cost / call-id headers missing: %v", r.Header)
	}
	// What the OpenAI upstream received: the pivot, without Gemini-only fields.
	up := h.mock.LastBody("/chat/completions")
	msgs := up["messages"].([]any)
	if len(msgs) != 2 || msgs[0].(map[string]any)["role"] != "system" || msgs[1].(map[string]any)["content"] != "你好" ||
		up["max_tokens"].(float64) != 64 || up["top_p"].(float64) != 0.9 || up["stop"].([]any)[0] != "END" || up["model"] != "mock-chat" {
		t.Fatalf("upstream body: %v", up)
	}
	for _, k := range []string{"safetySettings", "contents", "generationConfig", "systemInstruction", "thinkingConfig"} {
		if _, has := up[k]; has {
			t.Fatalf("Gemini-only field %s reached an OpenAI upstream: %v", k, up)
		}
	}
	// The request is in the spend log like any other, under its own endpoint kind, with a cost breakdown.
	eventually(t, "spend row", func() bool {
		rows := h.logs("api_key=" + hash)
		return len(rows) == 1 && rows[0]["endpoint"] == core.EndpointGenerateContent && rows[0]["status"] == "success" &&
			rows[0]["metadata"].(map[string]any)["cost_breakdown"] != nil
	})

	// Function calling round trip through the pivot.
	tools := []any{map[string]any{"functionDeclarations": []any{map[string]any{"name": "get_weather", "description": "weather",
		"parameters": map[string]any{"type": "OBJECT", "properties": map[string]any{"city": map[string]any{"type": "STRING"}}, "required": []any{"city"}}}}}}
	r = h.goog("POST", "/v1beta/models/chat-ok:generateContent", key, gemBody("please call_tool", "tools", tools,
		"toolConfig", map[string]any{"functionCallingConfig": map[string]any{"mode": "AUTO"}}))
	if r.Status != 200 {
		t.Fatalf("tool call: %d %s", r.Status, r.Body)
	}
	part := r.JSON(t)["candidates"].([]any)[0].(map[string]any)["content"].(map[string]any)["parts"].([]any)[0].(map[string]any)
	fc, _ := part["functionCall"].(map[string]any)
	if fc == nil || fc["name"] != "get_weather" || fc["args"].(map[string]any)["city"] != "北京" || fc["id"] != "call_mock1" {
		t.Fatalf("functionCall part: %s", r.Body)
	}
	up = h.mock.LastBody("/chat/completions")
	fn := up["tools"].([]any)[0].(map[string]any)["function"].(map[string]any)
	if fn["parameters"].(map[string]any)["type"] != "object" || up["tool_choice"] != "auto" {
		t.Fatalf("upstream tools: %v", up)
	}
	// The client answers the call; the upstream gets an assistant tool_call and a tool message with matching ids.
	history := []any{
		map[string]any{"role": "user", "parts": []any{map[string]any{"text": "use_tool:get_weather"}}},
		map[string]any{"role": "model", "parts": []any{map[string]any{"functionCall": map[string]any{"name": "get_weather", "args": map[string]any{"city": "北京"}}}}},
		map[string]any{"role": "user", "parts": []any{map[string]any{"functionResponse": map[string]any{"name": "get_weather", "response": map[string]any{"content": "sunny"}}}}},
	}
	r = h.goog("POST", "/v1beta/models/chat-ok:generateContent", key, map[string]any{"contents": history, "tools": tools})
	if r.Status != 200 || gemText(t, r.JSON(t)) != "tool said: sunny" {
		t.Fatalf("tool result turn: %d %s", r.Status, r.Body)
	}
	msgs = h.mock.LastBody("/chat/completions")["messages"].([]any)
	callID := msgs[1].(map[string]any)["tool_calls"].([]any)[0].(map[string]any)["id"]
	if msgs[2].(map[string]any)["role"] != "tool" || msgs[2].(map[string]any)["tool_call_id"] != callID || callID == "" {
		t.Fatalf("tool turn: %v", msgs)
	}

	// What only Gemini can honour is refused, not dropped.
	for name, b := range map[string]map[string]any{
		"cachedContent": gemBody("hi", "cachedContent", "cachedContents/abc"),
		"googleSearch":  gemBody("hi", "tools", []any{map[string]any{"googleSearch": map[string]any{}}}),
		"fileData":      {"contents": []any{map[string]any{"role": "user", "parts": []any{map[string]any{"fileData": map[string]any{"mimeType": "application/pdf", "fileUri": "files/x"}}}}}},
	} {
		r := h.goog("POST", "/v1beta/models/chat-ok:generateContent", key, b)
		e, _ := r.JSON(t)["error"].(map[string]any)
		if r.Status != 400 || e["status"] != "INVALID_ARGUMENT" || e["code"].(float64) != 400 {
			t.Fatalf("%s on a non-Gemini upstream: %d %s", name, r.Status, r.Body)
		}
	}
}

func TestGoogleNativeStreamFramings(t *testing.T) {
	h := newCloudHarness(t)
	key, _ := h.genKey(nil)
	for _, model := range []string{"chat-ok", "claude", "gem"} { // OpenAI, Anthropic and Gemini upstreams
		// SSE, the way Google SDKs ask for it.
		r := h.goog("POST", "/v1beta/models/"+model+":streamGenerateContent?alt=sse", key, gemBody("数到三"))
		if r.Status != 200 || !strings.HasPrefix(r.Header.Get("Content-Type"), "text/event-stream") {
			t.Fatalf("%s sse: %d %q %s", model, r.Status, r.Header.Get("Content-Type"), r.Body)
		}
		if bytes := string(r.Body); strings.Contains(bytes, "[DONE]") || strings.Contains(bytes, "data: data:") {
			t.Fatalf("%s: Google streams have no [DONE] and are framed once: %s", model, bytes)
		}
		var text strings.Builder
		var last map[string]any
		for _, ev := range parseSSE(t, r.Body) {
			if ev.Event != "" {
				t.Fatalf("%s: Gemini SSE has no event names: %+v", model, ev)
			}
			var doc map[string]any
			if err := json.Unmarshal([]byte(ev.Data), &doc); err != nil {
				t.Fatalf("%s: chunk is not JSON: %q", model, ev.Data)
			}
			text.WriteString(gemText(t, doc))
			last = doc
		}
		if !strings.Contains(text.String(), "数到三") {
			t.Fatalf("%s: streamed text %q", model, text.String())
		}
		if last["usageMetadata"] == nil || last["candidates"].([]any)[0].(map[string]any)["finishReason"] != "STOP" {
			t.Fatalf("%s: the last chunk carries finishReason and usage: %v", model, last)
		}
		// Without alt=sse: one JSON array, streamed.
		r = h.goog("POST", "/v1beta/models/"+model+":streamGenerateContent", key, gemBody("数到三"))
		if r.Status != 200 || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			t.Fatalf("%s array: %d %q %s", model, r.Status, r.Header.Get("Content-Type"), r.Body)
		}
		var arr []map[string]any
		if err := json.Unmarshal(r.Body, &arr); err != nil || len(arr) == 0 {
			t.Fatalf("%s: not a JSON array of chunks: %v %s", model, err, r.Body)
		}
		text.Reset()
		for _, doc := range arr {
			text.WriteString(gemText(t, doc))
		}
		if !strings.Contains(text.String(), "数到三") {
			t.Fatalf("%s: array text %q", model, text.String())
		}
		// An SSE Accept header selects SSE as well.
		r = h.goog("POST", "/v1beta/models/"+model+":streamGenerateContent", key, gemBody("hi"), "Accept", "text/event-stream")
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "text/event-stream") {
			t.Fatalf("%s: Accept: text/event-stream → %q", model, r.Header.Get("Content-Type"))
		}
	}
}

func TestGoogleNativeStreamDefaultSwitch(t *testing.T) {
	h := newHarness(t, "")
	// baseConfig has no `general.google_native_stream_default`: JSON array.
	r := h.goog("POST", "/v1beta/models/chat-ok:streamGenerateContent", masterKey, gemBody("hi"))
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("default framing: %q", r.Header.Get("Content-Type"))
	}
	cfg := h.app.cfg.Load()
	c2 := *cfg
	c2.General.GoogleNativeStreamDefault = "sse"
	h.app.cfg.Store(&c2)
	defer h.app.cfg.Store(cfg)
	r = h.do("POST", "/v1beta/models/chat-ok:streamGenerateContent", masterKey, gemBody("hi")) // Bearer works too
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "text/event-stream") || strings.Contains(string(r.Body), "[DONE]") {
		t.Fatalf("sse default: %q %s", r.Header.Get("Content-Type"), r.Body)
	}
	r = h.goog("POST", "/v1beta/models/chat-ok:streamGenerateContent?alt=json", masterKey, gemBody("hi"))
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("alt=json: %q", r.Header.Get("Content-Type"))
	}
}

func TestGoogleNativeGeminiUpstreamPassesThrough(t *testing.T) {
	h := newCloudHarness(t)
	key, hash := h.genKey(nil)
	body := gemBody("原样转发", "safetySettings", []any{map[string]any{"category": "HARM_CATEGORY_HARASSMENT", "threshold": "BLOCK_NONE"}},
		"generationConfig", map[string]any{"maxOutputTokens": 32, "thinkingConfig": map[string]any{"thinkingBudget": 0}},
		"model", "models/whatever-the-client-wrote")
	r := h.goog("POST", "/v1beta/models/gem:generateContent", key, body)
	if r.Status != 200 {
		t.Fatalf("native: %d %s", r.Status, r.Body)
	}
	if !strings.Contains(gemText(t, r.JSON(t)), "原样转发") {
		t.Fatalf("native answer: %s", r.Body)
	}
	up := h.mock.LastBody("/gemini/generateContent")
	if up["safetySettings"] == nil || up["generationConfig"].(map[string]any)["thinkingConfig"] == nil || up["model"] != nil {
		t.Fatalf("the Gemini upstream must receive the request as written (minus the body model): %v", up)
	}
	eventually(t, "native spend row with usage", func() bool {
		rows := h.logs("api_key=" + hash)
		return len(rows) == 1 && rows[0]["total_tokens"].(float64) > 0 && rows[0]["custom_llm_provider"] == "gemini_native" && rows[0]["spend"].(float64) > 0
	})
	// Vertex AI Gemini is a native upstream too.
	r = h.goog("POST", "/v1beta/models/vx:generateContent", key, gemBody("vertex"))
	if r.Status != 200 || !strings.Contains(gemText(t, r.JSON(t)), "vertex") {
		t.Fatalf("vertex native: %d %s", r.Status, r.Body)
	}
	// An upstream error is relayed in Google's own shape, after the router gave up.
	r = h.goog("POST", "/v1beta/models/gem-badkey:generateContent", masterKey, gemBody("x"))
	if r.Status != 400 || !strings.Contains(string(r.Body), "API_KEY_INVALID") || strings.Contains(string(r.Body), "gem-bad") {
		t.Fatalf("upstream error document: %d %s", r.Status, r.Body)
	}
}

func TestGoogleNativeAuthAndErrors(t *testing.T) {
	h := newCloudHarness(t)
	key, hash := h.genKey(map[string]any{"models": []string{"chat-ok"}})
	// ?key= works, and the key is neither forwarded nor stored.
	r := h.do("POST", "/v1beta/models/chat-ok:generateContent?key="+key, "", gemBody("query key"))
	if r.Status != 200 {
		t.Fatalf("?key=: %d %s", r.Status, r.Body)
	}
	eventually(t, "row", func() bool { return len(h.logs("api_key="+hash)) == 1 })
	raw := h.do("GET", "/spend/logs?api_key="+hash, masterKey, nil).Body
	if strings.Contains(string(raw), key) {
		t.Fatalf("the URL key leaked into the spend log: %s", raw)
	}
	// /v1 works like /v1beta.
	if r := h.goog("POST", "/v1/models/chat-ok:generateContent", key, gemBody("v1")); r.Status != 200 {
		t.Fatalf("/v1: %d %s", r.Status, r.Body)
	}
	check := func(name string, r resp, status int, gstatus string) {
		t.Helper()
		e, _ := r.JSON(t)["error"].(map[string]any)
		if r.Status != status || e == nil || e["status"] != gstatus || e["code"].(float64) != float64(status) || e["message"] == "" {
			t.Fatalf("%s: %d %s", name, r.Status, r.Body)
		}
	}
	check("no key", h.do("POST", "/v1beta/models/chat-ok:generateContent", "", gemBody("x")), 401, "UNAUTHENTICATED")
	check("bad key", h.goog("POST", "/v1beta/models/chat-ok:generateContent", "sk-bad", gemBody("x")), 401, "UNAUTHENTICATED")
	check("no access", h.goog("POST", "/v1beta/models/claude:generateContent", key, gemBody("x")), 403, "PERMISSION_DENIED")
	check("unknown model", h.goog("POST", "/v1beta/models/nope:generateContent", masterKey, gemBody("x")), 400, "INVALID_ARGUMENT")
	check("unknown method", h.goog("POST", "/v1beta/models/chat-ok:predict", key, gemBody("x")), 404, "NOT_FOUND")
	check("no contents", h.goog("POST", "/v1beta/models/chat-ok:generateContent", key, map[string]any{}), 400, "INVALID_ARGUMENT")
	// An embedding-only model is refused on generateContent by the endpoint gate.
	r = h.goog("POST", "/v1beta/models/gem-embed:generateContent", masterKey, gemBody("x"))
	if r.Status != 400 || !strings.Contains(string(r.Body), "generateContent is not supported by model=gem-embed") {
		t.Fatalf("endpoint gate: %d %s", r.Status, r.Body)
	}
}

func TestGoogleNativeCountTokensEmbedAndModels(t *testing.T) {
	h := newCloudHarness(t)
	key, _ := h.genKey(map[string]any{"models": []string{"chat-ok", "gem", "gem-embed"}})
	// countTokens: a Gemini deployment answers with its own tokenizer, everything else is estimated.
	r := h.goog("POST", "/v1beta/models/gem:countTokens", key, gemBody("count these tokens please"))
	if n, _ := r.JSON(t)["totalTokens"].(float64); r.Status != 200 || n <= 0 {
		t.Fatalf("countTokens (gemini): %d %s", r.Status, r.Body)
	}
	r = h.goog("POST", "/v1beta/models/chat-ok:countTokens", key, map[string]any{"generateContentRequest": gemBody("count these tokens please")})
	if n, _ := r.JSON(t)["totalTokens"].(float64); r.Status != 200 || n <= 0 {
		t.Fatalf("countTokens (estimate): %d %s", r.Status, r.Body)
	}
	// Embeddings in Gemini's two shapes.
	r = h.goog("POST", "/v1beta/models/gem-embed:embedContent", key, map[string]any{"content": map[string]any{"parts": []any{map[string]any{"text": "hello"}}}, "taskType": "RETRIEVAL_QUERY"})
	if r.Status != 200 {
		t.Fatalf("embedContent: %d %s", r.Status, r.Body)
	}
	if vals, _ := r.JSON(t)["embedding"].(map[string]any)["values"].([]any); len(vals) == 0 {
		t.Fatalf("embedContent shape: %s", r.Body)
	}
	r = h.goog("POST", "/v1beta/models/gem-embed:batchEmbedContents", key, map[string]any{"requests": []any{
		map[string]any{"model": "models/gem-embed", "content": map[string]any{"parts": []any{map[string]any{"text": "a"}}}},
		map[string]any{"model": "models/gem-embed", "content": map[string]any{"parts": []any{map[string]any{"text": "b"}}}},
	}})
	if embs, _ := r.JSON(t)["embeddings"].([]any); r.Status != 200 || len(embs) != 2 {
		t.Fatalf("batchEmbedContents: %d %s", r.Status, r.Body)
	}
	// A chat model is not an embedding upstream for Anthropic formats; chat-ok (OpenAI format) has no mode
	// restriction and the mock embeds anything, so only the shape is asserted there.
	// Models: Google's list shape, limited to what the key may see.
	r = h.goog("GET", "/v1beta/models", key, nil)
	models, _ := r.JSON(t)["models"].([]any)
	if r.Status != 200 || len(models) != 3 {
		t.Fatalf("models: %d %s", r.Status, r.Body)
	}
	seen := map[string][]any{}
	for _, m := range models {
		mm := m.(map[string]any)
		seen[mm["name"].(string)], _ = mm["supportedGenerationMethods"].([]any)
	}
	if len(seen["models/gem"]) != 3 || len(seen["models/gem-embed"]) != 2 || seen["models/gem-embed"][0] != "embedContent" {
		t.Fatalf("model methods: %v", seen)
	}
	if r := h.goog("GET", "/v1/models", key, nil); r.JSON(t)["models"] == nil {
		t.Fatalf("GET /v1/models with a Google credential: %s", r.Body)
	}
	if r := h.do("GET", "/v1/models", key, nil); r.JSON(t)["object"] != "list" {
		t.Fatalf("GET /v1/models with a Bearer key stays OpenAI-shaped: %s", r.Body)
	}
	if r := h.goog("GET", "/v1beta/models/gem", key, nil); r.Status != 200 || r.JSON(t)["name"] != "models/gem" {
		t.Fatalf("get model: %d %s", r.Status, r.Body)
	}
	if r := h.goog("GET", "/v1beta/models/claude", key, nil); r.Status != http.StatusNotFound {
		t.Fatalf("a model the key cannot see: %d %s", r.Status, r.Body)
	}
	if r := h.do("GET", "/v1/models/gem", key, nil); r.Status != 200 || r.JSON(t)["object"] != "model" {
		t.Fatalf("OpenAI-style retrieve: %d %s", r.Status, r.Body)
	}
}

func TestGoogleNativeGuardrailsAndThinking(t *testing.T) {
	h := newCloudHarnessWith(t, `
guardrails:
  - { name: pii, type: pii, stage: input, action: mask, entities: [phone] }
  - { name: words, type: keyword, stage: both, action: block, keywords: [绝密项目] }
`)
	key, _ := h.genKey(nil)
	// Input masking applies to both routes: the pivot and the native body.
	for model, path := range map[string]string{"chat-ok": "/chat/completions", "gem": "/gemini/generateContent"} {
		r := h.goog("POST", "/v1beta/models/"+model+":generateContent", key, gemBody("我的手机号是13812345678"))
		if r.Status != 200 {
			t.Fatalf("%s: %d %s", model, r.Status, r.Body)
		}
		up, _ := json.Marshal(h.mock.LastBody(path))
		if strings.Contains(string(up), "13812345678") {
			t.Fatalf("%s: the phone number reached the upstream: %s", model, up)
		}
		r = h.goog("POST", "/v1beta/models/"+model+":generateContent", key, gemBody("讲讲绝密项目"))
		if e, _ := r.JSON(t)["error"].(map[string]any); r.Status != 400 || e["status"] != "INVALID_ARGUMENT" {
			t.Fatalf("%s blocked input: %d %s", model, r.Status, r.Body)
		}
	}
	// Thinking: thinkingConfig becomes reasoning_effort for an OpenAI upstream; thoughts come back only when asked for.
	r := h.goog("POST", "/v1beta/models/claude:generateContent", key, gemBody("think", "generationConfig",
		map[string]any{"thinkingConfig": map[string]any{"thinkingBudget": 2048, "includeThoughts": true}}))
	if r.Status != 200 {
		t.Fatalf("thinking: %d %s", r.Status, r.Body)
	}
	up := h.mock.LastBody("/messages")
	if th, _ := up["thinking"].(map[string]any); th == nil || th["type"] != "enabled" {
		t.Fatalf("an Anthropic upstream gets extended thinking from thinkingConfig: %v", up)
	}
}
