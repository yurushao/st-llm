package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"stllm/internal/provider"
)

// End-to-end tests of the vendor pass-through routes against the fakes in internal/mockllm.

var geminiNativeBody = map[string]any{
	"contents":         []any{map[string]any{"role": "user", "parts": []any{map[string]any{"text": "直通 hello"}}}},
	"generationConfig": map[string]any{"maxOutputTokens": 64},
}

// raw sends a request without any of the harness's defaults (no Authorization header unless given) and without
// following redirects.
func (h *harness) raw(method, path string, body any, hdr ...string) resp {
	h.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		rd = bytes.NewReader(b)
	default:
		raw, _ := json.Marshal(b)
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, h.gw.URL+path, rd)
	if err != nil {
		h.t.Fatalf("%s %s: %v", method, path, err)
	}
	if rd != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		h.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return resp{res.StatusCode, res.Header, out}
}

func geminiText(t *testing.T, body []byte) string {
	t.Helper()
	var m struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
	}
	if err := json.Unmarshal(body, &m); err != nil || len(m.Candidates) == 0 {
		t.Fatalf("not a generateContent response: %s", body)
	}
	var b strings.Builder
	for _, p := range m.Candidates[0].Content.Parts {
		b.WriteString(p.Text)
	}
	return b.String()
}

func TestPassthroughGemini(t *testing.T) {
	h := newCloudHarness(t)
	key, hash := h.genKey(map[string]any{"key_alias": "sdk"})

	// The google-genai SDK shape: API key header, model in the path.
	r := h.raw("POST", "/gemini/v1beta/models/gemini-2.5-flash:generateContent", geminiNativeBody, "x-goog-api-key", key)
	if r.Status != 200 || geminiText(t, r.Body) != "echo: 直通 hello" {
		t.Fatalf("status %d: %s", r.Status, r.Body)
	}
	if !strings.Contains(string(r.Body), `"usageMetadata"`) || r.Header.Get("X-Stllm-Model-Group") != "gem" {
		t.Fatalf("vendor response not relayed as is: %s %v", r.Body, r.Header)
	}
	up := h.mock.LastHeader("/gemini/generateContent")
	if up.Get("X-Goog-Api-Key") != "gem-key" || up.Get("Authorization") != "" {
		t.Fatalf("upstream credential headers: %v", up)
	}
	for name, vs := range up {
		for _, v := range vs {
			if strings.Contains(v, key) {
				t.Fatalf("the gateway key was forwarded upstream in %s", name)
			}
		}
	}
	// ?key= works as credential and is stripped; other query parameters pass.
	r = h.raw("POST", "/gemini/v1beta/models/gemini-2.5-flash:generateContent?key="+key+"&%24alt=json", geminiNativeBody)
	if r.Status != 200 {
		t.Fatalf("?key=: %d %s", r.Status, r.Body)
	}
	if q := h.mock.LastQuery("/gemini/generateContent"); strings.Contains(q, key) || strings.Contains(q, "key=") {
		t.Fatalf("credential query parameter forwarded: %q", q)
	}
	// A gateway model name in the path is replaced by the deployment's upstream model.
	r = h.raw("POST", "/gemini/v1beta/models/gem:generateContent", geminiNativeBody, "Authorization", "Bearer "+key)
	if r.Status != 200 || h.mock.LastPath("/gemini/generateContent") != "/v1beta/models/gemini-2.5-flash:generateContent" {
		t.Fatalf("group name in path: %d %s (%q)", r.Status, r.Body, h.mock.LastPath("/gemini/generateContent"))
	}
	// Streaming is relayed event by event, untouched.
	rs := h.raw("POST", "/gemini/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse", geminiNativeBody, "x-goog-api-key", key)
	if rs.Status != 200 || !strings.HasPrefix(rs.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("stream: %d %q %s", rs.Status, rs.Header.Get("Content-Type"), rs.Body)
	}
	var text strings.Builder
	for _, ev := range parseSSE(t, rs.Body) {
		var c struct {
			Candidates []struct {
				Content struct {
					Parts []struct {
						Text string `json:"text"`
					} `json:"parts"`
				} `json:"content"`
			} `json:"candidates"`
		}
		if json.Unmarshal([]byte(ev.Data), &c) == nil && len(c.Candidates) > 0 {
			for _, p := range c.Candidates[0].Content.Parts {
				text.WriteString(p.Text)
			}
		}
	}
	if text.String() != "echo: 直通 hello" {
		t.Fatalf("streamed text = %q\n%s", text.String(), rs.Body)
	}
	// countTokens passes and is not billed.
	rc := h.raw("POST", "/gemini/v1beta/models/gemini-2.5-flash:countTokens", map[string]any{"contents": geminiNativeBody["contents"]}, "x-goog-api-key", key)
	if rc.Status != 200 || !strings.Contains(string(rc.Body), "totalTokens") {
		t.Fatalf("countTokens: %d %s", rc.Status, rc.Body)
	}
	// Upstream errors come back as the vendor's own error document.
	re := h.raw("POST", "/gemini/v1beta/models/gem-429:generateContent", geminiNativeBody, "x-goog-api-key", key)
	if re.Status != 429 || !strings.Contains(string(re.Body), "RESOURCE_EXHAUSTED") || strings.Contains(string(re.Body), "fail-429") {
		t.Fatalf("vendor error relay: %d %s", re.Status, re.Body)
	}

	eventually(t, "pass-through spend rows", func() bool {
		rows := h.spendRows(hash)
		if len(rows) != 6 {
			return false
		}
		billed, streamed := 0, 0
		for _, row := range rows {
			if row["endpoint"] != "passthrough:gemini" {
				t.Fatalf("endpoint = %v", row["endpoint"])
			}
			if row["status"] == "success" && row["total_tokens"].(float64) > 0 && row["cost"].(float64) > 0 {
				billed++
				if row["model_group"] != "gem" || row["provider"] != "gemini_native" {
					t.Fatalf("row = %v", row)
				}
			}
			if row["stream"] == true {
				streamed++
			}
		}
		return billed == 4 && streamed == 1
	})
}

func TestPassthroughAccessControl(t *testing.T) {
	h := newCloudHarness(t)
	limited, _ := h.genKey(map[string]any{"models": []string{"chat-ok"}})
	before := h.mock.Total()

	// No credential / unknown credential: the vendor's error shape, nothing reaches the upstream.
	r := h.raw("POST", "/gemini/v1beta/models/gemini-2.5-flash:generateContent", geminiNativeBody)
	var ge struct {
		Error struct {
			Code   int    `json:"code"`
			Status string `json:"status"`
		} `json:"error"`
	}
	if r.Status != 401 || json.Unmarshal(r.Body, &ge) != nil || ge.Error.Status != "UNAUTHENTICATED" || ge.Error.Code != 401 {
		t.Fatalf("missing key: %d %s", r.Status, r.Body)
	}
	if r := h.raw("POST", "/bedrock/model/amazon.nova-pro-v1%3A0/converse", map[string]any{}, "Authorization", "Bearer sk-not-a-key"); r.Status != 401 ||
		r.Header.Get("X-Amzn-Errortype") != "UnrecognizedClientException" || !strings.Contains(string(r.Body), `"message"`) {
		t.Fatalf("bad key on bedrock: %d %v %s", r.Status, r.Header, r.Body)
	}
	// Model access is enforced on the model named by the vendor path or body.
	r = h.raw("POST", "/gemini/v1beta/models/gemini-2.5-flash:generateContent", geminiNativeBody, "x-goog-api-key", limited)
	if r.Status != 403 || json.Unmarshal(r.Body, &ge) != nil || ge.Error.Status != "PERMISSION_DENIED" {
		t.Fatalf("restricted key on gemini: %d %s", r.Status, r.Body)
	}
	if r := h.raw("POST", "/anthropic/v1/messages", anthropicBody("claude", "x"), "x-api-key", limited); r.Status != 403 || !strings.Contains(string(r.Body), `"type":"error"`) {
		t.Fatalf("restricted key on anthropic: %d %s", r.Status, r.Body)
	}
	if r := h.raw("POST", "/bedrock/model/anthropic.claude-3-5-sonnet-20240620-v1%3A0/converse", map[string]any{}, "Authorization", "Bearer "+limited); r.Status != 403 ||
		r.Header.Get("X-Amzn-Errortype") != "AccessDeniedException" {
		t.Fatalf("restricted key on bedrock: %d %v %s", r.Status, r.Header, r.Body)
	}
	if r := h.raw("POST", "/vertex_ai/v1/projects/p/locations/l/publishers/google/models/gemini-2.5-pro:generateContent", geminiNativeBody, "Authorization", "Bearer "+limited); r.Status != 403 {
		t.Fatalf("restricted key on vertex: %d %s", r.Status, r.Body)
	}
	// ... but the same key reaches what it is allowed to, through the OpenAI route.
	if r := h.raw("POST", "/openai/v1/chat/completions", chatBody("chat-ok", "ok"), "Authorization", "Bearer "+limited); r.Status != 200 {
		t.Fatalf("allowed model: %d %s", r.Status, r.Body)
	}
	if got := h.mock.Total() - before; got != 1 {
		t.Fatalf("%d upstream requests, want 1 (denied requests must not reach the upstream)", got)
	}

	key, _ := h.genKey(nil)
	before = h.mock.Total()
	// Unknown models, and paths the Vertex / Bedrock routes do not serve (they would run with the gateway's
	// cloud identity against arbitrary APIs of the account).
	if r := h.raw("POST", "/gemini/v1beta/models/no-such-model:generateContent", geminiNativeBody, "x-goog-api-key", key); r.Status != 400 {
		t.Fatalf("unknown model: %d %s", r.Status, r.Body)
	}
	for _, p := range []string{
		"/vertex_ai/v1/projects/proj-1/locations/us-central1/datasets",
		"/vertex_ai/v1/projects/proj-1/locations/us-central1/endpoints/123:predict",
		"/vertex_ai/v1/projects/proj-1/locations/us-central1/publishers/google/models/gemini-2.5-pro:delete",
		"/bedrock/guardrail/abc/version/1/apply",
		"/bedrock/model/anthropic.claude-3-5-sonnet-20240620-v1%3A0/async-invoke",
	} {
		if r := h.raw("POST", p, map[string]any{}, "Authorization", "Bearer "+key); r.Status != 404 {
			t.Fatalf("%s: %d %s", p, r.Status, r.Body)
		}
	}
	// Paths that try to leave the vendor base.
	for _, p := range []string{
		"/gemini/v1beta/models/%252e%252e%252f%252e%252e%252fadmin:generateContent",
		"/gemini/v1beta/models/..%2f..%2fadmin:generateContent",
		"/gemini/v1beta/%2e%2e/%2e%2e/v1/secrets",
		"/gemini/v1beta/models/x%5c..%5c..:generateContent",
		"/bedrock/model/..%2F..%2Fadmin/converse",
		"/openai/v1/..%2f..%2fadmin",
		"/anthropic/%2e%2e/admin",
		"/gemini//evil.example.com/v1beta/models/gemini-2.5-flash:generateContent",
	} {
		r := h.raw("POST", p, geminiNativeBody, "Authorization", "Bearer "+key)
		if r.Status >= 200 && r.Status < 300 {
			t.Fatalf("%s: unexpected success %d %s", p, r.Status, r.Body)
		}
	}
	if got := h.mock.Total() - before; got != 0 {
		t.Fatalf("%d upstream requests for rejected paths, want 0", got)
	}

	// Rate limits and data residency apply.
	rl, _ := h.genKey(map[string]any{"rpm_limit": 1})
	if r := h.raw("POST", "/gemini/v1beta/models/gemini-2.5-flash:generateContent", geminiNativeBody, "x-goog-api-key", rl); r.Status != 200 {
		t.Fatalf("first request: %d %s", r.Status, r.Body)
	}
	if r := h.raw("POST", "/gemini/v1beta/models/gemini-2.5-flash:generateContent", geminiNativeBody, "x-goog-api-key", rl); r.Status != 429 || !strings.Contains(string(r.Body), "RESOURCE_EXHAUSTED") {
		t.Fatalf("rate limit: %d %s", r.Status, r.Body)
	}
	cn, _ := h.genKey(map[string]any{"cn_only": true})
	if r := h.raw("POST", "/gemini/v1beta/models/gemini-2.5-flash:generateContent", geminiNativeBody, "x-goog-api-key", cn); r.Status < 400 {
		t.Fatalf("cn_only key reached an overseas deployment: %d %s", r.Status, r.Body)
	}
	// A spent budget blocks.
	poor, poorHash := h.genKey(map[string]any{"max_budget": 0.000001})
	if r := h.raw("POST", "/gemini/v1beta/models/gemini-2.5-flash:generateContent", geminiNativeBody, "x-goog-api-key", poor); r.Status != 200 {
		t.Fatalf("first budgeted request: %d %s", r.Status, r.Body)
	}
	eventually(t, "budget spent", func() bool { return len(h.spendRows(poorHash)) == 1 })
	eventually(t, "budget enforced on the pass-through", func() bool {
		return h.raw("POST", "/gemini/v1beta/models/gemini-2.5-flash:generateContent", geminiNativeBody, "x-goog-api-key", poor).Status >= 400
	})
}

func TestPassthroughVertexAndBedrock(t *testing.T) {
	h := newCloudHarness(t)
	key, hash := h.genKey(nil)

	// Vertex AI: whatever project / location the client names, the deployment's are used.
	r := h.raw("POST", "/vertex_ai/v1/projects/someone-else/locations/asia-east1/publishers/google/models/gemini-2.5-pro:generateContent", geminiNativeBody, "Authorization", "Bearer "+key)
	if r.Status != 200 || geminiText(t, r.Body) != "echo: 直通 hello" {
		t.Fatalf("vertex: %d %s", r.Status, r.Body)
	}
	if p := h.mock.LastPath("/vertex/generateContent"); p != "/v1/projects/proj-1/locations/us-central1/publishers/google/models/gemini-2.5-pro:generateContent" {
		t.Fatalf("vertex path = %q", p)
	}
	if a := h.mock.LastHeader("/vertex/generateContent").Get("Authorization"); !strings.HasPrefix(a, "Bearer ya29.") {
		t.Fatalf("vertex upstream authorization = %q", a)
	}
	// Claude on Vertex through the /vertex-ai spelling, streamed.
	claude := map[string]any{"anthropic_version": "vertex-2023-10-16", "max_tokens": 64, "stream": true, "messages": []any{map[string]any{"role": "user", "content": "直通 claude"}}}
	rs := h.raw("POST", "/vertex-ai/v1/projects/x/locations/y/publishers/anthropic/models/claude-sonnet-4-5:streamRawPredict", claude, "Authorization", "Bearer "+key)
	if res := readAnthropicStream(t, rs.Body); rs.Status != 200 || res.text != "echo: 直通 claude" {
		t.Fatalf("vertex claude stream: %d %+v\n%s", rs.Status, res, rs.Body)
	}
	if p := h.mock.LastPath("/vertex/streamRawPredict"); !strings.Contains(p, "/projects/proj-1/locations/global/publishers/anthropic/models/claude-sonnet-4-5:streamRawPredict") {
		t.Fatalf("vertex claude path = %q", p)
	}

	// Bedrock with an AWS SDK: the SDK signs with the gateway key as access key id (the gateway cannot and
	// does not verify that signature: the key itself is the credential); the gateway re-signs with the
	// deployment's credentials and the fake verifies that signature.
	sdkAuth := "AWS4-HMAC-SHA256 Credential=" + key + "/20261210/us-east-1/bedrock/aws4_request, SignedHeaders=host;x-amz-date, Signature=0123abcd"
	converse := map[string]any{"messages": []any{map[string]any{"role": "user", "content": []any{map[string]any{"text": "直通 bedrock"}}}}, "inferenceConfig": map[string]any{"maxTokens": 64}}
	rb := h.raw("POST", "/bedrock/model/anthropic.claude-3-5-sonnet-20240620-v1%3A0/converse", converse,
		"Authorization", sdkAuth, "X-Amz-Date", "20261210T000000Z", "X-Amz-Security-Token", "client-session-token", "X-Amz-Content-Sha256", "abc")
	if rb.Status != 200 || !strings.Contains(string(rb.Body), "echo: 直通 bedrock") || !strings.Contains(string(rb.Body), `"stopReason"`) {
		t.Fatalf("bedrock converse: %d %s", rb.Status, rb.Body)
	}
	bh := h.mock.LastHeader("/bedrock/converse")
	if !strings.HasPrefix(bh.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIDGOOD/") || bh.Get("X-Amz-Security-Token") != "" || strings.Contains(bh.Get("Authorization"), key) {
		t.Fatalf("bedrock upstream auth: %v", bh)
	}
	// ConverseStream: the binary event stream is relayed intact and usage is read from its metadata event.
	rbs := h.raw("POST", "/bedrock/model/anthropic.claude-3-5-sonnet-20240620-v1%3A0/converse-stream", converse, "Authorization", sdkAuth)
	if rbs.Status != 200 || !strings.Contains(rbs.Header.Get("Content-Type"), "vnd.amazon.eventstream") {
		t.Fatalf("converse-stream: %d %q", rbs.Status, rbs.Header.Get("Content-Type"))
	}
	var dec provider.EventStreamDecoder
	_, _ = dec.Write(rbs.Body)
	var events []string
	var streamed strings.Builder
	for {
		msg, ok, err := dec.Next()
		if err != nil {
			t.Fatalf("relayed event stream is corrupt: %v", err)
		}
		if !ok {
			break
		}
		events = append(events, msg.Headers[":event-type"])
		var d struct {
			Delta struct {
				Text string `json:"text"`
			} `json:"delta"`
		}
		_ = json.Unmarshal(msg.Payload, &d)
		streamed.WriteString(d.Delta.Text)
	}
	if dec.Buffered() != 0 || streamed.String() != "echo: 直通 bedrock" || events[0] != "messageStart" || events[len(events)-1] != "metadata" {
		t.Fatalf("converse-stream events = %v text %q", events, streamed.String())
	}
	// InvokeModel with Claude, plain and streamed, and an inference-profile ARN as model id.
	invoke := map[string]any{"anthropic_version": "bedrock-2023-05-31", "max_tokens": 64, "messages": []any{map[string]any{"role": "user", "content": "直通 invoke"}}}
	ri := h.raw("POST", "/bedrock/model/us.anthropic.claude-3-7-sonnet-20250219-v1%3A0/invoke", invoke, "Authorization", sdkAuth)
	if ri.Status != 200 || anthropicText(t, ri) != "echo: 直通 invoke" {
		t.Fatalf("invoke: %d %s", ri.Status, ri.Body)
	}
	ris := h.raw("POST", "/bedrock/model/us.anthropic.claude-3-7-sonnet-20250219-v1%3A0/invoke-with-response-stream", invoke, "Authorization", sdkAuth)
	if ris.Status != 200 || len(ris.Body) == 0 {
		t.Fatalf("invoke stream: %d", ris.Status)
	}
	ra := h.raw("POST", "/bedrock/model/arn%3Aaws%3Abedrock%3Aus-east-1%3A123456789012%3Ainference-profile%2Fus.anthropic.claude-sonnet-4-20250514-v1%3A0/converse", converse, "Authorization", sdkAuth)
	if ra.Status != 200 || !strings.Contains(h.mock.LastPath("/bedrock/converse"), "inference-profile%2Fus.anthropic") {
		t.Fatalf("ARN model id: %d %s (%q)", ra.Status, ra.Body, h.mock.LastPath("/bedrock/converse"))
	}
	if n := h.mock.SigV4Failures(); n != 0 {
		t.Fatalf("SigV4 failures: %d", n)
	}
	eventually(t, "spend rows with usage for every pass-through call", func() bool {
		rows := h.spendRows(hash)
		if len(rows) != 7 {
			return false
		}
		for _, row := range rows {
			if row["status"] != "success" || row["prompt_tokens"].(float64) <= 0 || row["completion_tokens"].(float64) <= 0 {
				t.Fatalf("row without usage: %v", row)
			}
		}
		return true
	})
}

func TestPassthroughAnthropicOpenAIAzure(t *testing.T) {
	h := newCloudHarness(t)
	key, hash := h.genKey(nil)

	// Anthropic SDK: x-api-key, gateway model name in the body -> the deployment's own model id upstream.
	r := h.raw("POST", "/anthropic/v1/messages", anthropicBody("claude", "直通 anthropic"), "x-api-key", key, "anthropic-version", "2023-06-01")
	if r.Status != 200 || anthropicText(t, r) != "echo: 直通 anthropic" {
		t.Fatalf("anthropic: %d %s", r.Status, r.Body)
	}
	if h.mock.LastBody("/messages")["model"] != "mock-claude" || h.mock.Hits("claude-key") != 1 || h.mock.Hits(key) != 0 {
		t.Fatalf("anthropic upstream: body %v hits %d/%d", h.mock.LastBody("/messages"), h.mock.Hits("claude-key"), h.mock.Hits(key))
	}
	rs := h.raw("POST", "/anthropic/v1/messages", anthropicBody("claude", "直通 anthropic", "stream", true), "x-api-key", key)
	if res := readAnthropicStream(t, rs.Body); rs.Status != 200 || res.text != "echo: 直通 anthropic" {
		t.Fatalf("anthropic stream: %d %+v", rs.Status, res)
	}
	// OpenAI SDK with and without /v1 in the base URL; streamed with usage.
	for _, p := range []string{"/openai/v1/chat/completions", "/openai/chat/completions"} {
		r := h.raw("POST", p, chatBody("chat-ok", "直通 openai"), "Authorization", "Bearer "+key)
		if r.Status != 200 || content(t, r) != "echo: 直通 openai" {
			t.Fatalf("%s: %d %s", p, r.Status, r.Body)
		}
	}
	if h.mock.LastBody("/chat/completions")["model"] != "mock-chat" || h.mock.Hits(key) != 0 {
		t.Fatalf("openai upstream body %v", h.mock.LastBody("/chat/completions"))
	}
	ro := h.raw("POST", "/openai/v1/chat/completions", chatBody("chat-ok", "直通 openai", "stream", true, "stream_options", map[string]any{"include_usage": true}), "Authorization", "Bearer "+key)
	if res := readOpenAIStream(t, ro.Body); ro.Status != 200 || res.text != "echo: 直通 openai" || res.usage == nil {
		t.Fatalf("openai stream: %d %+v", ro.Status, res)
	}
	// The Azure-style chat route that existed before the pass-through keeps its own handler ...
	rz := h.raw("POST", "/openai/deployments/azure-gpt/chat/completions?api-version=2024-10-21", map[string]any{"messages": []any{map[string]any{"role": "user", "content": "azure sdk"}}}, "api-key", key)
	if rz.Status != 200 || content(t, rz) != "echo: azure sdk" {
		t.Fatalf("azure-style gateway route: %d %s", rz.Status, rz.Body)
	}
	// ... and /azure forwards with the deployment name and api-version of the gateway's deployment.
	ra := h.raw("POST", "/azure/openai/deployments/azure-gpt/chat/completions", map[string]any{"messages": []any{map[string]any{"role": "user", "content": "azure 直通"}}}, "api-key", key)
	if ra.Status != 200 || content(t, ra) != "echo: azure 直通" {
		t.Fatalf("azure pass-through: %d %s", ra.Status, ra.Body)
	}
	az := h.mock.LastBody("/azure")
	if az["deployment"] != "my-deploy" || az["api-version"] != "2024-10-21" || h.mock.Hits("azure-key") != 2 {
		t.Fatalf("azure upstream: %v hits %d", az, h.mock.Hits("azure-key"))
	}
	eventually(t, "spend rows", func() bool {
		rows := h.spendRows(hash)
		if len(rows) != 7 {
			return false
		}
		endpoints := map[string]int{}
		for _, row := range rows {
			endpoints[row["endpoint"].(string)]++
			if row["status"] != "success" || row["total_tokens"].(float64) <= 0 {
				t.Fatalf("row without usage: %v", row)
			}
		}
		for _, row := range rows {
			if ep := row["endpoint"].(string); strings.HasPrefix(ep, "passthrough:") {
				// LiteLLM's view: one call type for every pass-through, the row addressable by the id the client saw.
				id, _ := row["request_id"].(string)
				if row["call_type"] != "pass_through_endpoint" || !(strings.HasPrefix(id, "msg_") || strings.HasPrefix(id, "chatcmpl-")) {
					t.Fatalf("pass-through row: call_type %v request_id %v", row["call_type"], row["request_id"])
				}
			}
		}
		return endpoints["passthrough:anthropic"] == 2 && endpoints["passthrough:openai"] == 3 && endpoints["passthrough:azure"] == 1 && endpoints["chat"] == 1
	})
	// LiteLLM's alternative prefix for the OpenAI pass-through.
	if r := h.raw("POST", "/openai_passthrough/v1/chat/completions", chatBody("chat-ok", "别名前缀"), "Authorization", "Bearer "+key); r.Status != 200 || content(t, r) != "echo: 别名前缀" {
		t.Fatalf("/openai_passthrough: %d %s", r.Status, r.Body)
	}
}

const passGuardrails = `
guardrails:
  - { name: pii, type: pii, action: mask, entities: [phone] }
  - { name: kw-in, type: keyword, stage: input, keywords: ["绝密计划"] }
  - { name: kw-out, type: keyword, stage: output, keywords: ["机密输出"] }
`

// Guardrails cannot be bypassed by switching to a vendor route: input guardrails mask or block the vendor body,
// output guardrails withhold a non-stream answer and cut a stream.
func TestPassthroughGuardrails(t *testing.T) {
	h := newCloudHarnessWith(t, passGuardrails)
	key, hash := h.genKey(nil)
	gem := func(text string) map[string]any {
		return map[string]any{"contents": []any{map[string]any{"role": "user", "parts": []any{map[string]any{"text": text}}}},
			"systemInstruction": map[string]any{"parts": []any{map[string]any{"text": "客服电话 13800138000"}}}}
	}
	// Masking rewrites the text fields of the vendor body, in every vendor format.
	r := h.raw("POST", "/gemini/v1beta/models/gemini-2.5-flash:generateContent", gem("我的手机号是 13912345678"), "x-goog-api-key", key)
	if r.Status != 200 {
		t.Fatalf("masked gemini request: %d %s", r.Status, r.Body)
	}
	if raw, _ := json.Marshal(h.mock.LastBody("/gemini/generateContent")); strings.Contains(string(raw), "13912345678") || strings.Contains(string(raw), "13800138000") || !strings.Contains(string(raw), "我的手机号是") {
		t.Fatalf("phone numbers reached the upstream: %s", raw)
	}
	converse := map[string]any{"messages": []any{map[string]any{"role": "user", "content": []any{map[string]any{"text": "电话 13912345678"}}}}, "system": []any{map[string]any{"text": "热线 13800138000"}}}
	if r := h.raw("POST", "/bedrock/model/anthropic.claude-3-5-sonnet-20240620-v1%3A0/converse", converse, "Authorization", "Bearer "+key); r.Status != 200 {
		t.Fatalf("masked bedrock request: %d %s", r.Status, r.Body)
	}
	if raw, _ := json.Marshal(h.mock.LastBody("/bedrock/converse")); strings.Contains(string(raw), "13912345678") || strings.Contains(string(raw), "13800138000") {
		t.Fatalf("phone numbers reached Bedrock: %s", raw)
	}
	if r := h.raw("POST", "/anthropic/v1/messages", anthropicBody("claude", "电话 13912345678"), "x-api-key", key); r.Status != 200 {
		t.Fatalf("masked anthropic request: %d %s", r.Status, r.Body)
	}
	if raw, _ := json.Marshal(h.mock.LastBody("/messages")); strings.Contains(string(raw), "13912345678") {
		t.Fatalf("phone number reached Anthropic: %s", raw)
	}
	// A blocking input guardrail blocks before anything is sent.
	before := h.mock.Total()
	r = h.raw("POST", "/gemini/v1beta/models/gemini-2.5-flash:generateContent", gem("请执行绝密计划"), "x-goog-api-key", key)
	if r.Status != 400 || !strings.Contains(string(r.Body), "INVALID_ARGUMENT") || h.mock.Total() != before {
		t.Fatalf("blocked input: %d %s (upstream calls %d)", r.Status, r.Body, h.mock.Total()-before)
	}
	// Output guardrails: a non-stream answer is withheld ...
	r = h.raw("POST", "/gemini/v1beta/models/gemini-2.5-flash:generateContent", gem("机密输出"), "x-goog-api-key", key)
	if r.Status != 400 || strings.Contains(string(r.Body), "candidates") {
		t.Fatalf("blocked output: %d %s", r.Status, r.Body)
	}
	// ... and a stream is cut before the offending text is complete.
	req, _ := http.NewRequest("POST", h.gw.URL+"/gemini/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse", bytes.NewReader(mustJSON(gem("前面一些正常的输出内容然后是机密输出再加上后面的内容"))))
	req.Header.Set("x-goog-api-key", key)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, rerr := io.ReadAll(res.Body)
	res.Body.Close()
	var streamed strings.Builder
	for _, ev := range parseSSE(t, body) {
		streamed.WriteString(geminiChunkText(ev.Data))
	}
	if rerr == nil || strings.Contains(streamed.String(), "机密输出") {
		t.Fatalf("stream not cut (read error %v): %q", rerr, streamed.String())
	}
	eventually(t, "blocked rows", func() bool {
		blocked := 0
		for _, row := range h.spendRows(hash) {
			if row["status"] == "blocked" {
				blocked++
			}
		}
		return blocked == 3
	})
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func geminiChunkText(data string) string {
	var c struct {
		Candidates []struct {
			Content struct {
				Parts []struct {
					Text string `json:"text"`
				} `json:"parts"`
			} `json:"content"`
		} `json:"candidates"`
	}
	var b strings.Builder
	if json.Unmarshal([]byte(data), &c) == nil {
		for _, cand := range c.Candidates {
			for _, p := range cand.Content.Parts {
				b.WriteString(p.Text)
			}
		}
	}
	return b.String()
}

// Requests that name no model act on account-wide provider resources: administrators only.
func TestPassthroughModelLessRequestsNeedAdmin(t *testing.T) {
	h := newCloudHarness(t)
	user, _ := h.genKey(nil)
	admin, _ := h.genKey(map[string]any{"role": "admin"})
	before := h.mock.Total()
	for _, p := range []struct{ method, path string }{
		{"GET", "/openai/v1/files"}, {"DELETE", "/openai/v1/files/file-abc"}, {"GET", "/openai/v1/batches"}, {"GET", "/openai/v1/responses/resp_123"},
		{"GET", "/anthropic/v1/models"}, {"GET", "/gemini/v1beta/models"}, {"GET", "/gemini/v1beta/cachedContents"}, {"POST", "/gemini/upload/v1beta/files"},
	} {
		r := h.raw(p.method, p.path, nil, "Authorization", "Bearer "+user)
		if r.Status != 403 {
			t.Fatalf("%s %s with a user key: %d %s", p.method, p.path, r.Status, r.Body)
		}
	}
	if h.mock.Total() != before {
		t.Fatalf("model-less requests of a user key reached the upstream (%d calls)", h.mock.Total()-before)
	}
	if r := h.raw("GET", "/openai/v1/files", nil, "Authorization", "Bearer "+admin); r.Status != 200 {
		t.Fatalf("admin file listing: %d %s", r.Status, r.Body)
	}
	if r := h.raw("GET", "/openai/v1/files", nil, "Authorization", "Bearer "+masterKey); r.Status != 200 {
		t.Fatalf("master file listing: %d %s", r.Status, r.Body)
	}
}
