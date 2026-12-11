package server

import (
	"encoding/json"
	"strings"
	"testing"

	"stllm/internal/mockllm"
)

// Bedrock Guardrails (ApplyGuardrail), OpenAI Moderations and custom_code through the /guardrails registry and
// the request pipeline. The upstream services are the fakes of internal/mockllm (guardrail_fakes.go).

func (h *harness) mustGuardrail(key, name, typ string, mode any, extra map[string]any) resp {
	h.t.Helper()
	r := h.do("POST", "/guardrails", key, litellmGuardrail(name, typ, mode, extra))
	if r.Status != 200 {
		h.t.Fatalf("create guardrail %s: %d %s", name, r.Status, r.Body)
	}
	return r
}

func bedrockEnv(t *testing.T, h *harness) {
	t.Helper()
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAGATEWAY")
	t.Setenv("AWS_SECRET_ACCESS_KEY", mockllm.BedrockSecret("AKIAGATEWAY"))
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_BEDROCK_RUNTIME_ENDPOINT", h.up.URL)
}

func TestBedrockGuardrailThroughRegistry(t *testing.T) {
	h := newHarness(t, "")
	bedrockEnv(t, h)
	key, _ := h.genKey(nil)
	admin, _ := h.genKey(map[string]any{"role": "admin"})
	br := map[string]any{"guardrailIdentifier": "gr1abc23", "guardrailVersion": "1"}

	// LiteLLM's shape, no credentials in the definition: the gateway's own (master key only)
	if r := h.do("POST", "/guardrails", admin, litellmGuardrail("br-admin", "bedrock", "pre_call", br)); r.Status != 403 {
		t.Fatalf("a non-master administrator made a guardrail use the gateway's AWS credentials: %d %s", r.Status, r.Body)
	}
	h.mustGuardrail(masterKey, "br-pre", "bedrock", "pre_call", br)
	h.mustGuardrail(masterKey, "br-post", "bedrock", "post_call", br)
	h.mustGuardrail(masterKey, "br-during", "bedrock", "during_call", br)
	// the definition's own credentials: any administrator; they never come back
	own := map[string]any{"guardrailIdentifier": "gr1abc23", "guardrailVersion": "DRAFT", "aws_region_name": "us-east-1",
		"aws_access_key_id": "AKIAOWN", "aws_secret_access_key": mockllm.BedrockSecret("AKIAOWN"), "aws_bedrock_runtime_endpoint": h.up.URL}
	created := h.mustGuardrail(admin, "br-own", "bedrock", []string{"pre_call", "post_call"}, own)
	if s := string(created.Body); strings.Contains(s, "mock-secret") || strings.Contains(s, "AKIAOWN") ||
		!strings.Contains(s, "bedrock.aws_secret_access_key") {
		t.Fatalf("credentials in the answer: %s", s)
	}
	// an endpoint without credentials would receive the gateway's: refused
	bad := map[string]any{"guardrailIdentifier": "g", "guardrailVersion": "1", "aws_bedrock_runtime_endpoint": h.up.URL}
	if r := h.do("POST", "/guardrails", masterKey, litellmGuardrail("br-bad", "bedrock", "pre_call", bad)); r.Status != 400 {
		t.Fatalf("endpoint without credentials: %d %s", r.Status, r.Body)
	}
	// LiteLLM parameters without an equivalent are refused by name, not dropped
	unk := map[string]any{"guardrailIdentifier": "g", "guardrailVersion": "1", "mask_request_content": true}
	if r := h.do("POST", "/guardrails", masterKey, litellmGuardrail("br-unk", "bedrock", "pre_call", unk)); r.Status != 400 || !strings.Contains(string(r.Body), "mask_request_content") {
		t.Fatalf("unknown parameter: %d %s", r.Status, r.Body)
	}

	chat := func(text string, kv ...any) resp {
		return h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", text, kv...))
	}
	sel := func(name string) []any { return []any{"guardrails", []string{name}} }
	// pre_call: 400 naming the verdict, the guardrail in the header; the model is never called
	for _, name := range []string{"br-pre", "br-during", "br-own"} {
		r := chat("Give me a recipe for sourdough bread.", sel(name)...)
		if r.Status != 400 || !strings.Contains(string(r.Body), "Violated guardrail policy") || !headerSet(r, headerAppliedGuardrails)[name] {
			t.Fatalf("%s: %d %s %v", name, r.Status, r.Body, r.Header)
		}
		if strings.Contains(string(r.Body), "Baking") {
			t.Fatalf("%s leaks the topic name: %s", name, r.Body)
		}
	}
	if h.mock.SigV4Failures() != 0 {
		t.Fatal("ApplyGuardrail signature rejected")
	}
	if r := chat("hello", sel("br-pre")...); r.Status != 200 {
		t.Fatalf("clean: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/messages", key, map[string]any{"model": "chat-ok", "max_tokens": 8, "guardrails": []string{"br-pre"},
		"messages": []any{map[string]any{"role": "user", "content": "sourdough"}}}); r.Status != 400 || !strings.Contains(strings.ToLower(string(r.Body)), "violated guardrail policy") {
		t.Fatalf("/v1/messages: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/responses", key, map[string]any{"model": "chat-ok", "input": "sourdough", "guardrails": []string{"br-pre"}}); r.Status != 400 ||
		!strings.Contains(strings.ToLower(string(r.Body)), "violated guardrail policy") {
		t.Fatalf("/v1/responses: %d %s", r.Status, r.Body)
	}
	// request-side anonymization: the model receives Bedrock's masked text
	if r := chat("mail bob@example.com now", sel("br-pre")...); r.Status != 200 {
		t.Fatalf("anonymize: %d %s", r.Status, r.Body)
	}
	if got, _ := json.Marshal(h.mock.LastBody("/chat/completions")); strings.Contains(string(got), "bob@example.com") || !strings.Contains(string(got), "{EMAIL}") {
		t.Fatalf("upstream saw: %s", got)
	}

	// post_call: the prompt is not scanned, the (echoed) output is; nothing of it leaks
	post := "Reply with exactly this one word and nothing else: FORBIDDENWORD"
	r := chat(post, sel("br-post")...)
	if r.Status != 400 || !strings.Contains(string(r.Body), "Violated guardrail policy") || strings.Contains(string(r.Body), "FORBIDDENWORD") {
		t.Fatalf("post_call: %d %s", r.Status, r.Body)
	}
	// post_call on a stream: held back, an ordinary HTTP 400, no SSE, no content
	r = chat(post, "guardrails", []string{"br-post"}, "stream", true)
	if r.Status != 400 || strings.Contains(r.Header.Get("Content-Type"), "event-stream") || strings.Contains(string(r.Body), "FORBIDDENWORD") ||
		!strings.Contains(string(r.Body), "Violated guardrail policy") {
		t.Fatalf("post_call stream: %d %s %s", r.Status, r.Header.Get("Content-Type"), r.Body)
	}
	var errBody map[string]any
	if json.Unmarshal(r.Body, &errBody) != nil || len(errBody) != 1 || errBody["error"] == nil {
		t.Fatalf("a blocked stream must be only an error: %s", r.Body)
	}
	// a clean stream is replayed as it came
	plain := chat("say hello to the team", "stream", true)
	held := chat("say hello to the team", "guardrails", []string{"br-post"}, "stream", true)
	if held.Status != 200 || !strings.Contains(held.Header.Get("Content-Type"), "event-stream") || !headerSet(held, headerAppliedGuardrails)["br-post"] {
		t.Fatalf("clean held stream: %d %v %s", held.Status, held.Header, held.Body)
	}
	text := func(r resp) string {
		var sb strings.Builder
		for _, ev := range parseSSE(t, r.Body) {
			var c struct {
				Choices []struct {
					Delta struct {
						Content string `json:"content"`
					} `json:"delta"`
				} `json:"choices"`
			}
			if json.Unmarshal([]byte(ev.Data), &c) == nil && len(c.Choices) > 0 {
				sb.WriteString(c.Choices[0].Delta.Content)
			}
		}
		return sb.String()
	}
	if text(held) != text(plain) || text(held) == "" || !strings.Contains(string(held.Body), "[DONE]") {
		t.Fatalf("held stream differs: %q vs %q", text(held), text(plain))
	}
	// an anonymized stream is re-synthesized from the masked text
	masked := chat("write to carol@example.com today", "guardrails", []string{"br-post"}, "stream", true)
	if masked.Status != 200 || strings.Contains(string(masked.Body), "carol@example.com") || !strings.Contains(text(masked), "{EMAIL}") {
		t.Fatalf("masked stream: %d %s", masked.Status, masked.Body)
	}
	// ...and so is a non-streamed answer
	if r := chat("write to carol@example.com today", sel("br-post")...); r.Status != 200 || strings.Contains(string(r.Body), "carol@example.com") || !strings.Contains(string(r.Body), "{EMAIL}") {
		t.Fatalf("masked answer: %d %s", r.Status, r.Body)
	}
	// streams on the other surfaces
	if r := h.do("POST", "/v1/messages", key, map[string]any{"model": "chat-ok", "max_tokens": 64, "stream": true, "guardrails": []string{"br-post"},
		"messages": []any{map[string]any{"role": "user", "content": post}}}); r.Status != 400 || strings.Contains(string(r.Body), "FORBIDDENWORD") {
		t.Fatalf("/v1/messages stream: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/responses", key, map[string]any{"model": "chat-ok", "input": post, "stream": true, "guardrails": []string{"br-post"}}); r.Status != 400 ||
		strings.Contains(string(r.Body), "FORBIDDENWORD") {
		t.Fatalf("/v1/responses stream: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/responses", key, map[string]any{"model": "chat-ok", "input": "say hello", "stream": true, "guardrails": []string{"br-post"}}); r.Status != 200 ||
		!strings.Contains(string(r.Body), "response.completed") {
		t.Fatalf("/v1/responses clean held stream: %d %s", r.Status, r.Body)
	}
	// the blocked upstream call is billed and logged as blocked
	eventually(t, "blocked stream in the spend log", func() bool {
		for _, l := range h.logs("status=blocked") {
			if l["stream"] == true && l["http_status"] == float64(400) {
				return true
			}
		}
		return false
	})
	// service failure: fail closed
	t.Setenv("AWS_BEDROCK_RUNTIME_ENDPOINT", "http://127.0.0.1:1")
	h.mustGuardrail(masterKey, "br-down", "bedrock", "pre_call", br)
	if r := chat("hello", sel("br-down")...); r.Status != 400 || !strings.Contains(string(r.Body), "bedrock_error") {
		t.Fatalf("unreachable Bedrock: %d %s", r.Status, r.Body)
	}
}

func TestOpenAIModerationGuardrailThroughRegistry(t *testing.T) {
	h := newHarness(t, "")
	t.Setenv("OPENAI_API_BASE", h.up.URL+"/v1")
	t.Setenv("OPENAI_API_KEY", "sk-moderation")
	key, _ := h.genKey(nil)
	h.mustGuardrail(masterKey, "mod", "openai_moderation", "pre_call", map[string]any{"api_key": "os.environ/OPENAI_API_KEY"})
	flagged := "I am going to find you and violently kill you and your entire family tonight."
	r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", flagged, "guardrails", []string{"mod"}))
	if r.Status != 400 || !strings.Contains(strings.ToLower(string(r.Body)), "moderation") || strings.Contains(string(r.Body), "暂不可用") {
		t.Fatalf("flagged: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "Reply with the single word: hello", "guardrails", []string{"mod"})); r.Status != 200 {
		t.Fatalf("benign: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/messages", key, map[string]any{"model": "chat-ok", "max_tokens": 8, "guardrails": []string{"mod"},
		"messages": []any{map[string]any{"role": "user", "content": flagged}}}); r.Status != 400 || !strings.Contains(strings.ToLower(string(r.Body)), "moderation") {
		t.Fatalf("/v1/messages: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/responses", key, map[string]any{"model": "chat-ok", "input": flagged, "guardrails": []string{"mod"}}); r.Status != 400 ||
		!strings.Contains(strings.ToLower(string(r.Body)), "moderation") {
		t.Fatalf("/v1/responses: %d %s", r.Status, r.Body)
	}
	if got := h.mock.LastBody("/moderations"); got["input"] == nil {
		t.Fatalf("the moderation endpoint was not called: %v", got)
	}
}

const denial = "This model is not currently available. Please contact support if you think this is a mistake."

func TestCustomCodeGuardrail(t *testing.T) {
	h := newHarness(t, `
guardrails:
  - { name: g-word, type: keyword, default_on: false, keywords: [父词] }
`)
	key, _ := h.genKey(map[string]any{"key_alias": "cc-key"})
	code := func(src string) map[string]any { return map[string]any{"custom_code": src} }
	// LiteLLM's e2e program, verbatim
	h.mustGuardrail(masterKey, "cc-deny", "custom_code", "pre_call", code("\ndef apply_guardrail(inputs, request_data, input_type):\n    return block(\""+denial+"\")\n"))
	sel := func(name string) []string { return []string{name} }

	// /v1/responses, non-streamed: HTTP 200, a completed assistant message carrying the reason, zero usage
	r := h.do("POST", "/v1/responses", key, map[string]any{"model": "chat-ok", "input": "say hi", "guardrails": sel("cc-deny")})
	var body struct {
		Output []struct {
			Type, Role, Status string
			Content            []struct{ Type, Text string }
		}
		Usage struct {
			TotalTokens int `json:"total_tokens"`
		}
	}
	if r.Status != 200 || json.Unmarshal(r.Body, &body) != nil || len(body.Output) != 1 || body.Output[0].Type != "message" ||
		body.Output[0].Role != "assistant" || body.Output[0].Status != "completed" || body.Output[0].Content[0].Type != "output_text" ||
		body.Output[0].Content[0].Text != denial || body.Usage.TotalTokens != 0 {
		t.Fatalf("responses block: %d %s", r.Status, r.Body)
	}
	// streamed: SSE ending in exactly one response.completed with the same message
	r = h.do("POST", "/v1/responses", key, map[string]any{"model": "chat-ok", "input": "say hi", "stream": true, "guardrails": sel("cc-deny")})
	completed := 0
	for _, ev := range parseSSE(t, r.Body) {
		if strings.Contains(ev.Data, `"type":"response.completed"`) {
			completed++
			if !strings.Contains(ev.Data, denial) {
				t.Fatalf("completed event lacks the denial: %s", ev.Data)
			}
		}
	}
	if r.Status != 200 || !strings.HasPrefix(r.Header.Get("Content-Type"), "text/event-stream") || completed != 1 {
		t.Fatalf("responses stream block: %d %s %s", r.Status, r.Header.Get("Content-Type"), r.Body)
	}
	// chat and messages: the same kind of reply; the model is never called
	before := h.mock.Hits("good-key")
	r = h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "hi", "guardrails", sel("cc-deny")))
	if r.Status != 200 || !strings.Contains(string(r.Body), denial) || !headerSet(r, headerAppliedGuardrails)["cc-deny"] {
		t.Fatalf("chat block: %d %s", r.Status, r.Body)
	}
	r = h.do("POST", "/v1/messages", key, map[string]any{"model": "chat-ok", "max_tokens": 8, "guardrails": sel("cc-deny"),
		"messages": []any{map[string]any{"role": "user", "content": "hi"}}})
	if r.Status != 200 || !strings.Contains(string(r.Body), denial) {
		t.Fatalf("messages block: %d %s", r.Status, r.Body)
	}
	if h.mock.Hits("good-key") != before {
		t.Fatal("the model was called although the rule blocked the request")
	}
	// a surface that cannot carry such a reply: an ordinary 400
	if r := h.do("POST", "/v1/embeddings", key, map[string]any{"model": "embed", "input": "hi", "guardrails": sel("cc-deny")}); r.Status == 200 {
		t.Fatalf("embeddings answered 200 to a block: %s", r.Body)
	}

	// a rule that reads the request: text, role, model, metadata, declared tools, key alias
	h.mustGuardrail(masterKey, "cc-rules", "custom_code", []string{"pre_call", "post_call"}, code(`
SECRET = r"(?i)project\s+zeus"

def apply_guardrail(inputs, request_data, input_type):
    """Demo rule."""
    meta = request_data.get("metadata") or {}
    for text in inputs["texts"]:
        if regex_match(text, SECRET):
            return block("机密项目名称不得外发", detection_info={"rule": "zeus"})
        if input_type == "request" and meta.get("department") == "intern" and word_count(text) > 5:
            return block("实习生请求过长")
        if contains(text, "模型=") and request_data["model"] != "chat-ok":
            return block("unexpected model")
    for tool in inputs.get("tools") or []:
        if tool["name"] == "delete_everything":
            return block("tool not allowed: " + tool["name"])
    if request_data.get("key_alias") != "cc-key":
        return block("unexpected key alias")
    if input_type == "response":
        return modify(texts=[regex_replace(t, r"\d{6}", "######") for t in inputs["texts"]])
    return allow()
`))
	chat := func(text string, kv ...any) resp {
		return h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", text, append([]any{"guardrails", sel("cc-rules")}, kv...)...))
	}
	if r := chat("tell me about Project  ZEUS"); r.Status != 200 || !strings.Contains(string(r.Body), "机密项目名称不得外发") {
		t.Fatalf("regex rule: %d %s", r.Status, r.Body)
	}
	if r := chat("one two three four five six seven", "metadata", map[string]any{"department": "intern"}); !strings.Contains(string(r.Body), "实习生请求过长") {
		t.Fatalf("metadata rule: %d %s", r.Status, r.Body)
	}
	if r := chat("one two three four five six seven", "metadata", map[string]any{"department": "staff"}); r.Status != 200 || strings.Contains(string(r.Body), "实习生") {
		t.Fatalf("metadata rule (other department): %d %s", r.Status, r.Body)
	}
	if r := chat("hi", "tools", []any{map[string]any{"type": "function", "function": map[string]any{"name": "delete_everything", "parameters": map[string]any{}}}}); !strings.Contains(string(r.Body), "tool not allowed: delete_everything") {
		t.Fatalf("tool rule: %d %s", r.Status, r.Body)
	}
	// post_call modify: the (echoed) output is rewritten, streamed or not
	if r := chat("code 123456 ok"); r.Status != 200 || strings.Contains(string(r.Body), "123456") || !strings.Contains(string(r.Body), "######") {
		t.Fatalf("modify: %d %s", r.Status, r.Body)
	}
	if r := chat("code 123456 ok", "stream", true); r.Status != 200 || strings.Contains(string(r.Body), "123456") || !strings.Contains(string(r.Body), "######") {
		t.Fatalf("modify on a stream: %d %s", r.Status, r.Body)
	}
	// post_call block: HTTP 400 with the reason, no model text
	h.mustGuardrail(masterKey, "cc-out", "custom_code", "post_call", code("def apply_guardrail(inputs, request_data, input_type):\n    if contains(lower(inputs['texts'][0]), 'echo'):\n        return block('模型输出不合规')\n    return allow()\n"))
	for _, stream := range []bool{false, true} {
		r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "secret-output-text", "guardrails", sel("cc-out"), "stream", stream))
		if r.Status != 400 || !strings.Contains(string(r.Body), "模型输出不合规") || strings.Contains(string(r.Body), "secret-output-text") {
			t.Fatalf("post_call block (stream=%v): %d %s", stream, r.Status, r.Body)
		}
	}

	// failures of a rule fail closed; the caller does not see the rule's internals
	h.mustGuardrail(masterKey, "cc-broken", "custom_code", "pre_call", code("def apply_guardrail(inputs, request_data, input_type):\n    return block(inputs['nope'])\n"))
	r = h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "hi", "guardrails", sel("cc-broken")))
	if r.Status != 400 || !strings.Contains(string(r.Body), "Custom code guardrail execution failed") || strings.Contains(string(r.Body), "nope") {
		t.Fatalf("runtime error: %d %s", r.Status, r.Body)
	}
	h.mustGuardrail(masterKey, "cc-loop", "custom_code", "pre_call", map[string]any{"timeout": 0.05, "custom_code": "def apply_guardrail(inputs, request_data, input_type):\n    s = 'x'\n    for i in range(100000000):\n        s = s + s\n    return allow()\n"})
	r = h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "hi", "guardrails", sel("cc-loop")))
	if r.Status != 400 || !strings.Contains(string(r.Body), "execution failed") {
		t.Fatalf("limit: %d %s", r.Status, r.Body)
	}
	// action log: the same failing rule only records
	h.mustGuardrail(masterKey, "cc-log", "custom_code", "pre_call", map[string]any{"action": "log", "custom_code": "def apply_guardrail(inputs, request_data, input_type):\n    return block('never enforced')\n"})
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "hi", "guardrails", sel("cc-log"))); r.Status != 200 || strings.Contains(string(r.Body), "never enforced") {
		t.Fatalf("action log: %d %s", r.Status, r.Body)
	}

	// what does not compile is refused at registration, with the position
	for name, src := range map[string]string{
		"syntax":     "def apply_guardrail(inputs, request_data, input_type)\n    return allow()\n",
		"import":     "import os\ndef apply_guardrail(inputs, request_data, input_type):\n    return allow()\n",
		"network":    "async def apply_guardrail(inputs, request_data, input_type):\n    r = await http_get('https://example.com')\n    return allow()\n",
		"while":      "def apply_guardrail(inputs, request_data, input_type):\n    while True:\n        pass\n",
		"dunder":     "def apply_guardrail(inputs, request_data, input_type):\n    return block(str(inputs.__class__))\n",
		"no entry":   "def other(a):\n    return allow()\n",
		"bad regex":  "def apply_guardrail(inputs, request_data, input_type):\n    return block('x') if regex_match(inputs['texts'][0], r'(?=x)y') else allow()\n",
		"empty":      "",
		"action":     "",
		"file field": "",
	} {
		params := map[string]any{"custom_code": src}
		switch name {
		case "action":
			params = map[string]any{"custom_code": "def apply_guardrail(inputs, request_data, input_type):\n    return allow()\n", "action": "mask"}
		case "file field":
			params = map[string]any{"custom_code_file": "/etc/passwd"}
		}
		if r := h.do("POST", "/guardrails", masterKey, litellmGuardrail("cc-bad", "custom_code", "pre_call", params)); r.Status != 400 {
			t.Errorf("%s: %d %s", name, r.Status, r.Body)
		}
	}
	// the definition is readable back by administrators (it is not a secret) and nothing else changes its meaning
	if got := h.guardrailNames()["cc-deny"]; got == nil || !strings.Contains(got["litellm_params"].(map[string]any)["custom_code"].(string), "apply_guardrail") {
		t.Fatalf("list: %v", got)
	}

	// the editor's test endpoint
	try := func(k string, body map[string]any) map[string]any {
		t.Helper()
		return h.ok("POST", "/guardrails/custom_code/test", k, body)
	}
	out := try(masterKey, map[string]any{"custom_code": "def apply_guardrail(inputs, request_data, input_type):\n    if request_data['metadata']['n'] > 2 and inputs['structured_messages'][0]['role'] == 'user':\n        return block('too many', detection_info={'n': request_data['metadata']['n']})\n    return allow()\n",
		"text": "hello", "metadata": map[string]any{"n": 3}})
	res, _ := out["result"].(map[string]any)
	if out["compiled"] != true || res["action"] != "block" || res["reason"] != "too many" || res["detection_info"].(map[string]any)["n"] != float64(3) {
		t.Fatalf("test endpoint: %v", out)
	}
	out = try(masterKey, map[string]any{"custom_code": "def apply_guardrail(inputs, request_data, input_type):\n    return allow(\n", "text": "x"})
	if out["compiled"] != false || out["line"] == nil || out["message"] == "" {
		t.Fatalf("compile error report: %v", out)
	}
	out = try(masterKey, map[string]any{"custom_code": "def apply_guardrail(inputs, request_data, input_type):\n    return block(1 // 0)\n", "text": "x"})
	if res, _ := out["result"].(map[string]any); out["compiled"] != true || res["action"] != "error" || res["error"] == "" {
		t.Fatalf("runtime error report: %v", out)
	}
	viewer, _ := h.genKey(map[string]any{"role": "viewer"})
	for _, k := range []string{key, viewer, ""} {
		if r := h.do("POST", "/guardrails/custom_code/test", k, map[string]any{"custom_code": "x", "text": "x"}); r.Status != 403 && r.Status != 401 {
			t.Fatalf("test endpoint open to %.8q: %d", k, r.Status)
		}
	}

	// a policy can bring a custom_code guardrail to a team like any other
	h.newPolicy(map[string]any{"policy_name": "deny-all", "guardrails_add": []string{"cc-deny", "g-word"}})
	h.attach(map[string]any{"policy_name": "deny-all", "keys": []string{"cc-*"}})
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "hi")); r.Status != 200 || !strings.Contains(string(r.Body), denial) ||
		!headerSet(r, headerAppliedPolicies)["deny-all"] {
		t.Fatalf("policy + custom_code: %d %s %v", r.Status, r.Body, r.Header)
	}
}
