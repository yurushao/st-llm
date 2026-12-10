package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"stllm/internal/mockllm"
)

// End-to-end tests of the native cloud adapters (Gemini API, Vertex AI, Bedrock) against the strict fakes in
// internal/mockllm. Nothing here talks to a real cloud service.

const cloudARN = "arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.anthropic.claude-sonnet-4-20250514-v1:0"

const cloudConfig = `
general:
  master_key: ` + masterKey + `
  secret_key: test-secret-key-0123456789abcdef
  database_url: sqlite://%[2]s/stllm.db
  allow_loopback_model_endpoints: true
  auth_cache_ttl: 50ms
router:
  num_retries: 2
  retry_backoff: 1ms
  max_retry_backoff: 5ms
  cooldown_time: 200ms
  fallbacks:
    br-fail: [chat-ok]
  context_window_fallbacks:
    gem-small: [chat-ok]
    br-small: [chat-ok]
logging: { level: error }
model_list:
  - model_name: chat-ok
    params: { model: custom/mock-chat, api_base: %[1]s/v1, api_key: good-key }
  - model_name: claude
    params: { model: custom_anthropic/mock-claude, api_base: %[1]s, api_key: claude-key }
  - model_name: azure-gpt
    params: { model: azure/my-deploy, api_base: %[1]s, api_key: azure-key, api_version: "2024-10-21" }
  - model_name: gem
    params: { model: gemini_native/gemini-2.5-flash, api_base: %[1]s/v1beta, api_key: gem-key }
    model_info: { input_cost_per_mtok: 1000, output_cost_per_mtok: 2000 }
  - model_name: gem3
    params: { model: gemini_native/gemini-3-flash-preview, api_base: %[1]s, api_key: gem3-key }
  - model_name: gem-embed
    params: { model: gemini_native/gemini-embedding-001, api_base: %[1]s, api_key: gem-key }
    model_info: { mode: embedding, input_cost_per_mtok: 100 }
  - model_name: gem-429
    params: { model: gemini_native/gemini-2.5-flash, api_base: %[1]s, api_key: fail-429 }
  - model_name: gem-badkey
    params: { model: gemini_native/gemini-2.5-flash, api_base: %[1]s, api_key: fail-401 }
  - model_name: gem-small
    params: { model: gemini_native/gemini-2.5-flash, api_base: %[1]s, api_key: fail-context }
  - model_name: gem-blocked
    params: { model: gemini_native/gemini-2.5-flash, api_base: %[1]s, api_key: fail-policy }
  - model_name: vx
    params: { model: vertex_ai/gemini-2.5-pro, api_base: %[1]s, vertex_project: proj-1, vertex_location: us-central1, vertex_credentials: %[3]s }
    model_info: { input_cost_per_mtok: 1000, output_cost_per_mtok: 2000 }
  - model_name: vx-embed
    params: { model: vertex_ai/text-embedding-005, api_base: %[1]s, vertex_project: proj-1, vertex_credentials: %[3]s }
    model_info: { mode: embedding }
  - model_name: vx-claude
    params: { model: vertex_ai/claude-sonnet-4-5, api_base: %[1]s, vertex_project: proj-1, vertex_location: global, vertex_credentials: '%[4]s' }
  - model_name: vx-meta
    params: { model: vertex_ai/gemini-2.5-flash, api_base: %[1]s, vertex_project: proj-meta, vertex_location: europe-west4 }
  - model_name: br
    params: { model: "bedrock/anthropic.claude-3-5-sonnet-20240620-v1:0", api_base: %[1]s, aws_region_name: us-east-1, aws_access_key_id: AKIDGOOD, aws_secret_access_key: %[5]s }
    model_info: { input_cost_per_mtok: 1000, output_cost_per_mtok: 2000 }
  - model_name: br-arn
    params: { model: "bedrock/` + cloudARN + `", api_base: %[1]s, aws_access_key_id: ASIATEMP, aws_secret_access_key: %[6]s, aws_session_token: "%[7]s" }
  - model_name: br-key
    params: { model: "bedrock/converse/amazon.nova-pro-v1:0", api_base: %[1]s, aws_region_name: us-west-2, api_key: bedrock-api-key }
  - model_name: br-claude
    params: { model: "bedrock/invoke/us.anthropic.claude-3-7-sonnet-20250219-v1:0", api_base: %[1]s, aws_region_name: us-east-1, aws_access_key_id: AKIDGOOD, aws_secret_access_key: %[5]s }
  - model_name: br-embed
    params: { model: "bedrock/amazon.titan-embed-text-v2:0", api_base: %[1]s, aws_region_name: us-east-1, aws_access_key_id: AKIDGOOD, aws_secret_access_key: %[5]s }
    model_info: { mode: embedding, input_cost_per_mtok: 100 }
  - model_name: br-cohere
    params: { model: "bedrock/cohere.embed-multilingual-v3", api_base: %[1]s, aws_region_name: us-east-1, aws_access_key_id: AKIDGOOD, aws_secret_access_key: %[5]s }
    model_info: { mode: embedding }
  - model_name: br-badsig
    params: { model: "bedrock/anthropic.claude-3-5-sonnet-20240620-v1:0", api_base: %[1]s, aws_region_name: us-east-1, aws_access_key_id: AKIDGOOD, aws_secret_access_key: wrong-secret-0123456789 }
  - model_name: br-fail
    params: { model: "bedrock/anthropic.claude-3-5-sonnet-20240620-v1:0", api_base: %[1]s, aws_region_name: us-east-1, aws_access_key_id: fail-500, aws_secret_access_key: %[8]s }
  - model_name: br-429
    params: { model: "bedrock/anthropic.claude-3-5-sonnet-20240620-v1:0", api_base: %[1]s, aws_region_name: us-east-1, api_key: fail-429 }
  - model_name: br-small
    params: { model: "bedrock/anthropic.claude-3-5-sonnet-20240620-v1:0", api_base: %[1]s, aws_region_name: us-east-1, api_key: fail-context }
  - model_name: br-cut
    params: { model: "bedrock/anthropic.claude-3-5-sonnet-20240620-v1:0", api_base: %[1]s, aws_region_name: us-east-1, api_key: cut-stream }
  - model_name: br-badcrc
    params: { model: "bedrock/anthropic.claude-3-5-sonnet-20240620-v1:0", api_base: %[1]s, aws_region_name: us-east-1, api_key: bad-crc }
  - model_name: mixed
    params: { model: "bedrock/anthropic.claude-3-5-sonnet-20240620-v1:0", api_base: %[1]s, aws_region_name: us-east-1, api_key: fail-503, order: 1 }
  - model_name: mixed
    params: { model: custom/mock-chat, api_base: %[1]s/v1, api_key: mixed-good, order: 2 }
`

func newCloudHarness(t *testing.T) *harness { return newCloudHarnessWith(t, "") }

// newCloudHarnessWith appends extra top-level YAML sections to the cloud configuration.
func newCloudHarnessWith(t *testing.T, extra string) *harness {
	t.Helper()
	mock := mockllm.New()
	up := httptest.NewServer(mock.Handler())
	dir := t.TempDir()
	// One service account as a key file, one inline; the metadata server for a deployment without credentials.
	saFile := filepath.Join(dir, "sa.json")
	if err := os.WriteFile(saFile, []byte(mock.ServiceAccountJSON(up.URL, "proj-1", "vx-key")), 0o600); err != nil {
		t.Fatal(err)
	}
	inline := mock.ServiceAccountJSON(up.URL, "proj-1", "vxc-key")
	t.Setenv("GCE_METADATA_HOST", strings.TrimPrefix(up.URL, "http://"))
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
	cfg := fmt.Sprintf(cloudConfig, up.URL, dir, saFile, inline,
		mockllm.BedrockSecret("AKIDGOOD"), mockllm.BedrockSecret("ASIATEMP"), mockllm.BedrockSessionToken("ASIATEMP"), mockllm.BedrockSecret("fail-500"))
	cfg += extra
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	app, err := New(context.Background(), cfgPath)
	if err != nil {
		up.Close()
		t.Fatalf("server.New: %v", err)
	}
	gw := httptest.NewServer(app.Handler())
	h := &harness{t: t, app: app, gw: gw, mock: mock, up: up}
	t.Cleanup(func() {
		gw.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = app.Shutdown(ctx)
		up.Close()
	})
	return h
}

var cloudWeatherSchema = map[string]any{
	"type": "object", "additionalProperties": false, "$schema": "http://json-schema.org/draft-07/schema#",
	"properties": map[string]any{"city": map[string]any{"type": []any{"string", "null"}, "description": "城市", "default": "北京"}},
	"required":   []any{"city"},
}

func cloudOpenAITools() []any {
	return []any{map[string]any{"type": "function", "function": map[string]any{"name": "get_weather", "description": "查询天气", "parameters": cloudWeatherSchema}}}
}

func cloudAnthropicTools() []any {
	return []any{map[string]any{"name": "get_weather", "description": "查询天气", "input_schema": cloudWeatherSchema}}
}

func anthropicBody(model, text string, kv ...any) map[string]any {
	b := map[string]any{"model": model, "max_tokens": 256, "messages": []any{map[string]any{"role": "user", "content": text}}}
	for i := 0; i+1 < len(kv); i += 2 {
		b[kv[i].(string)] = kv[i+1]
	}
	return b
}

// openAIStream reassembles an OpenAI-format SSE body.
type oaStreamResult struct {
	text, reasoning, finish string
	toolName, toolArgs, id  string
	usage                   map[string]any
	done                    bool
}

func readOpenAIStream(t *testing.T, body []byte) oaStreamResult {
	t.Helper()
	var res oaStreamResult
	for _, ev := range parseSSE(t, body) {
		if ev.Data == "[DONE]" {
			res.done = true
			continue
		}
		var c map[string]any
		if err := json.Unmarshal([]byte(ev.Data), &c); err != nil {
			t.Fatalf("bad chunk %q", ev.Data)
		}
		if e, bad := c["error"]; bad {
			t.Fatalf("error in stream: %v", e)
		}
		if u, ok := c["usage"].(map[string]any); ok {
			res.usage = u
		}
		chs, _ := c["choices"].([]any)
		for _, ch := range chs {
			cm := ch.(map[string]any)
			if f, ok := cm["finish_reason"].(string); ok {
				res.finish = f
			}
			d, _ := cm["delta"].(map[string]any)
			if s, ok := d["content"].(string); ok {
				res.text += s
			}
			if s, ok := d["reasoning_content"].(string); ok {
				res.reasoning += s
			}
			for _, tc := range asAnySlice(d["tool_calls"]) {
				tm := tc.(map[string]any)
				if id, _ := tm["id"].(string); id != "" {
					res.id = id
				}
				fn, _ := tm["function"].(map[string]any)
				if n, _ := fn["name"].(string); n != "" {
					res.toolName = n
				}
				if a, _ := fn["arguments"].(string); a != "" {
					res.toolArgs += a
				}
			}
		}
	}
	return res
}

func asAnySlice(v any) []any {
	s, _ := v.([]any)
	return s
}

type anStreamResult struct {
	text, thinking, stop string
	toolName, toolArgs   string
	toolID               string
	events               []string
}

func readAnthropicStream(t *testing.T, body []byte) anStreamResult {
	t.Helper()
	var res anStreamResult
	for _, ev := range parseSSE(t, body) {
		var m map[string]any
		if err := json.Unmarshal([]byte(ev.Data), &m); err != nil {
			t.Fatalf("bad event %q", ev.Data)
		}
		typ, _ := m["type"].(string)
		res.events = append(res.events, typ)
		switch typ {
		case "error":
			t.Fatalf("error in stream: %s", ev.Data)
		case "content_block_start":
			cb, _ := m["content_block"].(map[string]any)
			if cb["type"] == "tool_use" {
				res.toolName, _ = cb["name"].(string)
				res.toolID, _ = cb["id"].(string)
			}
		case "content_block_delta":
			d, _ := m["delta"].(map[string]any)
			if s, ok := d["text"].(string); ok {
				res.text += s
			}
			if s, ok := d["thinking"].(string); ok {
				res.thinking += s
			}
			if s, ok := d["partial_json"].(string); ok {
				res.toolArgs += s
			}
		case "message_delta":
			d, _ := m["delta"].(map[string]any)
			if s, ok := d["stop_reason"].(string); ok {
				res.stop = s
			}
		}
	}
	return res
}

func firstToolCall(t *testing.T, r resp) (id, name, args string) {
	t.Helper()
	ch, _ := r.JSON(t)["choices"].([]any)
	if len(ch) == 0 {
		t.Fatalf("no choices: %s", r.Body)
	}
	cm := ch[0].(map[string]any)
	msg, _ := cm["message"].(map[string]any)
	calls := asAnySlice(msg["tool_calls"])
	if len(calls) == 0 || cm["finish_reason"] != "tool_calls" {
		t.Fatalf("expected a tool call with finish_reason tool_calls: %s", r.Body)
	}
	c := calls[0].(map[string]any)
	fn := c["function"].(map[string]any)
	return c["id"].(string), fn["name"].(string), fn["arguments"].(string)
}

func anthropicText(t *testing.T, r resp) string {
	t.Helper()
	var b strings.Builder
	for _, blk := range asAnySlice(r.JSON(t)["content"]) {
		bm := blk.(map[string]any)
		if bm["type"] == "text" {
			b.WriteString(bm["text"].(string))
		}
	}
	return b.String()
}

// cloudAdapters lists every native adapter: model group, the provider recorded for it, and whether the upstream
// is the Anthropic fake (whose scripted answers differ slightly from the Gemini / Converse fakes).
var cloudAdapters = []struct {
	model, provider string
	anthropicFake   bool
	pathKey         string // fake's record key of the non-stream call
}{
	{"gem", "gemini_native", false, "/gemini/generateContent"},
	{"vx", "vertex_ai", false, "/vertex/generateContent"},
	{"vx-claude", "vertex_ai", true, "/vertex/rawPredict"},
	{"br", "bedrock", false, "/bedrock/converse"},
	{"br-arn", "bedrock", false, "/bedrock/converse"},
	{"br-key", "bedrock", false, "/bedrock/converse"},
	{"br-claude", "bedrock", true, "/bedrock/invoke"},
}

func TestCloudAdaptersMatrix(t *testing.T) {
	h := newCloudHarness(t)
	key, hash := h.genKey(map[string]any{"key_alias": "cloud"})
	requests := 0
	for _, ad := range cloudAdapters {
		t.Run(ad.model+"/openai/nonstream", func(t *testing.T) {
			r := h.do("POST", "/v1/chat/completions", key, chatBody(ad.model, "你好 cloud", "max_tokens", 256))
			requests++
			if r.Status != 200 {
				t.Fatalf("status %d: %s", r.Status, r.Body)
			}
			if got := content(t, r); got != "echo: 你好 cloud" {
				t.Fatalf("content = %q (%s)", got, r.Body)
			}
			m := r.JSON(t)
			u, _ := m["usage"].(map[string]any)
			if u == nil || u["prompt_tokens"].(float64) <= 0 || u["completion_tokens"].(float64) <= 0 {
				t.Fatalf("usage missing: %s", r.Body)
			}
			if !strings.HasPrefix(m["id"].(string), "chatcmpl-") || m["object"] != "chat.completion" {
				t.Fatalf("not an OpenAI completion: %s", r.Body)
			}
			if p := r.Header.Get("X-Stllm-Provider"); p != ad.provider {
				t.Fatalf("provider header = %q, want %q", p, ad.provider)
			}
			if h.mock.LastBody(ad.pathKey) == nil {
				t.Fatalf("the fake did not see a call on %s", ad.pathKey)
			}
		})
		t.Run(ad.model+"/openai/stream", func(t *testing.T) {
			r := h.do("POST", "/v1/chat/completions", key, chatBody(ad.model, "流式输出测试内容", "stream", true, "max_tokens", 256,
				"stream_options", map[string]any{"include_usage": true}))
			requests++
			if r.Status != 200 || !strings.HasPrefix(r.Header.Get("Content-Type"), "text/event-stream") {
				t.Fatalf("status %d ct %q: %s", r.Status, r.Header.Get("Content-Type"), r.Body)
			}
			res := readOpenAIStream(t, r.Body)
			if res.text != "echo: 流式输出测试内容" || res.finish != "stop" || !res.done {
				t.Fatalf("stream = %+v\n%s", res, r.Body)
			}
			if res.usage == nil || res.usage["prompt_tokens"].(float64) <= 0 || res.usage["completion_tokens"].(float64) <= 0 {
				t.Fatalf("usage chunk missing: %s", r.Body)
			}
		})
		t.Run(ad.model+"/openai/tool", func(t *testing.T) {
			body := chatBody(ad.model, "please call_tool", "tools", cloudOpenAITools(), "max_tokens", 256)
			r := h.do("POST", "/v1/chat/completions", key, body)
			requests++
			if r.Status != 200 {
				t.Fatalf("status %d: %s", r.Status, r.Body)
			}
			id, name, args := firstToolCall(t, r)
			var parsed map[string]any
			if name != "get_weather" || json.Unmarshal([]byte(args), &parsed) != nil || parsed["city"] != "北京" || id == "" {
				t.Fatalf("tool call = %q %q %q", id, name, args)
			}
			// Second leg: the tool result goes back. The strict fakes verify ids, pairing and alternation.
			msgs := []any{
				map[string]any{"role": "user", "content": "please call_tool"},
				r.JSON(t)["choices"].([]any)[0].(map[string]any)["message"],
				map[string]any{"role": "tool", "tool_call_id": id, "content": "晴, 25 度"},
			}
			r2 := h.do("POST", "/v1/chat/completions", key, map[string]any{"model": ad.model, "messages": msgs, "tools": cloudOpenAITools(), "max_tokens": 256})
			requests++
			if r2.Status != 200 {
				t.Fatalf("tool result leg: status %d: %s", r2.Status, r2.Body)
			}
			if got := content(t, r2); !ad.anthropicFake && got != "tool said: 晴, 25 度" {
				t.Fatalf("tool result leg content = %q", got)
			}
			// Streamed tool call.
			body["stream"] = true
			rs := h.do("POST", "/v1/chat/completions", key, body)
			requests++
			res := readOpenAIStream(t, rs.Body)
			if rs.Status != 200 || res.toolName != "get_weather" || res.finish != "tool_calls" || json.Unmarshal([]byte(res.toolArgs), &parsed) != nil || parsed["city"] != "北京" {
				t.Fatalf("streamed tool call = %+v (%d)\n%s", res, rs.Status, rs.Body)
			}
		})
		t.Run(ad.model+"/anthropic/nonstream", func(t *testing.T) {
			r := h.do("POST", "/v1/messages", key, anthropicBody(ad.model, "你好 claude 客户端", "system", "简短回答"))
			requests++
			if r.Status != 200 {
				t.Fatalf("status %d: %s", r.Status, r.Body)
			}
			m := r.JSON(t)
			if got := anthropicText(t, r); got != "echo: 你好 claude 客户端" || m["type"] != "message" || m["stop_reason"] != "end_turn" {
				t.Fatalf("message = %s", r.Body)
			}
			u, _ := m["usage"].(map[string]any)
			if u == nil || u["input_tokens"].(float64) <= 0 || u["output_tokens"].(float64) <= 0 {
				t.Fatalf("usage missing: %s", r.Body)
			}
		})
		t.Run(ad.model+"/anthropic/stream", func(t *testing.T) {
			r := h.do("POST", "/v1/messages", key, anthropicBody(ad.model, "流式输出测试内容", "stream", true))
			requests++
			if r.Status != 200 {
				t.Fatalf("status %d: %s", r.Status, r.Body)
			}
			res := readAnthropicStream(t, r.Body)
			if res.text != "echo: 流式输出测试内容" || res.stop != "end_turn" || res.events[0] != "message_start" || res.events[len(res.events)-1] != "message_stop" {
				t.Fatalf("stream = %+v\n%s", res, r.Body)
			}
		})
		t.Run(ad.model+"/anthropic/tool", func(t *testing.T) {
			body := anthropicBody(ad.model, "please call_tool", "tools", cloudAnthropicTools())
			r := h.do("POST", "/v1/messages", key, body)
			requests++
			if r.Status != 200 {
				t.Fatalf("status %d: %s", r.Status, r.Body)
			}
			m := r.JSON(t)
			var use map[string]any
			for _, blk := range asAnySlice(m["content"]) {
				if bm := blk.(map[string]any); bm["type"] == "tool_use" {
					use = bm
				}
			}
			if use == nil || m["stop_reason"] != "tool_use" || use["name"] != "get_weather" || use["input"].(map[string]any)["city"] != "北京" {
				t.Fatalf("tool_use = %s", r.Body)
			}
			msgs := []any{
				map[string]any{"role": "user", "content": "please call_tool"},
				map[string]any{"role": "assistant", "content": m["content"]},
				map[string]any{"role": "user", "content": []any{map[string]any{"type": "tool_result", "tool_use_id": use["id"], "content": "晴, 25 度"}}},
			}
			r2 := h.do("POST", "/v1/messages", key, map[string]any{"model": ad.model, "max_tokens": 256, "messages": msgs, "tools": cloudAnthropicTools()})
			requests++
			if r2.Status != 200 {
				t.Fatalf("tool result leg: status %d: %s", r2.Status, r2.Body)
			}
			if got := anthropicText(t, r2); !ad.anthropicFake && got != "tool said: 晴, 25 度" {
				t.Fatalf("tool result leg text = %q", got)
			}
			body["stream"] = true
			rs := h.do("POST", "/v1/messages", key, body)
			requests++
			res := readAnthropicStream(t, rs.Body)
			var parsed map[string]any
			if rs.Status != 200 || res.toolName != "get_weather" || res.stop != "tool_use" || json.Unmarshal([]byte(res.toolArgs), &parsed) != nil || parsed["city"] != "北京" {
				t.Fatalf("streamed tool_use = %+v (%d)\n%s", res, rs.Status, rs.Body)
			}
		})
	}
	// Every Bedrock SigV4 request passed the fake's independent verifier, and the Vertex adapters authenticated
	// with one token per service account (cached) plus one from the metadata server at most.
	if n := h.mock.SigV4Failures(); n != 0 {
		t.Fatalf("the fake rejected %d SigV4 signatures", n)
	}
	if n := h.mock.TokenRequests(); n != 2 {
		t.Fatalf("token endpoint minted %d tokens, want 2 (one per service account)", n)
	}
	// Every request was billed to the key with usage.
	eventually(t, "spend rows for every cloud request", func() bool {
		rows := h.spendRows(hash)
		if len(rows) < min(requests, 100) {
			return false
		}
		for _, row := range rows {
			if row["status"] != "success" || row["total_tokens"].(float64) <= 0 {
				t.Fatalf("bad spend row: %v", row)
			}
		}
		return true
	})
}

func TestCloudUpstreamRequestShapes(t *testing.T) {
	h := newCloudHarness(t)
	key, _ := h.genKey(nil)

	// Gemini API: key in x-goog-api-key, never as a bearer token; model in the path; OpenAI params mapped.
	r := h.do("POST", "/v1/chat/completions", key, map[string]any{
		"model": "gem", "max_tokens": 64, "temperature": 0.2, "top_p": 0.9, "stop": []any{"END"}, "user": "u-1", "seed": 7,
		"messages": []any{
			map[string]any{"role": "system", "content": "你是助手"},
			map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "text", "text": "看图"},
				map[string]any{"type": "image_url", "image_url": map[string]any{"url": "data:image/png;base64,iVBORw0KGgo="}},
			}},
		},
		"response_format": map[string]any{"type": "json_object"},
	})
	if r.Status != 200 {
		t.Fatalf("status %d: %s", r.Status, r.Body)
	}
	if got := content(t, r); got != `{"echo":"看图"}` && got != `{"echo": "看图"}` {
		t.Fatalf("json mode content = %q", got)
	}
	hdr := h.mock.LastHeader("/gemini/generateContent")
	if hdr.Get("X-Goog-Api-Key") != "gem-key" || hdr.Get("Authorization") != "" {
		t.Fatalf("gemini auth headers: x-goog-api-key=%q authorization=%q", hdr.Get("X-Goog-Api-Key"), hdr.Get("Authorization"))
	}
	if p := h.mock.LastPath("/gemini/generateContent"); p != "/v1beta/models/gemini-2.5-flash:generateContent" {
		t.Fatalf("gemini path = %q", p)
	}
	gb := h.mock.LastBody("/gemini/generateContent")
	gc, _ := gb["generationConfig"].(map[string]any)
	if gc["maxOutputTokens"].(float64) != 64 || gc["responseMimeType"] != "application/json" || gc["seed"].(float64) != 7 || gb["systemInstruction"] == nil || gb["user"] != nil {
		t.Fatalf("gemini body = %v", gb)
	}

	// Vertex AI: OAuth bearer token, project / location in the path.
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("vx", "hi")); r.Status != 200 {
		t.Fatalf("vx: %d %s", r.Status, r.Body)
	}
	if p := h.mock.LastPath("/vertex/generateContent"); p != "/v1/projects/proj-1/locations/us-central1/publishers/google/models/gemini-2.5-pro:generateContent" {
		t.Fatalf("vertex path = %q", p)
	}
	if a := h.mock.LastHeader("/vertex/generateContent").Get("Authorization"); !strings.HasPrefix(a, "Bearer ya29.") {
		t.Fatalf("vertex authorization = %q", a)
	}
	// Claude on Vertex: global location, anthropic publisher, version in the body, no model in the body.
	if r := h.do("POST", "/v1/messages", key, anthropicBody("vx-claude", "hi"), "Anthropic-Beta", "context-1m-2025-08-07"); r.Status != 200 {
		t.Fatalf("vx-claude: %d %s", r.Status, r.Body)
	}
	if p := h.mock.LastPath("/vertex/rawPredict"); p != "/v1/projects/proj-1/locations/global/publishers/anthropic/models/claude-sonnet-4-5:rawPredict" {
		t.Fatalf("vertex claude path = %q", p)
	}
	vb := h.mock.LastBody("/vertex/rawPredict")
	if vb["anthropic_version"] != "vertex-2023-10-16" || vb["model"] != nil {
		t.Fatalf("vertex claude body = %v", vb)
	}
	vh := h.mock.LastHeader("/vertex/rawPredict")
	if vh.Get("X-Api-Key") != "" || vh.Get("Anthropic-Beta") != "context-1m-2025-08-07" {
		t.Fatalf("vertex claude headers = %v", vh)
	}
	// The metadata server serves a deployment without credentials (configuration file only).
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("vx-meta", "hi")); r.Status != 200 {
		t.Fatalf("vx-meta: %d %s", r.Status, r.Body)
	}
	if p := h.mock.LastPath("/vertex/generateContent"); !strings.Contains(p, "/projects/proj-meta/locations/europe-west4/") {
		t.Fatalf("vertex metadata path = %q", p)
	}

	// Bedrock: the ARN is one percent-encoded path segment, signed with temporary credentials.
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("br-arn", "hi", "max_tokens", 32)); r.Status != 200 {
		t.Fatalf("br-arn: %d %s", r.Status, r.Body)
	}
	if p := h.mock.LastPath("/bedrock/converse"); p != "/model/arn%3Aaws%3Abedrock%3Aus-east-1%3A123456789012%3Ainference-profile%2Fus.anthropic.claude-sonnet-4-20250514-v1%3A0/converse" {
		t.Fatalf("bedrock ARN path = %q", p)
	}
	bh := h.mock.LastHeader("/bedrock/converse")
	if !strings.HasPrefix(bh.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=ASIATEMP/") || !strings.Contains(bh.Get("Authorization"), "/us-east-1/bedrock/aws4_request") ||
		bh.Get("X-Amz-Security-Token") == "" {
		t.Fatalf("bedrock auth headers = %v", bh)
	}
	bb := h.mock.LastBody("/bedrock/converse")
	if bb["model"] != nil || bb["inferenceConfig"].(map[string]any)["maxTokens"].(float64) != 32 {
		t.Fatalf("converse body = %v", bb)
	}
	// Bedrock API key: bearer, no signature.
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("br-key", "hi")); r.Status != 200 {
		t.Fatalf("br-key: %d %s", r.Status, r.Body)
	}
	if a := h.mock.LastHeader("/bedrock/converse").Get("Authorization"); a != "Bearer bedrock-api-key" {
		t.Fatalf("bedrock api key authorization = %q", a)
	}
	// Claude through InvokeModel: bedrock version, no model / stream in the body, beta flags in the body.
	if r := h.do("POST", "/v1/messages", key, anthropicBody("br-claude", "hi", "stream", true), "Anthropic-Beta", "a-1, b-2"); r.Status != 200 {
		t.Fatalf("br-claude: %d %s", r.Status, r.Body)
	}
	ib := h.mock.LastBody("/bedrock/invoke-with-response-stream")
	if ib["anthropic_version"] != "bedrock-2023-05-31" || ib["model"] != nil || ib["stream"] != nil || len(asAnySlice(ib["anthropic_beta"])) != 2 {
		t.Fatalf("invoke body = %v", ib)
	}
	if p := h.mock.LastPath("/bedrock/invoke-with-response-stream"); p != "/model/us.anthropic.claude-3-7-sonnet-20250219-v1%3A0/invoke-with-response-stream" {
		t.Fatalf("invoke path = %q", p)
	}
	if n := h.mock.SigV4Failures(); n != 0 {
		t.Fatalf("SigV4 failures: %d", n)
	}
}

func TestCloudGeminiThinkingSignaturesAndSafety(t *testing.T) {
	h := newCloudHarness(t)
	key, _ := h.genKey(nil)

	// reasoning_effort -> thinkingConfig; thought parts -> reasoning_content; thoughts counted as reasoning tokens.
	r := h.do("POST", "/v1/chat/completions", key, chatBody("gem", "think please", "reasoning_effort", "low"))
	if r.Status != 200 {
		t.Fatalf("status %d: %s", r.Status, r.Body)
	}
	m := r.JSON(t)
	msg := m["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)
	if rc, _ := msg["reasoning_content"].(string); !strings.Contains(rc, "mock thinking") || msg["content"] != "echo: think please" {
		t.Fatalf("message = %v", msg)
	}
	det, _ := m["usage"].(map[string]any)["completion_tokens_details"].(map[string]any)
	if det == nil || det["reasoning_tokens"].(float64) <= 0 {
		t.Fatalf("reasoning tokens missing: %v", m["usage"])
	}
	tc := h.mock.LastBody("/gemini/generateContent")["generationConfig"].(map[string]any)["thinkingConfig"].(map[string]any)
	if tc["includeThoughts"] != true || tc["thinkingBudget"].(float64) != 1024 {
		t.Fatalf("thinkingConfig = %v", tc)
	}
	// Streamed reasoning.
	rs := h.do("POST", "/v1/chat/completions", key, chatBody("gem", "think please", "reasoning_effort", "low", "stream", true))
	if res := readOpenAIStream(t, rs.Body); !strings.Contains(res.reasoning, "mock thinking") || res.text != "echo: think please" {
		t.Fatalf("streamed reasoning = %+v", res)
	}
	// An Anthropic client asking for thinking gets a thinking block.
	ra := h.do("POST", "/v1/messages", key, anthropicBody("gem", "think please", "thinking", map[string]any{"type": "enabled", "budget_tokens": 2048}))
	if ra.Status != 200 || !strings.Contains(string(ra.Body), `"type":"thinking"`) || !strings.Contains(string(ra.Body), "mock thinking") {
		t.Fatalf("anthropic thinking: %d %s", ra.Status, ra.Body)
	}
	if tc := h.mock.LastBody("/gemini/generateContent")["generationConfig"].(map[string]any)["thinkingConfig"].(map[string]any); tc["thinkingBudget"].(float64) != 2048 {
		t.Fatalf("thinkingConfig from Anthropic thinking = %v", tc)
	}

	// Gemini 3: thinkingLevel instead of a budget; the thought signature of a function call survives the round
	// trip through the client inside the tool-call id (the fake rejects a replayed call without it).
	r3 := h.do("POST", "/v1/chat/completions", key, chatBody("gem3", "please call_tool", "tools", cloudOpenAITools(), "reasoning_effort", "high"))
	if r3.Status != 200 {
		t.Fatalf("gem3: %d %s", r3.Status, r3.Body)
	}
	if tc := h.mock.LastBody("/gemini/generateContent")["generationConfig"].(map[string]any)["thinkingConfig"].(map[string]any); tc["thinkingLevel"] != "high" || tc["thinkingBudget"] != nil {
		t.Fatalf("gemini 3 thinkingConfig = %v", tc)
	}
	id, _, _ := firstToolCall(t, r3)
	if !strings.Contains(id, "__ts__") {
		t.Fatalf("tool call id carries no thought signature: %q", id)
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			t.Fatalf("tool call id %q is not within Anthropic's id charset", id)
		}
	}
	history := []any{
		map[string]any{"role": "user", "content": "please call_tool"},
		r3.JSON(t)["choices"].([]any)[0].(map[string]any)["message"],
		map[string]any{"role": "tool", "tool_call_id": id, "content": "晴"},
	}
	if r := h.do("POST", "/v1/chat/completions", key, map[string]any{"model": "gem3", "messages": history, "tools": cloudOpenAITools()}); r.Status != 200 || content(t, r) != "tool said: 晴" {
		t.Fatalf("gem3 signature round trip: %d %s", r.Status, r.Body)
	}
	sent := h.mock.LastBody("/gemini/generateContent")["contents"].([]any)[1].(map[string]any)["parts"].([]any)[0].(map[string]any)
	if sig, _ := sent["thoughtSignature"].(string); sig == "" || sig == "c2tpcF90aG91Z2h0X3NpZ25hdHVyZV92YWxpZGF0b3I=" {
		t.Fatalf("the model's own signature was not replayed: %v", sent)
	}
	// History that did not come from Gemini (another provider's ids): the documented bypass signature is sent.
	foreign := []any{
		map[string]any{"role": "user", "content": "weather?"},
		map[string]any{"role": "assistant", "content": nil, "tool_calls": []any{map[string]any{"id": "call_abc", "type": "function",
			"function": map[string]any{"name": "get_weather", "arguments": `{"city":"上海"}`}}}},
		map[string]any{"role": "tool", "tool_call_id": "call_abc", "content": "多云"},
	}
	if r := h.do("POST", "/v1/chat/completions", key, map[string]any{"model": "gem3", "messages": foreign, "tools": cloudOpenAITools()}); r.Status != 200 || content(t, r) != "tool said: 多云" {
		t.Fatalf("gem3 foreign history: %d %s", r.Status, r.Body)
	}

	// Safety: a blocked answer and a blocked prompt both end as content_filter.
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("gem", "UNSAFE_OUTPUT please")); r.Status != 200 ||
		r.JSON(t)["choices"].([]any)[0].(map[string]any)["finish_reason"] != "content_filter" {
		t.Fatalf("safety finish: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("gem-blocked", "anything")); r.Status != 200 ||
		r.JSON(t)["choices"].([]any)[0].(map[string]any)["finish_reason"] != "content_filter" {
		t.Fatalf("prompt block: %d %s", r.Status, r.Body)
	}
	rsb := h.do("POST", "/v1/chat/completions", key, chatBody("gem-blocked", "anything", "stream", true))
	if res := readOpenAIStream(t, rsb.Body); res.finish != "content_filter" {
		t.Fatalf("streamed prompt block = %+v\n%s", res, rsb.Body)
	}
	// An Anthropic client sees a refusal.
	if r := h.do("POST", "/v1/messages", key, anthropicBody("gem", "UNSAFE_OUTPUT please")); r.Status != 200 || r.JSON(t)["stop_reason"] != "refusal" {
		t.Fatalf("anthropic safety: %d %s", r.Status, r.Body)
	}
	// max_tokens truncation.
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("gem", strings.Repeat("长文本", 40), "max_tokens", 3)); r.Status != 200 ||
		r.JSON(t)["choices"].([]any)[0].(map[string]any)["finish_reason"] != "length" {
		t.Fatalf("length finish: %d %s", r.Status, r.Body)
	}
}

func TestCloudBedrockReasoningAndCache(t *testing.T) {
	h := newCloudHarness(t)
	key, _ := h.genKey(nil)
	// reasoning_effort on a Claude model -> additionalModelRequestFields.thinking; the signed reasoning block
	// comes back as thinking_blocks and is accepted when replayed.
	r := h.do("POST", "/v1/chat/completions", key, chatBody("br", "please call_tool", "tools", cloudOpenAITools(), "reasoning_effort", "low", "max_tokens", 4096))
	if r.Status != 200 {
		t.Fatalf("status %d: %s", r.Status, r.Body)
	}
	th := h.mock.LastBody("/bedrock/converse")["additionalModelRequestFields"].(map[string]any)["thinking"].(map[string]any)
	if th["type"] != "enabled" || th["budget_tokens"].(float64) != 1024 {
		t.Fatalf("thinking = %v", th)
	}
	msg := r.JSON(t)["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)
	if msg["reasoning_content"] != "mock reasoning" || len(asAnySlice(msg["thinking_blocks"])) != 1 {
		t.Fatalf("reasoning not surfaced: %v", msg)
	}
	id, _, _ := firstToolCall(t, r)
	history := []any{map[string]any{"role": "user", "content": "please call_tool"}, msg, map[string]any{"role": "tool", "tool_call_id": id, "content": "晴"}}
	r2 := h.do("POST", "/v1/chat/completions", key, map[string]any{"model": "br", "messages": history, "tools": cloudOpenAITools(), "reasoning_effort": "low", "max_tokens": 4096})
	if r2.Status != 200 || content(t, r2) != "tool said: 晴" {
		t.Fatalf("signed reasoning replay: %d %s", r2.Status, r2.Body)
	}
	// Streamed reasoning.
	rs := h.do("POST", "/v1/chat/completions", key, chatBody("br", "hello", "reasoning_effort", "low", "max_tokens", 4096, "stream", true))
	if res := readOpenAIStream(t, rs.Body); res.reasoning != "mock reasoning" || res.text != "echo: hello" {
		t.Fatalf("streamed reasoning = %+v\n%s", res, rs.Body)
	}

	// Cache points: the second identical call reads from the cache; usage carries the cached tokens and the
	// prompt total includes them.
	cached := map[string]any{"model": "br", "max_tokens": 64, "messages": []any{
		map[string]any{"role": "system", "content": []any{map[string]any{"type": "text", "text": strings.Repeat("长系统提示 ", 50), "cache_control": map[string]any{"type": "ephemeral"}}}},
		map[string]any{"role": "user", "content": "hi"},
	}}
	if r := h.do("POST", "/v1/chat/completions", key, cached); r.Status != 200 {
		t.Fatalf("cache write: %d %s", r.Status, r.Body)
	}
	rc := h.do("POST", "/v1/chat/completions", key, cached)
	u := rc.JSON(t)["usage"].(map[string]any)
	det, _ := u["prompt_tokens_details"].(map[string]any)
	if rc.Status != 200 || det == nil || det["cached_tokens"].(float64) <= 0 || u["prompt_tokens"].(float64) <= det["cached_tokens"].(float64) {
		t.Fatalf("cache read usage = %v", u)
	}
	// Guardrail intervention is a content_filter finish.
	h.addModel(t, "br-guard", map[string]any{"model": "bedrock/anthropic.claude-3-5-sonnet-20240620-v1:0", "api_base": h.up.URL, "aws_region_name": "us-east-1", "api_key": "fail-policy"})
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("br-guard", "x")); r.Status != 200 ||
		r.JSON(t)["choices"].([]any)[0].(map[string]any)["finish_reason"] != "content_filter" {
		t.Fatalf("guardrail finish: %d %s", r.Status, r.Body)
	}
}

func TestCloudEmbeddings(t *testing.T) {
	h := newCloudHarness(t)
	key, hash := h.genKey(nil)
	for _, model := range []string{"gem-embed", "vx-embed", "br-embed", "br-cohere"} {
		r := h.do("POST", "/v1/embeddings", key, map[string]any{"model": model, "input": []any{"第一段文本", "second text"}})
		if r.Status != 200 {
			t.Fatalf("%s: status %d: %s", model, r.Status, r.Body)
		}
		m := r.JSON(t)
		data := asAnySlice(m["data"])
		if m["object"] != "list" || len(data) != 2 {
			t.Fatalf("%s: response = %s", model, r.Body)
		}
		for i, d := range data {
			dm := d.(map[string]any)
			if dm["index"].(float64) != float64(i) || len(asAnySlice(dm["embedding"])) == 0 {
				t.Fatalf("%s: embedding %d = %v", model, i, dm)
			}
		}
		// Same text -> same vector as the fake computes: the order of the inputs is preserved.
		want := mockllm.Embed("second text")
		got := asAnySlice(data[1].(map[string]any)["embedding"])
		if len(got) != len(want) || got[0].(float64) != want[0] || got[len(got)-1].(float64) != want[len(want)-1] {
			t.Fatalf("%s: vector of the second input does not match", model)
		}
	}
	// Titan embeds one text per InvokeModel call.
	if b := h.mock.LastBody("/bedrock/invoke"); b == nil {
		t.Fatal("no invoke call recorded")
	}
	// A single string and base64 output.
	r := h.do("POST", "/v1/embeddings", key, map[string]any{"model": "gem-embed", "input": "hello", "encoding_format": "base64", "dimensions": 8})
	if r.Status != 200 {
		t.Fatalf("base64: %d %s", r.Status, r.Body)
	}
	if s, ok := asAnySlice(r.JSON(t)["data"])[0].(map[string]any)["embedding"].(string); !ok || len(s) != 44 { // 8 float32 = 32 bytes
		t.Fatalf("base64 embedding = %v", r.JSON(t)["data"])
	}
	eventually(t, "embedding spend rows", func() bool {
		rows := h.spendRows(hash)
		if len(rows) != 5 {
			return false
		}
		for _, row := range rows {
			if row["status"] != "success" || row["prompt_tokens"].(float64) <= 0 {
				return false
			}
		}
		return true
	})
}

func TestCloudErrorsAndFallbacks(t *testing.T) {
	h := newCloudHarness(t)
	key, _ := h.genKey(nil)

	// Google error shapes.
	r := h.do("POST", "/v1/chat/completions", key, chatBody("gem-429", "x"))
	if r.Status != 429 || errCode(t, r) != "rate_limit_exceeded" || r.Header.Get("Retry-After") == "" {
		t.Fatalf("gemini 429: %d %s retry-after=%q", r.Status, r.Body, r.Header.Get("Retry-After"))
	}
	// 400 INVALID_ARGUMENT + API_KEY_INVALID is an authentication failure of the deployment.
	r = h.do("POST", "/v1/chat/completions", key, chatBody("gem-badkey", "x"))
	if r.Status != 401 || errCode(t, r) != "invalid_api_key" || strings.Contains(string(r.Body), "fail-401") {
		t.Fatalf("gemini bad key: %d %s", r.Status, r.Body)
	}
	// Context window -> the context-window fallback serves.
	r = h.do("POST", "/v1/chat/completions", key, chatBody("gem-small", "x"))
	if r.Status != 200 || r.Header.Get("X-Stllm-Fallback-From") != "gem-small" || content(t, r) != "echo: x" {
		t.Fatalf("gemini context fallback: %d %s", r.Status, r.Body)
	}
	// AWS error shapes.
	r = h.do("POST", "/v1/chat/completions", key, chatBody("br-429", "x"))
	if r.Status != 429 || errCode(t, r) != "rate_limit_exceeded" {
		t.Fatalf("bedrock throttling: %d %s", r.Status, r.Body)
	}
	r = h.do("POST", "/v1/chat/completions", key, chatBody("br-small", "x"))
	if r.Status != 200 || r.Header.Get("X-Stllm-Fallback-From") != "br-small" {
		t.Fatalf("bedrock context fallback: %d %s", r.Status, r.Body)
	}
	// A wrong secret: the fake's verifier rejects the signature, the gateway reports an authentication failure
	// of the deployment and never echoes the secret.
	before := h.mock.SigV4Failures()
	r = h.do("POST", "/v1/chat/completions", key, chatBody("br-badsig", "x"))
	if r.Status != 401 || errCode(t, r) != "invalid_api_key" || h.mock.SigV4Failures() == before || strings.Contains(string(r.Body), "wrong-secret") {
		t.Fatalf("bad signature: %d %s (failures %d -> %d)", r.Status, r.Body, before, h.mock.SigV4Failures())
	}
	// A failing Bedrock group falls back to an OpenAI-format group ...
	r = h.do("POST", "/v1/chat/completions", key, chatBody("br-fail", "回退"))
	if r.Status != 200 || r.Header.Get("X-Stllm-Fallback-From") != "br-fail" || r.Header.Get("X-Stllm-Provider") != "custom" || content(t, r) != "echo: 回退" {
		t.Fatalf("bedrock -> openai fallback: %d %s %v", r.Status, r.Body, r.Header)
	}
	// ... and inside one mixed-format group the router moves on from the failing Bedrock deployment to the
	// OpenAI-format one, for both client formats and for streams.
	r = h.do("POST", "/v1/chat/completions", key, chatBody("mixed", "混合"))
	if r.Status != 200 || r.Header.Get("X-Stllm-Provider") != "custom" || content(t, r) != "echo: 混合" {
		t.Fatalf("mixed group: %d %s %v", r.Status, r.Body, r.Header)
	}
	time.Sleep(250 * time.Millisecond) // let the cooldown of the failing deployment pass
	rs := h.do("POST", "/v1/messages", key, anthropicBody("mixed", "混合", "stream", true))
	if res := readAnthropicStream(t, rs.Body); rs.Status != 200 || res.text != "echo: 混合" {
		t.Fatalf("mixed group stream: %d %+v", rs.Status, res)
	}
	if h.mock.Hits("mixed-good") < 2 {
		t.Fatalf("the OpenAI-format deployment served %d requests", h.mock.Hits("mixed-good"))
	}

	// Stream failures after the first byte end the client stream with an error event, not a silent cut.
	rc := h.do("POST", "/v1/chat/completions", key, chatBody("br-cut", "一段足够长的流式输出内容用于中途出错", "stream", true))
	if rc.Status != 200 || !strings.Contains(string(rc.Body), `"error"`) || !strings.Contains(string(rc.Body), "mock model stream error") {
		t.Fatalf("exception frame not surfaced: %d %s", rc.Status, rc.Body)
	}
	rb := h.do("POST", "/v1/chat/completions", key, chatBody("br-badcrc", "一段足够长的流式输出内容用于校验失败", "stream", true))
	if rb.Status != 200 || !strings.Contains(string(rb.Body), "帧校验失败") {
		t.Fatalf("corrupted frame not detected: %d %s", rb.Status, rb.Body)
	}
}

func TestCloudResponsesBridgeAndCountTokens(t *testing.T) {
	h := newCloudHarness(t)
	key, _ := h.genKey(nil)
	for _, model := range []string{"gem", "br", "vx-claude"} {
		r := h.do("POST", "/v1/responses", key, map[string]any{"model": model, "input": "桥接测试", "max_output_tokens": 128})
		if r.Status != 200 || !strings.Contains(string(r.Body), "echo: 桥接测试") || r.JSON(t)["object"] != "response" {
			t.Fatalf("%s responses bridge: %d %s", model, r.Status, r.Body)
		}
	}
	// count_tokens for a Gemini model asks the provider; other models keep the estimate.
	r := h.do("POST", "/v1/messages/count_tokens", key, anthropicBody("gem", "count these tokens please"))
	if r.Status != 200 || h.mock.LastBody("/gemini/countTokens") == nil {
		t.Fatalf("count_tokens did not reach the provider: %d %s", r.Status, r.Body)
	}
	if n := r.JSON(t)["input_tokens"].(float64); n <= 0 {
		t.Fatalf("input_tokens = %v", n)
	}
	if r := h.do("POST", "/v1/messages/count_tokens", key, anthropicBody("chat-ok", "count these tokens please")); r.Status != 200 || r.JSON(t)["input_tokens"].(float64) <= 0 {
		t.Fatalf("estimated count_tokens: %d %s", r.Status, r.Body)
	}
}

func TestCloudVertexTokenRefreshAndConcurrency(t *testing.T) {
	h := newCloudHarness(t)
	key, _ := h.genKey(nil)
	// Many concurrent first requests share one token fetch.
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r := h.do("POST", "/v1/chat/completions", key, chatBody("vx", "并发")); r.Status != 200 {
				t.Errorf("status %d: %s", r.Status, r.Body)
			}
		}()
	}
	wg.Wait()
	if n := h.mock.TokenRequests(); n != 1 {
		t.Fatalf("token endpoint minted %d tokens for 16 concurrent requests, want 1", n)
	}
	// A token revoked before its expiry: the 401 drops it from the cache and the retry fetches a new one.
	h.mock.RevokeTokens()
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("vx", "再来")); r.Status != 200 {
		t.Fatalf("after revocation: %d %s", r.Status, r.Body)
	}
	if n := h.mock.TokenRequests(); n != 2 {
		t.Fatalf("token endpoint minted %d tokens after a revocation, want 2", n)
	}
}

func TestCloudCredentialsNeverLeak(t *testing.T) {
	h := newCloudHarness(t)
	sa := h.mock.ServiceAccountJSON(h.up.URL, "proj-db", "vx-db-key")
	awsSecret := mockllm.BedrockSecret("AKIDDB")
	admin, _ := h.genKey(map[string]any{"role": "admin"})

	// Models added through the admin API: credentials given as an object and as strings.
	var saObj map[string]any
	_ = json.Unmarshal([]byte(sa), &saObj)
	rv := h.do("POST", "/model/new", masterKey, map[string]any{"model_name": "vx-db", "litellm_params": map[string]any{
		"model": "vertex_ai/gemini-2.5-flash", "api_base": h.up.URL, "vertex_location": "us-east5", "vertex_credentials": saObj}})
	rb := h.do("POST", "/model/new", masterKey, map[string]any{"model_name": "br-db", "litellm_params": map[string]any{
		"model": "bedrock/anthropic.claude-3-5-sonnet-20240620-v1:0", "api_base": h.up.URL, "aws_region_name": "eu-west-1",
		"aws_access_key_id": "AKIDDB", "aws_secret_access_key": awsSecret, "aws_session_token": "db-session-token-123456"}})
	if rv.Status != 200 || rb.Status != 200 {
		t.Fatalf("model/new: %d %s / %d %s", rv.Status, rv.Body, rb.Status, rb.Body)
	}
	privateKey := saObj["private_key"].(string)
	secrets := []string{privateKey[40:120], awsSecret, "db-session-token-123456", "PRIVATE KEY"}
	leaks := func(where string, body []byte) {
		t.Helper()
		for _, s := range secrets {
			if strings.Contains(string(body), s) || strings.Contains(string(body), strings.ReplaceAll(s, "\n", `\n`)) {
				t.Fatalf("%s leaks a credential (%q...)", where, s[:12])
			}
		}
	}
	leaks("/model/new (vertex)", rv.Body)
	leaks("/model/new (bedrock)", rb.Body)
	leaks("/model/info", h.do("GET", "/model/info", masterKey, nil).Body)
	leaks("/v1/model/info", h.do("GET", "/v1/model/info", masterKey, nil).Body)
	leaks("/model/update", h.do("POST", "/model/update", masterKey, map[string]any{"id": rb.JSON(t)["model_id"], "litellm_params": map[string]any{"rpm": 100}}).Body)

	// Stored encrypted.
	recs, err := h.app.store.ListModels(context.Background())
	if err != nil || len(recs) != 2 {
		t.Fatalf("ListModels: %v (%d)", err, len(recs))
	}
	for _, rec := range recs {
		raw, _ := json.Marshal(rec.Params)
		leaks("the stored model record", raw)
		for _, f := range []string{"vertex_credentials", "aws_secret_access_key", "aws_session_token", "aws_access_key_id"} {
			if v, ok := rec.Params[f].(string); ok && !strings.HasPrefix(v, "enc:") {
				t.Fatalf("%s is stored in the clear", f)
			}
		}
	}
	// Both models work (credentials decrypt), including after the update above re-saved the record.
	key, hash := h.genKey(nil)
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("vx-db", "db 模型")); r.Status != 200 || content(t, r) != "echo: db 模型" {
		t.Fatalf("vx-db: %d %s", r.Status, r.Body)
	}
	if p := h.mock.LastPath("/vertex/generateContent"); !strings.Contains(p, "/projects/proj-db/locations/us-east5/") {
		t.Fatalf("project from the credential not used: %q", p)
	}
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("br-db", "db 模型")); r.Status != 200 || content(t, r) != "echo: db 模型" {
		t.Fatalf("br-db: %d %s", r.Status, r.Body)
	}
	if n := h.mock.SigV4Failures(); n != 0 {
		t.Fatalf("SigV4 failures: %d", n)
	}

	// Errors and logs.
	bad := h.do("POST", "/model/new", masterKey, map[string]any{"model_name": "br-bad", "litellm_params": map[string]any{
		"model": "bedrock/anthropic.claude-3-5-sonnet-20240620-v1:0", "api_base": h.up.URL, "aws_region_name": "eu-west-1",
		"aws_access_key_id": "AKIDDB", "aws_secret_access_key": "not-the-secret-0123456789"}})
	if bad.Status != 200 {
		t.Fatalf("model/new br-bad: %d %s", bad.Status, bad.Body)
	}
	e := h.do("POST", "/v1/chat/completions", key, chatBody("br-bad", "x"))
	if e.Status != 401 || strings.Contains(string(e.Body), "not-the-secret") {
		t.Fatalf("bad credential error: %d %s", e.Status, e.Body)
	}
	eventually(t, "spend rows", func() bool { return len(h.spendRows(hash)) == 3 })
	logs := h.do("GET", "/spend/logs?limit=100&api_key="+hash, masterKey, nil).Body
	leaks("/spend/logs", logs)
	if strings.Contains(string(logs), "not-the-secret") {
		t.Fatal("/spend/logs leaks a credential")
	}
	leaks("/audit/logs", h.do("GET", "/audit/logs?limit=100", masterKey, nil).Body)

	// The gateway's own cloud identity is reserved to the configuration file: an API-defined model must carry
	// a credential, and environment references stay master-only.
	if r := h.do("POST", "/model/new", admin, map[string]any{"model_name": "vx-ambient", "litellm_params": map[string]any{
		"model": "vertex_ai/gemini-2.5-flash", "api_base": h.up.URL, "vertex_project": "p-1"}}); r.Status != 400 {
		t.Fatalf("vertex model without credentials: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/model/new", admin, map[string]any{"model_name": "br-ambient", "litellm_params": map[string]any{
		"model": "bedrock/amazon.nova-pro-v1:0", "api_base": h.up.URL, "aws_region_name": "us-east-1"}}); r.Status != 400 {
		t.Fatalf("bedrock model without credentials: %d %s", r.Status, r.Body)
	}
	t.Setenv("CLOUD_TEST_AWS_SECRET", awsSecret)
	envParams := map[string]any{"model": "bedrock/amazon.nova-pro-v1:0", "api_base": h.up.URL, "aws_region_name": "us-east-1",
		"aws_access_key_id": "AKIDDB", "aws_secret_access_key": "os.environ/CLOUD_TEST_AWS_SECRET"}
	if r := h.do("POST", "/model/new", admin, map[string]any{"model_name": "br-env", "litellm_params": envParams}); r.Status != 403 {
		t.Fatalf("non-master env reference: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/model/new", masterKey, map[string]any{"model_name": "br-env", "litellm_params": envParams}); r.Status != 200 {
		t.Fatalf("master env reference: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("br-env", "env")); r.Status != 200 {
		t.Fatalf("br-env: %d %s", r.Status, r.Body)
	}
	// A credential document that is not a service-account key is refused without echoing it.
	if r := h.do("POST", "/model/new", masterKey, map[string]any{"model_name": "vx-junk", "litellm_params": map[string]any{
		"model": "vertex_ai/gemini-2.5-flash", "vertex_project": "p-1", "vertex_credentials": `{"type":"service_account","client_email":"a@b","private_key":"SECRET-JUNK-KEY"}`}}); r.Status != 400 || strings.Contains(string(r.Body), "SECRET-JUNK-KEY") {
		t.Fatalf("junk credential: %d %s", r.Status, r.Body)
	}
}
