package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"stllm/internal/mockllm"
)

const masterKey = "sk-master-test-key-0123456789"

type harness struct {
	t    *testing.T
	app  *App
	gw   *httptest.Server
	mock *mockllm.Server
	up   *httptest.Server
}

const baseConfig = `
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
    always-fail: [chat-ok]
  context_window_fallbacks:
    small-context: [chat-ok]
  model_aliases:
    gpt-3.5-turbo: chat-ok
logging: { level: error }
model_list:
  - model_name: chat-ok
    params: { model: custom/mock-chat, api_base: %[1]s/v1, api_key: good-key }
    model_info: { input_cost_per_mtok: 1000, output_cost_per_mtok: 2000 }
  - model_name: lb
    params: { model: custom/mock-chat, api_base: %[1]s/v1, api_key: fail-500 }
  - model_name: lb
    params: { model: custom/mock-chat, api_base: %[1]s/v1, api_key: lb-good }
  - model_name: always-fail
    params: { model: custom/mock-chat, api_base: %[1]s/v1, api_key: fail-503 }
  - model_name: small-context
    params: { model: custom/mock-chat, api_base: %[1]s/v1, api_key: fail-context }
  - model_name: bad-request
    params: { model: custom/mock-chat, api_base: %[1]s/v1, api_key: fail-policy }
  - model_name: claude
    params: { model: custom_anthropic/mock-claude, api_base: %[1]s, api_key: claude-key }
    model_info: { input_cost_per_mtok: 3, output_cost_per_mtok: 15, currency: USD }
  - model_name: overseas
    params: { model: custom/mock-chat, api_base: %[1]s/v1, api_key: overseas-key, region: global }
  - model_name: azure-gpt
    params: { model: azure/my-deploy, api_base: %[1]s, api_key: azure-key, api_version: "2024-10-21" }
  - model_name: embed
    params: { model: custom/mock-embed, api_base: %[1]s/v1, api_key: embed-key }
    model_info: { mode: embedding, input_cost_per_mtok: 100 }
  - model_name: wild/*
    params: { model: custom/*, api_base: %[1]s/v1, api_key: wild-key }
  - model_name: slow
    params: { model: custom/mock-chat, api_base: %[1]s/v1, api_key: slow-2s, timeout: 100ms }
  - model_name: cut
    params: { model: custom/mock-chat, api_base: %[1]s/v1, api_key: cut-stream }
  - model_name: no-usage
    params: { model: custom/mock-chat, api_base: %[1]s/v1, api_key: no-usage }
    model_info: { input_cost_per_mtok: 1000, output_cost_per_mtok: 1000 }
`

func newHarness(t *testing.T, extra string) *harness {
	t.Helper()
	mock := mockllm.New()
	up := httptest.NewServer(mock.Handler())
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf(baseConfig, up.URL, dir)+extra), 0o600); err != nil {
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

type resp struct {
	Status int
	Header http.Header
	Body   []byte
}

func (r resp) JSON(t *testing.T) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(r.Body, &m); err != nil {
		t.Fatalf("response is not JSON (%d): %s", r.Status, r.Body)
	}
	return m
}

func (h *harness) do(method, path, key string, body any, hdr ...string) resp {
	h.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	case []byte:
		rd = bytes.NewReader(b)
	default:
		raw, _ := json.Marshal(b)
		rd = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, h.gw.URL+path, rd)
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	req.Header.Set("Content-Type", "application/json")
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return resp{res.StatusCode, res.Header, raw}
}

type sseEvent struct {
	Event string
	Data  string
}

func parseSSE(t *testing.T, body []byte) []sseEvent {
	t.Helper()
	var out []sseEvent
	var cur sseEvent
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			if cur.Data != "" || cur.Event != "" {
				out = append(out, cur)
			}
			cur = sseEvent{}
		case strings.HasPrefix(line, "event: "):
			cur.Event = line[7:]
		case strings.HasPrefix(line, "data: "):
			cur.Data += line[6:]
		}
	}
	return out
}

func chatBody(model, text string, kv ...any) map[string]any {
	b := map[string]any{"model": model, "messages": []any{map[string]any{"role": "user", "content": text}}}
	for i := 0; i+1 < len(kv); i += 2 {
		b[kv[i].(string)] = kv[i+1]
	}
	return b
}

func (h *harness) genKey(fields map[string]any) (key, hash string) {
	h.t.Helper()
	r := h.do("POST", "/key/generate", masterKey, fields)
	if r.Status != 200 {
		h.t.Fatalf("key/generate: %d %s", r.Status, r.Body)
	}
	m := r.JSON(h.t)
	return m["key"].(string), m["token"].(string)
}

// eventually polls until fn returns true (the recorder flushes asynchronously).
func eventually(t *testing.T, what string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", what)
}

func errCode(t *testing.T, r resp) string {
	t.Helper()
	e, _ := r.JSON(t)["error"].(map[string]any)
	c, _ := e["code"].(string)
	return c
}

func content(t *testing.T, r resp) string {
	t.Helper()
	m := r.JSON(t)
	ch, _ := m["choices"].([]any)
	if len(ch) == 0 {
		t.Fatalf("no choices: %s", r.Body)
	}
	msg, _ := ch[0].(map[string]any)["message"].(map[string]any)
	s, _ := msg["content"].(string)
	return s
}

func TestChatNonStreamAndSpend(t *testing.T) {
	h := newHarness(t, "")
	key, hash := h.genKey(map[string]any{"key_alias": "app-1"})
	r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "你好"))
	if r.Status != 200 {
		t.Fatalf("status %d: %s", r.Status, r.Body)
	}
	if got := content(t, r); got != "echo: 你好" {
		t.Fatalf("content = %q", got)
	}
	if r.Header.Get("X-Stllm-Model-Group") != "chat-ok" || r.Header.Get("X-Stllm-Cache") != "MISS" || r.Header.Get("X-Request-Id") == "" {
		t.Fatalf("missing routing headers: %v", r.Header)
	}
	if c := r.Header.Get("X-Stllm-Response-Cost"); c == "" || c == "0" {
		t.Fatalf("expected non-zero cost header, got %q", c)
	}
	if up := h.mock.LastBody("/chat/completions"); up["model"] != "mock-chat" {
		t.Fatalf("upstream model = %v", up["model"])
	}
	// the request must show up in the spend logs and be charged to the key
	eventually(t, "spend log + key spend", func() bool {
		logs := h.do("GET", "/spend/logs?limit=100&api_key="+hash, masterKey, nil).JSON(t)
		info := h.do("GET", "/key/info?key="+hash, masterKey, nil).JSON(t)["info"].(map[string]any)
		data, _ := logs["data"].([]any)
		if len(data) != 1 || info["spend"].(float64) <= 0 {
			return false
		}
		l := data[0].(map[string]any)
		return l["status"] == "success" && l["model_group"] == "chat-ok" && l["key_alias"] == "app-1" &&
			l["total_tokens"].(float64) > 0 && l["cost"].(float64) == info["spend"].(float64)
	})
}

func TestChatStream(t *testing.T) {
	h := newHarness(t, "")
	key, hash := h.genKey(nil)
	r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "流式输出测试内容", "stream", true))
	if r.Status != 200 || !strings.HasPrefix(r.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("status %d ct %q: %s", r.Status, r.Header.Get("Content-Type"), r.Body)
	}
	evs := parseSSE(t, r.Body)
	if evs[len(evs)-1].Data != "[DONE]" {
		t.Fatalf("stream must end with [DONE]: %q", evs[len(evs)-1].Data)
	}
	var text strings.Builder
	for _, ev := range evs[:len(evs)-1] {
		var c map[string]any
		if err := json.Unmarshal([]byte(ev.Data), &c); err != nil {
			t.Fatalf("bad chunk %q", ev.Data)
		}
		if _, has := c["usage"]; has && c["usage"] != nil {
			t.Fatalf("usage chunk leaked although the client did not ask for it: %s", ev.Data)
		}
		for _, ch := range c["choices"].([]any) {
			d, _ := ch.(map[string]any)["delta"].(map[string]any)
			if s, ok := d["content"].(string); ok {
				text.WriteString(s)
			}
		}
	}
	if text.String() != "echo: 流式输出测试内容" {
		t.Fatalf("stream text = %q", text.String())
	}
	// with include_usage the final usage chunk is forwarded
	r = h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "hi", "stream", true, "stream_options", map[string]any{"include_usage": true}))
	if !strings.Contains(string(r.Body), `"usage":{`) {
		t.Fatalf("expected usage chunk: %s", r.Body)
	}
	eventually(t, "stream usage recorded from the upstream usage chunk", func() bool {
		data, _ := h.do("GET", "/spend/logs?limit=100&api_key="+hash, masterKey, nil).JSON(t)["data"].([]any)
		if len(data) != 2 {
			return false
		}
		for _, d := range data {
			l := d.(map[string]any)
			if l["stream"] != true || l["prompt_tokens"].(float64) <= 0 || l["completion_tokens"].(float64) <= 0 || l["cost"].(float64) <= 0 {
				return false
			}
		}
		return true
	})
}

func TestAuthAndAccessControl(t *testing.T) {
	h := newHarness(t, "")
	if r := h.do("POST", "/v1/chat/completions", "", chatBody("chat-ok", "x")); r.Status != 401 {
		t.Fatalf("no key: %d", r.Status)
	}
	if r := h.do("POST", "/v1/chat/completions", "sk-not-a-real-key-000000000000", chatBody("chat-ok", "x")); r.Status != 401 {
		t.Fatalf("bad key: %d", r.Status)
	}
	key, hash := h.genKey(map[string]any{"models": []string{"chat-ok", "wild/*"}})
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("lb", "x")); r.Status != 403 || errCode(t, r) != "model_not_allowed" {
		t.Fatalf("model not allowed: %d %s", r.Status, r.Body)
	}
	// A key with a restricted model list is told "no access" for a name that does not exist (like LiteLLM, and
	// so that it cannot probe which models are configured); an unrestricted key gets the 400.
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("nope", "x")); r.Status != 403 || errCode(t, r) != "model_not_allowed" {
		t.Fatalf("unknown model, restricted key: %d %s", r.Status, r.Body)
	}
	openKey, _ := h.genKey(map[string]any{})
	if r := h.do("POST", "/v1/chat/completions", openKey, chatBody("nope", "x")); r.Status != 400 || errCode(t, r) != "model_not_found" {
		t.Fatalf("unknown model: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("wild/anything-v2", "x")); r.Status != 200 {
		t.Fatalf("wildcard: %d %s", r.Status, r.Body)
	} else if up := h.mock.LastBody("/chat/completions"); up["model"] != "anything-v2" {
		t.Fatalf("wildcard upstream model = %v", up["model"])
	}
	// x-api-key header (Anthropic SDK style) is accepted too
	if r := h.do("POST", "/v1/chat/completions", "", chatBody("chat-ok", "x"), "x-api-key", key); r.Status != 200 {
		t.Fatalf("x-api-key auth: %d", r.Status)
	}
	// a normal key cannot use the management API
	if r := h.do("GET", "/key/list", key, nil); r.Status != 403 {
		t.Fatalf("management with user key: %d", r.Status)
	}
	// but can read itself
	if r := h.do("GET", "/key/info", key, nil); r.Status != 200 {
		t.Fatalf("self key info: %d %s", r.Status, r.Body)
	}
	// block → 401, unblock → works again
	h.do("POST", "/key/block", masterKey, map[string]any{"key": hash})
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "x")); r.Status != 401 || errCode(t, r) != "key_blocked" {
		t.Fatalf("blocked key: %d %s", r.Status, r.Body)
	}
	h.do("POST", "/key/unblock", masterKey, map[string]any{"key": hash})
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "x")); r.Status != 200 {
		t.Fatalf("unblocked key: %d %s", r.Status, r.Body)
	}
	// expired key
	exp, _ := h.genKey(map[string]any{"expires": time.Now().Add(-time.Hour).Format(time.RFC3339)})
	if r := h.do("POST", "/v1/chat/completions", exp, chatBody("chat-ok", "x")); r.Status != 401 || errCode(t, r) != "key_expired" {
		t.Fatalf("expired key: %d %s", r.Status, r.Body)
	}
	// deleted key
	h.do("POST", "/key/delete", masterKey, map[string]any{"keys": []string{key}})
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "x")); r.Status != 401 {
		t.Fatalf("deleted key: %d", r.Status)
	}
	// alias resolves
	k2, _ := h.genKey(nil)
	if r := h.do("POST", "/v1/chat/completions", k2, chatBody("gpt-3.5-turbo", "x")); r.Status != 200 || r.Header.Get("X-Stllm-Model-Group") != "chat-ok" {
		t.Fatalf("alias: %d %s", r.Status, r.Body)
	}
	// models listing respects the allow-list
	k3, _ := h.genKey(map[string]any{"models": []string{"chat-ok"}})
	ms := h.do("GET", "/v1/models", k3, nil).JSON(t)["data"].([]any)
	if len(ms) != 1 || ms[0].(map[string]any)["id"] != "chat-ok" {
		t.Fatalf("models = %v", ms)
	}
}

func TestBudgetEnforcement(t *testing.T) {
	h := newHarness(t, "")
	key, _ := h.genKey(map[string]any{"max_budget": 0.0001, "budget_duration": "1d"})
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "超出预算测试")); r.Status != 200 {
		t.Fatalf("first: %d %s", r.Status, r.Body)
	}
	r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "again"))
	if r.Status != 422 || errCode(t, r) != "budget_exceeded" {
		t.Fatalf("expected budget_exceeded immediately after the charge, got %d %s", r.Status, r.Body)
	}
	// team budget is shared by its keys
	h.do("POST", "/team/new", masterKey, map[string]any{"team_id": "t1", "team_alias": "研发部", "max_budget": 0.0001})
	a, _ := h.genKey(map[string]any{"team_id": "t1"})
	b, _ := h.genKey(map[string]any{"team_id": "t1"})
	if r := h.do("POST", "/v1/chat/completions", a, chatBody("chat-ok", "团队预算")); r.Status != 200 {
		t.Fatalf("team first: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/chat/completions", b, chatBody("chat-ok", "x")); r.Status != 422 || errCode(t, r) != "budget_exceeded" {
		t.Fatalf("team budget via sibling key: %d %s", r.Status, r.Body)
	}
	// raising the budget takes effect
	h.do("POST", "/team/update", masterKey, map[string]any{"team_id": "t1", "max_budget": 100})
	if r := h.do("POST", "/v1/chat/completions", b, chatBody("chat-ok", "x")); r.Status != 200 {
		t.Fatalf("after raising budget: %d %s", r.Status, r.Body)
	}
}

func TestRateLimit(t *testing.T) {
	h := newHarness(t, "")
	key, _ := h.genKey(map[string]any{"rpm_limit": 2})
	for i := 0; i < 2; i++ {
		if r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "x")); r.Status != 200 {
			t.Fatalf("req %d: %d %s", i, r.Status, r.Body)
		} else if r.Header.Get("X-Ratelimit-Limit-Requests") != "2" {
			t.Fatalf("missing ratelimit headers: %v", r.Header)
		}
	}
	r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "x"))
	if r.Status != 429 || errCode(t, r) != "rate_limit_exceeded" || r.Header.Get("Retry-After") == "" {
		t.Fatalf("third: %d %v %s", r.Status, r.Header, r.Body)
	}
}

func TestFailoverAndFallbacks(t *testing.T) {
	h := newHarness(t, "")
	key, hash := h.genKey(nil)
	// load-balanced group with one broken deployment: every request must still succeed
	for i := 0; i < 12; i++ {
		if r := h.do("POST", "/v1/chat/completions", key, chatBody("lb", "x")); r.Status != 200 {
			t.Fatalf("lb req %d: %d %s", i, r.Status, r.Body)
		}
	}
	if h.mock.Hits("lb-good") != 12 {
		t.Fatalf("healthy deployment hits = %d, want 12", h.mock.Hits("lb-good"))
	}
	if n := h.mock.Hits("fail-500"); n == 0 || n >= 12 {
		t.Fatalf("broken deployment hits = %d: expected some attempts, then cooldown", n)
	}
	// whole group down → fallback group
	r := h.do("POST", "/v1/chat/completions", key, chatBody("always-fail", "回退"))
	if r.Status != 200 || r.Header.Get("X-Stllm-Fallback-From") != "always-fail" || r.Header.Get("X-Stllm-Model-Group") != "chat-ok" {
		t.Fatalf("fallback: %d %v %s", r.Status, r.Header, r.Body)
	}
	// streams fall back too (failure happens before the first byte)
	r = h.do("POST", "/v1/chat/completions", key, chatBody("always-fail", "回退", "stream", true))
	if r.Status != 200 || !strings.Contains(string(r.Body), "[DONE]") {
		t.Fatalf("stream fallback: %d %s", r.Status, r.Body)
	}
	// context window error → context_window_fallbacks
	r = h.do("POST", "/v1/chat/completions", key, chatBody("small-context", "long"))
	if r.Status != 200 || r.Header.Get("X-Stllm-Fallback-From") != "small-context" {
		t.Fatalf("context fallback: %d %s", r.Status, r.Body)
	}
	// non-retryable upstream 400 is returned as-is, once
	before := h.mock.Hits("fail-policy")
	r = h.do("POST", "/v1/chat/completions", key, chatBody("bad-request", "x"))
	if r.Status != 400 || errCode(t, r) != "content_policy_violation" || h.mock.Hits("fail-policy")-before != 1 {
		t.Fatalf("non-retryable: %d %s hits=%d", r.Status, r.Body, h.mock.Hits("fail-policy")-before)
	}
	// per-request fallbacks
	r = h.do("POST", "/v1/chat/completions", key, chatBody("bad-timeout-none", "x"))
	if r.Status != 400 {
		t.Fatalf("unknown: %d", r.Status)
	}
	r = h.do("POST", "/v1/chat/completions", key, chatBody("slow", "x", "fallbacks", []string{"chat-ok"}))
	if r.Status != 200 || r.Header.Get("X-Stllm-Fallback-From") != "slow" {
		t.Fatalf("timeout + per-request fallback: %d %s", r.Status, r.Body)
	}
	// timeout without fallback surfaces as 504
	r = h.do("POST", "/v1/chat/completions", key, chatBody("slow", "x"))
	if r.Status != 504 || errCode(t, r) != "upstream_timeout" {
		t.Fatalf("timeout: %d %s", r.Status, r.Body)
	}
	eventually(t, "failure logged", func() bool {
		data, _ := h.do("GET", "/spend/logs?limit=100&api_key="+hash+"&status=failure", masterKey, nil).JSON(t)["data"].([]any)
		return len(data) >= 2
	})
}

func TestCrossFormatOpenAIClientToAnthropicUpstream(t *testing.T) {
	h := newHarness(t, "")
	key, _ := h.genKey(nil)
	r := h.do("POST", "/v1/chat/completions", key, map[string]any{"model": "claude", "max_tokens": 64,
		"messages": []any{map[string]any{"role": "system", "content": "你是助手"}, map[string]any{"role": "user", "content": "跨格式"}}})
	if r.Status != 200 || content(t, r) != "echo: 跨格式" {
		t.Fatalf("non-stream: %d %s", r.Status, r.Body)
	}
	m := r.JSON(t)
	if m["object"] != "chat.completion" || m["usage"].(map[string]any)["prompt_tokens"].(float64) <= 0 {
		t.Fatalf("not an OpenAI completion: %s", r.Body)
	}
	up := h.mock.LastBody("/messages")
	if up["system"] == nil || up["model"] != "mock-claude" || up["max_tokens"] == nil {
		t.Fatalf("upstream anthropic body wrong: %v", up)
	}
	// stream
	r = h.do("POST", "/v1/chat/completions", key, chatBody("claude", "流式跨格式", "stream", true))
	evs := parseSSE(t, r.Body)
	var text strings.Builder
	finish := ""
	for _, ev := range evs {
		if ev.Data == "[DONE]" {
			continue
		}
		var c struct {
			Object  string `json:"object"`
			Choices []struct {
				Delta        struct{ Content string }
				FinishReason *string `json:"finish_reason"`
			}
		}
		if err := json.Unmarshal([]byte(ev.Data), &c); err != nil || c.Object != "chat.completion.chunk" {
			t.Fatalf("bad chunk: %s", ev.Data)
		}
		for _, ch := range c.Choices {
			text.WriteString(ch.Delta.Content)
			if ch.FinishReason != nil {
				finish = *ch.FinishReason
			}
		}
	}
	if text.String() != "echo: 流式跨格式" || finish != "stop" || evs[len(evs)-1].Data != "[DONE]" {
		t.Fatalf("stream text=%q finish=%q", text.String(), finish)
	}
	// tool call through the translation
	r = h.do("POST", "/v1/chat/completions", key, chatBody("claude", "please call_tool", "tools", []any{map[string]any{"type": "function",
		"function": map[string]any{"name": "get_weather", "parameters": map[string]any{"type": "object"}}}}))
	msg := r.JSON(t)["choices"].([]any)[0].(map[string]any)
	tc := msg["message"].(map[string]any)["tool_calls"].([]any)[0].(map[string]any)["function"].(map[string]any)
	if msg["finish_reason"] != "tool_calls" || tc["name"] != "get_weather" || !strings.Contains(tc["arguments"].(string), "北京") {
		t.Fatalf("tool call: %s", r.Body)
	}
}

func TestMessagesEndpoint(t *testing.T) {
	h := newHarness(t, "")
	key, hash := h.genKey(nil)
	body := func(model, text string, stream bool) map[string]any {
		return map[string]any{"model": model, "max_tokens": 128, "stream": stream, "system": "你是助手",
			"messages": []any{map[string]any{"role": "user", "content": []any{map[string]any{"type": "text", "text": text}}}}}
	}
	for _, model := range []string{"chat-ok", "claude"} { // translated to OpenAI upstream, and native Anthropic passthrough
		r := h.do("POST", "/v1/messages", "", body(model, "你好", false), "x-api-key", key, "anthropic-version", "2023-06-01")
		if r.Status != 200 {
			t.Fatalf("%s: %d %s", model, r.Status, r.Body)
		}
		m := r.JSON(t)
		blocks, _ := m["content"].([]any)
		if m["type"] != "message" || m["role"] != "assistant" || len(blocks) == 0 || blocks[0].(map[string]any)["text"] != "echo: 你好" ||
			m["stop_reason"] != "end_turn" || m["usage"].(map[string]any)["output_tokens"].(float64) <= 0 {
			t.Fatalf("%s: not an Anthropic message: %s", model, r.Body)
		}
		// stream
		r = h.do("POST", "/v1/messages", "", body(model, "流式", true), "x-api-key", key)
		evs := parseSSE(t, r.Body)
		var text strings.Builder
		seen := map[string]bool{}
		for _, ev := range evs {
			seen[ev.Event] = true
			var d struct {
				Type  string
				Delta struct{ Type, Text string }
			}
			if err := json.Unmarshal([]byte(ev.Data), &d); err != nil || d.Type != ev.Event {
				t.Fatalf("%s: event/data type mismatch: %q %s", model, ev.Event, ev.Data)
			}
			if d.Delta.Type == "text_delta" {
				text.WriteString(d.Delta.Text)
			}
		}
		for _, want := range []string{"message_start", "content_block_start", "content_block_delta", "content_block_stop", "message_delta", "message_stop"} {
			if !seen[want] {
				t.Fatalf("%s: missing event %s in %v", model, want, seen)
			}
		}
		if text.String() != "echo: 流式" {
			t.Fatalf("%s: stream text %q", model, text.String())
		}
	}
	// errors use the Anthropic envelope
	r := h.do("POST", "/v1/messages", key, body("nope", "x", false))
	if m := r.JSON(t); r.Status != 400 || m["type"] != "error" {
		t.Fatalf("anthropic error envelope: %d %s", r.Status, r.Body)
	}
	// count_tokens
	r = h.do("POST", "/v1/messages/count_tokens", key, body("claude", "数一数", false))
	if r.Status != 200 || r.JSON(t)["input_tokens"].(float64) <= 0 {
		t.Fatalf("count_tokens: %d %s", r.Status, r.Body)
	}
	eventually(t, "messages requests logged with usage", func() bool {
		data, _ := h.do("GET", "/spend/logs?limit=100&api_key="+hash, masterKey, nil).JSON(t)["data"].([]any)
		if len(data) != 5 {
			return false
		}
		for _, d := range data {
			l := d.(map[string]any)
			if l["status"] == "success" && l["total_tokens"].(float64) <= 0 {
				return false
			}
		}
		return true
	})
}

func TestCache(t *testing.T) {
	h := newHarness(t, "\ncache: { enabled: true, scope: key }\n")
	key, _ := h.genKey(nil)
	other, _ := h.genKey(nil)
	req := chatBody("chat-ok", "缓存命中", "temperature", 0)
	r1 := h.do("POST", "/v1/chat/completions", key, req)
	r2 := h.do("POST", "/v1/chat/completions", key, req)
	if r1.Header.Get("X-Stllm-Cache") != "MISS" || r2.Header.Get("X-Stllm-Cache") != "HIT" || content(t, r2) != "echo: 缓存命中" {
		t.Fatalf("cache headers %q %q", r1.Header.Get("X-Stllm-Cache"), r2.Header.Get("X-Stllm-Cache"))
	}
	if h.mock.Hits("good-key") != 1 {
		t.Fatalf("upstream hits = %d", h.mock.Hits("good-key"))
	}
	// stream request answered from the cached non-stream response
	req["stream"] = true
	r3 := h.do("POST", "/v1/chat/completions", key, req)
	if r3.Header.Get("X-Stllm-Cache") != "HIT" || !strings.Contains(string(r3.Body), "缓存命中") || !strings.Contains(string(r3.Body), "[DONE]") {
		t.Fatalf("stream from cache: %v %s", r3.Header, r3.Body)
	}
	// another tenant must not read this key's cache
	delete(req, "stream")
	if r := h.do("POST", "/v1/chat/completions", other, req); r.Header.Get("X-Stllm-Cache") != "MISS" {
		t.Fatalf("cache leaked across keys")
	}
	// opt-out
	req["cache"] = map[string]any{"no-cache": true}
	if r := h.do("POST", "/v1/chat/completions", key, req); r.Header.Get("X-Stllm-Cache") != "MISS" {
		t.Fatalf("no-cache ignored")
	}
	if up := h.mock.LastBody("/chat/completions"); up["cache"] != nil {
		t.Fatalf("gateway-only field leaked upstream: %v", up)
	}
	// a streamed answer is cached and can serve a later request
	s := chatBody("chat-ok", "先流式再命中", "stream", true)
	h.do("POST", "/v1/chat/completions", key, s)
	delete(s, "stream")
	if r := h.do("POST", "/v1/chat/completions", key, s); r.Header.Get("X-Stllm-Cache") != "HIT" || content(t, r) != "echo: 先流式再命中" {
		t.Fatalf("stream→cache: %v %s", r.Header.Get("X-Stllm-Cache"), r.Body)
	}
}

func TestGuardrails(t *testing.T) {
	h := newHarness(t, `
guardrails:
  - { name: pii, type: pii, stage: input, action: mask, entities: [phone, id_card] }
  - { name: secrets, type: pii, stage: input, action: block, entities: [api_key] }
  - { name: words, type: keyword, stage: both, action: block, keywords: [绝密项目] }
  - { name: out-words, type: keyword, stage: output, action: block, keywords: ["echo: 泄露"] }
`)
	key, hash := h.genKey(nil)
	r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "我的手机号是13812345678请记录"))
	if r.Status != 200 {
		t.Fatalf("mask: %d %s", r.Status, r.Body)
	}
	up, _ := json.Marshal(h.mock.LastBody("/chat/completions"))
	if strings.Contains(string(up), "13812345678") || !strings.Contains(string(up), "138****5678") {
		t.Fatalf("phone number reached the upstream unmasked: %s", up)
	}
	hits := h.mock.Total()
	r = h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "key is sk-abcdefghijklmnopqrstuvwxyz0123456789ABCD"))
	if r.Status != 400 || errCode(t, r) != "content_policy_violation" {
		t.Fatalf("secret block: %d %s", r.Status, r.Body)
	}
	r = h.do("POST", "/v1/messages", key, map[string]any{"model": "claude", "max_tokens": 10,
		"messages": []any{map[string]any{"role": "user", "content": "介绍一下绝密项目"}}})
	if r.Status != 400 || r.JSON(t)["type"] != "error" {
		t.Fatalf("keyword block on /v1/messages: %d %s", r.Status, r.Body)
	}
	if h.mock.Total() != hits {
		t.Fatalf("blocked requests must not reach the upstream")
	}
	// output guardrail: non-stream is replaced by an error, stream is cut with content_filter
	r = h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "泄露"))
	if r.Status != 400 || errCode(t, r) != "content_policy_violation" || strings.Contains(string(r.Body), "echo") {
		t.Fatalf("output block: %d %s", r.Status, r.Body)
	}
	r = h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "泄露", "stream", true))
	if !strings.Contains(string(r.Body), `"finish_reason":"content_filter"`) {
		t.Fatalf("stream output block: %s", r.Body)
	}
	eventually(t, "blocked requests logged", func() bool {
		data, _ := h.do("GET", "/spend/logs?limit=100&api_key="+hash+"&status=blocked", masterKey, nil).JSON(t)["data"].([]any)
		return len(data) == 4
	})
}

func TestOtherEndpoints(t *testing.T) {
	h := newHarness(t, "")
	key, hash := h.genKey(nil)
	r := h.do("POST", "/v1/embeddings", key, map[string]any{"model": "embed", "input": []string{"向量一", "向量二"}})
	if r.Status != 200 || len(r.JSON(t)["data"].([]any)) != 2 {
		t.Fatalf("embeddings: %d %s", r.Status, r.Body)
	}
	if up := h.mock.LastBody("/embeddings"); up["model"] != "mock-embed" {
		t.Fatalf("embedding upstream model: %v", up)
	}
	r = h.do("POST", "/v1/completions", key, map[string]any{"model": "chat-ok", "prompt": "续写"})
	if r.Status != 200 || !strings.Contains(string(r.Body), "echo: 续写") {
		t.Fatalf("completions: %d %s", r.Status, r.Body)
	}
	r = h.do("POST", "/v1/completions", key, map[string]any{"model": "chat-ok", "prompt": "续写", "stream": true})
	if r.Status != 200 || !strings.Contains(string(r.Body), "[DONE]") {
		t.Fatalf("completions stream: %d %s", r.Status, r.Body)
	}
	r = h.do("POST", "/v1/images/generations", key, map[string]any{"model": "chat-ok", "prompt": "画一只猫", "n": 2})
	if r.Status != 200 || len(r.JSON(t)["data"].([]any)) != 2 {
		t.Fatalf("images: %d %s", r.Status, r.Body)
	}
	r = h.do("POST", "/v1/rerank", key, map[string]any{"model": "chat-ok", "query": "q", "documents": []string{"a", "b"}})
	if r.Status != 200 || len(r.JSON(t)["results"].([]any)) != 2 {
		t.Fatalf("rerank: %d %s", r.Status, r.Body)
	}
	r = h.do("POST", "/v1/audio/speech", key, map[string]any{"model": "chat-ok", "input": "朗读", "voice": "alloy"})
	if r.Status != 200 || r.Header.Get("Content-Type") != "audio/mpeg" || !bytes.HasPrefix(r.Body, []byte("ID3")) {
		t.Fatalf("speech: %d %q", r.Status, r.Header.Get("Content-Type"))
	}
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("model", "chat-ok")
	fw, _ := mw.CreateFormFile("file", "a.wav")
	_, _ = fw.Write([]byte("RIFFfakeaudio"))
	_ = mw.Close()
	r = h.do("POST", "/v1/audio/transcriptions", key, buf.Bytes(), "Content-Type", mw.FormDataContentType())
	if r.Status != 200 || r.JSON(t)["text"] != "mock transcription" || r.JSON(t)["model"] != "mock-chat" {
		t.Fatalf("transcription: %d %s", r.Status, r.Body)
	}
	// Azure upstream: deployment path, api-version and api-key header
	r = h.do("POST", "/v1/chat/completions", key, chatBody("azure-gpt", "azure"))
	az := h.mock.LastBody("/azure")
	if r.Status != 200 || az["deployment"] != "my-deploy" || az["api-version"] != "2024-10-21" || h.mock.Hits("azure-key") != 1 {
		t.Fatalf("azure: %d %s %v", r.Status, r.Body, az)
	}
	// Azure SDK client path shape
	r = h.do("POST", "/openai/deployments/chat-ok/chat/completions?api-version=2024-10-21", "", map[string]any{
		"messages": []any{map[string]any{"role": "user", "content": "sdk"}}}, "api-key", key)
	if r.Status != 200 || content(t, r) != "echo: sdk" {
		t.Fatalf("azure client path: %d %s", r.Status, r.Body)
	}
	// usage missing upstream → estimated, still billed
	r = h.do("POST", "/v1/chat/completions", key, chatBody("no-usage", "没有用量字段的上游"))
	if c := r.Header.Get("X-Stllm-Response-Cost"); r.Status != 200 || c == "" || c == "0" {
		t.Fatalf("estimated usage cost header = %q", c)
	}
	// malformed bodies
	if r := h.do("POST", "/v1/chat/completions", key, "{not json"); r.Status != 400 {
		t.Fatalf("bad json: %d", r.Status)
	}
	if r := h.do("POST", "/v1/chat/completions", key, map[string]any{"messages": []any{}}); r.Status != 400 {
		t.Fatalf("missing model: %d", r.Status)
	}
	eventually(t, "all endpoints logged", func() bool {
		sum := h.do("GET", "/spend/summary?group_by=model&api_key="+hash, masterKey, nil).JSON(t)["data"].([]any)
		return len(sum) >= 4
	})
}

func TestStreamCutAndDataResidency(t *testing.T) {
	h := newHarness(t, "")
	key, hash := h.genKey(nil)
	r := h.do("POST", "/v1/chat/completions", key, chatBody("cut", "这段内容会在中途被切断连接", "stream", true))
	if r.Status != 200 || !strings.Contains(string(r.Body), `"error"`) {
		t.Fatalf("a cut upstream stream must end with an error event: %s", r.Body)
	}
	eventually(t, "cut stream logged as failure", func() bool {
		data, _ := h.do("GET", "/spend/logs?limit=100&api_key="+hash+"&status=failure", masterKey, nil).JSON(t)["data"].([]any)
		return len(data) == 1
	})
	cn, _ := h.genKey(map[string]any{"cn_only": true})
	if r := h.do("POST", "/v1/chat/completions", cn, chatBody("overseas", "x")); r.Status != 503 || errCode(t, r) != "no_available_deployment" {
		t.Fatalf("cn_only key reached an overseas deployment: %d %s", r.Status, r.Body)
	}
	if h.mock.Hits("overseas-key") != 0 {
		t.Fatalf("data left the country")
	}
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("overseas", "x")); r.Status != 200 {
		t.Fatalf("unrestricted key: %d", r.Status)
	}
	for _, m := range h.do("GET", "/v1/models", cn, nil).JSON(t)["data"].([]any) {
		if m.(map[string]any)["id"] == "overseas" {
			t.Fatalf("overseas model listed for a cn_only key")
		}
	}
}

func TestAdminAPI(t *testing.T) {
	h := newHarness(t, "")
	// teams & users
	if r := h.do("POST", "/team/new", masterKey, map[string]any{"team_id": "rd", "team_alias": "研发部", "models": []string{"chat-ok"}, "rpm_limit": 100}); r.Status != 200 {
		t.Fatalf("team/new: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/team/new", masterKey, map[string]any{"team_id": "rd"}); r.Status != 409 {
		t.Fatalf("duplicate team: %d", r.Status)
	}
	if r := h.do("POST", "/user/new", masterKey, map[string]any{"user_id": "zhangsan", "user_email": "zs@example.com", "max_budget": 50}); r.Status != 200 {
		t.Fatalf("user/new: %d %s", r.Status, r.Body)
	}
	key, hash := h.genKey(map[string]any{"key_alias": "rd-app", "team_id": "rd", "user_id": "zhangsan", "duration": "30d", "metadata": map[string]any{"env": "prod"}})
	if r := h.do("POST", "/key/generate", masterKey, map[string]any{"team_id": "missing"}); r.Status != 400 {
		t.Fatalf("key with unknown team: %d", r.Status)
	}
	// team model restriction applies to its keys
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("lb", "x")); r.Status != 403 {
		t.Fatalf("team models: %d", r.Status)
	}
	info := h.do("GET", "/key/info?key="+key, masterKey, nil).JSON(t)["info"].(map[string]any)
	if info["key_alias"] != "rd-app" || info["team_id"] != "rd" || info["expires"] == nil || strings.Contains(fmt.Sprint(info), key) {
		t.Fatalf("key info: %v", info)
	}
	// update
	r := h.do("POST", "/key/update", masterKey, map[string]any{"key": hash, "key_alias": "renamed", "max_budget": 9.5, "models": []string{"chat-ok"}})
	if r.Status != 200 || r.JSON(t)["key_alias"] != "renamed" || r.JSON(t)["max_budget"].(float64) != 9.5 {
		t.Fatalf("key/update: %d %s", r.Status, r.Body)
	}
	// list + search
	lst := h.do("GET", "/key/list?team_id=rd&search=renam", masterKey, nil).JSON(t)
	if lst["total"].(float64) != 1 {
		t.Fatalf("key/list: %v", lst)
	}
	// regenerate: old secret dies, new one works, settings preserved
	r = h.do("POST", "/key/regenerate", masterKey, map[string]any{"key": hash})
	nk := r.JSON(t)["key"].(string)
	if r.Status != 200 || nk == key || r.JSON(t)["key_alias"] != "renamed" {
		t.Fatalf("regenerate: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "x")); r.Status != 401 {
		t.Fatalf("old key still valid after rotation: %d", r.Status)
	}
	if r := h.do("POST", "/v1/chat/completions", nk, chatBody("chat-ok", "x")); r.Status != 200 {
		t.Fatalf("rotated key: %d %s", r.Status, r.Body)
	}
	// roles
	viewer, _ := h.genKey(map[string]any{"role": "viewer"})
	admin, _ := h.genKey(map[string]any{"role": "admin"})
	if r := h.do("GET", "/key/list", viewer, nil); r.Status != 200 {
		t.Fatalf("viewer read: %d", r.Status)
	}
	if r := h.do("POST", "/key/generate", viewer, map[string]any{}); r.Status != 403 {
		t.Fatalf("viewer write: %d", r.Status)
	}
	if r := h.do("POST", "/key/generate", admin, map[string]any{"role": "admin"}); r.Status != 403 {
		t.Fatalf("admin key minting another admin (privilege escalation): %d", r.Status)
	}
	if r := h.do("POST", "/key/generate", admin, map[string]any{"key_alias": "by-admin"}); r.Status != 200 {
		t.Fatalf("admin write: %d %s", r.Status, r.Body)
	}
	// dynamic model: added at runtime, usable immediately, credential never returned
	r = h.do("POST", "/model/new", masterKey, map[string]any{"model_name": "runtime-model",
		"params":     map[string]any{"model": "custom/mock-chat", "api_base": h.up.URL + "/v1", "api_key": "runtime-secret-key"},
		"model_info": map[string]any{"input_cost_per_mtok": 1}})
	if r.Status != 200 {
		t.Fatalf("model/new: %d %s", r.Status, r.Body)
	}
	mid := r.JSON(t)["id"].(string)
	if r := h.do("POST", "/v1/chat/completions", nk, chatBody("runtime-model", "x")); r.Status != 403 { // key limited to chat-ok
		t.Fatalf("restricted key on new model: %d", r.Status)
	}
	if r := h.do("POST", "/v1/chat/completions", masterKey, chatBody("runtime-model", "动态模型")); r.Status != 200 || h.mock.Hits("runtime-secret-key") != 1 {
		t.Fatalf("runtime model call: %d %s", r.Status, r.Body)
	}
	mi := h.do("GET", "/model/info", masterKey, nil)
	if strings.Contains(string(mi.Body), "runtime-secret-key") || strings.Contains(string(mi.Body), "good-key") {
		t.Fatalf("model/info leaks provider credentials")
	}
	if r := h.do("POST", "/model/delete", masterKey, map[string]any{"id": mid}); r.Status != 200 {
		t.Fatalf("model/delete: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/chat/completions", masterKey, chatBody("runtime-model", "x")); r.Status != 400 {
		t.Fatalf("deleted model still routable: %d", r.Status)
	}
	// audit trail
	aud := h.do("GET", "/audit/logs?limit=100", masterKey, nil).JSON(t)
	actions := map[string]bool{}
	for _, a := range aud["data"].([]any) {
		actions[a.(map[string]any)["action"].(string)] = true
	}
	for _, want := range []string{"team.new", "user.new", "key.generate", "key.update", "key.regenerate", "model.new", "model.delete"} {
		if !actions[want] {
			t.Fatalf("audit log missing %s: %v", want, actions)
		}
	}
	// status, metrics, health, reload, ui
	if r := h.do("GET", "/admin/status", masterKey, nil); r.Status != 200 || r.JSON(t)["db_ok"] != true {
		t.Fatalf("admin/status: %d %s", r.Status, r.Body)
	}
	if r := h.do("GET", "/metrics", masterKey, nil); r.Status != 200 || !strings.Contains(string(r.Body), "stllm_requests_total") {
		t.Fatalf("metrics: %d %.300s", r.Status, r.Body)
	}
	if r := h.do("GET", "/metrics", "", nil); r.Status != 401 {
		t.Fatalf("metrics must require auth: %d", r.Status)
	}
	if r := h.do("GET", "/health/readiness", "", nil); r.Status != 200 {
		t.Fatalf("readiness: %d", r.Status)
	}
	if r := h.do("POST", "/config/reload", masterKey, nil); r.Status != 200 {
		t.Fatalf("reload: %d %s", r.Status, r.Body)
	}
	if r := h.do("GET", "/ui/", "", nil); r.Status != 200 || r.Header.Get("Content-Security-Policy") == "" {
		t.Fatalf("ui: %d", r.Status)
	}
	// deleting a team/user
	if r := h.do("POST", "/team/delete", masterKey, map[string]any{"team_ids": []string{"rd"}}); r.Status != 200 {
		t.Fatalf("team/delete: %d", r.Status)
	}
	if r := h.do("GET", "/team/info?team_id=rd", masterKey, nil); r.Status != 404 {
		t.Fatalf("deleted team: %d", r.Status)
	}
}

func TestAdminBruteForceThrottle(t *testing.T) {
	h := newHarness(t, "")
	last := 0
	for i := 0; i < 12; i++ {
		last = h.do("GET", "/key/list", fmt.Sprintf("sk-guess-%020d", i), nil).Status
	}
	if last != 429 {
		t.Fatalf("repeated bad admin credentials must be throttled, last status %d", last)
	}
}

func TestConcurrentLoad(t *testing.T) {
	h := newHarness(t, "")
	key, hash := h.genKey(nil)
	const workers, per = 32, 25
	errs := make(chan string, workers*per)
	done := make(chan struct{})
	for w := 0; w < workers; w++ {
		go func(w int) {
			defer func() { done <- struct{}{} }()
			for i := 0; i < per; i++ {
				stream := i%2 == 0
				r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", fmt.Sprintf("并发-%d-%d", w, i), "stream", stream))
				if r.Status != 200 || (!stream && !strings.Contains(string(r.Body), fmt.Sprintf("并发-%d-%d", w, i))) ||
					(stream && !strings.HasSuffix(string(r.Body), "data: [DONE]\n\n")) {
					errs <- fmt.Sprintf("w%d i%d: %d %.200s", w, i, r.Status, r.Body)
				}
			}
		}(w)
	}
	for w := 0; w < workers; w++ {
		<-done
	}
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
	// billing must be exact: every request logged once, key spend == sum of log costs
	eventually(t, "exact accounting under concurrency", func() bool {
		sum := h.do("GET", "/spend/summary?api_key="+hash, masterKey, nil).JSON(t)["data"].([]any)
		if len(sum) != 1 {
			return false
		}
		row := sum[0].(map[string]any)
		info := h.do("GET", "/key/info?key="+hash, masterKey, nil).JSON(t)["info"].(map[string]any)
		diff := row["cost"].(float64) - info["spend"].(float64)
		return row["requests"].(float64) == workers*per && diff < 1e-9 && diff > -1e-9 && info["spend"].(float64) > 0
	})
}

// ---------- LiteLLM compatibility (found by the conformance run, see conformance/README.md) ----------

func (h *harness) jsonAny(r resp) any {
	h.t.Helper()
	var v any
	if err := json.Unmarshal(r.Body, &v); err != nil {
		h.t.Fatalf("response is not JSON (%d): %s", r.Status, r.Body)
	}
	return v
}

func TestLiteLLMModelCompat(t *testing.T) {
	h := newHarness(t, "")
	t.Setenv("CONF_TEST_UPSTREAM_KEY", "env-key")
	t.Setenv("OPENAI_API_BASE", h.up.URL+"/v1")

	// litellm_params + os.environ reference + provider default endpoint from <PROVIDER>_API_BASE + client-chosen id
	r := h.do("POST", "/model/new", masterKey, map[string]any{
		"model_name": "compat-openai",
		"litellm_params": map[string]any{"model": "openai/gpt-x", "api_key": "os.environ/CONF_TEST_UPSTREAM_KEY",
			"input_cost_per_token": 0.001, "output_cost_per_token": 0.002, "drop_params": true, "aws_region_name": "us-east-1"},
		"model_info": map[string]any{"id": "compat-id-1", "mode": nil},
	})
	m := r.JSON(t)
	if r.Status != 200 || m["model_id"] != "compat-id-1" || m["model_info"].(map[string]any)["id"] != "compat-id-1" {
		t.Fatalf("model/new must answer LiteLLM's model_id/model_info.id: %d %s", r.Status, r.Body)
	}
	if strings.Contains(string(r.Body), "env-key") || strings.Contains(string(r.Body), "api_key") {
		t.Fatalf("model/new must not echo credentials: %s", r.Body)
	}
	if r := h.do("POST", "/model/new", masterKey, map[string]any{"model_name": "dup", "litellm_params": map[string]any{"model": "openai/gpt-x"},
		"model_info": map[string]any{"id": "compat-id-1"}}); r.Status != 409 {
		t.Fatalf("duplicate model id: %d %s", r.Status, r.Body)
	}
	before := h.mock.Hits("env-key")
	r = h.do("POST", "/v1/chat/completions", masterKey, chatBody("compat-openai", "hello"))
	if r.Status != 200 || h.mock.Hits("env-key")-before != 1 {
		t.Fatalf("os.environ api_key / env api_base not applied: %d %s", r.Status, r.Body)
	}
	if got := r.Header.Get("X-Litellm-Response-Cost"); got == "" || got == "0" {
		t.Fatalf("litellm_params per-token prices must drive the cost, header=%q", got)
	}

	// bare model names of well-known families get their provider inferred
	if r := h.do("POST", "/model/new", masterKey, map[string]any{"model_name": "compat-bare",
		"litellm_params": map[string]any{"model": "gpt-bare", "api_key": "bare-key"}}); r.Status != 200 {
		t.Fatalf("bare model name: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/chat/completions", masterKey, chatBody("compat-bare", "x")); r.Status != 200 || h.mock.Hits("bare-key") != 1 {
		t.Fatalf("bare model route: %d %s", r.Status, r.Body)
	}

	// mock_response answers locally, stream and non-stream, without touching the upstream
	total := h.mock.Total()
	if r := h.do("POST", "/model/new", masterKey, map[string]any{"model_name": "compat-mock",
		"litellm_params": map[string]any{"model": "openai/gpt-x", "mock_response": "canned reply"}}); r.Status != 200 {
		t.Fatalf("mock model: %d %s", r.Status, r.Body)
	}
	r = h.do("POST", "/v1/chat/completions", masterKey, chatBody("compat-mock", "x"))
	if r.Status != 200 || !strings.Contains(string(r.Body), "canned reply") {
		t.Fatalf("mock_response: %d %s", r.Status, r.Body)
	}
	r = h.do("POST", "/v1/chat/completions", masterKey, chatBody("compat-mock", "x", "stream", true))
	if r.Status != 200 || !strings.Contains(string(r.Body), "canned") || !strings.Contains(string(r.Body), "[DONE]") {
		t.Fatalf("mock_response stream: %d %s", r.Status, r.Body)
	}
	if h.mock.Total() != total {
		t.Fatalf("mock_response must not call the upstream")
	}

	// /model/update addressed by model_info.id merges litellm_params; /model/info shows litellm_params without secrets
	if r := h.do("POST", "/model/update", masterKey, map[string]any{
		"litellm_params": map[string]any{"model": "openai/gpt-x", "input_cost_per_token": 0.005},
		"model_info":     map[string]any{"id": "compat-id-1"}}); r.Status != 200 {
		t.Fatalf("model/update by model_info.id: %d %s", r.Status, r.Body)
	}
	info := h.do("GET", "/model/info", masterKey, nil)
	if strings.Contains(string(info.Body), "env-key") || strings.Contains(string(info.Body), "CONF_TEST_UPSTREAM_KEY") {
		t.Fatalf("model/info leaks a credential or its reference: %s", info.Body)
	}
	found := false
	for _, e := range info.JSON(t)["data"].([]any) {
		e := e.(map[string]any)
		if e["model_name"] != "compat-openai" {
			continue
		}
		found = true
		lp, mi := e["litellm_params"].(map[string]any), e["model_info"].(map[string]any)
		if lp["input_cost_per_token"] != 0.005 || lp["model"] != "openai/gpt-x" || mi["id"] != "compat-id-1" || mi["db_model"] != true {
			t.Fatalf("model/info LiteLLM view: %v", e)
		}
	}
	if !found {
		t.Fatalf("compat-openai missing from /model/info")
	}
}

func TestLiteLLMErrorCompat(t *testing.T) {
	h := newHarness(t, "")
	h.do("POST", "/team/new", masterKey, map[string]any{"team_id": "t-compat", "models": []string{"chat-ok"}})
	key, _ := h.genKey(map[string]any{"models": []string{"chat-ok"}})
	teamKey, _ := h.genKey(map[string]any{"team_id": "t-compat"})

	errOf := func(r resp) map[string]any { return r.JSON(t)["error"].(map[string]any) }
	// unknown model: 400 with the OpenAI envelope and param=model
	openKey, _ := h.genKey(map[string]any{})
	r := h.do("POST", "/v1/chat/completions", openKey, chatBody("no-such-model", "x"))
	if e := errOf(r); r.Status != 400 || e["code"] != "model_not_found" || e["param"] != "model" || e["message"] == "" {
		t.Fatalf("unknown model: %d %s", r.Status, r.Body)
	}
	// model access denials carry LiteLLM's error types
	r = h.do("POST", "/v1/chat/completions", key, chatBody("lb", "x"))
	if e := errOf(r); r.Status != 403 || e["type"] != "key_model_access_denied" || e["code"] != "model_not_allowed" {
		t.Fatalf("key model denial: %d %s", r.Status, r.Body)
	}
	r = h.do("POST", "/v1/chat/completions", teamKey, chatBody("lb", "x"))
	if e := errOf(r); r.Status != 403 || e["type"] != "team_model_access_denied" {
		t.Fatalf("team model denial: %d %s", r.Status, r.Body)
	}
	// an LLM-only key on a management route: 403 naming the route
	r = h.do("POST", "/model/new", key, map[string]any{"model_name": "x", "litellm_params": map[string]any{"model": "openai/x"}})
	if r.Status != 403 || !strings.Contains(string(r.Body), "not allowed to call this route") || !strings.Contains(string(r.Body), "/model/new") {
		t.Fatalf("management route denial: %d %s", r.Status, r.Body)
	}
	// exhausted budget: 422 budget_exceeded
	bkey, _ := h.genKey(map[string]any{"max_budget": 0.0000001})
	h.do("POST", "/v1/chat/completions", bkey, chatBody("chat-ok", "x"))
	r = h.do("POST", "/v1/chat/completions", bkey, chatBody("chat-ok", "x"))
	if r.Status != 422 || errCode(t, r) != "budget_exceeded" {
		t.Fatalf("budget exceeded: %d %s", r.Status, r.Body)
	}
}

func TestLiteLLMManagementCompat(t *testing.T) {
	h := newHarness(t, "")

	// health probes
	if r := h.do("GET", "/health/liveliness", "", nil); r.Status != 200 || !strings.Contains(string(r.Body), "I'm alive!") {
		t.Fatalf("liveliness: %d %s", r.Status, r.Body)
	}
	if r := h.do("GET", "/health/readiness", "", nil); r.Status != 200 || r.JSON(t)["status"] != "healthy" || r.JSON(t)["db"] != "connected" || r.JSON(t)["version"] != nil {
		t.Fatalf("readiness must report healthy/connected and no version to anonymous callers: %d %s", r.Status, r.Body)
	}
	if r := h.do("GET", "/health/readiness/details", "", nil); r.Status != 401 {
		t.Fatalf("readiness details must require auth: %d", r.Status)
	}
	if r := h.do("GET", "/health/readiness/details", masterKey, nil); r.Status != 200 || r.JSON(t)["litellm_version"] == nil || r.JSON(t)["db"] != "connected" {
		t.Fatalf("readiness details: %d %s", r.Status, r.Body)
	}

	// keys: unset fields are null, set fields echo; explicit null clears the budget and its schedule
	r := h.do("POST", "/key/generate", masterKey, map[string]any{"key_alias": "compat-key", "max_budget": 5, "budget_duration": "30d", "rpm_limit": 7})
	gen := r.JSON(t)
	key, hash := gen["key"].(string), gen["token"].(string)
	if gen["tpm_limit"] != nil || gen["team_id"] != nil || gen["rpm_limit"] != 7.0 || gen["budget_duration"] != "30d" || gen["key_name"] == "" {
		t.Fatalf("key/generate view: %s", r.Body)
	}
	info := h.do("GET", "/key/info?key="+key, masterKey, nil).JSON(t)["info"].(map[string]any)
	if info["budget_reset_at"] == nil || info["key_alias"] != "compat-key" || info["user_id"] != nil {
		t.Fatalf("key/info view: %v", info)
	}
	if strings.Contains(fmt.Sprint(info), key) {
		t.Fatalf("key/info must never contain the plaintext key")
	}
	h.do("POST", "/key/update", masterKey, map[string]any{"key": key, "max_budget": nil, "budget_duration": nil})
	info = h.do("GET", "/key/info?key="+hash, masterKey, nil).JSON(t)["info"].(map[string]any)
	if info["max_budget"] != nil || info["budget_duration"] != nil || info["budget_reset_at"] != nil || info["rpm_limit"] != 7.0 {
		t.Fatalf("explicit null must clear budget fields only: %v", info)
	}

	// /key/list: LiteLLM fields next to the native page; key_alias is an exact filter
	h.genKey(map[string]any{"key_alias": "compat-key-2"})
	lst := h.do("GET", "/key/list?key_alias=compat-key", masterKey, nil).JSON(t)
	if lst["total_count"] != 1.0 || len(lst["keys"].([]any)) != 1 || lst["total"] != 1.0 {
		t.Fatalf("key/list key_alias filter: %v", lst)
	}
	if strings.Contains(fmt.Sprint(lst), key) {
		t.Fatalf("key/list must never contain a plaintext key")
	}

	// /key/health for the calling key, /key/bulk_update with per-key outcome
	if r := h.do("POST", "/key/health", key, map[string]any{}); r.Status != 200 || r.JSON(t)["key"] != "healthy" {
		t.Fatalf("key/health: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/key/health", "sk-not-a-key-0000000000", map[string]any{}); r.Status != 401 {
		t.Fatalf("key/health with a bad key: %d", r.Status)
	}
	bulk := h.do("POST", "/key/bulk_update", masterKey, map[string]any{"keys": []any{
		map[string]any{"key": key, "max_budget": 42}, map[string]any{"key": "sk-missing-000000000000", "max_budget": 1}}})
	bm := bulk.JSON(t)
	if bulk.Status != 200 || bm["total_requested"] != 2.0 || len(bm["successful_updates"].([]any)) != 1 || len(bm["failed_updates"].([]any)) != 1 {
		t.Fatalf("key/bulk_update: %d %s", bulk.Status, bulk.Body)
	}
	if r := h.do("POST", "/key/bulk_update", key, map[string]any{"keys": []any{map[string]any{"key": key, "max_budget": 1e9}}}); r.Status != 403 {
		t.Fatalf("key/bulk_update must be admin only: %d", r.Status)
	}
	if got := h.do("GET", "/key/info?key="+hash, masterKey, nil).JSON(t)["info"].(map[string]any)["max_budget"]; got != 42.0 {
		t.Fatalf("bulk update not applied: %v", got)
	}

	// teams: bare array without paging (LiteLLM), page object with limit (console); block/unblock
	h.do("POST", "/team/new", masterKey, map[string]any{"team_id": "compat-team", "team_alias": "Compat"})
	if arr, ok := h.jsonAny(h.do("GET", "/team/list", masterKey, nil)).([]any); !ok || len(arr) != 1 {
		t.Fatalf("team/list without paging must be a bare array")
	}
	if pg := h.do("GET", "/team/list?limit=10", masterKey, nil).JSON(t); pg["total"] != 1.0 {
		t.Fatalf("team/list paged: %v", pg)
	}
	tkey, _ := h.genKey(map[string]any{"team_id": "compat-team"})
	if r := h.do("POST", "/team/block", masterKey, map[string]any{"team_id": "compat-team"}); r.Status != 200 || r.JSON(t)["blocked"] != true {
		t.Fatalf("team/block: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/chat/completions", tkey, chatBody("chat-ok", "x")); r.Status != 403 {
		t.Fatalf("blocked team key must be refused: %d", r.Status)
	}
	h.do("POST", "/team/unblock", masterKey, map[string]any{"team_id": "compat-team"})
	if r := h.do("POST", "/v1/chat/completions", tkey, chatBody("chat-ok", "x")); r.Status != 200 {
		t.Fatalf("unblocked team key: %d %s", r.Status, r.Body)
	}

	// users: user_role is stored, echoed and enforced; only the master key may grant a management role
	r = h.do("POST", "/user/new", masterKey, map[string]any{"user_id": "compat-admin", "user_email": "a@example.com", "user_role": "proxy_admin",
		"metadata": map[string]any{"_stllm": map[string]any{"user_role": "x"}, "dept": "rd"}})
	if u := r.JSON(t); r.Status != 200 || u["user_role"] != "proxy_admin" || u["metadata"].(map[string]any)["_stllm"] != nil {
		t.Fatalf("user/new: %d %s", r.Status, r.Body)
	}
	h.do("POST", "/user/new", masterKey, map[string]any{"user_id": "compat-plain", "user_role": "internal_user"})
	adminKey, _ := h.genKey(map[string]any{"user_id": "compat-admin"})
	plainKey, _ := h.genKey(map[string]any{"user_id": "compat-plain"})
	if r := h.do("GET", "/user/list", adminKey, nil); r.Status != 200 {
		t.Fatalf("a proxy_admin user's key must reach the management API: %d %s", r.Status, r.Body)
	}
	if r := h.do("GET", "/user/list", plainKey, nil); r.Status != 403 {
		t.Fatalf("an internal_user key must not reach the management API: %d", r.Status)
	}
	if r := h.do("POST", "/user/update", adminKey, map[string]any{"user_id": "compat-plain", "user_role": "proxy_admin"}); r.Status != 403 {
		t.Fatalf("only the master key may grant a management role: %d %s", r.Status, r.Body)
	}
	ul := h.do("GET", "/user/list?user_ids=compat-plain,missing", masterKey, nil).JSON(t)
	if ul["total"] != 1.0 || len(ul["users"].([]any)) != 1 || ul["users"].([]any)[0].(map[string]any)["user_role"] != "internal_user" {
		t.Fatalf("user/list user_ids: %v", ul)
	}
	if ui := h.do("GET", "/user/info?user_id=compat-admin", masterKey, nil).JSON(t); ui["user_info"].(map[string]any)["user_role"] != "proxy_admin" {
		t.Fatalf("user/info user_role: %v", ui)
	}
}

func TestLiteLLMSpendLogCompat(t *testing.T) {
	h := newHarness(t, "")
	key, hash := h.genKey(map[string]any{"key_alias": "spend-compat"})
	for i := 0; i < 3; i++ {
		if r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "hello", "user", "end-user-1", "metadata", map[string]any{"tags": []string{"t1"}})); r.Status != 200 {
			t.Fatalf("chat: %d %s", r.Status, r.Body)
		}
	}
	var rows []any
	eventually(t, "spend rows", func() bool {
		rows, _ = h.jsonAny(h.do("GET", "/spend/logs?api_key="+key, masterKey, nil)).([]any)
		return len(rows) == 3
	})
	row := rows[0].(map[string]any)
	if row["api_key"] != hash || row["spend"].(float64) <= 0 || row["call_type"] != "acompletion" || row["end_user"] != "end-user-1" ||
		row["startTime"] == nil || row["model_id"] == "" || row["status"] != "success" || row["cache_hit"] != "False" ||
		fmt.Sprint(row["request_tags"]) != "[t1]" || row["metadata"].(map[string]any)["user_api_key_alias"] != "spend-compat" {
		t.Fatalf("LiteLLM spend row fields: %v", row)
	}
	if strings.Contains(fmt.Sprint(rows), key) {
		t.Fatalf("spend logs must never contain the plaintext key")
	}
	// request_id lookup, native paging, LiteLLM paging
	one, _ := h.jsonAny(h.do("GET", "/spend/logs?request_id="+row["request_id"].(string), masterKey, nil)).([]any)
	if len(one) != 1 {
		t.Fatalf("request_id filter: %v", one)
	}
	if pg := h.do("GET", "/spend/logs?limit=2&api_key="+hash, masterKey, nil).JSON(t); pg["total"] != 3.0 || len(pg["data"].([]any)) != 2 {
		t.Fatalf("native page: %v", pg)
	}
	now := time.Now().UTC()
	q := fmt.Sprintf("/spend/logs/v2?start_date=%s&end_date=%s&page=2&page_size=2&api_key=%s",
		strings.ReplaceAll(now.Add(-time.Hour).Format("2006-01-02 15:04:05"), " ", "%20"),
		strings.ReplaceAll(now.Add(time.Hour).Format("2006-01-02 15:04:05"), " ", "%20"), hash)
	v2 := h.do("GET", q, masterKey, nil).JSON(t)
	if v2["total"] != 3.0 || v2["page"] != 2.0 || v2["page_size"] != 2.0 || v2["total_pages"] != 2.0 || len(v2["data"].([]any)) != 1 {
		t.Fatalf("/spend/logs/v2: %v", v2)
	}
	if r := h.do("GET", "/spend/logs/v2?page=1", key, nil); r.Status != 403 {
		t.Fatalf("/spend/logs/v2 must be admin only: %d", r.Status)
	}
}

func TestLiteLLMKeyLifecycleCompat(t *testing.T) {
	h := newHarness(t, "")

	// delete by alias (exact match only)
	_, hashA := h.genKey(map[string]any{"key_alias": "rot-a"})
	keyAB, _ := h.genKey(map[string]any{"key_alias": "rot-ab"})
	r := h.do("POST", "/key/delete", masterKey, map[string]any{"key_aliases": []string{"rot-a"}})
	if d := r.JSON(t)["deleted_keys"].([]any); r.Status != 200 || len(d) != 1 || d[0] != hashA {
		t.Fatalf("delete by alias: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/chat/completions", keyAB, chatBody("chat-ok", "x")); r.Status != 200 {
		t.Fatalf("a key whose alias merely contains the deleted alias must survive: %d", r.Status)
	}

	// regenerate with a grace period: both secrets work until the old one expires
	old, _ := h.genKey(map[string]any{"key_alias": "rot-grace"})
	r = h.do("POST", "/key/regenerate", masterKey, map[string]any{"key": old, "grace_period": "1s"})
	if r.Status != 200 {
		t.Fatalf("regenerate: %d %s", r.Status, r.Body)
	}
	fresh := r.JSON(t)["key"].(string)
	for _, k := range []string{old, fresh} {
		if r := h.do("POST", "/v1/chat/completions", k, chatBody("chat-ok", "x")); r.Status != 200 {
			t.Fatalf("inside the grace period both keys must work: %d %s", r.Status, r.Body)
		}
	}
	eventually(t, "old key expires after the grace period", func() bool {
		return h.do("POST", "/v1/chat/completions", old, chatBody("chat-ok", "x")).Status == 401
	})
	if r := h.do("POST", "/v1/chat/completions", fresh, chatBody("chat-ok", "x")); r.Status != 200 {
		t.Fatalf("new key after grace: %d", r.Status)
	}
	if r := h.do("POST", "/key/regenerate", masterKey, map[string]any{"key": fresh, "grace_period": "90d"}); r.Status != 400 {
		t.Fatalf("an excessive grace period must be refused: %d", r.Status)
	}
	// without grace_period the old secret dies immediately
	next := h.do("POST", "/key/regenerate", masterKey, map[string]any{"key": fresh}).JSON(t)["key"].(string)
	if r := h.do("POST", "/v1/chat/completions", fresh, chatBody("chat-ok", "x")); r.Status != 401 {
		t.Fatalf("old key after plain regenerate: %d", r.Status)
	}
	_ = next

	// /user/delete answers with the number of users deleted
	h.do("POST", "/user/new", masterKey, map[string]any{"user_id": "del-1"})
	if r := h.do("POST", "/user/delete", masterKey, map[string]any{"user_ids": []string{"del-1", "never-existed"}}); strings.TrimSpace(string(r.Body)) != "1" {
		t.Fatalf("user/delete: %d %s", r.Status, r.Body)
	}
}

func TestLiteLLMRateLimitAndRoutingCompat(t *testing.T) {
	h := newHarness(t, "")
	key, _ := h.genKey(map[string]any{"rpm_limit": 5, "tpm_limit": 100000})
	r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "x"))
	if r.Header.Get("x-ratelimit-api_key-limit-requests") != "5" || r.Header.Get("x-ratelimit-api_key-remaining-requests") != "4" ||
		r.Header.Get("x-ratelimit-api_key-limit-tokens") != "100000" || r.Header.Get("x-ratelimit-api_key-remaining-tokens") == "" {
		t.Fatalf("LiteLLM per-key rate-limit headers: %v", r.Header)
	}
	plain, _ := h.genKey(nil)
	if r := h.do("POST", "/v1/chat/completions", plain, chatBody("lb", "x")); r.Header.Get("x-litellm-attempted-fallbacks") != "0" ||
		r.Header.Get("x-litellm-attempted-retries") == "" || r.Header.Get("x-litellm-model-group") != "lb" {
		t.Fatalf("LiteLLM reliability headers: %v", r.Header)
	}
	if r := h.do("POST", "/v1/chat/completions", plain, chatBody("chat-ok", "x")); r.Header.Get("x-ratelimit-api_key-limit-requests") != "" {
		t.Fatalf("no per-key headers for an unlimited key: %v", r.Header)
	}

	// router_settings_override.fallbacks applies to the requested model only and is not forwarded upstream
	body := chatBody("always-fail-nofb", "x", "router_settings_override", map[string]any{
		"fallbacks": []any{map[string]any{"always-fail-nofb": []string{"chat-ok"}}, map[string]any{"other": []string{"lb"}}}})
	h.do("POST", "/model/new", masterKey, map[string]any{"model_name": "always-fail-nofb",
		"litellm_params": map[string]any{"model": "custom/mock-chat", "api_base": h.up.URL + "/v1", "api_key": "fail-503"}})
	r = h.do("POST", "/v1/chat/completions", plain, body)
	if r.Status != 200 || r.Header.Get("X-Stllm-Fallback-From") != "always-fail-nofb" || r.Header.Get("x-litellm-attempted-fallbacks") != "1" {
		t.Fatalf("router_settings_override fallback: %d %s %v", r.Status, r.Body, r.Header)
	}
	if _, leaked := h.mock.LastBody("/chat/completions")["router_settings_override"]; leaked {
		t.Fatalf("router_settings_override must not be forwarded upstream")
	}
}

func TestLiteLLMSpendReports(t *testing.T) {
	h := newHarness(t, "")
	h.do("POST", "/team/new", masterKey, map[string]any{"team_id": "rep-team"})
	key, hash := h.genKey(map[string]any{"team_id": "rep-team"})
	for i := 0; i < 2; i++ {
		h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "hello"))
	}
	eventually(t, "global spend", func() bool {
		return h.do("GET", "/global/spend", masterKey, nil).JSON(t)["spend"].(float64) > 0
	})
	first := func(path string) map[string]any {
		arr, _ := h.jsonAny(h.do("GET", path, masterKey, nil)).([]any)
		if len(arr) == 0 {
			t.Fatalf("%s returned no rows", path)
		}
		return arr[0].(map[string]any)
	}
	if row := first("/global/spend/keys"); row["api_key"] != hash || row["total_spend"].(float64) <= 0 {
		t.Fatalf("/global/spend/keys: %v", row)
	}
	if row := first("/global/spend/teams"); row["team_id"] != "rep-team" {
		t.Fatalf("/global/spend/teams: %v", row)
	}
	if row := first("/global/spend/models"); row["model"] != "chat-ok" {
		t.Fatalf("/global/spend/models: %v", row)
	}
	if row := first("/global/spend/provider"); row["provider"] != "custom" || row["spend"].(float64) <= 0 {
		t.Fatalf("/global/spend/provider: %v", row)
	}
	if row := first("/global/spend/logs"); row["date"] == "" {
		t.Fatalf("/global/spend/logs: %v", row)
	}
	if act := h.do("GET", "/global/activity", masterKey, nil).JSON(t); act["sum_api_requests"] != 2.0 {
		t.Fatalf("/global/activity: %v", act)
	}
	keys := h.do("GET", "/spend/keys", masterKey, nil)
	if strings.Contains(string(keys.Body), key) || first("/spend/keys")["token"] != hash {
		t.Fatalf("/spend/keys: %s", keys.Body)
	}
	for _, p := range []string{"/global/spend", "/global/spend/keys", "/spend/keys", "/spend/users", "/global/activity"} {
		if r := h.do("GET", p, key, nil); r.Status != 403 {
			t.Fatalf("%s must be admin only, got %d", p, r.Status)
		}
	}
}

// An idle key must not keep reporting last window's spend: reading it applies an elapsed budget window.
func TestBudgetWindowRollsOnRead(t *testing.T) {
	h := newHarness(t, "")
	key, hash := h.genKey(map[string]any{"max_budget": 100, "budget_duration": "3s"})
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "hello")); r.Status != 200 {
		t.Fatalf("chat: %d %s", r.Status, r.Body)
	}
	info := func() map[string]any {
		return h.do("GET", "/key/info?key="+hash, masterKey, nil).JSON(t)["info"].(map[string]any)
	}
	var before string
	eventually(t, "spend recorded", func() bool {
		i := info()
		before, _ = i["budget_reset_at"].(string)
		return i["spend"].(float64) > 0
	})
	eventually(t, "idle key spend cleared and reset time advanced without any new request", func() bool {
		i := info()
		after, _ := i["budget_reset_at"].(string)
		return i["spend"].(float64) == 0 && after > before && i["total_spend"].(float64) > 0
	})
}
