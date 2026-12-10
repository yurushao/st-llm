package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"stllm/internal/mockllm"
)

// extModels are the deployments the Responses / Files / Batches tests add to the base config (%[1]s = mock URL).
const extModels = `
  - model_name: resp-native
    params: { model: custom/mock-resp, api_base: %[1]s/v1, api_key: resp-key, responses_api: true }
    model_info: { input_cost_per_mtok: 1000, output_cost_per_mtok: 2000 }
  - model_name: resp-native-2
    params: { model: custom/mock-resp, api_base: %[1]s/v1, api_key: resp-key-2, responses_api: true }
  - model_name: resp-azure
    params: { model: azure/my-deploy, api_base: %[1]s, api_key: azure-key }
  - model_name: resp-down
    params: { model: custom/mock-resp, api_base: %[1]s/v1, api_key: fail-503, responses_api: true }
  - model_name: resp-cut
    params: { model: custom/mock-resp, api_base: %[1]s/v1, api_key: cut-stream, responses_api: true }
  - model_name: resp-mixed
    params: { model: custom/mock-resp, api_base: %[1]s/v1, api_key: fail-500, responses_api: true, order: 1 }
  - model_name: resp-mixed
    params: { model: custom/mock-chat, api_base: %[1]s/v1, api_key: mixed-chat-key, order: 2 }
  - model_name: batch-a
    params: { model: custom/mock-batch, api_base: %[1]s/v1, api_key: batch-key }
    model_info: { input_cost_per_mtok: 1000, output_cost_per_mtok: 2000 }
  - model_name: batch-b
    params: { model: custom/mock-batch-b, api_base: %[1]s/v1, api_key: batch-key-b }
  - model_name: batch-global
    params: { model: custom/mock-batch, api_base: %[1]s/v1, api_key: batch-global-key, region: global }
  - model_name: batch-nousage
    params: { model: custom/mock-batch, api_base: %[1]s/v1, api_key: no-usage }
    model_info: { input_cost_per_mtok: 1000, output_cost_per_mtok: 2000 }
  - model_name: batch-azure
    params: { model: azure/batch-deploy, api_base: %[1]s, api_key: azure-batch-key }
`

// newExtHarness is newHarness with the extra deployments above. general holds extra lines for the `general:`
// block (two-space indented), tail is appended as further top-level YAML.
func newExtHarness(t *testing.T, general, tail string) *harness {
	t.Helper()
	mock := mockllm.New()
	up := httptest.NewServer(mock.Handler())
	dir := t.TempDir()
	cfg := fmt.Sprintf(baseConfig+extModels, up.URL, dir)
	if general != "" {
		cfg = strings.Replace(cfg, "general:\n", "general:\n"+general, 1)
	}
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfg+tail), 0o600); err != nil {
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

func respBody(model string, input any, kv ...any) map[string]any {
	b := map[string]any{"model": model, "input": input}
	for i := 0; i+1 < len(kv); i += 2 {
		b[kv[i].(string)] = kv[i+1]
	}
	return b
}

// outputText concatenates the output_text parts of a Response object.
func outputText(m map[string]any) string {
	var sb strings.Builder
	out, _ := m["output"].([]any)
	for _, it := range out {
		im, _ := it.(map[string]any)
		parts, _ := im["content"].([]any)
		for _, p := range parts {
			if pm, _ := p.(map[string]any); pm["type"] == "output_text" {
				s, _ := pm["text"].(string)
				sb.WriteString(s)
			}
		}
	}
	return sb.String()
}

func firstItem(t *testing.T, m map[string]any, typ string) map[string]any {
	t.Helper()
	out, _ := m["output"].([]any)
	for _, it := range out {
		if im, _ := it.(map[string]any); im["type"] == typ {
			return im
		}
	}
	t.Fatalf("no %s item in output: %v", typ, m["output"])
	return nil
}

type respStreamResult struct {
	types []string
	text  string
	args  string
	final map[string]any
	last  string
}

// readResponsesStream parses a Responses SSE body and asserts the invariants every stream must keep:
// event name == type, sequence_number counting up from 0, no [DONE], a single terminal event at the end.
func readResponsesStream(t *testing.T, body []byte) respStreamResult {
	t.Helper()
	if strings.Contains(string(body), "[DONE]") {
		t.Errorf("Responses streams do not end with [DONE]: %s", body)
	}
	var res respStreamResult
	events := parseSSE(t, body)
	for i, ev := range events {
		var m map[string]any
		if err := json.Unmarshal([]byte(ev.Data), &m); err != nil {
			t.Fatalf("event %d is not JSON: %s", i, ev.Data)
		}
		typ, _ := m["type"].(string)
		if typ != ev.Event {
			t.Errorf("event %d: SSE event %q != type %q", i, ev.Event, typ)
		}
		if seq, ok := m["sequence_number"].(float64); !ok || int(seq) != i {
			t.Errorf("event %d (%s): sequence_number = %v", i, typ, m["sequence_number"])
		}
		res.types = append(res.types, typ)
		switch typ {
		case "response.output_text.delta":
			s, _ := m["delta"].(string)
			res.text += s
		case "response.function_call_arguments.delta":
			s, _ := m["delta"].(string)
			res.args += s
		case "response.completed", "response.incomplete", "response.failed":
			res.final, _ = m["response"].(map[string]any)
			if i != len(events)-1 {
				t.Errorf("terminal event %s at %d of %d", typ, i, len(events))
			}
		}
		res.last = typ
	}
	return res
}

func (h *harness) spendRows(hash string) []map[string]any {
	data, _ := h.do("GET", "/spend/logs?limit=100&api_key="+hash, masterKey, nil).JSON(h.t)["data"].([]any)
	out := make([]map[string]any, 0, len(data))
	for _, d := range data {
		out = append(out, d.(map[string]any))
	}
	return out
}

func TestResponsesBridgeToOpenAIChat(t *testing.T) {
	h := newExtHarness(t, "", "")
	key, hash := h.genKey(map[string]any{"key_alias": "codex"})
	r := h.do("POST", "/v1/responses", key, respBody("chat-ok", "你好", "instructions", "简短回答", "max_output_tokens", 64, "temperature", 0.3),
		"X-Litellm-Customer-Id", "cust-7", "X-Litellm-Tags", "codex, nightly")
	if r.Status != 200 {
		t.Fatalf("status %d: %s", r.Status, r.Body)
	}
	m := r.JSON(t)
	if m["object"] != "response" || m["status"] != "completed" || m["model"] != "chat-ok" || !strings.HasPrefix(m["id"].(string), "resp_") {
		t.Fatalf("response object: %s", r.Body)
	}
	if got := outputText(m); got != "echo: 你好" {
		t.Fatalf("output text = %q", got)
	}
	msg := firstItem(t, m, "message")
	if msg["role"] != "assistant" || msg["status"] != "completed" || !strings.HasPrefix(msg["id"].(string), "msg_") {
		t.Fatalf("message item: %v", msg)
	}
	u, _ := m["usage"].(map[string]any)
	if u["input_tokens"].(float64) <= 0 || u["output_tokens"].(float64) <= 0 || u["total_tokens"] != u["input_tokens"].(float64)+u["output_tokens"].(float64) {
		t.Fatalf("usage: %v", u)
	}
	if _, ok := u["input_tokens_details"].(map[string]any)["cached_tokens"]; !ok {
		t.Fatalf("usage details missing: %v", u)
	}
	if m["instructions"] != "简短回答" || m["max_output_tokens"].(float64) != 64 || m["store"] != true {
		t.Fatalf("echoed request fields: %s", r.Body)
	}
	if r.Header.Get("X-Stllm-Responses-Mode") != "bridge" || r.Header.Get("X-Stllm-Model-Group") != "chat-ok" || r.Header.Get("X-Stllm-Deployment-Id") == "" {
		t.Fatalf("headers: %v", r.Header)
	}
	if c := r.Header.Get("X-Stllm-Response-Cost"); c == "" || c == "0" || r.Header.Get("X-Litellm-Response-Cost") != c {
		t.Fatalf("cost header = %q", c)
	}
	up := h.mock.LastBody("/chat/completions")
	msgs, _ := up["messages"].([]any)
	if up["model"] != "mock-chat" || len(msgs) != 2 || msgs[0].(map[string]any)["role"] != "system" || msgs[0].(map[string]any)["content"] != "简短回答" ||
		msgs[1].(map[string]any)["content"] != "你好" || up["max_tokens"].(float64) != 64 || up["temperature"].(float64) != 0.3 {
		t.Fatalf("upstream chat body: %v", up)
	}
	for _, leaked := range []string{"input", "instructions", "max_output_tokens", "store"} {
		if _, has := up[leaked]; has {
			t.Fatalf("Responses-only field %q reached the chat upstream: %v", leaked, up)
		}
	}
	if h.mock.LastBody("/responses") != nil {
		t.Fatal("a bridge deployment must not be called on /responses")
	}
	eventually(t, "responses spend row", func() bool {
		rows := h.spendRows(hash)
		info := h.do("GET", "/key/info?key="+hash, masterKey, nil).JSON(t)["info"].(map[string]any)
		if len(rows) != 1 || info["spend"].(float64) <= 0 {
			return false
		}
		l := rows[0]
		tags, _ := l["request_tags"].([]any)
		return l["endpoint"] == "responses" && l["call_type"] == "aresponses" && l["status"] == "success" && l["model_group"] == "chat-ok" &&
			l["prompt_tokens"] == u["input_tokens"] && l["completion_tokens"] == u["output_tokens"] && l["cost"].(float64) == info["spend"].(float64) &&
			l["end_user"] == "cust-7" && len(tags) == 2 && tags[0] == "codex" && tags[1] == "nightly"
	})
	// the route also exists without the /v1 prefix
	if r := h.do("POST", "/responses", key, respBody("chat-ok", "x")); r.Status != 200 {
		t.Fatalf("/responses: %d %s", r.Status, r.Body)
	}
}

func TestResponsesBridgeToAnthropic(t *testing.T) {
	h := newExtHarness(t, "", "")
	key, _ := h.genKey(nil)
	r := h.do("POST", "/v1/responses", key, respBody("claude", []any{
		map[string]any{"role": "developer", "content": "你是助手"},
		map[string]any{"type": "message", "role": "user", "content": []any{map[string]any{"type": "input_text", "text": "讲个笑话"}}},
	}, "max_output_tokens", 128))
	if r.Status != 200 {
		t.Fatalf("status %d: %s", r.Status, r.Body)
	}
	m := r.JSON(t)
	if outputText(m) != "echo: 讲个笑话" || m["status"] != "completed" || m["model"] != "claude" {
		t.Fatalf("response: %s", r.Body)
	}
	up := h.mock.LastBody("/messages")
	if up["model"] != "mock-claude" || up["system"] != "你是助手" || up["max_tokens"].(float64) != 128 {
		t.Fatalf("upstream messages body: %v", up)
	}
	if c := r.Header.Get("X-Stllm-Response-Cost"); c == "" || c == "0" {
		t.Fatalf("cost header = %q", c)
	}
	// tool call through the Anthropic bridge, then the tool result on the next turn
	tools := []any{map[string]any{"type": "function", "name": "get_weather", "description": "查询天气",
		"parameters": map[string]any{"type": "object", "properties": map[string]any{"city": map[string]any{"type": "string"}}}, "strict": true}}
	r = h.do("POST", "/v1/responses", key, respBody("claude", "please call_tool", "tools", tools))
	m = r.JSON(t)
	fc := firstItem(t, m, "function_call")
	if fc["name"] != "get_weather" || fc["call_id"] != "toolu_mock1" || fc["arguments"] != `{"city":"北京"}` || fc["status"] != "completed" {
		t.Fatalf("function_call item: %v", fc)
	}
	upTools, _ := h.mock.LastBody("/messages")["tools"].([]any)
	if len(upTools) != 1 || upTools[0].(map[string]any)["name"] != "get_weather" || upTools[0].(map[string]any)["input_schema"] == nil {
		t.Fatalf("upstream tools: %v", upTools)
	}
	r = h.do("POST", "/v1/responses", key, respBody("claude", []any{
		map[string]any{"type": "function_call_output", "call_id": "toolu_mock1", "output": "晴, 25 度"},
	}, "tools", tools, "previous_response_id", m["id"]))
	if r.Status != 200 {
		t.Fatalf("tool result turn: %d %s", r.Status, r.Body)
	}
	raw, _ := json.Marshal(h.mock.LastBody("/messages"))
	for _, want := range []string{`"tool_use"`, `"toolu_mock1"`, `"tool_result"`, "晴, 25 度", "please call_tool"} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("upstream conversation lacks %s: %s", want, raw)
		}
	}
}

func TestResponsesBridgeStreaming(t *testing.T) {
	h := newExtHarness(t, "", "")
	key, hash := h.genKey(nil)
	wantText := "response.created response.in_progress response.output_item.added response.content_part.added " +
		"DELTAS response.output_text.done response.content_part.done response.output_item.done response.completed"
	for _, model := range []string{"chat-ok", "claude"} {
		r := h.do("POST", "/v1/responses", key, respBody(model, "流式输出测试内容", "stream", true))
		if r.Status != 200 || !strings.HasPrefix(r.Header.Get("Content-Type"), "text/event-stream") {
			t.Fatalf("%s: %d %v %s", model, r.Status, r.Header, r.Body)
		}
		s := readResponsesStream(t, r.Body)
		joined := strings.Join(s.types, " ")
		collapsed := strings.ReplaceAll(joined, strings.Repeat("response.output_text.delta ", strings.Count(joined, "response.output_text.delta")), "DELTAS ")
		if collapsed != wantText || strings.Count(joined, "response.output_text.delta") < 2 {
			t.Fatalf("%s: event sequence:\n got %s\nwant %s", model, joined, wantText)
		}
		if s.text != "echo: 流式输出测试内容" || outputText(s.final) != s.text || s.final["status"] != "completed" || s.final["model"] != model {
			t.Fatalf("%s: text %q final %v", model, s.text, s.final)
		}
		u, _ := s.final["usage"].(map[string]any)
		if u["input_tokens"].(float64) <= 0 || u["output_tokens"].(float64) <= 0 {
			t.Fatalf("%s: usage in response.completed: %v", model, u)
		}
		if r.Header.Get("X-Stllm-Responses-Mode") != "bridge" {
			t.Fatalf("%s: mode header %v", model, r.Header)
		}
	}
	// function call arguments stream as deltas and finish with .done
	tools := []any{map[string]any{"type": "function", "name": "get_weather", "parameters": map[string]any{"type": "object"}}}
	for model, callID := range map[string]string{"chat-ok": "call_mock1", "claude": "toolu_mock1"} {
		r := h.do("POST", "/v1/responses", key, respBody(model, "call_tool now", "stream", true, "tools", tools))
		s := readResponsesStream(t, r.Body)
		joined := strings.Join(s.types, " ")
		if !strings.Contains(joined, "response.output_item.added response.function_call_arguments.delta") ||
			!strings.Contains(joined, "response.function_call_arguments.done response.output_item.done response.completed") {
			t.Fatalf("%s: tool event sequence: %s", model, joined)
		}
		fc := firstItem(t, s.final, "function_call")
		if s.args != `{"city":"北京"}` || fc["arguments"] != s.args || fc["call_id"] != callID || fc["name"] != "get_weather" {
			t.Fatalf("%s: args %q item %v", model, s.args, fc)
		}
	}
	eventually(t, "stream rows billed", func() bool {
		rows := h.spendRows(hash)
		if len(rows) != 4 {
			return false
		}
		for _, l := range rows {
			if l["endpoint"] != "responses" || l["stream"] != true || l["status"] != "success" || l["total_tokens"].(float64) <= 0 {
				return false
			}
		}
		return true
	})
}

func TestResponsesNativePassthrough(t *testing.T) {
	h := newExtHarness(t, "", "")
	key, hash := h.genKey(nil)
	other, _ := h.genKey(nil)
	hosted := []any{map[string]any{"type": "web_search_preview"}}
	r := h.do("POST", "/v1/responses", key, respBody("resp-native", "原生透传", "tools", hosted, "tags", []any{"t1"}))
	if r.Status != 200 {
		t.Fatalf("status %d: %s", r.Status, r.Body)
	}
	m := r.JSON(t)
	id, _ := m["id"].(string)
	if r.Header.Get("X-Stllm-Responses-Mode") != "native" || !strings.HasPrefix(id, "resp_mock") || outputText(m) != "echo: 原生透传" {
		t.Fatalf("native response: %v %s", r.Header, r.Body)
	}
	up := h.mock.LastBody("/responses")
	if up["model"] != "mock-resp" || up["input"] != "原生透传" || up["tools"] == nil {
		t.Fatalf("upstream responses body: %v", up)
	}
	if _, leaked := up["tags"]; leaked {
		t.Fatalf("gateway field reached the upstream: %v", up)
	}
	if h.mock.Hits("resp-key") != 1 || h.mock.LastBody("/chat/completions") != nil {
		t.Fatal("native deployment must be called on /responses only")
	}
	if c := r.Header.Get("X-Stllm-Response-Cost"); c == "" || c == "0" {
		t.Fatalf("cost header = %q", c)
	}
	// follow-up turn is pinned to the deployment that owns the upstream response
	r = h.do("POST", "/v1/responses", key, respBody("resp-native", "第二轮", "previous_response_id", id))
	if r.Status != 200 || outputText(r.JSON(t)) != "echo(turn 2): 第二轮" || h.mock.LastBody("/responses")["previous_response_id"] != id {
		t.Fatalf("pinned follow-up: %d %s", r.Status, r.Body)
	}
	// ... and cannot be continued by another tenant, even though both share the upstream credential
	hits := h.mock.Total()
	r = h.do("POST", "/v1/responses", other, respBody("resp-native", "偷看", "previous_response_id", id))
	if r.Status != 400 || errCode(t, r) != "previous_response_not_found" || h.mock.Total() != hits {
		t.Fatalf("cross-tenant previous_response_id: %d %s", r.Status, r.Body)
	}
	// nor through a different deployment of the same key
	r = h.do("POST", "/v1/responses", key, respBody("resp-native-2", "换部署", "previous_response_id", id))
	if r.Status == 200 || h.mock.Hits("resp-key-2") != 0 {
		t.Fatalf("a native response id must stay on its deployment: %d %s", r.Status, r.Body)
	}

	// sub-resources are forwarded for the owner and hidden from everyone else
	if g := h.do("GET", "/v1/responses/"+id, key, nil); g.Status != 200 || g.JSON(t)["id"] != id {
		t.Fatalf("GET: %d %s", g.Status, g.Body)
	}
	if g := h.do("GET", "/v1/responses/"+id+"/input_items", key, nil); g.Status != 200 || g.JSON(t)["object"] != "list" {
		t.Fatalf("input_items: %d %s", g.Status, g.Body)
	}
	for _, path := range []string{"/v1/responses/" + id, "/v1/responses/" + id + "/input_items"} {
		if g := h.do("GET", path, other, nil); g.Status != 404 {
			t.Fatalf("cross-tenant GET %s: %d %s", path, g.Status, g.Body)
		}
	}
	if d := h.do("DELETE", "/v1/responses/"+id, other, nil); d.Status != 404 {
		t.Fatalf("cross-tenant DELETE: %d %s", d.Status, d.Body)
	}
	if c := h.do("POST", "/v1/responses/"+id+"/cancel", key, nil); c.Status != 200 || c.JSON(t)["status"] != "cancelled" {
		t.Fatalf("cancel: %d %s", c.Status, c.Body)
	}
	if d := h.do("DELETE", "/v1/responses/"+id, key, nil); d.Status != 200 || d.JSON(t)["deleted"] != true {
		t.Fatalf("DELETE: %d %s", d.Status, d.Body)
	}
	if g := h.do("GET", "/v1/responses/"+id, key, nil); g.Status != 404 {
		t.Fatalf("GET after delete: %d %s", g.Status, g.Body)
	}

	// streaming passthrough keeps the upstream's events and still meters them
	r = h.do("POST", "/v1/responses", key, respBody("resp-native", "原生流式透传内容", "stream", true))
	s := readResponsesStream(t, r.Body)
	if s.text != "echo: 原生流式透传内容" || s.last != "response.completed" || s.types[0] != "response.created" ||
		!strings.HasPrefix(s.final["id"].(string), "resp_mock") {
		t.Fatalf("native stream: %v %q", s.types, s.text)
	}
	sid := s.final["id"].(string)
	if g := h.do("GET", "/v1/responses/"+sid, key, nil); g.Status != 200 {
		t.Fatalf("streamed native response is not addressable: %d %s", g.Status, g.Body)
	}
	// store:false responses are not remembered, so they cannot be referenced later
	r = h.do("POST", "/v1/responses", key, respBody("resp-native", "不存", "store", false))
	if g := h.do("GET", "/v1/responses/"+r.JSON(t)["id"].(string), key, nil); g.Status != 404 {
		t.Fatalf("store:false response addressable: %d", g.Status)
	}
	eventually(t, "native rows billed with upstream usage", func() bool {
		n := 0
		for _, l := range h.spendRows(hash) {
			if l["status"] == "success" && l["cost"].(float64) > 0 && l["model"] == "mock-resp" && l["endpoint"] == "responses" {
				n++
			}
		}
		return n == 4
	})

	// Azure: the v1 resource path, api-key auth, deployment name as the model
	r = h.do("POST", "/v1/responses", key, respBody("resp-azure", "azure"))
	if r.Status != 200 || r.Header.Get("X-Stllm-Responses-Mode") != "native" || h.mock.Hits("azure-key") != 1 || h.mock.LastBody("/responses")["model"] != "my-deploy" {
		t.Fatalf("azure native: %d %v %s", r.Status, h.mock.LastBody("/responses"), r.Body)
	}
}

func TestResponsesBridgeConversationStore(t *testing.T) {
	h := newExtHarness(t, "", "")
	key, _ := h.genKey(nil)
	other, _ := h.genKey(nil)
	r1 := h.do("POST", "/v1/responses", key, respBody("chat-ok", "我叫小明", "instructions", "第一轮的系统提示"))
	id1 := r1.JSON(t)["id"].(string)
	r2 := h.do("POST", "/v1/responses", key, respBody("chat-ok", "我叫什么", "previous_response_id", id1))
	if r2.Status != 200 || r2.JSON(t)["previous_response_id"] != id1 {
		t.Fatalf("turn 2: %d %s", r2.Status, r2.Body)
	}
	msgs, _ := h.mock.LastBody("/chat/completions")["messages"].([]any)
	var seq []string
	for _, m := range msgs {
		mm := m.(map[string]any)
		seq = append(seq, fmt.Sprintf("%v:%v", mm["role"], mm["content"]))
	}
	// instructions are not carried over; the earlier user turn and the model's answer are
	if got := strings.Join(seq, " | "); got != "user:我叫小明 | assistant:echo: 我叫小明 | user:我叫什么" {
		t.Fatalf("replayed conversation: %s", got)
	}
	id2 := r2.JSON(t)["id"].(string)
	// a third turn through a different (Anthropic) deployment still sees the whole conversation
	if r3 := h.do("POST", "/v1/responses", key, respBody("claude", "再说一遍", "previous_response_id", id2)); r3.Status != 200 {
		t.Fatalf("turn 3: %d %s", r3.Status, r3.Body)
	} else if raw, _ := json.Marshal(h.mock.LastBody("/messages")); !strings.Contains(string(raw), "我叫小明") || !strings.Contains(string(raw), "echo: 我叫什么") {
		t.Fatalf("turn 3 upstream: %s", raw)
	}
	// ... and so does a native deployment: the stored conversation is replayed as input, not referenced by id
	if r4 := h.do("POST", "/v1/responses", key, respBody("resp-native", "原生接力", "previous_response_id", id2)); r4.Status != 200 {
		t.Fatalf("turn 4 (native): %d %s", r4.Status, r4.Body)
	} else {
		up := h.mock.LastBody("/responses")
		items, _ := up["input"].([]any)
		if _, has := up["previous_response_id"]; has || len(items) != 5 {
			t.Fatalf("native replay body: %v", up)
		}
	}

	g := h.do("GET", "/v1/responses/"+id2, key, nil)
	if g.Status != 200 || g.JSON(t)["id"] != id2 || outputText(g.JSON(t)) != "echo: 我叫什么" {
		t.Fatalf("GET: %d %s", g.Status, g.Body)
	}
	items := h.do("GET", "/v1/responses/"+id2+"/input_items?order=asc", key, nil).JSON(t)
	data, _ := items["data"].([]any)
	if items["object"] != "list" || len(data) != 3 || items["has_more"] != false || items["first_id"] == nil {
		t.Fatalf("input_items: %v", items)
	}
	for _, d := range data {
		if id, _ := d.(map[string]any)["id"].(string); id == "" {
			t.Fatalf("input item without id: %v", d)
		}
	}
	page := h.do("GET", "/v1/responses/"+id2+"/input_items?limit=2", key, nil).JSON(t)
	if pd, _ := page["data"].([]any); len(pd) != 2 || page["has_more"] != true || pd[0].(map[string]any)["id"] != data[2].(map[string]any)["id"] {
		t.Fatalf("input_items paging (desc by default): %v", page)
	}
	if c := h.do("POST", "/v1/responses/"+id2+"/cancel", key, nil); c.Status != 400 {
		t.Fatalf("cancel of a non-background response: %d %s", c.Status, c.Body)
	}
	// tenant isolation
	for _, probe := range []resp{
		h.do("GET", "/v1/responses/"+id2, other, nil),
		h.do("GET", "/v1/responses/"+id2+"/input_items", other, nil),
		h.do("DELETE", "/v1/responses/"+id2, other, nil),
		h.do("GET", "/v1/responses/"+id2, "", nil),
	} {
		if probe.Status != 404 && probe.Status != 401 {
			t.Fatalf("foreign access: %d %s", probe.Status, probe.Body)
		}
	}
	hits := h.mock.Total()
	if r := h.do("POST", "/v1/responses", other, respBody("chat-ok", "x", "previous_response_id", id2)); r.Status != 400 ||
		errCode(t, r) != "previous_response_not_found" || h.mock.Total() != hits {
		t.Fatalf("foreign previous_response_id: %d %s", r.Status, r.Body)
	}
	if d := h.do("DELETE", "/v1/responses/"+id2, key, nil); d.Status != 200 || d.JSON(t)["deleted"] != true || d.JSON(t)["id"] != id2 {
		t.Fatalf("DELETE: %d %s", d.Status, d.Body)
	}
	if g := h.do("GET", "/v1/responses/"+id2, key, nil); g.Status != 404 {
		t.Fatalf("GET after delete: %d", g.Status)
	}
	// store:false is honoured
	r := h.do("POST", "/v1/responses", key, respBody("chat-ok", "别存", "store", false))
	if r.JSON(t)["store"] != false {
		t.Fatalf("store echo: %s", r.Body)
	}
	if n := h.do("POST", "/v1/responses", key, respBody("chat-ok", "x", "previous_response_id", r.JSON(t)["id"])); n.Status != 400 {
		t.Fatalf("store:false response was resumable: %d", n.Status)
	}
	// streamed bridge responses are stored too
	sr := h.do("POST", "/v1/responses", key, respBody("chat-ok", "流式也要存", "stream", true))
	sid := readResponsesStream(t, sr.Body).final["id"].(string)
	if g := h.do("GET", "/v1/responses/"+sid, key, nil); g.Status != 200 || outputText(g.JSON(t)) != "echo: 流式也要存" {
		t.Fatalf("stored stream response: %d %s", g.Status, g.Body)
	}
}

func TestResponsesFallbackAndRetries(t *testing.T) {
	h := newExtHarness(t, "", "")
	key, hash := h.genKey(nil)
	// configured fallback (bridge group -> bridge group)
	r := h.do("POST", "/v1/responses", key, respBody("always-fail", "回退"))
	if r.Status != 200 || r.Header.Get("X-Stllm-Fallback-From") != "always-fail" || outputText(r.JSON(t)) != "echo: 回退" {
		t.Fatalf("fallback: %d %v %s", r.Status, r.Header, r.Body)
	}
	// native group down -> per-request fallback to an Anthropic bridge group, decided before the first byte of a stream
	r = h.do("POST", "/v1/responses", key, respBody("resp-down", "流式回退", "stream", true, "fallbacks", []any{"claude"}))
	s := readResponsesStream(t, r.Body)
	if r.Status != 200 || s.text != "echo: 流式回退" || s.last != "response.completed" || r.Header.Get("X-Stllm-Fallback-From") != "resp-down" ||
		r.Header.Get("X-Stllm-Responses-Mode") != "bridge" || h.mock.Hits("fail-503") == 0 {
		t.Fatalf("stream fallback: %d %v %v", r.Status, r.Header, s.types)
	}
	// one group mixing a broken native deployment and a healthy chat deployment: retried as a bridge call
	r = h.do("POST", "/v1/responses", key, respBody("resp-mixed", "混合", "stream", true))
	s = readResponsesStream(t, r.Body)
	if s.text != "echo: 混合" || r.Header.Get("X-Stllm-Responses-Mode") != "bridge" || r.Header.Get("X-Stllm-Attempts") != "2" || h.mock.Hits("mixed-chat-key") != 1 {
		t.Fatalf("mixed group retry: %v attempts=%s %v", r.Header.Get("X-Stllm-Responses-Mode"), r.Header.Get("X-Stllm-Attempts"), s.types)
	}
	// nothing left: the upstream error comes back as an HTTP error in the OpenAI error shape, not as a 200 stream
	r = h.do("POST", "/v1/responses", key, respBody("resp-down", "x", "stream", true))
	if r.Status != 503 || r.JSON(t)["error"] == nil {
		t.Fatalf("exhausted: %d %s", r.Status, r.Body)
	}
	eventually(t, "fallback recorded", func() bool {
		n := 0
		for _, l := range h.spendRows(hash) {
			if l["fallback_from"] != "" && l["status"] == "success" {
				n++
			}
		}
		return n == 2
	})
}

func TestResponsesErrors(t *testing.T) {
	h := newExtHarness(t, "", "")
	key, _ := h.genKey(nil)
	check := func(what string, r resp, status int, code, param string) {
		t.Helper()
		e, _ := r.JSON(t)["error"].(map[string]any)
		if r.Status != status || e == nil || e["message"] == "" || e["type"] == nil {
			t.Fatalf("%s: %d %s", what, r.Status, r.Body)
		}
		if code != "" && e["code"] != code {
			t.Fatalf("%s: code = %v, want %s (%s)", what, e["code"], code, r.Body)
		}
		if param != "" && e["param"] != param {
			t.Fatalf("%s: param = %v, want %s (%s)", what, e["param"], param, r.Body)
		}
	}
	check("no key", h.do("POST", "/v1/responses", "", respBody("chat-ok", "x")), 401, "invalid_api_key", "")
	check("bad key", h.do("POST", "/v1/responses", "sk-nope", respBody("chat-ok", "x")), 401, "invalid_api_key", "")
	check("unknown model", h.do("POST", "/v1/responses", key, respBody("no-such-model", "x")), 400, "model_not_found", "model")
	check("missing model", h.do("POST", "/v1/responses", key, map[string]any{"input": "x"}), 400, "invalid_request_error", "model")
	check("not json", h.do("POST", "/v1/responses", key, "{nope"), 400, "invalid_request_error", "")
	limited, _ := h.genKey(map[string]any{"models": []any{"claude"}})
	check("model not allowed", h.do("POST", "/v1/responses", limited, respBody("chat-ok", "x")), 403, "model_not_allowed", "model")

	hits := h.mock.Total()
	check("hosted tool on a bridge deployment", h.do("POST", "/v1/responses", key,
		respBody("chat-ok", "x", "tools", []any{map[string]any{"type": "web_search_preview"}})), 400, "invalid_request_error", "tools[0].type")
	check("unsupported input item", h.do("POST", "/v1/responses", key,
		respBody("claude", []any{map[string]any{"type": "computer_call_output", "call_id": "c"}})), 400, "invalid_request_error", "input[0].type")
	check("missing input", h.do("POST", "/v1/responses", key, map[string]any{"model": "chat-ok"}), 400, "invalid_request_error", "input")
	check("background", h.do("POST", "/v1/responses", key, respBody("resp-native", "x", "background", true)), 400, "invalid_request_error", "background")
	check("unknown previous_response_id", h.do("POST", "/v1/responses", key, respBody("chat-ok", "x", "previous_response_id", "resp_missing")),
		400, "previous_response_not_found", "previous_response_id")
	if h.mock.Total() != hits {
		t.Fatal("rejected requests must not reach the upstream")
	}
	check("unknown response id", h.do("GET", "/v1/responses/resp_missing", key, nil), 404, "not_found", "")

	budget, _ := h.genKey(map[string]any{"max_budget": 0.0001, "budget_duration": "1d"})
	if r := h.do("POST", "/v1/responses", budget, respBody("chat-ok", "超出预算测试")); r.Status != 200 {
		t.Fatalf("budget first: %d %s", r.Status, r.Body)
	}
	check("budget exceeded", h.do("POST", "/v1/responses", budget, respBody("chat-ok", "again")), 422, "budget_exceeded", "")

	rpm, _ := h.genKey(map[string]any{"rpm_limit": 1})
	if r := h.do("POST", "/v1/responses", rpm, respBody("chat-ok", "x")); r.Status != 200 || r.Header.Get("X-Ratelimit-Limit-Requests") != "1" {
		t.Fatalf("rpm first: %d %v", r.Status, r.Header)
	}
	r := h.do("POST", "/v1/responses", rpm, respBody("chat-ok", "x", "stream", true))
	check("rate limited", r, 429, "rate_limit_exceeded", "")
	if r.Header.Get("Retry-After") == "" {
		t.Fatalf("429 without Retry-After: %v", r.Header)
	}
	// upstream errors keep their status and are not retried when they are the client's fault
	check("upstream 400", h.do("POST", "/v1/responses", key, respBody("bad-request", "x")), 400, "", "")
	cn, _ := h.genKey(map[string]any{"cn_only": true})
	if r := h.do("POST", "/v1/responses", cn, respBody("overseas", "x")); r.Status != 503 || h.mock.Hits("overseas-key") != 0 {
		t.Fatalf("data residency: %d %s", r.Status, r.Body)
	}
}

func TestResponsesGuardrails(t *testing.T) {
	h := newExtHarness(t, "", `
guardrails:
  - { name: pii, type: pii, stage: input, action: mask, entities: [phone] }
  - { name: words, type: keyword, stage: input, action: block, keywords: [绝密项目] }
  - { name: out-words, type: keyword, stage: output, action: block, keywords: ["echo: 泄露"] }
`)
	key, hash := h.genKey(nil)
	for _, model := range []string{"chat-ok", "resp-native"} {
		path := map[string]string{"chat-ok": "/chat/completions", "resp-native": "/responses"}[model]
		// masking covers instructions, string input and message parts, in both modes
		r := h.do("POST", "/v1/responses", key, respBody(model, []any{
			map[string]any{"role": "user", "content": []any{map[string]any{"type": "input_text", "text": "我的手机号是13812345678"}}},
		}, "instructions", "联系人 13912345678"))
		if r.Status != 200 {
			t.Fatalf("%s mask: %d %s", model, r.Status, r.Body)
		}
		up, _ := json.Marshal(h.mock.LastBody(path))
		if strings.Contains(string(up), "13812345678") || strings.Contains(string(up), "13912345678") || !strings.Contains(string(up), "138****5678") {
			t.Fatalf("%s: phone number reached the upstream unmasked: %s", model, up)
		}
		hits := h.mock.Total()
		r = h.do("POST", "/v1/responses", key, respBody(model, "介绍一下绝密项目"))
		if r.Status != 400 || errCode(t, r) != "content_policy_violation" || h.mock.Total() != hits {
			t.Fatalf("%s input block: %d %s", model, r.Status, r.Body)
		}
		// output guardrail: non-stream becomes an error, the content is neither returned nor stored
		r = h.do("POST", "/v1/responses", key, respBody(model, "泄露"))
		if r.Status != 400 || errCode(t, r) != "content_policy_violation" || strings.Contains(string(r.Body), "echo") {
			t.Fatalf("%s output block: %d %s", model, r.Status, r.Body)
		}
		// stream: ends as incomplete/content_filter and the blocked text never reaches the client
		r = h.do("POST", "/v1/responses", key, respBody(model, "泄露", "stream", true))
		s := readResponsesStream(t, r.Body)
		if s.last != "response.incomplete" || s.final["status"] != "incomplete" ||
			s.final["incomplete_details"].(map[string]any)["reason"] != "content_filter" || strings.Contains(string(r.Body), "echo: 泄露") {
			t.Fatalf("%s stream output block: %v %s", model, s.types, r.Body)
		}
	}
	eventually(t, "blocked requests logged", func() bool {
		n := 0
		for _, l := range h.spendRows(hash) {
			if l["status"] == "blocked" {
				n++
			}
		}
		return n == 6
	})
}

func TestResponsesStreamFailures(t *testing.T) {
	h := newExtHarness(t, "", "")
	key, hash := h.genKey(nil)
	// bridge: the upstream chat stream is cut mid-way -> the response ends with response.failed
	r := h.do("POST", "/v1/responses", key, respBody("cut", "这段内容会在中途被切断连接", "stream", true))
	s := readResponsesStream(t, r.Body)
	if r.Status != 200 || s.last != "response.failed" || s.final["status"] != "failed" || s.final["error"].(map[string]any)["message"] == "" || s.text == "" {
		t.Fatalf("bridge cut: %d %v", r.Status, s.types)
	}
	// native: the upstream Responses stream is cut -> an `error` event terminates it
	r = h.do("POST", "/v1/responses", key, respBody("resp-cut", "这段内容会在中途被切断连接", "stream", true))
	s = readResponsesStream(t, r.Body)
	if r.Status != 200 || s.last != "error" || s.text == "" {
		t.Fatalf("native cut: %d %v", r.Status, s.types)
	}
	// a cut response is not stored
	if id, _ := s.final["id"].(string); id != "" {
		t.Fatalf("native cut produced a terminal response: %v", s.final)
	}
	eventually(t, "cut streams logged as failures with estimated usage", func() bool {
		n := 0
		for _, l := range h.spendRows(hash) {
			if l["status"] == "failure" && l["completion_tokens"].(float64) > 0 {
				n++
			}
		}
		return n == 2
	})
	// upstream that reports no usage: the gateway estimates and still bills
	nr := h.do("POST", "/v1/responses", key, respBody("no-usage", "没有用量", "stream", true))
	if u, _ := readResponsesStream(t, nr.Body).final["usage"].(map[string]any); u["output_tokens"].(float64) <= 0 || u["input_tokens"].(float64) <= 0 {
		t.Fatalf("estimated usage missing from response.completed: %v", u)
	}
}
