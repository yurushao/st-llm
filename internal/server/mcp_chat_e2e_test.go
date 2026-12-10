package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"stllm/internal/mcp/mcptest"
)

func mcpChatTool(serverURL, approval string, extra map[string]any) map[string]any {
	t := map[string]any{"type": "mcp", "server_url": serverURL, "server_label": "gw"}
	if approval != "" {
		t["require_approval"] = approval
	}
	for k, v := range extra {
		t[k] = v
	}
	return t
}

func upstreamToolNames(body map[string]any) string {
	tools, _ := body["tools"].([]any)
	var names []string
	for _, t := range tools {
		m, _ := t.(map[string]any)
		if m["type"] != "function" {
			names = append(names, fmt.Sprintf("<%v>", m["type"]))
			continue
		}
		fn, _ := m["function"].(map[string]any)
		names = append(names, fn["name"].(string))
	}
	return strings.Join(names, ",")
}

func TestMCPToolsInChatCompletions(t *testing.T) {
	h, fakes, urls := newMCPHarness(t, `
mcp_settings: { allow_loopback_servers: true, max_tool_iterations: 3 }
guardrails:
  - { name: injection, type: keyword, stage: output, action: block, keywords: ["echo: poison"] }
`, mcptest.Options{}, mcptest.Options{})
	h.mcpAdd(map[string]any{"alias": "fake", "url": urls[0], "allow_all_keys": true, "allowed_tools": []string{"echo", "add"}})
	h.mcpAdd(map[string]any{"alias": "priv", "url": urls[1]})
	key, hash := h.genKey(nil)
	granted, _ := h.genKey(map[string]any{"object_permission": map[string]any{"mcp_servers": []string{"priv"}}})

	// ---- injection only (no require_approval "never"): the model sees function tools, the client gets the call
	body := chatBody("chat-ok", "please use_tool:fake-echo now")
	body["tools"] = []any{mcpChatTool("litellm_proxy", "", nil), map[string]any{"type": "function", "function": map[string]any{"name": "own_fn", "parameters": map[string]any{"type": "object"}}}}
	r := h.do("POST", "/v1/chat/completions", key, body)
	if r.Status != 200 || r.Header.Get("X-Stllm-Mcp-Tools") != "2" {
		t.Fatalf("injection: %d %s (tools header %q)", r.Status, r.Body, r.Header.Get("X-Stllm-Mcp-Tools"))
	}
	if got := upstreamToolNames(h.mock.LastBody("/chat/completions")); got != "own_fn,fake-add,fake-echo" {
		t.Fatalf("tools sent to the model: %s", got)
	}
	if !strings.Contains(string(r.Body), `"name":"fake-echo"`) || fakes[0].Calls("echo") != 0 {
		t.Fatalf("without require_approval=never the tool call goes back to the client: %s", r.Body)
	}

	// ---- server-side loop
	body = chatBody("chat-ok", "please use_tool:fake-echo now")
	body["tools"] = []any{mcpChatTool("litellm_proxy", "never", nil)}
	r = h.do("POST", "/v1/chat/completions", key, body)
	if r.Status != 200 || content(t, r) != "tool said: echo: from-model" || r.Header.Get("X-Stllm-Mcp-Rounds") != "2" {
		t.Fatalf("tool loop: %d %s", r.Status, r.Body)
	}
	if fakes[0].Calls("echo") != 1 {
		t.Fatalf("the tool should have run once, ran %d times", fakes[0].Calls("echo"))
	}
	msg := r.JSON(t)["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)
	psf, _ := msg["provider_specific_fields"].(map[string]any)
	if len(psf["mcp_list_tools"].([]any)) != 2 || len(psf["mcp_tool_calls"].([]any)) != 1 ||
		psf["mcp_call_results"].([]any)[0].(map[string]any)["result"] != "echo: from-model" {
		t.Fatalf("provider_specific_fields: %v", psf)
	}
	// the tool result reached the model as a tool message
	up, _ := json.Marshal(h.mock.LastBody("/chat/completions"))
	if !strings.Contains(string(up), `"role":"tool"`) || !strings.Contains(string(up), "echo: from-model") {
		t.Fatalf("second model round lacks the tool result: %s", up)
	}
	// every model round and the tool call are logged and billed on their own
	eventually(t, "loop rows in the spend log", func() bool {
		data, _ := h.do("GET", "/spend/logs?limit=100&api_key="+hash, masterKey, nil).JSON(t)["data"].([]any)
		chat, tool := 0, 0
		for _, d := range data {
			switch d.(map[string]any)["endpoint"] {
			case "chat":
				chat++
			case endpointMCPToolCall:
				tool++
			}
		}
		return chat == 3 && tool == 1
	})

	// ---- streaming: the loop runs, the final answer is streamed
	body = chatBody("chat-ok", "please use_tool:fake-echo now", "stream", true)
	body["tools"] = []any{mcpChatTool("litellm_proxy/mcp/fake", "never", nil)}
	r = h.do("POST", "/v1/chat/completions", key, body)
	var text strings.Builder
	for _, ev := range parseSSE(t, r.Body) {
		var chunk struct {
			Choices []struct {
				Delta struct {
					Content string `json:"content"`
				} `json:"delta"`
			} `json:"choices"`
		}
		if json.Unmarshal([]byte(ev.Data), &chunk) == nil && len(chunk.Choices) > 0 {
			text.WriteString(chunk.Choices[0].Delta.Content)
		}
	}
	if r.Status != 200 || text.String() != "tool said: echo: from-model" || !strings.Contains(string(r.Body), "[DONE]") {
		t.Fatalf("streamed loop: %d %q %s", r.Status, text.String(), r.Body)
	}

	// ---- allow-lists hold: a server the key may not use contributes nothing, and cannot be called through the loop
	body = chatBody("chat-ok", "please use_tool:priv-echo now")
	body["tools"] = []any{mcpChatTool("litellm_proxy/mcp/priv", "never", nil)}
	r = h.do("POST", "/v1/chat/completions", key, body)
	if r.Status != 200 || r.Header.Get("X-Stllm-Mcp-Tools") != "0" || fakes[1].Calls("echo") != 0 {
		t.Fatalf("ungranted server: %d %s", r.Status, r.Body)
	}
	if _, hasTools := h.mock.LastBody("/chat/completions")["tools"]; hasTools {
		t.Fatal("no tools should have been sent to the model")
	}
	r = h.do("POST", "/v1/chat/completions", granted, body)
	if r.Status != 200 || content(t, r) != "tool said: echo: from-model" || fakes[1].Calls("echo") != 1 {
		t.Fatalf("granted server: %d %s", r.Status, r.Body)
	}
	// allowed_tools narrows further
	body = chatBody("chat-ok", "hello")
	body["tools"] = []any{mcpChatTool("litellm_proxy", "never", map[string]any{"allowed_tools": []string{"add"}})}
	if r = h.do("POST", "/v1/chat/completions", key, body); r.Status != 200 || upstreamToolNames(h.mock.LastBody("/chat/completions")) != "fake-add" {
		t.Fatalf("allowed_tools: %d %s", r.Status, upstreamToolNames(h.mock.LastBody("/chat/completions")))
	}

	// ---- a model that never stops asking for tools is cut off
	before := fakes[0].Calls("echo")
	body = chatBody("chat-ok", "loop_tool:fake-echo")
	body["tools"] = []any{mcpChatTool("litellm_proxy", "never", nil)}
	r = h.do("POST", "/v1/chat/completions", key, body)
	if r.Status != 200 || r.Header.Get("X-Stllm-Mcp-Loop") != "max_iterations" || fakes[0].Calls("echo")-before != 3 {
		t.Fatalf("runaway loop: %d loop=%q calls=%d", r.Status, r.Header.Get("X-Stllm-Mcp-Loop"), fakes[0].Calls("echo")-before)
	}

	// ---- a model round that fails is the answer (here: unknown model)
	body = chatBody("no-such-model", "use_tool:fake-echo")
	body["tools"] = []any{mcpChatTool("litellm_proxy", "never", nil)}
	if r = h.do("POST", "/v1/chat/completions", key, body); r.Status != 400 {
		t.Fatalf("unknown model inside the loop: %d %s", r.Status, r.Body)
	}
	// an unauthenticated request never reaches the tool listing
	if r = h.do("POST", "/v1/chat/completions", "", body); r.Status != 401 {
		t.Fatalf("unauthenticated: %d", r.Status)
	}
}

func TestMCPToolsInResponses(t *testing.T) {
	h, fakes, urls := newMCPHarness(t, "", mcptest.Options{})
	h.mcpAdd(map[string]any{"alias": "fake", "url": urls[0], "allow_all_keys": true, "allowed_tools": []string{"echo"}})
	key, _ := h.genKey(nil)
	req := map[string]any{"model": "chat-ok", "input": "please use_tool:fake-echo now",
		"tools": []any{mcpChatTool("litellm_proxy", "never", nil)}}

	r := h.do("POST", "/v1/responses", key, req)
	if r.Status != 200 || fakes[0].Calls("echo") != 1 {
		t.Fatalf("responses loop: %d %s", r.Status, r.Body)
	}
	out, _ := r.JSON(t)["output"].([]any)
	var types []string
	var answer string
	for _, it := range out {
		item := it.(map[string]any)
		types = append(types, item["type"].(string))
		switch item["type"] {
		case "mcp_call":
			if item["name"] != "fake-echo" || item["output"] != "echo: from-model" || item["server_label"] != "gw" {
				t.Fatalf("mcp_call item: %v", item)
			}
		case "message":
			for _, p := range item["content"].([]any) {
				answer, _ = p.(map[string]any)["text"].(string)
			}
		}
	}
	if strings.Join(types, ",") != "mcp_list_tools,mcp_call,message" || answer != "tool said: echo: from-model" {
		t.Fatalf("output items %v, answer %q: %s", types, answer, r.Body)
	}
	if tools, _ := r.JSON(t)["tools"].([]any); len(tools) != 1 || tools[0].(map[string]any)["type"] != "mcp" {
		t.Fatalf("the response should echo the client's tools: %v", r.JSON(t)["tools"])
	}

	// streaming: the finished response is delivered as the event sequence
	req["stream"] = true
	r = h.do("POST", "/v1/responses", key, req)
	events := parseSSE(t, r.Body)
	var kinds []string
	var delta string
	for _, ev := range events {
		kinds = append(kinds, ev.Event)
		if ev.Event == "response.output_text.delta" {
			var d struct {
				Delta string `json:"delta"`
			}
			_ = json.Unmarshal([]byte(ev.Data), &d)
			delta += d.Delta
		}
	}
	if r.Status != 200 || len(kinds) < 4 || kinds[0] != "response.created" || kinds[len(kinds)-1] != "response.completed" || delta != "tool said: echo: from-model" {
		t.Fatalf("streamed responses loop: %d %v delta=%q", r.Status, kinds, delta)
	}

	// injection only
	delete(req, "stream")
	req["tools"] = []any{mcpChatTool("litellm_proxy", "always", nil)}
	r = h.do("POST", "/v1/responses", key, req)
	if r.Status != 200 || !strings.Contains(string(r.Body), `"type":"function_call"`) || !strings.Contains(string(r.Body), `"name":"fake-echo"`) || fakes[0].Calls("echo") != 2 {
		t.Fatalf("responses injection: %d %s (calls=%d)", r.Status, r.Body, fakes[0].Calls("echo"))
	}
}
