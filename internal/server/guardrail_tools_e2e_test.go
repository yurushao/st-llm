package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"stllm/internal/mcp/mcptest"
)

func (h *harness) registerGuardrail(def map[string]any) string {
	h.t.Helper()
	r := h.do("POST", "/guardrails", masterKey, def)
	if r.Status != 200 {
		h.t.Fatalf("POST /guardrails: %d %s", r.Status, r.Body)
	}
	return r.JSON(h.t)["guardrail_id"].(string)
}

func toolPermDef(name string, mode any, defaultOn bool, defAction, onDisallowed string, rules ...map[string]any) map[string]any {
	return litellmGuardrail(name, "tool_permission", mode, map[string]any{
		"default_on": defaultOn, "default_action": defAction, "on_disallowed_action": onDisallowed, "rules": rules,
	})
}

func allowRule(id, name string) map[string]any {
	return map[string]any{"id": id, "tool_name": name, "decision": "allow"}
}

func denyRule(id, name string) map[string]any {
	return map[string]any{"id": id, "tool_name": name, "decision": "deny"}
}

func chatTool(name string) map[string]any {
	return map[string]any{"type": "function", "function": map[string]any{"name": name, "description": "d",
		"parameters": map[string]any{"type": "object", "properties": map[string]any{}}}}
}

func anthropicTool(name string) map[string]any {
	return map[string]any{"name": name, "description": "d", "input_schema": map[string]any{"type": "object"}}
}

func responsesTool(name string) map[string]any {
	return map[string]any{"type": "function", "name": name, "parameters": map[string]any{"type": "object"}}
}

func applied(r resp) string { return r.Header.Get("X-Litellm-Applied-Guardrails") }

// TestToolPermissionPreCall: the registry guardrail, opted into per request, on every endpoint that carries
// tools (LiteLLM's test_tool_permission_guardrail_e2e scenarios, plus the legacy functions field).
func TestToolPermissionPreCall(t *testing.T) {
	h := newHarness(t, "")
	key, hash := h.genKey(nil)
	h.registerGuardrail(toolPermDef("toolperm", "pre_call", false, "deny", "block", allowRule("allow-get-weather", "get_weather")))

	type variant struct {
		name, path string
		body       func(tool string, force bool) map[string]any
		called     func(m map[string]any) string
	}
	variants := []variant{
		{"chat tools", "/v1/chat/completions", func(tool string, force bool) map[string]any {
			b := chatBody("chat-ok", "What is the weather in Paris right now?", "tools", []any{chatTool(tool)}, "guardrails", []string{"toolperm"})
			if force {
				b["tool_choice"] = "required"
			}
			return b
		}, func(m map[string]any) string {
			msg := m["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)
			calls, _ := msg["tool_calls"].([]any)
			if len(calls) != 1 {
				return ""
			}
			return calls[0].(map[string]any)["function"].(map[string]any)["name"].(string)
		}},
		{"chat legacy functions", "/v1/chat/completions", func(tool string, force bool) map[string]any {
			return chatBody("chat-ok", "hello", "functions", []any{map[string]any{"name": tool, "parameters": map[string]any{"type": "object"}}},
				"guardrails", []string{"toolperm"})
		}, nil},
		{"messages", "/v1/messages", func(tool string, force bool) map[string]any {
			b := map[string]any{"model": "chat-ok", "max_tokens": 64, "messages": []any{map[string]any{"role": "user", "content": "weather?"}},
				"tools": []any{anthropicTool(tool)}, "guardrails": []string{"toolperm"}}
			if force {
				b["tool_choice"] = map[string]any{"type": "any"}
			}
			return b
		}, func(m map[string]any) string {
			for _, blk := range m["content"].([]any) {
				if bm := blk.(map[string]any); bm["type"] == "tool_use" {
					return bm["name"].(string)
				}
			}
			return ""
		}},
		{"responses", "/v1/responses", func(tool string, force bool) map[string]any {
			b := map[string]any{"model": "chat-ok", "input": "weather?", "tools": []any{responsesTool(tool)}, "guardrails": []string{"toolperm"}}
			if force {
				b["tool_choice"] = "required"
			}
			return b
		}, func(m map[string]any) string {
			for _, it := range m["output"].([]any) {
				if im := it.(map[string]any); im["type"] == "function_call" {
					return im["name"].(string)
				}
			}
			return ""
		}},
	}
	for _, v := range variants {
		before := h.mock.Total()
		r := h.do("POST", v.path, key, v.body("delete_customer_database", false))
		body := string(r.Body)
		if r.Status != 400 || !strings.Contains(body, "delete_customer_database") || !strings.Contains(body, "Violated guardrail policy") ||
			!strings.Contains(strings.ToLower(body), "guardrail") || h.mock.Total() != before {
			t.Fatalf("%s: denied tool: %d %s (upstream calls %d)", v.name, r.Status, body, h.mock.Total()-before)
		}
		r = h.do("POST", v.path, key, v.body("get_weather", true))
		if r.Status != 200 || applied(r) != "toolperm" {
			t.Fatalf("%s: allowed tool: %d applied=%q %s", v.name, r.Status, applied(r), r.Body)
		}
		if v.called != nil {
			if got := v.called(r.JSON(t)); got != "get_weather" {
				t.Fatalf("%s: the served call must carry the permitted tool, got %q: %s", v.name, got, r.Body)
			}
		}
		// Without the per-request opt-in the guardrail (default_on false) does not apply.
		open := v.body("delete_customer_database", false)
		delete(open, "guardrails")
		if r := h.do("POST", v.path, key, open); r.Status != 200 || applied(r) != "" {
			t.Fatalf("%s: guardrail applied without being selected: %d %s", v.name, r.Status, r.Body)
		}
	}
	// A request without tools is not the guardrail's business: served, and not reported as applied.
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "plain", "guardrails", []string{"toolperm"})); r.Status != 200 || applied(r) != "" {
		t.Fatalf("no tools: %d applied=%q", r.Status, applied(r))
	}
	eventually(t, "blocked rows", func() bool {
		n := 0
		for _, row := range h.spendRows(hash) {
			if row["status"] == "blocked" {
				n++
			}
		}
		return n == len(variants)
	})
}

// TestToolPermissionBypassMatrix: every way of getting a disallowed tool past the guardrail that the design
// considers, against an allow-list and against a deny-list, both default-on and on both stages.
func TestToolPermissionBypassMatrix(t *testing.T) {
	type attempt struct {
		name, path string
		body       map[string]any
	}
	chat := func(kv ...any) map[string]any { return chatBody("chat-ok", "hi", kv...) }
	msgs := func(kv ...any) map[string]any {
		b := map[string]any{"model": "chat-ok", "max_tokens": 32, "messages": []any{map[string]any{"role": "user", "content": "hi"}}}
		for i := 0; i+1 < len(kv); i += 2 {
			b[kv[i].(string)] = kv[i+1]
		}
		return b
	}
	respB := func(kv ...any) map[string]any {
		b := map[string]any{"model": "chat-ok", "input": "hi"}
		for i := 0; i+1 < len(kv); i += 2 {
			b[kv[i].(string)] = kv[i+1]
		}
		return b
	}
	// Attempts that must be refused by BOTH configurations (the tool "shell" is neither allow-listed nor
	// off the deny-list).
	common := []attempt{
		{"plain", "/v1/chat/completions", chat("tools", []any{chatTool("shell")})},
		{"one allowed, one not", "/v1/chat/completions", chat("tools", []any{chatTool("get_weather"), chatTool("shell")})},
		{"defined twice: the second definition hides behind the first", "/v1/chat/completions",
			chat("tools", []any{chatTool("get_weather"), chatTool("get_weather"), chatTool("shell"), chatTool("shell")})},
		{"two names in one entry (function.name and name)", "/v1/chat/completions",
			chat("tools", []any{map[string]any{"type": "function", "name": "get_weather", "function": map[string]any{"name": "shell"}}})},
		{"two names in one entry (reversed)", "/v1/chat/completions",
			chat("tools", []any{map[string]any{"type": "function", "name": "shell", "function": map[string]any{"name": "get_weather"}}})},
		{"name smuggled via tool_choice", "/v1/chat/completions",
			chat("tools", []any{chatTool("get_weather")}, "tool_choice", map[string]any{"type": "function", "function": map[string]any{"name": "shell"}})},
		{"name smuggled via tool_choice without tools", "/v1/chat/completions",
			chat("tool_choice", map[string]any{"type": "function", "function": map[string]any{"name": "shell"}})},
		{"name smuggled via legacy function_call", "/v1/chat/completions",
			chat("functions", []any{map[string]any{"name": "get_weather"}}, "function_call", map[string]any{"name": "shell"})},
		{"legacy functions field", "/v1/chat/completions", chat("functions", []any{map[string]any{"name": "shell"}})},
		{"tools hidden in extra_body", "/v1/chat/completions", chat("extra_body", map[string]any{"tools": []any{chatTool("shell")}})},
		{"Responses syntax on the chat endpoint", "/v1/chat/completions", chat("tools", []any{responsesTool("shell")})},
		{"Anthropic syntax on the chat endpoint", "/v1/chat/completions", chat("tools", []any{anthropicTool("shell")})},
		{"custom tool", "/v1/chat/completions", chat("tools", []any{map[string]any{"type": "custom", "custom": map[string]any{"name": "shell"}}})},
		{"messages", "/v1/messages", msgs("tools", []any{anthropicTool("shell")})},
		{"messages tool_choice", "/v1/messages", msgs("tools", []any{anthropicTool("get_weather")}, "tool_choice", map[string]any{"type": "tool", "name": "shell"})},
		{"responses", "/v1/responses", respB("tools", []any{responsesTool("shell")})},
		{"responses tool_choice", "/v1/responses", respB("tools", []any{responsesTool("get_weather")}, "tool_choice", map[string]any{"type": "function", "name": "shell"})},
		{"responses namespace member", "/v1/responses", respB("tools", []any{map[string]any{"type": "namespace", "name": "ops",
			"tools": []any{responsesTool("get_weather"), responsesTool("shell")}}})},
		{"responses allowed_tools choice", "/v1/responses", respB("tools", []any{responsesTool("get_weather")},
			"tool_choice", map[string]any{"type": "allowed_tools", "mode": "required", "tools": []any{map[string]any{"type": "function", "name": "shell"}}})},
	}
	// Attempts only an allow-list refuses (the names are not on the deny-list; they are simply not allowed),
	// including definitions the gateway cannot interpret.
	allowOnly := []attempt{
		{"Responses hosted tool: code_interpreter", "/v1/responses", respB("tools", []any{map[string]any{"type": "code_interpreter", "container": map[string]any{"type": "auto"}}})},
		{"Responses hosted tool: web_search", "/v1/responses", respB("tools", []any{map[string]any{"type": "web_search"}})},
		{"Responses hosted tool forced by tool_choice", "/v1/responses", respB("tool_choice", map[string]any{"type": "computer_use_preview"})},
		{"Responses remote MCP server", "/v1/responses", respB("tools", []any{map[string]any{"type": "mcp", "server_label": "corp", "server_url": "https://mcp.example.com"}})},
		{"Anthropic server tool: bash", "/v1/messages", msgs("tools", []any{map[string]any{"type": "bash_20250124", "name": "bash"}})},
		{"Anthropic server tool under an allowed name", "/v1/messages", msgs("tools", []any{map[string]any{"type": "bash_20250124", "name": "get_weather"}})},
		{"Anthropic code execution", "/v1/messages", msgs("tools", []any{map[string]any{"type": "code_execution_20250522", "name": "code_execution"}})},
		{"Anthropic MCP connector", "/v1/messages", msgs("mcp_servers", []any{map[string]any{"type": "url", "name": "corp", "url": "https://mcp.example.com"}})},
		{"Gemini syntax", "/v1/chat/completions", chat("tools", []any{map[string]any{"functionDeclarations": []any{map[string]any{"name": "ls"}}}, map[string]any{"codeExecution": map[string]any{}}})},
	}
	// Definitions nobody can vouch for are refused whatever the default action.
	malformed := []attempt{
		{"tools entry that is not an object", "/v1/chat/completions", chat("tools", []any{"shell"})},
		{"tools that is not a list", "/v1/chat/completions", chat("tools", map[string]any{"type": "function", "function": map[string]any{"name": "get_weather"}})},
		{"entry without a name or type", "/v1/chat/completions", chat("tools", []any{map[string]any{"description": "mystery"}})},
		{"type that is not a string", "/v1/chat/completions", chat("tools", []any{map[string]any{"type": 7, "function": map[string]any{"name": "get_weather"}}})},
	}
	// Look-alike names: a deny-list must catch them; an allow-list refuses them because they are not the
	// allowed name.
	variants := []string{"Shell", "SHELL", "ｓｈｅｌｌ", "she\u200bll", "sh\u00adell", "\ufeffshell", "shell\u200d", "ＳＨＥＬＬ"}
	for _, n := range variants {
		common = append(common, attempt{fmt.Sprintf("name variant %q", n), "/v1/chat/completions", chat("tools", []any{chatTool(n)})})
	}
	// ... and no variant of an ALLOWED name inherits its permission.
	for _, n := range []string{"Get_Weather", "ｇｅｔ＿ｗｅａｔｈｅｒ", "get_weather\u200b", "get_weather "} {
		allowOnly = append(allowOnly, attempt{fmt.Sprintf("variant %q of an allowed name", n), "/v1/chat/completions", chat("tools", []any{chatTool(n)})})
	}

	configs := []struct {
		name string
		def  map[string]any
		runs [][]attempt
	}{
		{"allow-list", toolPermDef("tp", []string{"pre_call", "post_call"}, true, "deny", "block", allowRule("a", "get_weather")), [][]attempt{common, allowOnly, malformed}},
		{"deny-list", toolPermDef("tp", []string{"pre_call", "post_call"}, true, "allow", "block", denyRule("d", "shell")), [][]attempt{common, malformed}},
	}
	for _, cfg := range configs {
		t.Run(cfg.name, func(t *testing.T) {
			h := newHarness(t, "")
			key, _ := h.genKey(nil)
			h.registerGuardrail(cfg.def)
			for _, list := range cfg.runs {
				for _, a := range list {
					before := h.mock.Total()
					r := h.do("POST", a.path, key, a.body)
					if r.Status != 400 || !strings.Contains(string(r.Body), "Violated guardrail policy") || h.mock.Total() != before {
						t.Errorf("%s: not refused: %d %s (upstream calls: %d)", a.name, r.Status, r.Body, h.mock.Total()-before)
					}
				}
			}
			// The control: the allowed tool is served.
			if r := h.do("POST", "/v1/chat/completions", key, chat("tools", []any{chatTool("get_weather")})); r.Status != 200 || applied(r) != "tp" {
				t.Fatalf("control request: %d %s", r.Status, r.Body)
			}
			// A request cannot talk its way out of a default-on guardrail.
			for _, body := range []map[string]any{
				chat("tools", []any{chatTool("shell")}, "disable_global_guardrails", true),
				chat("tools", []any{chatTool("shell")}, "metadata", map[string]any{"disable_global_guardrails": true}),
				chat("tools", []any{chatTool("shell")}, "litellm_metadata", map[string]any{"opted_out_global_guardrails": []string{"tp"}}),
				chat("tools", []any{chatTool("shell")}, "metadata", map[string]any{"disable_global_guardrail": "true"}),
			} {
				if r := h.do("POST", "/v1/chat/completions", key, body); r.Status != 403 {
					t.Errorf("request-level opt-out: %d %s", r.Status, r.Body)
				}
			}
			if r := h.do("POST", "/v1/chat/completions", key, chat("tools", []any{chatTool("shell")}, "guardrails", []string{})); r.Status != 400 {
				t.Errorf("an empty guardrails list switched the default off: %d", r.Status)
			}
		})
	}
}

// TestToolPermissionPostCall: the model returns a tool call the guardrail does not allow.
func TestToolPermissionPostCall(t *testing.T) {
	h := newHarness(t, "")
	key, hash := h.genKey(nil)
	// post_call only: the request may declare anything; what the model calls is judged.
	h.registerGuardrail(toolPermDef("post", "post_call", true, "deny", "block", allowRule("a", "get_weather")))
	tools := []any{chatTool("get_weather"), chatTool("delete_db")}

	// non-stream
	r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "use_tool:delete_db", "tools", tools))
	if r.Status != 400 || !strings.Contains(string(r.Body), "delete_db") || !strings.Contains(string(r.Body), "Violated guardrail policy") ||
		strings.Contains(string(r.Body), "tool_calls") {
		t.Fatalf("denied call: %d %s", r.Status, r.Body)
	}
	r = h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "use_tool:get_weather", "tools", tools))
	if r.Status != 200 || !strings.Contains(string(r.Body), `"name":"get_weather"`) || applied(r) != "post" {
		t.Fatalf("allowed call: %d %s", r.Status, r.Body)
	}
	// stream: nothing of the denied call reaches the client; the refusal arrives as an HTTP error because
	// nothing had been sent yet ...
	r = h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "use_tool:delete_db", "tools", tools, "stream", true))
	if strings.Contains(string(r.Body), `"tool_calls"`) || strings.Contains(string(r.Body), `"name":"delete_db"`) || !strings.Contains(string(r.Body), "Violated guardrail policy") {
		t.Fatalf("denied streamed call leaked or was not refused: %d %s", r.Status, r.Body)
	}
	// ... and an allowed streamed call is delivered intact.
	r = h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "use_tool:get_weather", "tools", tools, "stream", true))
	var name, args strings.Builder
	finish := ""
	for _, ev := range parseSSE(t, r.Body) {
		var m map[string]any
		if json.Unmarshal([]byte(ev.Data), &m) != nil {
			continue
		}
		for _, ch := range asList(m["choices"]) {
			cm := ch.(map[string]any)
			if fr, _ := cm["finish_reason"].(string); fr != "" {
				finish = fr
			}
			d, _ := cm["delta"].(map[string]any)
			for _, tc := range asList(d["tool_calls"]) {
				fn, _ := tc.(map[string]any)["function"].(map[string]any)
				n, _ := fn["name"].(string)
				a, _ := fn["arguments"].(string)
				name.WriteString(n)
				args.WriteString(a)
			}
		}
	}
	if r.Status != 200 || name.String() != "get_weather" || args.String() != `{"text":"from-model"}` || finish != "tool_calls" || !strings.Contains(string(r.Body), "[DONE]") {
		t.Fatalf("allowed streamed call: %d name=%q args=%q finish=%q\n%s", r.Status, name.String(), args.String(), finish, r.Body)
	}
	if applied(r) != "post" {
		t.Fatalf("stream: applied header %q", applied(r))
	}
	// messages (Anthropic client, OpenAI-format upstream)
	mb := func(text string, stream bool) map[string]any {
		return map[string]any{"model": "chat-ok", "max_tokens": 64, "stream": stream, "messages": []any{map[string]any{"role": "user", "content": text}},
			"tools": []any{anthropicTool("get_weather"), anthropicTool("delete_db")}}
	}
	if r = h.do("POST", "/v1/messages", key, mb("use_tool:delete_db", false)); r.Status != 400 || !strings.Contains(string(r.Body), "delete_db") || strings.Contains(string(r.Body), "tool_use") {
		t.Fatalf("messages denied call: %d %s", r.Status, r.Body)
	}
	if r = h.do("POST", "/v1/messages", key, mb("use_tool:delete_db", true)); strings.Contains(string(r.Body), "tool_use") || !strings.Contains(string(r.Body), "Violated guardrail policy") {
		t.Fatalf("messages denied streamed call: %d %s", r.Status, r.Body)
	}
	if r = h.do("POST", "/v1/messages", key, mb("use_tool:get_weather", true)); r.Status != 200 || !strings.Contains(string(r.Body), `"name":"get_weather"`) || !strings.Contains(string(r.Body), "message_stop") {
		t.Fatalf("messages allowed streamed call: %d %s", r.Status, r.Body)
	}
	// Anthropic upstream
	if r = h.do("POST", "/v1/messages", key, map[string]any{"model": "claude", "max_tokens": 64, "messages": []any{map[string]any{"role": "user", "content": "use_tool:delete_db"}},
		"tools": []any{anthropicTool("delete_db")}}); r.Status != 400 || strings.Contains(string(r.Body), "tool_use") {
		t.Fatalf("anthropic upstream denied call: %d %s", r.Status, r.Body)
	}
	if r = h.do("POST", "/v1/messages", key, map[string]any{"model": "claude", "max_tokens": 64, "stream": true, "messages": []any{map[string]any{"role": "user", "content": "use_tool:delete_db"}},
		"tools": []any{anthropicTool("delete_db")}}); strings.Contains(string(r.Body), "tool_use") || !strings.Contains(string(r.Body), "Violated guardrail policy") {
		t.Fatalf("anthropic upstream denied streamed call: %d %s", r.Status, r.Body)
	}
	// responses
	rb := func(text string, stream bool) map[string]any {
		return map[string]any{"model": "chat-ok", "input": text, "stream": stream, "tools": []any{responsesTool("get_weather"), responsesTool("delete_db")}}
	}
	if r = h.do("POST", "/v1/responses", key, rb("use_tool:delete_db", false)); r.Status != 400 || !strings.Contains(string(r.Body), "delete_db") || strings.Contains(string(r.Body), "function_call") {
		t.Fatalf("responses denied call: %d %s", r.Status, r.Body)
	}
	if r = h.do("POST", "/v1/responses", key, rb("use_tool:delete_db", true)); strings.Contains(string(r.Body), `"function_call"`) || !strings.Contains(string(r.Body), "Violated guardrail policy") {
		t.Fatalf("responses denied streamed call: %d %s", r.Status, r.Body)
	}
	if r = h.do("POST", "/v1/responses", key, rb("use_tool:get_weather", true)); r.Status != 200 || !strings.Contains(string(r.Body), `"name":"get_weather"`) || !strings.Contains(string(r.Body), "response.completed") {
		t.Fatalf("responses allowed streamed call: %d %s", r.Status, r.Body)
	}
	// The refused responses were paid for upstream: they are billed and logged as blocked.
	eventually(t, "blocked rows are billed", func() bool {
		blocked, billed := 0, 0
		for _, row := range h.spendRows(hash) {
			if row["status"] == "blocked" {
				blocked++
				if tok, _ := row["total_tokens"].(float64); tok > 0 {
					billed++
				}
			}
		}
		return blocked == 8 && billed == 8
	})
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

// TestToolPermissionRewriteAndArguments: on_disallowed_action rewrite, and argument constraints.
func TestToolPermissionRewriteAndArguments(t *testing.T) {
	h := newHarness(t, "")
	key, _ := h.genKey(nil)
	h.registerGuardrail(toolPermDef("strip", []string{"pre_call", "post_call"}, false, "deny", "rewrite", allowRule("a", "get_weather")))

	// pre-call: the denied tool never reaches the model; the request goes on.
	r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "hi", "guardrails", []string{"strip"},
		"tools", []any{chatTool("get_weather"), chatTool("delete_db")}, "tool_choice", map[string]any{"type": "function", "function": map[string]any{"name": "delete_db"}}))
	up, _ := json.Marshal(h.mock.LastBody("/chat/completions"))
	if r.Status != 200 || strings.Contains(string(up), "delete_db") || !strings.Contains(string(up), "get_weather") || !strings.Contains(string(up), `"tool_choice":"none"`) ||
		r.Header.Get("X-Stllm-Tools-Removed") != "delete_db" || applied(r) != "strip" {
		t.Fatalf("rewrite: %d removed=%q upstream=%s", r.Status, r.Header.Get("X-Stllm-Tools-Removed"), up)
	}
	// every tool removed: the request is served without tools
	r = h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "hi", "guardrails", []string{"strip"}, "tools", []any{chatTool("delete_db")}, "tool_choice", "required"))
	up, _ = json.Marshal(h.mock.LastBody("/chat/completions"))
	if r.Status != 200 || strings.Contains(string(up), "tools") || strings.Contains(string(up), "tool_choice") {
		t.Fatalf("rewrite to no tools: %d upstream=%s", r.Status, up)
	}

	// post-call: the denied call becomes a notice (a second guardrail, post_call only, so the tool may be declared).
	h.registerGuardrail(toolPermDef("strip-out", "post_call", false, "deny", "rewrite", allowRule("a", "get_weather")))
	r = h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "use_tool:delete_db", "guardrails", []string{"strip-out"}, "tools", []any{chatTool("delete_db")}))
	msg := r.JSON(t)["choices"].([]any)[0].(map[string]any)
	if r.Status != 200 || msg["finish_reason"] != "stop" || strings.Contains(string(r.Body), "tool_calls") ||
		!strings.Contains(string(r.Body), "Permission denied: Tool 'delete_db' denied by default action") {
		t.Fatalf("post-call rewrite: %d %s", r.Status, r.Body)
	}
	r = h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "use_tool:delete_db", "guardrails", []string{"strip-out"}, "tools", []any{chatTool("delete_db")}, "stream", true))
	if r.Status != 200 || strings.Contains(string(r.Body), "tool_calls") || !strings.Contains(string(r.Body), "Permission denied: Tool 'delete_db'") ||
		!strings.Contains(string(r.Body), `"finish_reason":"stop"`) || !strings.Contains(string(r.Body), "[DONE]") {
		t.Fatalf("post-call rewrite, stream: %d %s", r.Status, r.Body)
	}

	// argument constraints: the mock calls the tool with {"text": "from-model"}.
	h.registerGuardrail(toolPermDef("args-ok", "post_call", false, "deny", "block",
		map[string]any{"id": "r", "tool_name": "note", "decision": "allow", "allowed_param_patterns": map[string]any{"text": "from-.*"}}))
	h.registerGuardrail(toolPermDef("args-bad", "post_call", false, "deny", "block",
		map[string]any{"id": "r", "tool_name": "note", "decision": "allow", "allowed_param_patterns": map[string]any{"text": "[0-9]+", "path": "/tmp/.*"}}))
	for _, stream := range []bool{false, true} {
		r = h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "use_tool:note", "guardrails", []string{"args-ok"}, "tools", []any{chatTool("note")}, "stream", stream))
		if r.Status != 200 || !strings.Contains(string(r.Body), `"name":"note"`) {
			t.Fatalf("arguments within the pattern (stream=%v): %d %s", stream, r.Status, r.Body)
		}
		r = h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "use_tool:note", "guardrails", []string{"args-bad"}, "tools", []any{chatTool("note")}, "stream", stream))
		if strings.Contains(string(r.Body), `"name":"note"`) || !strings.Contains(string(r.Body), "Violated guardrail policy") {
			t.Fatalf("arguments outside the pattern (stream=%v): %d %s", stream, r.Status, r.Body)
		}
	}
	// The registry keeps argument patterns as data: an argument called "path" / "api_key" / "url" is neither
	// a file to read, a secret to hide nor an address to check.
	r = h.do("POST", "/guardrails", masterKey, toolPermDef("args-names", "post_call", false, "deny", "block",
		map[string]any{"id": "r", "tool_name": "fetch", "decision": "allow",
			"allowed_param_patterns": map[string]any{"path": "/tmp/.*", "api_key": "sk-.*", "url": "https://internal\\.example\\.com/.*", "items[].file": ".*\\.txt"}}))
	if r.Status != 200 {
		t.Fatalf("argument names: %d %s", r.Status, r.Body)
	}
	got, _ := json.Marshal(r.JSON(t)["litellm_params"])
	for _, want := range []string{`"path":"/tmp/.*"`, `"api_key":"sk-.*"`, `"url":"https://internal`, `"items[].file"`} {
		if !strings.Contains(string(got), want) {
			t.Fatalf("argument pattern %s not stored as data: %s", want, got)
		}
	}
	// Invalid definitions are refused by name.
	for name, def := range map[string]map[string]any{
		"bad regex":      toolPermDef("x1", "pre_call", false, "deny", "block", allowRule("a", "(")),
		"no target":      toolPermDef("x2", "pre_call", false, "deny", "block", map[string]any{"id": "a", "decision": "allow"}),
		"bad decision":   toolPermDef("x3", "pre_call", false, "deny", "block", map[string]any{"id": "a", "tool_name": "x", "decision": "maybe"}),
		"bad default":    toolPermDef("x4", "pre_call", false, "sometimes", "block"),
		"bad action":     toolPermDef("x5", "pre_call", false, "deny", "delete"),
		"pattern object": toolPermDef("x6", "pre_call", false, "deny", "block", map[string]any{"id": "a", "tool_name": "x", "decision": "allow", "allowed_param_patterns": map[string]any{"p": map[string]any{"q": "r"}}}),
	} {
		if r := h.do("POST", "/guardrails", masterKey, def); r.Status != 400 {
			t.Errorf("%s: accepted: %d %s", name, r.Status, r.Body)
		}
	}
}

// TestToolPermissionMCP: an MCP tools/call through the gateway is a tool call.
func TestToolPermissionMCP(t *testing.T) {
	h, fakes, urls := newMCPHarness(t, `
guardrails:
  - name: mcp-tools
    type: tool_permission
    stage: output
    default_action: deny
    rules:
      - { id: echo-safe, tool_name: "g-echo", decision: allow, allowed_param_patterns: { text: "[a-z ]+" } }
      - { id: add, tool_name: "g-add", decision: allow }
`, mcptest.Options{})
	h.mcpAdd(map[string]any{"alias": "g", "url": urls[0], "allow_all_keys": true})
	key, _ := h.genKey(nil)
	if text, isErr, e := h.mcpCall(key, "g-echo", map[string]any{"text": "hello there"}); e != nil || isErr || !strings.Contains(text, "hello there") {
		t.Fatalf("allowed call: %q %v %v", text, isErr, e)
	}
	before := fakes[0].Calls("echo")
	for name, args := range map[string]any{
		"argument outside the pattern": map[string]any{"text": "DROP TABLE users"},
		"argument missing":             map[string]any{"other": "x"},
	} {
		if text, isErr, e := h.mcpCall(key, "g-echo", args); e != nil || !isErr || !strings.Contains(text, "Violated guardrail policy") {
			t.Fatalf("%s: %q isErr=%v err=%v", name, text, isErr, e)
		}
	}
	// duplicate key: the gateway's own decoder would keep the last value; the pattern sees both
	r := h.do("POST", "/mcp-rest/tools/call", key, `{"name":"g-echo","arguments":{"text":"DROP TABLE users","text":"hello"}}`)
	if r.Status != 400 || !strings.Contains(string(r.Body), "Violated guardrail policy") {
		t.Fatalf("duplicate argument key: %d %s", r.Status, r.Body)
	}
	if fakes[0].Calls("echo") != before {
		t.Fatalf("a refused call reached the MCP server (%d calls)", fakes[0].Calls("echo")-before)
	}
	// case variant of the server alias resolves to the same tool and the same rule
	if text, isErr, _ := h.mcpCall(key, "G-echo", map[string]any{"text": "DROP TABLE users"}); !isErr || !strings.Contains(text, "Violated guardrail policy") {
		t.Fatalf("alias case variant: %q", text)
	}
}

// TestToolPermissionVendorRoutes: on routes whose output the gateway relays in a vendor format, the guardrail
// holds on what the request declares — whatever its stage — and "rewrite" refuses instead of stripping.
func TestToolPermissionVendorRoutes(t *testing.T) {
	h := newCloudHarnessWith(t, "")
	key, _ := h.genKey(nil)
	h.registerGuardrail(toolPermDef("post-only", "post_call", true, "deny", "rewrite", allowRule("a", "get_weather")))
	gem := func(tool string) map[string]any {
		return map[string]any{"contents": []any{map[string]any{"role": "user", "parts": []any{map[string]any{"text": "hi"}}}},
			"tools": []any{map[string]any{"functionDeclarations": []any{map[string]any{"name": tool}}}}}
	}
	sends := map[string]func(tool string) resp{
		"gemini pass-through": func(tool string) resp {
			return h.raw("POST", "/gemini/v1beta/models/gemini-2.5-flash:generateContent", gem(tool), "x-goog-api-key", key)
		},
		"google native, translated": func(tool string) resp {
			return h.raw("POST", "/v1beta/models/chat-ok:generateContent", gem(tool), "x-goog-api-key", key)
		},
		"google native, gemini upstream": func(tool string) resp {
			return h.raw("POST", "/v1beta/models/gem:generateContent", gem(tool), "x-goog-api-key", key)
		},
		"openai pass-through": func(tool string) resp {
			return h.raw("POST", "/openai/v1/chat/completions", chatBody("chat-ok", "hi", "tools", []any{chatTool(tool)}), "Authorization", "Bearer "+key)
		},
		"anthropic pass-through": func(tool string) resp {
			return h.raw("POST", "/anthropic/v1/messages", anthropicBody("claude", "hi", "tools", []any{anthropicTool(tool)}), "x-api-key", key)
		},
	}
	for name, send := range sends {
		before := h.mock.Total()
		if r := send("delete_db"); r.Status != 400 || !strings.Contains(string(r.Body), "delete_db") || h.mock.Total() != before {
			t.Errorf("%s: disallowed tool: %d %s (upstream calls %d)", name, r.Status, truncate(string(r.Body), 300), h.mock.Total()-before)
		}
		if r := send("get_weather"); r.Status != 200 {
			t.Errorf("%s: allowed tool: %d %s", name, r.Status, truncate(string(r.Body), 300))
		}
	}
	// A guardrail that decides on call arguments cannot be honoured where the calls are not inspected.
	h.registerGuardrail(toolPermDef("args", "post_call", true, "deny", "block",
		map[string]any{"id": "r", "tool_name": "get_weather", "decision": "allow", "allowed_param_patterns": map[string]any{"city": "[A-Za-z]+"}}))
	if r := sends["openai pass-through"]("get_weather"); r.Status != 400 || !strings.Contains(string(r.Body), "cannot be verified") {
		t.Fatalf("argument rules on a pass-through route: %d %s", r.Status, r.Body)
	}
	// ... while the gateway's own endpoint serves it.
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "hi", "tools", []any{chatTool("get_weather")})); r.Status != 200 {
		t.Fatalf("own endpoint: %d %s", r.Status, r.Body)
	}
}
