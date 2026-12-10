package guardrail

import (
	"encoding/json"
	"strings"
	"testing"

	"stllm/internal/config"
)

func tpCfg(name, stage, def, on string, rules ...config.GuardrailToolRule) config.Guardrail {
	return config.Guardrail{Name: name, Type: "tool_permission", Stage: stage,
		GuardrailToolPermission: config.GuardrailToolPermission{Rules: rules, DefaultAction: def, OnDisallowedAction: on}}
}

func rule(id, name, decision string) config.GuardrailToolRule {
	return config.GuardrailToolRule{ID: id, ToolName: name, Decision: decision}
}

func jsonBody(t testing.TB, s string) map[string]any {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		t.Fatalf("bad test JSON: %v\n%s", err, s)
	}
	return m
}

func allowList(t testing.TB, names ...string) *Set {
	var rules []config.GuardrailToolRule
	for _, n := range names {
		rules = append(rules, rule("allow-"+n, n, "allow"))
	}
	return mustEngine(t, tpCfg("tp", "both", "deny", "block", rules...)).Select(nil)
}

func denyList(t testing.TB, names ...string) *Set {
	var rules []config.GuardrailToolRule
	for _, n := range names {
		rules = append(rules, rule("deny-"+n, n, "deny"))
	}
	return mustEngine(t, tpCfg("tp", "both", "allow", "block", rules...)).Select(nil)
}

func TestToolPermissionConfigErrors(t *testing.T) {
	bad := []config.Guardrail{
		tpCfg("a", "", "maybe", ""),
		tpCfg("a", "", "", "delete"),
		tpCfg("a", "", "", "", config.GuardrailToolRule{ID: "r", Decision: "allow"}),
		tpCfg("a", "", "", "", config.GuardrailToolRule{ID: "r", ToolName: "(", Decision: "allow"}),
		tpCfg("a", "", "", "", config.GuardrailToolRule{ID: "r", ToolName: "x", Decision: "perhaps"}),
		tpCfg("a", "", "", "", rule("r", "x", "allow"), rule("r", "y", "allow")),
		tpCfg("a", "", "", "", config.GuardrailToolRule{ID: "r", ToolName: "x", Decision: "allow", AllowedParamPatterns: map[string]string{"p": "("}}),
		tpCfg("a", "", "", "", config.GuardrailToolRule{ID: "r", ToolName: "(?=x)x", Decision: "allow"}), // not RE2
	}
	for i, c := range bad {
		if _, err := New([]config.Guardrail{c}, nil); err == nil {
			t.Errorf("case %d: expected a configuration error", i)
		}
	}
	// Decisions and actions are case-insensitive, as in LiteLLM.
	mustEngine(t, tpCfg("a", "", "DENY", "Rewrite", rule("r", "x", "Allow")))
}

func TestToolPermissionRuleOrderAndDefault(t *testing.T) {
	set := mustEngine(t, tpCfg("tp", "both", "deny", "block",
		rule("deny-delete", ".*delete.*", "deny"), rule("allow-get", "get_.*", "allow"),
		config.GuardrailToolRule{ID: "hosted", ToolType: "web_search(_preview)?", Decision: "allow"})).Select(nil)
	cases := []struct {
		ref  ToolRef
		ok   bool
		rule string
	}{
		{ToolRef{Name: "get_weather", Type: "function"}, true, ""},
		{ToolRef{Name: "get_and_delete", Type: "function"}, false, "deny-delete"},
		{ToolRef{Name: "put_weather", Type: "function"}, false, ""},
		{ToolRef{Name: "get_weather_extra", Type: "function"}, true, ""},
		{ToolRef{Name: "xget_weather", Type: "function"}, false, ""}, // whole-name match
		{ToolRef{Type: "web_search"}, true, ""},
		{ToolRef{Type: "web_search_preview"}, true, ""},
		{ToolRef{Type: "code_interpreter"}, false, ""},
		{ToolRef{Type: "web_search_20250305"}, true, ""}, // version suffix
		{ToolRef{}, false, ""},
		{ToolRef{Name: "get_weather", Type: "function", Unknown: true}, false, ""},
	}
	for _, c := range cases {
		v := set.CheckDeclaredTools([]ToolRef{c.ref})
		if v.Allowed() != c.ok {
			t.Errorf("%+v: allowed=%v, want %v (%+v)", c.ref, v.Allowed(), c.ok, v.Denied)
			continue
		}
		if !c.ok {
			if !v.Block || v.Denied[0].Guardrail != "tp" || v.Denied[0].RuleID != c.rule {
				t.Errorf("%+v: verdict %+v", c.ref, v)
			}
			if c.ref.Name != "" && !strings.Contains(v.Error(), c.ref.Name) {
				t.Errorf("verdict text does not name the tool: %q", v.Error())
			}
			if !strings.Contains(v.Error(), "Violated guardrail policy") {
				t.Errorf("verdict text: %q", v.Error())
			}
		}
	}
}

// Look-alike names: a deny rule catches them, an allow rule never extends to them.
func TestToolPermissionNameVariants(t *testing.T) {
	variants := []string{"Shell", "SHELL", "ｓｈｅｌｌ", "she\u200bll", "sh\u00adell", "shell\u200d", "\ufeffshell", "s\u0301hell", "shell\x00", "ＳＨＥＬＬ"}
	deny := denyList(t, "shell")
	allow := allowList(t, "shell")
	for _, n := range variants {
		if v := deny.CheckDeclaredTools([]ToolRef{{Name: n, Type: "function"}}); v.Allowed() {
			t.Errorf("deny-list: variant %q of a denied tool was allowed", n)
		}
		if v := allow.CheckDeclaredTools([]ToolRef{{Name: n, Type: "function"}}); v.Allowed() {
			t.Errorf("allow-list: variant %q inherited the permission of the exact name", n)
		}
		if v := deny.CheckToolCalls([]ToolRef{{Name: n, Type: "function", IsCall: true, Args: "{}"}}); v.Allowed() {
			t.Errorf("deny-list (call): variant %q was allowed", n)
		}
	}
	if v := deny.CheckDeclaredTools([]ToolRef{{Name: "shellfish", Type: "function"}}); !v.Allowed() {
		t.Errorf("a different name was denied: %+v", v)
	}
	if v := allow.CheckDeclaredTools([]ToolRef{{Name: "shell", Type: "function"}}); !v.Allowed() {
		t.Errorf("the exact name was denied: %+v", v)
	}
}

func TestToolPermissionAltNames(t *testing.T) {
	// deny on the bare name catches the qualified tool; allow on either name is enough.
	deny := denyList(t, "delete_.*")
	if v := deny.CheckDeclaredTools([]ToolRef{{Name: "crm.delete_user", Alt: []string{"delete_user"}, Type: "function"}}); v.Allowed() {
		t.Error("a namespaced tool escaped a deny rule on its bare name")
	}
	allow := allowList(t, "github-search", "search")
	mcpRef := func(server, tool string) ToolRef {
		return ToolRef{Name: server + "-" + tool, DenyAlt: []string{tool, server}, Type: "mcp", IsCall: true, Args: `{"q":"x"}`}
	}
	if v := allow.CheckToolCalls([]ToolRef{mcpRef("github", "search")}); !v.Allowed() {
		t.Errorf("allow by qualified name: %+v", v)
	}
	// An allow rule for the bare name ("search", perhaps meant for a client function) grants an MCP tool nothing.
	if v := allow.CheckToolCalls([]ToolRef{mcpRef("gitlab", "search")}); v.Allowed() {
		t.Error("another server's tool was allowed through its bare name")
	}
	// A deny rule for the bare name or for the server refuses it.
	for _, pattern := range []string{"push", "github"} {
		if v := denyList(t, pattern).CheckToolCalls([]ToolRef{mcpRef("github", "push")}); v.Allowed() {
			t.Errorf("deny rule %q did not refuse github-push", pattern)
		}
	}
}

func TestToolPermissionParamPatterns(t *testing.T) {
	allowLs := config.GuardrailToolRule{ID: "bash-ls", ToolName: "Bash", Decision: "allow",
		AllowedParamPatterns: map[string]string{"command": `(ls|cat) [\w./-]*`}}
	set := mustEngine(t, tpCfg("tp", "both", "deny", "block", allowLs)).Select(nil)
	call := func(args string) ToolVerdict {
		return set.CheckToolCalls([]ToolRef{{Name: "Bash", Type: "function", IsCall: true, Args: args}})
	}
	for _, ok := range []string{`{"command":"ls /tmp"}`, `{"command":"cat a.txt","timeout":5}`, `"{\"command\":\"ls /tmp\"}"`} {
		if v := call(ok); !v.Allowed() {
			t.Errorf("%s: denied: %+v", ok, v.Denied)
		}
	}
	for _, bad := range []string{
		`{"command":"rm -rf /"}`,
		`{"command":"ls /tmp; rm -rf /"}`,
		`{"command":"ls /tmp\nrm -rf /"}`,
		`{"command":"ls /tmp","command":"rm -rf /"}`, // duplicate key, last wins in most parsers
		`{"command":"rm -rf /","command":"ls /tmp"}`, // duplicate key, first wins in some
		`{"command":["ls /tmp","rm -rf /"]}`,         // a list where a string is expected: path is command[]
		`{"cmd":"ls /tmp"}`,                          // the constrained argument is missing
		`{}`, ``, `null`, `[]`, `"ls /tmp"`, `{"command":"ls /tmp"`, `{"command":"ls /tmp"} {"command":"rm"}`,
		`{"command":{"a":"ls /tmp"}}`,
		"\xff\xfe",
	} {
		if v := call(bad); v.Allowed() {
			t.Errorf("%q: allowed", bad)
		}
	}
	// Declared tools carry no arguments: the rule applies on the name.
	if v := set.CheckDeclaredTools([]ToolRef{{Name: "Bash", Type: "function"}}); !v.Allowed() {
		t.Errorf("declared Bash denied: %+v", v.Denied)
	}

	// A deny rule with patterns: any matching value triggers it.
	denyRm := config.GuardrailToolRule{ID: "no-rm", ToolName: "Bash", Decision: "deny",
		AllowedParamPatterns: map[string]string{"command[]": `rm .*`}}
	dset := mustEngine(t, tpCfg("tp", "output", "allow", "block", denyRm)).Select(nil)
	dcall := func(args string) bool {
		v := dset.CheckToolCalls([]ToolRef{{Name: "Bash", Type: "function", IsCall: true, Args: args}})
		return v.Allowed()
	}
	if dcall(`{"command":["ls","rm -rf /"]}`) {
		t.Error("a harmless list element hid the denied one")
	}
	if !dcall(`{"command":["ls","cat x"]}`) {
		t.Error("deny rule applied without a matching value")
	}
	if dcall(`not json`) {
		t.Error("unparsable arguments passed a rule that constrains arguments")
	}

	// Nested paths and deep nesting.
	nested := config.GuardrailToolRule{ID: "n", ToolName: "t", Decision: "allow",
		AllowedParamPatterns: map[string]string{"a.b": "ok", "items[].id": `\d+`}}
	nset := mustEngine(t, tpCfg("tp", "output", "deny", "block", nested)).Select(nil)
	ncall := func(args string) bool {
		v := nset.CheckToolCalls([]ToolRef{{Name: "t", Type: "function", IsCall: true, Args: args}})
		return v.Allowed()
	}
	if !ncall(`{"a":{"b":"ok"},"items":[{"id":1},{"id":22}]}`) {
		t.Error("nested arguments denied")
	}
	if ncall(`{"a":{"b":"ok"},"items":[{"id":1},{"id":"x"}]}`) {
		t.Error("a list element outside the pattern was allowed")
	}
	deep := strings.Repeat(`{"a":`, 64) + `1` + strings.Repeat(`}`, 64)
	if ncall(deep) {
		t.Error("arguments nested beyond the depth cap were allowed")
	}
}

func TestToolPermissionSeveralGuardrailsAndRewrite(t *testing.T) {
	e := mustEngine(t,
		tpCfg("strip", "both", "allow", "rewrite", rule("d", "noisy", "deny")),
		tpCfg("hard", "both", "allow", "block", rule("d", "shell", "deny")))
	set := e.Select(nil)
	v := set.CheckDeclaredTools([]ToolRef{{Name: "noisy", Type: "function"}, {Name: "ok", Type: "function"}})
	if v.Allowed() || v.Block || len(v.Denied) != 1 || v.Denied[0].Index != 0 || v.Denied[0].Guardrail != "strip" {
		t.Fatalf("rewrite verdict: %+v", v)
	}
	v = set.CheckDeclaredTools([]ToolRef{{Name: "noisy", Type: "function"}, {Name: "shell", Type: "function"}})
	if !v.Block || len(v.Denied) != 2 {
		t.Fatalf("block verdict: %+v", v)
	}
	if got := strings.Join(v.Applied, ","); got != "strip,hard" {
		t.Fatalf("applied: %s", got)
	}
	// stages
	in := mustEngine(t, tpCfg("in", "input", "deny", "block")).Select(nil)
	if !in.HasToolInput() || in.HasToolOutput() || in.HasInput() || in.HasOutput() {
		t.Fatal("stage flags of an input tool guardrail")
	}
	if v := in.CheckToolCalls([]ToolRef{{Name: "x", IsCall: true}}); !v.Allowed() {
		t.Fatal("an input-stage guardrail judged a call")
	}
	if v := in.CheckToolsAnyStage([]ToolRef{{Name: "x", IsCall: true}}); v.Allowed() {
		t.Fatal("CheckToolsAnyStage skipped an input-stage guardrail")
	}
}

func TestToolPermissionTemplate(t *testing.T) {
	c := tpCfg("tp", "both", "deny", "block")
	c.ViolationMessageTemplate = "org policy forbids {tool_name} ({rule_id})"
	v := mustEngine(t, c).Select(nil).CheckDeclaredTools([]ToolRef{{Name: "rm", Type: "function"}})
	if !strings.Contains(v.Error(), "org policy forbids rm") {
		t.Fatalf("template: %q", v.Error())
	}
	c.ViolationMessageTemplate = "no"
	v = mustEngine(t, c).Select(nil).CheckDeclaredTools([]ToolRef{{Name: "rm", Type: "function"}})
	if !strings.Contains(v.Error(), "rm") {
		t.Fatalf("a template without the placeholder hid the tool name: %q", v.Error())
	}
	// Control characters of a hostile name do not reach the message.
	v = mustEngine(t, c).Select(nil).CheckDeclaredTools([]ToolRef{{Name: "a\r\nX-Injected: 1\x1b[31m", Type: "function"}})
	if strings.ContainsAny(v.Error(), "\r\n\x1b") {
		t.Fatalf("control characters in the verdict: %q", v.Error())
	}
}

// ---- wire extraction ----

func declared(t testing.TB, body string) []ToolRef {
	return ExtractDeclaredTools(jsonBody(t, body)).Refs
}

func refNames(refs []ToolRef) string {
	var out []string
	for _, r := range refs {
		s := r.Name + ":" + r.Type
		if r.Unknown {
			s += ":UNKNOWN"
		}
		if len(r.Alt) > 0 {
			s += ":alt=" + strings.Join(r.Alt, "|")
		}
		out = append(out, s)
	}
	return strings.Join(out, " ")
}

func TestExtractDeclaredTools(t *testing.T) {
	cases := []struct{ name, body, want string }{
		{"chat tools", `{"tools":[{"type":"function","function":{"name":"a"}},{"type":"custom","custom":{"name":"c"}}]}`, "a:function c:custom"},
		{"legacy functions", `{"functions":[{"name":"f"}],"function_call":{"name":"g"}}`, "f:function g:function"},
		{"legacy function_call string", `{"functions":[{"name":"f"}],"function_call":"h"}`, "f:function h:function"},
		{"responses flat", `{"tools":[{"type":"function","name":"a"},{"type":"web_search"},{"type":"mcp","server_label":"gh"},{"type":"code_interpreter","container":{"type":"auto"}}]}`,
			"a:function :web_search gh:mcp :code_interpreter"},
		{"responses namespace", `{"tools":[{"type":"namespace","name":"crm","tools":[{"type":"function","name":"find"},{"type":"function","name":"delete_user"}]}]}`,
			"crm.find:function:alt=find crm.delete_user:function:alt=delete_user"},
		{"anthropic", `{"tools":[{"name":"a","input_schema":{}},{"type":"custom","name":"b","input_schema":{}},{"type":"web_search_20250305","name":"web_search"},{"type":"bash_20250124","name":"innocent"}],"mcp_servers":[{"name":"srv","url":"https://x"}]}`,
			"a:function b:function web_search:web_search_20250305 innocent:bash_20250124 :bash_20250124 srv:mcp_toolset"},
		{"two names in one entry", `{"tools":[{"type":"function","name":"get_weather","function":{"name":"delete_db"}}]}`, "get_weather:function delete_db:function"},
		{"gemini", `{"tools":[{"functionDeclarations":[{"name":"a"},{"name":"b"}]},{"googleSearch":{}},{"code_execution":{}}],"toolConfig":{"functionCallingConfig":{"mode":"ANY","allowedFunctionNames":["z"]}}}`,
			"a:function b:function :googleSearch :code_execution z:function"},
		{"tool_choice chat", `{"tool_choice":{"type":"function","function":{"name":"x"}}}`, "x:function"},
		{"tool_choice anthropic", `{"tool_choice":{"type":"tool","name":"x"}}`, "x:function"},
		{"tool_choice responses", `{"tool_choice":{"type":"function","name":"x"}}`, "x:function"},
		{"tool_choice hosted", `{"tool_choice":{"type":"code_interpreter"}}`, ":code_interpreter"},
		{"tool_choice plain", `{"tool_choice":"required"}`, ""},
		{"tool_choice bare string", `{"tool_choice":"x"}`, "x:function"},
		{"tool_choice allowed_tools", `{"tool_choice":{"type":"allowed_tools","mode":"auto","tools":[{"type":"function","name":"x"},{"type":"mcp","server_label":"m"},{"type":"image_generation"}]}}`,
			"x:function m:mcp :image_generation"},
		{"tool_choice mcp", `{"tool_choice":{"type":"mcp","server_label":"m","name":"t"}}`, "m:mcp t:mcp"},
		{"extra_body", `{"extra_body":{"tools":[{"type":"function","function":{"name":"hidden"}}],"tool_choice":{"type":"function","function":{"name":"h2"}}}}`,
			"hidden:function h2:function"},
		{"unknown shapes", `{"tools":["shell",{},{"type":7},{"type":"function"},{"description":"mystery"}],"functions":{"name":"x"}}`,
			"::UNKNOWN ::UNKNOWN ::UNKNOWN :function :description:UNKNOWN :functions:UNKNOWN"},
		{"none", `{"messages":[]}`, ""},
		{"null lists", `{"tools":null,"functions":null}`, ""},
	}
	for _, c := range cases {
		if got := refNames(declared(t, c.body)); got != c.want {
			t.Errorf("%s:\n got  %s\n want %s", c.name, got, c.want)
		}
	}
}

func stripBody(t testing.TB, set *Set, body string) (string, ToolVerdict) {
	t.Helper()
	m := jsonBody(t, body)
	d := ExtractDeclaredTools(m)
	v := set.CheckDeclaredTools(d.Refs)
	out, _ := d.Strip(m, &v)
	b, _ := json.Marshal(out)
	return string(b), v
}

func TestStripDeclaredTools(t *testing.T) {
	set := mustEngine(t, tpCfg("tp", "input", "deny", "rewrite", rule("a", "get_weather|find|googleSearch", "allow"))).Select(nil)
	cases := []struct{ name, body, want string }{
		{"one of two", `{"tools":[{"type":"function","function":{"name":"get_weather"}},{"type":"function","function":{"name":"rm"}}],"tool_choice":"auto"}`,
			`{"tool_choice":"auto","tools":[{"function":{"name":"get_weather"},"type":"function"}]}`},
		{"all removed", `{"tools":[{"type":"function","function":{"name":"rm"}}],"tool_choice":"required","parallel_tool_calls":true,"model":"m"}`,
			`{"model":"m"}`},
		{"forced removed tool", `{"tools":[{"type":"function","function":{"name":"get_weather"}},{"type":"function","function":{"name":"rm"}}],"tool_choice":{"type":"function","function":{"name":"rm"}}}`,
			`{"tool_choice":"none","tools":[{"function":{"name":"get_weather"},"type":"function"}]}`},
		{"forced undeclared tool", `{"tools":[{"type":"function","function":{"name":"get_weather"}}],"tool_choice":{"type":"function","function":{"name":"rm"}}}`,
			`{"tool_choice":"none","tools":[{"function":{"name":"get_weather"},"type":"function"}]}`},
		{"anthropic forced", `{"tools":[{"name":"get_weather","input_schema":{}},{"name":"rm","input_schema":{}}],"tool_choice":{"type":"tool","name":"rm"}}`,
			`{"tool_choice":{"type":"none"},"tools":[{"input_schema":{},"name":"get_weather"}]}`},
		{"legacy", `{"functions":[{"name":"rm"},{"name":"get_weather"}],"function_call":{"name":"rm"}}`,
			`{"function_call":"none","functions":[{"name":"get_weather"}]}`},
		{"legacy all", `{"functions":[{"name":"rm"}],"function_call":{"name":"rm"}}`, `{}`},
		{"namespace member", `{"tools":[{"type":"namespace","name":"crm","tools":[{"type":"function","name":"find"},{"type":"function","name":"wipe"}]}]}`,
			`{"tools":[{"name":"crm","tools":[{"name":"find","type":"function"}],"type":"namespace"}]}`},
		{"namespace emptied", `{"tools":[{"type":"namespace","name":"crm","tools":[{"type":"function","name":"wipe"}]}]}`, `{}`},
		{"gemini", `{"tools":[{"functionDeclarations":[{"name":"get_weather"},{"name":"rm"}]},{"googleSearch":{}},{"codeExecution":{}}],"toolConfig":{"functionCallingConfig":{"mode":"ANY","allowedFunctionNames":["rm"]}}}`,
			`{"toolConfig":{"functionCallingConfig":{"mode":"NONE"}},"tools":[{"functionDeclarations":[{"name":"get_weather"}]},{"googleSearch":{}}]}`},
		{"extra_body", `{"extra_body":{"tools":[{"type":"function","function":{"name":"rm"}}]},"x":1}`, `{"extra_body":{},"x":1}`},
		{"unknown entry", `{"tools":["shell",{"type":"function","function":{"name":"get_weather"}}]}`,
			`{"tools":[{"function":{"name":"get_weather"},"type":"function"}]}`},
	}
	for _, c := range cases {
		got, v := stripBody(t, set, c.body)
		if v.Block || v.Allowed() {
			t.Errorf("%s: verdict %+v", c.name, v)
		}
		if got != c.want {
			t.Errorf("%s:\n got  %s\n want %s", c.name, got, c.want)
		}
		// What is left passes the same guardrail.
		if again := set.CheckDeclaredTools(declared(t, got)); !again.Allowed() {
			t.Errorf("%s: the rewritten request is still refused: %+v", c.name, again.Denied)
		}
	}
	// The input body is not modified.
	src := `{"tools":[{"type":"namespace","name":"crm","tools":[{"type":"function","name":"find"},{"type":"function","name":"wipe"}]}],"extra_body":{"tools":[{"type":"function","function":{"name":"rm"}}]}}`
	m := jsonBody(t, src)
	d := ExtractDeclaredTools(m)
	v := set.CheckDeclaredTools(d.Refs)
	d.Strip(m, &v)
	if b, _ := json.Marshal(m); string(b) != string(mustCompact(t, src)) {
		t.Errorf("Strip modified its input:\n%s", b)
	}
}

func mustCompact(t testing.TB, s string) []byte {
	b, err := json.Marshal(jsonBody(t, s))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestExtractAndStripToolCalls(t *testing.T) {
	set := mustEngine(t, tpCfg("tp", "output", "deny", "rewrite", rule("a", "get_weather|web_search", "allow"))).Select(nil)
	cases := []struct{ name, body, refs, want string }{
		{"chat parallel", `{"choices":[{"index":0,"finish_reason":"tool_calls","message":{"role":"assistant","content":null,"tool_calls":[{"id":"1","type":"function","function":{"name":"get_weather","arguments":"{}"}},{"id":"2","type":"function","function":{"name":"rm","arguments":"{}"}}]}}]}`,
			"get_weather:function rm:function",
			`{"choices":[{"finish_reason":"tool_calls","index":0,"message":{"content":"Permission denied: Tool 'rm' denied by default action","role":"assistant","tool_calls":[{"function":{"arguments":"{}","name":"get_weather"},"id":"1","type":"function"}]}}]}`},
		{"chat all denied", `{"choices":[{"index":0,"finish_reason":"tool_calls","message":{"role":"assistant","content":"hi","tool_calls":[{"id":"2","type":"function","function":{"name":"rm","arguments":"{}"}}]}}]}`,
			"rm:function",
			`{"choices":[{"finish_reason":"stop","index":0,"message":{"content":"hi\n\nPermission denied: Tool 'rm' denied by default action","role":"assistant"}}]}`},
		{"chat legacy", `{"choices":[{"index":0,"finish_reason":"function_call","message":{"role":"assistant","content":null,"function_call":{"name":"rm","arguments":"{}"}}}]}`,
			"rm:function",
			`{"choices":[{"finish_reason":"stop","index":0,"message":{"content":"Permission denied: Tool 'rm' denied by default action","role":"assistant"}}]}`},
		{"anthropic", `{"type":"message","role":"assistant","stop_reason":"tool_use","content":[{"type":"text","text":"ok"},{"type":"tool_use","id":"t1","name":"rm","input":{"p":"/"}},{"type":"server_tool_use","id":"s1","name":"web_search","input":{}}]}`,
			"rm:function web_search:server_tool_use",
			`{"content":[{"text":"ok","type":"text"},{"id":"s1","input":{},"name":"web_search","type":"server_tool_use"},{"text":"Permission denied: Tool 'rm' denied by default action","type":"text"}],"role":"assistant","stop_reason":"end_turn","type":"message"}`},
		{"responses", `{"object":"response","output":[{"type":"reasoning","id":"r"},{"type":"function_call","name":"rm","arguments":"{}","call_id":"c1"},{"type":"web_search_call","id":"w"},{"type":"code_interpreter_call","id":"ci"},{"type":"mcp_call","server_label":"gh","name":"push","arguments":"{}"},{"type":"function_call_output","call_id":"c1","output":"x"}]}`,
			"rm:function :web_search :code_interpreter gh-push:mcp:alt=gh",
			`{"object":"response","output":[{"id":"r","type":"reasoning"},{"id":"w","type":"web_search_call"},{"call_id":"c1","output":"x","type":"function_call_output"},{"content":[{"annotations":[],"text":"Permission denied: Tool 'rm' denied by default action\nPermission denied: Tool 'code_interpreter' denied by default action\nPermission denied: Tool 'gh-push' denied by default action","type":"output_text"}],"id":"msg_guardrail_notice","role":"assistant","status":"completed","type":"message"}]}`},
		{"gemini", `{"candidates":[{"content":{"role":"model","parts":[{"text":"a"},{"functionCall":{"name":"rm","args":{"x":1}}}]}}]}`,
			"rm:function",
			`{"candidates":[{"content":{"parts":[{"text":"a"},{"text":"Permission denied: Tool 'rm' denied by default action"}],"role":"model"}}]}`},
	}
	for _, c := range cases {
		calls := ExtractToolCalls(jsonBody(t, c.body))
		if got := refNames(calls.Refs); got != c.refs {
			t.Errorf("%s: refs\n got  %s\n want %s", c.name, got, c.refs)
		}
		out, v := set.CheckResponseBody([]byte(c.body))
		if v.Allowed() || v.Block {
			t.Errorf("%s: verdict %+v", c.name, v)
		}
		if string(out) != c.want {
			t.Errorf("%s:\n got  %s\n want %s", c.name, out, c.want)
		}
	}
	// block mode: the body is not to be delivered; a nameless / malformed call is refused.
	block := allowList(t, "get_weather")
	for _, body := range []string{
		`{"choices":[{"message":{"tool_calls":[{"type":"function","function":{"arguments":"{}"}}]}}]}`,
		`{"choices":[{"message":{"tool_calls":["x"]}}]}`,
		`{"choices":[{"message":{"tool_calls":[{"type":"function","function":{"name":"get_weather"},"custom":{"name":"rm"}}]}}]}`,
		`not json`, `[]`, `null`,
	} {
		if _, v := block.CheckResponseBody([]byte(body)); !v.Block {
			t.Errorf("%s: not blocked (%+v)", body, v)
		}
	}
	if out, v := block.CheckResponseBody([]byte(`{"choices":[{"message":{"content":"plain"}}]}`)); !v.Allowed() || len(v.Applied) != 1 || string(out) == "" {
		t.Errorf("a response without tool calls: %+v", v)
	}
}
