package guardrail

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"stllm/internal/config"
)

func ccCfg(stage, action, src string) config.Guardrail {
	return config.Guardrail{Name: "cc", Type: "custom_code", Stage: stage, Action: action, GuardrailCustomCode: config.GuardrailCustomCode{CustomCode: src}}
}

const ccRule = `
def apply_guardrail(inputs, request_data, input_type):
    text = inputs["texts"][0]
    role = inputs["structured_messages"][0]["role"]
    if contains(text, "blockme"):
        return block("blocked: " + input_type + "/" + role, detection_info={"len": len(text)})
    if contains(text, "flagme"):
        return flag("flagged")
    if contains(text, "maskme"):
        return modify(texts=[regex_replace(text, "maskme", "[x]")])
    if contains(text, "who") and request_data.get("team_id") == "t1" and request_data["model"] == "m" and (request_data.get("metadata") or {}).get("k") == "v":
        return block("identified")
    if contains(text, "tools"):
        names = []
        for t in inputs.get("tools") or []:
            names.append(t["name"])
        return block(",".join(names))
    if contains(text, "boom"):
        return block(inputs["no such key"])
    return allow()
`

func TestCustomCodeGuardrail(t *testing.T) {
	set := mustEngine(t, ccCfg("both", "block", ccRule)).Select(nil)
	if !set.NeedsRequestInfo() || !set.HoldsOutput() {
		t.Fatal("set properties")
	}
	if out, v := set.CheckInput(bg, "hello"); v.Blocked || out != "hello" || len(v.Hits) != 0 {
		t.Fatalf("allow: %+v", v)
	}
	// block: a reply on requests, an error on output; the reason is the message, verbatim
	_, v := set.CheckInput(WithOrigin(bg, OriginTool), "blockme")
	if !v.Blocked || !v.Reply || v.Message != "blocked: request/tool" || v.Category != "custom_code" || v.Guardrail != "cc" {
		t.Fatalf("block: %+v", v)
	}
	if _, v := set.CheckOutput(bg, "blockme"); !v.Blocked || v.Reply || v.Message != "blocked: response/assistant" {
		t.Fatalf("output block: %+v", v)
	}
	if _, v := set.CheckInput(bg, "flagme"); v.Blocked || len(v.Hits) != 1 || v.Hits[0].Category != "custom_code_flag" {
		t.Fatalf("flag: %+v", v)
	}
	if out, v := set.CheckInput(bg, "a maskme b"); v.Blocked || out != "a [x] b" || v.Masked != 1 {
		t.Fatalf("modify: %q %+v", out, v)
	}
	// request facts travel in the context
	ctx := WithRequestInfo(bg, &RequestInfo{Model: "m", TeamID: "t1", Metadata: map[string]any{"k": "v"}, Tools: []ToolRef{{Name: "a", Type: "function"}, {Name: "b"}}})
	if _, v := set.CheckInput(ctx, "who"); !v.Blocked || v.Message != "identified" {
		t.Fatalf("request info: %+v", v)
	}
	if _, v := set.CheckInput(bg, "who"); v.Blocked {
		t.Fatalf("without request info: %+v", v)
	}
	if _, v := set.CheckInput(ctx, "tools"); !v.Blocked || v.Message != "a,b" {
		t.Fatalf("tools: %+v", v)
	}
	// a failing rule blocks, without telling the caller why
	_, v = set.CheckInput(bg, "boom")
	if !v.Blocked || v.Reply || v.Category != "custom_code_error" || strings.Contains(v.Message, "no such key") {
		t.Fatalf("runtime error: %+v", v)
	}
	// a stream that is not held back: a block still blocks, a modify cannot be applied and blocks
	sc := set.NewStreamChecker(bg)
	sc.Feed("a maskme b")
	if v := sc.Finish(); !v.Blocked {
		t.Fatalf("unheld modify: %+v", v)
	}
	sc = set.NewStreamChecker(bg)
	sc.Feed("fine")
	if v := sc.Finish(); v.Blocked {
		t.Fatalf("unheld clean: %+v", v)
	}
	// action log: decisions are recorded only
	logSet := mustEngine(t, ccCfg("both", "log", ccRule)).Select(nil)
	for _, text := range []string{"blockme", "a maskme b", "boom"} {
		if out, v := logSet.CheckInput(bg, text); v.Blocked || out != text {
			t.Fatalf("log %q: %q %+v", text, out, v)
		}
	}
	if _, v := logSet.CheckInput(bg, "blockme"); len(v.Hits) != 1 {
		t.Fatalf("log hit: %+v", v)
	}
	// a cancelled request stops the rule
	cctx, cancel := context.WithCancel(bg)
	cancel()
	loop := mustEngine(t, ccCfg("input", "block", "def apply_guardrail(inputs, request_data, input_type):\n    n = 0\n    for i in range(10000000):\n        n += i\n    return allow()\n")).Select(nil)
	if _, v := loop.CheckInput(cctx, "x"); !v.Blocked || v.Category != "custom_code_error" {
		t.Fatalf("cancelled: %+v", v)
	}
	// order with other guardrails: a mask before the rule means the rule sees masked text
	chain := mustEngine(t, piiCfg("mask", "email"), ccCfg("input", "block",
		"def apply_guardrail(inputs, request_data, input_type):\n    if contains(inputs['texts'][0], 'a@example.com'):\n        return block('saw an address')\n    return allow()\n")).Select(nil)
	if _, v := chain.CheckInput(bg, "mail a@example.com"); v.Blocked {
		t.Fatalf("the rule saw unmasked text: %+v", v)
	}
}

func TestCustomCodeConfig(t *testing.T) {
	ok := "def apply_guardrail(inputs, request_data, input_type):\n    return allow()\n"
	for name, c := range map[string]config.Guardrail{
		"empty":       ccCfg("input", "block", ""),
		"mask action": ccCfg("input", "mask", ok),
		"syntax":      ccCfg("input", "block", "def apply_guardrail(:\n"),
		"import":      ccCfg("input", "block", "import os\n"+ok),
		"timeout":     {Name: "cc", Type: "custom_code", GuardrailCustomCode: config.GuardrailCustomCode{CustomCode: ok, CustomCodeTimeout: config.Duration(customCodeMaxTimeout * 2)}},
		"steps":       {Name: "cc", Type: "custom_code", GuardrailCustomCode: config.GuardrailCustomCode{CustomCode: ok, CustomCodeMaxSteps: 5}},
		"both":        {Name: "cc", Type: "custom_code", GuardrailCustomCode: config.GuardrailCustomCode{CustomCode: ok, CustomCodeFile: "/x"}},
		"no file":     {Name: "cc", Type: "custom_code", GuardrailCustomCode: config.GuardrailCustomCode{CustomCodeFile: "/does/not/exist.py"}},
	} {
		if _, err := New([]config.Guardrail{c}, nil); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// compile errors carry the position
	_, err := New([]config.Guardrail{ccCfg("input", "block", "def apply_guardrail(inputs, request_data, input_type):\n    while True:\n        pass\n")}, nil)
	if err == nil || !strings.Contains(err.Error(), "line 2") {
		t.Fatalf("position: %v", err)
	}
	// from a file (configuration file only)
	path := filepath.Join(t.TempDir(), "rule.py")
	if err := os.WriteFile(path, []byte("def apply_guardrail(inputs, request_data, input_type):\n    return block('from file')\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	set := mustEngine(t, config.Guardrail{Name: "cc", Type: "custom_code", GuardrailCustomCode: config.GuardrailCustomCode{CustomCodeFile: path}}).Select(nil)
	if _, v := set.CheckInput(bg, "x"); !v.Blocked || v.Message != "from file" {
		t.Fatalf("file: %+v", v)
	}
}

func BenchmarkCustomCodeGuardrail(b *testing.B) {
	set := mustEngine(b, ccCfg("input", "block", ccRule)).Select(nil)
	text := strings.Repeat("an ordinary sentence of a prompt. ", 60)
	b.ReportAllocs()
	b.SetBytes(int64(len(text)))
	for i := 0; i < b.N; i++ {
		if _, v := set.CheckInput(bg, text); v.Blocked {
			b.Fatal("blocked")
		}
	}
}
