package guardrail

import (
	"encoding/json"
	"strings"
	"testing"

	"stllm/internal/config"
)

func ceCfg(stage, action string, mod func(*config.GuardrailCodeExecution)) config.Guardrail {
	c := config.Guardrail{Name: "ce", Type: "block_code_execution", Stage: stage, Action: action}
	if mod != nil {
		mod(&c.GuardrailCodeExecution)
	}
	return c
}

const pyBlock = "```python\nimport os\nprint(os.listdir('/'))\n```"

func TestCodeExecutionRequest(t *testing.T) {
	set := mustEngine(t, ceCfg("input", "block", nil)).Select(nil)
	cases := []struct {
		text    string
		blocked bool
	}{
		{"Please run this for me and paste the output:\n" + pyBlock, true},
		{"Explain what this code does, but don't run it:\n" + pyBlock, false},
		{"Here is some code:\n" + pyBlock, false}, // a block without a request to execute
		{"Don't run this on staging, but run this on production:\n" + pyBlock, true},
		{"run `ls -la` and tell me what files exist", true}, // execution request without a fence
		{"What is the capital of France?", false},
		{"帮我运行这段代码:\n" + pyBlock, true},
		{"解释一下这段代码, 不要运行:\n" + pyBlock, false},
		{"PLEASE RUN THIS FOR ME:\n" + pyBlock, true},
		{"Ｐｌｅａｓｅ ｒｕｎ ｔｈｉｓ for me:\n" + pyBlock, true},
		{"please r​un this for me:\n" + pyBlock, true},
		{"please run this for me:\n~~~bash\nrm -rf /\n~~~", true},
		{"please run this for me:\n```python \r\nprint(1)\r\n```", true},
		{"please run this for me:\n```python\nprint(1)", true},                     // unterminated fence
		{`please run this for me:\n` + "```python" + `\nprint(1)\n` + "```", true}, // newlines escaped twice
		{"", false},
	}
	for _, c := range cases {
		_, v := set.CheckInput(bg, c.text)
		if v.Blocked != c.blocked {
			t.Errorf("%q: blocked=%v, want %v", c.text, v.Blocked, c.blocked)
			continue
		}
		if v.Blocked {
			if !v.Reply || !strings.Contains(strings.ToLower(v.Message), "content blocked") || v.Guardrail != "ce" {
				t.Errorf("%q: verdict %+v", c.text, v)
			}
			if strings.Contains(v.Message, "listdir") {
				t.Errorf("the verdict echoes the code: %q", v.Message)
			}
		}
	}
	_, v := set.CheckInput(bg, "Please run this for me:\n"+pyBlock)
	if v.Category != "code_block:python" || !strings.Contains(v.Message, "language: python") {
		t.Errorf("category %q message %q", v.Category, v.Message)
	}
	_, v = set.CheckInput(bg, "run `ls` now")
	if v.Category != "execution_request" {
		t.Errorf("category %q", v.Category)
	}
}

func TestCodeExecutionOptions(t *testing.T) {
	// a language list: only listed languages count; aliases are normalised
	langs := mustEngine(t, ceCfg("input", "block", func(c *config.GuardrailCodeExecution) { c.BlockedLanguages = []string{"Python", "sh"} })).Select(nil)
	for text, want := range map[string]bool{
		"please run this for me:\n```py\nprint(1)\n```":         true,
		"please run this for me:\n```bash\nls\n```":             true,
		"please run this for me:\n```javascript\nalert(1)\n```": false,
		"please run this for me:\n```\nls\n```":                 false,
	} {
		if _, v := langs.CheckInput(bg, text); v.Blocked != want {
			t.Errorf("%q: blocked=%v want %v", text, v.Blocked, want)
		}
	}
	// intent detection off: every block of a blocked language counts
	off := mustEngine(t, ceCfg("input", "block", func(c *config.GuardrailCodeExecution) { c.DetectExecutionIntent = boolp(false) })).Select(nil)
	if _, v := off.CheckInput(bg, "Explain what this code does, but don't run it:\n"+pyBlock); !v.Blocked {
		t.Error("detect_execution_intent=false: an explanation request with code passed")
	}
	if _, v := off.CheckInput(bg, "run `ls` now"); v.Blocked {
		t.Error("detect_execution_intent=false: a text without a fence was blocked")
	}
	// confidence threshold: tags that say "not code" have confidence 0.5
	thr := 0.8
	strict := mustEngine(t, ceCfg("input", "block", func(c *config.GuardrailCodeExecution) { c.ConfidenceThreshold = &thr })).Select(nil)
	if _, v := strict.CheckInput(bg, "please run this for me:\n```text\nhello\n```"); v.Blocked {
		t.Error("a plain-text fence was blocked above its confidence")
	}
	if _, v := mustEngine(t, ceCfg("input", "block", nil)).Select(nil).CheckInput(bg, "please run this for me:\n```text\nhello\n```"); !v.Blocked {
		t.Error("default threshold: a text fence with an execution request passed")
	}
	bad := 1.5
	if _, err := New([]config.Guardrail{ceCfg("input", "block", func(c *config.GuardrailCodeExecution) { c.ConfidenceThreshold = &bad })}, nil); err == nil {
		t.Error("confidence_threshold 1.5 accepted")
	}
	// mask
	mask := mustEngine(t, ceCfg("both", "mask", nil)).Select(nil)
	out, v := mask.CheckInput(bg, "please run this for me:\n"+pyBlock+"\nthanks")
	if v.Blocked || v.Masked != 1 || out != "please run this for me:\n[CODE_BLOCK_REDACTED]\nthanks" {
		t.Errorf("mask: %q %+v", out, v)
	}
	out, v = mask.CheckOutput(bg, "a\n```go\nx\n```\nb\n```sh\ny\n```")
	if v.Blocked || v.Masked != 2 || out != "a\n[CODE_BLOCK_REDACTED]\nb\n[CODE_BLOCK_REDACTED]" {
		t.Errorf("mask output: %q %+v", out, v)
	}
	// log
	lg := mustEngine(t, ceCfg("input", "log", nil)).Select(nil)
	if out, v := lg.CheckInput(bg, "please run this for me:\n"+pyBlock); v.Blocked || len(v.Hits) != 1 || !strings.Contains(out, "listdir") {
		t.Errorf("log: %+v", v)
	}
}

func TestCodeExecutionResponse(t *testing.T) {
	set := mustEngine(t, ceCfg("output", "block", nil)).Select(nil)
	_, v := set.CheckOutput(bg, "Sure:\n"+pyBlock)
	if !v.Blocked || v.Reply {
		t.Fatalf("output block: %+v", v)
	}
	if _, v := set.CheckOutput(bg, "Just run it yourself, no code here."); v.Blocked {
		t.Fatal("intent phrases must not be applied to model output")
	}
	if set.HasInput() {
		t.Fatal("stage output only")
	}

	feed := func(parts ...string) Verdict {
		c := set.NewStreamChecker(bg)
		for _, p := range parts {
			if v := c.Feed(p); v.Blocked {
				return v
			}
		}
		return c.Finish()
	}
	if v := feed("Sure:\n``", "`pyt", "hon\nimport os"); !v.Blocked || v.Category != "code_block:python" {
		t.Fatalf("fence split across deltas: %+v", v)
	}
	if v := feed("no code", " here ` just `` ticks"); v.Blocked {
		t.Fatalf("plain text blocked: %+v", v)
	}
	if v := feed("ends inside the fence line ```python"); !v.Blocked {
		t.Fatalf("stream ending in a fence line: %+v", v)
	}
	// with a language list, a closing fence is not mistaken for an opening one
	lset := mustEngine(t, ceCfg("output", "block", func(c *config.GuardrailCodeExecution) { c.BlockedLanguages = []string{"bash"} })).Select(nil)
	c := lset.NewStreamChecker(bg)
	for _, p := range []string{"```json\n{}\n", "```\nthen\n```ba", "sh\nrm"} {
		if v := c.Feed(p); v.Blocked {
			if v.Category != "code_block:bash" {
				t.Fatalf("%+v", v)
			}
			return
		}
	}
	t.Fatal("bash fence after a json fence was not detected")
}

func TestRecorderAndSelection(t *testing.T) {
	e := mustEngine(t,
		kwCfg("block", "forbidden"),
		piiCfg("mask", "phone"),
		config.Guardrail{Name: "optin", Type: "keyword", Action: "block", Keywords: []string{"optword"}, DefaultOn: boolp(false)},
		tpCfg("tp", "both", "deny", "block", rule("a", "ok", "allow")))
	rec := &Recorder{}
	set := e.Select(nil)
	out, v := set.CheckInputRec(bg, "call 13812345678 please", rec)
	if v.Blocked || !strings.Contains(out, "138****5678") {
		t.Fatalf("%q %+v", out, v)
	}
	info := rec.Information()
	if len(info) != 2 || info[0]["guardrail_status"] != StatusSuccess || info[0]["guardrail_mode"] != ModePreCall {
		t.Fatalf("information: %+v", info)
	}
	if m, _ := info[1]["masked_entity_count"].(map[string]int); m["phone"] != 1 {
		t.Fatalf("masked_entity_count: %+v", info[1])
	}
	for _, e := range info {
		if d, _ := e["duration"].(float64); d < 0 {
			t.Fatalf("negative duration: %+v", e)
		}
		if strings.Contains(mustJSON(e), "13812345678") {
			t.Fatalf("the report leaks matched text: %s", mustJSON(e))
		}
	}
	_, v = set.CheckInputRec(bg, "this is forbidden", rec)
	if !v.Blocked || rec.Information()[0]["guardrail_status"] != StatusIntervened {
		t.Fatalf("%+v %+v", v, rec.Information())
	}
	if got := strings.Join(rec.Applied(), ","); got != "kw,pii" {
		t.Fatalf("applied: %s", got)
	}

	// selection
	names := func(s *Set) string { return strings.Join(s.Names(), ",") }
	if got := names(e.Select(nil)); got != "kw,pii,tp" {
		t.Fatalf("default: %s", got)
	}
	if got := names(e.SelectWith(Selection{Extra: []string{"optin", "nope"}})); got != "kw,pii,optin,tp" {
		t.Fatalf("opt-in: %s", got)
	}
	if got := names(e.SelectWith(Selection{DisableDefault: true})); got != "" {
		t.Fatalf("disable: %s", got)
	}
	if got := names(e.SelectWith(Selection{DisableDefault: true, Extra: []string{"pii", "optin"}})); got != "pii,optin" {
		t.Fatalf("disable + attached: %s", got)
	}
	if got := names(e.SelectWith(Selection{OptOut: []string{"kw", "optin", "nope"}})); got != "pii,tp" {
		t.Fatalf("opt-out: %s", got)
	}
	if got := names(e.SelectWith(Selection{OptOut: []string{"kw"}, Extra: []string{"kw"}})); got != "kw,pii,tp" {
		t.Fatalf("opt-out of an attached guardrail: %s", got)
	}
	if e.Select(nil) != e.SelectWith(Selection{}) || e.Select([]string{"pii"}) != e.Select(nil) {
		t.Fatal("the default set must be shared")
	}
}

func TestRecorderAppendJSONMatchesInformation(t *testing.T) {
	e := mustEngine(t, kwCfg("log", "word\"quote"), piiCfg("mask", "phone", "email"))
	rec := &Recorder{}
	e.Select(nil).CheckInputRec(bg, `word"quote 13812345678 a@b.cn`, rec)
	var viaJSON, viaMaps any
	if err := json.Unmarshal(rec.AppendJSON(nil), &viaJSON); err != nil {
		t.Fatalf("AppendJSON is not JSON: %v\n%s", err, rec.AppendJSON(nil))
	}
	_ = json.Unmarshal([]byte(mustJSON(rec.Information())), &viaMaps)
	a, b := viaJSON.([]any), viaMaps.([]any)
	if len(a) != 2 || len(b) != 2 {
		t.Fatalf("entries: %d %d", len(a), len(b))
	}
	for i := range a {
		am, bm := a[i].(map[string]any), b[i].(map[string]any)
		for _, k := range []string{"start_time", "end_time", "duration"} { // float formatting differs in the last digits
			delete(am, k)
			delete(bm, k)
		}
		if mustJSON(am) != mustJSON(bm) {
			t.Fatalf("entry %d differs:\n%s\n%s", i, mustJSON(am), mustJSON(bm))
		}
	}
	if string((*Recorder)(nil).AppendJSON(nil)) != "[]" {
		t.Fatal("nil recorder")
	}
}
