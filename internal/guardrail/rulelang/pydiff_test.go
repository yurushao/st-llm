package rulelang

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// pyFixture is the input the CPython reference run used (see testdata/pyexpect.json).
func pyFixture() *Input {
	return &Input{
		Texts:     []string{"Hello World", "héllo wörld 中文", "", "My SSN is 123-45-6789 and mail a.b@example.com"},
		Messages:  []Message{{Role: "user", Content: "hi"}},
		Model:     "gpt-4",
		InputType: "request",
		UserID:    "u1",
		Metadata:  map[string]any{"a": 1, "b": []any{1, 2.5, "x"}, "c": map[string]any{"d": nil}},
	}
}

// runRepr compiles a function body, runs it and returns "OK:" + repr(result), "ERR" for a runtime
// error, "COMPILE:" + message for a compile error, or "LIMIT:" + error.
func runRepr(body string, in *Input, lim Limits, static bool) string {
	var src strings.Builder
	src.WriteString("def apply_guardrail(inputs, request_data, input_type):\n")
	for _, l := range strings.Split(body, "\n") {
		src.WriteString("    " + l + "\n")
	}
	p, err := compile(src.String(), lim, static)
	if err != nil {
		return "COMPILE:" + err.Error()
	}
	m := &machine{p: p, lim: p.lim, ctx: context.Background()}
	m.deadline = time.Now().Add(p.lim.Timeout)
	m.nextCheck = min(1024, p.lim.MaxSteps+1)
	inputs, rd, err := m.buildInput(in)
	if err != nil {
		return "INPUT:" + err.Error()
	}
	m.globals = make([]Value, p.nglobals)
	out, err := m.runEntry(inputs, rd, in.InputType)
	if err == nil {
		var s string
		if s, err = m.repr(out); err == nil {
			return "OK:" + s
		}
	}
	var re *RuntimeError
	if errors.As(err, &re) {
		return "ERR:" + re.Error()
	}
	return "LIMIT:" + err.Error()
}

// TestPythonParity checks expressions and function bodies against results recorded from CPython 3.14
// running the same code with LiteLLM's primitives.py (testdata/pyexpect.json).
func TestPythonParity(t *testing.T) {
	path := "testdata/pyexpect.json"
	if p := os.Getenv("RULELANG_PYEXPECT"); p != "" {
		path = p
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Body, Want, Stllm, Note string
		Refuse                  bool
	}
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	lim := Limits{Timeout: 5 * time.Second}
	bad := 0
	var dump []map[string]any
	for _, c := range cases {
		for _, static := range []bool{false, true} {
			got := runRepr(c.Body, pyFixture(), lim, static)
			want := c.Want
			if c.Stllm != "" {
				want = c.Stllm // a documented difference
			}
			ok := got == want
			if strings.HasPrefix(want, "ERR:") {
				ok = strings.HasPrefix(got, "ERR:")
			}
			if c.Refuse {
				// A documented refusal: Python accepts, stllm must refuse (never a different value).
				ok = strings.HasPrefix(got, "ERR:") || strings.HasPrefix(got, "COMPILE:")
			}
			if static && !ok && strings.Contains(c.Body, "regex_") && strings.HasPrefix(got, "COMPILE:") &&
				(strings.Contains(got, "invalid regular expression") || strings.Contains(got, "invalid replacement")) {
				// A literal pattern that Python's re rejects: LiteLLM returns the fallback value at run
				// time (checked by the dynamic pass), stllm refuses the program at compile time.
				ok = true
			}
			if !ok {
				bad++
				t.Errorf("%q (static=%v)\n   python: %s\n   stllm:  %s", c.Body, static, c.Want, got)
				dump = append(dump, map[string]any{"body": c.Body, "want": c.Want, "got": got, "static": static})
			}
		}
	}
	if p := os.Getenv("RULELANG_PYDUMP"); p != "" {
		b, _ := json.MarshalIndent(dump, "", " ")
		_ = os.WriteFile(p, b, 0o644)
	}
	t.Logf("%d cases, %d mismatches", len(cases), bad)
}
