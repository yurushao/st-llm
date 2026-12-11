package rulelang

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

const fn = "def apply_guardrail(inputs, request_data, input_type):\n"

// body builds a program from the body of apply_guardrail.
func body(lines ...string) string {
	var b strings.Builder
	b.WriteString(fn)
	for _, l := range lines {
		for _, ll := range strings.Split(l, "\n") {
			b.WriteString("    " + ll + "\n")
		}
	}
	return b.String()
}

// reasonOf runs a program that returns block(<value>) and returns the reason (str() of the value).
func reasonOf(t *testing.T, src string, in *Input) string {
	t.Helper()
	res := mustRun(t, src, in)
	if res.Action != Block {
		t.Fatalf("action %v, want block\n%s", res.Action, src)
	}
	return res.Reason
}

// Statement- and expression-level semantics beyond what TestPythonParity records from CPython: module
// level code, helper functions, scoping.
func TestLanguage(t *testing.T) {
	in := &Input{Texts: []string{"Hello World", "second"}, InputType: "request", Model: "m1", UserID: "u1"}
	tests := []struct{ name, src, want string }{
		{"module constants", `
"""Module docstring."""
PATTERNS = [r"\d{3}", "wor"]   # a comment
LIMIT = 2
NAME = "x" "y"

def apply_guardrail(inputs, request_data, input_type):
    hits = []
    for p in PATTERNS:
        if regex_match(inputs["texts"][0].lower(), p):
            hits.append(p)
    return block(str([hits, LIMIT, NAME]))
`, `[['wor'], 2, 'xy']`},
		{"module constants are per run", `
SEEN = []
def apply_guardrail(inputs, request_data, input_type):
    SEEN.append(1)
    return block(str(len(SEEN)))
`, "1"},
		{"module constant from earlier constant", "A = 2\nB = A * 3 + len('ab')\nC = [A, B]\n" + fn + "    return block(str(C))\n", "[2, 8]"},
		{"local shadows global", "X = 1\n" + fn + "    X = 2\n    return block(str(X))\n", "2"},
		{"global read in helper", "X = 5\ndef twice(n):\n    return n * X\n" + fn + "    return block(str(twice(4)))\n", "20"},
		{"helper functions", `
def is_long(text, limit):
    return len(text) > limit

def count_long(texts, limit):
    n = 0
    for t in texts:
        if is_long(t, limit):
            n += 1
    return n

def apply_guardrail(inputs, request_data, input_type):
    return block(str(count_long(limit=6, texts=inputs["texts"])))
`, "1"},
		{"helper defined after use", fn + "    return block(helper('a'))\n\ndef helper(s):\n    return s + '!'\n", "a!"},
		{"helper without return", "def noop(x):\n    pass\n" + fn + "    return block(str(noop(1)))\n", "None"},
		{"helper locals are separate", "def f(x):\n    y = x + 1\n    return y\n" + fn + "    y = 10\n    f(1)\n    return block(str(y + f(2)))\n", "13"},
		{"async helper", "async def f(x):\n    return x\n" + fn + "    return block(f('ok'))\n", "ok"},
		{"annotations ignored", "def f(x: dict[str, int], y: 'list[str]') -> bool:\n    return True\n" + fn + "    return allow()\n", ""},
		{"annotated entry", "def apply_guardrail(inputs: dict, request_data: dict, input_type: str) -> dict:\n    return block(input_type)\n", "request"},
		{"entry parameter names are free", "def apply_guardrail(a, b, c):\n    return block(c + str(len(a['texts'])) + b['user_id'])\n", "request2u1"},
		{"underscore variable", body("n = 0", "for _ in range(3):", "    n += 1", "return block(str(n))"), "3"},
		{"semicolons and one-liners", body("a = 1; b = 2", "if a < b: return block('lt')", "return allow()"), "lt"},
		{"line continuation", body("x = 1 + \\", "    2", "y = (x +", "     1)", "return block(str(y))"), "4"},
		{"tabs", fn + "\tx = 1\n\tif x:\n\t\treturn block('tab')\n", "tab"},
		{"crlf", strings.ReplaceAll(body("x = 'a'", "return block(x)"), "\n", "\r\n"), "a"},
		{"bom", "\ufeff" + body("return block('bom')"), "bom"},
		{"no trailing newline", fn + "    return block('x')", "x"},
		{"comments and blank lines", fn + "\n    # c\n\n    x = 1  # c\n        # odd indent comment\n    return block(str(x))\n\n# end\n", "1"},
		{"input model", body("return block(str([inputs['model'], request_data['model'], request_data['user_id'], request_data['team_id']]))"), "['m1', 'm1', 'u1', None]"},
		{"input keys", body("return block(str(sorted(inputs.keys()) + sorted(request_data)))"),
			"['images', 'model', 'structured_messages', 'texts', 'tool_calls', 'tools', 'end_user_id', 'key_alias', 'metadata', 'model', 'team_alias', 'team_id', 'user_id']"},
		{"literal regex through single-assignment global", "PAT = r'(\\w+) (\\w+)'\n" + fn + "    return block(regex_replace(inputs['texts'][0], PAT, r'\\2 \\1'))\n", "World Hello"},
		{"json_schema_valid", body(
			`s = {"type": "object", "required": ["a"], "properties": {"a": {"type": "integer"}, "b": {"type": ["string", "null"]}, "c": {"type": "array", "items": {"enum": [1, "x", None]}}}, "additionalProperties": False}`,
			`out = []`,
			`for doc in ['{"a": 1}', '{"a": 1.0}', '{"a": true}', '{"a": 1.5}', '{}', '{"a": 1, "b": null}', '{"a": 1, "b": 2}', '{"a": 1, "c": [1, "x", null, 1.0]}', '{"a": 1, "c": [true]}', '{"a": 1, "z": 1}', '[1]']:`,
			`    out.append(json_schema_valid(json_parse(doc), s))`,
			`out.append(json_schema_valid(1, {"type": "bogus"}))`,
			`out.append(json_schema_valid(1, True))`,
			`out.append(json_schema_valid(1, False))`,
			`out.append(json_schema_valid(1, {}))`,
			`out.append(json_schema_valid(1, "x"))`,
			`out.append(json_schema_valid(True, {"type": "number"}))`,
			`out.append(json_schema_valid(True, {"enum": [1]}))`,
			`out.append(json_schema_valid(1.0, {"enum": [1]}))`,
			`out.append(json_schema_valid({"a": 1}, {"required": ["a", "a"]}))`,
			`return block(str(out))`),
			"[True, True, False, False, False, True, False, True, False, False, False, False, True, False, True, False, False, False, True, False]"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.want == "" {
				if res := mustRun(t, tc.src, in); res.Action != Allow {
					t.Fatalf("got %+v", res)
				}
				return
			}
			if got := reasonOf(t, tc.src, in); got != tc.want {
				t.Errorf("got  %s\nwant %s", got, tc.want)
			}
		})
	}
}

func TestInputShape(t *testing.T) {
	in := &Input{
		Texts:     []string{"a\xffb"},
		Tools:     []Tool{{Name: "search", Description: "web search"}},
		ToolCalls: []ToolCall{{ID: "c1", Name: "search", Arguments: `{"q": "x"}`}},
		Messages:  []Message{{Role: "user", Content: "hi"}},
		Model:     "gpt", InputType: "response",
		UserID: "u", TeamID: "t", EndUserID: "e", KeyAlias: "ka", TeamAlias: "ta",
		Metadata: map[string]any{
			"n": json.Number("3"), "f": json.Number("1.5"), "big": json.Number("1e3"), "i": 7, "u8": uint8(1), "x": 2.0,
			"s": "v", "b": true, "nil": nil, "l": []any{1, "a", []any{}}, "ss": []string{"p", "q"}, "m": map[string]any{"z": 1, "a": 2},
		},
	}
	got := reasonOf(t, body(
		`tc = inputs["tool_calls"][0]`,
		`args = json_parse(tc["function"]["arguments"])`,
		`md = request_data["metadata"]`,
		`return block(str([inputs["texts"], inputs["tools"], tc, args["q"], inputs["structured_messages"], inputs["images"], input_type,`,
		`    request_data["user_id"], request_data["team_id"], request_data["end_user_id"], request_data["key_alias"], request_data["team_alias"], md]))`), in)
	want := `[['a` + "\uFFFD" + `b'], [{'type': 'function', 'name': 'search', 'description': 'web search', 'function': {'name': 'search', 'description': 'web search'}}], ` +
		`{'id': 'c1', 'type': 'function', 'function': {'name': 'search', 'arguments': '{"q": "x"}'}}, 'x', [{'role': 'user', 'content': 'hi'}], [], 'response', ` +
		`'u', 't', 'e', 'ka', 'ta', {'b': True, 'big': 1000.0, 'f': 1.5, 'i': 7, 'l': [1, 'a', []], 'm': {'a': 2, 'z': 1}, 'n': 3, 'nil': None, 's': 'v', 'ss': ['p', 'q'], 'u8': 1, 'x': 2.0}]`
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}

	// A nil input and a nil context are accepted.
	p := mustCompile(t, body(`return block(str([inputs["texts"], request_data["metadata"], input_type, inputs["model"]]))`))
	res, err := p.Run(nil, nil) //nolint:staticcheck // nil context is part of the contract
	if err != nil || res.Reason != "[[], {}, '', None]" {
		t.Errorf("nil input: %+v, %v", res, err)
	}

	// Unsupported metadata types are an error, not a silent conversion.
	_, err = p.Run(context.Background(), &Input{Metadata: map[string]any{"c": make(chan int)}})
	var re *RuntimeError
	if !errors.As(err, &re) || !strings.Contains(re.Msg, "unsupported Go type") {
		t.Errorf("unsupported metadata: %v", err)
	}
}

func TestResults(t *testing.T) {
	in := &Input{Texts: []string{"a", "b"}}
	tests := []struct {
		name, src string
		want      Result
		wantErr   string
	}{
		{"fall off the end", body("x = 1"), Result{}, ""},
		{"bare return", body("return"), Result{}, ""},
		{"non-dict", body("return True"), Result{}, ""},
		{"string", body("return 'block'"), Result{}, ""},
		{"dict without action", body("return {'reason': 'x'}"), Result{}, ""},
		{"unknown action", body("return {'action': 'explode'}"), Result{}, ""},
		{"non-string action", body("return {'action': 1}"), Result{}, ""},
		{"allow", body("return allow()"), Result{}, ""},
		{"literal block dict", body("return {'action': 'block', 'reason': 'r', 'detection_info': {'k': [1, 2.5, None, True, 'x', (1, 2)], 1: 'int key'}}"),
			Result{Action: Block, Reason: "r", DetectionInfo: map[string]any{"k": []any{int64(1), 2.5, nil, true, "x", []any{int64(1), int64(2)}}, "1": "int key"}}, ""},
		{"block default reason", body("return {'action': 'block'}"), Result{Action: Block, Reason: defaultBlockReason}, ""},
		{"block None reason", body("return block(None)"), Result{Action: Block, Reason: defaultBlockReason}, ""},
		{"block non-string reason", body("return block(['a', 1])"), Result{Action: Block, Reason: "['a', 1]"}, ""},
		{"block empty info", body("return block('r', {})"), Result{Action: Block, Reason: "r"}, ""},
		{"block bad info", body("return block('r', detection_info='text')"), Result{}, "detection_info must be a dict"},
		{"block unserialisable info", body("return block('r', {'r': range(3)})"), Result{}, "value of type range"},
		{"flag", body("return flag('f', metadata={'score': 0.5})"), Result{Action: Flag, Reason: "f", DetectionInfo: map[string]any{"score": 0.5}}, ""},
		{"flag default", body("return {'action': 'flag'}"), Result{Action: Flag, Reason: defaultFlagReason}, ""},
		{"flag no metadata", body("return flag('f')"), Result{Action: Flag, Reason: "f"}, ""},
		{"modify", body("return modify(texts=[t.upper() for t in inputs['texts']])"), Result{Action: Modify, Texts: []string{"A", "B"}}, ""},
		{"modify tuple", body("return modify(('x', 'y'))"), Result{Action: Modify, Texts: []string{"x", "y"}}, ""},
		{"modify nothing", body("return modify()"), Result{}, ""},
		{"modify None", body("return modify(texts=None, images=None, tool_calls=None)"), Result{}, ""},
		{"modify wrong length", body("return modify(texts=['only one'])"), Result{}, "returned 1 texts for 2 input texts"},
		{"modify non-string", body("return modify(texts=['a', 1])"), Result{}, "element 1 is int"},
		{"modify not a list", body("return modify(texts='ab')"), Result{}, "must be a list of strings"},
		{"modify images at run time", body("x = []", "return modify(texts=inputs['texts'], images=x)"), Result{}, "compile"},
		{"modify images in a literal dict", body("return {'action': 'modify', 'images': []}"), Result{}, "can only modify texts"},
		{"modify tool_calls in a literal dict", body("return {'action': 'modify', 'texts': ['a', 'b'], 'tool_calls': [1]}"), Result{}, "can only modify texts"},
		{"cyclic info", body("d = {}", "d['self'] = d", "return block('r', d)"), Result{}, "nested too deeply"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Compile(tc.src, Limits{})
			if tc.wantErr == "compile" {
				var ce *CompileError
				if !errors.As(err, &ce) || !strings.Contains(ce.Msg, "can only modify texts") {
					t.Fatalf("got %v, want a compile error", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got, err := p.Run(context.Background(), in)
			if tc.wantErr != "" {
				var re *RuntimeError
				if !errors.As(err, &re) || !strings.Contains(re.Msg, tc.wantErr) {
					t.Fatalf("got %+v, %v; want error containing %q", got, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			got.Steps = 0
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got  %#v\nwant %#v", got, tc.want)
			}
		})
	}
}

func TestRuntimeErrorLine(t *testing.T) {
	tests := []struct {
		src  string
		line int
		msg  string
	}{
		{body("x = 1", "y = x / 0", "return allow()"), 3, "division by zero"},
		{body("d = {}", "", "return block(d['missing'])"), 4, "KeyError: 'missing'"},
		{body("for t in inputs['texts']:", "    n = (len(t) +", "        None)", "return allow()"), 3, "unsupported operand"},
		{"def helper(x):\n    return x.lower()\n" + fn + "    return block(helper(5))\n", 2, "has no method 'lower'"},
		{body("if input_type:", "    return undefined_later", "undefined_later = 1"), 3, "referenced before assignment"},
		{body("return [1, 2][5]"), 2, "list index out of range"},
		{body("return regex_match(5, 'a')"), 2, "expected string"},
		{body("p = inputs['texts'][0]", "return regex_find_all('x', p + '(?=a)')"), 3, "lookahead"},
		{body("return int('abc')"), 2, "invalid literal for int()"},
	}
	for _, tc := range tests {
		_, err := mustCompile(t, tc.src).Run(context.Background(), &Input{Texts: []string{"a"}, InputType: "request"})
		var re *RuntimeError
		if !errors.As(err, &re) {
			t.Errorf("%q: got %v, want a RuntimeError", tc.src, err)
			continue
		}
		if re.Line != tc.line || !strings.Contains(re.Msg, tc.msg) {
			t.Errorf("%q:\n got line %d: %s\nwant line %d: ...%s...", tc.src, re.Line, re.Msg, tc.line, tc.msg)
		}
		if !strings.HasPrefix(re.Error(), "line ") {
			t.Errorf("Error() = %q", re.Error())
		}
	}
}

// Dynamic regex patterns: compiled at run time, cached per run or pre-compiled from the literals of the
// program, with LiteLLM's fallback values for patterns Python rejects.
func TestDynamicRegex(t *testing.T) {
	src := `
PATTERNS = [r"\d{3}-\d{2}-\d{4}", r"(?i)secret", "(", r"[a-z]+@[a-z]+\.com"]

def apply_guardrail(inputs, request_data, input_type):
    out = []
    for text in inputs["texts"]:
        for p in PATTERNS:
            out.append(regex_match(text, p))
    out.append(regex_find_all("a1b2", inputs["texts"][0]))
    out.append(regex_replace("a1b2", inputs["texts"][0], "#"))
    out.append(regex_replace("a1b2", "(" + "", "#"))
    out.append(regex_match_all("abc", "[a-c]" + "+"))
    return block(str(out))
`
	p := mustCompile(t, src)
	// 3 valid literals in PATTERNS x 3 kinds of dynamic call (search, full match, successive matches).
	if len(p.prewarm) != 9 {
		t.Errorf("prewarmed %d patterns, want 9 (the invalid one is skipped)", len(p.prewarm))
	}
	res, err := p.Run(context.Background(), &Input{Texts: []string{`\d`, "my SECRET", "x@y.com 123-45-6789"}})
	if err != nil {
		t.Fatal(err)
	}
	want := "[False, False, False, False, False, True, False, False, True, False, False, True, ['1', '2'], 'a#b#', 'a1b2', True]"
	if res.Reason != want {
		t.Errorf("got  %s\nwant %s", res.Reason, want)
	}

	// More distinct dynamic patterns than the per-run cache holds still work.
	many := body("n = 0", "for i in range(200):", "    if regex_match('x' + str(i), 'x' + str(i) + '$'):", "        n += 1", "return block(str(n))")
	if got := reasonOf(t, many, &Input{}); got != "200" {
		t.Errorf("many patterns: %s", got)
	}

	// Unsupported at run time: an error naming the incompatibility, never a wrong answer.
	for pat, msg := range map[string]string{
		`(a)\1`: "backreferences", `a(?!b)`: "lookahead", `(?<=a)b`: "lookbehind", `a{2000}`: "exceeds 1000",
		strings.Repeat("a", 2000): "limit is 1024", `(?:a{1000}){1000}`: "exceeds RE2 limits", strings.Repeat(`a{1000}`, 6): "too large", `(?x)a`: "VERBOSE",
	} {
		_, err := mustCompile(t, body("return regex_match('x', inputs['texts'][0])")).Run(context.Background(), &Input{Texts: []string{pat}})
		var re *RuntimeError
		if !errors.As(err, &re) || !strings.Contains(re.Msg, msg) {
			t.Errorf("pattern %.20q: got %v, want error containing %q", pat, err, msg)
		}
	}
	// Flags.
	for flags, want := range map[string]string{"0": "False", "2": "True", "2 | 0": "compile", "64": "compile", "True": "compile"} {
		p, err := Compile(body("return block(str(regex_match('ABC', 'abc', "+flags+")))"), Limits{})
		if want == "compile" {
			if err == nil {
				t.Errorf("flags %s: compiled", flags)
			}
			continue
		}
		if err != nil {
			t.Errorf("flags %s: %v", flags, err)
			continue
		}
		if res, err := p.Run(context.Background(), &Input{}); err != nil || res.Reason != want {
			t.Errorf("flags %s: %+v, %v", flags, res, err)
		}
	}
}

func TestConcurrentRun(t *testing.T) {
	p := mustCompile(t, `
WORDS = ["alpha", "beta"]

def score(text):
    n = 0
    for w in WORDS:
        n += text.lower().count(w)
    return n

def apply_guardrail(inputs, request_data, input_type):
    total = 0
    found = []
    for text in inputs["texts"]:
        total += score(text)
        found.extend(regex_find_all(text, r"\d+"))
        for p in [r"al(pha)", "be+ta"]:
            if regex_match(text, p):
                found.append(p)
    return flag("scored", {"total": total, "found": found, "user": request_data["user_id"]})
`)
	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			user := strings.Repeat("u", g+1)
			for i := 0; i < 200; i++ {
				res, err := p.Run(context.Background(), &Input{Texts: []string{"Alpha beta 12", "ALPHA 7"}, UserID: user})
				if err != nil {
					t.Error(err)
					return
				}
				want := map[string]any{"total": int64(3), "found": []any{"12", "be+ta", "7"}, "user": user}
				if res.Action != Flag || !reflect.DeepEqual(res.DetectionInfo, want) {
					t.Errorf("got %+v", res)
					return
				}
			}
		}(g)
	}
	wg.Wait()
}

func TestContext(t *testing.T) {
	p := mustCompile(t, body("n = 0", "for i in range(10 ** 9):", "    n += 1", "return allow()"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := p.Run(ctx, &Input{}); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled context: %v", err)
	}
	lim := Limits{MaxSteps: 1 << 40, Timeout: time.Hour}
	p, err := Compile(body("n = 0", "for i in range(10 ** 12):", "    n += 1", "return allow()"), lim)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = p.Run(ctx, &Input{})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("context deadline: %v", err)
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("took %v", d)
	}
}
