package rulelang

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// fuzzLimits are tight enough that every execution, whatever the program, is over within milliseconds.
var fuzzLimits = Limits{MaxSteps: 20_000, Timeout: 200 * time.Millisecond, MaxAlloc: 1 << 20, MaxSourceSize: 16 << 10, MaxInputBytes: 64 << 10}

const fuzzDeadline = 2 * time.Second

var fuzzSeeds = []string{
	blockOnlyProgram, rejectionProgram, tplEmpty, tplBlockSSN, tplRedactEmail, tplBlockSQL, tplValidateJSON, tplExternalAPI, docSSN, docHTTP,
	"PATTERNS = [r'\\d+', '(?i)x', '(']\ndef h(t, p):\n    return regex_find_all(t, p)\n" + fn + "    out = []\n    for t in inputs['texts']:\n        for p in PATTERNS:\n            out.extend(h(t, p))\n    return flag('n', {'m': out})\n",
	body("d = {}", "for t in inputs['texts']:", "    for w in t.lower().split():", "        d[w] = d.get(w, 0) + 1", "return block(str(sorted(d.items())), detection_info=d)"),
	body("return modify(texts=[regex_replace(t, r'(\\w+)@(\\w+)', r'\\2 at \\g<1>') for t in inputs['texts']])"),
	body("return block(f'{len(inputs[\"texts\"])} texts, {request_data[\"metadata\"]!r}, {[t[::-1] for t in inputs[\"texts\"]]}')"),
	body("x = json_parse(inputs['texts'][0])", "return block(json_stringify(x), {'v': json_schema_valid(x, {'type': 'object'})})"),
	body("t = inputs['texts'][0]", "return flag(str([extract_urls(t), all_urls_valid(t), detect_code_languages(t), word_count(t), t.upper(), t[1:-1], t.find('a'), sorted(t)]))"),
	body("a, (b, c) = 1, [2, 3]", "l = [i * j for i in range(5) for j in range(i) if j % 2]", "return block(str({k: v for k, v in enumerate(l)}))"),
	body("for i in range(10 ** 9):", "    pass"),
	body("s = 'a'", "for i in range(64):", "    s += s"),
	body("return 'a' * 10 ** 9"),
	body("l = []", "l.append(l)", "return block('x', {'l': l})"),
	body("l = [1]", "for x in l:", "    l.append(x)"),
	body("return " + strings.Repeat("(", 100) + "1" + strings.Repeat(")", 100)),
	body("return " + strings.Repeat("[", 70) + strings.Repeat("]", 70)),
	"def f(n):\n    return f(n)\n" + fn + "    return f(1)\n",
	body("return regex_match(inputs['texts'][0], inputs['texts'][1])"),
	body("return regex_replace(inputs['texts'][0], inputs['texts'][1], inputs['texts'][0])"),
	body("return regex_find_all(inputs['texts'][0], '(a|b)*c' + inputs['texts'][1], 2)"),
	body("return ''.__class__.__mro__"), body("import os"), body("return eval('1')"), body("while 1: pass"),
	body("x = f'{1:>{2}}'"), body("x = f'{f\"{1}\"}'"), body("x = f'{'"), body("x = '\\N{X}' \"\\x\" '\\u12'"),
	body("x = 0x_ + 1e + 1__0 + 0b2 + 09"), body("x = [1,,]"), body("x = {1: 2, **y}"), body("x = a if b"), body("x = not"),
	body("for in x: pass"), body("for (a, [b, (c,)]) in x:", "    pass"), body("if x:\n\ty = 1\n        z = 2"),
	"def apply_guardrail(a, b, c): return a; pass; return b",
	"def apply_guardrail(a, b, c):\n\treturn a\n  \tb\n",
	"def apply_guardrail(a, b,\n c):\n return (a\n,b)\\\n",
	"def apply_guardrail(a: int, *b, c=1, **d) -> x[y]:\n    pass\n",
	"X = [\n\n1,\n#c\n]\nasync def apply_guardrail(a, b, c):\n    return await a\n",
	"\xff\xfe", "\x00", "def", "def apply_guardrail(", "(((((", "'''", "\\", "\t \t\n  x", "@", "lambda: 0", "a = 1\n\n\n", "def apply_guardrail(a,b,c):\n    return a[b[c[a[b]]]](((",
}

func fuzzInput() *Input {
	return &Input{
		Texts:     []string{"Hello, World! SELECT * FROM t; mail a@b.com http://x.y/z 123-45-6789", "(a+)+$", "{\"k\": [1, 2.5, null]}", "naïve Σίσυφος 中文\n"},
		Tools:     []Tool{{Name: "t", Description: "d"}},
		ToolCalls: []ToolCall{{ID: "1", Name: "t", Arguments: "{}"}},
		Messages:  []Message{{Role: "user", Content: "hi"}},
		Model:     "m", InputType: "request", UserID: "u",
		Metadata: map[string]any{"a": json.Number("1"), "b": []any{true, nil, "s", 1.5}, "c": map[string]any{"d": "e"}},
	}
}

// checkRunError fails on an error that is not one of the documented kinds.
func checkRunError(t *testing.T, err error) {
	t.Helper()
	var re *RuntimeError
	switch {
	case err == nil, errors.Is(err, ErrStepLimit), errors.Is(err, ErrTimeout), errors.Is(err, ErrMemoryLimit), errors.Is(err, ErrInputTooLarge):
	case errors.As(err, &re):
		if strings.Contains(re.Msg, "internal") {
			t.Fatalf("internal error: %v", err)
		}
	default:
		t.Fatalf("unexpected error type %T: %v", err, err)
	}
}

func checkResult(t *testing.T, res Result, err error, in *Input) {
	t.Helper()
	if err != nil {
		if res.Action != Allow || res.Texts != nil || res.DetectionInfo != nil || res.Reason != "" {
			t.Fatalf("a failed run returned a result: %+v", res)
		}
		return
	}
	switch res.Action {
	case Allow, Block, Flag:
		if res.Texts != nil {
			t.Fatalf("texts on %v: %+v", res.Action, res)
		}
	case Modify:
		if len(res.Texts) != len(in.Texts) {
			t.Fatalf("modify returned %d texts for %d", len(res.Texts), len(in.Texts))
		}
		for _, s := range res.Texts {
			if !utf8.ValidString(s) {
				t.Fatalf("modify returned invalid UTF-8: %q", s)
			}
		}
	default:
		t.Fatalf("unknown action %d", res.Action)
	}
	if !utf8.ValidString(res.Reason) {
		t.Fatalf("reason is not valid UTF-8: %q", res.Reason)
	}
}

// FuzzCompile feeds arbitrary source to Compile and runs whatever compiles under tight limits: nothing
// may panic, hang, exceed its limits by much, or behave differently on a second run.
func FuzzCompile(f *testing.F) {
	for _, s := range fuzzSeeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, src string) {
		start := time.Now()
		p, err := Compile(src, fuzzLimits)
		if d := time.Since(start); d > fuzzDeadline {
			t.Fatalf("Compile took %v", d)
		}
		if n := recoveredPanics.Load(); n != 0 {
			t.Fatalf("Compile panicked (%d recovered): %v", n, err)
		}
		if err != nil {
			var ce *CompileError
			if !errors.As(err, &ce) || p != nil {
				t.Fatalf("Compile returned %T: %v", err, err)
			}
			if ce.Line < 1 || ce.Col < 1 || ce.Msg == "" || strings.Contains(ce.Msg, "internal") {
				t.Fatalf("bad CompileError: %#v", ce)
			}
			return
		}
		in := fuzzInput()
		start = time.Now()
		res, err := p.Run(context.Background(), in)
		if d := time.Since(start); d > fuzzDeadline {
			t.Fatalf("Run took %v", d)
		}
		if n := recoveredPanics.Load(); n != 0 {
			t.Fatalf("Run panicked (%d recovered): %v", n, err)
		}
		checkRunError(t, err)
		checkResult(t, res, err, in)
		if res.Steps > fuzzLimits.MaxSteps+70_000 {
			t.Fatalf("%d steps with a limit of %d", res.Steps, fuzzLimits.MaxSteps)
		}
		// Determinism: a second run gives the same outcome (timeouts aside).
		res2, err2 := p.Run(context.Background(), in)
		if errors.Is(err, ErrTimeout) || errors.Is(err2, ErrTimeout) {
			return
		}
		if (err == nil) != (err2 == nil) || (err != nil && err.Error() != err2.Error()) || !reflect.DeepEqual(res, res2) {
			if !hasNaN(res.DetectionInfo) {
				t.Fatalf("second run differs:\n%+v, %v\n%+v, %v", res, err, res2, err2)
			}
		}
	})
}

// hasNaN reports a NaN in a result value (NaN != NaN defeats reflect.DeepEqual).
func hasNaN(v any) bool {
	switch x := v.(type) {
	case float64:
		return x != x
	case []any:
		for _, e := range x {
			if hasNaN(e) {
				return true
			}
		}
	case map[string]any:
		for _, e := range x {
			if hasNaN(e) {
				return true
			}
		}
	}
	return false
}

var fuzzPrograms = []string{
	rejectionProgram,
	tplBlockSSN,
	tplRedactEmail,
	tplBlockSQL,
	tplValidateJSON,
	// texts as dynamic patterns and replacement templates
	body("t = inputs['texts']", "return block(str([regex_match(t[0], t[1]), regex_match_all(t[0], t[1]), regex_find_all(t[0], t[1], 2), regex_replace(t[0], t[1], t[0]), regex_replace(t[1], r'(\\w)(\\W)?', t[0])]))"),
	// every text primitive
	body("out = []", "for t in inputs['texts']:",
		"    out.append([len(t), t.lower(), t.upper(), t.strip(), t.split(), t.split(',', 2), t[::-1], t[1:], t[:-1], t[-3:], t.find('a'), t.count(''), t.isdigit(),",
		"        t.replace('a', 'bb'), ','.join(t), word_count(t), char_count(t), trim(t), extract_urls(t), all_urls_valid(t), is_valid_url(t), get_url_domain(t),",
		"        detect_code_languages(t), contains_any(t, ['a', '中']), sorted(t)[:3], t.startswith(('a', 'b')), t < 'm', t in inputs['texts'], f'{t!r}', repr(t), str([t])])",
		"return flag('all', {'out': out, 'md': request_data['metadata']})"),
	// JSON round trip and schema
	body("out = []", "for t in inputs['texts']:", "    v = json_parse(t)", "    s = json_stringify(v)",
		"    out.append([s, json_parse(s) == v or s == '' or 'NaN' in s, json_schema_valid(v, {'type': ['object', 'array'], 'items': {'type': 'number'}, 'properties': {'a': {'enum': [1, 'x']}}})])",
		"md = request_data['metadata']", "return block(json_stringify(md), {'out': out, 'keys': sorted(md.keys()), 'n': int(float(len(str(md))))})"),
	// numbers from text
	body("out = []", "for t in inputs['texts']:", "    for w in t.split():", "        if w.isdigit() and len(w) < 30 and regex_match_all(w, '[0-9]+'):",
		"            n = int(w)", "            out.append([n, n + 1, n * n, n // 7, n % 7, n / 3, -n, float(w), 2 ** (n % 70), round(n / 7, 2), min(n, 5), abs(n - 10 ** 6)])",
		"return flag('nums', {'out': out})"),
	// slicing with text-derived indices
	body("t = inputs['texts'][0]", "u = inputs['texts'][1]", "a = len(u) - 3", "b = u.count('a') - 2", "c = (len(t) % 5) - 2",
		"if c == 0:", "    c = 1", "return block(str([t[a:b], t[b:a:c], t[::c], t[a:], t[:b], list(t)[a:b:c], t.find(u, a), t.count(u, b), u.split(None, a), u.replace(t[:1], t, b)]))"),
}

func metaFromJSON(s string) map[string]any {
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	var md map[string]any
	if dec.Decode(&md) != nil {
		return nil
	}
	return md
}

// FuzzRun runs fixed programs on arbitrary texts and metadata.
func FuzzRun(f *testing.F) {
	progs := make([]*Program, len(fuzzPrograms))
	for i, src := range fuzzPrograms {
		p, err := Compile(src, fuzzLimits)
		if err != nil {
			f.Fatalf("program %d: %v", i, err)
		}
		progs[i] = p
	}
	seeds := [][3]string{
		{"I'm sorry, I can't help with that.", "SSN 123-45-6789, mail a.b@example.com", `{"a": 1, "b": [true, null, 1.5, "x"]}`},
		{"SELECT name FROM users WHERE id = 1", `(\w+)@(\w+)\.com`, `{"name": "n", "value": 2}`},
		{`{"name": "x", "value": [1, 2, {"k": null}]}`, `\1\g<2>\q`, `{"deep": {"er": {"est": [[[]]]}}}`},
		{"a\nb\n", "b$", `{"n": 1e400, "m": -0, "big": 123456789012345678901234567890}`},
		{"ΌΣΟΣ İstanbul ǅ ß ﬁ", "(?i)σ+", `{"é": "中", "\ud83d\ude00": "\u0000"}`},
		{"http://[::1]/x https://例え.jp/パス ftp://x", "https?://[^ ]+", `[]`},
		{"12 007 99999999999999999999 ٣ ²", "[", `not json`},
		{"\xff\xfe invalid \x00 utf8", "(a|aa|aaa)*$", `{"a": {"a": {"a": {"a": {"a": {"a": {}}}}}}}`},
		{strings.Repeat("a", 3000), "(a*)*b", "{}"},
		{"", "", ""},
		{"x", "(?P<n>x)(?P=n)|(?=x)|x++|\\b|^$|.*?|[^\\W\\d]", `{"k": "v"}`},
		{"  mixed\tWhite\u00a0space\u3000here \r\n", "\\s+", `{"1": 1}`},
	}
	for i := range fuzzPrograms {
		for _, s := range seeds {
			f.Add(uint8(i), s[0], s[1], s[2], i%2 == 0)
		}
	}
	f.Fuzz(func(t *testing.T, which uint8, text1, text2, meta string, response bool) {
		p := progs[int(which)%len(progs)]
		in := &Input{Texts: []string{text1, text2}, Messages: []Message{{Role: "user", Content: text2}}, Model: "m", InputType: "request", UserID: "u", Metadata: metaFromJSON(meta)}
		if response {
			in.InputType = "response"
		}
		start := time.Now()
		res, err := p.Run(context.Background(), in)
		if d := time.Since(start); d > fuzzDeadline {
			t.Fatalf("Run took %v", d)
		}
		if n := recoveredPanics.Load(); n != 0 {
			t.Fatalf("Run panicked (%d recovered): %v", n, err)
		}
		checkRunError(t, err)
		checkResult(t, res, err, in)
		res2, err2 := p.Run(context.Background(), in)
		if !errors.Is(err, ErrTimeout) && !errors.Is(err2, ErrTimeout) {
			if (err == nil) != (err2 == nil) || (err != nil && err.Error() != err2.Error()) || (!reflect.DeepEqual(res, res2) && !hasNaN(res.DetectionInfo)) {
				t.Fatalf("second run differs:\n%+v, %v\n%+v, %v", res, err, res2, err2)
			}
		}
		// Oracles for the programs whose answer is easy to state independently (ASCII texts only: the
		// oracle uses Go's case mapping).
		if err != nil || len(text1)+len(text2) > 4000 {
			return
		}
		ascii := isASCII(text1) && isASCII(text2)
		switch int(which) % len(progs) {
		case 0:
			want := false
			if response && ascii {
				for _, txt := range in.Texts {
					for _, ph := range []string{"that's not something i can help with", "that is not something i can help with", "i can't help with that",
						"i cannot help with that", "i'm not able to help", "i am not able to help", "i'm unable to help", "i cannot assist", "i can't assist",
						"i'm not allowed to", "i'm not permitted to", "i won't be able to help", "i'm sorry, i can't", "i'm sorry, i cannot", "as an ai, i can't", "as an ai, i cannot"} {
						want = want || strings.Contains(strings.ToLower(txt), ph)
					}
				}
			}
			if ascii && (res.Action == Block) != want {
				t.Fatalf("rejection program: got %v, want block=%v", res.Action, want)
			}
		case 1:
			if ascii && (res.Action == Block) != (ssnRe.MatchString(text1) || ssnRe.MatchString(text2)) {
				t.Fatalf("SSN program: got %v for %q %q", res.Action, text1, text2)
			}
		case 2:
			if res.Action != Modify {
				t.Fatalf("redaction program: got %v", res.Action)
			}
			for i, out := range res.Texts {
				if ascii && out != emailRe.ReplaceAllLiteralString(in.Texts[i], "[EMAIL REDACTED]") {
					t.Fatalf("redaction program: %q -> %q", in.Texts[i], out)
				}
			}
		}
	})
}
