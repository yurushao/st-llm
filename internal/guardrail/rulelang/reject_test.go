package rulelang

import (
	"errors"
	"strings"
	"testing"
)

// Every construct outside the language is a CompileError that carries a position and names the construct.
func TestRejected(t *testing.T) {
	tests := []struct {
		name, src string
		line, col int
		msg       string
	}{
		// statements
		{"import", "import re\n" + fn + "    return allow()\n", 1, 1, "'import' is not supported"},
		{"from import", "from os import path\n" + fn + "    return allow()\n", 1, 1, "'import' is not supported"},
		{"import in body", body("import os", "return allow()"), 2, 5, "'import' is not supported"},
		{"while", body("while True:", "    pass"), 2, 5, "'while' loops are not supported"},
		{"class", "class A:\n    pass\n" + fn + "    return allow()\n", 1, 1, "'class' definitions are not supported"},
		{"lambda", body("f = lambda x: x", "return allow()"), 2, 9, "'lambda' is not supported"},
		{"lambda argument", body("return sorted([1], key=lambda x: x)"), 2, 28, "'lambda' is not supported"},
		{"try", body("try:", "    x = 1", "except Exception:", "    pass"), 2, 5, "'try' statements are not supported"},
		{"with", body("with open('f') as f:", "    pass"), 2, 5, "'with' statements are not supported"},
		{"global", body("global X", "return allow()"), 2, 5, "'global' is not supported"},
		{"nonlocal", body("nonlocal X", "return allow()"), 2, 5, "'nonlocal' is not supported"},
		{"del", body("x = [1]", "del x[0]"), 3, 5, "'del' is not supported"},
		{"raise", body("raise ValueError('x')"), 2, 5, "'raise' is not supported"},
		{"assert", body("assert True"), 2, 5, "'assert' is not supported"},
		{"yield", body("yield 1"), 2, 5, "'yield' is not supported"},
		{"await", body("x = await something()", "return allow()"), 2, 9, "'await' is not supported"},
		{"decorator", "@cache\n" + fn + "    return allow()\n", 1, 1, "decorators are not supported"},
		{"nested def", body("def inner():", "    return 1", "return allow()"), 2, 5, "nested function definitions are not supported"},
		{"for else", body("for x in []:", "    pass", "else:", "    pass"), 4, 5, "'for ... else' is not supported"},
		{"async for", body("async for x in y:", "    pass"), 2, 5, "'async for' / 'async with' are not supported"},
		{"match is just a name", body("match x:", "    pass"), 2, 11, "unexpected"},
		{"module level if", "if True:\n    X = 1\n" + fn + "    return allow()\n", 1, 1, "only function definitions and simple assignments"},
		{"module level for", "for i in range(3):\n    pass\n" + fn + "    return allow()\n", 1, 1, "only function definitions and simple assignments"},
		{"module level call", "print('x')\n" + fn + "    return allow()\n", 1, 1, "only function definitions and simple assignments"},
		{"module level tuple assignment", "A, B = 1, 2\n" + fn + "    return allow()\n", 1, 1, "only simple assignments"},
		{"module level return", "return 1\n", 1, 1, "'return' outside function"},
		{"module level helper call", "def f():\n    return 1\nX = f()\n" + fn + "    return allow()\n", 3, 5, "functions cannot be called at module level"},
		{"module use before assignment", "A = B\nB = 1\n" + fn + "    return allow()\n", 1, 5, "used before it is assigned"},
		// assignment forms
		{"attribute assignment", body("x = {}", "x.attr = 1"), 3, 7, "attribute access '.attr' is not supported"},
		{"slice assignment", body("x = [1]", "x[0:1] = [2]"), 3, 6, "slice assignment is not supported"},
		{"chained assignment", body("a = b = 1"), 2, 11, "chained assignment"},
		{"annotated assignment", body("x: int = 1"), 2, 6, "annotated assignments are not supported"},
		{"walrus", body("if (n := 1):", "    pass"), 2, 11, "assignment expressions"},
		{"starred target", body("a, *b = [1, 2]"), 2, 8, "star-expressions"},
		{"assign to literal", body("1 = x"), 2, 5, "cannot assign to a literal"},
		{"assign to call", body("f() = 1"), 2, 5, "cannot assign"},
		{"augmented bitwise", body("x = 1", "x |= 2"), 3, 7, "operator '|=' is not supported"},
		{"default parameter", "def f(x=1):\n    return x\n" + fn + "    return allow()\n", 1, 8, "default parameter values are not supported"},
		{"star parameter", "def f(*args):\n    return 1\n" + fn + "    return allow()\n", 1, 7, "star-args"},
		{"kwargs parameter", "def f(**kw):\n    return 1\n" + fn + "    return allow()\n", 1, 7, "star-args"},
		// expressions
		{"dunder attribute", body("return inputs.__class__"), 2, 19, "names starting with '_' are reserved"},
		{"dunder on tuple", body("return ().__class__.__bases__"), 2, 15, "names starting with '_' are reserved"},
		{"dunder method call", body("return ''.__len__()"), 2, 15, "names starting with '_' are reserved"},
		{"dunder name", body("return __builtins__"), 2, 12, "names starting with '_' are reserved"},
		{"private name", body("_x = 1"), 2, 5, "names starting with '_' are reserved"},
		{"dunder import", body("return __import__('os')"), 2, 12, "names starting with '_' are reserved"},
		{"dunder keyword argument", body("return block('x', __class__=1)"), 2, 23, "names starting with '_' are reserved"},
		{"attribute read", body("return inputs.texts"), 2, 19, "attribute access '.texts' is not supported"},
		{"getattr", body("return getattr(inputs, 'get')"), 2, 12, "unknown function 'getattr'"},
		{"eval", body("return eval('1')"), 2, 12, "unknown function 'eval'"},
		{"exec", body("exec('x = 1')"), 2, 5, "unknown function 'exec'"},
		{"open", body("return open('/etc/passwd')"), 2, 12, "unknown function 'open'"},
		{"compile", body("return compile('1', 'f', 'eval')"), 2, 12, "unknown function 'compile'"},
		{"isinstance", body("return isinstance(1, int)"), 2, 12, "unknown function 'isinstance'"},
		{"type", body("return type(1)"), 2, 12, "unknown function 'type'"},
		{"print", body("print('x')"), 2, 5, "unknown function 'print'"},
		{"globals", body("return globals()"), 2, 12, "unknown function 'globals'"},
		{"vars", body("return vars()"), 2, 12, "unknown function 'vars'"},
		{"set", body("return set([1])"), 2, 12, "sets are not supported"},
		{"set literal", body("return {1, 2}"), 2, 12, "set literals"},
		{"set comprehension", body("return {x for x in [1]}"), 2, 12, "set literals and set comprehensions"},
		{"unknown name", body("return undefined_name"), 2, 12, "unknown name 'undefined_name'"},
		{"module name", body("return re.search('a', 'b')"), 2, 12, "unknown name 're'"},
		{"function as value", body("f = len", "return allow()"), 2, 9, "function 'len' can only be called"},
		{"helper as value", "def h():\n    return 1\n" + fn + "    return block(h)\n", 4, 18, "function 'h' can only be called"},
		{"calling a value", body("x = 'a'", "return x()"), 3, 12, "'x' is a variable in this program, not a function"},
		{"calling a shadowed builtin", body("max = 3", "return max(1, 2)"), 3, 12, "'max' is a variable in this program, not a function"},
		{"calling a call", body("return len('a')()"), 2, 20, "only named functions and whitelisted methods can be called"},
		{"calling a subscript", body("return inputs['x']()"), 2, 23, "only named functions and whitelisted methods can be called"},
		{"unknown method", body("return 'a'.encode()"), 2, 16, "unknown method '.encode()'"},
		{"format method", body("return '{}'.format(1)"), 2, 17, "'.format()' is not supported"},
		{"dict pop", body("return {}.pop('a')"), 2, 15, "unknown method '.pop()'"},
		{"dict update", body("d = {}", "d.update({})"), 3, 7, "unknown method '.update()'"},
		{"percent format", body("return 'a %s' % 1"), 2, 12, "'%' string formatting is not supported"},
		{"star args", body("return block(*['x'])"), 2, 18, "star-args"},
		{"kwargs", body("return block(**{'reason': 'x'})"), 2, 18, "star-args"},
		{"list unpack", body("return [*[1], 2]"), 2, 13, "star-expressions"},
		{"dict unpack", body("return {**{}}"), 2, 13, "dict unpacking"},
		{"bitwise or", body("return 1 | 2"), 2, 14, "operator '|' is not supported"},
		{"bitwise and", body("return 1 & 2"), 2, 14, "operator '&' is not supported"},
		{"shift", body("return 1 << 2"), 2, 14, "operator '<<' is not supported"},
		{"invert", body("return ~1"), 2, 12, "operator '~' is not supported"},
		{"matmul", body("return 1 @ 2"), 2, 14, "operator '@' is not supported"},
		{"ellipsis", body("return ..."), 2, 12, "'...' is not supported"},
		{"is with non-singleton", body("return 1 is 1"), 2, 17, "'is' is only supported for comparing with None, True or False"},
		{"tuple subscript", body("return inputs[1, 2]"), 2, 20, "tuple subscripts are not supported"},
		{"generator expression value", body("g = (x for x in [1])", "return allow()"), 2, 12, "generator expressions are only supported as the sole argument"},
		{"generator in len", body("return len(x for x in [1])"), 2, 16, "a generator expression is not supported here"},
		{"generator with other args", body("return sum(x for x in [1], 0)"), 2, 30, "a generator expression must be the only argument"},
		{"enumerate as a value", body("e = enumerate([1])", "return allow()"), 2, 9, "enumerate() is only supported directly"},
		{"bytes literal", body("return b'x'"), 2, 12, "bytes literals are not supported"},
		{"complex literal", body("return 1j"), 2, 12, "complex numbers are not supported"},
		{"big int literal", body("return 9223372036854775808"), 2, 12, "does not fit in 64 bits"},
		{"octal-looking literal", body("return 012"), 2, 12, "leading zeros"},
		{"non-ASCII identifier", body("变量 = 1"), 2, 5, "non-ASCII identifiers are not supported"},
		{"f-string format spec", body("x = 1.5", "return f'{x:.2f}'"), 3, 12, "format specifications are not supported"},
		{"f-string debug", body("x = 1", "return f'{x=}'"), 3, 12, "'=' debug specifier is not supported"},
		{"f-string ascii conversion", body("x = 1", "return f'{x!a}'"), 3, 12, "'!a' is not supported"},
		{"f-string empty", body("return f'{}'"), 2, 12, "empty expression"},
		{"f-string unknown name", body("return f'a{nope}'"), 2, 16, "unknown name 'nope'"},
		{"f-string single brace", body("return f'a}'"), 2, 12, "single '}'"},
		{"surrogate escape", body(`return "\ud800"`), 2, 12, "surrogate"},
		{"named unicode escape", body(`return "\N{BULLET}"`), 2, 12, `\N{...} escapes are not supported`},
		// calls
		{"missing argument", body("return block()"), 2, 12, "block() is missing required argument 'reason'"},
		{"too many arguments", body("return allow(1)"), 2, 18, "allow() takes at most 0 positional"},
		{"unknown keyword", body("return block('x', info={})"), 2, 23, "unexpected keyword argument 'info'"},
		{"duplicate argument", body("return block('x', reason='y')"), 2, 23, "multiple values for argument 'reason'"},
		{"repeated keyword", body("return flag(reason='x', reason='y')"), 2, 29, "keyword argument 'reason' repeated"},
		{"positional after keyword", body("return block(reason='x', 1)"), 2, 30, "positional argument follows keyword argument"},
		{"keyword to positional-only", body("return len(obj='x')"), 2, 16, "unexpected keyword argument 'obj'"},
		{"sorted key", body("return sorted([1], key=len)"), 2, 24, "unexpected keyword argument 'key'"},
		{"int base", body("return int('ff', 16)"), 2, 22, "int() takes at most 1 positional"},
		{"helper arity", "def h(a, b):\n    return a\n" + fn + "    return block(h(1))\n", 4, 18, "function 'h' is missing required argument 'b'"},
		{"helper unknown keyword", "def h(a):\n    return a\n" + fn + "    return block(h(z=1))\n", 4, 20, "unexpected keyword argument 'z'"},
		{"modify images", body("return modify(texts=[], images=['x'])"), 2, 29, "modify(images=...) is not supported: stllm custom code can only modify texts"},
		{"modify tool_calls", body("return modify(tool_calls=[])"), 2, 19, "modify(tool_calls=...) is not supported"},
		// regex literals
		{"regex backreference", body(`return regex_match("x", r"(a)\1")`), 2, 29, "not supported by RE2: backreferences"},
		{"regex named backreference", body(`return regex_match("x", r"(?P<n>a)(?P=n)")`), 2, 29, "backreferences"},
		{"regex lookahead", body(`return regex_match("x", r"a(?=b)")`), 2, 29, "not supported by RE2: lookahead assertions"},
		{"regex negative lookahead", body(`return regex_match("x", r"^(?!secret)")`), 2, 29, "lookahead assertions"},
		{"regex lookbehind", body(`return regex_match("x", r"(?<=a)b")`), 2, 29, "not supported by RE2: lookbehind assertions"},
		{"regex atomic group", body(`return regex_match("x", r"(?>a)")`), 2, 29, "atomic groups"},
		{"regex possessive", body(`return regex_match("x", r"a++")`), 2, 29, "possessive quantifiers"},
		{"regex conditional", body(`return regex_match("x", r"(a)(?(1)b)")`), 2, 29, "conditional groups"},
		{"regex verbose", body(`return regex_match("x", r"(?x) a")`), 2, 29, "VERBOSE"},
		{"regex ascii flag", body(`return regex_match("x", r"(?a)\w")`), 2, 29, "ASCII flag"},
		{"regex invalid", body(`return regex_match("x", "(")`), 2, 29, "invalid regular expression"},
		{"regex bad escape", body(`return regex_match("x", r"\q")`), 2, 29, `bad escape \q`},
		{"regex big repeat", body(`return regex_match("x", r"a{1001}")`), 2, 29, "repetition count 1001 exceeds 1000"},
		{"regex nested repeat", body(`return regex_match("x", r"(?:a{1000}){1000}")`), 2, 29, "exceeds RE2 limits"},
		{"regex too large", body(`return regex_match("x", r"\w{1000}\w{1000}\w{1000}\w{1000}\w{1000}\w{1000}")`), 2, 29, "too large"},
		{"regex too long", body(`return regex_match("x", "` + strings.Repeat("a", 1025) + `")`), 2, 29, "1025 bytes long, limit is 1024"},
		{"regex through constant", "PAT = r'(?<=a)b'\n" + fn + "    return regex_match('x', PAT)\n", 3, 29, "lookbehind"},
		{"regex through local", body(`pattern = r"(\d)\1"`, `return regex_find_all("x", pattern)`), 3, 32, "backreferences"},
		{"regex bad flags", body(`return regex_match("x", "a", 64)`), 2, 34, "regex flags value 64 is not supported"},
		{"regex empty match in replace", body(`return regex_replace("x", r"\s*", "")`), 2, 31, "can match the empty string"},
		{"regex empty match in find_all", body(`return regex_find_all("x", r"a?")`), 2, 32, "can match the empty string"},
		{"regex dollar followed", body(`return regex_match("x", r"a$\n")`), 2, 29, "'$' followed by more pattern"},
		{"regex bad replacement", body(`return regex_replace("x", r"(a)", r"\2")`), 2, 39, "invalid replacement: invalid group reference 2"},
		{"regex bad replacement escape", body(`return regex_replace("x", r"a", r"\q")`), 2, 37, `invalid replacement: bad escape \q`},
		// structure
		{"no entry point", "X = 1\n", 1, 1, "must define 'apply_guardrail(inputs, request_data, input_type)'"},
		{"empty source", "", 1, 1, "must define 'apply_guardrail"},
		{"wrong arity", "def apply_guardrail(inputs):\n    return allow()\n", 1, 1, "exactly 3 parameters"},
		{"duplicate function", fn + "    return allow()\n" + fn + "    return allow()\n", 3, 1, "defined more than once"},
		{"function named like a builtin", "def lower(x):\n    return x\n" + fn + "    return allow()\n", 1, 1, "conflicts with a built-in function"},
		{"function and variable", "def f():\n    return 1\nf = 2\n" + fn + "    return allow()\n", 3, 1, "both a function and a variable"},
		{"duplicate parameter", "def f(a, a):\n    return 1\n" + fn + "    return allow()\n", 1, 10, "duplicate parameter 'a'"},
		{"direct recursion", "def f(n):\n    return f(n - 1)\n" + fn + "    return f(3)\n", 2, 12, "recursion is not supported: f -> f"},
		{"indirect recursion", "def f(n):\n    return g(n)\ndef g(n):\n    return h(n)\ndef h(n):\n    return f(n)\n" + fn + "    return f(3)\n", 6, 12, "recursion is not supported: f -> g -> h -> f"},
		{"entry recursion", fn + "    return apply_guardrail(inputs, request_data, input_type)\n", 2, 12, "recursion is not supported: apply_guardrail -> apply_guardrail"},
		{"break outside loop", body("break"), 2, 5, "'break' outside loop"},
		{"continue outside loop", body("if True:", "    continue"), 3, 9, "'continue' outside loop"},
		{"missing colon", "def apply_guardrail(inputs, request_data, input_type)\n    return allow()\n", 1, 54, "expected ':'"},
		{"missing block", fn + "return allow()\n", 2, 1, "expected an indented block"},
		{"unexpected indent", fn + "    x = 1\n        y = 2\n", 3, 9, "unexpected indent"},
		{"mixed tabs and spaces", fn + "    if True:\n\tx = 1\n", 3, 2, "inconsistent use of tabs and spaces"},
		{"bad dedent", fn + "    if True:\n        x = 1\n      y = 2\n", 4, 7, "unindent does not match"},
		{"unclosed paren", body("x = (1 +", "return x"), 2, 9, "'(' was never closed"},
		{"unmatched paren", body("x = 1)"), 2, 10, "unmatched ')'"},
		{"unterminated string", body("x = 'abc"), 2, 9, "unterminated string literal"},
		{"unterminated triple string", body("x = '''abc"), 2, 9, "unterminated string literal"},
		{"stray character", body("x = 1 $ 2"), 2, 11, "invalid character"},
		{"stray backslash", body("x = 1 \\ 2"), 2, 11, "unexpected character after line continuation"},
		{"incomplete expression", body("x = 1 +"), 2, 12, "unexpected end of line"},
		{"two expressions", body("x = 1 2"), 2, 11, "unexpected number"},
		{"else without if", body("else:", "    pass"), 2, 5, "'else' without a matching 'if'"},
		{"keyword as name", body("class = 1"), 2, 5, "'class' definitions are not supported"},
		{"control character", body("x = 1\x00"), 2, 10, "invalid control character"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Compile(tc.src, Limits{})
			var ce *CompileError
			if !errors.As(err, &ce) {
				t.Fatalf("got %v, want a CompileError\n%s", err, tc.src)
			}
			if !strings.Contains(ce.Msg, tc.msg) {
				t.Errorf("message %q does not contain %q", ce.Msg, tc.msg)
			}
			if ce.Line != tc.line || ce.Col != tc.col {
				t.Errorf("position %d:%d, want %d:%d (%s)", ce.Line, ce.Col, tc.line, tc.col, ce.Msg)
			}
			if !strings.HasPrefix(ce.Error(), "line ") {
				t.Errorf("Error() = %q", ce.Error())
			}
		})
	}
}

func TestCompileLimits(t *testing.T) {
	// Source size.
	_, err := Compile(fn+"    return allow()\n"+strings.Repeat("# pad\n", 20000), Limits{})
	var ce *CompileError
	if !errors.As(err, &ce) || !strings.Contains(ce.Msg, "limit is 65536") {
		t.Errorf("large source: %v", err)
	}
	if _, err := Compile("def apply_guardrail(a, b, c):\n    return '\xff'\n", Limits{}); err == nil || !strings.Contains(err.Error(), "UTF-8") {
		t.Errorf("invalid UTF-8: %v", err)
	}
	// Nesting depth: expressions, blocks, subscripts, unary operators, f-strings.
	deep := map[string]string{
		"parens":     body("return " + strings.Repeat("(", 200) + "1" + strings.Repeat(")", 200)),
		"lists":      body("return " + strings.Repeat("[", 200) + strings.Repeat("]", 200)),
		"subscripts": body("x = []", "return x"+strings.Repeat("[0]", 200)),
		"methods":    body("return 'a'" + strings.Repeat(".lower()", 200)),
		"unary":      body("return " + strings.Repeat("-", 200) + "1"),
		"not":        body("return " + strings.Repeat("not ", 200) + "1"),
		"ternary":    body("return " + strings.Repeat("1 if 0 else ", 200) + "2"),
		"power":      body("return " + strings.Repeat("2 ** ", 200) + "1"),
		"calls":      body("return " + strings.Repeat("len(", 200) + "'a'" + strings.Repeat(")", 200)),
	}
	var blocks strings.Builder
	blocks.WriteString(fn)
	for i := 1; i <= 100; i++ {
		blocks.WriteString(strings.Repeat("    ", i) + "if True:\n")
	}
	blocks.WriteString(strings.Repeat("    ", 101) + "return allow()\n")
	deep["blocks"] = blocks.String()
	for name, src := range deep {
		_, err := Compile(src, Limits{})
		if !errors.As(err, &ce) || !strings.Contains(ce.Msg, "nested too deeply") {
			t.Errorf("%s: got %v, want a nesting error", name, err)
		}
	}
	// Long flat chains are not nesting.
	flat := []string{
		body("return " + strings.Repeat("1 + ", 500) + "1"),
		body("return " + strings.Repeat("'a' in 'b' or ", 500) + "False"),
		body("return " + strings.Repeat("1 < ", 500) + "2"),
		body("x = 0\n" + strings.Repeat("if x == 1:\n    pass\nelif x == 2:\n    pass\n", 200) + "return allow()"),
	}
	for i, src := range flat {
		if _, err := Compile(src, Limits{}); err != nil {
			t.Errorf("flat chain %d: %v", i, err)
		}
	}
	// A custom depth limit applies; the hard cap is 512.
	if _, err := Compile(body("return ((((1))))"), Limits{MaxDepth: 3}); err == nil {
		t.Error("MaxDepth 3 not enforced")
	}
	if got := (Limits{MaxDepth: 1 << 20}).normalised().MaxDepth; got != maxDepthCap {
		t.Errorf("MaxDepth cap: %d", got)
	}
}
