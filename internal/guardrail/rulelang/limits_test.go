package rulelang

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Programs that try to run forever or to allocate without bound end with the matching limit error,
// quickly, under the default limits.
func TestRunLimits(t *testing.T) {
	big := strings.Repeat("lorem ipsum dolor sit amet ", 30000) // ~800 KiB
	chain := func(n int) string {
		var b strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&b, "def f%d(x):\n    return f%d(x) + 1\n", i, i+1)
		}
		fmt.Fprintf(&b, "def f%d(x):\n    return x\n", n)
		return b.String() + fn + "    return block(str(f0(0)))\n"
	}
	tests := []struct {
		name, src string
		want      error
	}{
		{"range loop", body("for i in range(10 ** 9):", "    pass"), ErrStepLimit},
		{"nested loops", body("n = 0", "for i in range(10 ** 6):", "    for j in range(10 ** 6):", "        for k in range(10 ** 6):", "            n += 1"), ErrStepLimit},
		{"comprehension", body("return [i for i in range(10 ** 9)]"), ErrStepLimit},
		{"generator", body("return sum(i for i in range(10 ** 12))"), ErrStepLimit},
		{"sum of range", body("return sum(range(10 ** 12))"), ErrStepLimit},
		{"any over range", body("return any(i < 0 for i in range(10 ** 12))"), ErrStepLimit},
		{"list grows while iterated", body("l = [1]", "for x in l:", "    l.append(x)"), ErrStepLimit},
		{"enumerate range", body("for i, x in enumerate(range(10 ** 12)):", "    pass"), ErrStepLimit},
		{"enumerate range unpacked late", body("for pair in enumerate(range(10 ** 12)):", "    pass"), ErrMemoryLimit},
		{"dict items", body("d = {i: i for i in range(1000)}", "for i in range(10 ** 9):", "    for k, v in d.items():", "        pass"), ErrStepLimit},
		{"string doubling", body("s = 'ab'", "for i in range(64):", "    s = s + s"), ErrMemoryLimit},
		{"string augmented doubling", body("s = 'ab'", "for i in range(64):", "    s += s"), ErrMemoryLimit},
		{"string repeat", body("return 'a' * 10 ** 9"), ErrMemoryLimit},
		{"string repeat huge", body("return 'ab' * 9223372036854775807"), ErrMemoryLimit},
		{"list repeat", body("return [0] * 10 ** 9"), ErrMemoryLimit},
		{"tuple repeat", body("return (0, 1) * 10 ** 12"), ErrMemoryLimit},
		{"list doubling", body("l = [0]", "for i in range(64):", "    l += l"), ErrMemoryLimit},
		{"list extend doubling", body("l = [0]", "for i in range(64):", "    l.extend(l)"), ErrMemoryLimit},
		{"list repeat in place", body("l = [0]", "for i in range(64):", "    l *= 1000"), ErrMemoryLimit},
		{"list of range", body("return list(range(10 ** 9))"), ErrMemoryLimit},
		{"sorted range", body("return sorted(range(10 ** 9))"), ErrMemoryLimit},
		{"tuple of range", body("return tuple(range(10 ** 15))"), ErrMemoryLimit},
		{"join blowup", body("l = ['x' * 1000] * 1000", "for i in range(100):", "    s = ','.join(l)"), ErrMemoryLimit},
		{"replace blowup", body("s = 'a' * 100000", "return s.replace('a', 'b' * 100000)"), ErrMemoryLimit},
		{"replace empty blowup", body("s = 'a' * 100000", "return s.replace('', 'xyz' * 100)"), ErrMemoryLimit},
		{"regex replace blowup", body("s = 'a' * 100000", "return regex_replace(s, 'a', 'b' * 1000)"), ErrMemoryLimit},
		{"regex replace group blowup", body("s = 'a' * 50000", "return regex_replace(s, '(a+)', r'\\1' * 100)"), ErrMemoryLimit},
		{"regex find_all blowup", body("s = 'a' * 1000000", "l = []", "for i in range(100):", "    l.append(regex_find_all(s, 'a'))"), ErrMemoryLimit},
		{"split blowup", body("s = 'a,' * 500000", "for i in range(100):", "    l = s.split(',')"), ErrMemoryLimit},
		{"str of big list", body("l = ['x' * 100] * 10000", "for i in range(100):", "    s = str(l)"), ErrMemoryLimit},
		{"f-string blowup", body("s = 'x' * 1000", "for i in range(64):", "    s = f'{s}{s}'"), ErrMemoryLimit},
		{"json blowup", body("l = ['x' * 100] * 10000", "for i in range(100):", "    s = json_stringify(l)"), ErrMemoryLimit},
		{"upper in a loop", body("for t in inputs['texts']:", "    for i in range(1000):", "        x = t.upper()"), ErrMemoryLimit},
		{"dict growth", body("d = {}", "for i in range(10 ** 9):", "    d[i] = i"), ErrStepLimit},
		{"nested value growth", body("l = []", "for i in range(10 ** 9):", "    l = [l, l]"), ErrStepLimit},
		{"scan in a loop", body("t = inputs['texts'][0]", "for i in range(10 ** 9):", "    x = 'zzz' in t"), ErrStepLimit},
		{"regex in a loop", body("t = inputs['texts'][0]", "for i in range(10 ** 9):", "    x = regex_match(t, 'zzz$')"), ErrStepLimit},
		{"dynamic regex compile loop", body("for i in range(10 ** 9):", "    x = regex_match('a', '(a|b)' * 100 + str(i))"), ErrStepLimit},
		{"len in a loop", body("t = inputs['texts'][0]", "for i in range(10 ** 9):", "    x = len(t)"), ErrStepLimit},
		{"big string compare loop", body("t = inputs['texts'][0]", "u = t + ''", "v = t[:-1] + 'x'", "for i in range(10 ** 9):", "    x = v == t", "    y = v < t"), ErrStepLimit},
		{"big key lookups", body("t = inputs['texts'][0]", "d = {t: 1}", "for i in range(10 ** 9):", "    x = d.get(t)"), ErrStepLimit},
		{"quadratic indexing", body("t = inputs['texts'][0]", "n = 0", "for i in range(len(t)):", "    if t[i] == 'x':", "        n += 1"), ErrStepLimit},
		{"long needle search", body("t = inputs['texts'][0]", "n = t[1:400000]", "for i in range(10 ** 9):", "    x = n in t"), ErrMemoryLimit},
		{"sort huge", body("l = list(range(100000, 0, -1))", "for i in range(100):", "    s = sorted(l)"), ErrStepLimit},
		{"deep value repr", body("l = []", "for i in range(100):", "    l = [l]", "return str(l)"), errDepth},
		{"deep value equality", body("a = []", "b = []", "for i in range(100):", "    a = [a]", "    b = [b]", "return a == b"), errDepth},
		{"cyclic list repr", body("l = []", "l.append(l)", "return str(l)"), errDepth},
		{"cyclic list equality", body("a = []", "a.append(a)", "b = []", "b.append(b)", "return a == b"), errDepth},
		{"deep json", body("return json_parse('[' * 100 + ']' * 100)"), errJSONDepth},
		{"deep call chain", chain(100), nil},
	}
	in := &Input{Texts: []string{big}, InputType: "request"}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := mustCompile(t, tc.src)
			start := time.Now()
			res, err := p.Run(context.Background(), in)
			elapsed := time.Since(start)
			if elapsed > 500*time.Millisecond {
				t.Errorf("took %v", elapsed)
			}
			var re *RuntimeError
			switch {
			case tc.want == nil:
				if !errors.As(err, &re) || !strings.Contains(re.Msg, "nested too deeply") {
					t.Errorf("got %v, want a call depth error", err)
				}
			case errors.As(tc.want, &re):
				var got *RuntimeError
				if !errors.As(err, &got) || got.Msg != re.Msg || got.Line == 0 {
					t.Errorf("got %v, want %v with a line", err, tc.want)
				}
			case !errors.Is(err, tc.want):
				t.Errorf("got %v (%d steps), want %v", err, res.Steps, tc.want)
			}
			if res.Steps <= 0 {
				t.Errorf("Steps = %d", res.Steps)
			}
		})
	}
}

func TestTimeout(t *testing.T) {
	// With a step budget that cannot be reached, the wall clock ends the run.
	lim := Limits{MaxSteps: 1 << 40, Timeout: 30 * time.Millisecond, MaxAlloc: 1 << 30}
	srcs := []string{
		body("n = 0", "for i in range(10 ** 12):", "    n += 1"),
		body("t = inputs['texts'][0]", "for i in range(10 ** 12):", "    x = regex_match(t, r'(\\w+\\s?)+zzz$')"),
		body("t = inputs['texts'][0]", "for i in range(10 ** 12):", "    x = detect_code_languages(t)"),
	}
	in := &Input{Texts: []string{strings.Repeat("lorem ipsum ", 2000)}}
	for _, src := range srcs {
		p, err := Compile(src, lim)
		if err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		_, err = p.Run(context.Background(), in)
		if !errors.Is(err, ErrTimeout) {
			t.Errorf("got %v, want ErrTimeout\n%s", err, src)
		}
		if d := time.Since(start); d > time.Second {
			t.Errorf("took %v\n%s", d, src)
		}
	}
}

func TestInputLimits(t *testing.T) {
	p := mustCompile(t, body("return allow()"))
	if _, err := p.Run(context.Background(), &Input{Texts: []string{strings.Repeat("x", 1<<20+1)}}); !errors.Is(err, ErrInputTooLarge) {
		t.Errorf("large text: %v", err)
	}
	if _, err := p.Run(context.Background(), &Input{Texts: []string{strings.Repeat("x", 1<<20)}}); err != nil {
		t.Errorf("text at the limit: %v", err)
	}
	half := strings.Repeat("x", 1<<19)
	if _, err := p.Run(context.Background(), &Input{Texts: []string{half}, Messages: []Message{{Content: half}}, Model: "m"}); !errors.Is(err, ErrInputTooLarge) {
		t.Errorf("texts + messages: %v", err)
	}
	// Metadata is charged to MaxAlloc.
	md := map[string]any{}
	for i := 0; i < 1000; i++ {
		md[fmt.Sprint("k", i)] = strings.Repeat("v", 10000)
	}
	if _, err := p.Run(context.Background(), &Input{Metadata: md}); !errors.Is(err, ErrMemoryLimit) {
		t.Errorf("large metadata: %v", err)
	}
	var deep any = "x"
	for i := 0; i < 100; i++ {
		deep = []any{deep}
	}
	var re *RuntimeError
	if _, err := p.Run(context.Background(), &Input{Metadata: map[string]any{"d": deep}}); !errors.As(err, &re) || !strings.Contains(re.Msg, "nested too deeply") {
		t.Errorf("deep metadata: %v", err)
	}
	// Custom limits.
	small, err := Compile(body("return allow()"), Limits{MaxInputBytes: 10, MaxSteps: 5})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := small.Run(context.Background(), &Input{Texts: []string{"12345678901"}}); !errors.Is(err, ErrInputTooLarge) {
		t.Errorf("MaxInputBytes: %v", err)
	}
	tiny, err := Compile(body("x = 1", "y = 2", "z = 3", "return allow()"), Limits{MaxSteps: 5})
	if err != nil {
		t.Fatal(err)
	}
	if res, err := tiny.Run(context.Background(), &Input{}); !errors.Is(err, ErrStepLimit) || res.Steps < 5 {
		t.Errorf("MaxSteps: %+v, %v", res, err)
	}
}

func TestDefaultLimits(t *testing.T) {
	d := DefaultLimits()
	if (Limits{}).normalised() != d || (Limits{MaxSteps: -1, Timeout: -1}).normalised() != d {
		t.Error("zero or negative limits do not normalise to the defaults")
	}
	if d.MaxSteps != 200_000 || d.Timeout != 100*time.Millisecond || d.MaxAlloc != 4<<20 || d.MaxSourceSize != 64<<10 ||
		d.MaxInputBytes != 1<<20 || d.MaxRegexSize != 1024 || d.MaxDepth != 64 {
		t.Errorf("defaults changed: %+v", d)
	}
}

// No test, however hostile its program, may have needed the panic handler.
func TestNoRecoveredPanics(t *testing.T) {
	if n := recoveredPanics.Load(); n != 0 {
		t.Errorf("%d panics were recovered at the Compile/Run boundary", n)
	}
}

// The panic handler itself: a panic inside the evaluator becomes an error.
func TestPanicBoundary(t *testing.T) {
	before := recoveredPanics.Load()
	defer recoveredPanics.Store(before)
	p := mustCompile(t, body("return allow()"))
	broken := *p
	broken.entry = &funcDef{nslots: 1} // too few slots for the three arguments
	_, err := broken.Run(context.Background(), &Input{})
	var re *RuntimeError
	if !errors.As(err, &re) || !strings.Contains(re.Msg, "internal error") {
		t.Errorf("got %v", err)
	}
	if recoveredPanics.Load() != before+1 {
		t.Error("panic not counted")
	}
}
