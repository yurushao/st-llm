package guardrail

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"stllm/internal/config"
)

var bg = context.Background()

func boolp(b bool) *bool { return &b }

func mustEngine(t testing.TB, cfgs ...config.Guardrail) *Engine {
	t.Helper()
	e, err := New(cfgs, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return e
}

func piiCfg(action string, ents ...string) config.Guardrail {
	return config.Guardrail{Name: "pii", Type: "pii", Stage: "both", Action: action, Entities: ents}
}

// found runs a single pii guardrail in log mode and returns "category=original text" per match.
func found(t testing.TB, text string, ents ...string) []string {
	t.Helper()
	g := mustEngine(t, piiCfg("log", ents...)).guards[0]
	var out []string
	for _, m := range g.detect(text, nil, 1<<30) {
		out = append(out, g.category(m)+"="+text[m.start:m.end])
	}
	return out
}

func maskWith(t testing.TB, text string, ents ...string) string {
	t.Helper()
	out, v := mustEngine(t, piiCfg("mask", ents...)).Select(nil).CheckInput(bg, text)
	if v.Blocked {
		t.Fatalf("mask guardrail blocked")
	}
	return out
}

type piiCase struct {
	text string
	want []string // nil = no match
}

func runPIICases(t *testing.T, ent string, cases []piiCase) {
	t.Helper()
	for _, c := range cases {
		got := found(t, c.text, ent)
		var want []string
		for _, w := range c.want {
			want = append(want, ent+"="+w)
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s in %q:\n   got %q\n  want %q", ent, c.text, got, want)
		}
	}
}

// makeID builds a valid 18-char resident ID from 17 digits.
func makeID(first17 string) string {
	sum := 0
	for i := 0; i < 17; i++ {
		sum += int(first17[i]-'0') * idWeights[i]
	}
	return first17 + string(idCheckChars[sum%11])
}

// makeCard appends the Luhn check digit to the given digits.
func makeCard(body string) string {
	sum := 0
	dbl := true
	for i := len(body) - 1; i >= 0; i-- {
		v := int(body[i] - '0')
		if dbl {
			if v *= 2; v > 9 {
				v -= 9
			}
		}
		sum += v
		dbl = !dbl
	}
	return body + string(rune('0'+(10-sum%10)%10))
}

// makeCredit appends the GB 32100 check character to 17 chars.
func makeCredit(first17 string) string {
	sum := 0
	for i := 0; i < 17; i++ {
		sum += strings.IndexByte(creditAlphabet, first17[i]) * creditWeights[i]
	}
	return first17 + string(creditAlphabet[(31-sum%31)%31])
}

func group4(digits, sep string) string {
	var parts []string
	for len(digits) > 4 {
		parts, digits = append(parts, digits[:4]), digits[4:]
	}
	return strings.Join(append(parts, digits), sep)
}

// bumpLast changes the last digit so that a checksum no longer holds.
func bumpLast(s string) string {
	b := []byte(s)
	b[len(b)-1] = '0' + (b[len(b)-1]-'0'+1)%10
	return string(b)
}

func cfgList(c ...config.Guardrail) []config.Guardrail { return c }
