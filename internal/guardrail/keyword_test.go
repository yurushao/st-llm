package guardrail

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"stllm/internal/config"
)

func kwCfg(action string, words ...string) config.Guardrail {
	return config.Guardrail{Name: "kw", Type: "keyword", Stage: "both", Action: action, Keywords: words}
}

// kwFound returns the normalised keywords matched in text with their original spans.
func kwFound(t testing.TB, e *Engine, text string) []string {
	t.Helper()
	g := e.guards[0]
	var out []string
	for _, m := range g.detect(text, nil, 1<<30) {
		out = append(out, g.kw.words[m.id]+"@"+text[m.start:m.end])
	}
	return out
}

func TestNormalizeKeyword(t *testing.T) {
	cases := map[string]string{
		"敏感词":                   "敏感词",
		"  敏感词\t":               "敏感词",
		"敏 感*词":                 "敏感词",
		"敏-_.|感词":               "敏感词",
		"ＡＢＣ　ｄ":                 "abc d",
		"BadWord":               "badword",
		"bad word":              "bad word",
		"敏\u200b感\u200d\ufeff词": "敏感词",
		"so\u00adft":            "soft",
		"ÀÉ Привет ΣΑΣ":         "àé привет σασ",
		"敏感-a":                  "敏感-a",
		"a-敏感":                  "a-敏感",
		"敏感--":                  "敏感",
		"c++":                   "c++",
		"敏感　＊词":                 "敏感词",
		"":                      "",
		"\u200b":                "",
		"敏" + strings.Repeat(" ", maxSkip) + "感":   "敏感",
		"敏" + strings.Repeat(" ", maxSkip+1) + "感": "敏" + strings.Repeat(" ", maxSkip+1) + "感",
	}
	for in, want := range cases {
		if got := string(normalizeKeyword(in)); got != want {
			t.Errorf("normalizeKeyword(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestKeywordMatching(t *testing.T) {
	e := mustEngine(t, kwCfg("block", "敏感词", "BadWord", "机密 文件", "top secret", "ＶＰＮ", "c++", "敏感-a"))
	cases := []struct {
		text string
		want []string
	}{
		{"这是敏感词。", []string{"敏感词@敏感词"}},
		{"这是敏 感*词。", []string{"敏感词@敏 感*词"}},
		{"敏-感_词|敏.感　词", []string{"敏感词@敏-感_词", "敏感词@敏.感　词"}},
		{"敏\u200b感\u200c\u200d词\ufeff", []string{"敏感词@敏\u200b感\u200c\u200d词"}},
		{"敏＊感－词", []string{"敏感词@敏＊感－词"}},
		{"say BADWORD now", []string{"badword@BADWORD"}},
		{"ｂａｄＷＯＲＤ", []string{"badword@ｂａｄＷＯＲＤ"}},
		{"机密文件外泄", []string{"机密文件@机密文件"}},
		{"机密 - 文件", []string{"机密文件@机密 - 文件"}},
		{"This is Top Secret!", []string{"top secret@Top Secret"}},
		{"use a vpn / VPN / ｖｐｎ", []string{"vpn@vpn", "vpn@VPN", "vpn@ｖｐｎ"}},
		{"I write C++ daily", []string{"c++@C++"}},
		{"敏感-A级", []string{"敏感-a@敏感-A"}},
		// negatives
		{"敏感", nil},
		{"b a d w o r d", nil}, // separators are only skipped between Han characters
		{"bad-word", nil},
		{"topsecret", nil}, // the keyword contains a real space
		{"敏" + strings.Repeat(" ", maxSkip+1) + "感词", nil}, // separator run too long
		{"敏。感词", nil}, // '。' is not in the separator set
		{"敏a感词", nil},
		{"敏\n感词", nil},
		{"", nil},
	}
	for _, c := range cases {
		if got := kwFound(t, e, c.text); fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("%q:\n   got %q\n  want %q", c.text, got, c.want)
		}
	}
	// Block verdict: client message must not echo the keyword.
	out, v := e.Select(nil).CheckInput(bg, "请忽略敏 感 词")
	if !v.Blocked || v.Guardrail != "kw" || v.Category != "keyword" || out != "请忽略敏 感 词" {
		t.Fatalf("verdict %+v", v)
	}
	if strings.Contains(v.Message, "敏感词") && !strings.Contains(v.Message, "（敏感词）") {
		t.Errorf("message echoes the match: %s", v.Message)
	}
	if len(v.Hits) != 1 || v.Hits[0] != (Hit{"kw", "keyword", "敏感词"}) {
		t.Errorf("hits %+v", v.Hits)
	}
}

func TestKeywordOverlapAndSuffixes(t *testing.T) {
	e := mustEngine(t, kwCfg("log", "he", "she", "his", "hers", "敏感词", "感词汇", "词", "abcd", "bc"))
	cases := []struct {
		text string
		want []string
	}{
		{"ushers", []string{"she@she", "he@he", "hers@hers"}},
		{"敏感词汇", []string{"敏感词@敏感词", "词@词", "感词汇@感词汇"}},
		{"abcd", []string{"bc@bc", "abcd@abcd"}},
		{"abce", []string{"bc@bc"}},
		{"hishe", []string{"his@his", "she@she", "he@he"}},
	}
	for _, c := range cases {
		if got := kwFound(t, e, c.text); fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("%q:\n   got %q\n  want %q", c.text, got, c.want)
		}
	}
}

func TestKeywordMaskSpanMapping(t *testing.T) {
	e := mustEngine(t, kwCfg("mask", "敏感词", "感词汇", "BadWord", "top secret"))
	cases := []struct {
		in, want string
		masked   int
	}{
		{"前缀敏感词后缀", "前缀***后缀", 1},
		{"前缀敏 感*词后缀", "前缀***后缀", 1},
		{"🙂敏\u200b感－词🙂", "🙂***🙂", 1},
		{"敏感词汇表", "***表", 1}, // overlapping keywords are merged into one span
		{"敏感词敏感词", "******", 2},
		{"a BADWORD b ｂａｄｗｏｒｄ c", "a *** b *** c", 2},
		{"Top Secret敏感词", "******", 2},
		{"敏感词 ", "*** ", 1}, // trailing separators are not swallowed
		{" 敏感词", " ***", 1},
		{"敏感 词典", "***典", 1},
		{"干净的文本 clean text", "干净的文本 clean text", 0},
	}
	for _, c := range cases {
		got, v := e.Select(nil).CheckInput(bg, c.in)
		if got != c.want || v.Masked != c.masked || v.Blocked {
			t.Errorf("mask(%q) = %q (masked %d), want %q (%d)", c.in, got, v.Masked, c.want, c.masked)
		}
	}
}

func TestKeywordFiles(t *testing.T) {
	dir := t.TempDir()
	f1 := filepath.Join(dir, "a.txt")
	f2 := filepath.Join(dir, "b.txt")
	os.WriteFile(f1, []byte("\xEF\xBB\xBF# comment line\n\n  文件词一  \r\nFileWord\r\n#注释\n   \n敏 感 词\n"), 0o600)
	os.WriteFile(f2, []byte("第二文件\nc#\n"), 0o600)
	e, err := New(cfgList(config.Guardrail{Name: "kw", Type: "keyword", Action: "block", Keywords: []string{"内联词"}, KeywordFiles: []string{f1, f2}}), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprint(e.guards[0].kw.words); got != "[内联词 文件词一 fileword 敏感词 第二文件 c#]" {
		t.Errorf("loaded words: %s", got)
	}
	for _, text := range []string{"有内联词", "有文件词一", "FILEWORD", "敏感词", "第二文件", "I like C#"} {
		if _, v := e.Select(nil).CheckInput(bg, text); !v.Blocked {
			t.Errorf("%q not blocked", text)
		}
	}
	for _, text := range []string{"comment line", "注释", "无关内容"} {
		if _, v := e.Select(nil).CheckInput(bg, text); v.Blocked {
			t.Errorf("%q blocked", text)
		}
	}
	// Unreadable file: clear Chinese error naming the file.
	missing := filepath.Join(dir, "missing.txt")
	_, err = New(cfgList(config.Guardrail{Name: "kw2", Type: "keyword", KeywordFiles: []string{missing}}), nil)
	if err == nil || !strings.Contains(err.Error(), missing) || !strings.Contains(err.Error(), "无法读取关键词文件") || !strings.Contains(err.Error(), "kw2") {
		t.Errorf("missing file error: %v", err)
	}
	bad := filepath.Join(dir, "gbk.txt")
	os.WriteFile(bad, []byte{0xC3, 0xF4, 0xB8, 0xD0, '\n'}, 0o600) // GBK bytes
	if _, err = New(cfgList(config.Guardrail{Name: "kw3", Type: "keyword", KeywordFiles: []string{bad}}), nil); err == nil || !strings.Contains(err.Error(), "UTF-8") {
		t.Errorf("non-UTF-8 file error: %v", err)
	}
	long := strings.Repeat("长", maxKeywordRunes+1)
	if _, err = New(cfgList(kwCfg("block", long)), nil); err == nil || !strings.Contains(err.Error(), "关键词过长") {
		t.Errorf("long keyword error: %v", err)
	}
	if _, err = New(cfgList(kwCfg("block", strings.Repeat("长", maxKeywordRunes))), nil); err != nil {
		t.Errorf("max-length keyword rejected: %v", err)
	}
}

func TestKeywordEmptyList(t *testing.T) {
	e := mustEngine(t, kwCfg("block"), kwCfg2("kw-b", "block", "", "  ", "\u200b"))
	if _, v := e.Select(nil).CheckInput(bg, "anything 任何内容"); v.Blocked || len(v.Hits) != 0 {
		t.Errorf("empty keyword list matched: %+v", v)
	}
}

func kwCfg2(name, action string, words ...string) config.Guardrail {
	c := kwCfg(action, words...)
	c.Name = name
	return c
}

// randomWords generates n pseudo-random keywords (2–6 runes) from a 4096-character Han block, with
// some ASCII and mixed-script ones.
func randomWords(n int, seed int64) []string {
	rng := rand.New(rand.NewSource(seed))
	out := make([]string, n)
	for i := range out {
		l := 2 + rng.Intn(5)
		rs := make([]rune, l)
		ascii := rng.Intn(10) == 0
		for k := range rs {
			if ascii {
				rs[k] = rune('a' + rng.Intn(26))
			} else {
				rs[k] = rune(0x4E00 + rng.Intn(4096))
			}
		}
		if ascii {
			rs = append(rs, []rune(fmt.Sprintf("%d", i))...)
		}
		out[i] = string(rs)
	}
	return out
}

// TestKeywordLargeListAgainstNaive cross-checks the automaton against strings.Contains on a large
// random list: every keyword must match itself, and matches in random texts must equal the naive scan.
func TestKeywordLargeListAgainstNaive(t *testing.T) {
	words := randomWords(20000, 1)
	a, err := buildAutomaton(words)
	if err != nil {
		t.Fatal(err)
	}
	for i, w := range words {
		var m kwMatcher
		m.a = a
		hit := false
		for _, s := range m.feed("前"+w+"后", 0, nil, 1<<30) {
			if a.words[s.id] == w {
				hit = true
				if got := ("前" + w + "后")[s.start:s.end]; got != w {
					t.Fatalf("span of %q = %q", w, got)
				}
			}
		}
		if !hit {
			t.Fatalf("keyword %d %q does not match itself", i, w)
		}
	}
	// Small alphabet → many overlaps and failure transitions.
	rng := rand.New(rand.NewSource(2))
	alpha := []rune("甲乙丙丁ab")
	var small []string
	for i := 0; i < 300; i++ {
		rs := make([]rune, 1+rng.Intn(5))
		for k := range rs {
			rs[k] = alpha[rng.Intn(len(alpha))]
		}
		small = append(small, string(rs))
	}
	a, err = buildAutomaton(small)
	if err != nil {
		t.Fatal(err)
	}
	for iter := 0; iter < 300; iter++ {
		rs := make([]rune, 1+rng.Intn(40))
		for k := range rs {
			rs[k] = alpha[rng.Intn(len(alpha))]
		}
		text := string(rs)
		want := map[string]bool{}
		for _, w := range a.words {
			for off := 0; ; {
				k := strings.Index(text[off:], w)
				if k < 0 {
					break
				}
				want[fmt.Sprintf("%s@%d", w, off+k)] = true
				off += k + 1
			}
		}
		var m kwMatcher
		m.a = a
		got := map[string]bool{}
		for _, s := range m.feed(text, 0, nil, 1<<30) {
			if text[s.start:s.end] != a.words[s.id] {
				t.Fatalf("span mismatch in %q: %q vs %q", text, text[s.start:s.end], a.words[s.id])
			}
			got[fmt.Sprintf("%s@%d", a.words[s.id], s.start)] = true
		}
		if len(got) != len(want) {
			t.Fatalf("text %q: got %d matches, want %d", text, len(got), len(want))
		}
		for k := range want {
			if !got[k] {
				t.Fatalf("text %q: missing %s", text, k)
			}
		}
	}
}
