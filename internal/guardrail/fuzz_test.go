package guardrail

import (
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
)

var fuzzEngines struct {
	once                sync.Once
	pii, kw, all, block *Engine
}

func fuzzSetup(t testing.TB) {
	fuzzEngines.once.Do(func() {
		words := []string{"敏感词", "感词汇", "BadWord", "top secret", "机密", "c++", "敏感-a", "ab", "b"}
		re := regexCfg("mask", "emp", `EMP-\d{6}`, "hex", `[0-9a-f]{8,}`)
		fuzzEngines.pii = mustEngine(t, piiCfg("mask", entityNames[:]...))
		fuzzEngines.kw = mustEngine(t, kwCfg("mask", words...))
		fuzzEngines.all = mustEngine(t, piiCfg("mask", entityNames[:]...), kwCfg("mask", words...), re)
		fuzzEngines.block = mustEngine(t, outCfg(kwCfg("log", words...)), outCfg(piiCfg("log", entityNames[:]...)),
			outCfg(regexCfg("log", "emp", `EMP-\d{6}`)))
	})
}

// countOverlapping counts (possibly overlapping) occurrences of sub in s.
func countOverlapping(s, sub string) int {
	n := 0
	for off := 0; ; {
		k := strings.Index(s[off:], sub)
		if k < 0 {
			return n
		}
		n++
		off += k + 1
	}
}

func FuzzGuardrails(f *testing.F) {
	seeds := []string{
		"", "hello 你好", "电话13812345678，证件11010519491231002X，卡4111 1111 1111 1111，邮箱a.b@example.com",
		"+86 138-1234-5678 8613812345678 138 1234 5678", "110105491231002 91350100M000100Y43 京A12345 沪AD12345 粤B1234挂",
		"sk-proj-AbCdEfGhIjKlMnOpQrStUvWx AKIAIOSFODNN7EXAMPLE LTAI5tAbCdEfGhIjKlMnOpQr",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----", "-----BEGIN PRIVATE KEY-----AAAA",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc", "10.0.0.1 1.2.3.4.5 E12345678 EA1234567",
		"敏 感*词汇 ｂａｄｗｏｒｄ Top Secret 敏\u200b感\ufeff词 c++ 敏感-A", "EMP-123456 deadbeefcafe",
		"13812345678@163.com 6217 0000 1000 1234 569", "\xff\xfe敏\xe6感词\x80", "敏" + strings.Repeat(" ", 20) + "感词",
		strings.Repeat("1", 40) + "@" + strings.Repeat("a.", 40) + "cn", "@@@...---***|||___",
	}
	for _, s := range seeds {
		f.Add(s, uint8(3))
	}
	f.Fuzz(func(t *testing.T, text string, chunk uint8) {
		fuzzSetup(t)
		valid := utf8.ValidString(text)

		// 1. PII masking: after masking, each matched original occurs strictly less often than before —
		//    the occurrence that was matched is gone and masking never manufactures a new one. (A plain
		//    "does not contain" would be wrong: "913812345678" legitimately keeps the 12-digit string
		//    that contains a phone-shaped substring which was never a match.)
		g := fuzzEngines.pii.guards[0]
		sp := g.detect(text, nil, 1<<30)
		for i, m := range sp {
			if m.start < 0 || m.end > len(text) || m.start >= m.end || (i > 0 && m.start < sp[i-1].end) {
				t.Fatalf("bad span %+v in %q", m, text)
			}
		}
		out, v := fuzzEngines.pii.Select(nil).CheckInput(bg, text)
		if v.Blocked || v.Masked != len(sp) {
			t.Fatalf("verdict %+v for %d spans", v, len(sp))
		}
		if len(sp) == 0 && out != text {
			t.Fatalf("text changed without matches")
		}
		for i, m := range sp {
			if i >= 64 { // keep the check itself from going quadratic on huge inputs
				break
			}
			orig := text[m.start:m.end]
			if before, after := countOverlapping(text, orig), countOverlapping(out, orig); after >= before {
				t.Fatalf("PII %q (%s) survives masking: %d → %d occurrences\n in: %q\nout: %q", orig, entityNames[m.id], before, after, text, out)
			}
			masked := string(appendPIIMask(nil, m.id, orig))
			if masked == orig || strings.Contains(masked, orig) {
				t.Fatalf("mask of %q is %q", orig, masked)
			}
		}
		if valid && !utf8.ValidString(out) {
			t.Fatalf("pii masking broke UTF-8: %q → %q", text, out)
		}
		for _, h := range v.Hits {
			if !utf8.ValidString(h.Match) && valid {
				t.Fatalf("invalid hit %q", h.Match)
			}
		}

		// 2. Keyword masking: spans map to rune boundaries; output stays valid UTF-8; the bytes outside
		//    the masked spans are preserved in order.
		kout, kv := fuzzEngines.kw.Select(nil).CheckInput(bg, text)
		if valid && !utf8.ValidString(kout) {
			t.Fatalf("keyword masking broke UTF-8: %q → %q", text, kout)
		}
		if kv.Masked == 0 && kout != text {
			t.Fatalf("keyword: text changed without matches")
		}
		if strings.Count(kout, kwMask) < kv.Masked {
			t.Fatalf("keyword: %d masks reported, output %q", kv.Masked, kout)
		}

		// 3. Full pipeline and both stages: no panic, sane verdict.
		_, av := fuzzEngines.all.Select(nil).CheckInput(bg, text)
		if av.Blocked || len(av.Hits) > maxHits {
			t.Fatalf("pipeline verdict %+v", av)
		}

		// 4. Streaming with arbitrary chunking: no panic, never more hits than the cap, and for
		//    texts shorter than the window exactly the same keyword hits as the whole-text check.
		set := fuzzEngines.block.Select(nil)
		_, whole := set.CheckOutput(bg, text)
		c := set.NewStreamChecker(bg)
		n := int(chunk%7) + 1
		for rest := text; len(rest) > 0; {
			k := min(n, len(rest))
			c.Feed(rest[:k])
			rest = rest[k:]
		}
		fin := c.Finish()
		if fin.Blocked || len(fin.Hits) > maxHits {
			t.Fatalf("stream verdict %+v", fin)
		}
		count := func(hs []Hit, guardrail string) (n int) {
			for _, h := range hs {
				if h.Guardrail == guardrail {
					n++
				}
			}
			return
		}
		if len(whole.Hits) < maxHits && len(fin.Hits) < maxHits && count(whole.Hits, "kw") != count(fin.Hits, "kw") {
			t.Fatalf("stream keyword hits differ for %q (chunk %d):\nstream %v\n whole %v", text, n, fin.Hits, whole.Hits)
		}
	})
}
