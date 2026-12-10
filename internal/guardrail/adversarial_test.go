package guardrail

import (
	"strings"
	"testing"
	"time"
)

// TestAdversarialInputsStayLinear guards against quadratic blow-ups: every detector must get through
// 256 KiB of input crafted to make it re-scan, in a time that only linear behaviour allows.
func TestAdversarialInputsStayLinear(t *testing.T) {
	const size = 256 << 10
	rep := func(unit string) string { return strings.Repeat(unit, size/len(unit)) }
	inputs := map[string]string{
		"jwt prefixes":      rep("eyJ-"),
		"jwt two segments":  rep("eyJhbGciOiJIUzI1NiJ9.eyJ_"),
		"jwt dots":          rep("eyJhbGciOiJIUzI1NiJ9."),
		"google prefixes":   rep("AIza_"),
		"sk prefixes":       rep("sk-"),
		"sk dots":           rep("sk-abc."),
		"aws prefixes":      rep("AKIA "),
		"aliyun prefixes":   rep("LTAI_"),
		"github prefixes":   rep("ghp_ghp-"),
		"slack prefixes":    rep("xoxb-.xoxb"),
		"pem headers":       rep("-----BEGIN PRIVATE KEY-----"),
		"pem headers nl":    rep("-----BEGIN RSA PRIVATE KEY-----\n"),
		"pem ends":          rep("-----BEGIN PRIVATE KEY----------END "),
		"dashes":            rep("-"),
		"at signs":          rep("@"),
		"email locals":      rep("a@"),
		"email long local":  rep("abcdefgh.") + "@x.cn",
		"email dots":        rep("a@b."),
		"digits":            rep("1"),
		"phone groups":      rep("138 1234 "),
		"card groups":       rep("4111 "),
		"card groups dash":  rep("4111-1111-1111-111"),
		"86 prefixes":       rep("86 "),
		"ip dots":           rep("1."),
		"ip octets":         rep("1.2.3."),
		"plates":            rep("京A"),
		"plate provinces":   rep("京"),
		"passports":         rep("E1234567 "),
		"credit runs":       rep("91350100M000100Y4 "),
		"upper run":         rep("A"),
		"han seps":          rep("敏 "),
		"han sep runs":      rep("敏        "),
		"keyword prefixes":  rep("敏感"),
		"keyword near miss": rep("top secre"),
		"zero width":        rep("​"),
		"invalid utf8":      rep("\xe6\x95"),
		"valid ids":         rep("11010519491231002X "),
		"valid phones":      rep("13812345678 "),
	}
	e := mustEngine(t,
		piiCfg("mask", entityNames[:]...),
		kwCfg2("kw", "mask", "敏感词", "感词汇", "top secret", "敏敏敏敏敏敏敏敏词", "ab"),
	)
	s := e.Select(nil)
	sOut := mustEngine(t, outCfg(piiCfg("log", entityNames[:]...)), outCfg(kwCfg2("kw", "log", "敏感词", "top secret", "ab"))).Select(nil)
	var worst time.Duration
	var worstName string
	for name, in := range inputs {
		start := time.Now()
		s.CheckInput(bg, in)
		d := time.Since(start)
		if d > worst {
			worst, worstName = d, name
		}
		if d > 150*time.Millisecond {
			t.Errorf("%s: %v for %d KiB (expected a few ms)", name, d, len(in)>>10)
		}
		// The stream checker must cope with the same inputs (64-byte deltas).
		start = time.Now()
		c := sOut.NewStreamChecker(bg)
		for rest := in; len(rest) > 0; {
			k := min(64, len(rest))
			c.Feed(rest[:k])
			rest = rest[k:]
		}
		c.Finish()
		if d := time.Since(start); d > 1500*time.Millisecond {
			t.Errorf("stream %s: %v for %d KiB", name, d, len(in)>>10)
		}
	}
	t.Logf("slowest whole-text input: %q %v", worstName, worst)
}
