package guardrail

import (
	"strings"
	"testing"

	"stllm/internal/config"
)

const benchPassage = "大模型网关负责在企业内部统一接入各类模型服务，提供鉴权、限流、计费与审计能力。" +
	"The gateway routes each request to a healthy deployment, retries on transient upstream errors, " +
	"and records token usage for cost attribution. 运维人员可以通过管理界面查看调用量、延迟分布和错误率，" +
	"并为不同部门配置预算与模型白名单。Version 2.14 shipped on 2024-12-09 with 37 fixes; order 20241209000123 was processed in 153 ms.\n"

// benchText returns ~10 KiB of mixed Chinese/English text without PII.
func benchText() string {
	var b strings.Builder
	for b.Len() < 10<<10 {
		b.WriteString(benchPassage)
	}
	return b.String()[:10<<10-1] + "。"
}

// benchEngine builds pii (default entities) + a 10k-keyword list, with every keyword that happens to
// occur in clean removed so that the "no hits" benchmark really has none.
func benchEngine(tb testing.TB, clean string, extra ...string) *Engine {
	words := randomWords(10000, 42)
	probe, err := buildAutomaton(words)
	if err != nil {
		tb.Fatal(err)
	}
	var m kwMatcher
	m.a = probe
	drop := map[string]bool{}
	for _, s := range m.feed(clean, 0, nil, 1<<30) {
		drop[probe.words[s.id]] = true
	}
	kept := words[:0:0]
	for _, w := range words {
		if !drop[string(normalizeKeyword(w))] {
			kept = append(kept, w)
		}
	}
	kept = append(kept, extra...)
	return mustEngine(tb,
		config.Guardrail{Name: "pii", Type: "pii", Stage: "both", Action: "mask"},
		config.Guardrail{Name: "kw", Type: "keyword", Stage: "both", Action: "mask", Keywords: kept},
	)
}

func BenchmarkCheckInput10K(b *testing.B) {
	clean := benchText()
	e := benchEngine(b, clean, "违禁内容", "机密项目")
	s := e.Select(nil)

	b.Run("nohit", func(b *testing.B) {
		if out, v := s.CheckInput(bg, clean); out != clean || len(v.Hits) != 0 {
			b.Fatalf("unexpected hits: %+v", v.Hits)
		}
		b.SetBytes(int64(len(clean)))
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			s.CheckInput(bg, clean)
		}
	})
	b.Run("hits", func(b *testing.B) {
		// Same size, with 8 PII values and 4 keyword occurrences spliced in.
		inserts := []string{"手机13812345678，", "身份证11010519491231002X，", "卡号4111 1111 1111 1111，", "邮箱zhangsan@example.com，",
			"违禁内容，", "电话+86 139-1234-5678，", "机 密*项 目，", "证件44030619900307851X。", "bob@corp.example.cn ", "违禁内容", "6217000010001234567 ", "机密项目"}
		var sb strings.Builder
		step := len(clean) / len(inserts)
		for i, ins := range inserts {
			seg := clean[i*step : (i+1)*step]
			sb.WriteString(strings.ToValidUTF8(seg, ""))
			sb.WriteString(ins)
		}
		text := sb.String()
		out, v := s.CheckInput(bg, text)
		if v.Masked < 10 || out == text {
			b.Fatalf("expected hits, got %+v", v)
		}
		b.SetBytes(int64(len(text)))
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			s.CheckInput(bg, text)
		}
	})
	b.Run("parallel-nohit", func(b *testing.B) {
		b.SetBytes(int64(len(clean)))
		b.ReportAllocs()
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				s.CheckInput(bg, clean)
			}
		})
	})
}

func BenchmarkCheckInput10KAllEntities(b *testing.B) {
	clean := benchText()
	e := mustEngine(b, config.Guardrail{Name: "pii", Type: "pii", Action: "mask", Entities: entityNames[:]})
	s := e.Select(nil)
	b.SetBytes(int64(len(clean)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		s.CheckInput(bg, clean)
	}
}

func BenchmarkBuild100kKeywords(b *testing.B) {
	words := randomWords(100000, 99)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		a, err := buildAutomaton(words)
		if err != nil || len(a.words) < 99000 {
			b.Fatal(err, len(a.words))
		}
	}
}

func BenchmarkStreamFeed(b *testing.B) {
	clean := benchText()
	e := benchEngine(b, clean)
	s := e.Select(nil)
	// ~4-byte deltas, like tokens.
	var deltas []string
	for i := 0; i < len(clean); i += 4 {
		deltas = append(deltas, clean[i:min(i+4, len(clean))])
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; {
		c := s.NewStreamChecker(bg)
		for _, d := range deltas {
			c.Feed(d)
			i++
		}
		c.Finish()
	}
}
