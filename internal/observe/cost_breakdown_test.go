package observe

import (
	"math"
	"testing"

	"stllm/internal/core"
)

func TestBreakdownAddsUpToCost(t *testing.T) {
	near := func(a, b float64) bool { return math.Abs(a-b) <= 1e-12*math.Max(1, math.Abs(b)) }
	cases := []struct {
		name string
		p    core.Pricing
		u    core.Usage
	}{
		{"plain CNY", core.Pricing{InputPerMTok: 1000, OutputPerMTok: 2000}, core.Usage{PromptTokens: 100, CompletionTokens: 50}},
		{"USD with cache and reasoning", core.Pricing{InputPerMTok: 3, OutputPerMTok: 15, CacheReadPerMTok: 0.3, CacheWritePerMTok: 3.75, Currency: "usd"},
			core.Usage{PromptTokens: 1000, CompletionTokens: 400, CacheReadTokens: 600, CacheWriteTokens: 100, ReasoningTokens: 100}},
		{"per request and per image", core.Pricing{PerRequest: 0.01, PerImage: 0.2, InputPerMTok: 1}, core.Usage{PromptTokens: 10, Images: 3}},
		{"audio rates", core.Pricing{InputPerMTok: 4, OutputPerMTok: 16, CacheReadPerMTok: 0.4, AudioInputPerMTok: 32, AudioOutputPerMTok: 64, AudioCacheReadPerMTok: 0.4, Currency: "USD"},
			core.Usage{PromptTokens: 100, CompletionTokens: 50, CacheReadTokens: 20, AudioInputTokens: 60, AudioOutputTokens: 30, AudioCacheReadTokens: 10}},
		{"audio tokens without audio rates fall back to text rates", core.Pricing{InputPerMTok: 4, OutputPerMTok: 16},
			core.Usage{PromptTokens: 100, CompletionTokens: 50, AudioInputTokens: 60, AudioOutputTokens: 30}},
		{"inconsistent counts are clamped", core.Pricing{InputPerMTok: 1, OutputPerMTok: 1, AudioInputPerMTok: 9},
			core.Usage{PromptTokens: 10, CompletionTokens: 5, CacheReadTokens: 50, AudioInputTokens: 500, AudioOutputTokens: 500, AudioCacheReadTokens: 500, ReasoningTokens: 500}},
		{"negative and zero", core.Pricing{InputPerMTok: -1, OutputPerMTok: 2}, core.Usage{PromptTokens: -5, CompletionTokens: 0, AudioInputTokens: -1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cost := Cost(tc.p, tc.u, 7.2)
			b := Breakdown(tc.p, tc.u, 7.2, "config")
			sum := b.InputCost + b.OutputCost + b.CacheReadCost + b.CacheCreationCost + b.RequestCost + b.ImageCost
			if !near(sum, cost) || !near(b.TotalCost, cost) {
				t.Fatalf("components %v sum to %v, cost is %v", b, sum, cost)
			}
			if b.ReasoningCost < 0 || b.ReasoningCost > b.OutputCost+1e-15 || b.AudioOutputCost > b.OutputCost+1e-15 || b.AudioInputCost > b.InputCost+b.CacheReadCost+1e-15 {
				t.Fatalf("a part exceeds its whole: %+v", b)
			}
			if b.Currency != "CNY" || b.PricingSource != "config" {
				t.Fatalf("labels: %+v", b)
			}
		})
	}
	// Exact numbers for the realtime case: 30 text in @4, 50 audio in @32, 10 cached text @0.4, 10 cached audio @0.4,
	// 20 text out @16, 30 audio out @64 — USD per Mtok, 7.2 CNY per USD.
	b := Breakdown(cases[3].p, cases[3].u, 7.2, "db")
	if !near(b.InputCost, (30*4+50*32)/1e6*7.2) || !near(b.CacheReadCost, (10*0.4+10*0.4)/1e6*7.2) || !near(b.OutputCost, (20*16+30*64)/1e6*7.2) ||
		!near(b.AudioOutputCost, 30*64/1e6*7.2) || b.PricingCurrency != "USD" || b.UsdToCny != 7.2 {
		t.Fatalf("realtime breakdown: %+v", b)
	}
	// Without audio tokens the total is bit-for-bit what Cost always returned.
	p, u := cases[1].p, cases[1].u
	plain := float64(u.PromptTokens - u.CacheReadTokens - u.CacheWriteTokens)
	old := (plain*3 + 600*0.3 + 100*3.75 + 400*15) / 1e6 * 7.2
	if Cost(p, u, 7.2) != old {
		t.Fatalf("Cost changed: %v != %v", Cost(p, u, 7.2), old)
	}
}
