// Package observe implements the gateway's observability and billing pipeline: the spend recorder (queue →
// store with an on-disk spool), log callbacks (webhook / file / Langfuse), IM alerting (飞书 / 钉钉 / 企业微信),
// Prometheus metrics, the redacting logger and cost computation.
package observe

import (
	"math"
	"strings"

	"stllm/internal/core"
)

// Cost returns the CNY cost of a usage under a pricing:
//
//	(prompt - cacheRead - cacheWrite) * input
//	+ cacheRead  * cacheReadPrice  (falls back to the input price when 0)
//	+ cacheWrite * cacheWritePrice (same fallback)
//	+ completion * output
//
// all per 1e6 tokens, plus PerRequest and Images * PerImage. USD pricing is multiplied by usdToCNY.
// The result is never negative, NaN or infinite; negative token counts are treated as zero and cached
// token counts are clamped so they never exceed the prompt total.
func Cost(p core.Pricing, u core.Usage, usdToCNY float64) float64 {
	prompt := nonNeg(u.PromptTokens)
	cacheRead := min(nonNeg(u.CacheReadTokens), prompt)
	cacheWrite := min(nonNeg(u.CacheWriteTokens), prompt-cacheRead)
	plain := prompt - cacheRead - cacheWrite

	in := math.Max(p.InputPerMTok, 0)
	out := math.Max(p.OutputPerMTok, 0)
	readPrice, writePrice := p.CacheReadPerMTok, p.CacheWritePerMTok
	if readPrice <= 0 {
		readPrice = in
	}
	if writePrice <= 0 {
		writePrice = in
	}

	tokenCost := (float64(plain)*in + float64(cacheRead)*readPrice + float64(cacheWrite)*writePrice +
		float64(nonNeg(u.CompletionTokens))*out) / 1e6
	total := tokenCost + math.Max(p.PerRequest, 0) + float64(nonNeg(u.Images))*math.Max(p.PerImage, 0)

	if strings.EqualFold(strings.TrimSpace(p.Currency), "USD") {
		total *= usdToCNY
	}
	if math.IsNaN(total) || math.IsInf(total, 0) || total < 0 {
		return 0
	}
	return total
}

func nonNeg(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}

// BudgetCrossed decides whether moving from oldSpend to newSpend passes any threshold fraction of max
// (oldSpend < t*max <= newSpend). It returns the highest threshold crossed. A non-positive max means
// "no budget" and never crosses.
func BudgetCrossed(oldSpend, newSpend, max float64, thresholds []float64) (float64, bool) {
	if max <= 0 || newSpend <= oldSpend {
		return 0, false
	}
	best, crossed := 0.0, false
	for _, t := range thresholds {
		if t <= 0 || math.IsNaN(t) {
			continue
		}
		limit := t * max
		if oldSpend < limit && newSpend >= limit && (!crossed || t > best) {
			best, crossed = t, true
		}
	}
	return best, crossed
}
