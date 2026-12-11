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
	return costOf(p, u, usdToCNY).total
}

// costOf prices a usage: tokens (with or without audio tokens) plus what is not counted in tokens — audio
// seconds and rerank search units. Without the latter the result is exactly what the token functions return.
func costOf(p core.Pricing, u core.Usage, usdToCNY float64) costItems {
	var it costItems
	if u.AudioInputTokens <= 0 && u.AudioOutputTokens <= 0 {
		it = costParts(p, u, usdToCNY)
	} else {
		it = costAudio(p, u, usdToCNY)
	}
	if u.InputSeconds <= 0 && u.OutputSeconds <= 0 && u.SearchUnits <= 0 {
		return it
	}
	fx := 1.0
	if strings.EqualFold(strings.TrimSpace(p.Currency), "USD") {
		fx = usdToCNY
	}
	it.duration = (math.Max(u.InputSeconds, 0)*math.Max(p.AudioInputPerSecond, 0) + math.Max(u.OutputSeconds, 0)*math.Max(p.AudioOutputPerSecond, 0)) * fx
	it.search = float64(nonNeg(u.SearchUnits)) * math.Max(p.Per1KSearchUnits, 0) / 1000 * fx
	it.total += it.duration + it.search
	return it.sane()
}

// costItems is a cost with its components, every amount already in CNY.
type costItems struct {
	input, output, cacheRead, cacheWrite, request, image float64
	audioIn, audioOut                                    float64
	duration, search                                     float64
	total                                                float64
}

// costParts prices a usage without audio tokens. The total is computed in one expression (not as a sum of
// the converted components) so it is bit-for-bit what Cost has always returned.
func costParts(p core.Pricing, u core.Usage, usdToCNY float64) costItems {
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

	fx := 1.0
	if strings.EqualFold(strings.TrimSpace(p.Currency), "USD") {
		total *= usdToCNY
		fx = usdToCNY
	}
	it := costItems{
		input: float64(plain) * in / 1e6 * fx, output: float64(nonNeg(u.CompletionTokens)) * out / 1e6 * fx,
		cacheRead: float64(cacheRead) * readPrice / 1e6 * fx, cacheWrite: float64(cacheWrite) * writePrice / 1e6 * fx,
		request: math.Max(p.PerRequest, 0) * fx, image: float64(nonNeg(u.Images)) * math.Max(p.PerImage, 0) * fx,
		total: total,
	}
	return it.sane()
}

// costAudio prices a usage that carries audio tokens (Realtime API): audio tokens at the audio rates of the
// pricing (falling back to the text rate of the same direction; cached audio falls back to the audio input
// rate, then to the text cache-read rate), everything else like costParts.
func costAudio(p core.Pricing, u core.Usage, usdToCNY float64) costItems {
	prompt := nonNeg(u.PromptTokens)
	cacheRead := min(nonNeg(u.CacheReadTokens), prompt)
	cacheWrite := min(nonNeg(u.CacheWriteTokens), prompt-cacheRead)
	plain := prompt - cacheRead - cacheWrite
	completion := nonNeg(u.CompletionTokens)
	audioCached := min(nonNeg(u.AudioCacheReadTokens), cacheRead)
	audioPlain := min(max(nonNeg(u.AudioInputTokens)-audioCached, 0), plain)
	audioOut := min(nonNeg(u.AudioOutputTokens), completion)

	in := math.Max(p.InputPerMTok, 0)
	out := math.Max(p.OutputPerMTok, 0)
	readPrice, writePrice := p.CacheReadPerMTok, p.CacheWritePerMTok
	if readPrice <= 0 {
		readPrice = in
	}
	if writePrice <= 0 {
		writePrice = in
	}
	audioInPrice, audioOutPrice, audioReadPrice := p.AudioInputPerMTok, p.AudioOutputPerMTok, p.AudioCacheReadPerMTok
	if audioReadPrice <= 0 {
		if audioInPrice > 0 {
			audioReadPrice = audioInPrice
		} else {
			audioReadPrice = readPrice
		}
	}
	if audioInPrice <= 0 {
		audioInPrice = in
	}
	if audioOutPrice <= 0 {
		audioOutPrice = out
	}
	fx := 1.0
	if strings.EqualFold(strings.TrimSpace(p.Currency), "USD") {
		fx = usdToCNY
	}
	it := costItems{
		audioIn:    (float64(audioPlain)*audioInPrice + float64(audioCached)*audioReadPrice) / 1e6 * fx,
		audioOut:   float64(audioOut) * audioOutPrice / 1e6 * fx,
		cacheWrite: float64(cacheWrite) * writePrice / 1e6 * fx,
		request:    math.Max(p.PerRequest, 0) * fx, image: float64(nonNeg(u.Images)) * math.Max(p.PerImage, 0) * fx,
	}
	it.input = (float64(plain-audioPlain)*in + float64(audioPlain)*audioInPrice) / 1e6 * fx
	it.cacheRead = (float64(cacheRead-audioCached)*readPrice + float64(audioCached)*audioReadPrice) / 1e6 * fx
	it.output = (float64(completion-audioOut)*out + float64(audioOut)*audioOutPrice) / 1e6 * fx
	it.total = it.input + it.cacheRead + it.cacheWrite + it.output + it.request + it.image
	return it.sane()
}

// sane zeroes a result whose total is not a usable amount (NaN, infinite, negative).
func (c costItems) sane() costItems {
	if math.IsNaN(c.total) || math.IsInf(c.total, 0) || c.total < 0 {
		return costItems{}
	}
	return c
}

// Breakdown itemizes what Cost returns for the same arguments (see core.CostBreakdown). source names where the
// pricing came from ("config" | "db"). ReasoningCost is the part of OutputCost that reasoning tokens account for.
func Breakdown(p core.Pricing, u core.Usage, usdToCNY float64, source string) *core.CostBreakdown {
	it := costOf(p, u, usdToCNY)
	b := &core.CostBreakdown{
		DurationCost: it.duration, SearchCost: it.search,
		InputCost: it.input, OutputCost: it.output, CacheReadCost: it.cacheRead, CacheCreationCost: it.cacheWrite,
		RequestCost: it.request, ImageCost: it.image, AudioInputCost: it.audioIn, AudioOutputCost: it.audioOut,
		TotalCost: it.total, Currency: "CNY", PricingSource: source,
		PricingCurrency: strings.ToUpper(strings.TrimSpace(p.Currency)),
		InputPerMTok:    math.Max(p.InputPerMTok, 0), OutputPerMTok: math.Max(p.OutputPerMTok, 0),
		CacheReadPerMTok: math.Max(p.CacheReadPerMTok, 0), CacheWritePerMTok: math.Max(p.CacheWritePerMTok, 0),
		Estimated: u.Estimated,
	}
	if b.PricingCurrency == "" {
		b.PricingCurrency = "CNY"
	}
	if b.PricingCurrency == "USD" {
		b.UsdToCny = usdToCNY
	}
	if completion := nonNeg(u.CompletionTokens); completion > 0 && u.ReasoningTokens > 0 {
		b.ReasoningCost = it.output * float64(min(u.ReasoningTokens, completion)) / float64(completion)
	}
	return b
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
