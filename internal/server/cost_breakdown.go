package server

import (
	"math"

	"stllm/internal/core"
	"stllm/internal/observe"
)

// costBreakdown itemizes what a request was charged (core.CostBreakdown) from the pricing of the deployment
// that served it. charged is the amount that was actually recorded: it is what TotalCost reports. When it
// differs from the price list (a cache hit served for free, an endpoint with its own arithmetic) the components
// are scaled to it, so they always add up to the row's cost.
func costBreakdown(dep *core.Deployment, u core.Usage, charged, usdToCNY float64) *core.CostBreakdown {
	if dep == nil {
		return nil
	}
	source := dep.Source
	if source == "" {
		source = "config"
	}
	b := observe.Breakdown(dep.Pricing, u, usdToCNY, source)
	if math.IsNaN(charged) || math.IsInf(charged, 0) || charged < 0 {
		charged = 0
	}
	if list := b.TotalCost; math.Abs(list-charged) > 1e-12*math.Max(1, math.Abs(list)) {
		f := 0.0
		if list > 0 {
			f = charged / list
		}
		b.InputCost, b.OutputCost, b.CacheReadCost, b.CacheCreationCost = b.InputCost*f, b.OutputCost*f, b.CacheReadCost*f, b.CacheCreationCost*f
		b.ReasoningCost, b.RequestCost, b.ImageCost = b.ReasoningCost*f, b.RequestCost*f, b.ImageCost*f
		b.AudioInputCost, b.AudioOutputCost = b.AudioInputCost*f, b.AudioOutputCost*f
		b.TotalCost = charged
	}
	return b
}
