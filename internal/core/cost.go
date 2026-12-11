package core

// CostBreakdown itemizes the cost of one request (SpendLog.Cost) by what was billed. Amounts are in the
// accounting currency (CNY), i.e. after the USD conversion, so the components add up to TotalCost. The field
// names follow LiteLLM's spend-log metadata.cost_breakdown so tooling written for it can read the rows; the
// rate fields and PricingSource are stllm's additions (what an invoice line needs).
//
// InputCost covers the uncached input tokens only; cached tokens are in CacheReadCost / CacheCreationCost.
// ReasoningCost is a subset of OutputCost (reasoning tokens are billed at the output rate), not an extra.
// The audio components are filled by the Realtime API, whose audio tokens have their own prices; they are part
// of InputCost / OutputCost / CacheReadCost as well and are shown separately for information.
type CostBreakdown struct {
	InputCost         float64 `json:"input_cost"`
	OutputCost        float64 `json:"output_cost"`
	CacheReadCost     float64 `json:"cache_read_cost"`
	CacheCreationCost float64 `json:"cache_creation_cost"`
	ReasoningCost     float64 `json:"reasoning_cost"`
	// RequestCost is the flat per-request price and ImageCost the per-image price (both 0 for most models).
	RequestCost float64 `json:"request_cost,omitempty"`
	ImageCost   float64 `json:"image_cost,omitempty"`
	// AudioInputCost / AudioOutputCost: the share of InputCost (plus CacheReadCost) / OutputCost that audio
	// tokens account for.
	AudioInputCost  float64 `json:"audio_input_cost,omitempty"`
	AudioOutputCost float64 `json:"audio_output_cost,omitempty"`
	// DurationCost is the price of audio seconds (audio_input_cost_per_second / audio_output_cost_per_second) and
	// SearchCost the price of rerank search units (cost_per_1k_search_units); both are part of TotalCost.
	DurationCost float64 `json:"duration_cost,omitempty"`
	SearchCost   float64 `json:"search_cost,omitempty"`
	TotalCost    float64 `json:"total_cost"`
	// Currency of every amount above ("CNY").
	Currency string `json:"currency"`
	// PricingSource says where the rates came from: "config" (model_list of the configuration file) or
	// "db" (a model registered through the admin API). PricingCurrency is the currency the rates are
	// expressed in; UsdToCny the conversion applied when that is USD.
	PricingSource   string  `json:"pricing_source,omitempty"`
	PricingCurrency string  `json:"pricing_currency,omitempty"`
	UsdToCny        float64 `json:"usd_to_cny,omitempty"`
	// Rates per one million tokens, in PricingCurrency, as they applied to this request.
	InputPerMTok      float64 `json:"input_cost_per_mtok"`
	OutputPerMTok     float64 `json:"output_cost_per_mtok"`
	CacheReadPerMTok  float64 `json:"cache_read_cost_per_mtok,omitempty"`
	CacheWritePerMTok float64 `json:"cache_write_cost_per_mtok,omitempty"`
	// Estimated is true when the upstream reported no usage and the token counts were estimated.
	Estimated bool `json:"estimated,omitempty"`
}
