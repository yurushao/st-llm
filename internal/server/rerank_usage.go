package server

import (
	"stllm/internal/convert"
	"stllm/internal/core"
)

// rerankUsage is the usage of a rerank call: the tokens the provider reported (the request's estimate
// otherwise) and its search units. Providers that bill by search unit and say how many they billed (Cohere:
// meta.billed_units.search_units) are taken at their word. When a deployment is priced per search unit
// (model_info.cost_per_1k_search_units) and the provider reported none, one unit per 100 documents is counted —
// the rule Cohere's pricing describes for a query (longer documents that Cohere splits into chunks are not
// accounted for by that fallback).
func (st *state) rerankUsage(dep *core.Deployment, resp []byte) core.Usage {
	usage, tokens := convert.RerankUsage(resp)
	if !tokens {
		usage.PromptTokens, usage.Estimated = st.est, true
	}
	if usage.SearchUnits == 0 && dep.Pricing.Per1KSearchUnits > 0 {
		docs, _ := st.body["documents"].([]any)
		usage.SearchUnits = int64((len(docs) + 99) / 100)
		if usage.SearchUnits == 0 {
			usage.SearchUnits = 1
		}
	}
	return usage
}
