package server

import (
	"sort"

	"stllm/internal/core"
	"stllm/internal/preset"
	"stllm/internal/provider"
)

// providerEndpoints lists the gateway endpoints a provider preset can serve, as far as the gateway's own code
// decides it (what the provider's account or model actually offers is not known to the gateway).
func providerEndpoints(p preset.Preset) []string {
	set := map[string]bool{}
	switch {
	case p.Adapter != "":
		for _, e := range provider.AdapterEndpoints(p.Adapter) {
			set[e] = true
		}
		if p.Rerank != "" {
			set[core.EndpointRerank] = true
		}
	case p.Format == core.FormatAnthropic:
		set[core.EndpointMessages] = true
	case p.Format == core.FormatGemini, p.Format == core.FormatBedrock:
		set[core.EndpointChat], set[core.EndpointEmbeddings] = true, true
	default: // OpenAI-compatible: whatever the provider serves under its base URL is forwarded
		for _, e := range []string{core.EndpointChat, core.EndpointCompletions, core.EndpointEmbeddings, core.EndpointImages,
			core.EndpointRerank, core.EndpointSpeech, core.EndpointTranscription, core.EndpointResponses} {
			set[e] = true
		}
	}
	if set[core.EndpointChat] || set[core.EndpointMessages] { // chat-capable deployments also back these client formats
		set[core.EndpointChat], set[core.EndpointMessages], set[core.EndpointGenerateContent] = true, true, true
	}
	out := make([]string, 0, len(set))
	for e := range set {
		out = append(out, e)
	}
	sort.Strings(out)
	return out
}

// providerEntry is one row of GET /providers: the preset, the wire adapter that serves it, the endpoints it can
// back and how its default URL was verified.
func providerEntry(p preset.Preset) map[string]any {
	wire := p.Format
	if p.Adapter != "" {
		wire = p.Adapter
	}
	rerank := p.Rerank
	if rerank == "" && p.Format == core.FormatOpenAI && p.Adapter == "" {
		rerank = "generic"
	}
	// The cloud presets derive their endpoint from the region / project of the deployment (config/cloud.go).
	derived := p.Name == "bedrock" || p.Name == "vertex_ai" || p.Name == "sagemaker"
	return map[string]any{
		"name": p.Name, "label": p.Label, "api_base": p.APIBase, "format": p.Format, "region": p.Region,
		"wire": wire, "adapter": p.Adapter, "rerank_dialect": rerank, "endpoints": providerEndpoints(p),
		"needs_api_base": p.APIBase == "" && !derived, "api_base_derived": derived,
		"docs": p.Docs, "evidence": p.Evidence, "note": p.Note,
	}
}
