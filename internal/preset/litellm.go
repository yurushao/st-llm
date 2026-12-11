package preset

import (
	_ "embed"
	"encoding/json"
	"net/url"
	"strings"
)

// How stllm treats a provider name that LiteLLM knows (litellm_providers.json).
const (
	// LiteLLMPreset: the name resolves to an OpenAI-compatible stllm preset.
	LiteLLMPreset = "preset"
	// LiteLLMNative: the name resolves to a preset served by a native wire format or adapter (Anthropic, Azure,
	// Gemini / Vertex, Bedrock, Cohere, Replicate, watsonx, SageMaker).
	LiteLLMNative = "native_adapter"
	// LiteLLMPassthrough: no preset of its own. The service is OpenAI-compatible according to LiteLLM, so the
	// name resolves to the "custom" preset and the deployment has to carry api_base.
	LiteLLMPassthrough = "passthrough"
	// LiteLLMFeature: not a provider at all, but a LiteLLM pseudo-provider that stllm implements as a gateway
	// feature of the same name (auto_router/… virtual models, the dotprompt prompt integration). The name is
	// handled outside the presets and does not resolve through Lookup.
	LiteLLMFeature = "gateway_feature"
	// LiteLLMUnsupported: not served; Reason says why.
	LiteLLMUnsupported = "unsupported"
)

// LiteLLMProvider is one provider name LiteLLM accepts and what stllm does with it.
type LiteLLMProvider struct {
	Name string `json:"name"`
	// Sources says where in the LiteLLM tree the name was found: "enum" (LlmProviders), "openai_compatible"
	// (constants.openai_compatible_providers), "openai_like" (llms/openai_like/providers.json), "prices"
	// (litellm_provider values of model_prices_and_context_window.json), "endpoints"
	// (provider_endpoints_support.json).
	Sources []string `json:"sources"`
	// LiteLLMBase is the default base URL LiteLLM has for the name, when it has one. It is LiteLLM's value, not
	// a URL stllm vouches for.
	LiteLLMBase string `json:"litellm_api_base,omitempty"`
	Status      string `json:"status"`
	// Preset is the stllm preset the name resolves to (status preset / native_adapter / passthrough).
	Preset string `json:"preset,omitempty"`
	// Reason says why a name is unsupported, or why it is passthrough only.
	Reason string `json:"reason,omitempty"`
	// Note is a migration caveat, e.g. the stllm preset defaults to a different regional host.
	Note string `json:"note,omitempty"`
}

// LiteLLMFile is litellm_providers.json.
type LiteLLMFile struct {
	Source struct {
		Repository string   `json:"repository"`
		Commit     string   `json:"commit"`
		CommitDate string   `json:"commit_date"`
		Files      []string `json:"files"`
		Excluded   []string `json:"excluded"`
	} `json:"source"`
	Providers []LiteLLMProvider `json:"providers"`
}

//go:embed litellm_providers.json
var litellmJSON []byte

var litellmFile = func() LiteLLMFile {
	var f LiteLLMFile
	if err := json.Unmarshal(litellmJSON, &f); err != nil {
		panic("preset: litellm_providers.json: " + err.Error())
	}
	return f
}()

// LiteLLM returns the table of LiteLLM provider names.
func LiteLLM() LiteLLMFile { return litellmFile }

// applyLiteLLMAliases makes every LiteLLM provider name that maps to a preset resolve to it, so a LiteLLM
// model_list (model: together_ai/…, fireworks_ai/…) loads unchanged. A name that already is a preset or an
// alias keeps its meaning; TestLiteLLMProviderTable checks that the table agrees with it.
func applyLiteLLMAliases() {
	for _, lp := range litellmFile.Providers {
		if lp.Status == LiteLLMUnsupported || lp.Status == LiteLLMFeature || lp.Preset == "" {
			continue
		}
		name := strings.ToLower(lp.Name)
		if _, ok := presets[name]; ok {
			continue
		}
		if _, ok := aliases[name]; ok {
			continue
		}
		if _, ok := presets[lp.Preset]; !ok {
			panic("preset: litellm_providers.json maps " + lp.Name + " to unknown preset " + lp.Preset)
		}
		aliases[name] = lp.Preset
	}
}

// LiteLLMBaseDiffers reports whether LiteLLM's default host for the name is another host than the preset's
// default: the name resolves, but a key issued for LiteLLM's default endpoint may belong to another region.
func LiteLLMBaseDiffers(lp LiteLLMProvider) bool {
	p, ok := presets[lp.Preset]
	if !ok || lp.LiteLLMBase == "" || p.APIBase == "" {
		return false
	}
	a, err1 := url.Parse(lp.LiteLLMBase)
	b, err2 := url.Parse(p.APIBase)
	if err1 != nil || err2 != nil || strings.ContainsAny(lp.LiteLLMBase, "{}") {
		return false
	}
	local := func(h string) string {
		if h == "localhost" {
			return "127.0.0.1"
		}
		return h
	}
	return !strings.EqualFold(local(a.Hostname()), local(b.Hostname()))
}
