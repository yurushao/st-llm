package server

import (
	"regexp"
	"strings"
)

// Model-generation rules of the first-party Anthropic API that matter when an OpenAI-format request is translated
// (source: Anthropic's published model migration notes, checked 2026-12):
//   - Claude 4.7 and later (Opus 4.7/4.8/5/5.5, Sonnet 5/5.5, Haiku 5.5, Fable, Mythos) reject
//     thinking.budget_tokens and non-default sampling parameters with a 400; thinking is controlled with
//     thinking:{type:"adaptive"} plus output_config.effort.
//   - Fable/Mythos 5.1+, Opus 5.5 and Sonnet 5.5 additionally reject forced tool_choice ("any" / "tool").
//
// Clients speaking the Anthropic format natively (e.g. Claude Code) are passed through untouched; these rules only
// repair bodies the gateway itself produced from OpenAI-format requests, where clients routinely send
// temperature / reasoning_effort / tool_choice:"required".

var (
	// Generations that still accept budget_tokens and sampling parameters.
	legacyClaude = regexp.MustCompile(`claude-(?:[123](?:[-.]|$)|instant|(?:opus|sonnet|haiku)-4(?:-(?:0|1|5|6))?(?:-\d{8}|@\d{8}|$)|(?:opus|sonnet|haiku)-4-(?:0|1|5|6)-)`)
	noForcedTool = regexp.MustCompile(`claude-(?:(?:fable|mythos)-5-[1-9]|opus-5-[5-9]|sonnet-5-[5-9])`)
)

func isModernClaude(model string) bool {
	m := strings.ToLower(model)
	if i := strings.LastIndex(m, "claude-"); i >= 0 {
		m = m[i:]
	} else {
		return false
	}
	return !legacyClaude.MatchString(m)
}

var effortMap = map[string]string{"minimal": "low", "low": "low", "medium": "medium", "high": "high", "xhigh": "xhigh", "max": "max"}

// adaptAnthropicBody rewrites a translated Anthropic request so current Claude models accept it.
// reasoningEffort is the client's original OpenAI reasoning_effort ("" when absent).
func adaptAnthropicBody(out map[string]any, upModel, reasoningEffort string) {
	if !isModernClaude(upModel) {
		return
	}
	for _, p := range []string{"temperature", "top_p", "top_k"} {
		delete(out, p)
	}
	if th, ok := out["thinking"].(map[string]any); ok {
		if _, hasBudget := th["budget_tokens"]; hasBudget || th["type"] == "enabled" {
			out["thinking"] = map[string]any{"type": "adaptive"}
		}
	}
	if eff, ok := effortMap[strings.ToLower(reasoningEffort)]; ok {
		oc, _ := out["output_config"].(map[string]any)
		oc = shallowCopy(oc)
		if _, set := oc["effort"]; !set {
			oc["effort"] = eff
		}
		out["output_config"] = oc
	}
	if noForcedTool.MatchString(strings.ToLower(upModel)) {
		if tc, ok := out["tool_choice"].(map[string]any); ok && (tc["type"] == "any" || tc["type"] == "tool") {
			ntc := map[string]any{"type": "auto"}
			if v, ok := tc["disable_parallel_tool_use"]; ok {
				ntc["disable_parallel_tool_use"] = v
			}
			out["tool_choice"] = ntc
		}
	}
}
