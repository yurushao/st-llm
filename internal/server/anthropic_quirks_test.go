package server

import "testing"

func TestIsModernClaude(t *testing.T) {
	for model, want := range map[string]bool{
		"claude-opus-5-5": true, "claude-sonnet-5-5": true, "claude-haiku-5-5": true, "claude-fable-5-2": true,
		"claude-mythos-5-1": true, "claude-opus-4-7": true, "claude-opus-4-8": true, "claude-sonnet-5": true, "claude-opus-5": true,
		"anthropic.claude-opus-5-5": true, "us.anthropic.claude-fable-5-2": true,
		"claude-opus-4-6": false, "claude-sonnet-4-6": false, "claude-haiku-4-5": false, "claude-sonnet-4-5": false,
		"claude-sonnet-4-5-20250929": false, "claude-opus-4-5@20251101": false, "claude-opus-4-1-20250805": false,
		"claude-sonnet-4-20250514": false, "claude-3-5-sonnet-20241022": false, "claude-3-haiku-20240307": false,
		"claude-3.7-sonnet": false, "claude-2.1": false, "claude-instant-1.2": false,
		"deepseek-chat": false, "glm-4-plus": false, "": false,
	} {
		if got := isModernClaude(model); got != want {
			t.Errorf("isModernClaude(%q) = %v, want %v", model, got, want)
		}
	}
}

func TestAdaptAnthropicBody(t *testing.T) {
	body := func() map[string]any {
		return map[string]any{"temperature": 0.2, "top_p": 0.9, "max_tokens": 9000,
			"thinking":    map[string]any{"type": "enabled", "budget_tokens": 4096},
			"tool_choice": map[string]any{"type": "any", "disable_parallel_tool_use": true}}
	}
	b := body()
	adaptAnthropicBody(b, "claude-opus-5-5", "high")
	if b["temperature"] != nil || b["top_p"] != nil {
		t.Errorf("sampling params must be dropped: %v", b)
	}
	if th := b["thinking"].(map[string]any); th["type"] != "adaptive" || th["budget_tokens"] != nil {
		t.Errorf("thinking = %v", th)
	}
	if b["output_config"].(map[string]any)["effort"] != "high" {
		t.Errorf("effort = %v", b["output_config"])
	}
	if tc := b["tool_choice"].(map[string]any); tc["type"] != "auto" || tc["disable_parallel_tool_use"] != true {
		t.Errorf("tool_choice = %v", tc)
	}
	// Opus 4.8: modern sampling/thinking rules, but forced tool choice is still accepted
	b = body()
	adaptAnthropicBody(b, "claude-opus-4-8", "")
	if b["tool_choice"].(map[string]any)["type"] != "any" || b["temperature"] != nil || b["output_config"] != nil ||
		b["thinking"].(map[string]any)["type"] != "adaptive" {
		t.Errorf("opus 4.8: %v", b)
	}
	// legacy model: untouched
	b = body()
	adaptAnthropicBody(b, "claude-haiku-4-5", "high")
	if b["temperature"] != 0.2 || b["thinking"].(map[string]any)["budget_tokens"] != 4096 || b["output_config"] != nil {
		t.Errorf("legacy model must be left alone: %v", b)
	}
	// a client-supplied effort wins
	b = map[string]any{"output_config": map[string]any{"effort": "low"}}
	adaptAnthropicBody(b, "claude-sonnet-5-5", "max")
	if b["output_config"].(map[string]any)["effort"] != "low" {
		t.Errorf("client effort overridden: %v", b)
	}
}
