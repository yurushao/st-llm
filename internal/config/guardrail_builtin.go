package config

// Built-in agent-control guardrails. Their fields sit directly on the guardrail entry (inline), under the
// names LiteLLM uses in litellm_params, so a definition can be moved between the two gateways unchanged.

// GuardrailToolPermission configures type: tool_permission — allow / deny rules on the tools a request
// declares (stage input, LiteLLM: pre_call) and on the tool calls a model returns (stage output, post_call).
type GuardrailToolPermission struct {
	// Rules are evaluated in order; the first rule that applies decides.
	Rules []GuardrailToolRule `yaml:"rules"`
	// DefaultAction applies when no rule does: "deny" (default; the rules are an allow-list) or "allow".
	DefaultAction string `yaml:"default_action"`
	// OnDisallowedAction: "block" (default; the request is refused with 400) or "rewrite" (the disallowed
	// tool is removed from the request / the disallowed call from the response, with a notice).
	OnDisallowedAction string `yaml:"on_disallowed_action"`
	// ViolationMessageTemplate replaces the default English verdict; placeholders {tool_name}, {rule_id}.
	ViolationMessageTemplate string `yaml:"violation_message_template"`
}

// GuardrailToolRule is one tool_permission rule. At least one of ToolName / ToolType is required.
type GuardrailToolRule struct {
	ID string `yaml:"id"`
	// ToolName is an RE2 regular expression that must match the whole tool name (for a tool without a
	// name, its type). For MCP tools the name is "<server>-<tool>".
	ToolName string `yaml:"tool_name"`
	// ToolType is an RE2 regular expression that must match the whole tool type ("function", "web_search", ...).
	ToolType string `yaml:"tool_type"`
	Decision string `yaml:"decision"` // allow | deny
	// AllowedParamPatterns constrains the arguments of a tool call: argument path ("a.b", "items[]") -> RE2
	// regular expression the whole value must match. Only evaluated on tool calls (stage output, MCP calls).
	AllowedParamPatterns map[string]string `yaml:"allowed_param_patterns"`
}

// GuardrailCodeExecution configures type: block_code_execution — fenced code blocks (and, on requests,
// instructions to execute something) are blocked or masked. A deterministic heuristic, not a classifier.
type GuardrailCodeExecution struct {
	// BlockedLanguages limits detection to these fence tags (aliases js, py, sh, ts are normalised);
	// empty = every fenced code block.
	BlockedLanguages []string `yaml:"blocked_languages"`
	// ConfidenceThreshold in [0, 1] (default 0.5): a block counts when its confidence reaches it.
	ConfidenceThreshold *float64 `yaml:"confidence_threshold"`
	// DetectExecutionIntent (default true): on requests, act only when the text asks to run something and
	// does not only ask for an explanation; a request to run something is blocked even without a code block.
	DetectExecutionIntent *bool `yaml:"detect_execution_intent"`
}

// GuardrailCustomCode configures type: custom_code — a rule written by the administrator in a small,
// sandboxed subset of Python (LiteLLM's custom_code guardrail; see internal/guardrail/rulelang for the
// language and its limits). The code defines apply_guardrail(inputs, request_data, input_type) and returns
// allow(), block(reason), flag(reason) or modify(texts=[...]).
type GuardrailCustomCode struct {
	CustomCode string `yaml:"custom_code"`
	// CustomCodeFile reads the code from a file (configuration file only; never through the API).
	CustomCodeFile string `yaml:"custom_code_file"`
	// CustomCodeTimeout bounds one run (default 100ms, at most 2s). A run that exceeds it, or any other
	// limit, fails the request (fail closed) unless the action is log.
	CustomCodeTimeout Duration `yaml:"custom_code_timeout"`
	// CustomCodeMaxSteps bounds the evaluation steps of one run (default 200000, at most 5000000).
	CustomCodeMaxSteps int `yaml:"custom_code_max_steps"`
}
