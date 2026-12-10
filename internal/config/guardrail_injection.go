package config

// GuardrailInjection holds the settings of `type: prompt_injection` (internal/guardrail/injection.go),
// a local rule-based detector of prompt-injection and jailbreak attempts, and the `decode` option that
// the local guardrails share.
type GuardrailInjection struct {
	// Sensitivity: low | medium (default) | high. Higher flags more, including more benign text.
	Sensitivity string `yaml:"sensitivity"`
	// Sources lists the origins of text to scan: user, assistant, tool, document, transcript
	// (default: user, tool, document, transcript). System prompts and model output are never scanned.
	Sources []string `yaml:"sources"`
	// DisableRules switches off built-in rules by id (see guardrail.InjectionRules).
	DisableRules []string `yaml:"disable_rules"`
	// Decode lists the encodings whose decoded form is inspected too: base64, base32, hex, url,
	// unicode_escape, all, none. Default for prompt_injection: base64 and url; for pii, keyword and
	// regex guardrails: none.
	Decode []string `yaml:"decode"`
}
