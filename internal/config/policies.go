package config

// Guardrail policies defined in the configuration file (LiteLLM: `policies` / `policy_attachments`). They
// are read-only through the /policies API (definition_location "config") and are always "in force": the
// configuration file has no draft or published versions. See internal/policy for the semantics.

// Policy is one entry of `policies:` (the map key is the policy name).
type Policy struct {
	Description string           `yaml:"description"`
	Inherit     string           `yaml:"inherit"`
	Guardrails  PolicyGuardrails `yaml:"guardrails"`
	Condition   *PolicyCondition `yaml:"condition"`
}

// PolicyGuardrails lists the guardrails a policy adds to, and removes from, what it inherits.
type PolicyGuardrails struct {
	Add    []string `yaml:"add"`
	Remove []string `yaml:"remove"`
}

// PolicyCondition limits a policy to some models.
type PolicyCondition struct {
	// Model is one pattern or a list: a model name, or an RE2 regular expression that must match the whole
	// name.
	Model StringList `yaml:"model"`
}

// PolicyAttachment is one entry of `policy_attachments:`.
type PolicyAttachment struct {
	Policy   string   `yaml:"policy"`
	Scope    string   `yaml:"scope"` // "*" = every request
	Teams    []string `yaml:"teams"`
	Keys     []string `yaml:"keys"`
	Models   []string `yaml:"models"`
	Tags     []string `yaml:"tags"`
	Priority *int     `yaml:"priority"`
	Default  bool     `yaml:"default"`
}
