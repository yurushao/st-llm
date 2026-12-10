package config

import (
	"strings"
	"testing"
)

func TestRateLimitAlgorithm(t *testing.T) {
	const base = "general: { master_key: sk-master-0123456789abcdef }\n"
	for in, want := range map[string]string{
		"":                                   "sliding", // default
		"rate_limit: { algorithm: sliding }": "sliding",
		"rate_limit: { algorithm: fixed }":   "fixed",
	} {
		cfg, err := Parse([]byte(base + in))
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if cfg.RateLimit.Algorithm != want {
			t.Errorf("%q: algorithm = %q, want %q", in, cfg.RateLimit.Algorithm, want)
		}
	}
	// Strict: no case folding, no aliases, no silent fallback to the default.
	for _, bad := range []string{"Fixed", "fixed-window", "token_bucket", "leaky", "60s", "true"} {
		_, err := Parse([]byte(base + "rate_limit: { algorithm: " + bad + " }"))
		if err == nil || !strings.Contains(err.Error(), "rate_limit.algorithm") {
			t.Errorf("algorithm %q: want a rate_limit.algorithm error, got %v", bad, err)
		}
	}
}
