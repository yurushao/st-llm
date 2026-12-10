package secure

import "regexp"

const redacted = "[REDACTED]"

// Names whose values are secrets when they appear as key=value pairs or JSON members.
const secretNames = `api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|` +
	`client[_-]?secret|secret[_-]?key|master[_-]?key|access[_-]?key[_-]?secret|secret|password|passwd|pwd|` +
	`token|signature|sig|key`

var redactRules = []struct {
	re   *regexp.Regexp
	repl string
}{
	// PEM private key blocks (or just the header when the block is cut off).
	{regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----)?`), "[REDACTED PRIVATE KEY]"},
	// "Bearer xxx" / "Basic xxx" anywhere.
	{regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{4,}`), "$1 " + redacted},
	// Credential-carrying headers in "Name: value", "Name=value" or JSON form.
	{regexp.MustCompile(`(?i)\b((?:proxy-)?authorization|x-api-key|api-key|x-goog-api-key|ocp-apim-subscription-key|x-auth-token|set-cookie|cookie)("?\s*[:=]\s*"?)(?:(?:bearer|basic) \[REDACTED\]|[^\s"',;]+)`), "$1$2" + redacted},
	// JSON members: "api_key": "..."
	{regexp.MustCompile(`(?i)("(?:` + secretNames + `)"\s*:\s*")[^"]*(")`), "$1" + redacted + "$2"},
	// key=value (query strings, form bodies, DSNs).
	{regexp.MustCompile(`(?i)\b(` + secretNames + `)=[^&\s"'#;,]+`), "$1=" + redacted},
	// URL userinfo passwords: scheme://user:password@host
	{regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]*):[^@\s/]*@`), "$1:" + redacted + "@"},
	// Well-known secret shapes that may appear bare.
	{regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{16,}`), "sk-" + redacted},
	{regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), redacted},
	{regexp.MustCompile(`\bLTAI[A-Za-z0-9]{12,}`), redacted},
	{regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})`), redacted},
	{regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}`), redacted},
	{regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}`), redacted},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`), redacted},
}

// Redact scrubs secrets from arbitrary text destined for logs/error messages: bearer tokens,
// "sk-..." style keys, api-key/x-api-key/authorization header values, key=... / api_key=... query
// params, URL userinfo passwords, plus a few well-known bare secret shapes (cloud AKs, JWTs, PEM keys).
// It is best-effort pattern matching: it errs on the side of over-redaction.
func Redact(s string) string {
	if len(s) < 8 {
		return s
	}
	for i := range redactRules {
		s = redactRules[i].re.ReplaceAllString(s, redactRules[i].repl)
	}
	return s
}
