package config

import (
	"os"
	"strings"
	"testing"
	"time"
)

// The commented jwt_auth block of config.example.yaml must be a working configuration once uncommented.
func TestExampleJWTBlockIsValid(t *testing.T) {
	raw, err := os.ReadFile("../../config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	_, block, found := strings.Cut(string(raw), "\n# jwt_auth:\n")
	if !found {
		t.Fatal("config.example.yaml has no commented jwt_auth block")
	}
	var b strings.Builder
	b.WriteString("general:\n  master_key: sk-master-test-key-0123456789\njwt_auth:\n")
	for _, line := range strings.Split(block, "\n") {
		line = strings.TrimPrefix(line, "#")
		b.WriteString(strings.TrimPrefix(line, " ") + "\n")
	}
	t.Setenv("STLLM_OIDC_CLIENT_SECRET", "example-secret")
	cfg, err := Parse([]byte(b.String()))
	if err != nil {
		t.Fatalf("uncommented example does not load: %v\n%s", err, b.String())
	}
	j := cfg.JWTAuth
	if !j.On() || len(j.Issuers) != 1 || !j.SSO.Enabled {
		t.Fatalf("example: on=%v issuers=%d sso=%v", j.On(), len(j.Issuers), j.SSO.Enabled)
	}
	is := j.Issuers[0]
	if is.Name != "keycloak" || is.Audience[0] != "stllm" || is.Claims.Teams != "groups" || is.Claims.Role != "realm_access.roles" ||
		is.Teams.ClaimPrefix != "/llm/" || is.Teams.Unknown != "reject" || !*is.Teams.Require || is.Roles.Admin[0] != "stllm-admin" ||
		is.Defaults.RPM != 60 || is.Users.AutoCreate || len(is.Algorithms) != 1 {
		t.Fatalf("example issuer: %+v", is)
	}
	if j.SSO.ClientSecret != "example-secret" || j.SSO.Issuer != "keycloak" || j.SSO.SessionTTL.D() != time.Hour || j.SSO.TokenAuthMethod != "client_secret_basic" {
		t.Fatalf("example sso: %+v", j.SSO)
	}
}

func TestJWTDefaults(t *testing.T) {
	cfg, err := Parse([]byte("general:\n  master_key: sk-master-test-key-0123456789\njwt_auth:\n  issuers:\n    - issuer: https://idp.example/realms/x\n      audience: stllm\n"))
	if err != nil {
		t.Fatal(err)
	}
	is := cfg.JWTAuth.Issuers[0]
	if is.Name != "idp.example" || len(is.Audience) != 1 || len(is.Algorithms) != 7 || is.Leeway.D() != time.Minute ||
		is.MaxTokenLifetime.D() != 24*time.Hour || is.MaxTokenBytes != 8192 || !*is.RequireKid || is.JWKSCacheTTL.D() != time.Hour ||
		is.JWKSMinRefreshInterval.D() != 30*time.Second || is.Claims.UserID != "sub" || is.Teams.Unknown != "reject" || *is.Teams.Require ||
		is.Roles.Default != "user" || is.Users.AutoCreate || is.AllowInsecureHTTP {
		t.Fatalf("defaults: %+v", is)
	}
	if cfg.JWTAuth.TokenCacheSize != 10000 || cfg.JWTAuth.TokenCacheTTL.D() != 5*time.Minute || cfg.JWTAuth.SSO.Enabled {
		t.Fatalf("top-level defaults: %+v", cfg.JWTAuth)
	}
	// Absent block: off, and the rest of the configuration is unaffected.
	off, err := Parse([]byte("general:\n  master_key: sk-master-test-key-0123456789\n"))
	if err != nil || off.JWTAuth.On() {
		t.Fatalf("jwt_auth must be off by default: %v", err)
	}
}
