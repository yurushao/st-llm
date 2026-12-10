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
	for _, name := range []string{"STLLM_DINGTALK_CLIENT_SECRET", "STLLM_FEISHU_APP_SECRET", "STLLM_WECOM_APP_SECRET"} {
		t.Setenv(name, "secret-of-"+name)
	}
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
	// The enterprise login examples load too, with secrets from the environment and the public endpoints.
	p := j.SSO.Providers
	if len(p.Enabled()) != 3 || !j.ProvidersOn() || p.DingTalk.ClientSecret != "secret-of-STLLM_DINGTALK_CLIENT_SECRET" ||
		p.Feishu.ClientSecret != "secret-of-STLLM_FEISHU_APP_SECRET" || p.WeCom.ClientSecret != "secret-of-STLLM_WECOM_APP_SECRET" ||
		p.DingTalk.UserID != "unionid" || p.DingTalk.Roles.AdminDepartments[0] != "1001" || p.DingTalk.Teams.Map["1002"] != "team-rd" ||
		p.DingTalk.Users.AutoCreate || !p.DingTalk.Lookup() || p.DingTalk.LegacyAPIBaseURL != "https://oapi.dingtalk.com" ||
		p.Feishu.UserID != "union_id" || p.Feishu.APIBaseURL != "https://open.feishu.cn" || p.Feishu.DepartmentIDType != "open_department_id" ||
		p.WeCom.CorpID != "wwxxxxxxxxxxxxxxxx" || p.WeCom.AgentID != "1000002" || p.WeCom.Roles.AdminUsers[0] != "zhangsan" || p.WeCom.UserIDPrefix != "wecom:" {
		t.Fatalf("example providers: %+v", p)
	}
}

// Enterprise login providers work without any OIDC issuer, and never turn bearer JWT authentication on.
func TestSSOProvidersWithoutIssuers(t *testing.T) {
	const head = "general:\n  master_key: sk-master-test-key-0123456789\njwt_auth:\n"
	const wecom = "  sso:\n    providers:\n      wecom: { enabled: true, corp_id: ww1, agent_id: 1000002, client_secret: s3cret-s3cret, redirect_url: \"https://gw.example/sso/callback/wecom\" }\n"
	cfg, err := Parse([]byte(head + wecom))
	if err != nil {
		t.Fatal(err)
	}
	j := cfg.JWTAuth
	if j.On() || !j.ProvidersOn() || !j.Active() || j.SSO.Enabled || j.SSO.SessionTTL.D() != time.Hour {
		t.Fatalf("providers only: on=%v providers=%v active=%v", j.On(), j.ProvidersOn(), j.Active())
	}
	// enabled: true is satisfied by a provider; enabled: false switches everything off.
	if _, err := Parse([]byte(head + "  enabled: true\n" + wecom)); err != nil {
		t.Fatalf("enabled: true with a provider: %v", err)
	}
	off, err := Parse([]byte(head + "  enabled: false\n" + wecom))
	if err != nil || off.JWTAuth.Active() {
		t.Fatalf("enabled: false: %v", err)
	}
	// A disabled provider is not validated and changes nothing.
	idle, err := Parse([]byte(head + "  sso:\n    providers:\n      feishu: { enabled: false }\n"))
	if err != nil || idle.JWTAuth.Active() {
		t.Fatalf("disabled provider: %v", err)
	}
	// Still an error: enabled with nothing to enable, and the OIDC login without an issuer.
	for _, bad := range []string{head + "  enabled: true\n", head + "  sso: { enabled: true, client_id: x, redirect_url: \"https://gw.example/sso/callback\" }\n"} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Fatalf("accepted: %s", bad)
		}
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
