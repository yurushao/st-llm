package config

import (
	"fmt"
	"net/url"
	"regexp"
	"stllm/internal/core"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// StringList accepts a YAML scalar or a sequence of scalars.
type StringList []string

func (l *StringList) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		if strings.TrimSpace(n.Value) == "" {
			*l = nil
			return nil
		}
		*l = StringList{n.Value}
		return nil
	case yaml.SequenceNode:
		var out []string
		if err := n.Decode(&out); err != nil {
			return err
		}
		*l = out
		return nil
	}
	return fmt.Errorf("line %d: 需要字符串或字符串列表", n.Line)
}

// JWTAuth configures enterprise single sign-on: JWT bearer authentication against one or more OIDC issuers
// (data plane + management API) and OIDC login for the admin console.
type JWTAuth struct {
	// Enabled defaults to true when at least one issuer is configured.
	Enabled *bool       `yaml:"enabled"`
	Issuers []JWTIssuer `yaml:"issuers"`
	// TokenCacheSize bounds the cache of recently verified tokens (keyed by a hash of the token). Default
	// 10000; a negative value disables the cache (every request re-verifies the signature).
	TokenCacheSize int `yaml:"token_cache_size"`
	// TokenCacheTTL caps how long a verified token is trusted without re-verifying its signature (never
	// beyond its exp). Default 5m. It is also the worst-case delay before a key removed from the IdP's JWKS
	// stops being honoured for already-seen tokens.
	TokenCacheTTL Duration `yaml:"token_cache_ttl"`
	SSO           JWTSSO   `yaml:"sso"`
}

// On reports whether JWT authentication is active.
func (j *JWTAuth) On() bool {
	if j.Enabled != nil {
		return *j.Enabled && len(j.Issuers) > 0
	}
	return len(j.Issuers) > 0
}

// JWTIssuer is one trusted token issuer with its own keys, audience and claim mapping.
type JWTIssuer struct {
	Name   string `yaml:"name"`   // label used in logs/audit and by sso.issuer; defaults to the issuer host
	Issuer string `yaml:"issuer"` // exact value of the iss claim
	// JWKSURI is the key set URL. When empty it is discovered from <issuer>/.well-known/openid-configuration.
	JWKSURI  string     `yaml:"jwks_uri"`
	Audience StringList `yaml:"audience"` // required: the token's aud must contain at least one of these
	// Algorithms is the signature allow-list. Default: RS256, RS384, RS512, ES256, ES384, PS256, EdDSA.
	// "none" and HS* are never accepted.
	Algorithms []string `yaml:"algorithms"`
	Leeway     Duration `yaml:"leeway"` // clock skew tolerance for exp/nbf/iat, default 60s, max 5m
	// MaxTokenLifetime rejects tokens whose exp-iat (or exp-now when iat is absent) exceeds it. Default 24h.
	MaxTokenLifetime Duration `yaml:"max_token_lifetime"`
	MaxTokenBytes    int      `yaml:"max_token_bytes"` // default 8192, max 65536
	// RequireKid (default true) rejects tokens without a kid header. When false a kid-less token is accepted
	// only if exactly one key of the set fits its algorithm.
	RequireKid *bool `yaml:"require_kid"`
	// AllowInsecureHTTP permits http:// issuer/JWKS/token endpoints (internal test IdPs only).
	AllowInsecureHTTP bool `yaml:"allow_insecure_http"`

	JWKSCacheTTL           Duration `yaml:"jwks_cache_ttl"`            // default 1h
	JWKSMaxStale           Duration `yaml:"jwks_max_stale"`            // keep serving the last good key set this long past its TTL when the IdP is down; default 24h
	JWKSMinRefreshInterval Duration `yaml:"jwks_min_refresh_interval"` // minimum gap between key set fetches (unknown-kid flood protection); default 30s
	HTTPTimeout            Duration `yaml:"http_timeout"`              // default 5s

	RequiredClaims []JWTClaimRule `yaml:"required_claims"`
	RequiredScopes []string       `yaml:"required_scopes"` // every listed scope must be in the scope/scp claim
	AllowedClients []string       `yaml:"allowed_clients"` // when set, azp (or client_id) must be one of these

	// UserIDPrefix is prepended to the mapped user id. With several issuers the prefixes must differ so that
	// two IdPs can never produce the same stllm user id.
	UserIDPrefix string `yaml:"user_id_prefix"`

	Claims   JWTClaims   `yaml:"claims"`
	Teams    JWTTeams    `yaml:"teams"`
	Roles    JWTRoles    `yaml:"roles"`
	Defaults JWTDefaults `yaml:"defaults"`
	Users    JWTUsers    `yaml:"users"`
}

// JWTClaimRule requires a claim to be present (Values empty) or to hold one of Values.
type JWTClaimRule struct {
	Claim  string     `yaml:"claim"` // dot-notation path
	Values StringList `yaml:"values"`
}

// JWTClaims names the claims (dot-notation paths for nested objects) identities are built from.
type JWTClaims struct {
	UserID  string `yaml:"user_id"`  // default "sub"
	Email   string `yaml:"email"`    // default "email"
	Teams   string `yaml:"teams"`    // e.g. "groups" or "team_id"; string or array of strings. Empty = no team binding
	Role    string `yaml:"role"`     // e.g. "realm_access.roles" or "roles"; string or array of strings
	Models  string `yaml:"models"`   // optional array claim restricting the models of this token
	EndUser string `yaml:"end_user"` // optional claim recorded as the end user of every request
}

// JWTTeams maps IdP groups to stllm teams.
type JWTTeams struct {
	// Map translates claim values to team ids. Values not in the map are considered only when ClaimPrefix
	// matches (or when both Map and ClaimPrefix are empty: then every value is a team id as is).
	Map map[string]string `yaml:"map"`
	// ClaimPrefix selects the claim values that denote teams; the prefix is stripped (e.g. "/llm-").
	ClaimPrefix string `yaml:"claim_prefix"`
	IDPrefix    string `yaml:"id_prefix"` // prepended to team ids derived from (unmapped) claim values
	// Unknown decides what happens when a mapped team does not exist in stllm:
	// "reject" (default) | "ignore" | "auto_create".
	Unknown string `yaml:"unknown"`
	// Require rejects tokens that end up bound to no team. Default: true when claims.teams is set.
	Require *bool `yaml:"require"`
	// Header lets the caller pick one of its teams per request (value: team id or alias). Default
	// "X-Stllm-Team"; "x-litellm-team-id" is always accepted as well.
	Header string `yaml:"header"`
	// AutoCreate holds the defaults for teams created when unknown: auto_create.
	AutoCreate JWTTeamDefaults `yaml:"auto_create"`
}

type JWTTeamDefaults struct {
	Models         []string `yaml:"models"`
	MaxBudget      *float64 `yaml:"max_budget"`
	BudgetDuration string   `yaml:"budget_duration"`
	RPM            int64    `yaml:"rpm"`
	TPM            int64    `yaml:"tpm"`
	CNOnly         bool     `yaml:"cn_only"`
}

// JWTRoles maps role-claim values and scopes to stllm roles. The master role cannot be granted.
type JWTRoles struct {
	Admin        []string `yaml:"admin"`         // role-claim values that grant admin
	Viewer       []string `yaml:"viewer"`        // role-claim values that grant viewer
	AdminScopes  []string `yaml:"admin_scopes"`  // scopes that grant admin
	ViewerScopes []string `yaml:"viewer_scopes"` // scopes that grant viewer
	Default      string   `yaml:"default"`       // "user" (default) | "viewer"
}

// JWTDefaults are the limits applied to every identity of the issuer (there is no key record to carry them).
type JWTDefaults struct {
	Models      []string `yaml:"models"` // model allow-list; a models claim can only narrow it
	RPM         int64    `yaml:"rpm"`
	TPM         int64    `yaml:"tpm"`
	MaxParallel int      `yaml:"max_parallel_requests"`
	CNOnly      bool     `yaml:"cn_only"`
	Guardrails  []string `yaml:"guardrails"`
	// ModelMaxBudget limits what one subject may spend per model group, like a key's model_max_budget:
	// {"<model group>": {budget_limit: <CNY>, time_period: "1d"}} (time_period empty = lifetime).
	ModelMaxBudget map[string]core.ModelBudget `yaml:"model_max_budget"`
}

// JWTUsers controls provisioning of user records for JWT subjects.
type JWTUsers struct {
	// AutoCreate inserts a user record on first sight (audit-logged). Off by default: unknown subjects are
	// then served without a user record (no personal budget) unless Require is set.
	AutoCreate bool `yaml:"auto_create"`
	// Require rejects subjects that have no user record (and are not auto-created).
	Require        bool     `yaml:"require"`
	MaxBudget      *float64 `yaml:"max_budget"`      // personal budget of auto-created users (CNY)
	BudgetDuration string   `yaml:"budget_duration"` // e.g. 1mo
}

// JWTSSO configures OIDC login (authorization code + PKCE) for the admin console.
type JWTSSO struct {
	Enabled      bool   `yaml:"enabled"`
	Issuer       string `yaml:"issuer"` // name (or issuer URL) of the entry in issuers; default: the only issuer
	ClientID     string `yaml:"client_id"`
	ClientSecret string `yaml:"client_secret"` // empty for public clients (PKCE only)
	// RedirectURL is the externally visible callback URL registered at the IdP, e.g.
	// https://llm.example.com/sso/callback. Required (never derived from the Host header).
	RedirectURL string   `yaml:"redirect_url"`
	Scopes      []string `yaml:"scopes"` // default [openid, profile, email]
	// TokenAuthMethod: client_secret_basic (default with a secret) | client_secret_post | none.
	TokenAuthMethod string   `yaml:"token_auth_method"`
	SessionTTL      Duration `yaml:"session_ttl"` // lifetime of the console session token; default 1h, max 12h
	// SessionEpoch is mixed into the session signing key: change it to revoke every outstanding session.
	SessionEpoch string `yaml:"session_epoch"`
}

var (
	jwtAlgs       = map[string]bool{"RS256": true, "RS384": true, "RS512": true, "ES256": true, "ES384": true, "PS256": true, "EdDSA": true}
	jwtIDPrefixRe = regexp.MustCompile(`^[A-Za-z0-9_.:@-]{0,32}$`)
)

// DefaultJWTAlgorithms is the signature allow-list used when an issuer does not set one.
var DefaultJWTAlgorithms = []string{"RS256", "RS384", "RS512", "ES256", "ES384", "PS256", "EdDSA"}

func (j *JWTAuth) applyDefaults() {
	if j.TokenCacheSize == 0 {
		j.TokenCacheSize = 10000
	}
	if j.TokenCacheTTL == 0 {
		j.TokenCacheTTL = Duration(5 * time.Minute)
	}
	for i := range j.Issuers {
		is := &j.Issuers[i]
		is.Issuer = strings.TrimSpace(is.Issuer)
		if is.Name == "" {
			if u, err := url.Parse(is.Issuer); err == nil && u.Host != "" {
				is.Name = u.Host
			} else {
				is.Name = fmt.Sprintf("issuer-%d", i)
			}
		}
		if len(is.Algorithms) == 0 {
			is.Algorithms = append([]string(nil), DefaultJWTAlgorithms...)
		}
		if is.Leeway == 0 {
			is.Leeway = Duration(60 * time.Second)
		}
		if is.MaxTokenLifetime == 0 {
			is.MaxTokenLifetime = Duration(24 * time.Hour)
		}
		if is.MaxTokenBytes == 0 {
			is.MaxTokenBytes = 8192
		}
		if is.RequireKid == nil {
			t := true
			is.RequireKid = &t
		}
		if is.JWKSCacheTTL == 0 {
			is.JWKSCacheTTL = Duration(time.Hour)
		}
		if is.JWKSMaxStale == 0 {
			is.JWKSMaxStale = Duration(24 * time.Hour)
		}
		if is.JWKSMinRefreshInterval == 0 {
			is.JWKSMinRefreshInterval = Duration(30 * time.Second)
		}
		if is.HTTPTimeout == 0 {
			is.HTTPTimeout = Duration(5 * time.Second)
		}
		if is.Claims.UserID == "" {
			is.Claims.UserID = "sub"
		}
		if is.Claims.Email == "" {
			is.Claims.Email = "email"
		}
		if is.Teams.Unknown == "" {
			is.Teams.Unknown = "reject"
		}
		if is.Teams.Require == nil {
			req := is.Claims.Teams != ""
			is.Teams.Require = &req
		}
		if is.Teams.Header == "" {
			is.Teams.Header = "X-Stllm-Team"
		}
		if is.Roles.Default == "" {
			is.Roles.Default = "user"
		}
	}
	s := &j.SSO
	if len(s.Scopes) == 0 {
		s.Scopes = []string{"openid", "profile", "email"}
	}
	if s.SessionTTL == 0 {
		s.SessionTTL = Duration(time.Hour)
	}
	if s.TokenAuthMethod == "" {
		s.TokenAuthMethod = "client_secret_basic"
		if s.ClientSecret == "" {
			s.TokenAuthMethod = "none"
		}
	}
	if s.Issuer == "" && len(j.Issuers) == 1 {
		s.Issuer = j.Issuers[0].Name
	}
}

func jwtURL(field, raw string, allowHTTP bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return fmt.Errorf("%s 不是合法的 URL", field)
	}
	if u.Scheme != "https" && !(allowHTTP && u.Scheme == "http") {
		return fmt.Errorf("%s 必须使用 https (仅内网测试可设置 allow_insecure_http: true)", field)
	}
	if u.Fragment != "" {
		return fmt.Errorf("%s 不能包含 # 片段", field)
	}
	return nil
}

func (j *JWTAuth) validate() error {
	if j.Enabled != nil && *j.Enabled && len(j.Issuers) == 0 {
		return fmt.Errorf("jwt_auth.enabled 为 true 时必须至少配置一个 issuers")
	}
	if j.TokenCacheTTL.D() < 0 || j.TokenCacheTTL.D() > time.Hour {
		return fmt.Errorf("jwt_auth.token_cache_ttl 必须在 0 到 1h 之间")
	}
	names, issuers, prefixes := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for i := range j.Issuers {
		is := &j.Issuers[i]
		at := fmt.Sprintf("jwt_auth.issuers[%d] (%s)", i, is.Name)
		if is.Issuer == "" {
			return fmt.Errorf("%s: 缺少 issuer", at)
		}
		if is.JWKSURI == "" {
			if err := jwtURL("issuer", is.Issuer, is.AllowInsecureHTTP); err != nil {
				return fmt.Errorf("%s: 未设置 jwks_uri 时 %w", at, err)
			}
		} else if err := jwtURL("jwks_uri", is.JWKSURI, is.AllowInsecureHTTP); err != nil {
			return fmt.Errorf("%s: %w", at, err)
		}
		for model, mb := range is.Defaults.ModelMaxBudget {
			if model == "" || mb.BudgetLimit < 0 || !validSpan(mb.TimePeriod) {
				return fmt.Errorf("%s: defaults.model_max_budget[%s] 无效 (budget_limit >= 0, time_period 形如 1d / 30d / 1mo)", at, model)
			}
		}
		if names[is.Name] || issuers[is.Issuer] {
			return fmt.Errorf("%s: name / issuer 重复", at)
		}
		names[is.Name], issuers[is.Issuer] = true, true
		if !jwtIDPrefixRe.MatchString(is.UserIDPrefix) || !jwtIDPrefixRe.MatchString(is.Teams.IDPrefix) {
			return fmt.Errorf("%s: user_id_prefix / teams.id_prefix 只能包含字母、数字和 _ . : @ - , 且不超过 32 个字符", at)
		}
		if prefixes[is.UserIDPrefix] {
			return fmt.Errorf("%s: 配置多个 issuer 时各自的 user_id_prefix 必须不同 (防止不同身份源的 sub 相互冒充)", at)
		}
		prefixes[is.UserIDPrefix] = true
		if len(is.Audience) == 0 {
			return fmt.Errorf("%s: 必须设置 audience (令牌的 aud 必须是签发给本网关的)", at)
		}
		for _, a := range is.Audience {
			if strings.TrimSpace(a) == "" {
				return fmt.Errorf("%s: audience 不能为空字符串", at)
			}
		}
		for _, alg := range is.Algorithms {
			if !jwtAlgs[alg] {
				return fmt.Errorf("%s: 不支持的签名算法 %q (支持 RS256/RS384/RS512/ES256/ES384/PS256/EdDSA; none 与 HS* 永不接受)", at, alg)
			}
		}
		if d := is.Leeway.D(); d < 0 || d > 5*time.Minute {
			return fmt.Errorf("%s: leeway 必须在 0 到 5m 之间", at)
		}
		if is.MaxTokenLifetime.D() < time.Minute {
			return fmt.Errorf("%s: max_token_lifetime 不能小于 1m", at)
		}
		if is.MaxTokenBytes < 512 || is.MaxTokenBytes > 65536 {
			return fmt.Errorf("%s: max_token_bytes 必须在 512 到 65536 之间", at)
		}
		if is.JWKSCacheTTL.D() < time.Minute || is.JWKSMaxStale.D() < 0 || is.JWKSMinRefreshInterval.D() < time.Second ||
			is.HTTPTimeout.D() < 100*time.Millisecond || is.HTTPTimeout.D() > time.Minute {
			return fmt.Errorf("%s: jwks_cache_ttl(>=1m) / jwks_max_stale(>=0) / jwks_min_refresh_interval(>=1s) / http_timeout(100ms~1m) 取值无效", at)
		}
		switch is.Teams.Unknown {
		case "reject", "ignore", "auto_create":
		default:
			return fmt.Errorf("%s: teams.unknown 仅支持 reject / ignore / auto_create", at)
		}
		switch is.Roles.Default {
		case "user", "viewer":
		default:
			return fmt.Errorf("%s: roles.default 仅支持 user 或 viewer (管理员必须通过 roles.admin / admin_scopes 显式映射)", at)
		}
		for _, r := range is.RequiredClaims {
			if r.Claim == "" {
				return fmt.Errorf("%s: required_claims 缺少 claim", at)
			}
		}
		for _, d := range []string{is.Users.BudgetDuration, is.Teams.AutoCreate.BudgetDuration} {
			if d != "" && !jwtSpanRe.MatchString(d) {
				return fmt.Errorf("%s: budget_duration %q 无效 (示例: 1d, 7d, 1mo)", at, d)
			}
		}
		for _, tid := range is.Teams.Map {
			if !jwtTeamIDRe.MatchString(tid) {
				return fmt.Errorf("%s: teams.map 的目标团队 ID %q 无效", at, tid)
			}
		}
	}
	s := &j.SSO
	if !s.Enabled {
		return nil
	}
	if !j.On() {
		return fmt.Errorf("jwt_auth.sso 需要先启用 jwt_auth.issuers")
	}
	var iss *JWTIssuer
	for i := range j.Issuers {
		if j.Issuers[i].Name == s.Issuer || j.Issuers[i].Issuer == s.Issuer {
			iss = &j.Issuers[i]
		}
	}
	if iss == nil {
		return fmt.Errorf("jwt_auth.sso.issuer %q 不在 jwt_auth.issuers 中", s.Issuer)
	}
	if err := jwtURL("issuer", iss.Issuer, iss.AllowInsecureHTTP); err != nil {
		return fmt.Errorf("jwt_auth.sso: 控制台单点登录需要可发现的 OIDC issuer: %w", err)
	}
	if s.ClientID == "" {
		return fmt.Errorf("jwt_auth.sso.client_id 不能为空")
	}
	if err := jwtURL("jwt_auth.sso.redirect_url", s.RedirectURL, iss.AllowInsecureHTTP); err != nil {
		return err
	}
	switch s.TokenAuthMethod {
	case "client_secret_basic", "client_secret_post":
		if s.ClientSecret == "" {
			return fmt.Errorf("jwt_auth.sso.token_auth_method=%s 需要 client_secret", s.TokenAuthMethod)
		}
	case "none":
	default:
		return fmt.Errorf("jwt_auth.sso.token_auth_method 仅支持 client_secret_basic / client_secret_post / none")
	}
	if d := s.SessionTTL.D(); d < time.Minute || d > 12*time.Hour {
		return fmt.Errorf("jwt_auth.sso.session_ttl 必须在 1m 到 12h 之间")
	}
	hasOpenID := false
	for _, sc := range s.Scopes {
		hasOpenID = hasOpenID || sc == "openid"
	}
	if !hasOpenID {
		return fmt.Errorf("jwt_auth.sso.scopes 必须包含 openid")
	}
	return nil
}

var (
	jwtSpanRe   = regexp.MustCompile(`^[1-9][0-9]*(s|m|h|d|w|mo)$`)
	jwtTeamIDRe = regexp.MustCompile(`^[A-Za-z0-9_.:@-]{1,128}$`)
)

// validSpan accepts "" or a positive span such as 30s, 15m, 12h, 7d, 2w, 1mo.
func validSpan(s string) bool {
	if s == "" {
		return true
	}
	for _, unit := range []string{"mo", "s", "m", "h", "d", "w"} {
		if num, ok := strings.CutSuffix(strings.ToLower(strings.TrimSpace(s)), unit); ok && num != "" {
			n := 0
			for _, c := range num {
				if c < '0' || c > '9' || n > 1_000_000 {
					return false
				}
				n = n*10 + int(c-'0')
			}
			return n > 0
		}
	}
	return false
}
