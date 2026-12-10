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

// ProvidersOn reports whether at least one enterprise login provider (钉钉 / 飞书 / 企业微信) is active.
// Like issuers, providers are switched off as a whole by jwt_auth.enabled: false.
func (j *JWTAuth) ProvidersOn() bool {
	if j.Enabled != nil && !*j.Enabled {
		return false
	}
	return len(j.SSO.Providers.Enabled()) > 0
}

// Active reports whether the gateway needs an external authenticator at all: for bearer JWTs (On) and/or
// for the console sessions issued by an enterprise login provider. Without issuers no JWT is ever accepted.
func (j *JWTAuth) Active() bool { return j.On() || j.ProvidersOn() }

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
	// Providers are the native enterprise logins (钉钉 / 飞书 / 企业微信). They are independent of Enabled and
	// of issuers: a provider works with no OIDC issuer configured at all.
	Providers SSOProviders `yaml:"providers"`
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
	s.Providers.applyDefaults()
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
	if j.Enabled != nil && *j.Enabled && len(j.Issuers) == 0 && len(j.SSO.Providers.Enabled()) == 0 {
		return fmt.Errorf("jwt_auth.enabled 为 true 时必须至少配置一个 issuers (或启用一个 sso.providers)")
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
	if s.Enabled || len(s.Providers.Enabled()) > 0 {
		if d := s.SessionTTL.D(); d < time.Minute || d > 12*time.Hour {
			return fmt.Errorf("jwt_auth.sso.session_ttl 必须在 1m 到 12h 之间")
		}
	}
	if err := j.validateProviders(); err != nil {
		return err
	}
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

// ---------- enterprise login providers (钉钉 / 飞书 / 企业微信) ----------

// Provider ids, as used in /sso/login?provider=<id>, /sso/callback/<id> and the configuration.
const (
	SSODingTalk = "dingtalk"
	SSOFeishu   = "feishu"
	SSOWeCom    = "wecom"
)

// SSOProviders holds the native console logins. Each one is off unless enabled: true.
type SSOProviders struct {
	DingTalk SSOProvider `yaml:"dingtalk"`
	Feishu   SSOProvider `yaml:"feishu"`
	WeCom    SSOProvider `yaml:"wecom"`
}

// SSOProvider configures one enterprise login. The fields a vendor does not use must stay empty.
//
// Access is fail closed: authenticating at the vendor grants nothing. Only identities matched by one of
// the Roles allow-lists get a console session.
type SSOProvider struct {
	ID      string `yaml:"-"` // dingtalk | feishu | wecom (set by applyDefaults)
	Enabled bool   `yaml:"enabled"`
	Name    string `yaml:"name"` // label of the login button; default 钉钉 / 飞书 / 企业微信

	// ClientID is the app credential: 钉钉 Client ID (原 AppKey), 飞书 App ID. Not used by 企业微信.
	ClientID string `yaml:"client_id"`
	// ClientSecret is 钉钉 Client Secret (原 AppSecret), 飞书 App Secret, 企业微信 应用 Secret.
	ClientSecret string `yaml:"client_secret"`
	// CorpID: 企业微信 CorpID (required). 钉钉 (optional): the organisation users must log in with — the
	// login then asks for the "openid corpid" scope and rejects any other organisation.
	CorpID string `yaml:"corp_id"`
	// AgentID is the 企业微信 application AgentID (required for wecom only).
	AgentID string `yaml:"agent_id"`
	// TenantKey (飞书, optional) pins the tenant: logins whose tenant_key differs are rejected.
	TenantKey string `yaml:"tenant_key"`

	// RedirectURL is the externally visible callback registered at the vendor; it must end with
	// /sso/callback/<provider id>. Required (never derived from the Host header).
	RedirectURL string `yaml:"redirect_url"`
	// AuthURL is the browser-facing authorize / QR login page. Default: the vendor's public endpoint.
	AuthURL string `yaml:"auth_url"`
	// APIBaseURL is the server API base (no trailing slash). Defaults: https://api.dingtalk.com,
	// https://open.feishu.cn, https://qyapi.weixin.qq.com. Override for private deployments / Lark.
	APIBaseURL string `yaml:"api_base_url"`
	// LegacyAPIBaseURL (钉钉 only) is the base of the old "oapi" APIs used for the directory lookup
	// (gettoken, topapi/user/getbyunionid, topapi/v2/user/get). Default https://oapi.dingtalk.com.
	LegacyAPIBaseURL string `yaml:"legacy_api_base_url"`
	// AllowInsecureHTTP permits http:// endpoints and redirect_url (local test servers only).
	AllowInsecureHTTP bool     `yaml:"allow_insecure_http"`
	HTTPTimeout       Duration `yaml:"http_timeout"` // per vendor API call; default 5s
	// Scopes (飞书 only, optional) are requested at the authorize page in addition to the app's defaults.
	Scopes []string `yaml:"scopes"`

	// UserID selects the vendor identifier the gateway user id (and the roles.*_users lists) are built
	// from: 钉钉 unionid (default) | userid; 飞书 union_id (default) | open_id | user_id; 企业微信 userid.
	UserID string `yaml:"user_id"`
	// UserIDPrefix namespaces the gateway user id. Default "<provider id>:"; must be non-empty and unique.
	UserIDPrefix string `yaml:"user_id_prefix"`
	// DirectoryLookup (default true) reads the member's record through the app's own credential after the
	// login: departments, mailbox, and proof that the account is a current member of the organisation.
	// Required for every department based setting and for 钉钉 user_id: userid.
	DirectoryLookup *bool `yaml:"directory_lookup"`
	// DepartmentIDType (飞书 only): open_department_id (default) | department_id.
	DepartmentIDType string `yaml:"department_id_type"`

	Roles    SSOProviderRoles `yaml:"roles"`
	Teams    SSOProviderTeams `yaml:"teams"`
	Users    JWTUsers         `yaml:"users"`    // user record provisioning, same policy as issuers[].users
	Defaults JWTDefaults      `yaml:"defaults"` // limits of the identities of this provider
}

// SSOProviderRoles are the console allow-lists. User entries are values of the identifier selected by
// user_id (without the prefix); department entries are the vendor's department ids the member belongs to
// directly (parent departments are not expanded). admin wins over viewer. Empty lists grant nothing.
type SSOProviderRoles struct {
	AdminUsers        StringList `yaml:"admin_users"`
	AdminDepartments  StringList `yaml:"admin_departments"`
	ViewerUsers       StringList `yaml:"viewer_users"`
	ViewerDepartments StringList `yaml:"viewer_departments"`
}

// SSOProviderTeams maps vendor departments to stllm teams.
type SSOProviderTeams struct {
	Map     map[string]string `yaml:"map"`     // department id -> team id; departments not listed bind no team
	Unknown string            `yaml:"unknown"` // mapped team missing in stllm: reject (default) | ignore
	Require bool              `yaml:"require"` // reject logins that end up bound to no team
}

// Lookup reports whether the directory lookup is on.
func (p *SSOProvider) Lookup() bool { return p.DirectoryLookup == nil || *p.DirectoryLookup }

func (s *SSOProviders) all() []*SSOProvider { return []*SSOProvider{&s.DingTalk, &s.Feishu, &s.WeCom} }

// Enabled returns the enabled providers in display order.
func (s *SSOProviders) Enabled() []*SSOProvider {
	var out []*SSOProvider
	for _, p := range s.all() {
		if p.Enabled {
			out = append(out, p)
		}
	}
	return out
}

type ssoProviderDefaults struct {
	id, name, authURL, apiBase, legacyBase, userID string
	userIDs                                        []string
}

var ssoProviderSpecs = []ssoProviderDefaults{
	{SSODingTalk, "钉钉", "https://login.dingtalk.com/oauth2/auth", "https://api.dingtalk.com", "https://oapi.dingtalk.com", "unionid", []string{"unionid", "userid"}},
	{SSOFeishu, "飞书", "https://accounts.feishu.cn/open-apis/authen/v1/authorize", "https://open.feishu.cn", "", "union_id", []string{"union_id", "open_id", "user_id"}},
	{SSOWeCom, "企业微信", "https://login.work.weixin.qq.com/wwlogin/sso/login", "https://qyapi.weixin.qq.com", "", "userid", []string{"userid"}},
}

func (s *SSOProviders) applyDefaults() {
	for i, p := range s.all() {
		d := ssoProviderSpecs[i]
		p.ID = d.id
		if !p.Enabled {
			continue
		}
		if p.Name == "" {
			p.Name = d.name
		}
		if p.AuthURL == "" {
			p.AuthURL = d.authURL
		}
		if p.APIBaseURL == "" {
			p.APIBaseURL = d.apiBase
		}
		if p.LegacyAPIBaseURL == "" {
			p.LegacyAPIBaseURL = d.legacyBase
		}
		p.APIBaseURL = strings.TrimRight(p.APIBaseURL, "/")
		p.LegacyAPIBaseURL = strings.TrimRight(p.LegacyAPIBaseURL, "/")
		if p.UserID == "" {
			p.UserID = d.userID
		}
		if p.UserIDPrefix == "" {
			p.UserIDPrefix = d.id + ":"
		}
		if p.HTTPTimeout == 0 {
			p.HTTPTimeout = Duration(5 * time.Second)
		}
		if p.ID == SSOFeishu && p.DepartmentIDType == "" {
			p.DepartmentIDType = "open_department_id"
		}
		if p.Teams.Unknown == "" {
			p.Teams.Unknown = "reject"
		}
	}
}

var (
	ssoCredRe   = regexp.MustCompile(`^[A-Za-z0-9_.@-]{1,128}$`)
	ssoDeptRe   = regexp.MustCompile(`^[A-Za-z0-9_.@-]{1,128}$`)
	ssoDigitsRe = regexp.MustCompile(`^[0-9]{1,20}$`)
	ssoScopeRe  = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)
)

// ssoEndpoint validates a vendor endpoint: absolute, https (http only with allow_insecure_http), no
// credentials, no fragment; base URLs additionally carry no query.
func ssoEndpoint(field, raw string, allowHTTP, base bool) error {
	if err := jwtURL(field, raw, allowHTTP); err != nil {
		return err
	}
	if u, _ := url.Parse(raw); base && (u.RawQuery != "" || u.ForceQuery) {
		return fmt.Errorf("%s 不能包含查询参数", field)
	}
	return nil
}

func (j *JWTAuth) validateProviders() error {
	prefixes := map[string]string{}
	for i := range j.Issuers {
		prefixes[j.Issuers[i].UserIDPrefix] = "issuers[" + j.Issuers[i].Name + "]"
	}
	for i, p := range j.SSO.Providers.all() {
		if !p.Enabled {
			continue
		}
		d := ssoProviderSpecs[i]
		at := "jwt_auth.sso.providers." + p.ID
		// ---- credentials ----
		switch p.ID {
		case SSOWeCom:
			if !ssoCredRe.MatchString(p.CorpID) || !ssoDigitsRe.MatchString(p.AgentID) || p.ClientSecret == "" {
				return fmt.Errorf("%s: 必须设置 corp_id (企业 ID)、agent_id (应用 AgentId, 数字) 和 client_secret (应用 Secret)", at)
			}
			if p.ClientID != "" || p.TenantKey != "" {
				return fmt.Errorf("%s: 企业微信不使用 client_id / tenant_key (企业 ID 请填 corp_id)", at)
			}
		default:
			if !ssoCredRe.MatchString(p.ClientID) || p.ClientSecret == "" {
				return fmt.Errorf("%s: 必须设置 client_id 和 client_secret", at)
			}
			if p.AgentID != "" {
				return fmt.Errorf("%s: agent_id 仅用于企业微信", at)
			}
			if p.ID == SSODingTalk && (p.TenantKey != "" || (p.CorpID != "" && !ssoCredRe.MatchString(p.CorpID))) {
				return fmt.Errorf("%s: corp_id 无效, 或设置了仅用于飞书的 tenant_key", at)
			}
			if p.ID == SSOFeishu && (p.CorpID != "" || (p.TenantKey != "" && !ssoCredRe.MatchString(p.TenantKey))) {
				return fmt.Errorf("%s: tenant_key 无效, 或设置了不用于飞书的 corp_id", at)
			}
		}
		if hasCtl(p.ClientSecret) || hasCtl(p.Name) || len(p.Name) > 64 {
			return fmt.Errorf("%s: client_secret / name 含有非法字符或过长", at)
		}
		// ---- endpoints ----
		if err := jwtURL(at+".redirect_url", p.RedirectURL, p.AllowInsecureHTTP); err != nil {
			return err
		}
		if u, _ := url.Parse(p.RedirectURL); !strings.HasSuffix(u.Path, "/sso/callback/"+p.ID) || u.RawQuery != "" {
			return fmt.Errorf("%s.redirect_url 必须以 /sso/callback/%s 结尾且不带查询参数", at, p.ID)
		}
		if err := ssoEndpoint(at+".auth_url", p.AuthURL, p.AllowInsecureHTTP, false); err != nil {
			return err
		}
		if err := ssoEndpoint(at+".api_base_url", p.APIBaseURL, p.AllowInsecureHTTP, true); err != nil {
			return err
		}
		if p.ID == SSODingTalk {
			if err := ssoEndpoint(at+".legacy_api_base_url", p.LegacyAPIBaseURL, p.AllowInsecureHTTP, true); err != nil {
				return err
			}
		} else if p.LegacyAPIBaseURL != "" {
			return fmt.Errorf("%s: legacy_api_base_url 仅用于钉钉", at)
		}
		if t := p.HTTPTimeout.D(); t < 100*time.Millisecond || t > time.Minute {
			return fmt.Errorf("%s: http_timeout 必须在 100ms 到 1m 之间", at)
		}
		for _, sc := range p.Scopes {
			if p.ID != SSOFeishu || !ssoScopeRe.MatchString(sc) {
				return fmt.Errorf("%s: scopes 仅用于飞书, 且每项只能包含字母、数字和 _ . : -", at)
			}
		}
		// ---- identity mapping ----
		okKind := false
		for _, k := range d.userIDs {
			okKind = okKind || k == p.UserID
		}
		if !okKind {
			return fmt.Errorf("%s: user_id 仅支持 %s", at, strings.Join(d.userIDs, " / "))
		}
		if p.UserIDPrefix == "" || !jwtIDPrefixRe.MatchString(p.UserIDPrefix) {
			return fmt.Errorf("%s: user_id_prefix 不能为空, 只能包含字母、数字和 _ . : @ - , 且不超过 32 个字符", at)
		}
		if other, dup := prefixes[p.UserIDPrefix]; dup {
			return fmt.Errorf("%s: user_id_prefix %q 与 %s 重复 (不同身份源的用户 ID 不能相互冒充)", at, p.UserIDPrefix, other)
		}
		prefixes[p.UserIDPrefix] = "sso.providers." + p.ID
		if p.ID == SSOFeishu {
			if p.DepartmentIDType != "open_department_id" && p.DepartmentIDType != "department_id" {
				return fmt.Errorf("%s: department_id_type 仅支持 open_department_id / department_id", at)
			}
		} else if p.DepartmentIDType != "" {
			return fmt.Errorf("%s: department_id_type 仅用于飞书", at)
		}
		r := &p.Roles
		for _, list := range [][]string{r.AdminUsers, r.ViewerUsers} {
			for _, v := range list {
				if v == "" || len(v) > 256 || hasCtl(v) || strings.TrimSpace(v) != v {
					return fmt.Errorf("%s: roles.admin_users / viewer_users 含有空值或非法字符", at)
				}
			}
		}
		for _, list := range [][]string{r.AdminDepartments, r.ViewerDepartments} {
			for _, v := range list {
				if !ssoDeptRe.MatchString(v) {
					return fmt.Errorf("%s: roles.admin_departments / viewer_departments 的部门 ID %q 无效", at, v)
				}
			}
		}
		for dept, tid := range p.Teams.Map {
			if !ssoDeptRe.MatchString(dept) || !jwtTeamIDRe.MatchString(tid) {
				return fmt.Errorf("%s: teams.map 的部门 ID %q 或目标团队 ID %q 无效", at, dept, tid)
			}
		}
		switch p.Teams.Unknown {
		case "reject", "ignore":
		default:
			return fmt.Errorf("%s: teams.unknown 仅支持 reject / ignore", at)
		}
		if p.Teams.Require && len(p.Teams.Map) == 0 {
			return fmt.Errorf("%s: teams.require 需要配置 teams.map", at)
		}
		if !p.Lookup() {
			if len(r.AdminDepartments)+len(r.ViewerDepartments)+len(p.Teams.Map) > 0 {
				return fmt.Errorf("%s: 部门相关配置 (roles.*_departments / teams.map) 需要 directory_lookup: true", at)
			}
			if p.ID == SSODingTalk && p.UserID == "userid" {
				return fmt.Errorf("%s: user_id: userid 需要 directory_lookup: true (通过 unionid 查询 userid)", at)
			}
		}
		if p.Users.BudgetDuration != "" && !jwtSpanRe.MatchString(p.Users.BudgetDuration) {
			return fmt.Errorf("%s: users.budget_duration %q 无效 (示例: 1d, 7d, 1mo)", at, p.Users.BudgetDuration)
		}
		for model, mb := range p.Defaults.ModelMaxBudget {
			if model == "" || mb.BudgetLimit < 0 || !validSpan(mb.TimePeriod) {
				return fmt.Errorf("%s: defaults.model_max_budget[%s] 无效", at, model)
			}
		}
	}
	return nil
}

func hasCtl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}
