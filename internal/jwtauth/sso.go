package jwtauth

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"stllm/internal/auth"
	"stllm/internal/config"
	"stllm/internal/core"
)

// ssoClient is the OIDC relying party for the console login (authorization code flow with PKCE).
type ssoClient struct {
	cfg config.JWTSSO
	iss *issuer
}

// FlowTTL bounds how long a started login may take to come back.
const FlowTTL = 10 * time.Minute

// LoginFlow is the per-login secret state. The server keeps it in an encrypted, HttpOnly cookie bound to
// the browser that started the login; it is what ties the callback to that browser (login-CSRF defence),
// to the authorization request (PKCE) and to the ID token (nonce).
type LoginFlow struct {
	Type     string `json:"t"` // always flowType; separates this from any other encrypted value
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Exp      int64  `json:"e"`
	// Provider is the enterprise login the flow was started for ("" = the OIDC login). It is part of the
	// sealed cookie, so a flow can only be completed at the callback of the provider it was started at.
	Provider string `json:"p,omitempty"`
}

const flowType = "stllm-sso-flow"

// Valid reports whether the flow is well-formed and not expired.
func (f *LoginFlow) Valid(now time.Time) bool {
	return f != nil && f.Type == flowType && len(f.State) >= 32 && len(f.Nonce) >= 32 && len(f.Verifier) >= 43 &&
		now.Before(time.Unix(f.Exp, 0))
}

// StateMatches compares the state returned by the IdP with the flow's in constant time.
func (f *LoginFlow) StateMatches(state string) bool { return state != "" && constEq(state, f.State) }

// ForProvider reports whether the flow was started for the named provider ("" = the OIDC login).
func (f *LoginFlow) ForProvider(name string) bool {
	return f != nil && len(f.Provider) == len(name) && constEq(f.Provider, name)
}

// LoginResult is a completed console login.
type LoginResult struct {
	SessionToken string
	Expires      time.Time
	Identity     *auth.Identity
	Subject      string // gateway user id
}

// SSOEnabled reports whether console login through the identity provider is configured.
func (a *Authenticator) SSOEnabled() bool { return a != nil && a.sso != nil }

// SSORedirectURL returns the configured callback URL (its scheme and path drive the cookie attributes).
func (a *Authenticator) SSORedirectURL() string {
	if a.sso == nil {
		return ""
	}
	return a.sso.cfg.RedirectURL
}

func ssoUnavailable(err error) error {
	e := core.NewError(http.StatusServiceUnavailable, core.CodeInternal, "身份提供方暂时不可用, 请稍后重试 (identity provider unavailable)")
	e.RetryAfter, e.Cause = failBackoff, err
	return e
}

// BeginLogin starts an authorization-code login and returns the IdP URL to redirect the browser to.
func (a *Authenticator) BeginLogin(ctx context.Context) (string, *LoginFlow, error) {
	if a.sso == nil {
		return "", nil, core.ErrNotFound("未启用单点登录")
	}
	s := a.sso
	d, err := s.iss.keys.discover(ctx)
	if err != nil {
		return "", nil, ssoUnavailable(err)
	}
	if err := checkScheme(d.AuthEndpoint, s.iss.cfg.AllowInsecureHTTP); err != nil {
		return "", nil, ssoUnavailable(fmt.Errorf("authorization_endpoint: %v", err))
	}
	flow := &LoginFlow{Type: flowType, Exp: a.d.Now().Add(FlowTTL).Unix()}
	for _, dst := range []*string{&flow.State, &flow.Nonce, &flow.Verifier} {
		if *dst, err = randomToken(32); err != nil {
			return "", nil, core.ErrInternal("生成随机数失败", err)
		}
	}
	challenge := sha256.Sum256([]byte(flow.Verifier))
	u, err := url.Parse(d.AuthEndpoint)
	if err != nil {
		return "", nil, ssoUnavailable(err)
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", s.cfg.ClientID)
	q.Set("redirect_uri", s.cfg.RedirectURL)
	q.Set("scope", strings.Join(s.cfg.Scopes, " "))
	q.Set("state", flow.State)
	q.Set("nonce", flow.Nonce)
	q.Set("code_challenge", b64.EncodeToString(challenge[:]))
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()
	return u.String(), flow, nil
}

// CompleteLogin exchanges the authorization code, validates the ID token with the same verifier that
// guards the API (signature, issuer, audience = client id, expiry, nonce), maps it to a gateway identity
// and, when that identity has a management role, mints a console session.
//
// The caller must already have checked flow.Valid and flow.StateMatches.
func (a *Authenticator) CompleteLogin(ctx context.Context, flow *LoginFlow, code string) (*LoginResult, error) {
	if a.sso == nil {
		return nil, core.ErrNotFound("未启用单点登录")
	}
	s := a.sso
	if !flow.ForProvider("") {
		return nil, core.ErrBadRequest("登录请求无效 (flow/provider mismatch)")
	}
	if code == "" || len(code) > 4096 {
		return nil, core.ErrBadRequest("缺少授权码 (missing code)")
	}
	d, err := s.iss.keys.discover(ctx)
	if err != nil {
		return nil, ssoUnavailable(err)
	}
	if err := checkScheme(d.TokenEndpoint, s.iss.cfg.AllowInsecureHTTP); err != nil {
		return nil, ssoUnavailable(fmt.Errorf("token_endpoint: %v", err))
	}
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", s.cfg.RedirectURL)
	form.Set("code_verifier", flow.Verifier)
	if s.cfg.TokenAuthMethod != "client_secret_basic" {
		form.Set("client_id", s.cfg.ClientID)
	}
	if s.cfg.TokenAuthMethod == "client_secret_post" {
		form.Set("client_secret", s.cfg.ClientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, ssoUnavailable(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if s.cfg.TokenAuthMethod == "client_secret_basic" {
		// RFC 6749 §2.3.1: both parts are form-urlencoded before being used as Basic credentials.
		req.SetBasicAuth(url.QueryEscape(s.cfg.ClientID), url.QueryEscape(s.cfg.ClientSecret))
	}
	res, err := s.iss.client.Do(req)
	if err != nil {
		return nil, ssoUnavailable(err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 256<<10+1))
	if err != nil || len(body) > 256<<10 {
		return nil, ssoUnavailable(errors.New("token endpoint response unreadable or too large"))
	}
	doc, jerr := decodeObject(body)
	if res.StatusCode != http.StatusOK {
		code, _ := doc["error"].(string)
		a.d.Logger.Warn("jwtauth: 授权码兑换失败", "issuer", s.iss.cfg.Name, "status", res.StatusCode, "error", truncateForErr(code))
		if res.StatusCode >= 500 {
			return nil, ssoUnavailable(fmt.Errorf("token endpoint: HTTP %d", res.StatusCode))
		}
		return nil, core.ErrUnauthorized("身份提供方拒绝了本次登录 (authorization code rejected)")
	}
	if jerr != nil {
		return nil, ssoUnavailable(fmt.Errorf("token endpoint response: %v", jerr))
	}
	idToken, _ := doc["id_token"].(string)
	if idToken == "" {
		return nil, core.ErrUnauthorized("身份提供方未返回 ID 令牌 (no id_token; is the openid scope granted?)")
	}
	vt, err := a.v.verify(ctx, idToken, verifyOptions{only: s.iss, audiences: []string{s.cfg.ClientID}, nonce: flow.Nonce, idToken: true})
	if err != nil {
		return nil, toCoreError(err)
	}
	tmpl, err := mapClaims(s.iss, vt.claims)
	if err != nil {
		return nil, toCoreError(err)
	}
	id, err := a.identity(ctx, s.iss, tmpl, "")
	if err != nil {
		return nil, err
	}
	if id.Role != core.RoleAdmin && id.Role != core.RoleViewer {
		return nil, core.ErrForbidden(core.CodePermissionDenied, "该账号没有控制台权限 (no management role)")
	}
	tok, exp, err := a.mintSession(s.iss, tmpl, a.d.Now())
	if err != nil {
		return nil, core.ErrInternal("签发会话失败", err)
	}
	return &LoginResult{SessionToken: tok, Expires: exp, Identity: id, Subject: tmpl.UserID}, nil
}
