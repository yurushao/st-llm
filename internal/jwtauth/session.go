package jwtauth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"stllm/internal/auth"
	"stllm/internal/core"
	"stllm/internal/secure"
)

// Console session tokens.
//
// After an OIDC login the console needs a bearer credential for the management API. Handing it the IdP's
// tokens would tie the console to their lifetime and audience, so the gateway mints its own:
//
//	stsso1.<base64url(JSON claims)>.<base64url(MAC)>
//
// The MAC (HMAC-SHA256, or HMAC-SM3 under the gm suite) is keyed with a subkey derived from
// general.secret_key for this purpose and sso.session_epoch, and covers the prefix and the encoded claims.
// A session is not a capability on its own: on every request the subject is resolved again through
// auth.Service.IdentityFor, so blocking the user or deleting/blocking its teams takes effect immediately.
// All sessions are revoked by changing sso.session_epoch (or secret_key); a single user by blocking it.
const (
	sessionPrefix   = "stsso1."
	maxSessionBytes = 16384
)

type sessionClaims struct {
	Iss    string   `json:"iss"`             // issuer URL the login went through ("stllm-sso:<id>" for enterprise providers)
	Prov   string   `json:"prov,omitempty"`  // enterprise login provider id; empty for OIDC sessions
	Depts  []string `json:"depts,omitempty"` // enterprise logins: the member's departments the configuration refers to
	Sub    string   `json:"sub"`             // gateway user id
	Raw    string   `json:"raw,omitempty"`   // subject as asserted by the IdP
	Email  string   `json:"email,omitempty"`
	Role   string   `json:"role"`
	Teams  []string `json:"teams,omitempty"`
	Models []string `json:"models,omitempty"`
	Iat    int64    `json:"iat"`
	Exp    int64    `json:"exp"`
	Jti    string   `json:"jti"`
}

type sessionSigner struct {
	mac func([]byte) []byte
}

func newSessionSigner(kind, secret, epoch string) (*sessionSigner, error) {
	mac, err := secure.PurposeMAC(kind, secret, "sso-session/"+epoch)
	if err != nil {
		return nil, err
	}
	return &sessionSigner{mac: mac}, nil
}

func (s *sessionSigner) sign(c sessionClaims) (string, error) {
	raw, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	body := sessionPrefix + b64.EncodeToString(raw)
	return body + "." + b64.EncodeToString(s.mac([]byte(body))), nil
}

var (
	errSession        = errors.New("invalid session token")
	errSessionExpired = errors.New("session expired")
)

func (s *sessionSigner) verify(token string, now time.Time) (*sessionClaims, error) {
	if len(token) > maxSessionBytes || !strings.HasPrefix(token, sessionPrefix) || !tokenChars(token) {
		return nil, errSession
	}
	i := strings.LastIndexByte(token, '.')
	if i < len(sessionPrefix) || strings.Count(token, ".") != 2 {
		return nil, errSession
	}
	sig, err := b64.DecodeString(token[i+1:])
	if err != nil || !hmac.Equal(sig, s.mac([]byte(token[:i]))) {
		return nil, errSession
	}
	raw, err := b64.DecodeString(token[len(sessionPrefix):i])
	if err != nil {
		return nil, errSession
	}
	var c sessionClaims
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, errSession
	}
	if c.Sub == "" || c.Exp == 0 || time.Unix(c.Iat, 0).After(now.Add(time.Minute)) {
		return nil, errSession
	}
	if !now.Before(time.Unix(c.Exp, 0)) {
		return nil, errSessionExpired
	}
	return &c, nil
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return b64.EncodeToString(b), nil
}

// mintSession issues a session for a principal that just completed the OIDC login.
func (a *Authenticator) mintSession(is *issuer, p *auth.ExternalPrincipal, now time.Time) (string, time.Time, error) {
	jti := make([]byte, 12)
	if _, err := rand.Read(jti); err != nil {
		return "", time.Time{}, err
	}
	exp := now.Add(a.cfg.SSO.SessionTTL.D())
	raw, _ := p.Metadata["jwt_sub"].(string)
	email, _ := p.Metadata["email"].(string)
	models := p.Models
	tok, err := a.sess.sign(sessionClaims{
		Iss: is.cfg.Issuer, Sub: p.UserID, Raw: raw, Email: email, Role: p.Role, Teams: p.Teams, Models: models,
		Iat: now.Unix(), Exp: exp.Unix(), Jti: hex.EncodeToString(jti),
	})
	return tok, exp, err
}

func (a *Authenticator) authenticateSession(ctx context.Context, token string) (*auth.Identity, error) {
	bad := core.ErrUnauthorized("会话令牌无效或已过期, 请重新登录 (invalid or expired session)")
	c, err := a.sess.verify(token, a.d.Now())
	if errors.Is(err, errSessionExpired) {
		return nil, expiredError("会话已过期, 请重新登录 (session expired)")
	}
	if err != nil {
		return nil, bad
	}
	if c.Prov != "" || strings.HasPrefix(c.Iss, providerIssPrefix) {
		return a.authenticateProviderSession(ctx, c)
	}
	is := a.v.byIss[c.Iss]
	if is == nil || a.sso == nil || is != a.sso.iss {
		return nil, bad // the issuer was removed from the configuration since the login
	}
	role := core.RoleUser
	if c.Role == core.RoleAdmin || c.Role == core.RoleViewer {
		role = c.Role
	}
	cfg := &is.cfg
	p := &auth.ExternalPrincipal{
		// Same pseudo key hash as the subject's bearer JWTs: one caller, one rate-limit bucket, one report line.
		KeyHash: "jwt:" + is.hash8 + ":" + c.Sub,
		UserID:  c.Sub, Alias: "sso:" + c.Sub, Role: role, Teams: c.Teams, Models: c.Models,
		RPM: cfg.Defaults.RPM, TPM: cfg.Defaults.TPM, MaxParallel: cfg.Defaults.MaxParallel,
		CNOnly: cfg.Defaults.CNOnly, Guardrails: cfg.Defaults.Guardrails,
		IgnoreUnknownTeams: cfg.Teams.Unknown == "ignore", RequireTeam: *cfg.Teams.Require, RequireUser: cfg.Users.Require,
		Metadata: map[string]any{"auth": "sso_session", "jwt_issuer": cfg.Name, "jwt_sub": c.Raw, "session_id": c.Jti},
	}
	if c.Email != "" {
		p.Metadata["email"] = c.Email
	}
	return a.identity(ctx, is, p, teamHint(ctx))
}
