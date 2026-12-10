package jwtauth

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"

	"stllm/internal/auth"
	"stllm/internal/config"
	"stllm/internal/core"
)

// Native console login for 钉钉 (DingTalk), 飞书 (Feishu/Lark) and 企业微信 (WeCom).
//
// These vendors are not OIDC providers: the browser comes back with a one-time code, and the gateway turns
// it into an identity by calling the vendor's server API with the application's own credentials. The
// vendor specific calls live in enterprise_dingtalk.go, enterprise_feishu.go and enterprise_wecom.go, each
// next to the documentation page it was written from. This file holds what they share: the bounded HTTP
// client, the cache of application access tokens, the mapping from a vendor identity to a gateway
// principal, and the console session that is issued at the end — the same "stsso1." token the OIDC login
// issues (same signing key, TTL and epoch).
//
// Authorisation is fail closed. Authenticating at the vendor proves who somebody is and nothing else: a
// console role is granted only by the provider's allow-lists (roles.admin_users / admin_departments /
// viewer_users / viewer_departments). The allow-lists are evaluated at login and again on every request
// made with the session, against the configuration in force at that moment.

const (
	providerIssPrefix = "stllm-sso:" // "iss" of provider sessions; can never equal an OIDC issuer URL
	maxVendorBody     = 256 << 10
	maxVendorCode     = 2048
	maxDepartments    = 512
	// tokenMinInterval bounds how often a cached application token can be thrown away on the vendor's say-so.
	tokenMinInterval = 30 * time.Second
	maxAppTokenTTL   = 24 * time.Hour
)

// ProviderInfo describes an enabled login provider for the console (no secrets, no app ids).
type ProviderInfo struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	LoginPath string `json:"login_path"`
}

// vendorIdentity is what a vendor asserted about the person who just logged in.
type vendorIdentity struct {
	ids   map[string]string // identifier kind (as in config user_id) -> value
	depts []string          // departments the member belongs to directly; nil without directory lookup
	email string
}

// provider is one configured enterprise login.
type provider struct {
	cfg    config.SSOProvider
	iss    *issuer // synthetic: carries the provisioning policy; never registered with the JWT verifier
	client *http.Client
	now    func() time.Time
	log    *slog.Logger
	app    *tokenSource // application (tenant) access token

	authURL  func(p *provider, flow *LoginFlow) (string, error)
	identify func(ctx context.Context, p *provider, flow *LoginFlow, code string) (*vendorIdentity, error)

	adminUsers, viewerUsers map[string]bool
	adminDepts, viewerDepts map[string]bool
	ownClient               bool
}

func newProvider(c config.SSOProvider, d Deps) (*provider, error) {
	p := &provider{cfg: c, now: d.Now, log: d.Logger, client: d.Client}
	if p.client == nil {
		p.client, p.ownClient = newIDPClient(c.HTTPTimeout.D()), true
	}
	p.iss = &issuer{cfg: config.JWTIssuer{
		Name: c.ID, Issuer: providerIssPrefix + c.ID, Users: c.Users, Defaults: c.Defaults,
		Teams: config.JWTTeams{Unknown: c.Teams.Unknown},
	}}
	switch c.ID {
	case config.SSODingTalk:
		p.authURL, p.identify = dingtalkAuthURL, dingtalkIdentify
		p.app = newTokenSource(d.Now, p.dingtalkAppToken)
	case config.SSOFeishu:
		p.authURL, p.identify = feishuAuthURL, feishuIdentify
		p.app = newTokenSource(d.Now, p.feishuTenantToken)
	case config.SSOWeCom:
		p.authURL, p.identify = wecomAuthURL, wecomIdentify
		p.app = newTokenSource(d.Now, p.wecomAppToken)
	default:
		return nil, fmt.Errorf("jwtauth: unknown sso provider %q", c.ID)
	}
	set := func(list []string) map[string]bool {
		m := make(map[string]bool, len(list))
		for _, v := range list {
			m[p.normID(v)] = true
		}
		return m
	}
	p.adminUsers, p.viewerUsers = set(c.Roles.AdminUsers), set(c.Roles.ViewerUsers)
	p.adminDepts, p.viewerDepts = set(c.Roles.AdminDepartments), set(c.Roles.ViewerDepartments)
	return p, nil
}

// normID canonicalises a vendor user id. 企业微信 documents its userid as case-insensitive
// (https://developer.work.weixin.qq.com/document/path/90196: "不区分大小写"), so it is folded to lower case;
// every other identifier is opaque and compared byte for byte.
func (p *provider) normID(s string) string {
	if p.cfg.ID == config.SSOWeCom {
		return strings.ToLower(s)
	}
	return s
}

// role evaluates the allow-lists. "" means no console access. An empty id never matches.
func (p *provider) role(raw string, depts []string) string {
	if raw == "" {
		return ""
	}
	in := func(users, deptSet map[string]bool) bool {
		if users[raw] {
			return true
		}
		for _, d := range depts {
			if d != "" && deptSet[d] {
				return true
			}
		}
		return false
	}
	switch {
	case in(p.adminUsers, p.adminDepts):
		return core.RoleAdmin
	case in(p.viewerUsers, p.viewerDepts):
		return core.RoleViewer
	}
	return ""
}

// relevantDepts keeps the departments the configuration refers to (role lists or team map), sorted. Only
// these are carried in the session: it stays small, and departments nobody asked about are not stored.
func (p *provider) relevantDepts(depts []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, d := range depts {
		if d == "" || seen[d] {
			continue
		}
		_, team := p.cfg.Teams.Map[d]
		if team || p.adminDepts[d] || p.viewerDepts[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	sort.Strings(out)
	return out
}

func (p *provider) noAccess() *core.Error {
	return core.ErrForbidden(core.CodePermissionDenied,
		fmt.Sprintf("该账号已通过%s认证, 但未被授予控制台访问权限, 请联系管理员开通 (no console access)", p.cfg.Name))
}

func (p *provider) denied(msg string) *core.Error {
	return core.ErrForbidden(core.CodePermissionDenied, msg)
}

func rejected() *core.Error {
	return core.ErrUnauthorized("身份提供方拒绝了本次登录, 请重新发起登录 (login rejected by the identity provider)")
}

// principal maps a vendor identity (raw id in canonical form + departments) to the gateway principal, or
// fails with noAccess when no allow-list matches. It is used at login and for every session request.
func (p *provider) principal(raw, email string, depts []string, sessionID string) (*auth.ExternalPrincipal, error) {
	if raw == "" || len(raw) > maxClaimValueLen || hasControl(raw) {
		return nil, p.denied(fmt.Sprintf("%s未返回可用的用户标识 (no usable user id)", p.cfg.Name))
	}
	role := p.role(raw, depts)
	if role == "" {
		return nil, p.noAccess()
	}
	c := &p.cfg
	userID := safeID(c.UserIDPrefix, raw, "sha256-")
	pr := &auth.ExternalPrincipal{
		KeyHash: "sso:" + c.ID + ":" + userID,
		UserID:  userID, Alias: "sso:" + userID, Role: role,
		Models: c.Defaults.Models, RPM: c.Defaults.RPM, TPM: c.Defaults.TPM, MaxParallel: c.Defaults.MaxParallel,
		CNOnly: c.Defaults.CNOnly, Guardrails: c.Defaults.Guardrails, ModelMaxBudget: c.Defaults.ModelMaxBudget,
		IgnoreUnknownTeams: c.Teams.Unknown == "ignore", RequireTeam: c.Teams.Require, RequireUser: c.Users.Require,
		Metadata: map[string]any{"auth": "sso_session", "sso_provider": c.ID, "jwt_issuer": c.ID, "jwt_sub": raw},
	}
	if sessionID != "" {
		pr.Metadata["session_id"] = sessionID
	}
	if email != "" {
		pr.Metadata["email"] = email
	}
	seen := map[string]bool{}
	for _, d := range depts {
		if tid, ok := c.Teams.Map[d]; ok && !seen[tid] {
			seen[tid] = true
			pr.Teams = append(pr.Teams, tid)
		}
	}
	sort.Strings(pr.Teams) // department order is the vendor's business; the binding must be stable
	if len(pr.Teams) > maxTeamsPerToken {
		return nil, p.denied("该账号映射到的团队数量过多 (too many teams)")
	}
	return pr, nil
}

// ---------- authenticator surface ----------

// Providers lists the enabled enterprise login providers in display order.
func (a *Authenticator) Providers() []ProviderInfo {
	if a == nil {
		return nil
	}
	out := make([]ProviderInfo, 0, len(a.provOrder))
	for _, p := range a.provOrder {
		out = append(out, ProviderInfo{ID: p.cfg.ID, Name: p.cfg.Name, LoginPath: "/sso/login?provider=" + p.cfg.ID})
	}
	return out
}

// HasProvider reports whether the named enterprise login is enabled.
func (a *Authenticator) HasProvider(name string) bool { return a != nil && a.providers[name] != nil }

// ProviderName returns the display name of an enabled provider ("" when unknown).
func (a *Authenticator) ProviderName(name string) string {
	if a == nil || a.providers[name] == nil {
		return ""
	}
	return a.providers[name].cfg.Name
}

// ProviderRedirectURL returns the configured callback URL of a provider ("" when unknown).
func (a *Authenticator) ProviderRedirectURL(name string) string {
	if a == nil || a.providers[name] == nil {
		return ""
	}
	return a.providers[name].cfg.RedirectURL
}

// BeginProviderLogin starts a login at the named vendor and returns the URL to send the browser to. The
// provider id is sealed into the flow, so the callback of another provider cannot complete it.
func (a *Authenticator) BeginProviderLogin(_ context.Context, name string) (string, *LoginFlow, error) {
	if !a.HasProvider(name) {
		return "", nil, core.ErrNotFound("未启用该登录方式 (unknown login provider)")
	}
	p := a.providers[name]
	flow := &LoginFlow{Type: flowType, Provider: p.cfg.ID, Exp: a.d.Now().Add(FlowTTL).Unix()}
	var err error
	for _, dst := range []*string{&flow.State, &flow.Nonce, &flow.Verifier} {
		if *dst, err = randomToken(32); err != nil {
			return "", nil, core.ErrInternal("生成随机数失败", err)
		}
	}
	target, err := p.authURL(p, flow)
	if err != nil {
		return "", nil, ssoUnavailable(err)
	}
	return target, flow, nil
}

// CompleteProviderLogin exchanges the vendor's one-time code for the user's identity, applies the
// allow-lists and, when they grant a console role, mints the session.
//
// The caller must already have checked flow.Valid, flow.StateMatches and flow.ForProvider(name). When the
// vendor identified the user but the login is refused, the result is non-nil and carries only Subject (for
// the audit trail) next to the error.
func (a *Authenticator) CompleteProviderLogin(ctx context.Context, name string, flow *LoginFlow, code string) (*LoginResult, error) {
	if !a.HasProvider(name) {
		return nil, core.ErrNotFound("未启用该登录方式 (unknown login provider)")
	}
	p := a.providers[name]
	if !flow.ForProvider(p.cfg.ID) {
		return nil, core.ErrBadRequest("登录请求无效 (flow/provider mismatch)")
	}
	if code == "" || len(code) > maxVendorCode || hasControl(code) {
		return nil, core.ErrBadRequest("缺少授权码 (missing code)")
	}
	vi, err := p.identify(ctx, p, flow, code)
	if err != nil {
		return nil, err
	}
	raw := p.normID(vi.ids[p.cfg.UserID])
	if raw == "" || len(raw) > maxClaimValueLen || hasControl(raw) {
		return nil, p.denied(fmt.Sprintf("%s未返回用户标识 %s, 无法登录 (identifier not available; check the app's permissions)", p.cfg.Name, p.cfg.UserID))
	}
	res := &LoginResult{Subject: safeID(p.cfg.UserIDPrefix, raw, "sha256-")}
	if len(vi.depts) > maxDepartments {
		return res, p.denied("该账号所属部门数量过多 (too many departments)")
	}
	email := vi.email
	if len(email) > 254 || hasControl(email) || !strings.Contains(email, "@") {
		email = ""
	}
	depts := p.relevantDepts(vi.depts)
	tmpl, err := p.principal(raw, email, depts, "")
	if err != nil {
		return res, err
	}
	id, err := a.identity(ctx, p.iss, tmpl, "")
	if err != nil {
		return res, err
	}
	if id.Role != core.RoleAdmin && id.Role != core.RoleViewer {
		return res, p.noAccess()
	}
	now := a.d.Now()
	jti := make([]byte, 12)
	if _, err := rand.Read(jti); err != nil {
		return res, core.ErrInternal("签发会话失败", err)
	}
	exp := now.Add(a.cfg.SSO.SessionTTL.D())
	tok, err := a.sess.sign(sessionClaims{
		Iss: p.iss.cfg.Issuer, Prov: p.cfg.ID, Sub: tmpl.UserID, Raw: raw, Email: email, Role: tmpl.Role, Depts: depts,
		Iat: now.Unix(), Exp: exp.Unix(), Jti: hex.EncodeToString(jti),
	})
	if err != nil || len(tok) > maxSessionBytes {
		return res, core.ErrInternal("签发会话失败", err)
	}
	res.SessionToken, res.Expires, res.Identity = tok, exp, id
	return res, nil
}

// authenticateProviderSession resolves a console session issued by an enterprise login. Nothing in the
// session is a capability by itself: the provider must still be enabled, the allow-lists are evaluated
// again (so removing somebody from the configuration ends their access at the next request), and the user
// and teams are resolved through auth.Service like every other identity.
func (a *Authenticator) authenticateProviderSession(ctx context.Context, c *sessionClaims) (*auth.Identity, error) {
	bad := core.ErrUnauthorized("会话令牌无效或已过期, 请重新登录 (invalid or expired session)")
	p := a.providers[c.Prov]
	if p == nil || c.Iss != p.iss.cfg.Issuer || len(c.Depts) > maxDepartments {
		return nil, bad // the provider was disabled since the login
	}
	if c.Sub != safeID(p.cfg.UserIDPrefix, c.Raw, "sha256-") {
		return nil, bad // user_id / user_id_prefix changed since the login: the session names somebody else now
	}
	tmpl, err := p.principal(c.Raw, c.Email, c.Depts, c.Jti)
	if err != nil {
		return nil, err
	}
	id, err := a.identity(ctx, p.iss, tmpl, teamHint(ctx))
	if err != nil {
		return nil, err
	}
	return id, nil
}

// ---------- vendor HTTP ----------

// call performs one vendor API request and decodes the JSON object it returns. The request is bounded by
// the provider's timeout and the response by maxVendorBody; redirects are not followed. Errors never
// contain the request URL: several vendor APIs carry credentials in the query string.
func (p *provider) call(ctx context.Context, method, rawURL string, hdr map[string]string, body any) (int, map[string]any, error) {
	if err := checkScheme(rawURL, p.cfg.AllowInsecureHTTP); err != nil {
		return 0, nil, errors.New("vendor endpoint must use https")
	}
	ctx, cancel := context.WithTimeout(ctx, p.cfg.HTTPTimeout.D())
	defer cancel()
	var rd io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, errors.New("cannot encode request")
		}
		rd = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, rd)
	if err != nil {
		return 0, nil, errors.New("cannot build request")
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := p.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // drop the URL (and with it any credential in the query)
		}
		return 0, nil, fmt.Errorf("request failed: %v", err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxVendorBody+1))
	if err != nil || len(data) > maxVendorBody {
		return res.StatusCode, nil, errors.New("response unreadable or too large")
	}
	obj, jerr := decodeObject(data)
	if jerr != nil {
		if res.StatusCode != http.StatusOK {
			return res.StatusCode, nil, nil // an error status without a JSON body is still a vendor answer
		}
		return res.StatusCode, nil, errors.New("response is not a JSON object")
	}
	return res.StatusCode, obj, nil
}

// clean prepares a vendor supplied message for the log: bounded, single line, and with every credential of
// this exchange blanked out should a vendor ever echo one back.
func (p *provider) clean(msg string, sensitive ...string) string {
	for _, s := range append(sensitive, p.cfg.ClientSecret) {
		if len(s) >= 4 {
			msg = strings.ReplaceAll(msg, s, "***")
		}
	}
	var b strings.Builder
	for _, r := range msg {
		if b.Len() >= 200 {
			b.WriteString("…")
			break
		}
		if r < 0x20 || r == 0x7f {
			r = ' '
		}
		b.WriteRune(r)
	}
	return b.String()
}

// vendorFail logs a vendor error envelope (never the request, never a credential).
func (p *provider) vendorFail(api string, status int, code any, msg string, sensitive ...string) {
	p.log.Warn("jwtauth: 企业登录接口返回错误", "provider", p.cfg.ID, "api", api, "status", status,
		"code", p.clean(fmt.Sprint(code), sensitive...), "msg", p.clean(msg, sensitive...))
}

func (p *provider) unavailable(api string, err error) error {
	return ssoUnavailable(fmt.Errorf("%s %s: %v", p.cfg.ID, api, err))
}

// ---------- JSON helpers (decodeObject keeps numbers as json.Number) ----------

func jStr(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

func jObj(m map[string]any, key string) map[string]any {
	o, _ := m[key].(map[string]any)
	return o
}

func jBool(m map[string]any, key string) bool {
	b, _ := m[key].(bool)
	return b
}

// jInt reads an integer that a vendor may send as a number or as a decimal string (钉钉's own examples
// show "errcode":"0").
func jInt(m map[string]any, key string) (int64, bool) {
	switch v := m[key].(type) {
	case json.Number:
		n, err := v.Int64()
		return n, err == nil
	case string:
		n, err := json.Number(v).Int64()
		return n, err == nil
	}
	return 0, false
}

// jIDList reads a list of department ids (numbers for 钉钉/企业微信, strings for 飞书) as strings. ok=false
// when the member is present but is not such a list; an absent member is an empty list.
func jIDList(m map[string]any, key string) ([]string, bool) {
	v, present := m[key]
	if !present || v == nil {
		return nil, true
	}
	arr, isArr := v.([]any)
	if !isArr {
		return nil, false
	}
	out := make([]string, 0, len(arr))
	for _, e := range arr {
		switch t := e.(type) {
		case json.Number:
			if _, err := t.Int64(); err != nil {
				return nil, false
			}
			out = append(out, t.String())
		case string:
			if t == "" || len(t) > 128 || hasControl(t) {
				return nil, false
			}
			out = append(out, t)
		default:
			return nil, false
		}
	}
	return out, true
}

// ---------- application access token cache ----------

// tokenSource caches one application (tenant) access token.
//
// The token is reused until shortly before the expiry the vendor announced, then fetched again. Concurrent
// callers share a single fetch (singleflight), a failed fetch is never stored and is not retried more
// often than failBackoff, and a token the vendor rejects can be dropped early (invalidate) — but not more
// often than tokenMinInterval, so a stream of bad requests cannot make the gateway hammer the token API.
type tokenSource struct {
	now   func() time.Time
	fetch func(ctx context.Context) (token string, ttl time.Duration, err error)

	mu        sync.Mutex
	tok       string
	exp       time.Time // refresh deadline (already moved ahead of the vendor's expiry)
	fetchedAt time.Time
	failAt    time.Time
	failErr   error

	sf      singleflight.Group
	fetches atomic.Int64 // token API requests issued (tests, diagnostics)
}

func newTokenSource(now func() time.Time, fetch func(context.Context) (string, time.Duration, error)) *tokenSource {
	return &tokenSource{now: now, fetch: fetch}
}

func (s *tokenSource) cached() (string, error, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if s.tok != "" && now.Before(s.exp) {
		return s.tok, nil, true
	}
	if s.failErr != nil && now.Sub(s.failAt) < failBackoff && !now.Before(s.failAt) {
		return "", s.failErr, true
	}
	return "", nil, false
}

func (s *tokenSource) get(ctx context.Context) (string, error) {
	if tok, err, ok := s.cached(); ok {
		return tok, err
	}
	ch := s.sf.DoChan("t", func() (any, error) {
		if tok, err, ok := s.cached(); ok { // another flight finished while this one was queued
			return tok, err
		}
		s.fetches.Add(1)
		// Detached from the first caller: its cancellation must not fail everybody who shares the fetch.
		// The provider's per-call timeout still bounds it.
		tok, ttl, err := s.fetch(context.WithoutCancel(ctx))
		now := s.now()
		s.mu.Lock()
		defer s.mu.Unlock()
		if err == nil && (tok == "" || ttl <= 0) {
			err = errors.New("token response without a token or lifetime")
		}
		if err != nil {
			s.tok, s.failAt, s.failErr = "", now, err
			return "", err
		}
		if ttl > maxAppTokenTTL {
			ttl = maxAppTokenTTL
		}
		// Refresh early: five minutes before the announced expiry, or at half life for short tokens.
		early := 5 * time.Minute
		if ttl < 2*early {
			early = ttl / 2
		}
		s.tok, s.exp, s.fetchedAt, s.failErr = tok, now.Add(ttl-early), now, nil
		return tok, nil
	})
	select {
	case r := <-ch:
		if r.Err != nil {
			return "", r.Err
		}
		return r.Val.(string), nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// invalidate drops tok if it is the cached token and has been in use for at least tokenMinInterval.
func (s *tokenSource) invalidate(tok string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if tok != "" && constEq(s.tok, tok) && s.now().Sub(s.fetchedAt) >= tokenMinInterval {
		s.tok = ""
	}
}
