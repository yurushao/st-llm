package server

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"time"

	"stllm/internal/config"
	"stllm/internal/core"
	"stllm/internal/jwtauth"
)

// Enterprise single sign-on glue: installs the JWT authenticator into the auth service (so every route that
// authenticates a bearer token accepts IdP-issued JWTs and console sessions through the one Identity type)
// and serves the OIDC login of the admin console.

// setupJWT (re)builds the JWT authenticator from cfg and swaps it in. Called at startup and on reload.
func (a *App) setupJWT(cfg *config.Config) error {
	var next *jwtauth.Authenticator
	// Active = bearer JWTs (issuers) and/or an enterprise login provider. With providers only, the
	// authenticator has no issuer: it issues and accepts console sessions and rejects every JWT.
	if cur := a.jwt.Load(); cur != nil && cfg.JWTAuth.Active() && reflect.DeepEqual(cur.Config(), cfg.JWTAuth) {
		return nil // unchanged on reload: keep the warm key and token caches
	}
	if cfg.JWTAuth.Active() {
		var err error
		next, err = jwtauth.New(cfg.JWTAuth, jwtauth.Deps{
			Auth: a.auth, Store: a.store, SecretKey: cfg.General.SecretKey, Crypto: cfg.General.Crypto,
			Location: a.loc, Logger: a.log,
		})
		if err != nil {
			return fmt.Errorf("初始化 JWT/OIDC 认证失败: %w", err)
		}
		a.auth.SetExternalAuthenticator(next.Authenticate)
	} else {
		a.auth.SetExternalAuthenticator(nil)
	}
	if old := a.jwt.Swap(next); old != nil {
		old.Close()
	}
	return nil
}

func (a *App) closeJWT() {
	a.auth.SetExternalAuthenticator(nil)
	if old := a.jwt.Swap(nil); old != nil {
		old.Close()
	}
}

// withTeamHint carries the caller's team selection header to the authenticator. Only JWT identities use it:
// it can select among the teams the token itself proves membership of, never add one.
func (a *App) withTeamHint(ctx context.Context, r *http.Request) context.Context {
	jw := a.jwt.Load()
	if jw == nil {
		return ctx
	}
	return jwtauth.WithTeamHint(ctx, jw.TeamHint(r.Header))
}

// ssoFlowCookie is the login-state cookie. Behind https it is sent as "__Host-stllm_sso_flow": the prefix
// makes browsers refuse a cookie of that name unless it was set by this exact host over TLS with Path=/,
// so a sibling subdomain cannot plant a flow of its own (login CSRF by cookie injection).
const ssoFlowCookie = "stllm_sso_flow"

func flowCookieName(redirectURL string) string {
	if strings.HasPrefix(redirectURL, "https://") {
		return "__Host-" + ssoFlowCookie
	}
	return ssoFlowCookie
}

func (a *App) registerSSO(mux *routeMux) {
	mux.HandleFunc("GET /sso/config", a.ssoGuard(a.ssoConfig))
	mux.HandleFunc("GET /sso/login", a.ssoGuard(a.ssoLogin))
	mux.HandleFunc("GET /sso/callback", a.ssoGuard(a.ssoCallback))
	mux.HandleFunc("GET /sso/callback/{provider}", a.ssoGuard(a.ssoProviderCallback))
}

// ssoGuard applies the management-plane network controls to the (necessarily unauthenticated) login routes.
func (a *App) ssoGuard(h func(http.ResponseWriter, *http.Request, *jwtauth.Authenticator)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r)
		if !a.adminIPs.Empty() && !a.adminIPs.Contains(ip) {
			writeErr(w, r, core.ErrForbidden(core.CodePermissionDenied, "来源 IP 不允许访问管理接口"), core.FormatOpenAI)
			return
		}
		hd := w.Header()
		hd.Set("Cache-Control", "no-store")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("X-Frame-Options", "DENY")
		h(w, r, a.jwt.Load())
	}
}

// ssoConfig tells the console which logins to offer (no secrets, no IdP details). "enabled" and
// "login_path" describe the OIDC login as before; "providers" lists every login button to render: the
// OIDC login (id "oidc") when it is on, then the enabled enterprise providers.
func (a *App) ssoConfig(w http.ResponseWriter, _ *http.Request, jw *jwtauth.Authenticator) {
	providers := []jwtauth.ProviderInfo{}
	if jw.SSOEnabled() {
		providers = append(providers, jwtauth.ProviderInfo{ID: ssoOIDC, Name: "单点登录", LoginPath: "/sso/login"})
	}
	providers = append(providers, jw.Providers()...)
	writeJSON(w, 200, map[string]any{"enabled": jw.SSOEnabled(), "login_path": "/sso/login", "providers": providers})
}

// flowCookie builds the login-state cookie. Its attributes follow the configured redirect URL, which is the
// address browsers actually use (the gateway may sit behind a TLS-terminating proxy).
func flowCookie(redirectURL, value string, maxAge int) *http.Cookie {
	c := &http.Cookie{Name: flowCookieName(redirectURL), Value: value, Path: "/", MaxAge: maxAge, HttpOnly: true, SameSite: http.SameSiteLaxMode}
	if c.Name != ssoFlowCookie {
		c.Secure = true // __Host- cookies: Secure, Path=/, no Domain
	} else if u, err := url.Parse(redirectURL); err == nil && u.Path != "" {
		c.Path = u.Path // plain http (test IdPs only): scope the cookie to the callback
	}
	return c
}

func (a *App) ssoLogin(w http.ResponseWriter, r *http.Request, jw *jwtauth.Authenticator) {
	if q := r.URL.Query(); q.Has("provider") && q.Get("provider") != ssoOIDC {
		a.ssoProviderLogin(w, r, jw, q.Get("provider"))
		return
	}
	if !jw.SSOEnabled() {
		writeErr(w, r, core.ErrNotFound("未启用单点登录 (SSO is not enabled)"), core.FormatOpenAI)
		return
	}
	if !a.throttle.Allow(clientIP(r)) {
		writeErr(w, r, core.ErrRateLimited("认证失败次数过多, 请稍后再试", 15*time.Minute), core.FormatOpenAI)
		return
	}
	target, flow, err := jw.BeginLogin(r.Context())
	if err != nil {
		e := core.AsError(err)
		a.log.Warn("sso: 无法发起登录", "request_id", reqID(r), "err", err.Error())
		writeErr(w, r, e, core.FormatOpenAI)
		return
	}
	raw, _ := json.Marshal(flow)
	sealed, err := a.suite.Encrypt(string(raw))
	if err != nil {
		writeErr(w, r, core.ErrInternal("网关内部错误", err), core.FormatOpenAI)
		return
	}
	// The cookie value is the base64url part of the sealed envelope (cookie-safe characters only).
	http.SetCookie(w, flowCookie(jw.SSORedirectURL(), sealed[strings.LastIndexByte(sealed, ':')+1:], int(jwtauth.FlowTTL/time.Second)))
	http.Redirect(w, r, target, http.StatusFound)
}

func (a *App) ssoCallback(w http.ResponseWriter, r *http.Request, jw *jwtauth.Authenticator) {
	if !jw.SSOEnabled() {
		writeErr(w, r, core.ErrNotFound("未启用单点登录 (SSO is not enabled)"), core.FormatOpenAI)
		return
	}
	ip := clientIP(r)
	if !a.throttle.Allow(ip) {
		ssoPage(w, http.StatusTooManyRequests, "认证失败次数过多, 请稍后再试。", "")
		return
	}
	// The flow cookie is single use: clear it whatever happens next.
	http.SetCookie(w, flowCookie(jw.SSORedirectURL(), "", -1))

	var flow *jwtauth.LoginFlow
	if c, err := r.Cookie(flowCookieName(jw.SSORedirectURL())); err == nil && c.Value != "" && len(c.Value) < 2048 {
		// Re-attach the envelope prefix of the active suite; Decrypt authenticates the value.
		if plain, derr := a.suite.Decrypt(a.sealPrefix() + c.Value); derr == nil {
			var f jwtauth.LoginFlow
			if json.Unmarshal([]byte(plain), &f) == nil {
				flow = &f
			}
		}
	}
	q := r.URL.Query()
	// State first: without a flow cookie from this browser that matches the returned state, nothing in the
	// request is trusted — not even the error it may carry.
	// A flow started for an enterprise provider can only be completed at that provider's callback.
	if !flow.Valid(time.Now()) || !flow.ForProvider("") || !flow.StateMatches(q.Get("state")) {
		ssoPage(w, http.StatusBadRequest, "登录请求无效或已过期, 请重新发起登录。", "sso/login")
		return
	}
	if code := q.Get("error"); code != "" {
		a.log.Warn("sso: 身份提供方返回错误", "request_id", reqID(r), "error", sanitizeID(code))
		ssoPage(w, http.StatusUnauthorized, "身份提供方拒绝了本次登录。", "sso/login")
		return
	}
	res, err := jw.CompleteLogin(r.Context(), flow, q.Get("code"))
	if err != nil {
		e := core.AsError(err)
		a.log.Warn("sso: 登录失败", "request_id", reqID(r), "status", e.Status, "err", err.Error())
		switch e.Status {
		case http.StatusUnauthorized:
			a.throttle.Fail(ip)
		case http.StatusForbidden:
			a.ssoAudit(r, "sso:unknown", false, map[string]any{"reason": e.Message})
		}
		status := e.Status
		if status < 400 || status > 599 {
			status = 500
		}
		msg := "登录失败, 请稍后重试。"
		if status == http.StatusForbidden || status == http.StatusUnauthorized {
			msg = e.Message // authored by the gateway, safe to show
		}
		ssoPage(w, status, msg, "sso/login")
		return
	}
	a.ssoAudit(r, res.Identity.KeyAlias, true, map[string]any{
		"role": res.Identity.Role, "user_id": res.Subject, "team_id": res.Identity.TeamID, "expires": res.Expires.UTC().Format(time.RFC3339),
	})
	ssoHandoff(w, res.SessionToken)
}

// sealPrefix returns the envelope prefix ("enc:<suite>:") of values sealed by the active suite.
func (a *App) sealPrefix() string {
	sealed, err := a.suite.Encrypt("")
	if err != nil {
		return ""
	}
	return sealed[:strings.LastIndexByte(sealed, ':')+1]
}

func (a *App) ssoAudit(r *http.Request, actor string, ok bool, detail map[string]any) {
	entry := &core.AuditLog{
		ID: newID("aud-"), Time: time.Now(), Actor: actor, Action: "sso.login", TargetType: "session",
		Detail: detail, ClientIP: clientIP(r), Success: ok,
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Second)
	defer cancel()
	if err := a.store.InsertAudit(ctx, entry); err != nil {
		a.log.Error("写入审计日志失败", "action", "sso.login", "err", err)
	}
}

func ssoNonce() string {
	var b [18]byte
	_, _ = rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// ssoHandoff gives the session token to the console without modifying it: the console reads its credential
// from sessionStorage["stllm_admin_key"] at boot, and this page — same origin, same tab — puts the token
// there and moves on to the console. The token travels in the response body only (never in a URL), the page
// is not cacheable and its single inline script is pinned by a CSP nonce.
func ssoHandoff(w http.ResponseWriter, token string) { ssoHandoffAt(w, token, "../ui/") }

// ssoHandoffAt is ssoHandoff for a callback at another depth: ui is the relative path of the console
// (a constant of the caller, never request data).
func ssoHandoffAt(w http.ResponseWriter, token, ui string) {
	nonce := ssoNonce()
	tok, _ := json.Marshal(token) // json.Marshal escapes <, > and & as \u00XX: safe inside <script>
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'nonce-"+nonce+"'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="robots" content="noindex"><title>stllm 登录</title></head>
<body><p id="m">正在进入控制台…</p>
<script nonce="%s">
(function () {
  try {
    sessionStorage.setItem('stllm_admin_key', %s);
    location.replace('%s');
  } catch (e) {
    document.getElementById('m').textContent = '浏览器禁止了会话存储, 无法完成登录。';
  }
})();
</script></body></html>
`, nonce, tok, ui)
}

// ssoPage renders a minimal static result page (no script, no user-controlled markup).
func ssoPage(w http.ResponseWriter, status int, msg, retry string) {
	ssoPageAt(w, status, msg, retry, "")
}

// ssoPageAt is ssoPage for a callback nested deeper than /sso/callback: up ("../" per extra level, a
// constant of the caller) is prepended to the links.
func ssoPageAt(w http.ResponseWriter, status int, msg, retry, up string) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	w.WriteHeader(status)
	link := ""
	if retry != "" {
		link = `<p><a href="../` + up + htmlEscape(retry) + `">重新登录</a> · <a href="../` + up + `ui/">返回控制台</a></p>`
	}
	fmt.Fprintf(w, `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="robots" content="noindex"><title>stllm 登录</title></head>
<body><h1>登录未完成</h1><p>%s</p>%s</body></html>
`, htmlEscape(msg), link)
}

var htmlReplacer = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&#34;", "'", "&#39;")

func htmlEscape(s string) string { return htmlReplacer.Replace(s) }
