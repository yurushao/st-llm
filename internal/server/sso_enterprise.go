package server

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"stllm/internal/config"
	"stllm/internal/core"
	"stllm/internal/jwtauth"
)

// Console login through 钉钉 / 飞书 / 企业微信 (see internal/jwtauth/enterprise.go for the vendor side).
//
//	GET /sso/login?provider=<id>   → 302 to the vendor's login page
//	GET /sso/callback/<id>         → code → identity → allow-lists → console session
//
// The browser side is the OIDC login's: the per-login secret state travels in the same encrypted, HttpOnly
// flow cookie, the returned state must match it in constant time, and the cookie is cleared by the
// callback. Two things are added: the provider id is sealed into the flow (a callback for provider A
// cannot complete a flow started for provider B, nor the OIDC callback one of these), and a completed
// state is remembered until it expires, so a captured callback URL + cookie cannot be replayed against
// this process.

// ssoOIDC is the id under which /sso/config lists the OIDC login.
const ssoOIDC = "oidc"

// ssoStates remembers the states of enterprise logins that already reached their callback.
var ssoStates = &stateGuard{seen: map[[sha256.Size]byte]int64{}, max: 20000}

// stateGuard makes a login state single use within this process. (Across replicas the vendor's one-time
// code is what stops a replay; the flow cookie itself is stateless.)
type stateGuard struct {
	mu   sync.Mutex
	seen map[[sha256.Size]byte]int64 // sha256(state) -> flow expiry (unix seconds)
	max  int
}

// use records state and reports whether this is its first use. When the table is full of unexpired
// entries the answer is false: refusing a login is the safe failure.
func (g *stateGuard) use(state string, exp int64, now time.Time) bool {
	k := sha256.Sum256([]byte(state))
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, dup := g.seen[k]; dup {
		return false
	}
	if len(g.seen) >= g.max {
		for key, e := range g.seen {
			if e <= now.Unix() {
				delete(g.seen, key)
			}
		}
		if len(g.seen) >= g.max {
			return false
		}
	}
	g.seen[k] = exp
	return true
}

func (a *App) ssoProviderLogin(w http.ResponseWriter, r *http.Request, jw *jwtauth.Authenticator, name string) {
	if !jw.HasProvider(name) {
		writeErr(w, r, core.ErrNotFound("未启用该登录方式 (unknown login provider)"), core.FormatOpenAI)
		return
	}
	if !a.throttle.Allow(clientIP(r)) {
		writeErr(w, r, core.ErrRateLimited("认证失败次数过多, 请稍后再试", 15*time.Minute), core.FormatOpenAI)
		return
	}
	target, flow, err := jw.BeginProviderLogin(r.Context(), name)
	if err != nil {
		a.log.Warn("sso: 无法发起登录", "request_id", reqID(r), "provider", name, "err", err.Error())
		writeErr(w, r, core.AsError(err), core.FormatOpenAI)
		return
	}
	raw, _ := json.Marshal(flow)
	sealed, err := a.suite.Encrypt(string(raw))
	if err != nil {
		writeErr(w, r, core.ErrInternal("网关内部错误", err), core.FormatOpenAI)
		return
	}
	http.SetCookie(w, flowCookie(jw.ProviderRedirectURL(name), sealed[strings.LastIndexByte(sealed, ':')+1:], int(jwtauth.FlowTTL/time.Second)))
	http.Redirect(w, r, target, http.StatusFound)
}

func (a *App) ssoProviderCallback(w http.ResponseWriter, r *http.Request, jw *jwtauth.Authenticator) {
	name := r.PathValue("provider")
	if !jw.HasProvider(name) {
		writeErr(w, r, core.ErrNotFound("未启用该登录方式 (unknown login provider)"), core.FormatOpenAI)
		return
	}
	retry := "sso/login?provider=" + url.QueryEscape(name)
	back := "../" // the callback lives one level below /sso/callback: links on the page climb once more
	ip := clientIP(r)
	if !a.throttle.Allow(ip) {
		ssoPageAt(w, http.StatusTooManyRequests, "认证失败次数过多, 请稍后再试。", "", back)
		return
	}
	redirect := jw.ProviderRedirectURL(name)
	// The flow cookie is single use: clear it whatever happens next.
	http.SetCookie(w, flowCookie(redirect, "", -1))

	var flow *jwtauth.LoginFlow
	if c, err := r.Cookie(flowCookieName(redirect)); err == nil && c.Value != "" && len(c.Value) < 2048 {
		if plain, derr := a.suite.Decrypt(a.sealPrefix() + c.Value); derr == nil {
			var f jwtauth.LoginFlow
			if json.Unmarshal([]byte(plain), &f) == nil {
				flow = &f
			}
		}
	}
	q := r.URL.Query()
	now := time.Now()
	// State first: without a flow cookie from this browser that was started for this very provider and
	// matches the returned state, nothing in the request is trusted. Then single use.
	if !flow.Valid(now) || !flow.ForProvider(name) || !flow.StateMatches(q.Get("state")) || !ssoStates.use(flow.State, flow.Exp, now) {
		ssoPageAt(w, http.StatusBadRequest, "登录请求无效、已过期或已被使用, 请重新发起登录。", retry, back)
		return
	}
	actor := "sso:" + name + ":unknown"
	if code := q.Get("error"); code != "" {
		a.log.Warn("sso: 身份提供方返回错误", "request_id", reqID(r), "provider", name, "error", sanitizeID(code))
		a.ssoAudit(r, actor, false, map[string]any{"provider": name, "reason": "身份提供方拒绝了本次登录 (" + sanitizeID(code) + ")"})
		ssoPageAt(w, http.StatusUnauthorized, "身份提供方拒绝了本次登录。", retry, back)
		return
	}
	code := q.Get("code")
	if name == config.SSODingTalk {
		// 钉钉 returns the code as authCode ("code 和 authCode 一致，取任一即可").
		if ac := q.Get("authCode"); ac != "" {
			code = ac
		}
	}
	res, err := jw.CompleteProviderLogin(r.Context(), name, flow, code)
	if err != nil {
		e := core.AsError(err)
		// err.Error() of these failures is authored by the gateway: vendor messages are logged separately
		// (scrubbed) by the provider, request URLs and credentials never.
		a.log.Warn("sso: 登录失败", "request_id", reqID(r), "provider", name, "status", e.Status, "err", err.Error())
		if e.Status == http.StatusUnauthorized {
			a.throttle.Fail(ip)
		}
		status := e.Status
		if status < 400 || status > 599 {
			status = 500
		}
		msg := "登录失败, 请稍后重试。"
		if status == http.StatusForbidden || status == http.StatusUnauthorized || status == http.StatusBadRequest {
			msg = e.Message // authored by the gateway, safe to show
		}
		detail := map[string]any{"provider": name, "status": status, "reason": msg}
		if res != nil && res.Subject != "" {
			actor = "sso:" + res.Subject
			detail["user_id"] = res.Subject
		}
		a.ssoAudit(r, actor, false, detail)
		ssoPageAt(w, status, msg, retry, back)
		return
	}
	a.ssoAudit(r, res.Identity.KeyAlias, true, map[string]any{
		"provider": name, "role": res.Identity.Role, "user_id": res.Subject, "team_id": res.Identity.TeamID,
		"expires": res.Expires.UTC().Format(time.RFC3339),
	})
	ssoHandoffAt(w, res.SessionToken, "../../ui/")
}
