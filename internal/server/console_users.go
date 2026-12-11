package server

// Console users: username/password login for the admin console.
//
// Passwords are stored as PBKDF2-HMAC-SHA256 hashes (per-user random salt) in the generic document table, never
// in clear and never returned by any API. A successful login returns a short-lived session token
// ("stpw1.<payload>.<mac>", HMAC keyed by a key derived from general.secret_key) that the console sends as its
// bearer credential. Every request re-reads the user record, so disabling or deleting a user, or changing the
// password (which bumps the record version), invalidates outstanding sessions immediately.
//
// Roles: owner (same authority as the master key), admin, viewer — the latter two equal admin/viewer-role keys.

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"stllm/internal/auth"
	"stllm/internal/core"
	"stllm/internal/secure"
)

const (
	consoleUserKind    = "console_user"
	consoleTokenPrefix = "stpw1."
	consolePBKDF2Iter  = 600_000
	consoleSessionTTL  = 12 * time.Hour
	consoleMinPassword = 12
	consoleMaxPassword = 256
)

var consoleUsernameRe = regexp.MustCompile(`^[A-Za-z0-9_.@-]{1,64}$`)

type consoleUser struct {
	Username  string    `json:"username"`
	Role      string    `json:"role"` // owner | admin | viewer
	Salt      string    `json:"salt"`
	Hash      string    `json:"hash"`
	Iter      int       `json:"iter"`
	Version   int64     `json:"version"`
	Disabled  bool      `json:"disabled"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type consoleClaims struct {
	U   string `json:"u"`
	V   int64  `json:"v"`
	Exp int64  `json:"exp"`
	Iat int64  `json:"iat"`
}

type consoleAuth struct {
	a       *App
	mac     func([]byte) []byte
	dummy   []byte // hash compared against when the user does not exist, to keep timing uniform
	throttl *secure.Throttle
	mu      sync.Mutex
}

func (a *App) docStore() (core.BudgetStore, bool) {
	ds, ok := a.store.(core.BudgetStore)
	return ds, ok
}

// setupConsoleUsers wires password login. It is a no-op (and the login route answers 404) when the store
// cannot hold documents.
func (a *App) setupConsoleUsers(crypto, secret string) error {
	if _, ok := a.docStore(); !ok {
		return nil
	}
	mac, err := secure.PurposeMAC(crypto, secret, "console-password-session")
	if err != nil {
		return err
	}
	ca := &consoleAuth{a: a, mac: mac, throttl: secure.NewThrottle(5, 15*time.Minute, 15*time.Minute)}
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	ca.dummy, _ = pbkdf2.Key(sha256.New, "dummy-password-for-timing", salt, consolePBKDF2Iter, 32)
	a.console = ca
	a.auth.SetLocalAuthenticator(ca.authenticate)
	return nil
}

func hashConsolePassword(password string, salt []byte, iter int) ([]byte, error) {
	return pbkdf2.Key(sha256.New, password, salt, iter, 32)
}

func (ca *consoleAuth) load(ctx context.Context, username string) (*consoleUser, error) {
	ds, _ := ca.a.docStore()
	raw, err := ds.GetDoc(ctx, consoleUserKind, username)
	if err != nil {
		return nil, err
	}
	var u consoleUser
	if err := json.Unmarshal(raw, &u); err != nil {
		return nil, err
	}
	return &u, nil
}

func (ca *consoleAuth) sign(c consoleClaims) string {
	payload, _ := json.Marshal(c)
	p := base64.RawURLEncoding.EncodeToString(payload)
	return consoleTokenPrefix + p + "." + base64.RawURLEncoding.EncodeToString(ca.mac([]byte(consoleTokenPrefix+p)))
}

func (ca *consoleAuth) verify(token string, now time.Time) (*consoleClaims, bool) {
	rest := strings.TrimPrefix(token, consoleTokenPrefix)
	p, sig, ok := strings.Cut(rest, ".")
	if !ok || len(token) > 2048 {
		return nil, false
	}
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || !hmac.Equal(got, ca.mac([]byte(consoleTokenPrefix+p))) {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(p)
	if err != nil {
		return nil, false
	}
	var c consoleClaims
	if json.Unmarshal(raw, &c) != nil || c.U == "" || now.Unix() >= c.Exp {
		return nil, false
	}
	return &c, true
}

func consoleIdentity(u *consoleUser) *auth.Identity {
	id := &auth.Identity{Principal: core.Principal{KeyAlias: "user:" + u.Username}}
	switch u.Role {
	case "owner":
		id.IsMaster, id.Role = true, core.RoleAdmin
	case core.RoleAdmin:
		id.Role = core.RoleAdmin
	default:
		id.Role = core.RoleViewer
	}
	return id
}

// authenticate is the auth.Service hook: it claims every token with the session prefix.
func (ca *consoleAuth) authenticate(ctx context.Context, token, _ string) (*auth.Identity, bool, error) {
	if !strings.HasPrefix(token, consoleTokenPrefix) {
		return nil, false, nil
	}
	expired := core.NewError(http.StatusUnauthorized, core.CodeTokenExpired, "登录会话已失效，请重新登录 (session expired)")
	c, ok := ca.verify(token, time.Now())
	if !ok {
		return nil, true, expired
	}
	u, err := ca.load(ctx, c.U)
	if errors.Is(err, core.ErrStoreNotFound) {
		return nil, true, expired
	}
	if err != nil {
		e := core.NewError(http.StatusServiceUnavailable, core.CodeInternal, "鉴权服务暂时不可用, 请稍后重试")
		e.Cause = err
		return nil, true, e
	}
	if u.Disabled || u.Version != c.V {
		return nil, true, expired
	}
	return consoleIdentity(u), true, nil
}

// login checks a username/password and returns a session token.
func (ca *consoleAuth) login(ctx context.Context, ip, username, password string) (string, *consoleUser, time.Time, *core.Error) {
	bad := core.NewError(http.StatusUnauthorized, core.CodeInvalidAPIKey, "用户名或密码错误 (invalid username or password)")
	if !ca.throttl.Allow("ip:"+ip) || !ca.throttl.Allow("user:"+strings.ToLower(username)) {
		return "", nil, time.Time{}, core.ErrRateLimited("登录失败次数过多，请 15 分钟后再试", 15*time.Minute)
	}
	if !consoleUsernameRe.MatchString(username) || len(password) == 0 || len(password) > consoleMaxPassword {
		ca.throttl.Fail("ip:" + ip)
		return "", nil, time.Time{}, bad
	}
	u, err := ca.load(ctx, username)
	if err != nil && !errors.Is(err, core.ErrStoreNotFound) {
		e := core.NewError(http.StatusServiceUnavailable, core.CodeInternal, "鉴权服务暂时不可用, 请稍后重试")
		e.Cause = err
		return "", nil, time.Time{}, e
	}
	var want, salt []byte
	iter := consolePBKDF2Iter
	if u != nil {
		want, _ = base64.StdEncoding.DecodeString(u.Hash)
		salt, _ = base64.StdEncoding.DecodeString(u.Salt)
		if u.Iter > 0 {
			iter = u.Iter
		}
	} else {
		want, salt = ca.dummy, []byte("dummy-salt-value")
	}
	got, herr := hashConsolePassword(password, salt, iter)
	match := herr == nil && len(want) > 0 && subtle.ConstantTimeCompare(got, want) == 1
	if u == nil || !match || u.Disabled {
		ca.throttl.Fail("ip:" + ip)
		ca.throttl.Fail("user:" + strings.ToLower(username))
		return "", nil, time.Time{}, bad
	}
	ca.throttl.Success("ip:" + ip)
	ca.throttl.Success("user:" + strings.ToLower(username))
	now := time.Now()
	exp := now.Add(consoleSessionTTL)
	return ca.sign(consoleClaims{U: u.Username, V: u.Version, Exp: exp.Unix(), Iat: now.Unix()}), u, exp, nil
}

// setPassword creates or updates a console user. Changing the password or role bumps the version, which
// invalidates the user's outstanding sessions.
func (ca *consoleAuth) setUser(ctx context.Context, username, password, role string, disabled *bool) (*consoleUser, *core.Error) {
	if !consoleUsernameRe.MatchString(username) {
		return nil, core.ErrBadRequest("用户名只能包含字母、数字和 _ . @ -，长度 1–64")
	}
	switch role {
	case "", "owner", core.RoleAdmin, core.RoleViewer:
	default:
		return nil, core.ErrBadRequest("role 仅支持 owner / admin / viewer")
	}
	ds, _ := ca.a.docStore()
	ca.mu.Lock()
	defer ca.mu.Unlock()
	u, err := ca.load(ctx, username)
	create := errors.Is(err, core.ErrStoreNotFound)
	if err != nil && !create {
		return nil, core.ErrInternal("读取用户失败", err)
	}
	now := time.Now()
	if create {
		if password == "" {
			return nil, core.ErrBadRequest("新建用户必须设置密码")
		}
		if role == "" {
			role = core.RoleViewer
		}
		u = &consoleUser{Username: username, CreatedAt: now}
	}
	if password != "" {
		if len(password) < consoleMinPassword || len(password) > consoleMaxPassword {
			return nil, core.ErrBadRequest("密码长度需为 12–256 个字符")
		}
		salt := make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			return nil, core.ErrInternal("生成随机数失败", err)
		}
		h, err := hashConsolePassword(password, salt, consolePBKDF2Iter)
		if err != nil {
			return nil, core.ErrInternal("计算密码摘要失败", err)
		}
		u.Salt, u.Hash, u.Iter = base64.StdEncoding.EncodeToString(salt), base64.StdEncoding.EncodeToString(h), consolePBKDF2Iter
		u.Version++
	}
	if role != "" && role != u.Role {
		u.Role = role
		u.Version++
	}
	if disabled != nil && *disabled != u.Disabled {
		u.Disabled = *disabled
		u.Version++
	}
	u.UpdatedAt = now
	raw, _ := json.Marshal(u)
	if err := ds.PutDoc(ctx, consoleUserKind, username, raw, create); err != nil {
		return nil, core.AsError(err)
	}
	return u, nil
}

func consoleUserView(u *consoleUser) map[string]any {
	return map[string]any{"username": u.Username, "role": u.Role, "disabled": u.Disabled,
		"created_at": u.CreatedAt, "updated_at": u.UpdatedAt}
}

func (a *App) registerConsoleUsers(mux *routeMux) {
	mux.HandleFunc("POST /auth/login", a.consoleLogin)
	ownerOnly := func(h adminHandler) adminHandler {
		return func(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
			if !id.IsMaster {
				return core.ErrForbidden(core.CodePermissionDenied, "只有主密钥或 owner 用户可以管理控制台用户")
			}
			return h(w, r, id)
		}
	}
	mux.HandleFunc("GET /console_user/list", a.admin(false, ownerOnly(a.consoleUserList)))
	mux.HandleFunc("POST /console_user/set", a.admin(true, ownerOnly(a.consoleUserSet)))
	mux.HandleFunc("POST /console_user/delete", a.admin(true, ownerOnly(a.consoleUserDelete)))
}

func (a *App) consoleLogin(w http.ResponseWriter, r *http.Request) {
	ca := a.console
	if ca == nil {
		writeErr(w, r, core.ErrNotFound("未启用用户名密码登录"), core.FormatOpenAI)
		return
	}
	ip := clientIP(r)
	if !a.adminIPs.Empty() && !a.adminIPs.Contains(ip) {
		writeErr(w, r, core.ErrForbidden(core.CodePermissionDenied, "来源 IP 不允许访问管理接口"), core.FormatOpenAI)
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeErr(w, r, core.ErrBadRequest("请求体应为 {\"username\":…, \"password\":…}"), core.FormatOpenAI)
		return
	}
	token, u, exp, e := ca.login(r.Context(), ip, strings.TrimSpace(req.Username), req.Password)
	detail := map[string]any{"username": truncate(strings.TrimSpace(req.Username), 64)}
	if e != nil {
		if e.Status == http.StatusUnauthorized {
			a.audit(r, &auth.Identity{Principal: core.Principal{KeyAlias: "anonymous"}}, "console.login_failed", "console_user", detail["username"].(string), nil)
		}
		writeErr(w, r, e, core.FormatOpenAI)
		return
	}
	id := consoleIdentity(u)
	a.audit(r, id, "console.login", "console_user", u.Username, nil)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"token": token, "expires_at": exp.UTC(), "username": u.Username, "role": u.Role})
}

func (a *App) consoleUserList(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	ds, ok := a.docStore()
	if !ok || a.console == nil {
		return core.ErrNotFound("未启用用户名密码登录")
	}
	docs, err := ds.ListDocs(r.Context(), consoleUserKind)
	if err != nil {
		return err
	}
	out := []any{}
	var users []consoleUser
	for _, raw := range docs {
		var u consoleUser
		if json.Unmarshal(raw, &u) == nil {
			users = append(users, u)
		}
	}
	sort.Slice(users, func(i, j int) bool { return users[i].Username < users[j].Username })
	for i := range users {
		out = append(out, consoleUserView(&users[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": out})
	return nil
}

func (a *App) consoleUserSet(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	if a.console == nil {
		return core.ErrNotFound("未启用用户名密码登录")
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
		Disabled *bool  `json:"disabled"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		return core.ErrBadRequest("请求体不是合法的 JSON 对象")
	}
	u, e := a.console.setUser(r.Context(), strings.TrimSpace(req.Username), req.Password, req.Role, req.Disabled)
	if e != nil {
		return e
	}
	a.audit(r, id, "console_user.set", "console_user", u.Username, map[string]any{
		"role": u.Role, "password_changed": req.Password != "", "disabled": u.Disabled})
	writeJSON(w, http.StatusOK, consoleUserView(u))
	return nil
}

func (a *App) consoleUserDelete(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	ds, ok := a.docStore()
	if !ok || a.console == nil {
		return core.ErrNotFound("未启用用户名密码登录")
	}
	var req struct {
		Username string `json:"username"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || req.Username == "" {
		return core.ErrBadRequest("缺少参数 username")
	}
	if err := ds.DeleteDoc(r.Context(), consoleUserKind, req.Username); err != nil {
		return err
	}
	a.audit(r, id, "console_user.delete", "console_user", req.Username, nil)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": req.Username})
	return nil
}
