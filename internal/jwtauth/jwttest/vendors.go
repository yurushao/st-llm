package jwttest

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Vendors is one fake server speaking the documented login + server APIs of 钉钉 (DingTalk), 飞书 (Feishu)
// and 企业微信 (WeCom): the authorize pages, the code exchange, the application access tokens and the
// directory lookups, each with the vendor's own request shape and error envelope. It models what the
// documentation pages cited in internal/jwtauth/enterprise_*.go say — it is not the real services.
type Vendors struct {
	Server *httptest.Server
	URL    string

	ClientID, ClientSecret string // 钉钉 Client ID / 飞书 App ID and their secret
	CorpID, AgentID        string // 企业微信 CorpID / AgentID; CorpID is also the 钉钉 organisation
	TenantKey              string // 飞书 tenant

	mu       sync.Mutex
	now      func() time.Time
	people   map[string]*Person // by Key
	current  string             // who is sitting at the browser
	deny     bool               // the user declines at the authorize page
	codes    map[string]pendingCode
	userToks map[string]string    // user access token -> person key
	appToks  map[string]time.Time // application token -> expiry
	appTTL   int
	hits     map[string]int
	fail     map[string]int
	issued   []string // every credential handed out (codes, tokens): must never show up in logs or pages
}

// Person is a member (or outsider) known to the fake vendors.
type Person struct {
	Key      string // test handle
	UserID   string // 钉钉 userid / 飞书 user_id / 企业微信 userid
	UnionID  string
	OpenID   string
	Depts    []string // department ids (numeric strings for 钉钉 and 企业微信)
	Email    string
	External bool // not a member of the organisation
	Inactive bool // 企业微信 status 2 / 飞书 is_resigned
}

type pendingCode struct {
	person, vendor, challenge, redirect string
}

// NewVendors starts the fake.
func NewVendors() *Vendors {
	v := &Vendors{
		ClientID: "cli_gwtest01", ClientSecret: "vendor-app-secret-0123456789", CorpID: "corpgw001", AgentID: "1000002", TenantKey: "tenantgw01",
		now: time.Now, people: map[string]*Person{}, codes: map[string]pendingCode{}, userToks: map[string]string{},
		appToks: map[string]time.Time{}, appTTL: 7200, hits: map[string]int{}, fail: map[string]int{},
	}
	mux := http.NewServeMux()
	// 钉钉
	mux.HandleFunc("GET /oauth2/auth", v.api("dingtalk.authorize", v.dtAuthorize))
	mux.HandleFunc("POST /v1.0/oauth2/userAccessToken", v.api("dingtalk.userAccessToken", v.dtUserToken))
	mux.HandleFunc("GET /v1.0/contact/users/{id}", v.api("dingtalk.me", v.dtMe))
	mux.HandleFunc("GET /gettoken", v.api("dingtalk.gettoken", v.dtGetToken))
	mux.HandleFunc("POST /topapi/user/getbyunionid", v.api("dingtalk.getbyunionid", v.dtByUnion))
	mux.HandleFunc("POST /topapi/v2/user/get", v.api("dingtalk.userget", v.dtUserGet))
	// 飞书
	mux.HandleFunc("GET /open-apis/authen/v1/authorize", v.api("feishu.authorize", v.fsAuthorize))
	mux.HandleFunc("POST /open-apis/authen/v2/oauth/token", v.api("feishu.token", v.fsToken))
	mux.HandleFunc("GET /open-apis/authen/v1/user_info", v.api("feishu.user_info", v.fsUserInfo))
	mux.HandleFunc("POST /open-apis/auth/v3/tenant_access_token/internal", v.api("feishu.tenant_token", v.fsTenantToken))
	mux.HandleFunc("GET /open-apis/contact/v3/users/{id}", v.api("feishu.contact", v.fsContact))
	// 企业微信
	mux.HandleFunc("GET /wwlogin/sso/login", v.api("wecom.authorize", v.wcAuthorize))
	mux.HandleFunc("GET /cgi-bin/gettoken", v.api("wecom.gettoken", v.wcGetToken))
	mux.HandleFunc("GET /cgi-bin/auth/getuserinfo", v.api("wecom.getuserinfo", v.wcUserInfo))
	mux.HandleFunc("GET /cgi-bin/user/get", v.api("wecom.userget", v.wcUserGet))
	v.Server = httptest.NewServer(mux)
	v.URL = v.Server.URL
	return v
}

func (v *Vendors) Close() { v.Server.Close() }

// SetNow makes application token expiry follow a test clock.
func (v *Vendors) SetNow(now func() time.Time) { v.mu.Lock(); v.now = now; v.mu.Unlock() }

// SetAppTokenTTL sets the lifetime (seconds) announced for application tokens issued from now on.
func (v *Vendors) SetAppTokenTTL(sec int) { v.mu.Lock(); v.appTTL = sec; v.mu.Unlock() }

// Add registers people.
func (v *Vendors) Add(people ...Person) {
	v.mu.Lock()
	defer v.mu.Unlock()
	for i := range people {
		p := people[i]
		v.people[p.Key] = &p
	}
}

// Use selects who logs in at the next authorize page.
func (v *Vendors) Use(key string) { v.mu.Lock(); v.current = key; v.mu.Unlock() }

// Deny makes the user decline at the authorize page.
func (v *Vendors) Deny(d bool) { v.mu.Lock(); v.deny = d; v.mu.Unlock() }

// Fail makes the named API ("wecom.getuserinfo", "feishu.token", "dingtalk.me", …) answer with a vendor
// error: status 200 selects the vendor's in-body error envelope, anything else that HTTP status. 0 clears.
func (v *Vendors) Fail(api string, status int) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if status == 0 {
		delete(v.fail, api)
		return
	}
	v.fail[api] = status
}

// Hits returns how many requests the named API received.
func (v *Vendors) Hits(api string) int { v.mu.Lock(); defer v.mu.Unlock(); return v.hits[api] }

// RevokeAppTokens invalidates every application token issued so far (the vendor ending one early).
func (v *Vendors) RevokeAppTokens() { v.mu.Lock(); v.appToks = map[string]time.Time{}; v.mu.Unlock() }

// Issued lists every code and token the fake handed out, plus the app secret.
func (v *Vendors) Issued() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return append([]string{v.ClientSecret}, v.issued...)
}

// YAML renders the jwt_auth.sso.providers.<id> entry (indented for that position) pointing at the fake.
// redirectBase is the gateway's external base URL; extra lines are appended inside the provider entry.
func (v *Vendors) YAML(id, redirectBase, extra string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "      %s:\n        enabled: true\n        allow_insecure_http: true\n        redirect_url: %s/sso/callback/%s\n        api_base_url: %s\n",
		id, redirectBase, id, v.URL)
	switch id {
	case "dingtalk":
		fmt.Fprintf(&b, "        client_id: %s\n        client_secret: %s\n        auth_url: %s/oauth2/auth\n        legacy_api_base_url: %s\n", v.ClientID, v.ClientSecret, v.URL, v.URL)
	case "feishu":
		fmt.Fprintf(&b, "        client_id: %s\n        client_secret: %s\n        auth_url: %s/open-apis/authen/v1/authorize\n", v.ClientID, v.ClientSecret, v.URL)
	case "wecom":
		fmt.Fprintf(&b, "        corp_id: %s\n        agent_id: \"%s\"\n        client_secret: %s\n        auth_url: %s/wwlogin/sso/login\n", v.CorpID, v.AgentID, v.ClientSecret, v.URL)
	}
	b.WriteString(extra)
	return b.String()
}

// ---------- plumbing ----------

func vendorOf(api string) string { return api[:strings.IndexByte(api, '.')] }

func (v *Vendors) api(name string, h func(http.ResponseWriter, *http.Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v.mu.Lock()
		v.hits[name]++
		st := v.fail[name]
		v.mu.Unlock()
		if st != 0 {
			v.vendorError(w, vendorOf(name), name, st)
			return
		}
		h(w, r)
	}
}

func reply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

// vendorError writes an injected failure in the vendor's documented envelope.
func (v *Vendors) vendorError(w http.ResponseWriter, vendor, api string, status int) {
	switch {
	case vendor == "dingtalk" && (strings.HasSuffix(api, "userAccessToken") || strings.HasSuffix(api, ".me")):
		if status == 200 {
			status = 400 // the v1.0 APIs report errors through the HTTP status
		}
		reply(w, status, map[string]any{"requestId": "REQ-1", "code": "InvalidAuthentication", "message": "不合法的access_token"})
	case vendor == "feishu":
		reply(w, status, map[string]any{"code": 20050, "msg": "injected failure", "error": "server_error", "error_description": "An unexpected server error occurred."})
	default: // 企业微信 and the old 钉钉 APIs: HTTP 200 + errcode
		reply(w, status, map[string]any{"errcode": 60011, "errmsg": "no privilege to access/modify contact/party/agent"})
	}
}

func (v *Vendors) secret(prefix string) string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	s := prefix + hex.EncodeToString(b)
	v.issued = append(v.issued, s)
	return s
}

// grant issues a one-time code for the current person and sends the browser back.
func (v *Vendors) grant(w http.ResponseWriter, r *http.Request, vendor string, params func(code string, q url.Values)) {
	q := r.URL.Query()
	back, err := url.Parse(q.Get("redirect_uri"))
	if err != nil || back.Host == "" || q.Get("state") == "" {
		http.Error(w, "bad authorize request", http.StatusBadRequest)
		return
	}
	out := url.Values{"state": {q.Get("state")}}
	v.mu.Lock()
	if v.deny {
		out.Set("error", "access_denied")
	} else {
		code := v.secret("code-")
		v.codes[code] = pendingCode{person: v.current, vendor: vendor, challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri")}
		params(code, out)
	}
	v.mu.Unlock()
	back.RawQuery = out.Encode()
	http.Redirect(w, r, back.String(), http.StatusFound)
}

// redeem consumes a code (one use).
func (v *Vendors) redeem(code, vendor string) (pendingCode, *Person, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	pc, ok := v.codes[code]
	if !ok || pc.vendor != vendor {
		return pc, nil, false
	}
	delete(v.codes, code)
	p := v.people[pc.person]
	return pc, p, p != nil
}

func (v *Vendors) newAppToken() (string, int) {
	v.mu.Lock()
	defer v.mu.Unlock()
	tok := v.secret("app-")
	v.appToks[tok] = v.now().Add(time.Duration(v.appTTL) * time.Second)
	return tok, v.appTTL
}

func (v *Vendors) appTokenOK(tok string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	exp, ok := v.appToks[tok]
	return ok && v.now().Before(exp)
}

func (v *Vendors) find(match func(*Person) bool) *Person {
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, p := range v.people {
		if match(p) {
			return p
		}
	}
	return nil
}

func (v *Vendors) byUserToken(tok string) *Person {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.people[v.userToks[tok]]
}

func (v *Vendors) newUserToken(p *Person) string {
	v.mu.Lock()
	defer v.mu.Unlock()
	tok := v.secret("usr-")
	v.userToks[tok] = p.Key
	return tok
}

func readJSON(r *http.Request) map[string]any {
	var m map[string]any
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	_ = json.Unmarshal(raw, &m)
	if m == nil {
		m = map[string]any{}
	}
	return m
}

func numbers(ids []string) []int64 {
	out := make([]int64, 0, len(ids))
	for _, s := range ids {
		n, _ := strconv.ParseInt(s, 10, 64)
		out = append(out, n)
	}
	return out
}

// ---------- 钉钉 ----------

func (v *Vendors) dtAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("client_id") != v.ClientID || q.Get("response_type") != "code" || q.Get("prompt") != "consent" || !strings.HasPrefix(q.Get("scope"), "openid") {
		http.Error(w, "bad authorize request", http.StatusBadRequest)
		return
	}
	v.grant(w, r, "dingtalk", func(code string, out url.Values) { out.Set("authCode", code); out.Set("code", code) })
}

func (v *Vendors) dtUserToken(w http.ResponseWriter, r *http.Request) {
	m := readJSON(r)
	if m["clientId"] != v.ClientID || m["clientSecret"] != v.ClientSecret || m["grantType"] != "authorization_code" {
		reply(w, 400, map[string]any{"requestId": "REQ-2", "code": "invalidClientIdOrSecret", "message": "无效的clientId或者clientSecret"})
		return
	}
	code, _ := m["code"].(string)
	_, p, ok := v.redeem(code, "dingtalk")
	if !ok {
		reply(w, 400, map[string]any{"requestId": "REQ-3", "code": "invalidParameter.authCode.notFound", "message": "不存在的临时授权码: " + code})
		return
	}
	v.mu.Lock()
	refresh := v.secret("rfr-")
	v.mu.Unlock()
	reply(w, 200, map[string]any{"accessToken": v.newUserToken(p), "refreshToken": refresh, "expireIn": 7200, "corpId": v.CorpID})
}

func (v *Vendors) dtMe(w http.ResponseWriter, r *http.Request) {
	p := v.byUserToken(r.Header.Get("x-acs-dingtalk-access-token"))
	if p == nil || r.PathValue("id") != "me" {
		reply(w, 400, map[string]any{"requestId": "REQ-4", "code": "InvalidAuthentication", "message": "不合法的access_token"})
		return
	}
	reply(w, 200, map[string]any{"nick": "nick-" + p.Key, "unionId": p.UnionID, "openId": p.OpenID, "email": "personal-" + p.Email, "mobile": "13800000000", "stateCode": "86"})
}

func (v *Vendors) dtGetToken(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("appkey") != v.ClientID || q.Get("appsecret") != v.ClientSecret {
		reply(w, 200, map[string]any{"errcode": 40089, "errmsg": "不合法的corpid或corpsecret"})
		return
	}
	tok, ttl := v.newAppToken()
	reply(w, 200, map[string]any{"errcode": 0, "errmsg": "ok", "access_token": tok, "expires_in": ttl})
}

func (v *Vendors) dtByUnion(w http.ResponseWriter, r *http.Request) {
	if !v.appTokenOK(r.URL.Query().Get("access_token")) {
		reply(w, 200, map[string]any{"errcode": 40014, "errmsg": "不合法的access_token"})
		return
	}
	union, _ := readJSON(r)["unionid"].(string)
	p := v.find(func(p *Person) bool { return p.UnionID == union })
	if p == nil {
		reply(w, 200, map[string]any{"errcode": 60121, "errmsg": "未找到对应员工", "request_id": "r1"})
		return
	}
	ct := "0"
	if p.External {
		ct = "1"
	}
	// The documentation's own example returns these numbers as strings.
	reply(w, 200, map[string]any{"errcode": "0", "errmsg": "ok", "result": map[string]any{"contact_type": ct, "userid": p.UserID}, "request_id": "r2"})
}

func (v *Vendors) dtUserGet(w http.ResponseWriter, r *http.Request) {
	if !v.appTokenOK(r.URL.Query().Get("access_token")) {
		reply(w, 200, map[string]any{"errcode": 40014, "errmsg": "不合法的access_token"})
		return
	}
	id, _ := readJSON(r)["userid"].(string)
	p := v.find(func(p *Person) bool { return p.UserID == id && !p.External })
	if p == nil {
		reply(w, 200, map[string]any{"errcode": 60121, "errmsg": "未找到对应员工"})
		return
	}
	reply(w, 200, map[string]any{"errcode": 0, "errmsg": "ok", "request_id": "r3", "result": map[string]any{
		"userid": p.UserID, "unionid": p.UnionID, "name": "name-" + p.Key, "org_email": p.Email, "dept_id_list": numbers(p.Depts), "active": true,
	}})
}

// ---------- 飞书 ----------

func (v *Vendors) fsAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("client_id") != v.ClientID || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		http.Error(w, "bad authorize request", http.StatusBadRequest)
		return
	}
	v.grant(w, r, "feishu", func(code string, out url.Values) { out.Set("code", code) })
}

func (v *Vendors) fsToken(w http.ResponseWriter, r *http.Request) {
	m := readJSON(r)
	bad := func(code int, desc string) {
		reply(w, 400, map[string]any{"code": code, "error": "invalid_grant", "error_description": desc})
	}
	if m["client_id"] != v.ClientID || m["client_secret"] != v.ClientSecret || m["grant_type"] != "authorization_code" {
		bad(20002, "The client secret is invalid.")
		return
	}
	code, _ := m["code"].(string)
	pc, p, ok := v.redeem(code, "feishu")
	if !ok {
		bad(20003, "The authorization code is not found. Please note that an authorization code can only be used once.")
		return
	}
	if m["redirect_uri"] != pc.redirect {
		bad(20071, "The provided redirect URI does not match the one used during authorization.")
		return
	}
	verifier, _ := m["code_verifier"].(string)
	if sum := sha256.Sum256([]byte(verifier)); b64.EncodeToString(sum[:]) != pc.challenge {
		bad(20049, "PKCE code challenge failed.")
		return
	}
	reply(w, 200, map[string]any{"code": 0, "access_token": v.newUserToken(p), "expires_in": 7200, "token_type": "Bearer", "scope": "auth:user.id:read"})
}

func (v *Vendors) fsUserInfo(w http.ResponseWriter, r *http.Request) {
	p := v.byUserToken(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if p == nil {
		reply(w, 200, map[string]any{"code": 20005, "msg": "invalid access token"})
		return
	}
	reply(w, 200, map[string]any{"code": 0, "msg": "success", "data": map[string]any{
		"name": "name-" + p.Key, "open_id": p.OpenID, "union_id": p.UnionID, "user_id": p.UserID, "tenant_key": v.TenantKey,
		"enterprise_email": p.Email, "mobile": "+8613800000000",
	}})
}

func (v *Vendors) fsTenantToken(w http.ResponseWriter, r *http.Request) {
	m := readJSON(r)
	if m["app_id"] != v.ClientID || m["app_secret"] != v.ClientSecret {
		reply(w, 200, map[string]any{"code": 10014, "msg": "app secret invalid"})
		return
	}
	tok, ttl := v.newAppToken()
	reply(w, 200, map[string]any{"code": 0, "msg": "ok", "tenant_access_token": tok, "expire": ttl})
}

func (v *Vendors) fsContact(w http.ResponseWriter, r *http.Request) {
	if !v.appTokenOK(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")) {
		reply(w, 400, map[string]any{"code": 99991663, "msg": "Invalid access token for authorization. Please make a request with token attached."})
		return
	}
	id := r.PathValue("id")
	p := v.find(func(p *Person) bool { return p.OpenID == id && !p.External })
	if p == nil || r.URL.Query().Get("user_id_type") != "open_id" {
		reply(w, 400, map[string]any{"code": 41050, "msg": "no user authority error"})
		return
	}
	reply(w, 200, map[string]any{"code": 0, "msg": "success", "data": map[string]any{"user": map[string]any{
		"open_id": p.OpenID, "union_id": p.UnionID, "user_id": p.UserID, "department_ids": p.Depts,
		"status": map[string]any{"is_frozen": false, "is_resigned": p.Inactive, "is_activated": true, "is_exited": false},
	}}})
}

// ---------- 企业微信 ----------

func (v *Vendors) wcAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("login_type") != "CorpApp" || q.Get("appid") != v.CorpID || q.Get("agentid") != v.AgentID {
		http.Error(w, "bad login request", http.StatusBadRequest)
		return
	}
	v.grant(w, r, "wecom", func(code string, out url.Values) { out.Set("code", code) })
}

func (v *Vendors) wcGetToken(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("corpid") != v.CorpID || q.Get("corpsecret") != v.ClientSecret {
		reply(w, 200, map[string]any{"errcode": 40001, "errmsg": "invalid credential"})
		return
	}
	tok, ttl := v.newAppToken()
	reply(w, 200, map[string]any{"errcode": 0, "errmsg": "ok", "access_token": tok, "expires_in": ttl})
}

func (v *Vendors) wcUserInfo(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if !v.appTokenOK(q.Get("access_token")) {
		reply(w, 200, map[string]any{"errcode": 40014, "errmsg": "invalid access_token"})
		return
	}
	_, p, ok := v.redeem(q.Get("code"), "wecom")
	if !ok {
		reply(w, 200, map[string]any{"errcode": 40029, "errmsg": "invalid code"})
		return
	}
	if p.External {
		reply(w, 200, map[string]any{"errcode": 0, "errmsg": "ok", "openid": p.OpenID})
		return
	}
	reply(w, 200, map[string]any{"errcode": 0, "errmsg": "ok", "userid": p.UserID})
}

func (v *Vendors) wcUserGet(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if !v.appTokenOK(q.Get("access_token")) {
		reply(w, 200, map[string]any{"errcode": 40014, "errmsg": "invalid access_token"})
		return
	}
	p := v.find(func(p *Person) bool { return strings.EqualFold(p.UserID, q.Get("userid")) && !p.External })
	if p == nil {
		reply(w, 200, map[string]any{"errcode": 60111, "errmsg": "userid not found"})
		return
	}
	status := 1
	if p.Inactive {
		status = 2
	}
	reply(w, 200, map[string]any{"errcode": 0, "errmsg": "ok", "userid": p.UserID, "name": "name-" + p.Key,
		"department": numbers(p.Depts), "main_department": 1, "status": status, "biz_mail": p.Email})
}
