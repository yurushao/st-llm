package jwtauth

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// 飞书 (Feishu / Lark) web login.
//
// Written from these pages of the official documentation (open.feishu.cn):
//
//	[authorize] 获取授权码                       https://open.feishu.cn/document/common-capabilities/sso/api/obtain-oauth-code
//	[token]     获取 user_access_token（v2 版本） https://open.feishu.cn/document/authentication-management/access-token/get-user-access-token
//	[userinfo]  获取用户信息                     https://open.feishu.cn/document/server-docs/authentication-management/login-state-management/get
//	[tenant]    自建应用获取 tenant_access_token https://open.feishu.cn/document/server-docs/authentication-management/access-token/tenant_access_token_internal
//	[contact]   获取单个用户信息                 https://open.feishu.cn/document/server-docs/contact-v3/user/get
//
// [token] and [tenant] carry a notice that a newer version of the API exists ([token] names the v3 endpoint
// https://accounts.feishu.cn/oauth/v3/token). The newer pages could not be read when this was written, so
// the versions implemented here are the ones documented on the pages above.
//
// Lark (international) and private deployments use other hosts: set auth_url and api_base_url.

// feishuAuthURL builds the authorize URL.
//
// [authorize]: GET https://accounts.feishu.cn/open-apis/authen/v1/authorize with client_id (App ID),
// response_type=code, redirect_uri (all required), optional scope (space separated), state,
// code_challenge and code_challenge_method (S256 | plain). The browser returns with code and state, or
// with error=access_denied and state. The code is valid for 5 minutes and usable once.
func feishuAuthURL(p *provider, flow *LoginFlow) (string, error) {
	u, err := url.Parse(p.cfg.AuthURL)
	if err != nil {
		return "", errors.New("invalid auth_url")
	}
	challenge := sha256.Sum256([]byte(flow.Verifier))
	q := u.Query()
	q.Set("client_id", p.cfg.ClientID)
	q.Set("response_type", "code")
	q.Set("redirect_uri", p.cfg.RedirectURL)
	if len(p.cfg.Scopes) > 0 {
		q.Set("scope", strings.Join(p.cfg.Scopes, " "))
	}
	q.Set("state", flow.State)
	q.Set("code_challenge", b64.EncodeToString(challenge[:]))
	q.Set("code_challenge_method", "S256")
	u.RawQuery = strings.ReplaceAll(q.Encode(), "+", "%20")
	return u.String(), nil
}

// feishuEnvelope checks the {code, msg} envelope of the open-apis: code 0 is success. A missing code is
// treated as a failure.
func feishuEnvelope(status int, obj map[string]any) (code int64, ok bool) {
	code, has := jInt(obj, "code")
	return code, status == http.StatusOK && has && code == 0
}

func feishuIdentify(ctx context.Context, p *provider, flow *LoginFlow, code string) (*vendorIdentity, error) {
	c := &p.cfg
	// [token] POST /open-apis/authen/v2/oauth/token, Content-Type application/json; charset=utf-8, body
	// {grant_type:"authorization_code", client_id, client_secret, code, redirect_uri, code_verifier}
	// -> {code:0, access_token, expires_in, token_type:"Bearer", scope, …}; failures are HTTP 400/500/503
	// with {code, error, error_description} (20003/20004/20065: code unknown, expired or already used).
	st, obj, err := p.call(ctx, http.MethodPost, c.APIBaseURL+"/open-apis/authen/v2/oauth/token", nil, map[string]string{
		"grant_type": "authorization_code", "client_id": c.ClientID, "client_secret": c.ClientSecret,
		"code": code, "redirect_uri": c.RedirectURL, "code_verifier": flow.Verifier,
	})
	if err != nil {
		return nil, p.unavailable("oauth/token", err)
	}
	if ec, ok := feishuEnvelope(st, obj); !ok {
		p.vendorFail("oauth/token", st, ec, jStr(obj, "error")+" "+jStr(obj, "error_description"), code)
		if st >= 500 {
			return nil, p.unavailable("oauth/token", errors.New("vendor error"))
		}
		return nil, rejected()
	}
	userToken := jStr(obj, "access_token")
	if userToken == "" {
		return nil, p.unavailable("oauth/token", errors.New("no access_token in the answer"))
	}
	// [userinfo] GET /open-apis/authen/v1/user_info, Authorization: Bearer <user_access_token>
	// -> {code, msg, data:{open_id, union_id, tenant_key, name, …; user_id / email / enterprise_email /
	// mobile only with the matching permission}}. The page warns that email and mobile are not verified by
	// the user: they are recorded for display and never used to identify anybody.
	st, obj, err = p.call(ctx, http.MethodGet, c.APIBaseURL+"/open-apis/authen/v1/user_info", map[string]string{"Authorization": "Bearer " + userToken}, nil)
	if err != nil {
		return nil, p.unavailable("user_info", err)
	}
	if ec, ok := feishuEnvelope(st, obj); !ok {
		p.vendorFail("user_info", st, ec, jStr(obj, "msg"), code, userToken)
		if st >= 500 {
			return nil, p.unavailable("user_info", errors.New("vendor error"))
		}
		return nil, rejected() // 20005 invalid token, 20008/20021/20022/20023 no such / resigned / frozen / unregistered user
	}
	data := jObj(obj, "data")
	openID := jStr(data, "open_id")
	if openID == "" {
		return nil, p.denied("飞书未返回用户的 open_id, 无法登录 (no open_id)")
	}
	if c.TenantKey != "" && !constEq(jStr(data, "tenant_key"), c.TenantKey) {
		return nil, p.denied("登录账号所属的飞书租户与网关配置的 tenant_key 不一致 (tenant mismatch)")
	}
	vi := &vendorIdentity{ids: map[string]string{"open_id": openID}}
	for _, k := range []string{"union_id", "user_id"} {
		if v := jStr(data, k); v != "" {
			vi.ids[k] = v
		}
	}
	vi.email = jStr(data, "enterprise_email")
	if vi.email == "" {
		vi.email = jStr(data, "email")
	}
	if !c.Lookup() {
		return vi, nil
	}

	// Directory lookup with the tenant credential: departments, and proof that the account is a visible,
	// current member of this tenant.
	// [contact] GET /open-apis/contact/v3/users/:user_id?user_id_type=open_id&department_id_type=…,
	// Authorization: Bearer <tenant_access_token> -> {code, msg, data:{user:{open_id, union_id,
	// department_ids:[string], status:{is_frozen, is_resigned, is_activated, is_exited}, …}}}.
	// Errors are HTTP 400: 41050 no user authority (user outside the app's contact scope), 41012 invalid id.
	tok, err := p.app.get(ctx)
	if err != nil {
		return nil, p.unavailable("tenant_access_token", err)
	}
	q := url.Values{"user_id_type": {"open_id"}, "department_id_type": {c.DepartmentIDType}}
	st, obj, err = p.call(ctx, http.MethodGet, c.APIBaseURL+"/open-apis/contact/v3/users/"+url.PathEscape(openID)+"?"+q.Encode(),
		map[string]string{"Authorization": "Bearer " + tok}, nil)
	if err != nil {
		return nil, p.unavailable("contact/users", err)
	}
	if ec, ok := feishuEnvelope(st, obj); !ok {
		p.vendorFail("contact/users", st, ec, jStr(obj, "msg"), code, userToken, tok)
		switch {
		case ec == 41050 || ec == 41012:
			return nil, p.denied("应用无权读取该飞书账号的通讯录信息 (请将其加入应用的通讯录权限范围), 无法确认其部门")
		case ec == 99991663 || ec == 99991661 || ec == 99991668:
			// Not from a page read for this implementation (written from memory): generic "access token
			// invalid/expired" codes. Used only to refresh the tenant token earlier.
			p.app.invalidate(tok)
		}
		return nil, p.unavailable("contact/users", errors.New("vendor error"))
	}
	u := jObj(jObj(obj, "data"), "user")
	if u == nil || jStr(u, "open_id") != openID || (jStr(u, "union_id") != "" && vi.ids["union_id"] != "" && jStr(u, "union_id") != vi.ids["union_id"]) {
		return nil, p.denied("飞书通讯录返回的成员与登录用户不一致 (directory record mismatch)")
	}
	if s := jObj(u, "status"); s != nil && (jBool(s, "is_resigned") || jBool(s, "is_frozen") || jBool(s, "is_exited")) {
		return nil, p.denied("该飞书账号已离职或被冻结 (account resigned or frozen)")
	}
	depts, ok := jIDList(u, "department_ids")
	if !ok {
		return nil, p.denied("飞书通讯录返回的部门信息无法识别 (unreadable department list)")
	}
	vi.depts = depts
	for _, k := range []string{"union_id", "user_id"} {
		if vi.ids[k] == "" && jStr(u, k) != "" {
			vi.ids[k] = jStr(u, k)
		}
	}
	if vi.email == "" {
		if vi.email = jStr(u, "enterprise_email"); vi.email == "" {
			vi.email = jStr(u, "email")
		}
	}
	return vi, nil
}

// feishuTenantToken fetches the tenant access token of a self-built app.
//
// [tenant] POST /open-apis/auth/v3/tenant_access_token/internal {app_id, app_secret}
// -> {code, msg, tenant_access_token, expire (seconds)}. "tenant_access_token 的最大有效期是 2 小时";
// with 30 minutes or more left the same token is returned, with less a new one (both stay valid).
func (p *provider) feishuTenantToken(ctx context.Context) (string, time.Duration, error) {
	st, obj, err := p.call(ctx, http.MethodPost, p.cfg.APIBaseURL+"/open-apis/auth/v3/tenant_access_token/internal", nil,
		map[string]string{"app_id": p.cfg.ClientID, "app_secret": p.cfg.ClientSecret})
	if err != nil {
		return "", 0, err
	}
	if ec, ok := feishuEnvelope(st, obj); !ok {
		p.vendorFail("tenant_access_token", st, ec, jStr(obj, "msg"))
		return "", 0, errors.New("vendor error")
	}
	ttl, _ := jInt(obj, "expire")
	return jStr(obj, "tenant_access_token"), time.Duration(ttl) * time.Second, nil
}
