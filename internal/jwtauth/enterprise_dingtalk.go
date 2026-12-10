package jwtauth

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// 钉钉 (DingTalk) web login.
//
// Written from these pages of the official documentation (open.dingtalk.com; the page bodies were read
// from the documentation site's own content store):
//
//	[login]   获取登录用户的访问凭证   https://open.dingtalk.com/document/orgapp/obtain-identity-credentials
//	[web]     实现网页方式登录应用     https://open.dingtalk.com/document/orgapp/tutorial-obtaining-user-personal-information
//	[utoken]  获取用户token            https://open.dingtalk.com/document/orgapp/obtain-user-token
//	[me]      获取用户通讯录个人信息   https://open.dingtalk.com/document/orgapp/dingtalk-retrieve-user-information
//	[errors]  新版服务端API 错误码     https://open.dingtalk.com/document/orgapp/error-code
//	[gettoken] 获取企业内部应用的access_token (旧版) https://open.dingtalk.com/document/orgapp/obtain-orgapp-token
//	[byunion] 根据unionid获取用户userid https://open.dingtalk.com/document/orgapp/query-a-user-by-the-union-id
//	[user]    查询用户详情             https://open.dingtalk.com/document/orgapp/query-user-details
//
// and cross-checked against the vendor's generated Go SDK (github.com/alibabacloud-go/dingtalk,
// oauth2_1_0 and contact_1_0) for the JSON member names.

// dingtalkAuthURL builds the login page URL.
//
// [login]: https://login.dingtalk.com/oauth2/auth with redirect_uri, response_type=code, client_id,
// scope ("openid", or "openid corpid" to also learn the organisation the user chose), prompt=consent
// (all required) and state (returned unchanged). corpId restricts the organisation choice and is only
// meaningful with the corpid scope.
func dingtalkAuthURL(p *provider, flow *LoginFlow) (string, error) {
	u, err := url.Parse(p.cfg.AuthURL)
	if err != nil {
		return "", errors.New("invalid auth_url")
	}
	q := u.Query()
	q.Set("redirect_uri", p.cfg.RedirectURL)
	q.Set("response_type", "code")
	q.Set("client_id", p.cfg.ClientID)
	q.Set("scope", "openid")
	if p.cfg.CorpID != "" {
		q.Set("scope", "openid corpid")
		q.Set("corpId", p.cfg.CorpID)
	}
	q.Set("state", flow.State)
	q.Set("prompt", "consent")
	// The documentation shows the scope separator as an encoded space; url.Values writes "+".
	u.RawQuery = strings.ReplaceAll(q.Encode(), "+", "%20")
	return u.String(), nil
}

// dingtalkNewAPI interprets an answer of the new-style ("v1.0", api.dingtalk.com) APIs. [errors]: success
// is HTTP 200; failures are reported through the HTTP status (400/401/403/404/5xx) with a JSON body that
// carries a symbolic error code and a message (members "code" and "message", as the SDK exposes them).
func (p *provider) dingtalkNewAPI(api string, status int, obj map[string]any, callErr error, sensitive ...string) error {
	if callErr != nil {
		return p.unavailable(api, callErr)
	}
	if status == http.StatusOK && obj != nil {
		return nil
	}
	p.vendorFail(api, status, jStr(obj, "code"), jStr(obj, "message"), sensitive...)
	if status >= 500 || status == http.StatusOK {
		return p.unavailable(api, errors.New("unexpected answer"))
	}
	return rejected()
}

func dingtalkIdentify(ctx context.Context, p *provider, _ *LoginFlow, code string) (*vendorIdentity, error) {
	c := &p.cfg
	// [utoken] POST /v1.0/oauth2/userAccessToken {clientId, clientSecret, code, grantType:"authorization_code"}
	// -> {accessToken, refreshToken, expireIn, corpId}. The user token is used once below and discarded; the
	// refresh token is never requested again nor stored.
	st, obj, err := p.call(ctx, http.MethodPost, c.APIBaseURL+"/v1.0/oauth2/userAccessToken", nil, map[string]string{
		"clientId": c.ClientID, "clientSecret": c.ClientSecret, "code": code, "grantType": "authorization_code",
	})
	if err := p.dingtalkNewAPI("userAccessToken", st, obj, err, code); err != nil {
		return nil, err
	}
	userToken := jStr(obj, "accessToken")
	if userToken == "" {
		return nil, p.unavailable("userAccessToken", errors.New("no accessToken in the answer"))
	}
	if c.CorpID != "" && !constEq(jStr(obj, "corpId"), c.CorpID) {
		// [utoken] corpId = "所选企业corpId". The login asked for this organisation; anything else is refused.
		return nil, p.denied("登录所选的钉钉组织与网关配置的 corp_id 不一致 (organisation mismatch)")
	}
	// [me] GET /v1.0/contact/users/{unionId} with header x-acs-dingtalk-access-token: <user token>;
	// unionId "me" = the authorising user -> {nick, avatarUrl, mobile, openId, unionId, email, stateCode}.
	st, me, err := p.call(ctx, http.MethodGet, c.APIBaseURL+"/v1.0/contact/users/me", map[string]string{"x-acs-dingtalk-access-token": userToken}, nil)
	if err := p.dingtalkNewAPI("contact/users/me", st, me, err, code, userToken); err != nil {
		return nil, err
	}
	unionID := jStr(me, "unionId")
	if unionID == "" {
		return nil, p.denied("钉钉未返回用户的 unionId, 无法登录 (no unionId)")
	}
	vi := &vendorIdentity{ids: map[string]string{"unionid": unionID}, email: jStr(me, "email")}
	if !c.Lookup() {
		return vi, nil
	}

	// Directory lookup with the application's own credential: resolves the organisation userid (which also
	// proves the person is a member of this organisation) and the departments.
	// [byunion] POST https://oapi.dingtalk.com/topapi/user/getbyunionid?access_token=… {"unionid": …}
	// -> {errcode, errmsg, result:{contact_type (0 员工 / 1 外部联系人), userid}}; 60121 = 未找到对应员工.
	res, err := p.dingtalkLegacy(ctx, "topapi/user/getbyunionid", map[string]string{"unionid": unionID}, code, userToken)
	if err != nil {
		return nil, err
	}
	userid := jStr(res, "userid")
	if ct, ok := jInt(res, "contact_type"); !ok || ct != 0 || userid == "" {
		return nil, p.denied("该钉钉账号不是本组织的内部员工 (not an internal member)")
	}
	// [user] POST https://oapi.dingtalk.com/topapi/v2/user/get?access_token=… {"userid": …}
	// -> result:{userid, unionid, email, org_email, dept_id_list:[Number], …}.
	u, err := p.dingtalkLegacy(ctx, "topapi/v2/user/get", map[string]string{"userid": userid}, code, userToken)
	if err != nil {
		return nil, err
	}
	// The record must be the person who logged in: same userid, and the same unionid when it is returned.
	if jStr(u, "userid") != userid || (jStr(u, "unionid") != "" && jStr(u, "unionid") != unionID) {
		return nil, p.denied("钉钉通讯录返回的成员与登录用户不一致 (directory record mismatch)")
	}
	depts, ok := jIDList(u, "dept_id_list")
	if !ok {
		return nil, p.denied("钉钉通讯录返回的部门信息无法识别 (unreadable department list)")
	}
	vi.ids["userid"], vi.depts = userid, depts
	if m := jStr(u, "org_email"); m != "" {
		vi.email = m
	} else if m := jStr(u, "email"); m != "" {
		vi.email = m
	}
	return vi, nil
}

// dingtalkLegacy calls one of the old-style "oapi" APIs with the application token and returns "result".
// Envelope: {errcode, errmsg, result, request_id}; errcode 0 is success ([byunion], [user]).
func (p *provider) dingtalkLegacy(ctx context.Context, api string, body map[string]string, sensitive ...string) (map[string]any, error) {
	tok, err := p.app.get(ctx)
	if err != nil {
		return nil, p.unavailable("gettoken", err)
	}
	st, obj, err := p.call(ctx, http.MethodPost, p.cfg.LegacyAPIBaseURL+"/"+api+"?access_token="+url.QueryEscape(tok), nil, body)
	if err != nil {
		return nil, p.unavailable(api, err)
	}
	code, ok := jInt(obj, "errcode")
	if st != http.StatusOK || !ok || code != 0 {
		p.vendorFail(api, st, code, jStr(obj, "errmsg"), append(sensitive, tok)...)
		switch {
		case ok && code == 60121: // [byunion] 未找到对应员工
			return nil, p.denied("该钉钉账号不是本组织的成员 (member not found)")
		case ok && (code == 40014 || code == 42001):
			// Not from a page read for this implementation (written from memory): 40014 / 42001 are the
			// invalid / expired access_token codes of the old APIs. Used only to refresh the token earlier.
			p.app.invalidate(tok)
		}
		return nil, p.unavailable(api, errors.New("vendor error"))
	}
	res := jObj(obj, "result")
	if res == nil {
		return nil, p.unavailable(api, errors.New("no result in the answer"))
	}
	return res, nil
}

// dingtalkAppToken fetches the application access token for the old-style APIs.
//
// [gettoken] GET https://oapi.dingtalk.com/gettoken?appkey=…&appsecret=… -> {errcode, errmsg,
// access_token, expires_in}. "access_token的有效期为7200秒（2小时），有效期内重复获取会返回相同结果并自动续期";
// "开发者需要缓存access_token"; "不能频繁调用gettoken接口，否则会受到频率拦截". The page is filed under
// historical documents ("仅保持现有功能"), but it is the credential the two directory APIs above document.
func (p *provider) dingtalkAppToken(ctx context.Context) (string, time.Duration, error) {
	q := url.Values{"appkey": {p.cfg.ClientID}, "appsecret": {p.cfg.ClientSecret}}
	st, obj, err := p.call(ctx, http.MethodGet, p.cfg.LegacyAPIBaseURL+"/gettoken?"+q.Encode(), nil, nil)
	if err != nil {
		return "", 0, err
	}
	code, ok := jInt(obj, "errcode")
	if st != http.StatusOK || !ok || code != 0 {
		p.vendorFail("gettoken", st, code, jStr(obj, "errmsg"))
		return "", 0, errors.New("vendor error")
	}
	ttl, _ := jInt(obj, "expires_in")
	return jStr(obj, "access_token"), time.Duration(ttl) * time.Second, nil
}
