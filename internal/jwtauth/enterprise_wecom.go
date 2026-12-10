package jwtauth

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// 企业微信 (WeCom) web login for self-built applications.
//
// Written from these pages of the official documentation (developer.work.weixin.qq.com):
//
//	[login]    企业微信Web登录        https://developer.work.weixin.qq.com/document/path/98152
//	[gettoken] 获取access_token       https://developer.work.weixin.qq.com/document/path/91039
//	[userinfo] 获取访问用户身份       https://developer.work.weixin.qq.com/document/path/91023
//	[user]     读取成员               https://developer.work.weixin.qq.com/document/path/90196
//
// Mobile number and private mailbox are "sensitive information" that needs the member's explicit OAuth2
// authorisation (scope snsapi_privateinfo + user_ticket). That flow is not implemented: the mailbox is
// recorded only when [user] happens to return it (apps created before 2022-06-20).

// wecomAuthURL builds the web login URL.
//
// [login]: https://login.work.weixin.qq.com/wwlogin/sso/login with login_type=CorpApp (self-built app),
// appid (the CorpID), agentid, redirect_uri (a configured trusted domain) and state; the browser returns
// to redirect_uri?code=CODE&state=STATE.
func wecomAuthURL(p *provider, flow *LoginFlow) (string, error) {
	u, err := url.Parse(p.cfg.AuthURL)
	if err != nil {
		return "", errors.New("invalid auth_url")
	}
	q := u.Query()
	q.Set("login_type", "CorpApp")
	q.Set("appid", p.cfg.CorpID)
	q.Set("agentid", p.cfg.AgentID)
	q.Set("redirect_uri", p.cfg.RedirectURL)
	q.Set("state", flow.State)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// wecomGet calls a cgi-bin API with the application token. Envelope: {errcode, errmsg, …}; errcode 0 is
// success ([gettoken], [userinfo], [user]). The token travels in the query string, as the protocol requires.
func (p *provider) wecomGet(ctx context.Context, api string, q url.Values, sensitive ...string) (map[string]any, int64, error) {
	tok, err := p.app.get(ctx)
	if err != nil {
		return nil, 0, p.unavailable("gettoken", err)
	}
	q.Set("access_token", tok)
	st, obj, err := p.call(ctx, http.MethodGet, p.cfg.APIBaseURL+"/cgi-bin/"+api+"?"+q.Encode(), nil, nil)
	if err != nil {
		return nil, 0, p.unavailable(api, err)
	}
	code, ok := jInt(obj, "errcode")
	if st != http.StatusOK || !ok || code != 0 {
		p.vendorFail(api, st, code, jStr(obj, "errmsg"), append(sensitive, tok)...)
		if ok && (code == 40014 || code == 42001) {
			// Not from a page read for this implementation (written from memory): invalid / expired
			// access_token. [gettoken] only says the token can be invalidated early and must then be fetched
			// again; these codes are used for nothing but that earlier refresh.
			p.app.invalidate(tok)
		}
		if !ok || code == 0 {
			code = -1
		}
		return nil, code, p.unavailable(api, errors.New("vendor error"))
	}
	return obj, 0, nil
}

func wecomIdentify(ctx context.Context, p *provider, _ *LoginFlow, code string) (*vendorIdentity, error) {
	// [userinfo] GET /cgi-bin/auth/getuserinfo?access_token=…&code=… -> member of the enterprise:
	// {errcode, errmsg, userid, …}; anybody else: {errcode, errmsg, openid, external_userid}. The code is
	// usable once and expires after 5 minutes; 40029 = invalid code.
	obj, ec, err := p.wecomGet(ctx, "auth/getuserinfo", url.Values{"code": {code}}, code)
	if err != nil {
		if ec == 40029 {
			return nil, rejected()
		}
		return nil, err
	}
	userid := jStr(obj, "userid")
	if userid == "" {
		return nil, p.denied("该企业微信账号不是本企业成员 (not a member of the enterprise)")
	}
	vi := &vendorIdentity{ids: map[string]string{"userid": userid}}
	if !p.cfg.Lookup() {
		return vi, nil
	}
	// [user] GET /cgi-bin/user/get?access_token=…&userid=… -> {errcode, errmsg, userid,
	// department:[int] (only departments the app may see), status (1 已激活, 2 已禁用, 4 未激活, 5 退出企业), …}.
	u, _, err := p.wecomGet(ctx, "user/get", url.Values{"userid": {userid}}, code)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(jStr(u, "userid"), userid) { // [user]: userid is case-insensitive
		return nil, p.denied("企业微信通讯录返回的成员与登录用户不一致 (directory record mismatch)")
	}
	if status, ok := jInt(u, "status"); !ok || status != 1 {
		return nil, p.denied("该企业微信账号未激活、已禁用或已退出企业 (account not active)")
	}
	depts, ok := jIDList(u, "department")
	if !ok {
		return nil, p.denied("企业微信通讯录返回的部门信息无法识别 (unreadable department list)")
	}
	vi.depts = depts
	if vi.email = jStr(u, "biz_mail"); vi.email == "" {
		vi.email = jStr(u, "email")
	}
	return vi, nil
}

// wecomAppToken fetches the application access token.
//
// [gettoken] GET /cgi-bin/gettoken?corpid=ID&corpsecret=SECRET -> {errcode, errmsg, access_token,
// expires_in}. The token must be cached ("不能频繁调用gettoken接口，否则会受到频率拦截"), per application;
// its validity is expires_in (normally 7200 s) and it can be invalidated early.
func (p *provider) wecomAppToken(ctx context.Context) (string, time.Duration, error) {
	q := url.Values{"corpid": {p.cfg.CorpID}, "corpsecret": {p.cfg.ClientSecret}}
	st, obj, err := p.call(ctx, http.MethodGet, p.cfg.APIBaseURL+"/cgi-bin/gettoken?"+q.Encode(), nil, nil)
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
