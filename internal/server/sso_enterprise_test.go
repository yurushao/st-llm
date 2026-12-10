package server

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"stllm/internal/jwtauth/jwttest"
)

// End-to-end tests of the 钉钉 / 飞书 / 企业微信 console login through the real HTTP stack, against
// jwttest.Vendors (a local fake modelling the documented APIs — not the real services). No OIDC issuer is
// configured in these gateways: the enterprise providers must work on their own.

var entE2EPeople = []jwttest.Person{
	{Key: "alice", UserID: "alice", UnionID: "union-alice", OpenID: "ou_alice", Depts: []string{"10", "20"}, Email: "alice@corp.example"},
	{Key: "bob", UserID: "bob", UnionID: "union-bob", OpenID: "ou_bob", Depts: []string{"30"}, Email: "bob@corp.example"},
	{Key: "carol", UserID: "carol", UnionID: "union-carol", OpenID: "ou_carol", Depts: []string{"40"}},
}

const entE2ERoles = `        roles: { admin_users: [nobody-else], admin_departments: ["10"], viewer_departments: ["30"] }
        teams: { map: { "20": eng } }
        users: { auto_create: true }
`

func newEnterpriseHarness(t *testing.T, providers ...string) (*harness, *jwttest.Vendors) {
	t.Helper()
	v := jwttest.NewVendors()
	t.Cleanup(v.Close)
	v.Add(entE2EPeople...)
	var b strings.Builder
	b.WriteString("\njwt_auth:\n  sso:\n    session_ttl: 30m\n    providers:\n")
	for _, id := range providers {
		b.WriteString(v.YAML(id, "http://gateway.test", entE2ERoles))
	}
	h := newHarness(t, b.String())
	if r := h.do("POST", "/team/new", masterKey, map[string]any{"team_id": "eng", "team_alias": "工程部"}); r.Status != 200 {
		t.Fatalf("team/new: %d %s", r.Status, r.Body)
	}
	return h, v
}

// entStart plays browser → gateway /sso/login?provider= → vendor login page → back with a code.
func entStart(t *testing.T, h *harness, v *jwttest.Vendors, prov, who string) ssoAttempt {
	t.Helper()
	v.Use(who)
	res, err := noRedirect.Get(h.gw.URL + "/sso/login?provider=" + prov)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	loc := res.Header.Get("Location")
	if res.StatusCode != http.StatusFound || !strings.HasPrefix(loc, v.URL+"/") {
		t.Fatalf("/sso/login?provider=%s: %d → %q", prov, res.StatusCode, loc)
	}
	var cookie *http.Cookie
	for _, c := range res.Cookies() {
		if c.Name == ssoFlowCookie {
			cookie = c
		}
	}
	if cookie == nil || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/sso/callback/"+prov || cookie.MaxAge <= 0 {
		t.Fatalf("flow cookie attributes: %+v", cookie)
	}
	if res.Header.Get("Cache-Control") != "no-store" || res.Header.Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("/sso/login must not be cacheable and must not leak a referrer")
	}
	lu, _ := url.Parse(loc)
	for _, secret := range []string{v.ClientSecret, cookie.Value} {
		if strings.Contains(loc, secret) {
			t.Fatal("secret material in the login URL")
		}
	}
	res2, err := noRedirect.Get(loc)
	if err != nil {
		t.Fatal(err)
	}
	res2.Body.Close()
	back, err := url.Parse(res2.Header.Get("Location"))
	if err != nil || res2.StatusCode != http.StatusFound || back.Host != "gateway.test" || back.Path != "/sso/callback/"+prov {
		t.Fatalf("vendor login page: %d → %q", res2.StatusCode, res2.Header.Get("Location"))
	}
	return ssoAttempt{cookie: cookie, callback: back.Path + "?" + back.RawQuery, state: lu.Query().Get("state")}
}

func entSession(t *testing.T, h *harness, v *jwttest.Vendors, prov, who string) string {
	t.Helper()
	at := entStart(t, h, v, prov, who)
	code, _, body := ssoFinish(t, h, at.callback, at.cookie)
	m := handoffRe.FindStringSubmatch(body)
	if code != 200 || m == nil {
		t.Fatalf("%s login of %s: %d %s", prov, who, code, body)
	}
	return m[1]
}

func noVendorSecrets(t *testing.T, v *jwttest.Vendors, what, text string) {
	t.Helper()
	for _, s := range v.Issued() {
		if strings.Contains(text, s) {
			t.Fatalf("%s contains a vendor credential (%s…)", what, s[:8])
		}
	}
}

func auditHas(t *testing.T, h *harness, match func(a map[string]any) bool) bool {
	data, _ := h.do("GET", "/audit/logs?limit=200", masterKey, nil).JSON(t)["data"].([]any)
	for _, e := range data {
		if a, _ := e.(map[string]any); a != nil && a["action"] == "sso.login" && match(a) {
			return true
		}
	}
	return false
}

func TestEnterpriseSSOConsoleLogin(t *testing.T) {
	h, v := newEnterpriseHarness(t, "dingtalk", "feishu", "wecom")

	// /sso/config lists one login per provider; the OIDC login is off and unchanged in shape.
	cfg := h.do("GET", "/sso/config", "", nil)
	want := `{"enabled":false,"login_path":"/sso/login","providers":[` +
		`{"id":"dingtalk","name":"钉钉","login_path":"/sso/login?provider=dingtalk"},` +
		`{"id":"feishu","name":"飞书","login_path":"/sso/login?provider=feishu"},` +
		`{"id":"wecom","name":"企业微信","login_path":"/sso/login?provider=wecom"}]}`
	if got := strings.TrimSpace(string(cfg.Body)); cfg.Status != 200 || got != want {
		t.Fatalf("/sso/config:\n got %s\nwant %s", got, want)
	}
	noVendorSecrets(t, v, "/sso/config", string(cfg.Body))
	if strings.Contains(string(cfg.Body), v.ClientID) || strings.Contains(string(cfg.Body), v.CorpID) {
		t.Fatal("/sso/config must not reveal app ids")
	}
	// Without issuers the OIDC entry points stay 404, and so does an unknown provider.
	for _, p := range []string{"/sso/login", "/sso/login?provider=oidc", "/sso/callback?code=x&state=y", "/sso/login?provider=github", "/sso/login?provider=", "/sso/callback/github?code=x&state=y"} {
		if r := h.do("GET", p, "", nil); r.Status != 404 {
			t.Fatalf("%s: %d", p, r.Status)
		}
	}

	subjects := map[string]string{"dingtalk": "dingtalk:union-alice", "feishu": "feishu:union-alice", "wecom": "wecom:alice"}
	for _, prov := range []string{"dingtalk", "feishu", "wecom"} {
		at := entStart(t, h, v, prov, "alice")
		code, hdr, body := ssoFinish(t, h, at.callback, at.cookie)
		m := handoffRe.FindStringSubmatch(body)
		if code != 200 || m == nil {
			t.Fatalf("%s callback: %d %s", prov, code, body)
		}
		session := m[1]
		if !strings.Contains(body, "location.replace('../../ui/')") || !strings.Contains(hdr.Get("Content-Security-Policy"), "default-src 'none'") ||
			hdr.Get("Cache-Control") != "no-store" || hdr.Get("X-Frame-Options") != "DENY" {
			t.Fatalf("%s handoff page: %v %s", prov, hdr, body)
		}
		noVendorSecrets(t, v, prov+" handoff page", body)
		cleared := false
		for _, sc := range hdr.Values("Set-Cookie") {
			cleared = cleared || (strings.HasPrefix(sc, ssoFlowCookie+"=;") && strings.Contains(sc, "Max-Age=0"))
			if strings.Contains(sc, "stsso1.") {
				t.Fatal("the session token must not be put into a cookie")
			}
		}
		if !cleared {
			t.Fatalf("%s: the flow cookie must be cleared: %v", prov, hdr.Values("Set-Cookie"))
		}

		// The admin session works as the console's credential and can write.
		st := h.do("GET", "/admin/status", session, nil)
		if st.Status != 200 || st.JSON(t)["role"] != "admin" {
			t.Fatalf("%s /admin/status: %d %s", prov, st.Status, st.Body)
		}
		if r := h.do("POST", "/team/new", session, map[string]any{"team_id": "made-by-" + prov}); r.Status != 200 {
			t.Fatalf("%s admin write: %d %s", prov, r.Status, r.Body)
		}
		subject := subjects[prov]
		eventually(t, prov+": audit trail of the login and of the write", func() bool {
			data, _ := h.do("GET", "/audit/logs?limit=200", masterKey, nil).JSON(t)["data"].([]any)
			login, write := false, false
			for _, e := range data {
				a := e.(map[string]any)
				d, _ := a["detail"].(map[string]any)
				login = login || (a["action"] == "sso.login" && a["actor"] == "sso:"+subject && a["success"] == true && d["provider"] == prov && d["role"] == "admin" && d["team_id"] == "eng")
				write = write || (a["action"] == "team.new" && a["actor"] == "sso:"+subject)
			}
			return login && write
		})
		// The user record was provisioned (users.auto_create) with the directory mailbox.
		if u := h.do("GET", "/user/info?user_id="+url.QueryEscape(subject), masterKey, nil); u.Status != 200 || !strings.Contains(string(u.Body), "alice@corp.example") {
			t.Fatalf("%s provisioned user: %d %s", prov, u.Status, u.Body)
		}

		// Replay of the complete callback (same URL, same cookie): refused before the vendor is asked again.
		if code, _, body := ssoFinish(t, h, at.callback, at.cookie); code != 400 || handoffRe.MatchString(body) {
			t.Fatalf("%s replayed callback: %d", prov, code)
		}
		// Missing cookie, missing state, wrong state.
		fresh := entStart(t, h, v, prov, "alice")
		if code, _, body := ssoFinish(t, h, fresh.callback, nil); code != 400 || handoffRe.MatchString(body) {
			t.Fatalf("%s callback without the flow cookie: %d", prov, code)
		}
		cb, _ := url.Parse(fresh.callback)
		q := cb.Query()
		q.Del("state")
		if code, _, _ := ssoFinish(t, h, cb.Path+"?"+q.Encode(), fresh.cookie); code != 400 {
			t.Fatalf("%s callback without state: %d", prov, code)
		}
		wrong := "A" + fresh.state[1:] // change the first character (it may already be "A": then use "B")
		if wrong == fresh.state {
			wrong = "B" + fresh.state[1:]
		}
		q.Set("state", wrong)
		if code, _, _ := ssoFinish(t, h, cb.Path+"?"+q.Encode(), fresh.cookie); code != 400 {
			t.Fatalf("%s callback with a wrong state: %d", prov, code)
		}
		// Login CSRF: the attacker's callback in a victim browser holding another flow.
		victim, attacker := entStart(t, h, v, prov, "bob"), entStart(t, h, v, prov, "alice")
		if code, _, body := ssoFinish(t, h, attacker.callback, victim.cookie); code != 400 || handoffRe.MatchString(body) {
			t.Fatalf("%s callback bound to another browser's flow: %d", prov, code)
		}
		// Tampered cookie: one character of the sealed flow is replaced by a DIFFERENT one. (Writing a fixed
		// "A" is a no-op whenever that character already is "A" — 1 in 64 per provider — and the untouched
		// cookie then rightly completes the login.)
		flip := byte('A')
		if attacker.cookie.Value[10] == flip {
			flip = 'B'
		}
		tampered := attacker.cookie.Value[:10] + string(flip) + attacker.cookie.Value[11:]
		if code, _, body := ssoFinish(t, h, attacker.callback, &http.Cookie{Name: ssoFlowCookie, Value: tampered}); code != 400 || handoffRe.MatchString(body) {
			t.Fatalf("%s tampered cookie: %d", prov, code)
		}
		// The tampered attempt must not have consumed the flow's state: the genuine cookie still completes it
		// (a state is spent only by a callback that proved possession of the flow), exactly once.
		if code, _, body := ssoFinish(t, h, attacker.callback, attacker.cookie); code != 200 || !handoffRe.MatchString(body) {
			t.Fatalf("%s genuine callback after a tampered one: %d", prov, code)
		}
		if code, _, body := ssoFinish(t, h, attacker.callback, attacker.cookie); code != 400 || handoffRe.MatchString(body) {
			t.Fatalf("%s second use of a completed flow: %d", prov, code)
		}

		// Viewer by department: reads, cannot write.
		viewer := entSession(t, h, v, prov, "bob")
		if r := h.do("GET", "/key/list", viewer, nil); r.Status != 200 {
			t.Fatalf("%s viewer read: %d %s", prov, r.Status, r.Body)
		}
		if r := h.do("POST", "/key/generate", viewer, map[string]any{}); r.Status != 403 {
			t.Fatalf("%s viewer write: %d %s", prov, r.Status, r.Body)
		}

		// Fail closed: carol authenticates at the vendor, is on no allow-list, gets a clear page, an audit
		// entry and no session.
		c := entStart(t, h, v, prov, "carol")
		code, _, body = ssoFinish(t, h, c.callback, c.cookie)
		if code != 403 || handoffRe.MatchString(body) || strings.Contains(body, "stsso1.") || !strings.Contains(body, "未被授予控制台访问权限") ||
			!strings.Contains(body, `href="../../sso/login?provider=`+prov+`"`) || strings.Contains(body, "<script") {
			t.Fatalf("%s login without access: %d %s", prov, code, body)
		}
		noVendorSecrets(t, v, prov+" no-access page", body)
		denied := strings.Replace(subject, "alice", "carol", 1)
		eventually(t, prov+": audit entry of the refused login", func() bool {
			return auditHas(t, h, func(a map[string]any) bool {
				d, _ := a["detail"].(map[string]any)
				return a["success"] == false && a["actor"] == "sso:"+denied && d["provider"] == prov && d["user_id"] == denied
			})
		})
		if u := h.do("GET", "/user/info?user_id="+url.QueryEscape(denied), masterKey, nil); u.Status == 200 {
			t.Fatalf("%s: a refused login must not provision a user: %s", prov, u.Body)
		}

		// The user declines at the vendor: reported, audited, no session — but only for a flow of this browser.
		v.Deny(true)
		d := entStart(t, h, v, prov, "alice")
		v.Deny(false)
		if code, _, body := ssoFinish(t, h, d.callback, d.cookie); code != 401 || handoffRe.MatchString(body) {
			t.Fatalf("%s declined login: %d %s", prov, code, body)
		}
		if code, _, body := ssoFinish(t, h, "/sso/callback/"+prov+"?error=%3Cscript%3Ealert(1)%3C/script%3E&state=x", nil); code != 400 || strings.Contains(body, "<script") {
			t.Fatalf("%s unsolicited error callback: %d %s", prov, code, body)
		}

		// Vendor error envelope at the code exchange: no session, generic page, nothing of the vendor's answer.
		api := map[string]string{"dingtalk": "dingtalk.userAccessToken", "feishu": "feishu.token", "wecom": "wecom.getuserinfo"}[prov]
		v.Fail(api, 200)
		f := entStart(t, h, v, prov, "alice")
		code, _, body = ssoFinish(t, h, f.callback, f.cookie)
		v.Fail(api, 0)
		if code < 400 || handoffRe.MatchString(body) || strings.Contains(body, "injected") || strings.Contains(body, "errcode") {
			t.Fatalf("%s vendor error: %d %s", prov, code, body)
		}
		noVendorSecrets(t, v, prov+" error page", body)
	}

	// Provider mismatch: a flow started for 钉钉, returned to 飞书's callback with a code 飞书 would accept.
	dt := entStart(t, h, v, "dingtalk", "alice")
	fs := entStart(t, h, v, "feishu", "alice")
	fsURL, _ := url.Parse(fs.callback)
	mixed := url.Values{"code": {fsURL.Query().Get("code")}, "state": {dt.state}}
	if code, _, body := ssoFinish(t, h, "/sso/callback/feishu?"+mixed.Encode(), &http.Cookie{Name: ssoFlowCookie, Value: dt.cookie.Value}); code != 400 || handoffRe.MatchString(body) {
		t.Fatalf("flow of another provider: %d %s", code, body)
	}
	// …and the other way round at the URL level: 钉钉's callback with its own state at 企业微信's path.
	if code, _, _ := ssoFinish(t, h, strings.Replace(dt.callback, "/sso/callback/dingtalk", "/sso/callback/wecom", 1), dt.cookie); code != 400 {
		t.Fatalf("callback path of another provider: %d", code)
	}

	// With no jwt_auth.issuers, no JWT is ever accepted — on the management plane or the data plane.
	idp := jwttest.New()
	t.Cleanup(idp.Close)
	for _, tok := range []string{idp.Token("mallory", map[string]any{"roles": []string{"gw-admin"}}), "eyJhbGciOiJSUzI1NiJ9.e30.AAAA"} {
		if r := h.do("GET", "/admin/status", tok, nil); r.Status != 401 {
			t.Fatalf("JWT on a gateway without issuers: %d %s", r.Status, r.Body)
		}
		if r := h.chat(tok, "chat-ok"); r.Status != 401 {
			t.Fatalf("JWT on the data plane without issuers: %d", r.Status)
		}
	}
	// A session is bound to the gateway's secret, and blocking the user ends it at once.
	session := entSession(t, h, v, "wecom", "alice")
	parts := strings.Split(session, ".")
	if r := h.do("GET", "/admin/status", parts[0]+"."+parts[1]+"."+strings.Repeat("A", len(parts[2])), nil); r.Status != 401 {
		t.Fatalf("forged session: %d", r.Status)
	}
	h.do("POST", "/user/update", masterKey, map[string]any{"user_id": "wecom:alice", "blocked": true})
	eventually(t, "blocked user's session is refused", func() bool { return h.do("GET", "/admin/status", session, nil).Status == 403 })
}

func TestEnterpriseSSOAppTokenIsCached(t *testing.T) {
	h, v := newEnterpriseHarness(t, "wecom")
	for i := 0; i < 4; i++ {
		entSession(t, h, v, "wecom", "alice")
	}
	if got := v.Hits("wecom.gettoken"); got != 1 {
		t.Fatalf("4 logins fetched the app token %d times", got)
	}
}

func TestEnterpriseSSONextToOIDC(t *testing.T) {
	idp := jwttest.New()
	t.Cleanup(idp.Close)
	v := jwttest.NewVendors()
	t.Cleanup(v.Close)
	v.Add(entE2EPeople...)
	sso := strings.TrimSuffix(ssoBlock(idp), "\n") + "\n    providers:\n" + v.YAML("feishu", "http://gateway.test", entE2ERoles)
	h := newHarness(t, fmt.Sprintf(`
jwt_auth:
  issuers:
    - name: corp
      issuer: %s
      audience: [stllm]
      allow_insecure_http: true
%s%s`, idp.Issuer, jwtIssuerDefaults, sso))
	h.do("POST", "/team/new", masterKey, map[string]any{"team_id": "eng"})

	cfg := strings.TrimSpace(string(h.do("GET", "/sso/config", "", nil).Body))
	if cfg != `{"enabled":true,"login_path":"/sso/login","providers":[{"id":"oidc","name":"单点登录","login_path":"/sso/login"},{"id":"feishu","name":"飞书","login_path":"/sso/login?provider=feishu"}]}` {
		t.Fatalf("/sso/config: %s", cfg)
	}
	// Both logins work side by side.
	idp.SetIDClaims(map[string]any{"sub": "carol", "roles": []string{"gw-admin"}})
	oidc := ssoStart(t, h, idp)
	if code, _, body := ssoFinish(t, h, oidc.callback, oidc.cookie); code != 200 || !handoffRe.MatchString(body) {
		t.Fatalf("OIDC login next to a provider: %d %s", code, body)
	}
	fsSession := entSession(t, h, v, "feishu", "alice")
	if st := h.do("GET", "/admin/status", fsSession, nil); st.Status != 200 || st.JSON(t)["role"] != "admin" {
		t.Fatalf("feishu session: %d %s", st.Status, st.Body)
	}
	// "provider=oidc" is the OIDC login.
	res, err := noRedirect.Get(h.gw.URL + "/sso/login?provider=oidc")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusFound || !strings.HasPrefix(res.Header.Get("Location"), idp.Issuer+"/authorize?") {
		t.Fatalf("/sso/login?provider=oidc: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	// Flows do not cross between the OIDC login and a provider, in either direction.
	oidc = ssoStart(t, h, idp)
	fs := entStart(t, h, v, "feishu", "alice")
	fsURL, _ := url.Parse(fs.callback)
	oidcURL, _ := url.Parse(oidc.callback)
	q := url.Values{"code": {fsURL.Query().Get("code")}, "state": {oidc.state}}
	if code, _, _ := ssoFinish(t, h, "/sso/callback/feishu?"+q.Encode(), &http.Cookie{Name: ssoFlowCookie, Value: oidc.cookie.Value}); code != 400 {
		t.Fatalf("OIDC flow at a provider callback: %d", code)
	}
	q = url.Values{"code": {oidcURL.Query().Get("code")}, "state": {fs.state}}
	if code, _, body := ssoFinish(t, h, "/sso/callback?"+q.Encode(), &http.Cookie{Name: ssoFlowCookie, Value: fs.cookie.Value}); code != 400 || handoffRe.MatchString(body) {
		t.Fatalf("provider flow at the OIDC callback: %d", code)
	}
}

func TestEnterpriseSSOStateGuard(t *testing.T) {
	g := &stateGuard{seen: map[[32]byte]int64{}, max: 2}
	now := time.Now()
	if !g.use("a", now.Unix()+600, now) || g.use("a", now.Unix()+600, now) {
		t.Fatal("a state is usable exactly once")
	}
	if !g.use("b", now.Unix()+600, now) {
		t.Fatal("second state")
	}
	if g.use("c", now.Unix()+600, now) {
		t.Fatal("a full table must refuse (fail closed)")
	}
	later := now.Add(601e9)
	if !g.use("c", later.Unix()+600, later) || len(g.seen) != 1 {
		t.Fatalf("expired states must be evicted: %d", len(g.seen))
	}
}
