package jwtauth

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"stllm/internal/auth"
	"stllm/internal/core"
	"stllm/internal/jwtauth/jwttest"
	"stllm/internal/secure"
)

// Tests of the 钉钉 / 飞书 / 企业微信 console login against jwttest.Vendors, a local fake that models the
// documented request shapes and error envelopes. Nothing here talks to the real services.

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type entEnv struct {
	*env
	v    *jwttest.Vendors
	logs *syncBuf
}

var entPeople = []jwttest.Person{
	{Key: "alice", UserID: "Alice", UnionID: "union-alice", OpenID: "ou_alice", Depts: []string{"10", "20"}, Email: "alice@corp.example"},
	{Key: "bob", UserID: "bob", UnionID: "union-bob", OpenID: "ou_bob", Depts: []string{"30"}, Email: "bob@corp.example"},
	{Key: "carol", UserID: "carol", UnionID: "union-carol", OpenID: "ou_carol", Depts: []string{"40"}, Email: "carol@corp.example"},
	{Key: "dave", UserID: "dave", UnionID: "union-dave", OpenID: "ou_dave", External: true},
	{Key: "erin", UserID: "erin", UnionID: "union-erin", OpenID: "ou_erin", Depts: []string{"10"}, Inactive: true},
}

var entProviders = []string{"dingtalk", "feishu", "wecom"}

// entTokenAPI is the fake's application-token endpoint of each vendor.
var entTokenAPI = map[string]string{"dingtalk": "dingtalk.gettoken", "feishu": "feishu.tenant_token", "wecom": "wecom.gettoken"}

func entBlock(v *jwttest.Vendors, extras map[string]string) string {
	var b strings.Builder
	b.WriteString("jwt_auth:\n  sso:\n    session_ttl: 30m\n    providers:\n")
	for _, id := range entProviders {
		if extra, ok := extras[id]; ok {
			b.WriteString(v.YAML(id, "http://gateway.test", extra))
		}
	}
	return b.String()
}

// entRoles is the default mapping of the tests: alice is admin by department 10, bob viewer by department
// 30, everybody else has no access. Department 20 maps to team eng.
const entRoles = `        roles: { admin_departments: ["10"], viewer_departments: ["30"] }
        teams: { map: { "20": eng } }
`

func newEntEnv(t testing.TB, v *jwttest.Vendors, block string) *entEnv {
	t.Helper()
	suite, err := secure.New("standard", testSecret)
	if err != nil {
		t.Fatal(err)
	}
	e := &entEnv{env: &env{store: newFakeStore(), ck: &clock{}}, v: v, logs: &syncBuf{}}
	e.auth = auth.New(e.store, suite, auth.Options{MasterKey: "sk-master-test-key-0123456789", CacheTTL: time.Nanosecond, Logger: quiet})
	t.Cleanup(e.auth.Close)
	log := slog.New(slog.NewTextHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	e.a, err = New(loadJWT(t, block), Deps{Auth: e.auth, Store: e.store, SecretKey: testSecret, Logger: log, Now: e.ck.Now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.a.Close)
	v.SetNow(e.ck.Now)
	e.store.putTeam(core.TeamRecord{ID: "eng", Alias: "工程部"})
	return e
}

func newVendors(t testing.TB) *jwttest.Vendors {
	v := jwttest.NewVendors()
	t.Cleanup(v.Close)
	v.Add(entPeople...)
	return v
}

var entNoRedirect = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// browse plays the browser: gateway login URL → vendor authorize page → callback parameters.
func (e *entEnv) browse(t testing.TB, prov, who string) (*LoginFlow, url.Values) {
	t.Helper()
	e.v.Use(who)
	target, flow, err := e.a.BeginProviderLogin(context.Background(), prov)
	if err != nil {
		t.Fatalf("%s: begin: %v", prov, err)
	}
	if !strings.HasPrefix(target, e.v.URL+"/") || strings.Contains(target, e.v.ClientSecret) || strings.Contains(target, flow.Verifier) {
		t.Fatalf("%s: authorize URL %q", prov, target)
	}
	res, err := entNoRedirect.Get(target)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	back, err := url.Parse(res.Header.Get("Location"))
	if err != nil || res.StatusCode != http.StatusFound || back.Host != "gateway.test" || back.Path != "/sso/callback/"+prov {
		t.Fatalf("%s: vendor authorize: %d → %q", prov, res.StatusCode, res.Header.Get("Location"))
	}
	q := back.Query()
	if !flow.Valid(e.ck.Now()) || !flow.ForProvider(prov) || !flow.StateMatches(q.Get("state")) {
		t.Fatalf("%s: state did not round-trip", prov)
	}
	return flow, q
}

func entCode(prov string, q url.Values) string {
	if prov == "dingtalk" && q.Get("authCode") != "" {
		return q.Get("authCode")
	}
	return q.Get("code")
}

func (e *entEnv) signIn(t testing.TB, prov, who string) (*LoginResult, error) {
	t.Helper()
	flow, q := e.browse(t, prov, who)
	return e.a.CompleteProviderLogin(context.Background(), prov, flow, entCode(prov, q))
}

// noLeak fails when any credential of the exchange appears in text.
func (e *entEnv) noLeak(t testing.TB, what, text string) {
	t.Helper()
	for _, s := range e.v.Issued() {
		if strings.Contains(text, s) {
			t.Fatalf("%s contains a credential (%s…): %s", what, s[:8], text)
		}
	}
}

func allProviders(extra string) map[string]string {
	return map[string]string{"dingtalk": extra, "feishu": extra, "wecom": extra}
}

func TestEnterpriseLoginHappyPath(t *testing.T) {
	v := newVendors(t)
	e := newEntEnv(t, v, entBlock(v, allProviders(entRoles+"        users: { auto_create: true }\n")))
	want := map[string]string{"dingtalk": "dingtalk:union-alice", "feishu": "feishu:union-alice", "wecom": "wecom:alice"} // wecom userid is case-insensitive: folded
	for _, prov := range entProviders {
		res, err := e.signIn(t, prov, "alice")
		if err != nil {
			t.Fatalf("%s: %v\nlogs: %s", prov, err, e.logs.String())
		}
		if res.Subject != want[prov] || res.Identity.Role != core.RoleAdmin || res.Identity.TeamID != "eng" || res.Identity.UserID != want[prov] {
			t.Fatalf("%s: subject=%q role=%q team=%q", prov, res.Subject, res.Identity.Role, res.Identity.TeamID)
		}
		if !strings.HasPrefix(res.SessionToken, "stsso1.") || res.Expires.Sub(e.ck.Now()) > 30*time.Minute || res.Expires.Sub(e.ck.Now()) < 29*time.Minute {
			t.Fatalf("%s: session %q expires %v", prov, res.SessionToken[:12], res.Expires)
		}
		// The session is a bearer credential with the mapped role; the user record was provisioned with the mailbox.
		id, err := e.login(res.SessionToken)
		if err != nil || id.Role != core.RoleAdmin || id.UserID != want[prov] || id.TeamID != "eng" || id.Metadata["sso_provider"] != prov {
			t.Fatalf("%s: session auth: %v %+v", prov, err, id)
		}
		u, err := e.store.GetUser(context.Background(), want[prov])
		if err != nil || u.Email != "alice@corp.example" {
			t.Fatalf("%s: provisioned user: %v %+v", prov, err, u)
		}
		// Viewer by department.
		res, err = e.signIn(t, prov, "bob")
		if err != nil || res.Identity.Role != core.RoleViewer || res.Identity.TeamID != "" {
			t.Fatalf("%s: bob: %v %+v", prov, err, res)
		}
	}
	// Sessions expire like the OIDC ones.
	res, _ := e.signIn(t, "wecom", "alice")
	e.ck.Advance(31 * time.Minute)
	if _, err := e.login(res.SessionToken); status(err) != 401 {
		t.Fatalf("expired session: %v", err)
	}
	e.noLeak(t, "log", e.logs.String())
}

func TestEnterpriseFailClosed(t *testing.T) {
	v := newVendors(t)
	e := newEntEnv(t, v, entBlock(v, allProviders(entRoles+"        users: { auto_create: true }\n")))
	for _, prov := range entProviders {
		// carol authenticates fine at the vendor and is on no list.
		res, err := e.signIn(t, prov, "carol")
		var ce *core.Error
		if !errors.As(err, &ce) || ce.Status != 403 || !strings.Contains(ce.Message, "未被授予控制台访问权限") {
			t.Fatalf("%s: carol: %v", prov, err)
		}
		if res == nil || res.SessionToken != "" || res.Identity != nil || !strings.HasSuffix(res.Subject, "carol") {
			t.Fatalf("%s: a refused login must carry the subject only: %+v", prov, res)
		}
		if _, gerr := e.store.GetUser(context.Background(), res.Subject); gerr == nil {
			t.Fatalf("%s: a user without access must not be provisioned", prov)
		}
		e.noLeak(t, "error", err.Error())
		// dave is not a member of the organisation; erin is in an admin department but disabled.
		for _, who := range []string{"dave", "erin"} {
			if prov == "dingtalk" && who == "erin" {
				continue // the documented 钉钉 user record has no disabled/left marker to model
			}
			res, err := e.signIn(t, prov, who)
			if status(err) != 403 || (res != nil && res.SessionToken != "") {
				t.Fatalf("%s: %s: %v %+v", prov, who, err, res)
			}
		}
	}
	// No allow-list at all: nobody gets in, not even with a valid vendor login.
	e2 := newEntEnv(t, v, entBlock(v, allProviders("")))
	for _, prov := range entProviders {
		if _, err := e2.signIn(t, prov, "alice"); status(err) != 403 {
			t.Fatalf("%s without allow-lists: %v", prov, err)
		}
	}
	// Explicit user allow-lists use the configured identifier; another identifier of the same person does not match.
	e3 := newEntEnv(t, v, entBlock(v, map[string]string{
		"dingtalk": "        user_id: userid\n        roles: { admin_users: [Alice], viewer_users: [union-bob] }\n",
		"feishu":   "        user_id: open_id\n        directory_lookup: false\n        roles: { viewer_users: [ou_alice] }\n",
		"wecom":    "        directory_lookup: false\n        roles: { admin_users: [ALICE] }\n",
	}))
	if res, err := e3.signIn(t, "dingtalk", "alice"); err != nil || res.Subject != "dingtalk:Alice" || res.Identity.Role != core.RoleAdmin {
		t.Fatalf("dingtalk userid mode: %v %+v", err, res)
	}
	if _, err := e3.signIn(t, "dingtalk", "bob"); status(err) != 403 {
		t.Fatalf("a unionid must not match a userid allow-list: %v", err)
	}
	contactHits := v.Hits("feishu.contact")
	if res, err := e3.signIn(t, "feishu", "alice"); err != nil || res.Subject != "feishu:ou_alice" || res.Identity.Role != core.RoleViewer {
		t.Fatalf("feishu open_id mode: %v %+v", err, res)
	}
	if v.Hits("feishu.contact") != contactHits || contactHits == 0 {
		t.Fatalf("directory_lookup: false must not call the contact API (hits %d → %d)", contactHits, v.Hits("feishu.contact"))
	}
	if res, err := e3.signIn(t, "wecom", "alice"); err != nil || res.Subject != "wecom:alice" || res.Identity.Role != core.RoleAdmin {
		t.Fatalf("wecom case-insensitive userid: %v %+v", err, res)
	}
	if _, err := e3.signIn(t, "wecom", "dave"); status(err) != 403 {
		t.Fatalf("wecom non-member without lookup: %v", err)
	}
}

func TestEnterpriseProviderBinding(t *testing.T) {
	v := newVendors(t)
	e := newEntEnv(t, v, entBlock(v, allProviders(entRoles)))
	ctx := context.Background()
	// A flow started for 钉钉 cannot be completed as 飞书, even with a code 飞书 would accept.
	dtFlow, _ := e.browse(t, "dingtalk", "alice")
	_, fq := e.browse(t, "feishu", "alice")
	if dtFlow.ForProvider("feishu") || dtFlow.ForProvider("") {
		t.Fatal("flow must be bound to its provider")
	}
	if _, err := e.a.CompleteProviderLogin(ctx, "feishu", dtFlow, fq.Get("code")); status(err) != 400 {
		t.Fatalf("cross-provider completion: %v", err)
	}
	// An enterprise flow is not an OIDC flow, and unknown providers do not exist.
	if _, _, err := e.a.BeginProviderLogin(ctx, "github"); status(err) != 404 {
		t.Fatalf("unknown provider: %v", err)
	}
	if _, err := e.a.CompleteProviderLogin(ctx, "github", dtFlow, "x"); status(err) != 404 {
		t.Fatalf("unknown provider: %v", err)
	}
	if e.a.SSOEnabled() {
		t.Fatal("OIDC login must stay off")
	}
	for _, code := range []string{"", strings.Repeat("a", 4000), "a\nb"} {
		if _, err := e.a.CompleteProviderLogin(ctx, "dingtalk", dtFlow, code); status(err) != 400 {
			t.Fatalf("code %q: %v", code, err)
		}
	}
	// A code is single use at the vendor, and a 飞书 code is bound to the PKCE verifier of its own flow.
	flow, q := e.browse(t, "feishu", "alice")
	other, _ := e.browse(t, "feishu", "alice")
	if _, err := e.a.CompleteProviderLogin(ctx, "feishu", other, q.Get("code")); status(err) != 401 {
		t.Fatalf("code with another flow's verifier: %v", err)
	}
	if _, err := e.a.CompleteProviderLogin(ctx, "feishu", flow, q.Get("code")); status(err) != 401 {
		t.Fatalf("replayed code: %v", err)
	}
	e.noLeak(t, "log", e.logs.String())
}

func TestEnterpriseVendorErrors(t *testing.T) {
	v := newVendors(t)
	e := newEntEnv(t, v, entBlock(v, allProviders(entRoles)))
	cases := []struct {
		prov, api string
		http      int
		want      int
	}{
		{"wecom", "wecom.getuserinfo", 200, 503}, // errcode != 0
		{"wecom", "wecom.userget", 200, 503},
		{"wecom", "wecom.gettoken", 200, 503},
		{"feishu", "feishu.token", 200, 401}, // code != 0 with HTTP 200
		{"feishu", "feishu.token", 400, 401},
		{"feishu", "feishu.token", 500, 503},
		{"feishu", "feishu.user_info", 200, 401},
		{"feishu", "feishu.tenant_token", 200, 503},
		{"feishu", "feishu.contact", 400, 503},
		{"dingtalk", "dingtalk.userAccessToken", 400, 401}, // non-200
		{"dingtalk", "dingtalk.userAccessToken", 500, 503},
		{"dingtalk", "dingtalk.me", 403, 401},
		{"dingtalk", "dingtalk.gettoken", 200, 503},
		{"dingtalk", "dingtalk.getbyunionid", 200, 503},
		{"dingtalk", "dingtalk.userget", 200, 503},
	}
	for _, c := range cases {
		if strings.Contains(c.api, "token") {
			e.ck.Advance(3 * time.Hour) // make the cached application token expire so the token API is asked
		}
		v.Fail(c.api, c.http)
		res, err := e.signIn(t, c.prov, "alice")
		if status(err) != c.want || (res != nil && res.SessionToken != "") {
			t.Fatalf("%s failing with %d: got %v (want %d)", c.api, c.http, err, c.want)
		}
		e.noLeak(t, c.api+" error", err.Error())
		var ce *core.Error
		if errors.As(err, &ce) && ce.Cause != nil {
			e.noLeak(t, c.api+" cause", ce.Cause.Error())
		}
		v.Fail(c.api, 0)
		e.ck.Advance(failBackoff + time.Second) // token failures are remembered briefly
	}
	if !strings.Contains(e.logs.String(), "企业登录接口返回错误") || !strings.Contains(e.logs.String(), "code=60011") {
		t.Fatalf("vendor errors must be logged with their code: %s", e.logs.String())
	}
	// A wrong or reused code is the user's problem (401), not an outage.
	flow, q := e.browse(t, "wecom", "alice")
	if _, err := e.a.CompleteProviderLogin(context.Background(), "wecom", flow, q.Get("code")+"x"); status(err) != 401 {
		t.Fatalf("wecom invalid code: %v", err)
	}
	flow, q = e.browse(t, "dingtalk", "alice")
	if _, err := e.a.CompleteProviderLogin(context.Background(), "dingtalk", flow, "not-the-code"); status(err) != 401 {
		t.Fatalf("dingtalk invalid code: %v", err)
	}
	// The vendor echoed the bad code in its message; the log must not repeat it, nor any other credential.
	if strings.Contains(e.logs.String(), "not-the-code") {
		t.Fatal("authorization code in the log")
	}
	e.noLeak(t, "log", e.logs.String())
	// Vendor unreachable: 503, and the error does not carry the request URL (it holds credentials).
	v.Server.CloseClientConnections()
	v.Close()
	e2 := newEntEnv(t, v, entBlock(v, allProviders(entRoles)))
	flow2, _, err := func() (*LoginFlow, string, error) {
		_, f, err := e2.a.BeginProviderLogin(context.Background(), "wecom")
		return f, "", err
	}()
	if err != nil {
		t.Fatal(err)
	}
	_, err = e2.a.CompleteProviderLogin(context.Background(), "wecom", flow2, "some-code")
	var ce *core.Error
	if !errors.As(err, &ce) || ce.Status != 503 || ce.Cause == nil || strings.Contains(ce.Cause.Error(), "corpsecret") || strings.Contains(ce.Cause.Error(), v.ClientSecret) {
		t.Fatalf("unreachable vendor: %v (cause %v)", err, ce)
	}
	e2.noLeak(t, "log", e2.logs.String())
}

func TestEnterpriseAppTokenCache(t *testing.T) {
	for _, prov := range entProviders {
		t.Run(prov, func(t *testing.T) {
			v := newVendors(t)
			e := newEntEnv(t, v, entBlock(v, map[string]string{prov: entRoles}))
			api := entTokenAPI[prov]
			ok := func(what string, wantHits int) {
				t.Helper()
				if _, err := e.signIn(t, prov, "alice"); err != nil {
					t.Fatalf("%s: %v", what, err)
				}
				if got := v.Hits(api); got != wantHits {
					t.Fatalf("%s: %d token fetches, want %d", what, got, wantHits)
				}
			}
			ok("first login fetches the token", 1)
			ok("second login reuses it", 1)
			e.ck.Advance(110 * time.Minute)
			ok("still valid shortly before the early refresh", 1)
			e.ck.Advance(6 * time.Minute) // 116m: inside the 5 minute early-refresh window of a 2h token
			ok("refreshed before it expires", 2)
			e.ck.Advance(3 * time.Hour)
			ok("expired token is replaced", 3)

			// The vendor ends the token early: that login fails (closed), the next one fetches a new token.
			e.ck.Advance(time.Minute)
			v.RevokeAppTokens()
			if _, err := e.signIn(t, prov, "alice"); status(err) != 503 {
				t.Fatalf("login with a revoked app token: %v", err)
			}
			ok("revoked token is replaced", 4)

			// A failed fetch is never cached as a token, and is not retried in a tight loop either.
			e.ck.Advance(3 * time.Hour)
			v.Fail(api, 200)
			for i := 0; i < 3; i++ {
				if _, err := e.signIn(t, prov, "alice"); status(err) != 503 {
					t.Fatalf("login while the token API fails: %v", err)
				}
			}
			if got := v.Hits(api); got != 5 {
				t.Fatalf("failing token API was hit %d times, want one more (5)", got)
			}
			v.Fail(api, 0)
			e.ck.Advance(failBackoff + time.Second)
			ok("recovers after the failure", 6)
			e.noLeak(t, "log", e.logs.String())
		})
	}
}

func TestEnterpriseAppTokenBurst(t *testing.T) {
	v := newVendors(t)
	e := newEntEnv(t, v, entBlock(v, allProviders(entRoles)))
	for _, prov := range entProviders {
		const n = 24
		type attempt struct {
			flow *LoginFlow
			code string
		}
		var attempts []attempt
		for i := 0; i < n; i++ {
			flow, q := e.browse(t, prov, "alice")
			attempts = append(attempts, attempt{flow, entCode(prov, q)})
		}
		var wg sync.WaitGroup
		errs := make(chan error, n)
		for _, at := range attempts {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := e.a.CompleteProviderLogin(context.Background(), prov, at.flow, at.code)
				errs <- err
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatalf("%s: concurrent login: %v", prov, err)
			}
		}
		if got := v.Hits(entTokenAPI[prov]); got != 1 {
			t.Fatalf("%s: %d logins fetched the app token %d times", prov, n, got)
		}
	}
}

func TestTokenSource(t *testing.T) {
	ck := &clock{}
	var calls int
	var next func() (string, time.Duration, error)
	s := newTokenSource(ck.Now, func(context.Context) (string, time.Duration, error) { calls++; return next() })
	ctx := context.Background()
	next = func() (string, time.Duration, error) { return "", time.Hour, nil } // success without a token
	if _, err := s.get(ctx); err == nil {
		t.Fatal("an empty token must be an error")
	}
	next = func() (string, time.Duration, error) { return "t0", 0, nil } // no lifetime
	ck.Advance(failBackoff + time.Second)
	if _, err := s.get(ctx); err == nil {
		t.Fatal("a token without a lifetime must be an error")
	}
	next = func() (string, time.Duration, error) { return "t1", 10 * time.Minute, nil }
	if _, err := s.get(ctx); err == nil || calls != 2 {
		t.Fatalf("failures are backed off: err=%v calls=%d", err, calls)
	}
	ck.Advance(failBackoff + time.Second)
	if tok, err := s.get(ctx); err != nil || tok != "t1" {
		t.Fatal(tok, err)
	}
	ck.Advance(4 * time.Minute)
	if tok, _ := s.get(ctx); tok != "t1" || calls != 3 {
		t.Fatalf("reuse: %q calls=%d", tok, calls)
	}
	next = func() (string, time.Duration, error) { return "t2", 400 * 24 * time.Hour, nil }
	ck.Advance(2 * time.Minute) // past half life of a 10 minute token
	if tok, _ := s.get(ctx); tok != "t2" {
		t.Fatalf("short token must be refreshed at half life, got %q", tok)
	}
	// Invalidation: not for a stranger's token, not for a token just fetched, then yes.
	next = func() (string, time.Duration, error) { return "t3", time.Hour, nil }
	s.invalidate("other")
	s.invalidate("t2")
	if tok, _ := s.get(ctx); tok != "t2" {
		t.Fatalf("a fresh token must survive invalidation, got %q", tok)
	}
	ck.Advance(tokenMinInterval)
	s.invalidate("t2")
	if tok, _ := s.get(ctx); tok != "t3" {
		t.Fatalf("got %q", tok)
	}
	// An absurd lifetime is capped.
	next = func() (string, time.Duration, error) { return "t4", time.Hour, nil }
	s2 := newTokenSource(ck.Now, func(context.Context) (string, time.Duration, error) { return "long", 400 * 24 * time.Hour, nil })
	_, _ = s2.get(ctx)
	if s2.exp.Sub(ck.Now()) > maxAppTokenTTL {
		t.Fatal("token lifetime must be capped")
	}
	// A caller that gives up does not wait for the shared fetch, and does not break it for the others.
	slow := make(chan struct{})
	s3 := newTokenSource(ck.Now, func(context.Context) (string, time.Duration, error) { <-slow; return "late", time.Hour, nil })
	cctx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { _, err := s3.get(cctx); done <- err }()
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled caller: %v", err)
	}
	close(slow)
	if tok, err := s3.get(ctx); err != nil || tok != "late" {
		t.Fatalf("shared fetch after a cancelled caller: %q %v", tok, err)
	}
}

func TestEnterpriseSessionsFollowConfiguration(t *testing.T) {
	v := newVendors(t)
	block := func(roles string) string { return entBlock(v, map[string]string{"wecom": roles, "feishu": entRoles}) }
	e := newEntEnv(t, v, block(entRoles))
	admin, err := e.signIn(t, "wecom", "alice")
	if err != nil {
		t.Fatal(err)
	}
	viewer, _ := e.signIn(t, "wecom", "bob")
	rebuild := func(cfg string) *Authenticator {
		a, err := New(loadJWT(t, cfg), Deps{Auth: e.auth, Store: e.store, SecretKey: testSecret, Logger: quiet, Now: e.ck.Now})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(a.Close)
		return a
	}
	check := func(a *Authenticator, tok string) (*auth.Identity, error) {
		id, handled, err := a.Authenticate(context.Background(), tok, "203.0.113.9")
		if !handled {
			t.Fatal("session token not handled")
		}
		return id, err
	}
	// Same configuration, new process: the session still works (stateless, signed).
	if id, err := check(rebuild(block(entRoles)), admin.SessionToken); err != nil || id.Role != core.RoleAdmin {
		t.Fatalf("after restart: %v", err)
	}
	// Department 10 demoted to viewer, 30 removed: alice is a viewer at once, bob is out.
	demoted := rebuild(block("        roles: { viewer_departments: [\"10\"] }\n"))
	if id, err := check(demoted, admin.SessionToken); err != nil || id.Role != core.RoleViewer {
		t.Fatalf("demotion must apply to live sessions: %v %+v", err, id)
	}
	if _, err := check(demoted, viewer.SessionToken); status(err) != 403 {
		t.Fatalf("removal from the allow-lists must end the session: %v", err)
	}
	// Provider disabled, identifier namespace changed, or all sessions revoked by epoch.
	if _, err := check(rebuild(entBlock(v, map[string]string{"feishu": entRoles})), admin.SessionToken); status(err) != 401 {
		t.Fatalf("session of a disabled provider: %v", err)
	}
	if _, err := check(rebuild(block(entRoles+"        user_id_prefix: \"wx:\"\n")), admin.SessionToken); status(err) != 401 {
		t.Fatalf("session after a prefix change: %v", err)
	}
	if _, err := check(rebuild(strings.Replace(block(entRoles), "session_ttl: 30m", "session_ttl: 30m\n    session_epoch: \"2\"", 1)), admin.SessionToken); status(err) != 401 {
		t.Fatalf("session after an epoch change: %v", err)
	}
	// Blocking the user record ends the session, like for every other identity.
	e.store.putUser(core.UserRecord{ID: admin.Subject, Blocked: true})
	if _, err := e.login(admin.SessionToken); status(err) != 403 {
		t.Fatalf("blocked user: %v", err)
	}
	// Tampering: a session cannot be re-labelled for another provider or user.
	parts := strings.Split(viewer.SessionToken, ".")
	raw, _ := b64.DecodeString(parts[1])
	forged := parts[0] + "." + b64.EncodeToString(bytes.Replace(raw, []byte("wecom"), []byte("feishu"), -1)) + "." + parts[2]
	if _, err := e.login(forged); status(err) != 401 {
		t.Fatalf("forged session: %v", err)
	}
}

func TestEnterpriseOnlyRejectsEveryJWT(t *testing.T) {
	v := newVendors(t)
	e := newEntEnv(t, v, entBlock(v, map[string]string{"dingtalk": entRoles}))
	idp := newIdP(t)
	for _, tok := range []string{
		idp.Token("mallory", map[string]any{"roles": []string{"admin"}}),
		idp.SignWith("ES256", idp.Claims("mallory", map[string]any{"iss": providerIssPrefix + "dingtalk", "aud": "stllm"})),
		"eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.",
	} {
		id, handled, err := e.a.Authenticate(context.Background(), tok, "203.0.113.9")
		if !handled || id != nil || status(err) != 401 {
			t.Fatalf("with no issuers configured a JWT must be rejected: handled=%v id=%v err=%v", handled, id, err)
		}
	}
	if idp.JWKSHits.Load()+idp.DiscoveryHits.Load() != 0 {
		t.Fatal("an unknown issuer must never be contacted")
	}
	if got := e.a.Providers(); len(got) != 1 || got[0] != (ProviderInfo{ID: "dingtalk", Name: "钉钉", LoginPath: "/sso/login?provider=dingtalk"}) {
		t.Fatalf("providers: %+v", got)
	}
}

func TestEnterpriseDingTalkAndFeishuPinning(t *testing.T) {
	v := newVendors(t)
	good := entBlock(v, map[string]string{
		"dingtalk": entRoles + "        corp_id: " + v.CorpID + "\n",
		"feishu":   entRoles + "        tenant_key: " + v.TenantKey + "\n        scopes: [\"contact:user.email:readonly\"]\n",
	})
	e := newEntEnv(t, v, good)
	target, _, _ := e.a.BeginProviderLogin(context.Background(), "dingtalk")
	if u, _ := url.Parse(target); u.Query().Get("scope") != "openid corpid" || u.Query().Get("corpId") != v.CorpID || !strings.Contains(target, "scope=openid%20corpid") {
		t.Fatalf("dingtalk authorize URL: %s", target)
	}
	target, _, _ = e.a.BeginProviderLogin(context.Background(), "feishu")
	if u, _ := url.Parse(target); u.Query().Get("scope") != "contact:user.email:readonly" || u.Query().Get("code_challenge_method") != "S256" {
		t.Fatalf("feishu authorize URL: %s", target)
	}
	for _, prov := range []string{"dingtalk", "feishu"} {
		if _, err := e.signIn(t, prov, "alice"); err != nil {
			t.Fatalf("%s pinned to the right organisation: %v", prov, err)
		}
	}
	bad := newEntEnv(t, v, strings.NewReplacer("corp_id: "+v.CorpID, "corp_id: othercorp", "tenant_key: "+v.TenantKey, "tenant_key: othertenant").Replace(good))
	for _, prov := range []string{"dingtalk", "feishu"} {
		if _, err := bad.signIn(t, prov, "alice"); status(err) != 403 {
			t.Fatalf("%s login from another organisation: %v", prov, err)
		}
	}
}

func TestEnterpriseConfigValidation(t *testing.T) {
	v := newVendors(t)
	base := func(id, extra string) string { return entBlock(v, map[string]string{id: extra}) }
	if _, err := tryLoadJWT(base("wecom", entRoles)); err != nil {
		t.Fatalf("valid block: %v", err)
	}
	t.Setenv("STLLM_TEST_WECOM_SECRET", "from-the-environment")
	cfg, err := tryLoadJWT(strings.Replace(base("wecom", ""), "client_secret: "+v.ClientSecret, "client_secret: os.environ/STLLM_TEST_WECOM_SECRET", 1))
	if err != nil || cfg.SSO.Providers.WeCom.ClientSecret != "from-the-environment" || !cfg.Active() || cfg.On() {
		t.Fatalf("secret from the environment: %v %+v", err, cfg.SSO.Providers.WeCom)
	}
	// Public defaults.
	cfg, err = tryLoadJWT(`jwt_auth:
  sso:
    providers:
      dingtalk: { enabled: true, client_id: dingabc, client_secret: s3cret-s3cret, redirect_url: "https://llm.example.com/sso/callback/dingtalk" }
      feishu: { enabled: true, client_id: cli_abc, client_secret: s3cret-s3cret, redirect_url: "https://llm.example.com/gw/sso/callback/feishu" }
      wecom: { enabled: true, corp_id: ww123, agent_id: 1000002, client_secret: s3cret-s3cret, redirect_url: "https://llm.example.com/sso/callback/wecom" }
`)
	if err != nil {
		t.Fatal(err)
	}
	p := cfg.SSO.Providers
	if p.DingTalk.AuthURL != "https://login.dingtalk.com/oauth2/auth" || p.DingTalk.APIBaseURL != "https://api.dingtalk.com" || p.DingTalk.LegacyAPIBaseURL != "https://oapi.dingtalk.com" ||
		p.Feishu.AuthURL != "https://accounts.feishu.cn/open-apis/authen/v1/authorize" || p.Feishu.APIBaseURL != "https://open.feishu.cn" ||
		p.WeCom.AuthURL != "https://login.work.weixin.qq.com/wwlogin/sso/login" || p.WeCom.APIBaseURL != "https://qyapi.weixin.qq.com" ||
		p.DingTalk.UserID != "unionid" || p.Feishu.UserID != "union_id" || p.WeCom.UserID != "userid" || p.WeCom.UserIDPrefix != "wecom:" ||
		!p.Feishu.Lookup() || cfg.SSO.SessionTTL.D() != time.Hour || len(p.Enabled()) != 3 {
		t.Fatalf("defaults: %+v", p)
	}
	bad := map[string]string{
		"missing secret":               strings.Replace(base("feishu", ""), "client_secret: "+v.ClientSecret, "client_secret: \"\"", 1),
		"http without opt-in":          strings.Replace(base("feishu", ""), "allow_insecure_http: true", "allow_insecure_http: false", 1),
		"callback of another provider": strings.Replace(base("feishu", ""), "/sso/callback/feishu", "/sso/callback/wecom", 1),
		"wecom without agent":          strings.Replace(base("wecom", ""), "agent_id: \"1000002\"", "agent_id: \"\"", 1),
		"wecom with client_id":         base("wecom", "        client_id: x\n"),
		"unknown user_id kind":         base("wecom", "        user_id: unionid\n"),
		"empty prefix is not allowed":  base("dingtalk", "        user_id_prefix: \"bad prefix\"\n"),
		"departments without lookup":   base("feishu", "        directory_lookup: false\n        roles: { admin_departments: [od-1] }\n"),
		"userid without lookup":        base("dingtalk", "        directory_lookup: false\n        user_id: userid\n"),
		"bad team id":                  base("wecom", "        teams: { map: { \"1\": \"bad team\" } }\n"),
		"bad unknown policy":           base("wecom", "        teams: { unknown: auto_create }\n"),
		"blank allow-list entry":       base("wecom", "        roles: { admin_users: [\" \"] }\n"),
		"api base with query":          base("wecom", "        api_base_url: https://qyapi.example.com/?x=1\n"),
		"session ttl":                  strings.Replace(base("wecom", ""), "session_ttl: 30m", "session_ttl: 48h", 1),
		"oidc sso still needs issuer":  strings.Replace(base("wecom", ""), "session_ttl: 30m", "session_ttl: 30m\n    enabled: true\n    client_id: x\n    redirect_url: https://a.example/sso/callback", 1),
		"scopes are feishu only":       base("wecom", "        scopes: [a]\n"),
	}
	for name, block := range bad {
		if _, err := tryLoadJWT(block); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Two providers (or a provider and an issuer) cannot share a user id namespace.
	if _, err := tryLoadJWT(entBlock(v, map[string]string{"wecom": "        user_id_prefix: \"corp:\"\n", "feishu": "        user_id_prefix: \"corp:\"\n"})); err == nil {
		t.Error("duplicate user_id_prefix accepted")
	}
	// jwt_auth.enabled: false switches the providers off with everything else.
	cfg, err = tryLoadJWT(strings.Replace(base("wecom", ""), "jwt_auth:\n", "jwt_auth:\n  enabled: false\n", 1))
	if err != nil || cfg.Active() || cfg.ProvidersOn() {
		t.Fatalf("enabled: false: %v active=%v", err, cfg.Active())
	}
}
