package jwtauth

import (
	"crypto/sha256"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"stllm/internal/core"
	"stllm/internal/jwtauth/jwttest"
)

func ssoYAML(idp *jwttest.IdP, issuerExtra, ssoExtra string) string {
	return issuerYAML(idp, `      claims: { role: roles, teams: groups }
      teams: { require: false }
      roles: { admin: [gw-admin], viewer: [gw-viewer] }
`+issuerExtra) + `  sso:
    enabled: true
    client_id: ` + idp.ClientID + `
    client_secret: ` + idp.ClientSecret + `
    redirect_url: http://gateway.test/sso/callback
` + ssoExtra
}

// authorize plays the browser + IdP part of the flow: follows the authorization URL and returns the code
// and state the IdP sends back to the redirect URI.
func authorize(t *testing.T, authURL string) (code, state string) {
	t.Helper()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusFound {
		t.Fatalf("authorize: HTTP %d", res.StatusCode)
	}
	u, err := url.Parse(res.Header.Get("Location"))
	if err != nil || !strings.HasPrefix(u.String(), "http://gateway.test/sso/callback") {
		t.Fatalf("IdP redirected to %q", res.Header.Get("Location"))
	}
	return u.Query().Get("code"), u.Query().Get("state")
}

func TestSSOLoginFlow(t *testing.T) {
	idp := newIdP(t)
	e := newEnv(t, idp, ssoYAML(idp, "", "    session_ttl: 30m\n"))
	idp.SetIDClaims(map[string]any{"sub": "carol", "email": "carol@example.com", "roles": []string{"gw-admin"}})

	authURL, flow, err := e.a.BeginLogin(bg)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(authURL)
	q := u.Query()
	sum := sha256.Sum256([]byte(flow.Verifier))
	if !strings.HasPrefix(authURL, idp.Issuer+"/authorize?") || q.Get("response_type") != "code" || q.Get("client_id") != idp.ClientID ||
		q.Get("redirect_uri") != "http://gateway.test/sso/callback" || q.Get("scope") != "openid profile email" ||
		q.Get("state") != flow.State || q.Get("nonce") != flow.Nonce || q.Get("code_challenge_method") != "S256" ||
		q.Get("code_challenge") != jwttest.B64(sum[:]) {
		t.Fatalf("authorization request: %s", authURL)
	}
	if strings.Contains(authURL, flow.Verifier) || strings.Contains(authURL, idp.ClientSecret) {
		t.Fatal("the PKCE verifier and the client secret must never appear in the browser URL")
	}
	if len(flow.State) < 43 || len(flow.Nonce) < 43 || len(flow.Verifier) < 43 || flow.State == flow.Nonce || flow.Nonce == flow.Verifier {
		t.Fatalf("flow secrets too weak or reused: %+v", flow)
	}
	_, flow2, _ := e.a.BeginLogin(bg)
	if flow2.State == flow.State || flow2.Verifier == flow.Verifier {
		t.Fatal("every login needs fresh secrets")
	}
	if !flow.Valid(e.ck.Now()) || flow.Valid(e.ck.Now().Add(FlowTTL+time.Second)) {
		t.Fatal("flow validity window")
	}
	code, state := authorize(t, authURL)
	if !flow.StateMatches(state) || flow.StateMatches("") || flow.StateMatches(flow2.State) {
		t.Fatal("state comparison")
	}

	res, err := e.a.CompleteLogin(bg, flow, code)
	if err != nil {
		t.Fatal(err)
	}
	if res.Identity.Role != core.RoleAdmin || res.Identity.IsMaster || res.Subject != "carol" || !strings.HasPrefix(res.SessionToken, sessionPrefix) {
		t.Fatalf("login result: %+v", res)
	}
	if d := res.Expires.Sub(e.ck.Now()); d < 29*time.Minute || d > 31*time.Minute {
		t.Fatalf("session lifetime %v, want 30m", d)
	}

	// The session token authenticates like a key, as the same identity as the subject's bearer JWTs.
	id, err := e.login(res.SessionToken)
	if err != nil {
		t.Fatal(err)
	}
	jwtID, _ := e.login(idp.Token("carol", map[string]any{"roles": []string{"gw-admin"}}))
	if id.Role != core.RoleAdmin || id.IsMaster || id.UserID != "carol" || id.KeyHash != jwtID.KeyHash {
		t.Fatalf("session identity: %+v", id)
	}

	// An authorization code is single use (the IdP enforces it; the gateway reports the refusal as 401).
	if _, err := e.a.CompleteLogin(bg, flow, code); status(err) != 401 {
		t.Fatalf("replayed code: %v", err)
	}
	// A code obtained under one flow cannot be redeemed with another flow's PKCE verifier.
	authURL3, flow3, _ := e.a.BeginLogin(bg)
	code3, _ := authorize(t, authURL3)
	if _, err := e.a.CompleteLogin(bg, flow2, code3); status(err) != 401 {
		t.Fatalf("code redeemed with a foreign verifier: %v", err)
	}
	_ = flow3
}

func TestSSOIDTokenValidation(t *testing.T) {
	idp := newIdP(t)
	e := newEnv(t, idp, ssoYAML(idp, "", ""))
	attempt := func(tamper func(c map[string]any)) error {
		idp.SetIDClaims(map[string]any{"sub": "carol", "roles": []string{"gw-admin"}})
		idp.SetTamper(tamper)
		authURL, flow, err := e.a.BeginLogin(bg)
		if err != nil {
			t.Fatal(err)
		}
		code, _ := authorize(t, authURL)
		_, err = e.a.CompleteLogin(bg, flow, code)
		return err
	}
	if err := attempt(nil); err != nil {
		t.Fatalf("control: %v", err)
	}
	now := time.Now().Unix()
	for name, tamper := range map[string]func(c map[string]any){
		"nonce of another login":        func(c map[string]any) { c["nonce"] = "someone-elses-nonce-0000000000000000000000000" },
		"nonce missing":                 func(c map[string]any) { delete(c, "nonce") },
		"audience is the API, not us":   func(c map[string]any) { c["aud"] = "stllm" },
		"audience is another client":    func(c map[string]any) { c["aud"] = "other-client" },
		"several audiences without azp": func(c map[string]any) { c["aud"] = []string{idp.ClientID, "other"} },
		"azp is another client":         func(c map[string]any) { c["azp"] = "other-client" },
		"issuer differs":                func(c map[string]any) { c["iss"] = "https://evil.example" },
		"expired":                       func(c map[string]any) { c["exp"] = now - 3600; c["iat"] = now - 7200 },
		"no subject":                    func(c map[string]any) { delete(c, "sub") },
	} {
		if err := attempt(tamper); status(err) != 401 {
			t.Errorf("%s: want 401, got %v", name, err)
		}
	}
	// Several audiences WITH a matching azp are fine.
	if err := attempt(func(c map[string]any) { c["aud"] = []string{idp.ClientID, "other"}; c["azp"] = idp.ClientID }); err != nil {
		t.Errorf("multi-audience with azp: %v", err)
	}
	// An account without a management role cannot open a console session.
	idp.SetTamper(func(c map[string]any) { c["roles"] = []string{"employee", "master", "admin"} })
	authURL, flow, _ := e.a.BeginLogin(bg)
	code, _ := authorize(t, authURL)
	if _, err := e.a.CompleteLogin(bg, flow, code); status(err) != 403 {
		t.Fatalf("plain user: want 403, got %v", err)
	}
	// A plain access token of the same issuer (audience = API) is not an ID token for the console.
	idp.SetTamper(nil)
	if _, err := e.a.v.verify(bg, idp.Token("carol", nil), verifyOptions{only: e.a.sso.iss, audiences: []string{idp.ClientID}, nonce: "n", idToken: true}); err == nil {
		t.Fatal("access token accepted as ID token")
	}
}

func TestSSOWhenIdPIsDown(t *testing.T) {
	idp := newIdP(t)
	e := newEnv(t, idp, ssoYAML(idp, "", ""))
	idp.SetDown(true)
	for i := 0; i < 20; i++ {
		if _, _, err := e.a.BeginLogin(bg); status(err) != 503 {
			t.Fatalf("login with the IdP down: %v", err)
		}
	}
	if n := idp.DiscoveryHits.Load(); n != 1 {
		t.Fatalf("20 login attempts against a dead IdP caused %d discovery requests, want 1", n)
	}
}

func TestSessionTokens(t *testing.T) {
	idp := newIdP(t)
	e := newEnv(t, idp, ssoYAML(idp, "", ""))
	e.store.putTeam(core.TeamRecord{ID: "ops"})
	is := e.a.sso.iss
	mint := func(role string, teams ...string) string {
		groups := []any{} // claims as the strict decoder would produce them
		for _, g := range teams {
			groups = append(groups, g)
		}
		tmpl, err := mapClaims(is, idp.Claims("dave", map[string]any{"groups": groups}))
		if err != nil {
			t.Fatal(err)
		}
		tmpl.Role = role
		tok, _, err := e.a.mintSession(is, tmpl, e.ck.Now())
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	tok := mint(core.RoleViewer, "ops")
	id, err := e.login(tok)
	if err != nil || id.Role != core.RoleViewer || id.TeamID != "ops" || id.UserID != "dave" {
		t.Fatalf("session: %+v %v", id, err)
	}

	// Forgery attempts.
	parts := strings.Split(tok, ".")
	payload := string(mustB64(t, parts[1]))
	escalated := jwttest.B64([]byte(strings.Replace(payload, `"role":"viewer"`, `"role":"admin"`, 1)))
	otherSigner, _ := newSessionSigner("standard", "another-secret-key-0123456789abcdef", "")
	otherEpoch, _ := newSessionSigner("standard", testSecret, "2")
	gmSigner, _ := newSessionSigner("gm", testSecret, "")
	claims := sessionClaims{Iss: idp.Issuer, Sub: "dave", Role: "admin", Iat: time.Now().Unix(), Exp: time.Now().Add(time.Hour).Unix(), Jti: "x"}
	foreign, _ := otherSigner.sign(claims)
	epoch, _ := otherEpoch.sign(claims)
	gm, _ := gmSigner.sign(claims)
	sig := mustB64(t, parts[2])
	sig[3] ^= 0x80
	for name, forged := range map[string]string{
		"role rewritten, old MAC":      parts[0] + "." + escalated + "." + parts[2],
		"MAC bit flipped":              parts[0] + "." + parts[1] + "." + jwttest.B64(sig),
		"MAC truncated":                parts[0] + "." + parts[1] + "." + parts[2][:20],
		"MAC removed":                  parts[0] + "." + parts[1] + ".",
		"signed with another secret":   foreign,
		"signed under another epoch":   epoch,
		"signed with the gm suite key": gm,
		"extra segment":                tok + ".AAAA",
		"prefix only":                  sessionPrefix,
		"padding appended":             tok + "=",
		"newline inside":               tok[:30] + "\n" + tok[30:],
	} {
		if _, err := e.login(forged); status(err) != 401 {
			t.Errorf("%s: want 401, got %v", name, err)
		}
	}
	// A JWT signed by the IdP is not a session, and a session is not a JWT.
	if _, err := e.a.sess.verify(idp.Token("dave", nil), time.Now()); err == nil {
		t.Fatal("JWT accepted as session")
	}

	// A session can never carry more than admin: unknown roles collapse to user.
	rogue, _ := e.a.sess.sign(sessionClaims{Iss: idp.Issuer, Sub: "dave", Role: "master", Iat: time.Now().Unix(), Exp: time.Now().Add(time.Hour).Unix()})
	if id, err := e.login(rogue); err != nil || id.Role != core.RoleUser || id.IsMaster {
		t.Fatalf("role=master session: %+v %v", id, err)
	}

	// Sessions are re-evaluated on every request: blocking the user or deleting the team bites at once.
	e.store.putUser(core.UserRecord{ID: "dave", Blocked: true})
	if _, err := e.login(tok); status(err) != 403 {
		t.Fatalf("blocked user with a live session: %v", err)
	}
	e.store.putUser(core.UserRecord{ID: "dave"})
	e.store.mu.Lock()
	delete(e.store.teams, "ops")
	e.store.mu.Unlock()
	if _, err := e.login(tok); status(err) != 403 {
		t.Fatalf("session naming a deleted team: %v", err)
	}

	// Expiry.
	short := mint(core.RoleAdmin)
	e.ck.Advance(61 * time.Minute)
	_, err = e.login(short)
	if status(err) != 401 || core.AsError(err).Code != core.CodeTokenExpired {
		t.Fatalf("expired session: %v", err)
	}

	// Without SSO configured, session-shaped tokens are refused outright.
	plain := newEnv(t, idp, issuerYAML(idp, ""))
	if _, err := plain.login(tok); status(err) != 401 {
		t.Fatalf("session token without SSO: %v", err)
	}
}

func TestSSOConfigValidation(t *testing.T) {
	base := "jwt_auth:\n  issuers:\n    - { issuer: \"https://idp.example\", audience: [stllm] }\n"
	good := base + "  sso: { enabled: true, client_id: c, client_secret: s, redirect_url: \"https://gw.example/sso/callback\" }\n"
	if _, err := tryLoadJWT(good); err != nil {
		t.Fatal(err)
	}
	for name, block := range map[string]string{
		"http issuer":                "jwt_auth:\n  issuers:\n    - { issuer: \"http://idp.example\", audience: [stllm] }\n",
		"http jwks_uri":              "jwt_auth:\n  issuers:\n    - { issuer: \"https://idp.example\", jwks_uri: \"http://idp.example/jwks\", audience: [stllm] }\n",
		"no audience":                "jwt_auth:\n  issuers:\n    - { issuer: \"https://idp.example\" }\n",
		"alg none":                   "jwt_auth:\n  issuers:\n    - { issuer: \"https://idp.example\", audience: [a], algorithms: [none] }\n",
		"alg HS256":                  "jwt_auth:\n  issuers:\n    - { issuer: \"https://idp.example\", audience: [a], algorithms: [RS256, HS256] }\n",
		"leeway too large":           "jwt_auth:\n  issuers:\n    - { issuer: \"https://idp.example\", audience: [a], leeway: 1h }\n",
		"default role admin":         "jwt_auth:\n  issuers:\n    - { issuer: \"https://idp.example\", audience: [a], roles: { default: admin } }\n",
		"default role master":        "jwt_auth:\n  issuers:\n    - { issuer: \"https://idp.example\", audience: [a], roles: { default: master } }\n",
		"bad unknown-team policy":    "jwt_auth:\n  issuers:\n    - { issuer: \"https://idp.example\", audience: [a], teams: { unknown: allow } }\n",
		"enabled without issuers":    "jwt_auth:\n  enabled: true\n",
		"sso without client_id":      base + "  sso: { enabled: true, redirect_url: \"https://gw.example/sso/callback\" }\n",
		"sso without redirect_url":   base + "  sso: { enabled: true, client_id: c }\n",
		"sso http redirect_url":      base + "  sso: { enabled: true, client_id: c, redirect_url: \"http://gw.example/sso/callback\" }\n",
		"sso unknown issuer":         base + "  sso: { enabled: true, issuer: nope, client_id: c, redirect_url: \"https://gw.example/sso/callback\" }\n",
		"sso scopes without openid":  base + "  sso: { enabled: true, client_id: c, redirect_url: \"https://gw.example/sso/callback\", scopes: [profile] }\n",
		"sso session ttl too long":   base + "  sso: { enabled: true, client_id: c, redirect_url: \"https://gw.example/sso/callback\", session_ttl: 48h }\n",
		"sso basic without a secret": base + "  sso: { enabled: true, client_id: c, redirect_url: \"https://gw.example/sso/callback\", token_auth_method: client_secret_basic }\n",
	} {
		if _, err := tryLoadJWT(block); err == nil {
			t.Errorf("%s: configuration must be rejected", name)
		}
	}
	// Nothing configured: JWT auth is simply off.
	cfg, err := tryLoadJWT("")
	if err != nil || cfg.On() {
		t.Fatalf("default config: on=%v err=%v", cfg.On(), err)
	}
}
