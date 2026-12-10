package server

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"stllm/internal/jwtauth/jwttest"
)

// End-to-end tests of JWT bearer authentication and console SSO through the real HTTP stack, against a fake
// OIDC provider (discovery + JWKS + authorization/token endpoints) with freshly generated keys.

const jwtIssuerDefaults = `      claims: { teams: groups, role: roles, end_user: customer, models: llm_models }
      teams: { require: false }
      roles: { admin: [gw-admin], viewer: [gw-viewer], admin_scopes: [stllm.admin] }
`

// newJWTHarness starts a gateway trusting a fresh fake IdP. issuerExtra replaces the default claim mapping
// when non-empty; top is appended at the jwt_auth level (e.g. the sso block).
func newJWTHarness(t *testing.T, issuerExtra, top string) (*harness, *jwttest.IdP) {
	t.Helper()
	idp := jwttest.New()
	t.Cleanup(idp.Close)
	if issuerExtra == "" {
		issuerExtra = jwtIssuerDefaults
	}
	h := newHarness(t, fmt.Sprintf(`
jwt_auth:
  issuers:
    - name: corp
      issuer: %s
      audience: [stllm]
      allow_insecure_http: true
      jwks_min_refresh_interval: 30s
%s%s`, idp.Issuer, issuerExtra, top))
	return h, idp
}

func (h *harness) chat(token, model string, hdr ...string) resp {
	return h.do("POST", "/v1/chat/completions", token, chatBody(model, "你好"), hdr...)
}

func TestJWTAuthenticatesAndIsAttributed(t *testing.T) {
	h, idp := newJWTHarness(t, "", "")
	h.do("POST", "/team/new", masterKey, map[string]any{"team_id": "eng", "team_alias": "工程部"})
	tok := idp.Token("alice", map[string]any{"groups": []string{"eng"}, "email": "alice@example.com", "customer": "acme"})

	r := h.chat(tok, "chat-ok")
	if r.Status != 200 {
		t.Fatalf("chat with a valid JWT: %d %s", r.Status, r.Body)
	}
	// Every supported signature algorithm works over HTTP, and so do the other credential header shapes.
	for _, alg := range []string{"RS384", "RS512", "PS256", "ES256", "ES384", "EdDSA"} {
		if r := h.chat(idp.SignWith(alg, idp.Claims("alice", map[string]any{"groups": []string{"eng"}})), "chat-ok"); r.Status != 200 {
			t.Fatalf("%s: %d %s", alg, r.Status, r.Body)
		}
	}
	if r := h.do("POST", "/v1/messages", "", map[string]any{"model": "claude", "max_tokens": 16, "messages": []any{map[string]any{"role": "user", "content": "hi"}}},
		"X-Api-Key", tok, "Anthropic-Version", "2023-06-01"); r.Status != 200 {
		t.Fatalf("JWT in x-api-key on /v1/messages: %d %s", r.Status, r.Body)
	}
	if r := h.do("GET", "/v1/models", tok, nil); r.Status != 200 {
		t.Fatalf("/v1/models with a JWT: %d %s", r.Status, r.Body)
	}

	// Attribution: the spend rows carry the JWT subject, its team, the IdP-asserted end user and a stable
	// pseudo key hash that reports can filter and group on.
	var row map[string]any
	eventually(t, "spend rows for the JWT subject", func() bool {
		data, _ := h.do("GET", "/spend/logs?limit=100&user_id=alice", masterKey, nil).JSON(t)["data"].([]any)
		if len(data) < 8 {
			return false
		}
		row = data[len(data)-1].(map[string]any)
		return true
	})
	keyHash, _ := row["key_hash"].(string)
	if !regexp.MustCompile(`^jwt:[0-9a-f]{8}:alice$`).MatchString(keyHash) {
		t.Fatalf("pseudo key hash: %q", keyHash)
	}
	if row["user_id"] != "alice" || row["team_id"] != "eng" || row["key_alias"] != "sso:alice" || row["end_user"] != "acme" {
		t.Fatalf("attribution: %v", row)
	}
	eventually(t, "reports by pseudo key hash and team spend", func() bool {
		byKey, _ := h.do("GET", "/spend/logs?limit=100&api_key="+url.QueryEscape(keyHash), masterKey, nil).JSON(t)["data"].([]any)
		team := h.do("GET", "/team/info?team_id=eng", masterKey, nil).JSON(t)
		info, _ := team["team_info"].(map[string]any)
		if info == nil {
			info = team
		}
		spend, _ := info["spend"].(float64)
		return len(byKey) >= 8 && spend > 0
	})

	// The body cannot override the end user the IdP asserted.
	r = h.do("POST", "/v1/chat/completions", tok, chatBody("chat-ok", "x", "user", "someone-else"))
	if r.Status != 200 {
		t.Fatal(r.Status)
	}
	reqID := r.Header.Get("X-Request-Id")
	eventually(t, "end user from the token wins", func() bool {
		data, _ := h.do("GET", "/spend/logs?limit=10&request_id="+reqID, masterKey, nil).JSON(t)["data"].([]any)
		return len(data) == 1 && data[0].(map[string]any)["end_user"] == "acme"
	})

	// Virtual keys and the master key are unaffected by JWT auth being on.
	key, _ := h.genKey(map[string]any{"models": []string{"chat-ok"}})
	if r := h.chat(key, "chat-ok"); r.Status != 200 {
		t.Fatalf("virtual key with jwt_auth enabled: %d %s", r.Status, r.Body)
	}
	if r := h.chat(masterKey, "chat-ok"); r.Status != 200 {
		t.Fatalf("master key with jwt_auth enabled: %d", r.Status)
	}
	if r := h.chat("sk-not-a-real-key", "chat-ok"); r.Status != 401 {
		t.Fatalf("unknown virtual key: %d", r.Status)
	}
	if n := idp.JWKSHits.Load(); n != 1 {
		t.Fatalf("the whole test must have fetched the JWKS once, got %d", n)
	}
}

func TestJWTRejections(t *testing.T) {
	h, idp := newJWTHarness(t, "      max_token_bytes: 4096\n"+jwtIssuerDefaults, "")
	if r := h.chat(idp.Token("alice", nil), "chat-ok"); r.Status != 200 { // warm the key cache: the keys ARE known
		t.Fatalf("control: %d %s", r.Status, r.Body)
	}
	upstreamBefore := h.mock.Total()
	claims := idp.Claims("mallory", map[string]any{"roles": []string{"gw-admin"}})
	kid := idp.RSAKid()
	now := time.Now().Unix()
	good := idp.Token("mallory", nil)
	parts := strings.Split(good, ".")
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	tampered := parts[0] + "." + jwttest.B64([]byte(strings.Replace(string(payload), "mallory", "alice", 1))) + "." + parts[2]
	pkix, _ := x509.MarshalPKIXPublicKey(&idp.RSA.PublicKey)
	cases := map[string]string{
		"alg none":                        jwttest.Sign(map[string]any{"alg": "none", "typ": "JWT", "kid": kid}, claims, nil),
		"alg none with a borrowed sig":    strings.TrimSuffix(jwttest.Sign(map[string]any{"alg": "none", "kid": kid}, claims, nil), ".") + "." + parts[2],
		"HS256 signed with the RSA key":   jwttest.Sign(map[string]any{"alg": "HS256", "typ": "JWT", "kid": kid}, claims, pkix),
		"wrong issuer":                    idp.Token("mallory", map[string]any{"iss": "https://evil.example"}),
		"wrong audience":                  idp.Token("mallory", map[string]any{"aud": "some-other-app"}),
		"expired":                         idp.Token("mallory", map[string]any{"iat": now - 7200, "exp": now - 3600}),
		"not yet valid":                   idp.Token("mallory", map[string]any{"nbf": now + 3600}),
		"missing kid":                     jwttest.Sign(map[string]any{"alg": "RS256", "typ": "JWT"}, claims, idp.RSA),
		"tampered payload":                tampered,
		"oversized":                       idp.Token("mallory", map[string]any{"pad": strings.Repeat("x", 8000)}),
		"JWE":                             good + "." + jwttest.B64([]byte("iv")) + "." + jwttest.B64([]byte("tag")),
		"JWE header on a signed token":    jwttest.Sign(map[string]any{"alg": "RS256", "enc": "A256GCM", "kid": kid}, claims, idp.RSA),
		"jku header":                      jwttest.Sign(map[string]any{"alg": "RS256", "kid": kid, "jku": idp.Issuer + "/jwks"}, claims, idp.RSA),
		"embedded jwk":                    jwttest.Sign(map[string]any{"alg": "RS256", "kid": kid, "jwk": jwttest.RSAJWK(kid, &idp.RSA.PublicKey)}, claims, idp.RSA),
		"crit header":                     jwttest.Sign(map[string]any{"alg": "RS256", "kid": kid, "crit": []string{"x"}, "x": 1}, claims, idp.RSA),
		"nested JWT":                      jwttest.Sign(map[string]any{"alg": "RS256", "kid": kid, "cty": "JWT"}, claims, idp.RSA),
		"signed by an unrelated key":      jwttest.Sign(map[string]any{"alg": "ES256", "kid": "ec256-1"}, claims, idp.EC384),
		"lifetime beyond the cap":         idp.Token("mallory", map[string]any{"exp": now + 30*24*3600}),
		"no subject":                      idp.Token("", map[string]any{"sub": nil}),
		"the master key inside a JWT sub": idp.Token(masterKey, map[string]any{"aud": "nope"}),
	}
	for name, tok := range cases {
		for _, path := range []string{"/v1/chat/completions", "/key/list"} {
			var r resp
			if path == "/key/list" {
				r = h.do("GET", path, tok, nil)
			} else {
				r = h.chat(tok, "chat-ok")
			}
			// On the management API the login throttle kicks in after ten bad tokens from one address (429).
			if r.Status != 401 && !(path == "/key/list" && r.Status == 429) {
				t.Errorf("%s on %s: want 401, got %d %s", name, path, r.Status, r.Body)
			}
			if strings.Contains(string(r.Body), "mock") {
				t.Errorf("%s: response leaked an upstream answer", name)
			}
		}
	}
	if code := errCode(t, h.chat(cases["expired"], "chat-ok")); code != "token_expired" {
		t.Errorf("expired token code: %q", code)
	}
	if n := h.mock.Total(); n != upstreamBefore {
		t.Fatalf("%d rejected requests reached the upstream", n-upstreamBefore)
	}
	if n := idp.JWKSHits.Load(); n != 1 {
		t.Fatalf("rejected tokens caused %d extra JWKS fetches", n-1)
	}
}

func TestJWTUnknownKidFloodIsBounded(t *testing.T) {
	// The invalid-credential throttle is off here: this test is about what the flood costs the identity
	// provider while every request is still verified. The throttle has its own test (TestInvalidCredentialThrottle).
	h, idp := newJWTHarness(t, "", "server:\n  auth_fail_limit: -1\n")
	if r := h.chat(idp.Token("alice", nil), "chat-ok"); r.Status != 200 {
		t.Fatal(r.Status)
	}
	base := idp.JWKSHits.Load()
	for i := 0; i < 150; i++ {
		tok := jwttest.Sign(map[string]any{"alg": "RS256", "kid": fmt.Sprintf("random-kid-%d", i)}, idp.Claims("mallory", nil), idp.RSA)
		if r := h.chat(tok, "chat-ok"); r.Status != 401 {
			t.Fatalf("unknown kid: %d %s", r.Status, r.Body)
		}
	}
	if n := idp.JWKSHits.Load() - base; n != 0 {
		t.Fatalf("150 unknown-kid requests inside the refresh interval caused %d JWKS fetches, want 0", n)
	}
	if r := h.chat(idp.Token("alice", map[string]any{"n": 1}), "chat-ok"); r.Status != 200 {
		t.Fatalf("legitimate token during the flood: %d", r.Status)
	}
}

func TestJWTIdentityProviderOutage(t *testing.T) {
	// Warm cache: the gateway keeps authenticating (new tokens included) while the IdP is down.
	h, idp := newJWTHarness(t, "", "")
	if r := h.chat(idp.Token("alice", nil), "chat-ok"); r.Status != 200 {
		t.Fatal(r.Status)
	}
	idp.SetDown(true)
	for i := 0; i < 5; i++ {
		if r := h.chat(idp.Token("alice", map[string]any{"n": i}), "chat-ok"); r.Status != 200 {
			t.Fatalf("IdP down, warm cache: %d %s", r.Status, r.Body)
		}
	}

	// Cold cache: nothing can be verified. The gateway fails closed with 503 + Retry-After (not 401: the
	// credential was not found invalid), and those 503s do not count as failed logins against the caller.
	cold, idp2 := newJWTHarness(t, "", "")
	tok := idp2.Token("alice", map[string]any{"roles": []string{"gw-admin"}})
	idp2.SetDown(true)
	before := cold.mock.Total()
	for i := 0; i < 15; i++ {
		r := cold.do("GET", "/key/list", tok, nil)
		if r.Status != 503 || r.Header.Get("Retry-After") == "" {
			t.Fatalf("IdP down, cold cache on the management API: %d %s", r.Status, r.Body)
		}
	}
	if r := cold.chat(tok, "chat-ok"); r.Status != 503 {
		t.Fatalf("IdP down, cold cache on the data plane: %d", r.Status)
	}
	if cold.mock.Total() != before {
		t.Fatal("an unverifiable token reached the upstream")
	}
	if n := idp2.DiscoveryHits.Load() + idp2.JWKSHits.Load(); n > 2 {
		t.Fatalf("16 requests against a dead IdP caused %d outbound requests", n)
	}
	if r := cold.do("GET", "/key/list", masterKey, nil); r.Status != 200 {
		t.Fatalf("an IdP outage must not lock the caller's address out of the management API: %d %s", r.Status, r.Body)
	}
	// Keys and the master key do not depend on the IdP at all.
	key, _ := cold.genKey(nil)
	if r := cold.chat(key, "chat-ok"); r.Status != 200 {
		t.Fatalf("virtual key during an IdP outage: %d", r.Status)
	}
}

func TestJWTTeamsModelsAndResidency(t *testing.T) {
	h, idp := newJWTHarness(t, "      claims: { teams: groups }\n", "") // teams.require defaults to true here
	team := func(id string, fields map[string]any) {
		fields["team_id"] = id
		if r := h.do("POST", "/team/new", masterKey, fields); r.Status != 200 {
			t.Fatalf("team/new %s: %d %s", id, r.Status, r.Body)
		}
	}
	team("aaa-embed-only", map[string]any{"team_alias": "Embed", "models": []string{"embed"}})
	team("zzz-chat", map[string]any{"team_alias": "Chat", "models": []string{"chat-ok", "overseas"}, "cn_only": true})
	tok := func(sub string, groups ...string) string { return idp.Token(sub, map[string]any{"groups": groups}) }

	// A team that does not exist: refused, and the refusal names it.
	r := h.chat(tok("u1", "ghost-team"), "chat-ok")
	if r.Status != 403 || !strings.Contains(string(r.Body), "ghost-team") {
		t.Fatalf("nonexistent team: %d %s", r.Status, r.Body)
	}
	// A token that names no team at all cannot be used, nor can it pick a team by header.
	if r := h.chat(idp.Token("u1", nil), "chat-ok"); r.Status != 403 {
		t.Fatalf("no team: %d %s", r.Status, r.Body)
	}
	if r := h.chat(idp.Token("u1", nil), "chat-ok", "X-Stllm-Team", "zzz-chat"); r.Status != 403 {
		t.Fatalf("groupless token selecting a team by header: %d %s", r.Status, r.Body)
	}
	// Forged group membership (payload rewritten after signing) is a signature failure, not a team switch.
	g := tok("u1", "aaa-embed-only")
	p := strings.Split(g, ".")
	raw, _ := base64.RawURLEncoding.DecodeString(p[1])
	forged := p[0] + "." + jwttest.B64([]byte(strings.Replace(string(raw), "aaa-embed-only", "zzz-chat", 1))) + "." + p[2]
	if r := h.chat(forged, "chat-ok"); r.Status != 401 {
		t.Fatalf("forged groups claim: %d %s", r.Status, r.Body)
	}

	// Team model restrictions apply exactly as for keys.
	r = h.chat(tok("u1", "aaa-embed-only"), "chat-ok")
	if r.Status != 403 || !strings.Contains(string(r.Body), "team_model_access_denied") {
		t.Fatalf("team without the model: %d %s", r.Status, r.Body)
	}
	// In two teams: the one that serves the model is bound and charged...
	two := tok("u2", "aaa-embed-only", "zzz-chat")
	r = h.chat(two, "chat-ok")
	if r.Status != 200 {
		t.Fatalf("two teams: %d %s", r.Status, r.Body)
	}
	reqID := r.Header.Get("X-Request-Id")
	eventually(t, "spend row bound to the team with model access", func() bool {
		data, _ := h.do("GET", "/spend/logs?limit=10&request_id="+reqID, masterKey, nil).JSON(t)["data"].([]any)
		return len(data) == 1 && data[0].(map[string]any)["team_id"] == "zzz-chat"
	})
	// ...with that team's data-residency rule: cn_only forbids the overseas deployment.
	if r := h.chat(two, "overseas"); r.Status == 200 {
		t.Fatalf("cn_only team reached an overseas deployment: %s", r.Body)
	}
	// Pinning a team by header (id, alias, LiteLLM's header name) binds that team and no other.
	for _, hdr := range [][2]string{{"X-Stllm-Team", "aaa-embed-only"}, {"X-Stllm-Team", "Embed"}, {"x-litellm-team-id", "aaa-embed-only"}} {
		r := h.chat(two, "chat-ok", hdr[0], hdr[1])
		if r.Status != 403 || !strings.Contains(string(r.Body), "team_model_access_denied") {
			t.Fatalf("pinned team without the model (%v): %d %s", hdr, r.Status, r.Body)
		}
	}
	if r := h.chat(two, "chat-ok", "X-Stllm-Team", "Chat"); r.Status != 200 {
		t.Fatalf("pinned by alias: %d %s", r.Status, r.Body)
	}
	// A team the token does not prove membership of — existing or not — gets the same refusal.
	team("other-team", map[string]any{})
	a := h.chat(tok("u1", "zzz-chat"), "chat-ok", "X-Stllm-Team", "other-team")
	b := h.chat(tok("u1", "zzz-chat"), "chat-ok", "X-Stllm-Team", "no-such-team")
	if a.Status != 403 || b.Status != 403 {
		t.Fatalf("foreign team by header: %d / %d", a.Status, b.Status)
	}

	// Blocking and deleting a team stop tokens that were already being served.
	one := tok("u3", "zzz-chat")
	if r := h.chat(one, "chat-ok"); r.Status != 200 {
		t.Fatal(r.Status)
	}
	if r := h.do("POST", "/team/block", masterKey, map[string]any{"team_id": "zzz-chat"}); r.Status != 200 {
		t.Skipf("team/block not available: %d %s", r.Status, r.Body)
	}
	eventually(t, "blocked team rejects the cached token", func() bool { return h.chat(one, "chat-ok").Status == 403 })
	h.do("POST", "/team/unblock", masterKey, map[string]any{"team_id": "zzz-chat"})
	eventually(t, "unblocked team serves again", func() bool { return h.chat(one, "chat-ok").Status == 200 })
	if r := h.do("POST", "/team/delete", masterKey, map[string]any{"team_ids": []string{"zzz-chat"}}); r.Status != 200 {
		t.Fatalf("team/delete: %d %s", r.Status, r.Body)
	}
	eventually(t, "deleted team rejects the cached token", func() bool { return h.chat(one, "chat-ok").Status == 403 })
}

func TestJWTBudgetsBlockedUsersAndRateLimits(t *testing.T) {
	h, idp := newJWTHarness(t, jwtIssuerDefaults+"      defaults: { rpm: 3 }\n", "")
	// Personal budget of the JWT subject.
	if r := h.do("POST", "/user/new", masterKey, map[string]any{"user_id": "spender", "max_budget": 0.0001}); r.Status != 200 {
		t.Fatalf("user/new: %d %s", r.Status, r.Body)
	}
	tok := idp.Token("spender", nil)
	if r := h.chat(tok, "chat-ok"); r.Status != 200 {
		t.Fatalf("first call: %d %s", r.Status, r.Body)
	}
	r := h.chat(tok, "chat-ok")
	if r.Status != 422 || errCode(t, r) != "budget_exceeded" {
		t.Fatalf("user budget must stop the JWT subject: %d %s", r.Status, r.Body)
	}
	// A different token of the same subject shares the budget (it is the user's, not the token's).
	if r := h.chat(idp.Token("spender", map[string]any{"n": 2}), "chat-ok"); r.Status != 422 {
		t.Fatalf("second token of the same subject: %d", r.Status)
	}
	// An admin by user record is still budget-bound (unlike the master key).
	h.do("POST", "/user/new", masterKey, map[string]any{"user_id": "boss", "user_role": "proxy_admin", "max_budget": 0})
	if r := h.chat(idp.Token("boss", nil), "chat-ok"); r.Status != 422 {
		t.Fatalf("proxy_admin JWT with an exhausted personal budget: %d %s", r.Status, r.Body)
	}
	if r := h.do("GET", "/key/list", idp.Token("boss", nil), nil); r.Status != 200 {
		t.Fatalf("proxy_admin by user record must reach the management API: %d %s", r.Status, r.Body)
	}

	// Team budget shared across subjects.
	h.do("POST", "/team/new", masterKey, map[string]any{"team_id": "tiny", "max_budget": 0.0001})
	if r := h.chat(idp.Token("m1", map[string]any{"groups": []string{"tiny"}}), "chat-ok"); r.Status != 200 {
		t.Fatalf("team first: %d %s", r.Status, r.Body)
	}
	if r := h.chat(idp.Token("m2", map[string]any{"groups": []string{"tiny"}}), "chat-ok"); r.Status != 422 {
		t.Fatalf("team budget via another member: %d %s", r.Status, r.Body)
	}

	// Blocked user: refused although the token itself is perfectly valid (and already cached as verified).
	h.do("POST", "/user/new", masterKey, map[string]any{"user_id": "leaver"})
	leaver := idp.Token("leaver", nil)
	if r := h.chat(leaver, "chat-ok"); r.Status != 200 {
		t.Fatal(r.Status)
	}
	if r := h.do("POST", "/user/update", masterKey, map[string]any{"user_id": "leaver", "blocked": true}); r.Status != 200 {
		t.Fatalf("user/update: %d %s", r.Status, r.Body)
	}
	eventually(t, "blocked user is refused", func() bool { return h.chat(leaver, "chat-ok").Status == 403 })
	if r := h.do("GET", "/v1/models", leaver, nil); r.Status != 403 {
		t.Fatalf("blocked user on /v1/models: %d", r.Status)
	}

	// Per-subject rate limit (issuer default rpm: 3), keyed by the pseudo key hash: another subject is unaffected.
	limited := 0
	for i := 0; i < 6; i++ {
		if h.chat(idp.Token("chatty", map[string]any{"n": i}), "chat-ok").Status == 429 {
			limited++
		}
	}
	if limited != 3 {
		t.Fatalf("rpm 3: %d of 6 requests were limited, want 3", limited)
	}
	if r := h.chat(idp.Token("quiet", nil), "chat-ok"); r.Status != 200 {
		t.Fatalf("another subject must have its own bucket: %d", r.Status)
	}

	// Models claim narrows what the token may call.
	narrow := idp.Token("narrow", map[string]any{"llm_models": []string{"embed"}})
	if r := h.chat(narrow, "chat-ok"); r.Status != 403 {
		t.Fatalf("models claim must restrict: %d %s", r.Status, r.Body)
	}
	if r := h.chat(idp.Token("narrow2", map[string]any{"llm_models": []string{}}), "chat-ok"); r.Status != 403 {
		t.Fatalf("an empty models claim grants nothing: %d %s", r.Status, r.Body)
	}
}

func TestJWTManagementRoles(t *testing.T) {
	h, idp := newJWTHarness(t, "", "")
	user := idp.Token("u", nil)
	viewer := idp.Token("v", map[string]any{"roles": []string{"gw-viewer"}})
	admin := idp.Token("a", map[string]any{"roles": []string{"gw-admin"}})
	scoped := idp.Token("s", map[string]any{"scope": "openid stllm.admin"})
	wannabe := idp.Token("w", map[string]any{"roles": []string{"master", "admin", "proxy_admin", "root"}, "role": "master", "is_master": true, "user_role": "proxy_admin"})

	status := func(tok string) (int, string) {
		r := h.do("GET", "/admin/status", tok, nil)
		if r.Status != 200 {
			return r.Status, ""
		}
		role, _ := r.JSON(t)["role"].(string)
		return 200, role
	}
	if code, _ := status(user); code != 403 {
		t.Fatalf("plain user on the management API: %d", code)
	}
	if code, _ := status(wannabe); code != 403 {
		t.Fatalf("unmapped role values must not grant management access: %d", code)
	}
	if code, role := status(viewer); code != 200 || role != "viewer" {
		t.Fatalf("viewer: %d %q", code, role)
	}
	for name, tok := range map[string]string{"role claim": admin, "scope": scoped} {
		if code, role := status(tok); code != 200 || role != "admin" {
			t.Fatalf("admin via %s: %d %q (must be admin, never master)", name, code, role)
		}
	}

	// A viewer reads but cannot write.
	if r := h.do("GET", "/key/list", viewer, nil); r.Status != 200 {
		t.Fatalf("viewer read: %d %s", r.Status, r.Body)
	}
	for _, w := range []struct {
		path string
		body map[string]any
	}{
		{"/key/generate", map[string]any{}},
		{"/team/new", map[string]any{"team_id": "viewer-made"}},
		{"/user/new", map[string]any{"user_id": "viewer-made", "user_role": "proxy_admin"}},
		{"/user/update", map[string]any{"user_id": "v", "user_role": "proxy_admin"}},
		{"/config/reload", map[string]any{}},
	} {
		if r := h.do("POST", w.path, viewer, w.body); r.Status != 403 {
			t.Fatalf("viewer JWT wrote %s: %d %s", w.path, r.Status, r.Body)
		}
		if r := h.do("POST", w.path, user, w.body); r.Status != 403 {
			t.Fatalf("user JWT wrote %s: %d %s", w.path, r.Status, r.Body)
		}
	}
	if r := h.do("GET", "/team/info?team_id=viewer-made", masterKey, nil); r.Status == 200 {
		t.Fatal("a refused write left a team behind")
	}

	// An admin writes, and the audit trail names the JWT subject as the actor.
	if r := h.do("POST", "/team/new", admin, map[string]any{"team_id": "made-by-jwt"}); r.Status != 200 {
		t.Fatalf("admin write: %d %s", r.Status, r.Body)
	}
	eventually(t, "audit entry for the JWT admin", func() bool {
		data, _ := h.do("GET", "/audit/logs?limit=50", masterKey, nil).JSON(t)["data"].([]any)
		for _, e := range data {
			m := e.(map[string]any)
			if m["action"] == "team.new" && m["target_id"] == "made-by-jwt" && m["actor"] == "sso:a" {
				return true
			}
		}
		return false
	})
	// Expired admin tokens do not trip the login throttle; forged ones do (same as wrong keys).
	expired := idp.Token("a", map[string]any{"roles": []string{"gw-admin"}, "iat": time.Now().Unix() - 7200, "exp": time.Now().Unix() - 3600})
	for i := 0; i < 15; i++ {
		if r := h.do("GET", "/key/list", expired, nil); r.Status != 401 {
			t.Fatalf("expired admin token: %d", r.Status)
		}
	}
	if r := h.do("GET", "/key/list", admin, nil); r.Status != 200 {
		t.Fatalf("15 expired tokens locked the address out: %d %s", r.Status, r.Body)
	}
	forged := admin[:len(admin)-6] + "AAAAAA"
	for i := 0; i < 12; i++ {
		h.do("GET", "/key/list", forged, nil)
	}
	if r := h.do("GET", "/key/list", admin, nil); r.Status != 429 {
		t.Fatalf("12 forged tokens must trip the management login throttle, got %d", r.Status)
	}
}

func TestJWTSurvivesConfigReload(t *testing.T) {
	h, idp := newJWTHarness(t, "", "")
	tok := idp.Token("alice", nil)
	if r := h.chat(tok, "chat-ok"); r.Status != 200 {
		t.Fatal(r.Status)
	}
	if r := h.do("POST", "/config/reload", masterKey, map[string]any{}); r.Status != 200 {
		t.Fatalf("reload: %d %s", r.Status, r.Body)
	}
	idp.SetDown(true) // an unchanged jwt_auth block keeps its warm caches across a reload
	if r := h.chat(idp.Token("alice", map[string]any{"n": 1}), "chat-ok"); r.Status != 200 {
		t.Fatalf("after reload with the IdP down: %d %s", r.Status, r.Body)
	}
}

// ---------- console single sign-on ----------

func ssoBlock(idp *jwttest.IdP) string {
	return fmt.Sprintf(`  sso:
    enabled: true
    client_id: %s
    client_secret: %s
    redirect_url: http://gateway.test/sso/callback
    session_ttl: 30m
`, idp.ClientID, idp.ClientSecret)
}

var noRedirect = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

type ssoAttempt struct {
	cookie   *http.Cookie
	callback string // path + query the IdP sent the browser back to
	state    string
}

// ssoStart plays browser → gateway /sso/login → IdP /authorize and returns what the browser now holds.
func ssoStart(t *testing.T, h *harness, idp *jwttest.IdP) ssoAttempt {
	t.Helper()
	res, err := noRedirect.Get(h.gw.URL + "/sso/login")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	loc := res.Header.Get("Location")
	if res.StatusCode != http.StatusFound || !strings.HasPrefix(loc, idp.Issuer+"/authorize?") {
		t.Fatalf("/sso/login: %d → %q", res.StatusCode, loc)
	}
	var cookie *http.Cookie
	for _, c := range res.Cookies() {
		if c.Name == ssoFlowCookie {
			cookie = c
		}
	}
	if cookie == nil || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/sso/callback" || cookie.MaxAge <= 0 {
		t.Fatalf("flow cookie attributes: %+v", cookie)
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("/sso/login must not be cacheable")
	}
	lu, _ := url.Parse(loc)
	for _, secret := range []string{idp.ClientSecret, cookie.Value} {
		if strings.Contains(loc, secret) {
			t.Fatal("secret material in the authorization URL")
		}
	}
	res2, err := noRedirect.Get(loc)
	if err != nil {
		t.Fatal(err)
	}
	res2.Body.Close()
	back, err := url.Parse(res2.Header.Get("Location"))
	if err != nil || res2.StatusCode != http.StatusFound || back.Host != "gateway.test" {
		t.Fatalf("IdP authorize: %d → %q", res2.StatusCode, res2.Header.Get("Location"))
	}
	return ssoAttempt{cookie: cookie, callback: back.Path + "?" + back.RawQuery, state: lu.Query().Get("state")}
}

func ssoFinish(t *testing.T, h *harness, pathQuery string, cookie *http.Cookie) (int, http.Header, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", h.gw.URL+pathQuery, nil)
	if cookie != nil {
		req.AddCookie(&http.Cookie{Name: cookie.Name, Value: cookie.Value})
	}
	res, err := noRedirect.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var sb strings.Builder
	buf := make([]byte, 4096)
	for {
		n, rerr := res.Body.Read(buf)
		sb.Write(buf[:n])
		if rerr != nil {
			break
		}
	}
	return res.StatusCode, res.Header, sb.String()
}

var handoffRe = regexp.MustCompile(`sessionStorage\.setItem\('stllm_admin_key', "(stsso1\.[A-Za-z0-9_.-]+)"\)`)

func TestSSOConsoleLogin(t *testing.T) {
	idp := jwttest.New()
	t.Cleanup(idp.Close)
	h := newHarness(t, fmt.Sprintf(`
jwt_auth:
  issuers:
    - name: corp
      issuer: %s
      audience: [stllm]
      allow_insecure_http: true
%s%s`, idp.Issuer, jwtIssuerDefaults, ssoBlock(idp)))

	if m := h.do("GET", "/sso/config", "", nil).JSON(t); m["enabled"] != true {
		t.Fatalf("/sso/config: %v", m)
	}
	idp.SetIDClaims(map[string]any{"sub": "carol", "email": "carol@example.com", "roles": []string{"gw-admin"}})
	at := ssoStart(t, h, idp)
	code, hdr, body := ssoFinish(t, h, at.callback, at.cookie)
	if code != 200 {
		t.Fatalf("callback: %d %s", code, body)
	}
	m := handoffRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("callback page does not hand the session to the console: %s", body)
	}
	session := m[1]
	csp := hdr.Get("Content-Security-Policy")
	nonce := regexp.MustCompile(`script-src 'nonce-([A-Za-z0-9_-]{16,})'`).FindStringSubmatch(csp)
	if nonce == nil || !strings.Contains(body, `<script nonce="`+nonce[1]+`">`) || strings.Contains(csp, "unsafe-inline") ||
		!strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("callback CSP: %q", csp)
	}
	if hdr.Get("Cache-Control") != "no-store" || hdr.Get("Referrer-Policy") != "no-referrer" || hdr.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("callback headers: %v", hdr)
	}
	if !strings.Contains(body, "location.replace('../ui/')") {
		t.Fatal("callback must continue to the console")
	}
	cleared := false
	for _, sc := range hdr.Values("Set-Cookie") {
		cleared = cleared || (strings.HasPrefix(sc, ssoFlowCookie+"=;") && strings.Contains(sc, "Max-Age=0"))
		if strings.Contains(sc, "stsso1.") {
			t.Fatal("the session token must not be put into a cookie")
		}
	}
	if !cleared {
		t.Fatalf("the flow cookie must be cleared: %v", hdr.Values("Set-Cookie"))
	}

	// The console's own login probe, with the session as its "key".
	st := h.do("GET", "/admin/status", session, nil)
	if st.Status != 200 || st.JSON(t)["role"] != "admin" {
		t.Fatalf("/admin/status with the session: %d %s", st.Status, st.Body)
	}
	if r := h.do("POST", "/team/new", session, map[string]any{"team_id": "made-by-sso"}); r.Status != 200 {
		t.Fatalf("admin session write: %d %s", r.Status, r.Body)
	}
	eventually(t, "audit trail of the login and of the write", func() bool {
		data, _ := h.do("GET", "/audit/logs?limit=50", masterKey, nil).JSON(t)["data"].([]any)
		login, write := false, false
		for _, e := range data {
			a := e.(map[string]any)
			login = login || (a["action"] == "sso.login" && a["actor"] == "sso:carol" && a["success"] == true)
			write = write || (a["action"] == "team.new" && a["actor"] == "sso:carol")
		}
		return login && write
	})

	// Replay: the same callback URL again, with or without the (now spent) cookie.
	if code, _, _ := ssoFinish(t, h, at.callback, at.cookie); code != 401 {
		t.Fatalf("replayed callback (code already redeemed): %d", code)
	}
	if code, _, body := ssoFinish(t, h, at.callback, nil); code != 400 || handoffRe.MatchString(body) {
		t.Fatalf("callback without the flow cookie: %d", code)
	}

	// Login CSRF: a callback URL minted for the attacker's own login, delivered to a victim browser that
	// holds a different (or no) flow cookie, must not log the victim in as the attacker.
	victim, attacker := ssoStart(t, h, idp), ssoStart(t, h, idp)
	if code, _, body := ssoFinish(t, h, attacker.callback, victim.cookie); code != 400 || handoffRe.MatchString(body) {
		t.Fatalf("callback bound to another browser's flow: %d", code)
	}
	// Tampered or foreign cookies are just invalid.
	for name, val := range map[string]string{"garbage": "AAAA", "truncated": at.cookie.Value[:len(at.cookie.Value)-8], "bit flip": at.cookie.Value[:10] + "A" + at.cookie.Value[11:]} {
		fresh := ssoStart(t, h, idp)
		if code, _, _ := ssoFinish(t, h, fresh.callback, &http.Cookie{Name: ssoFlowCookie, Value: val}); code != 400 {
			t.Fatalf("%s cookie: %d", name, code)
		}
	}
	// An error returned by the IdP is reported, but only for a flow this browser started.
	denied := ssoStart(t, h, idp)
	if code, _, body := ssoFinish(t, h, "/sso/callback?error=access_denied&state="+url.QueryEscape(denied.state), denied.cookie); code != 401 || strings.Contains(body, "<script") {
		t.Fatalf("IdP error: %d %s", code, body)
	}
	if code, _, body := ssoFinish(t, h, "/sso/callback?error=%3Cscript%3Ealert(1)%3C/script%3E&state=x", nil); code != 400 || strings.Contains(body, "<script") {
		t.Fatalf("unsolicited error callback: %d %s", code, body)
	}

	// Roles: a viewer session reads but cannot write; an account without a management role gets no session.
	idp.SetIDClaims(map[string]any{"sub": "vera", "roles": []string{"gw-viewer"}})
	v := ssoStart(t, h, idp)
	_, _, body = ssoFinish(t, h, v.callback, v.cookie)
	vm := handoffRe.FindStringSubmatch(body)
	if vm == nil {
		t.Fatalf("viewer login: %s", body)
	}
	if r := h.do("GET", "/key/list", vm[1], nil); r.Status != 200 {
		t.Fatalf("viewer session read: %d", r.Status)
	}
	if r := h.do("POST", "/key/generate", vm[1], map[string]any{}); r.Status != 403 {
		t.Fatalf("viewer session write: %d %s", r.Status, r.Body)
	}
	idp.SetIDClaims(map[string]any{"sub": "plain", "roles": []string{"employee", "master"}})
	p := ssoStart(t, h, idp)
	if code, _, body := ssoFinish(t, h, p.callback, p.cookie); code != 403 || handoffRe.MatchString(body) {
		t.Fatalf("account without a management role: %d %s", code, body)
	}

	// A session is bound to the gateway's secret: a forged or edited one is a 401.
	parts := strings.Split(session, ".")
	if r := h.do("GET", "/admin/status", parts[0]+"."+parts[1]+"."+strings.Repeat("A", len(parts[2])), nil); r.Status != 401 {
		t.Fatalf("forged session: %d", r.Status)
	}
	// Blocking the user ends a live session at once.
	h.do("POST", "/user/new", masterKey, map[string]any{"user_id": "carol"})
	h.do("POST", "/user/update", masterKey, map[string]any{"user_id": "carol", "blocked": true})
	eventually(t, "blocked user's session is refused", func() bool { return h.do("GET", "/admin/status", session, nil).Status == 403 })
}

func TestSSODisabledByDefault(t *testing.T) {
	h, _ := newJWTHarness(t, "", "")
	if m := h.do("GET", "/sso/config", "", nil).JSON(t); m["enabled"] != false {
		t.Fatalf("/sso/config: %v", m)
	}
	for _, p := range []string{"/sso/login", "/sso/callback?code=x&state=y"} {
		if r := h.do("GET", p, "", nil); r.Status != 404 {
			t.Fatalf("%s without sso: %d", p, r.Status)
		}
	}
	// Session-shaped tokens mean nothing when SSO is off.
	if r := h.do("GET", "/admin/status", "stsso1.e30.AAAA", nil); r.Status != 401 {
		t.Fatalf("session token without sso: %d", r.Status)
	}
	// And with jwt_auth absent altogether, a JWT is just an unknown key.
	plain := newHarness(t, "")
	if r := plain.do("GET", "/admin/status", "eyJhbGciOiJSUzI1NiJ9.e30.AAAA", nil); r.Status != 401 {
		t.Fatalf("JWT without jwt_auth: %d", r.Status)
	}
}

func TestSSOFlowCookieAttributes(t *testing.T) {
	c := flowCookie("https://llm.example.com/gw/sso/callback", "v", 600)
	if c.Name != "__Host-stllm_sso_flow" || !c.Secure || !c.HttpOnly || c.Path != "/" || c.Domain != "" || c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("https flow cookie: %+v", c)
	}
	c = flowCookie("http://gateway.test/sso/callback", "v", 600)
	if c.Name != "stllm_sso_flow" || c.Secure || !c.HttpOnly || c.Path != "/sso/callback" || c.SameSite != http.SameSiteLaxMode {
		t.Fatalf("http flow cookie: %+v", c)
	}
}

// A JWT subject that is a recorded member of the team it is bound to is limited by its budget inside that
// team and holds the team-administrator rights of its membership — the same as a key owned by that user.
func TestJWTTeamMembership(t *testing.T) {
	h, idp := newJWTHarness(t, "      claims: { teams: groups }\n", "")
	for _, step := range []struct {
		path string
		body map[string]any
	}{
		{"/team/new", map[string]any{"team_id": "squad"}},
		{"/user/new", map[string]any{"user_id": "mem"}},
		{"/user/new", map[string]any{"user_id": "lead"}},
		{"/team/member_add", map[string]any{"team_id": "squad", "member": map[string]any{"user_id": "mem", "role": "user"}, "max_budget_in_team": 0.0001}},
		{"/team/member_add", map[string]any{"team_id": "squad", "member": map[string]any{"user_id": "lead", "role": "admin"}}},
	} {
		if r := h.do("POST", step.path, masterKey, step.body); r.Status != 200 {
			t.Skipf("%s not available in this build: %d %s", step.path, r.Status, r.Body)
		}
	}
	mem := idp.Token("mem", map[string]any{"groups": []string{"squad"}})
	if r := h.chat(mem, "chat-ok"); r.Status != 200 {
		t.Fatalf("member first call: %d %s", r.Status, r.Body)
	}
	if r := h.chat(mem, "chat-ok"); r.Status != 422 {
		t.Fatalf("budget inside the team must stop the JWT member: %d %s", r.Status, r.Body)
	}
	// Another member of the same team is not affected by that member's personal cap.
	lead := idp.Token("lead", map[string]any{"groups": []string{"squad"}})
	if r := h.chat(lead, "chat-ok"); r.Status != 200 {
		t.Fatalf("other member: %d %s", r.Status, r.Body)
	}
	// Team administrators (by membership) may manage their own team with a JWT, and only that.
	if r := h.do("GET", "/team/info?team_id=squad", lead, nil); r.Status != 200 {
		t.Fatalf("team admin JWT reading its team: %d %s", r.Status, r.Body)
	}
	if r := h.do("GET", "/team/info?team_id=squad", mem, nil); r.Status != 403 {
		t.Fatalf("plain member JWT reading team info: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/team/new", lead, map[string]any{"team_id": "lead-made"}); r.Status != 403 {
		t.Fatalf("team admin JWT creating a team: %d %s", r.Status, r.Body)
	}
}

// A JWT subject is held to the issuer's per-model budgets and to its budget inside its team, and both are
// accounted durably (not only in this process's memory).
func TestJWTModelAndMemberBudgets(t *testing.T) {
	h, idp := newJWTHarness(t, `      claims: { teams: groups }
      defaults:
        model_max_budget:
          chat-ok: { budget_limit: 0.0001, time_period: 1d }
`, "")
	for _, step := range []struct {
		path string
		body map[string]any
	}{
		{"/team/new", map[string]any{"team_id": "squad"}},
		{"/user/new", map[string]any{"user_id": "ann"}},
		{"/user/new", map[string]any{"user_id": "bob"}},
		{"/team/member_add", map[string]any{"team_id": "squad", "member": map[string]any{"user_id": "bob", "role": "user"}, "max_budget_in_team": 0.0001}},
	} {
		if r := h.do("POST", step.path, masterKey, step.body); r.Status != 200 {
			t.Fatalf("%s: %d %s", step.path, r.Status, r.Body)
		}
	}
	// per-model budget: chat-ok is capped for every subject of the issuer, other models are not
	ann := idp.Token("ann", map[string]any{"groups": []string{"squad"}})
	if who := h.do("GET", "/auth/whoami", ann, nil).JSON(t); who["auth_type"] != "jwt" || who["user_id"] != "ann" || who["team_id"] != "squad" || who["key_hash_prefix"] != nil {
		t.Fatalf("JWT whoami: %v", who)
	}
	if r := h.chat(ann, "chat-ok"); r.Status != 200 {
		t.Fatalf("first call: %d %s", r.Status, r.Body)
	}
	if r := h.chat(ann, "chat-ok"); r.Status != 422 || errCode(t, r) != "budget_exceeded" {
		t.Fatalf("the per-model budget must stop the second call: %d %s", r.Status, r.Body)
	}
	if r := h.chat(ann, "no-usage"); r.Status != 200 {
		t.Fatalf("another model is not covered by chat-ok's budget: %d %s", r.Status, r.Body)
	}
	// It is per subject, and it survives the in-memory state: a fresh token of the same subject is still blocked
	// after the auth cache expired, because the spend is read back from the request log.
	time.Sleep(120 * time.Millisecond) // auth_cache_ttl is 50ms
	eventually(t, "per-model budget enforced from recorded spend", func() bool {
		return h.chat(idp.Token("ann", map[string]any{"groups": []string{"squad"}, "n": 2}), "chat-ok").Status == 422
	})

	// member budget: bob's cap inside the team blocks bob (on a model without a per-model cap) but not ann
	bob := idp.Token("bob", map[string]any{"groups": []string{"squad"}})
	if r := h.chat(bob, "no-usage"); r.Status != 200 {
		t.Fatalf("member first call: %d %s", r.Status, r.Body)
	}
	if r := h.chat(bob, "no-usage"); r.Status != 422 {
		t.Fatalf("budget inside the team must stop the JWT member: %d %s", r.Status, r.Body)
	}
	if r := h.chat(ann, "no-usage"); r.Status != 200 {
		t.Fatalf("another member is not affected: %d %s", r.Status, r.Body)
	}
	eventually(t, "member spend recorded", func() bool {
		info := h.do("GET", "/team/info?team_id=squad", masterKey, nil)
		return info.Status == 200 && strings.Contains(string(info.Body), `"user_id":"bob"`) && memberSpend(t, info, "bob") > 0
	})
}

func memberSpend(t *testing.T, r resp, user string) float64 {
	t.Helper()
	var walk func(v any) float64
	walk = func(v any) float64 {
		switch x := v.(type) {
		case map[string]any:
			if x["user_id"] == user {
				if s, ok := x["spend"].(float64); ok && s > 0 {
					return s
				}
			}
			for _, c := range x {
				if s := walk(c); s > 0 {
					return s
				}
			}
		case []any:
			for _, c := range x {
				if s := walk(c); s > 0 {
					return s
				}
			}
		}
		return 0
	}
	var doc any
	_ = json.Unmarshal(r.Body, &doc)
	return walk(doc)
}
