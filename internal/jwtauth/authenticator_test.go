package jwtauth

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"stllm/internal/auth"
	"stllm/internal/core"
	"stllm/internal/jwtauth/jwttest"
)

const mappingYAML = `      user_id_prefix: "kc:"
      claims:
        teams: groups
        role: realm_access.roles
        models: llm.models
        end_user: customer
      teams:
        map: { "grp-platform": team-platform }
        claim_prefix: "/llm/"
        id_prefix: "t-"
      roles:
        admin: [stllm-admin]
        viewer: [stllm-viewer]
        admin_scopes: [stllm.admin]
        viewer_scopes: [stllm.read]
      defaults:
        models: [chat-ok, "wild/*"]
        rpm: 120
        cn_only: true
`

func TestClaimMapping(t *testing.T) {
	idp := newIdP(t)
	e := newEnv(t, idp, issuerYAML(idp, mappingYAML))
	e.store.putTeam(core.TeamRecord{ID: "team-platform", Alias: "Platform", Models: []string{"chat-ok"}, RPM: 50})
	e.store.putTeam(core.TeamRecord{ID: "t-search", Alias: "Search"})

	id, err := e.login(idp.Token("u-1", map[string]any{
		"email":        "alice@example.com",
		"groups":       []string{"everyone", "/llm/search", "grp-platform", "/hr/payroll", "grp-platform"},
		"realm_access": map[string]any{"roles": []string{"offline_access", "stllm-viewer"}},
		"llm":          map[string]any{"models": []string{"chat-ok", "wild/a", "overseas"}},
		"customer":     "acme-corp",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if id.IsMaster {
		t.Fatal("a JWT identity must never be master")
	}
	if id.UserID != "kc:u-1" || !strings.HasPrefix(id.KeyHash, "jwt:") || !strings.HasSuffix(id.KeyHash, ":kc:u-1") || id.KeyAlias != "sso:kc:u-1" {
		t.Fatalf("identity: user=%q key=%q alias=%q", id.UserID, id.KeyHash, id.KeyAlias)
	}
	if id.Role != core.RoleViewer {
		t.Fatalf("role: %q", id.Role)
	}
	// First usable candidate in claim order: /llm/search → t-search.
	if id.TeamID != "t-search" {
		t.Fatalf("team: %q", id.TeamID)
	}
	if got := strings.Join(id.KeyModels, ","); got != "chat-ok,wild/a" {
		t.Fatalf("models must be the claim narrowed by the issuer ceiling, got %q", got)
	}
	if id.RPM != 120 || !id.CNOnly || id.ExternalEndUser() != "acme-corp" || !id.IsExternal() {
		t.Fatalf("defaults/end user not applied: rpm=%d cn=%v eu=%q", id.RPM, id.CNOnly, id.ExternalEndUser())
	}
	if id.Metadata["jwt_sub"] != "u-1" || id.Metadata["email"] != "alice@example.com" {
		t.Fatalf("metadata: %v", id.Metadata)
	}

	// Team header pins the binding, by id or by alias; a team that is not the token's is refused.
	for _, hint := range []string{"team-platform", "Platform"} {
		id, err := e.login(idp.Token("u-1", map[string]any{"groups": []string{"/llm/search", "grp-platform"}}), hint)
		if err != nil || id.TeamID != "team-platform" || id.TeamRPM != 50 || len(id.TeamModels) != 1 {
			t.Fatalf("hint %q: %v %+v", hint, err, id)
		}
	}
	e.store.putTeam(core.TeamRecord{ID: "t-finance", Alias: "Finance"})
	_, errOther := e.login(idp.Token("u-1", map[string]any{"groups": []string{"/llm/search"}}), "t-finance")
	_, errAlias := e.login(idp.Token("u-1", map[string]any{"groups": []string{"/llm/search"}}), "Finance")
	_, errBogus := e.login(idp.Token("u-1", map[string]any{"groups": []string{"/llm/search"}}), "no-such-team")
	for _, err := range []error{errOther, errAlias, errBogus} {
		if status(err) != http.StatusForbidden {
			t.Fatalf("a team the token does not prove must be refused with 403, got %v", err)
		}
	}
	// Existing-but-foreign and unknown teams are indistinguishable to the caller.
	if a, b := strings.Replace(errOther.Error(), "t-finance", "X", 1), strings.Replace(errBogus.Error(), "no-such-team", "X", 1); a != b {
		t.Fatalf("denials differ: %q vs %q", a, b)
	}
}

func TestRoleMappingNeverYieldsMaster(t *testing.T) {
	idp := newIdP(t)
	e := newEnv(t, idp, issuerYAML(idp, `      claims: { role: roles }
      roles:
        admin: [gw-admin]
        viewer: [gw-viewer]
        admin_scopes: [stllm.admin]
        viewer_scopes: [stllm.read]
`))
	for name, tc := range map[string]struct {
		claims map[string]any
		want   string
	}{
		"no role claim":              {nil, core.RoleUser},
		"admin value":                {map[string]any{"roles": []string{"x", "gw-admin"}}, core.RoleAdmin},
		"admin as scalar":            {map[string]any{"roles": "gw-admin"}, core.RoleAdmin},
		"viewer value":               {map[string]any{"roles": []string{"gw-viewer"}}, core.RoleViewer},
		"admin beats viewer":         {map[string]any{"roles": []string{"gw-viewer", "gw-admin"}}, core.RoleAdmin},
		"admin scope":                {map[string]any{"scope": "openid stllm.admin"}, core.RoleAdmin},
		"viewer scope via scp":       {map[string]any{"scp": []string{"stllm.read"}}, core.RoleViewer},
		"literal master":             {map[string]any{"roles": []string{"master"}}, core.RoleUser},
		"literal admin (unmapped)":   {map[string]any{"roles": []string{"admin"}, "role": "admin", "is_master": true, "IsMaster": true}, core.RoleUser},
		"proxy_admin (unmapped)":     {map[string]any{"roles": []string{"proxy_admin"}, "user_role": "proxy_admin"}, core.RoleUser},
		"case differs":               {map[string]any{"roles": []string{"GW-ADMIN"}}, core.RoleUser},
		"substring":                  {map[string]any{"roles": []string{"gw-admin-readonly"}}, core.RoleUser},
		"scope substring":            {map[string]any{"scope": "stllm.administrator"}, core.RoleUser},
		"role claim is an object":    {map[string]any{"roles": map[string]any{"gw-admin": true}}, core.RoleUser},
		"role claim nested in array": {map[string]any{"roles": []any{[]string{"gw-admin"}}}, core.RoleUser},
	} {
		id, err := e.login(idp.Token("u-"+strings.ReplaceAll(name, " ", "-"), tc.claims))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if id.Role != tc.want || id.IsMaster {
			t.Errorf("%s: role=%q master=%v, want %q", name, id.Role, id.IsMaster, tc.want)
		}
	}
	// Even a principal handed to the auth layer with a bogus role comes out as a plain user.
	id, err := e.auth.IdentityFor(bg, auth.ExternalPrincipal{KeyHash: "jwt:x:y", Role: "master"})
	if err != nil || id.Role != core.RoleUser || id.IsMaster {
		t.Fatalf("IdentityFor with role=master: %+v %v", id, err)
	}
}

func TestUnknownTeamPolicies(t *testing.T) {
	idp := newIdP(t)
	tok := func(groups ...string) string { return idp.Token("u-1", map[string]any{"groups": groups}) }

	reject := newEnv(t, idp, issuerYAML(idp, "      claims: { teams: groups }\n"))
	reject.store.putTeam(core.TeamRecord{ID: "real"})
	_, err := reject.login(tok("ghost"))
	if status(err) != 403 || !strings.Contains(err.Error(), "ghost") {
		t.Fatalf("reject: a token naming a nonexistent team must be refused with a 403 naming it, got %v", err)
	}
	if _, err := reject.login(tok("real", "ghost")); status(err) != 403 {
		t.Fatalf("reject: one unknown team among known ones must still be refused, got %v", err)
	}
	if id, err := reject.login(tok("real")); err != nil || id.TeamID != "real" {
		t.Fatalf("reject: existing team: %v", err)
	}
	// teams.require defaults to true once a team claim is mapped: no team, no access.
	for name, claims := range map[string]map[string]any{"no claim": nil, "empty": {"groups": []string{}}, "null": {"groups": nil}} {
		if _, err := reject.login(idp.Token("u-1", claims)); status(err) != 403 {
			t.Fatalf("require (%s): want 403, got %v", name, err)
		}
	}
	// A team claim of the wrong shape is refused rather than ignored.
	if _, err := reject.login(idp.Token("u-1", map[string]any{"groups": map[string]any{"real": true}})); status(err) != 403 {
		t.Fatalf("object-valued team claim: %v", err)
	}
	// Group names that cannot be team ids (Keycloak paths) are named in the refusal.
	if _, err := reject.login(tok("/engineering")); status(err) != 403 || !strings.Contains(err.Error(), "/engineering") {
		t.Fatalf("unrepresentable team id: %v", err)
	}

	ignore := newEnv(t, idp, issuerYAML(idp, "      claims: { teams: groups }\n      teams: { unknown: ignore }\n"))
	ignore.store.putTeam(core.TeamRecord{ID: "real"})
	if id, err := ignore.login(tok("ghost", "/weird path", "real")); err != nil || id.TeamID != "real" {
		t.Fatalf("ignore: %v %+v", err, id)
	}
	if _, err := ignore.login(tok("ghost")); status(err) != 403 {
		t.Fatalf("ignore + require: a token left with no team is refused, got %v", err)
	}

	optional := newEnv(t, idp, issuerYAML(idp, "      claims: { teams: groups }\n      teams: { unknown: ignore, require: false }\n"))
	if id, err := optional.login(tok("ghost")); err != nil || id.TeamID != "" {
		t.Fatalf("require=false: %v", err)
	}
	if _, err := optional.login(idp.Token("u-1", nil), "real"); status(err) != 403 {
		t.Fatalf("a token without teams must not select one by header, got %v", err)
	}
}

func TestAutoCreateIsOptInAndAudited(t *testing.T) {
	idp := newIdP(t)
	off := newEnv(t, idp, issuerYAML(idp, ""))
	if _, err := off.login(idp.Token("new-user", nil)); err != nil {
		t.Fatal(err)
	}
	if len(off.store.users) != 0 || len(off.store.audits) != 0 {
		t.Fatal("nothing may be provisioned unless auto-create is enabled")
	}

	on := newEnv(t, idp, issuerYAML(idp, `      claims: { teams: groups }
      teams:
        unknown: auto_create
        auto_create: { models: [chat-ok], max_budget: 100, budget_duration: 1mo, rpm: 10, cn_only: true }
      users: { auto_create: true, max_budget: 5, budget_duration: 1d }
`))
	tok := idp.Token("new-user", map[string]any{"groups": []string{"data-science", "/not/an id"}, "email": "new@example.com"})
	for i := 0; i < 3; i++ {
		id, err := on.login(tok)
		if err != nil {
			t.Fatal(err)
		}
		if id.TeamID != "data-science" || !id.CNOnly || len(id.TeamModels) != 1 {
			t.Fatalf("auto-created team not bound with its defaults: %+v", id)
		}
	}
	u, team := on.store.users["new-user"], on.store.teams["data-science"]
	if u == nil || team == nil {
		t.Fatalf("records not created: user=%v team=%v", u, team)
	}
	if u.Email != "new@example.com" || u.MaxBudget == nil || *u.MaxBudget != 5 || u.BudgetDuration != "1d" || u.BudgetResetAt == nil ||
		u.Metadata["source"] != "jwt_auto_create" {
		t.Fatalf("user defaults: %+v", u)
	}
	if team.MaxBudget == nil || *team.MaxBudget != 100 || team.RPM != 10 || team.BudgetResetAt == nil {
		t.Fatalf("team defaults: %+v", team)
	}
	if len(on.store.teams) != 1 {
		t.Fatalf("a group that is not a valid team id must not be created: %v", on.store.teams)
	}
	if on.store.auditCount("user.new") != 1 || on.store.auditCount("team.new") != 1 {
		t.Fatalf("each creation must be audit-logged exactly once: %+v", on.store.audits)
	}
	if a := on.store.audits[0]; a.Actor != "jwt:test" || a.Detail["source"] != "jwt_auto_create" {
		t.Fatalf("audit entry: %+v", a)
	}
	// The auto-created user's budget is live immediately.
	id, _ := on.login(tok)
	on.auth.AddSpend(id, 6)
	id, _ = on.login(tok)
	if err := on.auth.CheckBudget(bg, id); err == nil {
		t.Fatal("auto-created user budget must be enforced")
	}

	required := newEnv(t, idp, issuerYAML(idp, "      users: { require: true }\n"))
	if _, err := required.login(idp.Token("stranger", nil)); status(err) != 403 {
		t.Fatalf("users.require: unknown subject must be refused, got %v", err)
	}
	required.store.putUser(core.UserRecord{ID: "stranger"})
	if _, err := required.login(idp.Token("stranger", nil)); err != nil {
		t.Fatal(err)
	}
}

func TestBlockedUsersAndTeams(t *testing.T) {
	idp := newIdP(t)
	e := newEnv(t, idp, issuerYAML(idp, "      claims: { teams: groups }\n"))
	e.store.putTeam(core.TeamRecord{ID: "a"})
	e.store.putTeam(core.TeamRecord{ID: "b"})
	e.store.putUser(core.UserRecord{ID: "bob"})
	tok := idp.Token("bob", map[string]any{"groups": []string{"a", "b"}})
	if id, err := e.login(tok); err != nil || id.TeamID != "a" {
		t.Fatal(err)
	}
	// Blocking takes effect on the very next request although the token is cached as verified.
	e.store.putUser(core.UserRecord{ID: "bob", Blocked: true})
	if _, err := e.login(tok); status(err) != 403 {
		t.Fatalf("blocked user: %v", err)
	}
	e.store.putUser(core.UserRecord{ID: "bob"})
	e.store.putTeam(core.TeamRecord{ID: "a", Blocked: true})
	if id, err := e.login(tok); err != nil || id.TeamID != "b" {
		t.Fatalf("a blocked team is skipped when another is usable: %v", err)
	}
	if _, err := e.login(tok, "a"); status(err) != 403 {
		t.Fatalf("a blocked team cannot be selected: %v", err)
	}
	e.store.putTeam(core.TeamRecord{ID: "b", Blocked: true})
	if _, err := e.login(tok); status(err) != 403 {
		t.Fatalf("all teams blocked: %v", err)
	}
	// Deleting a team invalidates tokens that name it (unknown: reject).
	e.store.putTeam(core.TeamRecord{ID: "b"})
	e.store.mu.Lock()
	delete(e.store.teams, "a")
	e.store.mu.Unlock()
	if _, err := e.login(tok); status(err) != 403 {
		t.Fatalf("deleted team: %v", err)
	}
	// Database down: fail closed with 503 (the auth cache TTL is 1ns in this test, so nothing is cached).
	e.store.mu.Lock()
	e.store.down = true
	e.store.mu.Unlock()
	if _, err := e.login(idp.Token("bob", map[string]any{"groups": []string{"b"}})); status(err) != 503 {
		t.Fatalf("store down: want 503, got %v", err)
	}
}

func TestUserRecordRoleAndBudgets(t *testing.T) {
	idp := newIdP(t)
	e := newEnv(t, idp, issuerYAML(idp, "      claims: { teams: groups }\n      teams: { require: false }\n"))
	limit := 1.0
	admin := core.UserRecord{ID: "root", MaxBudget: &limit}
	auth.SetUserRole(&admin, auth.UserRoleProxyAdmin)
	e.store.putUser(admin)
	teamCap := 2.0
	e.store.putTeam(core.TeamRecord{ID: "eng", MaxBudget: &teamCap})

	id, err := e.login(idp.Token("root", nil))
	if err != nil || id.Role != core.RoleAdmin || id.IsMaster {
		t.Fatalf("user record role must apply to the JWT identity: %+v %v", id, err)
	}
	// Unlike the master key, a JWT admin is still subject to its personal budget.
	if err := e.auth.CheckBudget(bg, id); err != nil {
		t.Fatal(err)
	}
	e.auth.AddSpend(id, 1.5)
	id, _ = e.login(idp.Token("root", nil))
	if err := e.auth.CheckBudget(bg, id); err == nil || !strings.Contains(err.Error(), "用户") {
		t.Fatalf("personal budget must stop a proxy_admin JWT, got %v", err)
	}

	// Team budget: shared by every member's tokens.
	a, _ := e.login(idp.Token("ann", map[string]any{"groups": []string{"eng"}}))
	b, _ := e.login(idp.Token("ben", map[string]any{"groups": []string{"eng"}}))
	e.auth.AddSpend(a, 2.5)
	if err := e.auth.CheckBudget(bg, b); err == nil || !strings.Contains(err.Error(), "团队") {
		t.Fatalf("team budget must be shared across JWT subjects, got %v", err)
	}
}

func TestSelectTeamForModel(t *testing.T) {
	idp := newIdP(t)
	e := newEnv(t, idp, issuerYAML(idp, "      claims: { teams: groups }\n"))
	e.store.putTeam(core.TeamRecord{ID: "aaa-locked", Models: []string{"embed"}})
	e.store.putTeam(core.TeamRecord{ID: "zzz-open", Models: []string{"chat-ok"}, CNOnly: true})
	tok := idp.Token("u", map[string]any{"groups": []string{"aaa-locked", "zzz-open"}})

	id, _ := e.login(tok)
	if id.TeamID != "aaa-locked" {
		t.Fatal(id.TeamID)
	}
	if !e.auth.SelectTeamForModel(id, "chat-ok", "chat-ok") || id.TeamID != "zzz-open" || !id.CNOnly {
		t.Fatalf("must rebind to the team that serves the model (with its residency rule): %+v", id)
	}
	if err := e.auth.CheckModel(id, "chat-ok", "chat-ok"); err != nil {
		t.Fatal(err)
	}
	// No team serves it: binding unchanged, CheckModel denies.
	id, _ = e.login(tok)
	if e.auth.SelectTeamForModel(id, "claude", "claude") || id.TeamID != "aaa-locked" {
		t.Fatal("no rebind expected")
	}
	if err := e.auth.CheckModel(id, "claude", "claude"); err == nil {
		t.Fatal("model served by none of the caller's teams must be denied")
	}
	// A pinned team is never swapped out, even if another of the caller's teams has the model.
	id, _ = e.login(tok, "aaa-locked")
	if e.auth.SelectTeamForModel(id, "chat-ok", "chat-ok") {
		t.Fatal("a pinned team must not be rebound")
	}
	if err := e.auth.CheckModel(id, "chat-ok", "chat-ok"); err == nil {
		t.Fatal("pinned team without model access must be denied")
	}
	// Virtual-key identities are untouched.
	if e.auth.SelectTeamForModel(&auth.Identity{}, "chat-ok", "chat-ok") || e.auth.SelectTeamForModel(nil, "a", "a") {
		t.Fatal("no-op expected for non-external identities")
	}
}

func TestModelClaimCanOnlyNarrow(t *testing.T) {
	for name, tc := range map[string]struct {
		ceiling, claimed []string
		allowed, denied  []string
	}{
		"no ceiling":           {nil, []string{"a"}, []string{"a"}, []string{"b"}},
		"claim inside ceiling": {[]string{"a", "b"}, []string{"a"}, []string{"a"}, []string{"b"}},
		"claim asks for more":  {[]string{"a"}, []string{"a", "secret"}, []string{"a"}, []string{"secret"}},
		"claim asks for all":   {[]string{"a", "p/*"}, []string{"*"}, []string{"a", "p/x"}, []string{"b"}},
		"wildcards both ways":  {[]string{"p/*"}, []string{"p/x", "q/*"}, []string{"p/x"}, []string{"p/y", "q/x"}},
		"disjoint":             {[]string{"a"}, []string{"b"}, nil, []string{"a", "b", ""}},
		"empty claim":          {[]string{"a"}, nil, nil, []string{"a"}},
		"empty claim, no cap":  {nil, nil, nil, []string{"a"}},
	} {
		got := intersectModels(tc.ceiling, tc.claimed)
		if len(got) == 0 {
			t.Fatalf("%s: an empty allow-list would mean unrestricted", name)
		}
		for _, m := range tc.allowed {
			if !auth.ModelAllowed(got, m) {
				t.Errorf("%s: %q must be allowed by %q", name, m, got)
			}
		}
		for _, m := range tc.denied {
			if auth.ModelAllowed(got, m) {
				t.Errorf("%s: %q must be denied by %q", name, m, got)
			}
		}
	}
}

func TestSubjectNormalisation(t *testing.T) {
	idp := newIdP(t)
	e := newEnv(t, idp, issuerYAML(idp, ""))
	seen := map[string]string{}
	for _, sub := range []string{"plain", "auth0|12345", "a b", "a_b", "a/b", "用户", strings.Repeat("x", 200), "UPPER", "upper"} {
		id, err := e.login(idp.Token(sub, nil))
		if err != nil {
			t.Fatalf("%q: %v", sub, err)
		}
		if !idRe.MatchString(id.UserID) {
			t.Errorf("%q → %q is not a valid gateway id", sub, id.UserID)
		}
		if prev, dup := seen[id.UserID]; dup {
			t.Errorf("subjects %q and %q collide on %q", prev, sub, id.UserID)
		}
		seen[id.UserID] = sub
	}
	if id, _ := e.login(idp.Token("plain", nil)); id.UserID != "plain" {
		t.Fatalf("a subject that is already a valid id must be kept verbatim, got %q", id.UserID)
	}
	for name, claims := range map[string]map[string]any{
		"missing sub": {"sub": nil}, "empty sub": {"sub": ""}, "sub is a list": {"sub": []string{"a"}},
		"sub is an object": {"sub": map[string]any{"id": "a"}}, "control characters": {"sub": "a\nb"}, "overlong": {"sub": strings.Repeat("s", 300)},
	} {
		if _, err := e.login(idp.Token("x", claims)); status(err) != 401 {
			t.Errorf("%s: want 401, got %v", name, err)
		}
	}
}

func TestTokenCache(t *testing.T) {
	idp := newIdP(t)
	e := newEnv(t, idp, "jwt_auth:\n  token_cache_size: 8\n  token_cache_ttl: 2m\n"+strings.TrimPrefix(issuerYAML(idp, ""), "jwt_auth:\n"))
	tok := idp.Token("alice", map[string]any{"exp": time.Now().Add(5 * time.Minute).Unix()})
	if _, err := e.login(tok); err != nil {
		t.Fatal(err)
	}
	// With the IdP gone AND the key cache wiped, a cached verification still authenticates: proof that the
	// second request did not touch the keys.
	is := e.a.v.issuers[0]
	is.keys.mu.Lock()
	is.keys.keys, is.keys.list = map[string]*pubKey{}, nil
	is.keys.mu.Unlock()
	idp.SetDown(true)
	if _, err := e.login(tok); err != nil {
		t.Fatalf("cached token: %v", err)
	}
	// ...but only until token_cache_ttl; afterwards the signature must be checked again (503: no keys).
	e.ck.Advance(2*time.Minute + time.Second)
	if _, err := e.login(tok); status(err) != 503 {
		t.Fatalf("after token_cache_ttl the token must be re-verified, got %v", err)
	}
	idp.SetDown(false)
	e.ck.Advance(failBackoff + time.Second)
	if _, err := e.login(tok); err != nil {
		t.Fatal(err)
	}
	// Never past the token's own expiry, whatever the cache says.
	e.ck.Advance(4 * time.Minute) // 6m07s in total: past exp (5m) plus the 60s leeway
	_, err := e.login(tok)
	if status(err) != 401 {
		t.Fatalf("expired token served from cache: %v", err)
	}
	if ce := core.AsError(err); ce.Code != core.CodeTokenExpired {
		t.Fatalf("expired token must carry the token_expired code, got %q", ce.Code)
	}
	// A near-miss of a cached token (one signature bit changed) does not hit the cache.
	e.ck.off.Store(0)
	good := idp.Token("alice", nil)
	if _, err := e.login(good); err != nil {
		t.Fatal(err)
	}
	i := strings.LastIndexByte(good, '.')
	sig := mustB64(t, good[i+1:])
	sig[0] ^= 1
	if _, err := e.login(good[:i+1] + jwttest.B64(sig)); status(err) != 401 {
		t.Fatalf("tampered twin of a cached token: %v", err)
	}
	// Bounded size.
	for i := 0; i < 100; i++ {
		if _, err := e.login(idp.Token("user-"+strings.Repeat("x", i%7)+string(rune('a'+i%26)), map[string]any{"n": i})); err != nil {
			t.Fatal(err)
		}
	}
	if n := e.a.cache.len(); n > 8 {
		t.Fatalf("token cache grew to %d entries, cap is 8", n)
	}
	// Invalid tokens are never cached.
	before := e.a.cache.len()
	_, _ = e.login(idp.Token("alice", map[string]any{"aud": "other"}))
	if e.a.cache.len() != before {
		t.Fatal("a rejected token was cached")
	}
}

func TestNonJWTTokensAreNotHandled(t *testing.T) {
	idp := newIdP(t)
	e := newEnv(t, idp, issuerYAML(idp, ""))
	for _, tok := range []string{"sk-abcdef0123456789", "sk-master-test-key-0123456789", "", "Bearer", "abc.def.ghi", "eyJ", "eyJhbGciOiJub25lIn0"} {
		if _, handled, _ := e.a.Authenticate(bg, tok, ""); handled {
			t.Errorf("%q must be left to the virtual-key path", tok)
		}
	}
	// Anything that looks like a compact JOSE object is ours and is refused, never passed on as a key.
	for _, tok := range []string{"eyJhbGciOiJub25lIn0.e30.", "eyJ.x", "eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..aXY.Y3Q.dGFn"} {
		_, handled, err := e.a.Authenticate(bg, tok, "")
		if !handled || status(err) != 401 {
			t.Errorf("%q: handled=%v err=%v", tok, handled, err)
		}
	}
}

func TestMultipleIssuers(t *testing.T) {
	a, b := newIdP(t), newIdP(t)
	block := "jwt_auth:\n  issuers:\n" +
		"    - { name: corp, issuer: " + a.Issuer + ", audience: [stllm], allow_insecure_http: true, user_id_prefix: \"corp:\" }\n" +
		"    - { name: partner, issuer: " + b.Issuer + ", audience: [partner-api], allow_insecure_http: true, user_id_prefix: \"partner:\", algorithms: [ES256] }\n"
	e := newEnv(t, a, block)
	ida, err := e.login(a.Token("same-sub", nil))
	if err != nil {
		t.Fatal(err)
	}
	idb, err := e.login(b.SignWith("ES256", b.Claims("same-sub", map[string]any{"aud": "partner-api"})))
	if err != nil {
		t.Fatal(err)
	}
	if ida.UserID == idb.UserID || ida.KeyHash == idb.KeyHash {
		t.Fatalf("the same sub at two issuers must be two identities: %q/%q", ida.UserID, idb.UserID)
	}
	// Cross-issuer forgeries: B's key signing a token that claims issuer A (and vice versa), and each
	// issuer's audience/algorithm policy applied to its own tokens only.
	for name, tok := range map[string]string{
		"B's key, claims issuer A":     jwttest.Sign(map[string]any{"alg": "RS256", "kid": b.RSAKid()}, a.Claims("root", nil), b.RSA),
		"B's key under A's kid":        jwttest.Sign(map[string]any{"alg": "RS256", "kid": a.RSAKid()}, a.Claims("root", nil), b.RSA),
		"A's token with B's audience":  a.Token("x", map[string]any{"aud": "partner-api"}),
		"B's token with A's audience":  b.SignWith("ES256", b.Claims("x", nil)),
		"B's token with A's algorithm": b.SignWith("RS256", b.Claims("x", map[string]any{"aud": "partner-api"})),
		"A's key, claims issuer B":     jwttest.Sign(map[string]any{"alg": "ES256", "kid": "ec256-1"}, b.Claims("x", map[string]any{"aud": "partner-api"}), a.EC256),
	} {
		if _, err := e.login(tok); status(err) != 401 {
			t.Errorf("%s: want 401, got %v", name, err)
		}
	}
	// Identical prefixes across issuers are a configuration error.
	if _, err := tryLoadJWT("jwt_auth:\n  issuers:\n    - { issuer: \"https://a.example\", audience: [x] }\n    - { issuer: \"https://b.example\", audience: [x] }\n"); err == nil {
		t.Fatal("two issuers sharing a user_id_prefix must be rejected by config validation")
	}
}
