package auth

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"stllm/internal/core"
	"stllm/internal/secure"
	"stllm/internal/store"
)

// realEnv runs the auth service on a real (in-memory SQLite) store with a controllable clock.
type realEnv struct {
	t      *testing.T
	svc    *Service
	st     core.Store
	bs     core.BudgetStore
	suite  secure.Suite
	alerts *alerts
	mu     sync.Mutex
	now    time.Time
	seq    int
}

func newRealEnv(t *testing.T) *realEnv {
	t.Helper()
	st, err := store.Open(context.Background(), "sqlite://:memory:")
	if err != nil {
		t.Fatal(err)
	}
	suite, err := secure.New("", "test-secret-key-0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	e := &realEnv{t: t, st: st, bs: st.(core.BudgetStore), suite: suite, alerts: &alerts{},
		now: time.Date(2026, 3, 10, 9, 30, 0, 0, time.UTC)}
	loc, _ := time.LoadLocation("Asia/Shanghai")
	e.svc = New(st, suite, Options{MasterKey: "sk-master-key-0123456789", CacheTTL: time.Second, Location: loc,
		Alerter: e.alerts, BudgetThresholds: []float64{1}, Now: e.clock})
	t.Cleanup(func() { e.svc.Close(); st.Close() })
	return e
}

func (e *realEnv) clock() time.Time { e.mu.Lock(); defer e.mu.Unlock(); return e.now }
func (e *realEnv) advance(d time.Duration) {
	e.mu.Lock()
	e.now = e.now.Add(d)
	e.mu.Unlock()
}

func (e *realEnv) key(token string, k core.KeyRecord) {
	e.t.Helper()
	k.Hash = e.suite.HashKey(token)
	if err := e.st.CreateKey(context.Background(), &k); err != nil {
		e.t.Fatal(err)
	}
}

func (e *realEnv) windows(kind, scope string, ws ...core.BudgetWindow) []core.BudgetWindow {
	e.t.Helper()
	for i := range ws {
		next, err := NextReset(e.clock(), ws[i].Duration, e.svc.opt.Location)
		if err != nil {
			e.t.Fatal(err)
		}
		ws[i].ResetAt = &next
	}
	if err := e.bs.SetBudgetWindows(context.Background(), kind, scope, ws, true); err != nil {
		e.t.Fatal(err)
	}
	return ws
}

// spend charges the identity in memory and durably (as the recorder would), then lets the cache expire.
func (e *realEnv) spend(id *Identity, cost float64) {
	e.t.Helper()
	e.svc.AddSpend(id, cost)
	e.seq++
	rid := "r" + string(rune('a'+e.seq/26)) + string(rune('a'+e.seq%26))
	at := e.clock()
	l := core.SpendLog{RequestID: rid, StartTime: at, EndTime: at, Day: at.Format("2006-01-02"), KeyHash: id.KeyHash, TeamID: id.TeamID, UserID: id.UserID, Cost: cost, Status: "success"}
	d := core.SpendDelta{RequestID: rid, KeyHash: id.KeyHash, TeamID: id.TeamID, UserID: id.UserID, EndUser: id.EndUser, Cost: cost, At: at, Charges: id.Charges(), SkipUserSpend: id.SkipUserSpend()}
	if err := e.st.WriteSpend(context.Background(), []core.SpendLog{l}, []core.SpendDelta{d}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *realEnv) auth(token string) *Identity {
	e.t.Helper()
	id, err := e.svc.Authenticate(context.Background(), token, "10.0.0.1")
	if err != nil {
		e.t.Fatalf("authenticate: %v", err)
	}
	return id
}

func budgetErr(t *testing.T, err error, want ...string) {
	t.Helper()
	ce := core.AsError(err)
	if err == nil || ce.Code != core.CodeBudgetExceeded {
		t.Fatalf("want a budget error, got %v", err)
	}
	for _, w := range want {
		if !strings.Contains(ce.Message, w) {
			t.Fatalf("budget error %q does not mention %q", ce.Message, w)
		}
	}
}

func TestKeyBudgetWindowsEnforceAndResetIndependently(t *testing.T) {
	e := newRealEnv(t)
	ctx := context.Background()
	const tok = "sk-window-key-0123456789"
	limits := []core.BudgetWindow{{Duration: "1h", MaxBudget: 1}, {Duration: "1d", MaxBudget: 1.5}}
	e.key(tok, core.KeyRecord{BudgetLimits: limits})
	e.windows(core.ScopeKey, e.suite.HashKey(tok), limits...)

	id := e.auth(tok)
	if err := e.svc.CheckBudget(ctx, id); err != nil {
		t.Fatalf("fresh key refused: %v", err)
	}
	e.spend(id, 1.0)
	budgetErr(t, e.svc.CheckBudget(ctx, id), "over 1h budget")

	// A second replica (fresh cache) sees the same state from the store.
	e.advance(2 * time.Second)
	budgetErr(t, e.svc.CheckBudget(ctx, e.auth(tok)), "over 1h budget")

	// The hour passes: the short window resets, the day window still holds the spend.
	e.advance(time.Hour)
	id = e.auth(tok)
	if err := e.svc.CheckBudget(ctx, id); err != nil {
		t.Fatalf("short window did not reset: %v", err)
	}
	e.spend(id, 0.6) // day window: 1.6 >= 1.5
	budgetErr(t, e.svc.CheckBudget(ctx, id), "over 1d budget")

	// The reset is persisted with compare-and-set: the store shows the hour window restarted and the day
	// window carrying the full spend.
	deadline := time.Now().Add(2 * time.Second)
	for {
		ws, err := e.bs.ListBudgetWindows(ctx, core.ScopeKey, e.suite.HashKey(tok))
		if err != nil {
			t.Fatal(err)
		}
		var hour, day core.BudgetWindow
		for _, w := range ws {
			if w.Duration == "1h" {
				hour = w
			} else {
				day = w
			}
		}
		if hour.Spend > 0.59 && hour.Spend < 0.61 && day.Spend > 1.59 && day.Spend < 1.61 && hour.ResetAt.After(e.clock()) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("stored windows: hour %+v day %+v", hour, day)
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Next local day (Asia/Shanghai midnight = 16:00 UTC): everything is available again.
	e.advance(8 * time.Hour)
	if err := e.svc.CheckBudget(ctx, e.auth(tok)); err != nil {
		t.Fatalf("day window did not reset at local midnight: %v", err)
	}
}

func TestBudgetWindowsOnTeamUserMemberAndCustomer(t *testing.T) {
	e := newRealEnv(t)
	ctx := context.Background()
	w := []core.BudgetWindow{{Duration: "1d", MaxBudget: 1}}
	ids := e.st.(core.IdentityStore)
	cases := []struct {
		name  string
		setup func(tok string)
		scope func() (string, string)
	}{
		{"team", func(tok string) {
			must(t, e.st.CreateTeam(ctx, &core.TeamRecord{ID: "tw", BudgetLimits: w}))
			e.key(tok, core.KeyRecord{TeamID: "tw"})
		}, func() (string, string) { return core.ScopeTeam, "tw" }},
		{"user", func(tok string) {
			must(t, e.st.CreateUser(ctx, &core.UserRecord{ID: "uw", BudgetLimits: w}))
			e.key(tok, core.KeyRecord{UserID: "uw"})
		}, func() (string, string) { return core.ScopeUser, "uw" }},
		{"member", func(tok string) {
			must(t, e.st.CreateTeam(ctx, &core.TeamRecord{ID: "tm"}))
			must(t, e.st.CreateUser(ctx, &core.UserRecord{ID: "um"}))
			must(t, ids.UpsertTeamMember(ctx, &core.TeamMember{TeamID: "tm", UserID: "um", Role: core.TeamRoleUser, BudgetLimits: w}))
			e.key(tok, core.KeyRecord{TeamID: "tm", UserID: "um"})
		}, func() (string, string) { return core.ScopeMember, core.MemberScopeID("tm", "um") }},
	}
	for i, c := range cases {
		tok := "sk-entity-window-key-00" + string(rune('a'+i))
		c.setup(tok)
		kind, scope := c.scope()
		e.windows(kind, scope, w...)
		id := e.auth(tok)
		if err := e.svc.CheckBudget(ctx, id); err != nil {
			t.Fatalf("%s: fresh: %v", c.name, err)
		}
		e.spend(id, 1.2)
		budgetErr(t, e.svc.CheckBudget(ctx, id), "over 1d budget")
		e.advance(2 * time.Second)
		budgetErr(t, e.svc.CheckBudget(ctx, e.auth(tok)), "over 1d budget") // from the store
	}

	// Customer windows join through AttachEndUser.
	must(t, ids.CreateEndUser(ctx, &core.EndUserRecord{ID: "cust", BudgetLimits: w}))
	e.windows(core.ScopeEndUser, "cust", w...)
	const tok = "sk-customer-window-key-0001"
	e.key(tok, core.KeyRecord{})
	id := e.auth(tok)
	must(t, e.svc.AttachEndUser(ctx, id, "cust"))
	must(t, e.svc.CheckBudget(ctx, id))
	e.spend(id, 1)
	budgetErr(t, e.svc.CheckBudget(ctx, id), "客户", "over 1d budget")
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestSoftBudgetAlertsOncePerWindowAndNeverBlocks(t *testing.T) {
	e := newRealEnv(t)
	ctx := context.Background()
	const tok = "sk-soft-budget-key-012345"
	reset := e.clock().Add(time.Hour)
	e.key(tok, core.KeyRecord{Alias: "soft", SoftBudget: f64(1), MaxBudget: f64(100), BudgetDuration: "1h", BudgetResetAt: &reset})
	soft := func() int {
		e.alerts.mu.Lock()
		defer e.alerts.mu.Unlock()
		n := 0
		keys := map[string]bool{}
		for _, a := range e.alerts.got {
			if strings.HasPrefix(a.DedupeKey, "soft:") && !keys[a.DedupeKey] {
				keys[a.DedupeKey] = true
				n++
			}
		}
		return n
	}
	id := e.auth(tok)
	e.spend(id, 0.6)
	if soft() != 0 {
		t.Fatal("soft budget alert before the threshold")
	}
	e.spend(id, 0.6)
	e.spend(id, 0.6)
	if soft() != 1 {
		t.Fatalf("want exactly one soft-budget alert in the window, got %d", soft())
	}
	if err := e.svc.CheckBudget(ctx, id); err != nil {
		t.Fatalf("soft budget blocked a request: %v", err)
	}
	// Next window: crossing again alerts again (a distinct dedupe key).
	e.advance(time.Hour + time.Second)
	id = e.auth(tok)
	must(t, e.svc.CheckBudget(ctx, id))
	e.spend(id, 1.5)
	if soft() != 2 {
		t.Fatalf("want a second alert in the next window, got %d", soft())
	}
}

func TestLinkedBudgetSuppliesWhatTheKeyLeavesUnset(t *testing.T) {
	e := newRealEnv(t)
	ctx := context.Background()
	ids := e.st.(core.IdentityStore)
	must(t, ids.CreateBudget(ctx, &core.BudgetRecord{ID: "b1", MaxBudget: f64(1), RPM: 7, TPM: 70, MaxParallel: 3}))
	const linked, own, orphan = "sk-linked-budget-key-0001", "sk-linked-budget-key-0002", "sk-linked-budget-key-0003"
	e.key(linked, core.KeyRecord{BudgetID: "b1"})
	e.key(own, core.KeyRecord{BudgetID: "b1", MaxBudget: f64(5), RPM: 99})
	e.key(orphan, core.KeyRecord{BudgetID: "deleted-budget"})

	id := e.auth(linked)
	if id.RPM != 7 || id.TPM != 70 || id.MaxParallel != 3 {
		t.Fatalf("limits from the linked budget: %+v", id.Principal)
	}
	e.spend(id, 1)
	budgetErr(t, e.svc.CheckBudget(ctx, id))

	id = e.auth(own)
	if id.RPM != 99 || id.TPM != 70 {
		t.Fatalf("the key's own rpm must win: %+v", id.Principal)
	}
	e.spend(id, 1)
	if err := e.svc.CheckBudget(ctx, id); err != nil {
		t.Fatalf("the key's own max_budget (5) must win over the linked budget's (1): %v", err)
	}
	if err := e.svc.CheckBudget(ctx, e.auth(orphan)); err != nil {
		t.Fatalf("a key whose linked budget was deleted keeps working on its own settings: %v", err)
	}
}

func putOrg(t *testing.T, e *realEnv, o core.OrgRecord, max *float64) {
	t.Helper()
	doc, _ := json.Marshal(o)
	must(t, e.bs.PutDoc(context.Background(), core.DocOrg, o.ID, doc, false))
	must(t, e.bs.PutPool(context.Background(), &core.PoolBudget{Kind: core.ScopeOrg, ID: o.ID, MaxBudget: max}))
	e.svc.Invalidate(core.ScopeOrg, o.ID)
}

func TestOrganizationCapsItsTeams(t *testing.T) {
	e := newRealEnv(t)
	ctx := context.Background()
	putOrg(t, e, core.OrgRecord{ID: "org1", Models: []string{"m-a", "m-b"}, RPM: 5, TPM: 50}, f64(1))
	must(t, e.st.CreateTeam(ctx, &core.TeamRecord{ID: "ta", OrgID: "org1"}))
	must(t, e.st.CreateTeam(ctx, &core.TeamRecord{ID: "tb", OrgID: "org1", Models: []string{"m-a"}}))
	must(t, e.st.CreateTeam(ctx, &core.TeamRecord{ID: "tc"}))
	const ka, kb, kc = "sk-org-team-a-key-000001", "sk-org-team-b-key-000001", "sk-no-org-team-key-00001"
	e.key(ka, core.KeyRecord{TeamID: "ta"})
	e.key(kb, core.KeyRecord{TeamID: "tb"})
	e.key(kc, core.KeyRecord{TeamID: "tc"})

	a := e.auth(ka)
	if a.OrgID != "org1" || a.OrgRPM != 5 || a.OrgTPM != 50 {
		t.Fatalf("organization not bound: %+v", a)
	}
	if cs := a.Charges(); len(cs) != 1 || cs[0] != (core.Charge{Kind: core.ScopeOrg, ID: "org1"}) {
		t.Fatalf("charges: %+v", cs)
	}
	// The organization's model list caps a team that has none of its own, and a team's narrower list still applies.
	if err := e.svc.CheckModel(a, "m-b", "m-b"); err != nil {
		t.Fatalf("model inside the organization refused: %v", err)
	}
	if err := e.svc.CheckModel(a, "m-z", "m-z"); err == nil || core.AsError(err).Type != "org_model_access_denied" {
		t.Fatalf("model outside the organization: %v", err)
	}
	b := e.auth(kb)
	if err := e.svc.CheckModel(b, "m-b", "m-b"); err == nil || core.AsError(err).Type != "team_model_access_denied" {
		t.Fatalf("team list must still narrow: %v", err)
	}
	// One team drains the organization's budget: the other team is refused too, a team outside is not.
	e.spend(a, 1.1)
	budgetErr(t, e.svc.CheckBudget(ctx, a), "组织")
	e.advance(2 * time.Second)
	budgetErr(t, e.svc.CheckBudget(ctx, e.auth(kb)), "组织")
	if err := e.svc.CheckBudget(ctx, e.auth(kc)); err != nil {
		t.Fatalf("a team outside the organization was blocked: %v", err)
	}
	if p, err := e.bs.GetPool(ctx, core.ScopeOrg, "org1"); err != nil || p.Spend < 1.09 {
		t.Fatalf("organization spend in the store: %+v %v", p, err)
	}

	// Blocking the organization refuses its keys; deleting it fails closed like a deleted team.
	putOrg(t, e, core.OrgRecord{ID: "org1", Blocked: true}, nil)
	if _, err := e.svc.Authenticate(ctx, ka, ""); err == nil || core.AsError(err).Code != core.CodeKeyBlocked {
		t.Fatalf("blocked organization: %v", err)
	}
	must(t, e.bs.DeleteDoc(ctx, core.DocOrg, "org1"))
	e.svc.Invalidate(core.ScopeOrg, "org1")
	if _, err := e.svc.Authenticate(ctx, kb, ""); err == nil || core.AsError(err).Status != 403 {
		t.Fatalf("key of a team whose organization was deleted must fail closed: %v", err)
	}
	if _, err := e.svc.Authenticate(ctx, kc, ""); err != nil {
		t.Fatalf("unrelated team: %v", err)
	}
}

func TestPoolsTagAndAccessGroupBudgets(t *testing.T) {
	e := newRealEnv(t)
	ctx := context.Background()
	e.svc.SetAccessGroups(func(name, group string) bool {
		return (name == "grp-paid" && group == "m-paid") || (name == "grp-free" && group == "m-free")
	})
	must(t, e.bs.PutPool(ctx, &core.PoolBudget{Kind: core.ScopeAccessGroup, ID: "grp-paid", MaxBudget: f64(1)}))
	must(t, e.bs.PutPool(ctx, &core.PoolBudget{Kind: core.ScopeTag, ID: "campaign", MaxBudget: f64(1)}))
	const k1, k2, k3 = "sk-pool-key-00000000001", "sk-pool-key-00000000002", "sk-pool-key-00000000003"
	e.key(k1, core.KeyRecord{Models: []string{"grp-paid", "grp-free"}})
	e.key(k2, core.KeyRecord{Models: []string{"grp-paid"}})
	e.key(k3, core.KeyRecord{}) // unrestricted key: reaches the model without any group

	attach := func(tok, group string, tags ...string) *Identity {
		id := e.auth(tok)
		var refs []core.Charge
		for _, tg := range tags {
			refs = append(refs, core.Charge{Kind: core.ScopeTag, ID: tg})
		}
		for _, g := range e.svc.GrantingGroups(id, group) {
			refs = append(refs, core.Charge{Kind: core.ScopeAccessGroup, ID: g})
		}
		must(t, e.svc.AttachPools(ctx, id, refs))
		return id
	}
	id := attach(k1, "m-paid")
	if cs := id.Charges(); len(cs) != 1 || cs[0].ID != "grp-paid" {
		t.Fatalf("a request is charged to the granted groups that serve the model: %+v", cs)
	}
	must(t, e.svc.CheckBudget(ctx, id))
	e.spend(id, 1.2)
	budgetErr(t, e.svc.CheckBudget(ctx, id), "grp-paid")
	e.advance(2 * time.Second)
	// Another key that spent nothing is refused by the shared pool; the other group and ungrouped access are not.
	budgetErr(t, e.svc.CheckBudget(ctx, attach(k2, "m-paid")), "grp-paid")
	must(t, e.svc.CheckBudget(ctx, attach(k1, "m-free")))
	if id3 := attach(k3, "m-paid"); len(id3.Charges()) != 0 || e.svc.CheckBudget(ctx, id3) != nil {
		t.Fatal("a key that does not reach the model through the group must not draw on its pool")
	}

	// Tags: a declared tag has a shared budget, an undeclared one costs nothing extra and is not cached as a pool.
	id = attach(k3, "m-free", "campaign", "undeclared", "campaign")
	if cs := id.Charges(); len(cs) != 1 || cs[0] != (core.Charge{Kind: core.ScopeTag, ID: "campaign"}) {
		t.Fatalf("tag charges: %+v", cs)
	}
	e.spend(id, 1)
	budgetErr(t, e.svc.CheckBudget(ctx, id), "标签", "campaign")
	must(t, e.svc.CheckBudget(ctx, attach(k3, "m-free", "undeclared")))
	// The master key is charged but never blocked.
	m, _ := e.svc.Authenticate(ctx, "sk-master-key-0123456789", "")
	must(t, e.svc.AttachPools(ctx, m, []core.Charge{{Kind: core.ScopeTag, ID: "campaign"}}))
	if e.svc.CheckBudget(ctx, m) != nil || len(m.Charges()) != 1 {
		t.Fatal("master key: charged to the tag, not blocked by it")
	}
}

func TestAliasesKeyOverridesTeam(t *testing.T) {
	e := newRealEnv(t)
	ctx := context.Background()
	must(t, e.st.CreateTeam(ctx, &core.TeamRecord{ID: "tal", Models: []string{"m-a"}, ModelAliases: map[string]string{"fast": "m-a", "smart": "m-b"}}))
	const tok = "sk-alias-key-000000000001"
	e.key(tok, core.KeyRecord{TeamID: "tal", Aliases: map[string]string{"smart": "m-a", "mine": "m-c"}})
	id := e.auth(tok)
	for alias, want := range map[string]string{"fast": "m-a", "smart": "m-a", "mine": "m-c"} {
		if got, ok := id.ResolveAlias(alias); !ok || got != want {
			t.Fatalf("alias %s -> %q %v, want %q", alias, got, ok, want)
		}
	}
	if _, ok := id.ResolveAlias("m-a"); ok {
		t.Fatal("a plain model name is not an alias")
	}
	// Access is decided on the target: an alias to a model outside the team's list is refused.
	if err := e.svc.CheckModel(id, "m-c", "m-c"); err == nil {
		t.Fatal("alias target outside the allow-list must be refused")
	}
	if err := e.svc.CheckModel(id, "m-a", "m-a"); err != nil {
		t.Fatal(err)
	}
}
