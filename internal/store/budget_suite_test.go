package store

import (
	"context"
	"math"
	"sync"
	"testing"
	"time"

	"stllm/internal/core"
)

func near(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

func windowsOf(t *testing.T, s *Store, kind, id string) map[string]core.BudgetWindow {
	t.Helper()
	ws, err := s.ListBudgetWindows(context.Background(), kind, id)
	must(t, err)
	out := map[string]core.BudgetWindow{}
	for _, w := range ws {
		out[w.Duration] = w
	}
	return out
}

// runBudgetSuite covers multi-window budgets, pool budgets, documents and the "extra" entity settings.
func runBudgetSuite(t *testing.T, s *Store) {
	ctx := context.Background()
	run := func(name string, fn func(t *testing.T)) {
		t.Run(name, func(t *testing.T) {
			wipe(t, s)
			fn(t)
		})
	}

	run("Extra/RoundTripOnEveryEntity", func(t *testing.T) {
		k := fullKey("hx")
		k.SoftBudget, k.BudgetID = ptr(7.5), "b-1"
		k.BudgetLimits = []core.BudgetWindow{{Duration: "1d", MaxBudget: 1}, {Duration: "1mo", MaxBudget: 20}}
		k.Aliases = map[string]string{"小模型": "deepseek-chat"}
		k.BudgetFallbacks = map[string][]string{"a": {"b", "c"}}
		must(t, s.CreateKey(ctx, k))
		got, err := s.GetKey(ctx, "hx")
		must(t, err)
		mustEqual(t, "key soft", *got.SoftBudget, 7.5)
		mustEqual(t, "key budget id", got.BudgetID, "b-1")
		mustEqual(t, "key limits", got.BudgetLimits, k.BudgetLimits)
		mustEqual(t, "key aliases", got.Aliases, k.Aliases)
		mustEqual(t, "key fallbacks", got.BudgetFallbacks, k.BudgetFallbacks)
		got.SoftBudget, got.BudgetID, got.BudgetLimits, got.Aliases, got.BudgetFallbacks = nil, "", nil, nil, nil
		must(t, s.UpdateKey(ctx, got))
		got, _ = s.GetKey(ctx, "hx")
		if got.SoftBudget != nil || got.BudgetID != "" || got.BudgetLimits != nil || got.Aliases != nil || got.BudgetFallbacks != nil {
			t.Fatalf("cleared key extras: %+v", got)
		}
		keys, _, err := s.ListKeys(ctx, core.KeyFilter{})
		must(t, err)
		mustEqual(t, "listed keys", len(keys), 1)

		tm := &core.TeamRecord{ID: "tx", OrgID: "org-1", SoftBudget: ptr(3.0),
			BudgetLimits: []core.BudgetWindow{{Duration: "7d", MaxBudget: 5}}, ModelAliases: map[string]string{"fast": "deepseek-chat"}}
		must(t, s.CreateTeam(ctx, tm))
		must(t, s.CreateTeam(ctx, &core.TeamRecord{ID: "ty"}))
		gt, err := s.GetTeam(ctx, "tx")
		must(t, err)
		if gt.OrgID != "org-1" || *gt.SoftBudget != 3 || gt.BudgetLimits[0].Duration != "7d" || gt.ModelAliases["fast"] != "deepseek-chat" {
			t.Fatalf("team extras: %+v", gt)
		}
		byOrg, err := s.ListTeamsByOrg(ctx, "org-1")
		must(t, err)
		if len(byOrg) != 1 || byOrg[0].ID != "tx" {
			t.Fatalf("teams by org: %+v", byOrg)
		}
		gt.OrgID, gt.ModelAliases = "", nil
		must(t, s.UpdateTeam(ctx, gt))
		if byOrg, _ = s.ListTeamsByOrg(ctx, "org-1"); len(byOrg) != 0 {
			t.Fatalf("team left the org but is still listed: %+v", byOrg)
		}
		if none, _ := s.ListTeamsByOrg(ctx, ""); len(none) != 0 {
			t.Fatal("empty org id must list nothing")
		}

		u := &core.UserRecord{ID: "ux", SoftBudget: ptr(1.0), BudgetLimits: []core.BudgetWindow{{Duration: "1d", MaxBudget: 2}}}
		must(t, s.CreateUser(ctx, u))
		gu, _ := s.GetUser(ctx, "ux")
		if *gu.SoftBudget != 1 || len(gu.BudgetLimits) != 1 {
			t.Fatalf("user extras: %+v", gu)
		}
		m := &core.TeamMember{TeamID: "tx", UserID: "ux", Role: core.TeamRoleUser, BudgetID: "b-2",
			BudgetLimits: []core.BudgetWindow{{Duration: "1d", MaxBudget: 0.5}}}
		must(t, s.UpsertTeamMember(ctx, m))
		gm, _ := s.GetTeamMember(ctx, "tx", "ux")
		if gm.BudgetID != "b-2" || len(gm.BudgetLimits) != 1 {
			t.Fatalf("member extras: %+v", gm)
		}
		ms, _ := s.ListTeamMembers(ctx, "tx")
		if len(ms) != 1 || ms[0].BudgetID != "b-2" || ms[0].BudgetLimits[0].MaxBudget != 0.5 {
			t.Fatalf("listed member extras: %+v", ms)
		}
		m.BudgetID, m.BudgetLimits = "", nil
		must(t, s.UpsertTeamMember(ctx, m))
		if gm, _ = s.GetTeamMember(ctx, "tx", "ux"); gm.BudgetID != "" || gm.BudgetLimits != nil {
			t.Fatalf("cleared member extras: %+v", gm)
		}
		e := &core.EndUserRecord{ID: "ex", BudgetLimits: []core.BudgetWindow{{Duration: "1h", MaxBudget: 9}}}
		must(t, s.CreateEndUser(ctx, e))
		ge, _ := s.GetEndUser(ctx, "ex")
		if len(ge.BudgetLimits) != 1 || ge.BudgetLimits[0].MaxBudget != 9 {
			t.Fatalf("end user extras: %+v", ge)
		}
	})

	run("Budgets/DeleteRefusedWhileKeysOrMembersLinkIt", func(t *testing.T) {
		must(t, s.CreateBudget(ctx, &core.BudgetRecord{ID: "b%1_x", MaxBudget: ptr(1.0)}))
		must(t, s.CreateBudget(ctx, &core.BudgetRecord{ID: "b%1", MaxBudget: ptr(1.0)}))
		must(t, s.CreateKey(ctx, &core.KeyRecord{Hash: "kb", BudgetID: "b%1_x"}))
		must(t, s.UpsertTeamMember(ctx, &core.TeamMember{TeamID: "t", UserID: "u", Role: core.TeamRoleUser, BudgetID: "b%1_x"}))
		if refs, err := s.DeleteBudgetUnreferenced(ctx, "b%1_x"); err != nil || refs != 2 {
			t.Fatalf("referenced budget: refs=%d err=%v", refs, err)
		}
		// "b%1" is a LIKE-prefix of the linked id: it must not count as referenced.
		if refs, err := s.DeleteBudgetUnreferenced(ctx, "b%1"); err != nil || refs != 0 {
			t.Fatalf("unreferenced budget with LIKE metacharacters: refs=%d err=%v", refs, err)
		}
		must(t, s.DeleteKey(ctx, "kb"))
		must(t, s.DeleteTeamMember(ctx, "t", "u"))
		if refs, err := s.DeleteBudgetUnreferenced(ctx, "b%1_x"); err != nil || refs != 0 {
			t.Fatalf("after unlinking: refs=%d err=%v", refs, err)
		}
		mustNotFound(t, func() error { _, err := s.GetBudget(ctx, "b%1_x"); return err }())
	})

	run("Windows/SetKeepsCountersAndChargesExactlyOnce", func(t *testing.T) {
		must(t, s.CreateKey(ctx, &core.KeyRecord{Hash: "k1"}))
		must(t, s.CreateTeam(ctx, &core.TeamRecord{ID: "t1"}))
		must(t, s.CreateUser(ctx, &core.UserRecord{ID: "u1"}))
		must(t, s.UpsertTeamMember(ctx, &core.TeamMember{TeamID: "t1", UserID: "u1", Role: core.TeamRoleUser}))
		must(t, s.CreateEndUser(ctx, &core.EndUserRecord{ID: "c1"}))
		r1, r2 := base.Add(time.Hour), base.Add(48*time.Hour)
		two := []core.BudgetWindow{{Duration: "1d", MaxBudget: 1, ResetAt: &r1}, {Duration: "1mo", MaxBudget: 10, ResetAt: &r2}}
		for kind, id := range map[string]string{core.ScopeKey: "k1", core.ScopeTeam: "t1", core.ScopeUser: "u1",
			core.ScopeMember: core.MemberScopeID("t1", "u1"), core.ScopeEndUser: "c1"} {
			must(t, s.SetBudgetWindows(ctx, kind, id, two, true))
		}
		l := mkLog("r1", base)
		l.EndUser = "c1"
		d := core.SpendDelta{RequestID: "r1", KeyHash: "k1", TeamID: "t1", UserID: "u1", EndUser: "c1", Cost: 0.5, At: base}
		must(t, s.WriteSpend(ctx, []core.SpendLog{l}, []core.SpendDelta{d}))
		must(t, s.WriteSpend(ctx, []core.SpendLog{l}, []core.SpendDelta{d})) // replay: nothing is charged twice
		for kind, id := range map[string]string{core.ScopeKey: "k1", core.ScopeTeam: "t1", core.ScopeUser: "u1",
			core.ScopeMember: core.MemberScopeID("t1", "u1"), core.ScopeEndUser: "c1"} {
			ws := windowsOf(t, s, kind, id)
			if len(ws) != 2 || !near(ws["1d"].Spend, 0.5) || !near(ws["1mo"].Spend, 0.5) || !ws["1d"].ResetAt.Equal(r1) {
				t.Fatalf("%s windows after one request: %+v", kind, ws)
			}
		}
		// A delta that skips the user's personal counter skips the user's windows too (the membership ones still count).
		l2 := mkLog("r2", base)
		must(t, s.WriteSpend(ctx, []core.SpendLog{l2}, []core.SpendDelta{{RequestID: "r2", KeyHash: "k1", TeamID: "t1", UserID: "u1", SkipUserSpend: true, Cost: 0.25, At: base}}))
		if ws := windowsOf(t, s, core.ScopeUser, "u1"); !near(ws["1d"].Spend, 0.5) {
			t.Fatalf("user window charged despite SkipUserSpend: %+v", ws)
		}
		if ws := windowsOf(t, s, core.ScopeMember, core.MemberScopeID("t1", "u1")); !near(ws["1d"].Spend, 0.75) {
			t.Fatalf("member window: %+v", ws)
		}

		// Changing the set: an existing duration keeps spend and reset time, a removed one disappears, a new one starts at zero.
		r3 := base.Add(72 * time.Hour)
		must(t, s.SetBudgetWindows(ctx, core.ScopeKey, "k1", []core.BudgetWindow{{Duration: "1d", MaxBudget: 3, ResetAt: &r3}, {Duration: "7d", MaxBudget: 5, ResetAt: &r3}}, false))
		ws := windowsOf(t, s, core.ScopeKey, "k1")
		if len(ws) != 2 || ws["1d"].MaxBudget != 3 || !near(ws["1d"].Spend, 0.75) || !ws["1d"].ResetAt.Equal(r1) || ws["7d"].Spend != 0 || !ws["7d"].ResetAt.Equal(r3) {
			t.Fatalf("windows after reconfiguration: %+v", ws)
		}
		// Reset is compare-and-set per window.
		must(t, s.ResetBudgetWindow(ctx, core.ScopeKey, "k1", "1d", r1.Add(-time.Minute), r2)) // not due yet
		if ws = windowsOf(t, s, core.ScopeKey, "k1"); !near(ws["1d"].Spend, 0.75) {
			t.Fatalf("window reset before it was due: %+v", ws)
		}
		must(t, s.ResetBudgetWindow(ctx, core.ScopeKey, "k1", "1d", r1, r2))
		must(t, s.ResetBudgetWindow(ctx, core.ScopeKey, "k1", "1d", r1, r3)) // lost race: second reset is a no-op
		ws = windowsOf(t, s, core.ScopeKey, "k1")
		if ws["1d"].Spend != 0 || !ws["1d"].ResetAt.Equal(r2) || ws["7d"].Spend != 0 {
			t.Fatalf("windows after reset: %+v", ws)
		}
		must(t, s.ResetBudgetWindow(ctx, core.ScopeKey, "missing", "1d", r1, r2)) // unknown scope: not an error

		if err := s.SetBudgetWindows(ctx, core.ScopeKey, "k1", []core.BudgetWindow{{Duration: "1d"}, {Duration: "1d"}}, false); err == nil {
			t.Fatal("duplicate durations accepted")
		}
		// fresh discards counters of a reused id.
		must(t, s.SetBudgetWindows(ctx, core.ScopeTeam, "t1", []core.BudgetWindow{{Duration: "1d", MaxBudget: 1}}, true))
		if ws = windowsOf(t, s, core.ScopeTeam, "t1"); len(ws) != 1 || ws["1d"].Spend != 0 {
			t.Fatalf("fresh windows: %+v", ws)
		}
	})

	run("Windows/FollowTheirEntityOnDelete", func(t *testing.T) {
		w := []core.BudgetWindow{{Duration: "1d", MaxBudget: 1}}
		must(t, s.CreateTeam(ctx, &core.TeamRecord{ID: "t1"}))
		must(t, s.CreateTeam(ctx, &core.TeamRecord{ID: "t10"})) // "t1" is a prefix of "t10": must survive t1's deletion
		must(t, s.CreateUser(ctx, &core.UserRecord{ID: "u1"}))
		must(t, s.CreateUser(ctx, &core.UserRecord{ID: "u2"}))
		for _, m := range [][2]string{{"t1", "u1"}, {"t1", "u2"}, {"t10", "u1"}, {"t10", "u2"}} {
			must(t, s.UpsertTeamMember(ctx, &core.TeamMember{TeamID: m[0], UserID: m[1], Role: core.TeamRoleUser}))
			must(t, s.SetBudgetWindows(ctx, core.ScopeMember, core.MemberScopeID(m[0], m[1]), w, true))
		}
		for _, h := range []string{"ka", "kb", "kc"} {
			team := "t1"
			if h == "kc" {
				team = ""
			}
			must(t, s.CreateKey(ctx, &core.KeyRecord{Hash: h, TeamID: team}))
			must(t, s.SetBudgetWindows(ctx, core.ScopeKey, h, w, true))
		}
		must(t, s.SetBudgetWindows(ctx, core.ScopeTeam, "t1", w, true))
		must(t, s.SetBudgetWindows(ctx, core.ScopeTeam, "t10", w, true))
		must(t, s.SetBudgetWindows(ctx, core.ScopeUser, "u2", w, true))
		must(t, s.CreateEndUser(ctx, &core.EndUserRecord{ID: "c1"}))
		must(t, s.SetBudgetWindows(ctx, core.ScopeEndUser, "c1", w, true))
		count := func(kind, id string) int { return len(windowsOf(t, s, kind, id)) }

		_, err := s.DeleteTeamWithKeys(ctx, "t1", "master")
		must(t, err)
		if count(core.ScopeTeam, "t1")+count(core.ScopeKey, "ka")+count(core.ScopeKey, "kb")+
			count(core.ScopeMember, core.MemberScopeID("t1", "u1"))+count(core.ScopeMember, core.MemberScopeID("t1", "u2")) != 0 {
			t.Fatal("windows of a deleted team, its keys or its members survived")
		}
		if count(core.ScopeTeam, "t10") != 1 || count(core.ScopeMember, core.MemberScopeID("t10", "u1")) != 1 || count(core.ScopeKey, "kc") != 1 {
			t.Fatal("deleting team t1 removed windows that belong to others")
		}
		must(t, s.DeleteUser(ctx, "u2"))
		if count(core.ScopeUser, "u2")+count(core.ScopeMember, core.MemberScopeID("t10", "u2")) != 0 || count(core.ScopeMember, core.MemberScopeID("t10", "u1")) != 1 {
			t.Fatal("user deletion: wrong windows removed")
		}
		must(t, s.DeleteTeamMember(ctx, "t10", "u1"))
		must(t, s.DeleteKeyTombstone(ctx, "kc", "master"))
		must(t, s.DeleteEndUser(ctx, "c1"))
		must(t, s.DeleteTeam(ctx, "t10"))
		var n int
		must(t, s.w.QueryRowContext(ctx, "SELECT COUNT(*) FROM stllm_budget_windows").Scan(&n))
		if n != 0 {
			t.Fatalf("%d window rows left after every entity was deleted", n)
		}
	})

	run("Pools/SettingsCountersAndCharges", func(t *testing.T) {
		mustNotFound(t, func() error { _, err := s.GetPool(ctx, core.ScopeOrg, "o1"); return err }())
		reset := base.Add(24 * time.Hour)
		must(t, s.PutPool(ctx, &core.PoolBudget{Kind: core.ScopeOrg, ID: "o1", MaxBudget: ptr(10.0), SoftBudget: ptr(8.0), BudgetDuration: "1mo", BudgetResetAt: &reset}))
		must(t, s.PutPool(ctx, &core.PoolBudget{Kind: core.ScopeTag, ID: "o1"})) // same id, other kind: independent
		must(t, s.PutPool(ctx, &core.PoolBudget{Kind: core.ScopeAccessGroup, ID: "g1", MaxBudget: ptr(1.0)}))
		must(t, s.SetBudgetWindows(ctx, core.ScopeOrg, "o1", []core.BudgetWindow{{Duration: "1d", MaxBudget: 2}}, false))

		charge := func(id string, cost float64, cs ...core.Charge) {
			t.Helper()
			l := mkLog(id, base)
			d := core.SpendDelta{RequestID: id, KeyHash: "k1", Cost: cost, At: base, Charges: cs}
			must(t, s.WriteSpend(ctx, []core.SpendLog{l}, []core.SpendDelta{d}))
			must(t, s.WriteSpend(ctx, []core.SpendLog{l}, []core.SpendDelta{d}))
		}
		org, grp := core.Charge{Kind: core.ScopeOrg, ID: "o1"}, core.Charge{Kind: core.ScopeAccessGroup, ID: "g1"}
		charge("p1", 0.5, org, grp, org)                                            // a repeated charge counts once
		charge("p2", 0.25, org, core.Charge{Kind: core.ScopeTag, ID: "undeclared"}) // no row for that tag: silently not counted
		p, err := s.GetPool(ctx, core.ScopeOrg, "o1")
		must(t, err)
		if !near(p.Spend, 0.75) || !near(p.TotalSpend, 0.75) || *p.MaxBudget != 10 || *p.SoftBudget != 8 || p.BudgetDuration != "1mo" ||
			!p.BudgetResetAt.Equal(reset) || len(p.Windows) != 1 || !near(p.Windows[0].Spend, 0.75) {
			t.Fatalf("org pool: %+v", p)
		}
		if tag, _ := s.GetPool(ctx, core.ScopeTag, "o1"); tag.Spend != 0 {
			t.Fatalf("tag pool with the organization's id was charged: %+v", tag)
		}
		if g, _ := s.GetPool(ctx, core.ScopeAccessGroup, "g1"); !near(g.Spend, 0.5) {
			t.Fatalf("access group pool: %+v", g)
		}
		// Updating the settings keeps the counters.
		must(t, s.PutPool(ctx, &core.PoolBudget{Kind: core.ScopeOrg, ID: "o1", MaxBudget: ptr(20.0), BudgetDuration: "1mo", BudgetResetAt: &reset}))
		if p, _ = s.GetPool(ctx, core.ScopeOrg, "o1"); !near(p.Spend, 0.75) || *p.MaxBudget != 20 || p.SoftBudget != nil {
			t.Fatalf("org pool after settings update: %+v", p)
		}
		// Main-budget reset (slot "") leaves total_spend and the windows alone.
		must(t, s.ResetBudgetWindow(ctx, core.ScopeOrg, "o1", "", reset, reset.Add(time.Hour)))
		if p, _ = s.GetPool(ctx, core.ScopeOrg, "o1"); p.Spend != 0 || !near(p.TotalSpend, 0.75) || !near(p.Windows[0].Spend, 0.75) {
			t.Fatalf("org pool after reset: %+v", p)
		}
		pools, err := s.ListPools(ctx, core.ScopeOrg)
		must(t, err)
		if len(pools) != 1 || pools[0].ID != "o1" {
			t.Fatalf("list pools: %+v", pools)
		}
		must(t, s.DeleteBudgetScope(ctx, core.ScopeOrg, "o1"))
		mustNotFound(t, func() error { _, err := s.GetPool(ctx, core.ScopeOrg, "o1"); return err }())
		if tag, err := s.GetPool(ctx, core.ScopeTag, "o1"); err != nil || tag == nil {
			t.Fatal("deleting the organization's scope removed the tag's")
		}
	})

	run("Pools/ConcurrentWritersLoseNothing", func(t *testing.T) {
		must(t, s.PutPool(ctx, &core.PoolBudget{Kind: core.ScopeTag, ID: "hot"}))
		must(t, s.CreateKey(ctx, &core.KeyRecord{Hash: "k1"}))
		must(t, s.SetBudgetWindows(ctx, core.ScopeKey, "k1", []core.BudgetWindow{{Duration: "1d", MaxBudget: 1e9}}, true))
		const writers, per = 8, 25
		var wg sync.WaitGroup
		errs := make(chan error, writers)
		for w := 0; w < writers; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				for i := 0; i < per; i++ {
					id := "c-" + string(rune('a'+w)) + "-" + string(rune('a'+i))
					l := mkLog(id, base)
					d := core.SpendDelta{RequestID: id, KeyHash: "k1", Cost: 0.01, At: base, Charges: []core.Charge{{Kind: core.ScopeTag, ID: "hot"}}}
					if err := s.WriteSpend(ctx, []core.SpendLog{l}, []core.SpendDelta{d}); err != nil {
						errs <- err
						return
					}
				}
			}(w)
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Fatal(err)
		}
		want := float64(writers*per) * 0.01
		p, _ := s.GetPool(ctx, core.ScopeTag, "hot")
		k, _ := s.GetKey(ctx, "k1")
		ws := windowsOf(t, s, core.ScopeKey, "k1")
		if math.Abs(p.Spend-want) > 1e-6 || math.Abs(k.Spend-want) > 1e-6 || math.Abs(ws["1d"].Spend-want) > 1e-6 {
			t.Fatalf("pool %.4f key %.4f window %.4f, want %.4f", p.Spend, k.Spend, ws["1d"].Spend, want)
		}
	})

	run("Docs/CRUD", func(t *testing.T) {
		mustNotFound(t, func() error { _, err := s.GetDoc(ctx, core.DocOrg, "o1"); return err }())
		must(t, s.PutDoc(ctx, core.DocOrg, "o1", []byte(`{"a":"一"}`), true))
		mustConflict(t, s.PutDoc(ctx, core.DocOrg, "o1", []byte(`{}`), true))
		must(t, s.PutDoc(ctx, core.DocOrg, "o1", []byte(`{"a":"二"}`), false))
		must(t, s.PutDoc(ctx, core.DocOrg, "o0", []byte(`{"a":"零"}`), false))
		must(t, s.PutDoc(ctx, core.DocTag, "o1", []byte(`{"tag":true}`), true))
		b, err := s.GetDoc(ctx, core.DocOrg, "o1")
		must(t, err)
		mustEqual(t, "doc body", string(b), `{"a":"二"}`)
		all, err := s.ListDocs(ctx, core.DocOrg)
		must(t, err)
		if len(all) != 2 || string(all[0]) != `{"a":"零"}` {
			t.Fatalf("list docs: %q", all)
		}
		must(t, s.DeleteDoc(ctx, core.DocOrg, "o1"))
		mustNotFound(t, s.DeleteDoc(ctx, core.DocOrg, "o1"))
		if b, err := s.GetDoc(ctx, core.DocTag, "o1"); err != nil || string(b) != `{"tag":true}` {
			t.Fatal("deleting an org document removed the tag document with the same id")
		}
	})
}

// testUpgradeFromV4 rebuilds the version-4 schema (what the previous release left behind) inside the
// database behind s, fills it with rows, and upgrades it. Works on every dialect.
func testUpgradeFromV4(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()
	wipe(t, s)
	exec := func(q string) {
		t.Helper()
		if _, err := s.w.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	dropV6Schema(t, s)
	exec("DROP TABLE stllm_budget_windows")
	exec("DROP TABLE stllm_docs")
	if s.d == dialectMySQL {
		exec("DROP INDEX stllm_teams_org_idx ON stllm_teams")
		exec("DROP INDEX stllm_audit_logs_target_idx ON stllm_audit_logs")
	} else {
		exec("DROP INDEX stllm_teams_org_idx")
		exec("DROP INDEX stllm_audit_logs_target_idx")
	}
	must(t, s.InsertAudit(ctx, &core.AuditLog{ID: "a4", Action: "key.delete", TargetType: "key", TargetID: "h-gone", Actor: "master", Success: true}))
	exec("ALTER TABLE stllm_teams DROP COLUMN org_id")
	for _, tbl := range []string{"stllm_keys", "stllm_teams", "stllm_users", "stllm_team_members", "stllm_end_users"} {
		exec("ALTER TABLE " + tbl + " DROP COLUMN extra")
	}
	exec("DELETE FROM stllm_schema_migrations WHERE ver >= 5")
	// Rows as the previous release wrote them (explicit version-4 column lists).
	exec(`INSERT INTO stllm_keys (key_hash, key_prefix, key_alias, team_id, user_id, role_name, models, max_budget, budget_duration,
		spend, total_spend, rpm_limit, tpm_limit, max_parallel, blocked, cn_only, allowed_ips, guardrails, metadata, created_at, created_by)
		VALUES ('h4', 'p', 'old-key', 't4', 'u4', 'user', '["m"]', 5, '1d', 1.5, 2.5, 0, 0, 0, 0, 0, 'null', 'null', 'null', 1, 'master')`)
	exec(`INSERT INTO stllm_teams (team_id, team_alias, models, budget_duration, spend, total_spend, rpm_limit, tpm_limit, blocked, cn_only, metadata, created_at)
		VALUES ('t4', 'old-team', 'null', '', 3, 4, 0, 0, 0, 0, 'null', 1)`)
	exec(`INSERT INTO stllm_users (user_id, user_alias, email, team_id, budget_duration, spend, total_spend, blocked, metadata, created_at)
		VALUES ('u4', 'old-user', 'a@b.c', '', '', 0, 0, 0, 'null', 1)`)
	exec(`INSERT INTO stllm_team_members (team_id, user_id, member_role, budget_duration, spend, total_spend, created_at)
		VALUES ('t4', 'u4', 'admin', '', 0.5, 0.5, 1)`)
	exec(`INSERT INTO stllm_end_users (end_user_id, alias, blocked, budget_duration, spend, total_spend, allowed_region, default_model, budget_id, metadata, created_at)
		VALUES ('c4', '', 0, '', 0, 0, '', '', '', 'null', 1)`)

	must(t, s.migrate(ctx))
	must(t, s.migrate(ctx)) // idempotent
	var n int
	must(t, s.w.QueryRowContext(ctx, "SELECT COUNT(*) FROM stllm_schema_migrations").Scan(&n))
	if n != len(migrations) {
		t.Fatalf("%d migrations recorded, want %d", n, len(migrations))
	}
	k, err := s.GetKey(ctx, "h4")
	must(t, err)
	if k.Alias != "old-key" || *k.MaxBudget != 5 || k.Spend != 1.5 || k.SoftBudget != nil || k.BudgetLimits != nil || k.Aliases != nil {
		t.Fatalf("key after upgrade: %+v", k)
	}
	tm, err := s.GetTeam(ctx, "t4")
	must(t, err)
	if tm.Alias != "old-team" || tm.OrgID != "" || tm.Spend != 3 || tm.BudgetLimits != nil {
		t.Fatalf("team after upgrade: %+v", tm)
	}
	if u, err := s.GetUser(ctx, "u4"); err != nil || u.Email != "a@b.c" || u.BudgetLimits != nil {
		t.Fatalf("user after upgrade: %+v %v", u, err)
	}
	if m, err := s.GetTeamMember(ctx, "t4", "u4"); err != nil || m.Role != core.TeamRoleAdmin || m.Spend != 0.5 || m.BudgetID != "" {
		t.Fatalf("member after upgrade: %+v %v", m, err)
	}
	if ms, err := s.ListTeamMembers(ctx, "t4"); err != nil || len(ms) != 1 || ms[0].Email != "a@b.c" {
		t.Fatalf("member list after upgrade: %+v %v", ms, err)
	}
	if c, err := s.GetEndUser(ctx, "c4"); err != nil || c.BudgetLimits != nil {
		t.Fatalf("customer after upgrade: %+v %v", c, err)
	}
	if logs, total, err := s.QueryAudit(ctx, core.AuditFilter{TargetType: "key", TargetID: "h-gone", Actions: []string{"key.delete", "key.x"}}); err != nil || total != 1 || logs[0].ID != "a4" {
		t.Fatalf("audit lookup by target after upgrade: %+v %v", logs, err)
	}
	if _, total, _ := s.QueryAudit(ctx, core.AuditFilter{TargetID: "h-gone", Actions: []string{"key.update"}}); total != 0 {
		t.Fatal("audit action filter matched a different action")
	}
	// The upgraded rows take the new settings, and the new tables work.
	k.SoftBudget, k.BudgetLimits = ptr(1.0), []core.BudgetWindow{{Duration: "1d", MaxBudget: 2}}
	must(t, s.UpdateKey(ctx, k))
	must(t, s.SetBudgetWindows(ctx, core.ScopeKey, "h4", k.BudgetLimits, true))
	tm.OrgID = "o4"
	must(t, s.UpdateTeam(ctx, tm))
	must(t, s.PutPool(ctx, &core.PoolBudget{Kind: core.ScopeOrg, ID: "o4", MaxBudget: ptr(9.0)}))
	must(t, s.PutDoc(ctx, core.DocOrg, "o4", []byte(`{}`), true))
	l := mkLog("r-up", base)
	l.KeyHash, l.TeamID, l.UserID = "h4", "t4", "u4"
	must(t, s.WriteSpend(ctx, []core.SpendLog{l}, []core.SpendDelta{{RequestID: "r-up", KeyHash: "h4", TeamID: "t4", UserID: "u4", Cost: 0.5, At: base,
		Charges: []core.Charge{{Kind: core.ScopeOrg, ID: "o4"}}}}))
	if k, _ = s.GetKey(ctx, "h4"); !near(k.Spend, 2.0) || !near(k.TotalSpend, 3.0) || *k.SoftBudget != 1 {
		t.Fatalf("upgraded key after a request: %+v", k)
	}
	if ws := windowsOf(t, s, core.ScopeKey, "h4"); !near(ws["1d"].Spend, 0.5) {
		t.Fatalf("window on an upgraded key: %+v", ws)
	}
	if p, _ := s.GetPool(ctx, core.ScopeOrg, "o4"); !near(p.Spend, 0.5) {
		t.Fatalf("org pool after upgrade: %+v", p)
	}
	if ts, _ := s.ListTeamsByOrg(ctx, "o4"); len(ts) != 1 {
		t.Fatalf("teams by org after upgrade: %+v", ts)
	}
	if m, _ := s.GetTeamMember(ctx, "t4", "u4"); !near(m.Spend, 1.0) {
		t.Fatalf("upgraded member after a request: %+v", m)
	}
}

func TestUpgradeFromV4SQLite(t *testing.T) {
	s, err := open(context.Background(), "sqlite://"+t.TempDir()+"/v4.db")
	must(t, err)
	defer s.Close()
	testUpgradeFromV4(t, s)
}
