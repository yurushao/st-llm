package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"stllm/internal/core"
)

func mkProject(id, team string) *core.ProjectRecord {
	return &core.ProjectRecord{ID: id, TeamID: team, Alias: "项目-" + id, Description: "说明", Models: []string{"deepseek-chat", "qwen/*"},
		RPM: 60, TPM: 1000, MaxParallel: 4, ModelRPM: map[string]int64{"deepseek-chat": 5}, ModelTPM: map[string]int64{"deepseek-chat": 500},
		Metadata: map[string]any{"cost_center": "研发", "tags": []any{"a"}}, CreatedBy: "master", UpdatedBy: "master"}
}

// projectLog is a request of a key that belongs to project pid, with the delta the recorder derives from it.
func projectLog(id string, at time.Time, key, team, pid string) (core.SpendLog, core.SpendDelta) {
	l := mkLog(id, at)
	l.KeyHash, l.TeamID, l.UserID, l.ProjectID = key, team, "", pid
	d := core.SpendDelta{RequestID: id, KeyHash: key, TeamID: team, Cost: l.Cost, At: l.EndTime}
	if pid != "" {
		l.Charges = []core.Charge{{Kind: core.ScopeProject, ID: pid}}
		d.Charges = l.Charges
	}
	return l, d
}

func scopeRows(t *testing.T, s *Store, kind, id string) int {
	t.Helper()
	var n int
	must(t, s.w.QueryRowContext(context.Background(),
		s.d.rebind(`SELECT COUNT(*) FROM stllm_budget_windows WHERE scope_kind = ? AND scope_id = ?`), kind, id).Scan(&n))
	return n
}

// runProjectSuite covers projects: the record, its pooled budget, keys attached to it, the refusal to
// delete or move a project that has keys, the cascade from a deleted team, and spend attribution (pool,
// windows, log rows, daily rollup) with its exactly-once behaviour.
func runProjectSuite(t *testing.T, s *Store) {
	ctx := context.Background()
	run := func(name string, fn func(t *testing.T)) {
		t.Run(name, func(t *testing.T) {
			wipe(t, s)
			fn(t)
		})
	}

	run("Projects/CRUD", func(t *testing.T) {
		mustNotFound(t, func() error { _, err := s.GetProject(ctx, "p1"); return err }())
		reset := base.Add(24 * time.Hour)
		p1 := mkProject("p1", "t1")
		must(t, s.CreateProject(ctx, p1, &core.PoolBudget{MaxBudget: ptr(10.0), SoftBudget: ptr(5.0), BudgetDuration: "30d", BudgetResetAt: &reset},
			[]core.BudgetWindow{{Duration: "1d", MaxBudget: 2, ResetAt: &reset}, {Duration: "1h", MaxBudget: 1}}))
		mustConflict(t, s.CreateProject(ctx, mkProject("p1", "t2"), nil, nil))
		got, err := s.GetProject(ctx, "p1")
		must(t, err)
		if got.Alias != "项目-p1" || got.TeamID != "t1" || got.RPM != 60 || got.MaxParallel != 4 || got.ModelRPM["deepseek-chat"] != 5 ||
			got.ModelTPM["deepseek-chat"] != 500 || got.Metadata["cost_center"] != "研发" || len(got.Models) != 2 ||
			got.CreatedBy != "master" || got.CreatedAt.IsZero() || got.UpdatedAt.IsZero() {
			t.Fatalf("project round trip: %+v", got)
		}
		pool, err := s.GetPool(ctx, core.ScopeProject, "p1")
		must(t, err)
		if *pool.MaxBudget != 10 || *pool.SoftBudget != 5 || pool.BudgetDuration != "30d" || !pool.BudgetResetAt.Equal(reset) ||
			pool.Spend != 0 || len(pool.Windows) != 2 {
			t.Fatalf("project pool: %+v", pool)
		}
		if ws := windowsOf(t, s, core.ScopeProject, "p1"); ws["1d"].MaxBudget != 2 || !ws["1d"].ResetAt.Equal(reset) || ws["1h"].MaxBudget != 1 || ws["1h"].ResetAt != nil {
			t.Fatalf("project windows: %+v", ws)
		}
		// A project without any budget still has its pool row: its spend is counted from the first request.
		must(t, s.CreateProject(ctx, mkProject("p2", "t1"), nil, nil))
		if p, err := s.GetPool(ctx, core.ScopeProject, "p2"); err != nil || p.MaxBudget != nil || len(p.Windows) != 0 {
			t.Fatalf("pool of a budget-less project: %+v %v", p, err)
		}
		if err := s.CreateProject(ctx, mkProject("p3", ""), nil, nil); err == nil {
			t.Fatal("a project without a team was accepted")
		}
		if err := s.CreateProject(ctx, mkProject("pw", "t1"), nil, []core.BudgetWindow{{Duration: "1d", MaxBudget: 1}, {Duration: "1d", MaxBudget: 2}}); err == nil {
			t.Fatal("duplicate window durations were accepted")
		}
		mustNotFound(t, func() error { _, err := s.GetProject(ctx, "pw"); return err }())

		got.Alias, got.Blocked, got.Models, got.ModelRPM = "改名", true, nil, nil
		created := got.CreatedAt
		must(t, s.UpdateProject(ctx, got))
		must(t, s.UpdateProject(ctx, got)) // an unchanged update is not "not found" (MySQL reports 0 affected rows)
		got, err = s.GetProject(ctx, "p1")
		must(t, err)
		if got.Alias != "改名" || !got.Blocked || got.Models != nil || got.ModelRPM != nil || !got.CreatedAt.Equal(created) || got.TeamID != "t1" {
			t.Fatalf("project after update: %+v", got)
		}
		// UpdateProject never moves a project, whatever the record says.
		got.TeamID = "t9"
		must(t, s.UpdateProject(ctx, got))
		if got, _ = s.GetProject(ctx, "p1"); got.TeamID != "t1" {
			t.Fatalf("UpdateProject moved the project to %q", got.TeamID)
		}
		mustNotFound(t, s.UpdateProject(ctx, mkProject("nope", "t1")))

		must(t, s.CreateProject(ctx, mkProject("p4", "t2"), nil, nil))
		all, total, err := s.ListProjects(ctx, core.ProjectFilter{})
		must(t, err)
		if total != 3 || len(all) != 3 {
			t.Fatalf("list all: %d/%d", len(all), total)
		}
		t1, total, err := s.ListProjects(ctx, core.ProjectFilter{TeamIDs: []string{"t1"}})
		must(t, err)
		if total != 2 || len(t1) != 2 || t1[0].TeamID != "t1" || t1[1].TeamID != "t1" {
			t.Fatalf("list by team: %+v", t1)
		}
		if both, total, _ := s.ListProjects(ctx, core.ProjectFilter{TeamIDs: []string{"t1", "t2"}, Page: core.Page{Limit: 2, Offset: 2}}); total != 3 || len(both) != 1 {
			t.Fatalf("list by two teams, second page: %d/%d", len(both), total)
		}
		// An empty (non-nil) team list means "no team", never "every team".
		if none, total, err := s.ListProjects(ctx, core.ProjectFilter{TeamIDs: []string{}}); err != nil || total != 0 || len(none) != 0 {
			t.Fatalf("empty team list returned %d/%d %v", len(none), total, err)
		}
		pools, err := s.ProjectBudgets(ctx, []string{"p1", "p2", "missing"})
		must(t, err)
		if len(pools) != 2 || *pools["p1"].MaxBudget != 10 || len(pools["p1"].Windows) != 2 || pools["p1"].BudgetDuration != "30d" ||
			pools["p2"].MaxBudget != nil || len(pools["p2"].Windows) != 0 {
			t.Fatalf("project budgets: %+v", pools)
		}
		if empty, err := s.ProjectBudgets(ctx, nil); err != nil || len(empty) != 0 {
			t.Fatalf("project budgets of nothing: %v %v", empty, err)
		}
	})

	run("Projects/KeysDeleteMove", func(t *testing.T) {
		must(t, s.CreateProject(ctx, mkProject("p1", "team-a"), &core.PoolBudget{MaxBudget: ptr(3.0)}, []core.BudgetWindow{{Duration: "1d", MaxBudget: 1}}))
		must(t, s.CreateProject(ctx, mkProject("p2", "team-a"), nil, nil))
		k := fullKey("h1")
		k.ProjectID = "p1"
		must(t, s.CreateKey(ctx, k))
		plain := fullKey("h2")
		must(t, s.CreateKey(ctx, plain))
		if got, err := s.GetKey(ctx, "h1"); err != nil || got.ProjectID != "p1" {
			t.Fatalf("key project round trip: %+v %v", got, err)
		}
		if got, _ := s.GetKey(ctx, "h2"); got.ProjectID != "" {
			t.Fatalf("key without a project reads %q", got.ProjectID)
		}
		keys, total, err := s.ListKeys(ctx, core.KeyFilter{ProjectID: "p1"})
		must(t, err)
		if total != 1 || len(keys) != 1 || keys[0].Hash != "h1" {
			t.Fatalf("keys of the project: %v", hashes(keys))
		}
		if _, total, _ := s.ListKeys(ctx, core.KeyFilter{ProjectID: "p2"}); total != 0 {
			t.Fatal("a project without keys lists keys")
		}
		if _, total, _ := s.ListKeys(ctx, core.KeyFilter{TeamID: "team-a"}); total != 2 {
			t.Fatal("the project filter leaked into the unfiltered listing")
		}

		// Delete and move are refused while a key is attached, and leave everything in place.
		n, err := s.DeleteProject(ctx, "p1")
		if err != nil || n != 1 {
			t.Fatalf("delete with a key: %d %v", n, err)
		}
		if _, err := s.GetProject(ctx, "p1"); err != nil {
			t.Fatalf("the refused delete removed the project: %v", err)
		}
		if scopeRows(t, s, core.ScopeProject, "p1") != 2 {
			t.Fatal("the refused delete removed budget rows")
		}
		moved := mkProject("p1", "team-b")
		if n, err := s.MoveProject(ctx, moved); err != nil || n != 1 {
			t.Fatalf("move with a key: %d %v", n, err)
		}
		if got, _ := s.GetProject(ctx, "p1"); got.TeamID != "team-a" {
			t.Fatalf("the refused move changed the team to %q", got.TeamID)
		}
		// Detach: the key keeps everything else.
		k.ProjectID = ""
		must(t, s.UpdateKey(ctx, k))
		if got, _ := s.GetKey(ctx, "h1"); got.ProjectID != "" || got.TeamID != "team-a" || len(got.Models) != 2 || *got.MaxBudget != 123.45 {
			t.Fatalf("key after detaching: %+v", got)
		}
		if n, err := s.MoveProject(ctx, moved); err != nil || n != 0 {
			t.Fatalf("move without keys: %d %v", n, err)
		}
		if got, _ := s.GetProject(ctx, "p1"); got.TeamID != "team-b" {
			t.Fatalf("project not moved: %+v", got)
		}
		if _, err := s.MoveProject(ctx, mkProject("nope", "team-b")); err == nil {
			t.Fatal("moving a missing project succeeded")
		}
		if n, err := s.DeleteProject(ctx, "p1"); err != nil || n != 0 {
			t.Fatalf("delete without keys: %d %v", n, err)
		}
		mustNotFound(t, func() error { _, err := s.GetProject(ctx, "p1"); return err }())
		if scopeRows(t, s, core.ScopeProject, "p1") != 0 {
			t.Fatal("the project's budget rows survived its deletion")
		}
		_, err = s.DeleteProject(ctx, "p1")
		mustNotFound(t, err)
		if _, err := s.GetProject(ctx, "p2"); err != nil {
			t.Fatal("deleting one project removed another")
		}
	})

	run("Projects/ReusedIDStartsFresh", func(t *testing.T) {
		must(t, s.CreateProject(ctx, mkProject("p1", "t1"), &core.PoolBudget{MaxBudget: ptr(3.0)}, []core.BudgetWindow{{Duration: "1d", MaxBudget: 1}}))
		l, d := projectLog("r1", base, "k1", "t1", "p1")
		must(t, s.WriteSpend(ctx, []core.SpendLog{l}, []core.SpendDelta{d}))
		if p, _ := s.GetPool(ctx, core.ScopeProject, "p1"); !near(p.Spend, 0.5) {
			t.Fatalf("pool spend %v", p.Spend)
		}
		if n, err := s.DeleteProject(ctx, "p1"); err != nil || n != 0 {
			t.Fatalf("delete: %d %v", n, err)
		}
		// Budget rows that reappear for the id (here: written directly) must not leak into a new project.
		must(t, s.PutPool(ctx, &core.PoolBudget{Kind: core.ScopeProject, ID: "p1", MaxBudget: ptr(99.0)}))
		must(t, s.SetBudgetWindows(ctx, core.ScopeProject, "p1", []core.BudgetWindow{{Duration: "7d", MaxBudget: 9, Spend: 4}}, false))
		must(t, s.CreateProject(ctx, mkProject("p1", "t1"), &core.PoolBudget{MaxBudget: ptr(1.0)}, nil))
		p, err := s.GetPool(ctx, core.ScopeProject, "p1")
		must(t, err)
		if p.Spend != 0 || p.TotalSpend != 0 || *p.MaxBudget != 1 || len(p.Windows) != 0 {
			t.Fatalf("a reused project id inherited budget state: %+v", p)
		}
	})

	run("Projects/TeamCascade", func(t *testing.T) {
		for _, id := range []string{"ta", "tb", "tc"} {
			must(t, s.CreateTeam(ctx, &core.TeamRecord{ID: id}))
		}
		must(t, s.CreateProject(ctx, mkProject("pa1", "ta"), &core.PoolBudget{MaxBudget: ptr(3.0)}, []core.BudgetWindow{{Duration: "1d", MaxBudget: 1}}))
		must(t, s.CreateProject(ctx, mkProject("pa2", "ta"), nil, nil))
		must(t, s.CreateProject(ctx, mkProject("pb1", "tb"), nil, []core.BudgetWindow{{Duration: "1d", MaxBudget: 1}}))
		must(t, s.CreateProject(ctx, mkProject("pc1", "tc"), nil, nil))
		for hash, tp := range map[string][2]string{"ka1": {"ta", "pa1"}, "ka2": {"ta", ""}, "kb1": {"tb", "pb1"}} {
			k := fullKey(hash)
			k.TeamID, k.ProjectID = tp[0], tp[1]
			must(t, s.CreateKey(ctx, k))
		}
		deleted, err := s.DeleteTeamWithKeys(ctx, "ta", "master")
		must(t, err)
		if len(deleted) != 2 {
			t.Fatalf("deleted keys: %v", deleted)
		}
		for _, pid := range []string{"pa1", "pa2"} {
			mustNotFound(t, func() error { _, err := s.GetProject(ctx, pid); return err }())
			if scopeRows(t, s, core.ScopeProject, pid) != 0 {
				t.Fatalf("budget rows of %s survived the team", pid)
			}
		}
		if _, total, _ := s.ListKeys(ctx, core.KeyFilter{ProjectID: "pa1"}); total != 0 {
			t.Fatal("a key of the deleted team's project survived")
		}
		tomb, err := s.GetDeletedKey(ctx, "ka1")
		must(t, err)
		if tomb.Key.ProjectID != "pa1" || tomb.Key.TeamID != "ta" {
			t.Fatalf("tombstone lost the project: %+v", tomb.Key)
		}
		// The other team is untouched.
		if _, err := s.GetProject(ctx, "pb1"); err != nil {
			t.Fatalf("another team's project was deleted: %v", err)
		}
		if scopeRows(t, s, core.ScopeProject, "pb1") != 2 {
			t.Fatal("another team's project lost budget rows")
		}
		if k, err := s.GetKey(ctx, "kb1"); err != nil || k.ProjectID != "pb1" {
			t.Fatalf("another team's key: %+v %v", k, err)
		}
		// The plain team deletion takes the projects with it as well.
		must(t, s.DeleteTeam(ctx, "tc"))
		mustNotFound(t, func() error { _, err := s.GetProject(ctx, "pc1"); return err }())
		if scopeRows(t, s, core.ScopeProject, "pc1") != 0 {
			t.Fatal("budget rows of a project survived the plain team deletion")
		}
		if _, total, _ := s.ListProjects(ctx, core.ProjectFilter{}); total != 1 {
			t.Fatalf("%d projects left, want 1", total)
		}
	})

	run("Projects/SpendExactlyOnce", func(t *testing.T) {
		must(t, s.CreateTeam(ctx, &core.TeamRecord{ID: "t1"}))
		must(t, s.CreateProject(ctx, mkProject("p1", "t1"), &core.PoolBudget{MaxBudget: ptr(10.0)}, []core.BudgetWindow{{Duration: "1d", MaxBudget: 5}}))
		must(t, s.CreateProject(ctx, mkProject("p2", "t1"), nil, nil))
		for hash, pid := range map[string]string{"k1": "p1", "k2": "p1", "k3": "p2", "k4": ""} {
			k := fullKey(hash)
			k.TeamID, k.UserID, k.ProjectID, k.Spend, k.TotalSpend = "t1", "", pid, 0, 0
			must(t, s.CreateKey(ctx, k))
		}
		var logs []core.SpendLog
		var deltas []core.SpendDelta
		add := func(id string, at time.Time, key, pid string) {
			l, d := projectLog(id, at, key, "t1", pid)
			logs, deltas = append(logs, l), append(deltas, d)
		}
		add("r1", base, "k1", "p1")
		add("r2", base.Add(time.Minute), "k2", "p1")
		add("r3", base.Add(2*time.Minute), "k3", "p2")
		add("r4", base.Add(3*time.Minute), "k4", "")
		add("r5", base.Add(24*time.Hour), "k1", "p1")
		must(t, s.WriteSpend(ctx, logs, deltas))
		check := func(when string) {
			t.Helper()
			p1, err := s.GetPool(ctx, core.ScopeProject, "p1")
			must(t, err)
			if !near(p1.Spend, 1.5) || !near(p1.TotalSpend, 1.5) {
				t.Fatalf("%s: project p1 spend %v / %v, want 1.5", when, p1.Spend, p1.TotalSpend)
			}
			if ws := windowsOf(t, s, core.ScopeProject, "p1"); !near(ws["1d"].Spend, 1.5) {
				t.Fatalf("%s: project window %+v", when, ws)
			}
			if p2, _ := s.GetPool(ctx, core.ScopeProject, "p2"); !near(p2.Spend, 0.5) {
				t.Fatalf("%s: project p2 spend %v", when, p2.Spend)
			}
			if tm, _ := s.GetTeam(ctx, "t1"); !near(tm.Spend, 2.5) {
				t.Fatalf("%s: team spend %v", when, tm.Spend)
			}
			if k, _ := s.GetKey(ctx, "k1"); !near(k.Spend, 1.0) {
				t.Fatalf("%s: key spend %v", when, k.Spend)
			}
			// Log rows carry the project and can be filtered and grouped on it.
			rows, total, err := s.QueryLogs(ctx, core.LogFilter{ProjectID: "p1"})
			must(t, err)
			if total != 3 || len(rows) != 3 || rows[0].ProjectID != "p1" {
				t.Fatalf("%s: logs of p1: %d", when, total)
			}
			if _, total, _ := s.QueryLogs(ctx, core.LogFilter{ProjectID: "p1", KeyHash: "k2"}); total != 1 {
				t.Fatalf("%s: logs of p1 by key k2: %d", when, total)
			}
			sum, err := s.Summary(ctx, core.LogFilter{}, "project")
			must(t, err)
			by := map[string]core.SummaryRow{}
			for _, r := range sum {
				by[r.Group] = r
			}
			if len(by) != 3 || by["p1"].Requests != 3 || !near(by["p1"].Cost, 1.5) || by["p2"].Requests != 1 || by[""].Requests != 1 {
				t.Fatalf("%s: summary by project: %+v", when, sum)
			}
			if one, _ := s.Summary(ctx, core.LogFilter{ProjectID: "p2"}, ""); len(one) != 1 || one[0].Requests != 1 {
				t.Fatalf("%s: summary filtered by project: %+v", when, one)
			}
			// The rollup: project buckets next to the entity buckets, which count every request once.
			if e := rollupTotals(t, s, core.DailyEntity); e.Requests != 5 || !near(e.Spend, 2.5) {
				t.Fatalf("%s: entity rollup %+v", when, e)
			}
			if p := rollupTotals(t, s, core.DailyProject); p.Requests != 4 || !near(p.Spend, 2.0) {
				t.Fatalf("%s: project rollup %+v", when, p)
			}
			daily, n, err := s.DailySpend(ctx, core.DailyQuery{Kind: core.DailyProject, GroupBy: []string{"day", "project"}})
			must(t, err)
			if n != 3 || len(daily) != 3 || daily[0].Day != "2026-03-01" || daily[0].ProjectID != "p1" || daily[0].Requests != 2 ||
				daily[1].ProjectID != "p2" || daily[2].Day != "2026-03-02" || daily[2].ProjectID != "p1" || daily[2].Requests != 1 {
				t.Fatalf("%s: daily by project: %+v", when, daily)
			}
			one, _, err := s.DailySpend(ctx, core.DailyQuery{Kind: core.DailyProject, ProjectIDs: []string{"p1"}, GroupBy: []string{"project", "key"}})
			must(t, err)
			if len(one) != 2 || one[0].KeyHash != "k1" || one[0].Requests != 2 || one[1].KeyHash != "k2" || one[1].ProjectID != "p1" {
				t.Fatalf("%s: daily of p1 by key: %+v", when, one)
			}
			if team, _, _ := s.DailySpend(ctx, core.DailyQuery{Kind: core.DailyProject, TeamIDs: []string{"t1"}, ProjectIDs: []string{"p1", "p2"}, StartDay: "2026-03-01", EndDay: "2026-03-01"}); len(team) != 1 || team[0].Requests != 3 {
				t.Fatalf("%s: daily of the team's projects on one day: %+v", when, team)
			}
			if other, _, _ := s.DailySpend(ctx, core.DailyQuery{Kind: core.DailyProject, TeamIDs: []string{"elsewhere"}, GroupBy: []string{"project"}}); len(other) != 0 {
				t.Fatalf("%s: another team sees project buckets: %+v", when, other)
			}
		}
		check("first write")
		// A retried batch, a replay in another grouping and a replay of single rows change nothing.
		must(t, s.WriteSpend(ctx, logs, deltas))
		must(t, s.WriteSpend(ctx, logs[1:3], deltas[1:3]))
		must(t, s.WriteSpend(ctx, []core.SpendLog{logs[4], logs[0]}, []core.SpendDelta{deltas[4], deltas[0], deltas[0]}))
		check("after replays")
		// A charge naming a project that has no budget rows (deleted meanwhile) is dropped, not an error,
		// and the row is still attributed.
		l, d := projectLog("r6", base.Add(4*time.Minute), "k4", "t1", "gone")
		must(t, s.WriteSpend(ctx, []core.SpendLog{l}, []core.SpendDelta{d}))
		if _, total, _ := s.QueryLogs(ctx, core.LogFilter{ProjectID: "gone"}); total != 1 {
			t.Fatal("the row of a vanished project was not logged")
		}
		mustNotFound(t, func() error { _, err := s.GetPool(ctx, core.ScopeProject, "gone"); return err }())
	})

	run("Projects/RollupBucketIDsUnchanged", func(t *testing.T) {
		// The id of a bucket without a project is the hash version 5 computed: SHA-256 over the nine
		// dimensions, each followed by a NUL byte.
		v5 := func(parts ...string) string {
			h := sha256.New()
			for _, p := range parts {
				h.Write([]byte(p))
				h.Write([]byte{0})
			}
			return hex.EncodeToString(h.Sum(nil))
		}
		for _, b := range []rollupBucket{
			{kind: core.DailyEntity, day: "2026-03-01", key: "k", team: "t", user: "u", model: "m", provider: "p"},
			{kind: core.DailyCustomer, day: "2026-03-01", key: "k", team: "t", endUser: "c", model: "m", provider: "p"},
			{kind: core.DailyTag, day: "2026-03-01", key: "k", team: "t", model: "m", provider: "p", tag: "x"},
		} {
			want := v5(b.kind, b.day, b.key, b.team, b.user, b.endUser, b.model, b.provider, b.tag)
			if got := bucketID(&b); got != want {
				t.Fatalf("bucket id of kind %q changed: %s != %s", b.kind, got, want)
			}
		}
		a := rollupBucket{kind: core.DailyProject, day: "2026-03-01", key: "k", team: "t", model: "m", provider: "p", project: "p1"}
		b := a
		b.project = "p2"
		if bucketID(&a) == bucketID(&b) {
			t.Fatal("two projects share a bucket id")
		}
	})
}

// testUpgradeFromV5 rebuilds the version-5 schema (the last committed one) inside the database behind s,
// fills it with rows written the way version 5 wrote them, and upgrades it. Works on every dialect.
func testUpgradeFromV5(t *testing.T, s *Store) {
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
	exec("DELETE FROM stllm_schema_migrations WHERE ver >= 6")

	// Rows as version 5 wrote them (explicit version-5 column lists).
	exec(`INSERT INTO stllm_keys (key_hash, key_prefix, key_alias, team_id, user_id, role_name, models, max_budget, budget_duration,
		spend, total_spend, rpm_limit, tpm_limit, max_parallel, blocked, cn_only, allowed_ips, guardrails, metadata, created_at, created_by,
		model_max_budget, extra)
		VALUES ('h5', 'p', 'old-key', 't5', '', 'user', '["m"]', 5, '1d', 1.5, 2.5, 7, 0, 0, 0, 0, 'null', 'null', 'null', 1, 'master',
		NULL, '{"soft_budget":1,"budget_limits":[{"d":"1d","max":2}]}')`)
	exec(`INSERT INTO stllm_teams (team_id, team_alias, models, budget_duration, spend, total_spend, rpm_limit, tpm_limit, blocked, cn_only,
		metadata, created_at, org_id, extra)
		VALUES ('t5', 'old-team', 'null', '', 3, 4, 0, 0, 0, 0, 'null', 1, 'o5', NULL)`)
	exec(`INSERT INTO stllm_budget_windows (scope_kind, scope_id, slot, budget_duration, max_budget, soft_budget, spend, total_spend, reset_at, updated_at)
		VALUES ('org', 'o5', '', '', 9, NULL, 3, 4, NULL, 1)`)
	exec(`INSERT INTO stllm_budget_windows (scope_kind, scope_id, slot, budget_duration, max_budget, soft_budget, spend, total_spend, reset_at, updated_at)
		VALUES ('key', 'h5', '1d', '1d', 2, NULL, 0.25, 0.25, NULL, 1)`)
	exec(`INSERT INTO stllm_docs (doc_kind, doc_id, body, created_at, updated_at) VALUES ('org', 'o5', '{"organization_id":"o5"}', 1, 1)`)
	exec(`INSERT INTO stllm_deleted_keys (key_hash, deleted_at, deleted_by, record) VALUES ('h-gone', 1, 'master', '{"token":"h-gone","key_alias":"gone","team_id":"t5"}')`)
	day := base.Format("2006-01-02")
	exec(`INSERT INTO stllm_spend_logs (request_id, start_ms, end_ms, log_day, key_hash, key_alias, team_id, user_id,
		end_user, endpoint, model_group, deployment_id, provider, upstream_model, prompt_tokens, completion_tokens, cache_read_tokens,
		total_tokens, cost, req_status, http_status, error_code, error_message, latency_ms, ttft_ms, is_stream, cache_hit, attempts,
		fallback_from, client_ip, user_agent, tags, request_body, response_body, response_id)
		VALUES ('req-v5', 1000, 2000, '` + day + `', 'h5', 'old-key', 't5', '', '', 'chat', 'deepseek-chat', 'd1', 'deepseek', 'deepseek-chat', 1, 2, 0, 3, 0.5,
		'success', 200, '', '', 1, 1, 0, 0, 1, '', '', '', '["legacy"]', '', '', 'chatcmpl-v5')`)
	// The rollup bucket version 5 wrote for that request: its id is the version-5 hash of its dimensions.
	old := rollupBucket{kind: core.DailyEntity, day: day, key: "h5", team: "t5", model: "deepseek-chat", provider: "deepseek"}
	h := sha256.New()
	for _, p := range []string{old.kind, old.day, old.key, old.team, old.user, old.endUser, old.model, old.provider, old.tag} {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	oldID := hex.EncodeToString(h.Sum(nil))
	exec(`INSERT INTO stllm_daily_spend (bucket_id, bucket_kind, log_day, key_hash, team_id, user_id, end_user, model_group, provider, tag,
		requests, successes, failures, prompt_tokens, completion_tokens, cache_read_tokens, total_tokens, cache_hits, spend, updated_at)
		VALUES ('` + oldID + `', 'e', '` + day + `', 'h5', 't5', '', '', 'deepseek-chat', 'deepseek', '', 1, 1, 0, 1, 2, 0, 3, 0, 0.5, 1)`)

	must(t, s.migrate(ctx))
	must(t, s.migrate(ctx)) // idempotent
	var n int
	must(t, s.w.QueryRowContext(ctx, "SELECT COUNT(*) FROM stllm_schema_migrations").Scan(&n))
	if n != len(migrations) {
		t.Fatalf("%d migrations recorded, want %d", n, len(migrations))
	}

	// Everything version 5 wrote is still there and reads as "no project".
	k, err := s.GetKey(ctx, "h5")
	must(t, err)
	if k.Alias != "old-key" || k.ProjectID != "" || *k.MaxBudget != 5 || k.Spend != 1.5 || k.RPM != 7 || *k.SoftBudget != 1 ||
		len(k.BudgetLimits) != 1 || k.BudgetLimits[0].MaxBudget != 2 {
		t.Fatalf("key after upgrade: %+v", k)
	}
	if _, total, _ := s.ListKeys(ctx, core.KeyFilter{ProjectID: "anything"}); total != 0 {
		t.Fatal("an upgraded key matches a project filter")
	}
	if tm, err := s.GetTeam(ctx, "t5"); err != nil || tm.OrgID != "o5" || tm.Spend != 3 {
		t.Fatalf("team after upgrade: %+v %v", tm, err)
	}
	if p, err := s.GetPool(ctx, core.ScopeOrg, "o5"); err != nil || *p.MaxBudget != 9 || p.Spend != 3 {
		t.Fatalf("org pool after upgrade: %+v %v", p, err)
	}
	if ws := windowsOf(t, s, core.ScopeKey, "h5"); !near(ws["1d"].Spend, 0.25) {
		t.Fatalf("key window after upgrade: %+v", ws)
	}
	if doc, err := s.GetDoc(ctx, core.DocOrg, "o5"); err != nil || string(doc) != `{"organization_id":"o5"}` {
		t.Fatalf("org document after upgrade: %s %v", doc, err)
	}
	if d, err := s.GetDeletedKey(ctx, "h-gone"); err != nil || d.Key.Alias != "gone" || d.Key.ProjectID != "" {
		t.Fatalf("tombstone after upgrade: %+v %v", d, err)
	}
	logs, total, err := s.QueryLogs(ctx, core.LogFilter{})
	must(t, err)
	if total != 1 || logs[0].RequestID != "req-v5" || logs[0].ResponseID != "chatcmpl-v5" || logs[0].ProjectID != "" ||
		logs[0].SessionID != "" || logs[0].RouteInfo != "" || logs[0].Cost != 0.5 {
		t.Fatalf("log row after upgrade: %+v", logs)
	}
	if _, total, _ := s.QueryLogs(ctx, core.LogFilter{ProjectID: "p"}); total != 0 {
		t.Fatal("an upgraded log row matches a project filter")
	}
	if e := rollupTotals(t, s, core.DailyEntity); e.Requests != 1 || !near(e.Spend, 0.5) {
		t.Fatalf("rollup after upgrade: %+v", e)
	}
	if p, _, err := s.DailySpend(ctx, core.DailyQuery{Kind: core.DailyProject, GroupBy: []string{"project"}}); err != nil || len(p) != 0 {
		t.Fatalf("project rollup right after upgrade: %+v %v", p, err)
	}

	// A new request with the dimensions of the old bucket lands in that very row (its id did not change).
	l := mkLog("r-up", base)
	l.KeyHash, l.KeyAlias, l.TeamID, l.UserID = "h5", "old-key", "t5", ""
	must(t, s.WriteSpend(ctx, []core.SpendLog{l}, []core.SpendDelta{{RequestID: "r-up", KeyHash: "h5", TeamID: "t5", Cost: 0.5, At: base,
		Charges: []core.Charge{{Kind: core.ScopeOrg, ID: "o5"}}}}))
	var buckets int
	var requests int64
	must(t, s.w.QueryRowContext(ctx, "SELECT COUNT(*) FROM stllm_daily_spend").Scan(&buckets))
	must(t, s.w.QueryRowContext(ctx, s.d.rebind("SELECT requests FROM stllm_daily_spend WHERE bucket_id = ?"), oldID).Scan(&requests))
	if buckets != 1 || requests != 2 {
		t.Fatalf("the old rollup bucket was not reused: %d buckets, %d requests in the old one", buckets, requests)
	}
	if k, _ = s.GetKey(ctx, "h5"); !near(k.Spend, 2.0) {
		t.Fatalf("upgraded key after a request: %+v", k)
	}
	if p, _ := s.GetPool(ctx, core.ScopeOrg, "o5"); !near(p.Spend, 3.5) {
		t.Fatalf("org pool after a request: %+v", p)
	}

	// The upgraded key joins a project, and everything new works on the upgraded database.
	must(t, s.CreateProject(ctx, mkProject("p5", "t5"), &core.PoolBudget{MaxBudget: ptr(4.0)}, []core.BudgetWindow{{Duration: "1d", MaxBudget: 1}}))
	k.ProjectID = "p5"
	must(t, s.UpdateKey(ctx, k))
	if got, _ := s.GetKey(ctx, "h5"); got.ProjectID != "p5" || *got.SoftBudget != 1 {
		t.Fatalf("upgraded key after joining a project: %+v", got)
	}
	pl, pd := projectLog("r-proj", base.Add(time.Minute), "h5", "t5", "p5")
	pl.SessionID, pl.RouteInfo = "sess-1", "auto=x;via=rule;target=y"
	must(t, s.WriteSpend(ctx, []core.SpendLog{pl}, []core.SpendDelta{pd}))
	must(t, s.WriteSpend(ctx, []core.SpendLog{pl}, []core.SpendDelta{pd})) // replay
	if p, _ := s.GetPool(ctx, core.ScopeProject, "p5"); !near(p.Spend, 0.5) {
		t.Fatalf("project pool on an upgraded database: %+v", p)
	}
	if ws := windowsOf(t, s, core.ScopeProject, "p5"); !near(ws["1d"].Spend, 0.5) {
		t.Fatalf("project window on an upgraded database: %+v", ws)
	}
	if rows, total, _ := s.QueryLogs(ctx, core.LogFilter{ProjectID: "p5"}); total != 1 || rows[0].SessionID != "sess-1" || rows[0].RouteInfo == "" {
		t.Fatalf("project log row on an upgraded database: %+v", rows)
	}
	if p := rollupTotals(t, s, core.DailyProject); p.Requests != 1 || !near(p.Spend, 0.5) {
		t.Fatalf("project rollup on an upgraded database: %+v", p)
	}
	if e := rollupTotals(t, s, core.DailyEntity); e.Requests != 3 || !near(e.Spend, 1.5) {
		t.Fatalf("entity rollup on an upgraded database: %+v", e)
	}
	if hashes, err := s.DeleteTeamWithKeys(ctx, "t5", "master"); err != nil || len(hashes) != 1 {
		t.Fatalf("team deletion on an upgraded database: %v %v", hashes, err)
	}
	mustNotFound(t, func() error { _, err := s.GetProject(ctx, "p5"); return err }())
}

func TestUpgradeFromV5SQLite(t *testing.T) {
	s, err := open(context.Background(), "sqlite://"+t.TempDir()+"/v5.db")
	must(t, err)
	defer s.Close()
	testUpgradeFromV5(t, s)
}
