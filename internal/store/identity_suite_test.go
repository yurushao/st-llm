package store

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"stllm/internal/core"
)

// runIdentitySuite covers team membership, customers, reusable budgets, key tombstones, access groups and
// settings. It is part of the conformance suite every dialect must pass (called from runSuite).
func runIdentitySuite(t *testing.T, s *Store) {
	ctx := context.Background()
	run := func(name string, fn func(t *testing.T)) {
		t.Run(name, func(t *testing.T) {
			wipe(t, s)
			fn(t)
		})
	}

	run("TeamMembers", func(t *testing.T) {
		mustNotFound(t, func() error { _, err := s.GetTeamMember(ctx, "t1", "u1"); return err }())
		mustNotFound(t, s.DeleteTeamMember(ctx, "t1", "u1"))
		if err := s.UpsertTeamMember(ctx, &core.TeamMember{TeamID: "t1", UserID: "u1", Role: "owner"}); err == nil {
			t.Fatal("an unknown role must be rejected")
		}
		if err := s.UpsertTeamMember(ctx, &core.TeamMember{TeamID: "", UserID: "u1", Role: core.TeamRoleUser}); err == nil {
			t.Fatal("an empty team id must be rejected")
		}

		full := &core.TeamMember{TeamID: "t1", UserID: "u1", Role: core.TeamRoleAdmin, MaxBudget: ptr(12.5), BudgetDuration: "30d",
			BudgetResetAt: ptr(base.Add(time.Hour)), Spend: 1.5, TotalSpend: 4, CreatedAt: base}
		must(t, s.UpsertTeamMember(ctx, full))
		got, err := s.GetTeamMember(ctx, "t1", "u1")
		must(t, err)
		mustEqual(t, "member", got, full)

		minimal := &core.TeamMember{TeamID: "t1", UserID: "u2", Role: core.TeamRoleUser}
		must(t, s.UpsertTeamMember(ctx, minimal))
		if minimal.CreatedAt.IsZero() {
			t.Fatal("UpsertTeamMember must default CreatedAt")
		}
		got, err = s.GetTeamMember(ctx, "t1", "u2")
		must(t, err)
		mustEqual(t, "minimal member", got, minimal)

		// An upsert changes role and budget settings but never spend or created_at.
		must(t, s.UpsertTeamMember(ctx, &core.TeamMember{TeamID: "t1", UserID: "u1", Role: core.TeamRoleUser, Spend: 99, TotalSpend: 99, CreatedAt: base.Add(time.Hour)}))
		got, err = s.GetTeamMember(ctx, "t1", "u1")
		must(t, err)
		mustEqual(t, "member after upsert", got, &core.TeamMember{TeamID: "t1", UserID: "u1", Role: core.TeamRoleUser, Spend: 1.5, TotalSpend: 4, CreatedAt: base})

		// The pair is the identity: same user in another team, another user in the same team.
		must(t, s.UpsertTeamMember(ctx, &core.TeamMember{TeamID: "t2", UserID: "u1", Role: core.TeamRoleAdmin, CreatedAt: base.Add(2 * time.Hour)}))
		ms, err := s.ListTeamMembers(ctx, "t1")
		must(t, err)
		if len(ms) != 2 || ms[0].UserID != "u1" || ms[1].UserID != "u2" {
			t.Fatalf("ListTeamMembers(t1) = %+v", ms)
		}
		must(t, s.CreateUser(ctx, &core.UserRecord{ID: "u2", Email: "u2@example.com"}))
		if ms, _ = s.ListTeamMembers(ctx, "t1"); ms[0].Email != "" || ms[1].Email != "u2@example.com" {
			t.Fatalf("ListTeamMembers e-mails = %q / %q", ms[0].Email, ms[1].Email)
		}
		ms, err = s.ListUserMemberships(ctx, "u1")
		must(t, err)
		if len(ms) != 2 || ms[0].TeamID != "t1" || ms[1].TeamID != "t2" || ms[1].Role != core.TeamRoleAdmin {
			t.Fatalf("ListUserMemberships(u1) = %+v", ms)
		}
		if ms, _ = s.ListTeamMembers(ctx, "nope"); len(ms) != 0 {
			t.Fatalf("unknown team has members: %+v", ms)
		}

		must(t, s.DeleteTeamMember(ctx, "t1", "u2"))
		mustNotFound(t, s.DeleteTeamMember(ctx, "t1", "u2"))
		if _, err := s.GetTeamMember(ctx, "t2", "u1"); err != nil {
			t.Fatalf("deleting (t1,u2) touched (t2,u1): %v", err)
		}
	})

	run("TeamAndUserDeleteCascade", func(t *testing.T) {
		must(t, s.CreateTeam(ctx, &core.TeamRecord{ID: "t1"}))
		must(t, s.CreateTeam(ctx, &core.TeamRecord{ID: "t2"}))
		must(t, s.CreateUser(ctx, &core.UserRecord{ID: "u1"}))
		must(t, s.CreateUser(ctx, &core.UserRecord{ID: "u2"}))
		for _, m := range [][2]string{{"t1", "u1"}, {"t1", "u2"}, {"t2", "u1"}, {"t2", "u2"}} {
			must(t, s.UpsertTeamMember(ctx, &core.TeamMember{TeamID: m[0], UserID: m[1], Role: core.TeamRoleAdmin}))
		}
		must(t, s.DeleteTeam(ctx, "t1"))
		if ms, _ := s.ListTeamMembers(ctx, "t1"); len(ms) != 0 {
			t.Fatalf("memberships survived their team: %+v", ms)
		}
		must(t, s.DeleteUser(ctx, "u1"))
		if ms, _ := s.ListUserMemberships(ctx, "u1"); len(ms) != 0 {
			t.Fatalf("memberships survived their user: %+v", ms)
		}
		ms, err := s.ListTeamMembers(ctx, "t2")
		must(t, err)
		if len(ms) != 1 || ms[0].UserID != "u2" {
			t.Fatalf("unrelated membership lost: %+v", ms)
		}
		mustNotFound(t, s.DeleteTeam(ctx, "t1"))
		mustNotFound(t, s.DeleteUser(ctx, "u1"))
	})

	run("UserByEmail", func(t *testing.T) {
		must(t, s.CreateUser(ctx, &core.UserRecord{ID: "u1", Email: "Li.Lei@Example.com", CreatedAt: base}))
		must(t, s.CreateUser(ctx, &core.UserRecord{ID: "u2", Email: "li.lei@example.com", CreatedAt: base.Add(time.Second)}))
		must(t, s.CreateUser(ctx, &core.UserRecord{ID: "u3"}))
		u, err := s.GetUserByEmail(ctx, " li.lei@EXAMPLE.com ")
		must(t, err)
		if u.ID != "u1" {
			t.Fatalf("GetUserByEmail = %s, want the oldest match u1", u.ID)
		}
		mustNotFound(t, func() error { _, err := s.GetUserByEmail(ctx, "nobody@example.com"); return err }())
		mustNotFound(t, func() error { _, err := s.GetUserByEmail(ctx, ""); return err }())
		mustNotFound(t, func() error { _, err := s.GetUserByEmail(ctx, "%"); return err }())
	})

	run("MemberAndEndUserSpend", func(t *testing.T) {
		must(t, s.CreateKey(ctx, &core.KeyRecord{Hash: "k1"}))
		must(t, s.CreateTeam(ctx, &core.TeamRecord{ID: "t1"}))
		must(t, s.CreateUser(ctx, &core.UserRecord{ID: "u1"}))
		must(t, s.UpsertTeamMember(ctx, &core.TeamMember{TeamID: "t1", UserID: "u1", Role: core.TeamRoleUser}))
		must(t, s.UpsertTeamMember(ctx, &core.TeamMember{TeamID: "t1", UserID: "u2", Role: core.TeamRoleUser}))
		must(t, s.UpsertTeamMember(ctx, &core.TeamMember{TeamID: "t2", UserID: "u1", Role: core.TeamRoleUser}))
		must(t, s.CreateEndUser(ctx, &core.EndUserRecord{ID: "c1"}))
		must(t, s.CreateEndUser(ctx, &core.EndUserRecord{ID: "c2"}))

		const n = 20
		logs := make([]core.SpendLog, n)
		deltas := make([]core.SpendDelta, n)
		for i := range logs {
			logs[i] = mkLog(fmt.Sprintf("m-%02d", i), base.Add(time.Duration(i)*time.Second))
			deltas[i] = core.SpendDelta{RequestID: logs[i].RequestID, KeyHash: "k1", TeamID: "t1", UserID: "u1", EndUser: "c1", Cost: 0.25, At: logs[i].StartTime}
		}
		want := func(stage string, spend float64) {
			t.Helper()
			m, err := s.GetTeamMember(ctx, "t1", "u1")
			must(t, err)
			c, err := s.GetEndUser(ctx, "c1")
			must(t, err)
			tm, _ := s.GetTeam(ctx, "t1")
			if m.Spend != spend || m.TotalSpend != spend || c.Spend != spend || c.TotalSpend != spend || tm.Spend != spend {
				t.Fatalf("%s: member=%v/%v customer=%v/%v team=%v, want %v", stage, m.Spend, m.TotalSpend, c.Spend, c.TotalSpend, tm.Spend, spend)
			}
			for _, other := range [][2]string{{"t1", "u2"}, {"t2", "u1"}} {
				if o, _ := s.GetTeamMember(ctx, other[0], other[1]); o.Spend != 0 || o.TotalSpend != 0 {
					t.Fatalf("%s: membership %v was charged: %+v", stage, other, o)
				}
			}
			if c2, _ := s.GetEndUser(ctx, "c2"); c2.Spend != 0 {
				t.Fatalf("%s: customer c2 was charged: %+v", stage, c2)
			}
		}
		must(t, s.WriteSpend(ctx, logs[:10], deltas[:10]))
		want("first half", 2.5)
		must(t, s.WriteSpend(ctx, logs[5:15], deltas[5:15]))
		want("half duplicates", 3.75)
		must(t, s.WriteSpend(ctx, logs[10:], deltas[10:]))
		want("rest", 5)
		for _, size := range []int{1, 3, 7} { // replays in any grouping charge nothing
			for start := 0; start < n; start += size {
				must(t, s.WriteSpend(ctx, logs[start:min(start+size, n)], deltas[start:min(start+size, n)]))
			}
			want(fmt.Sprintf("replay grouping %d", size), 5)
		}
		must(t, s.WriteSpend(ctx, nil, deltas))
		want("deltas only", 5)

		// A delta without a team or without a user charges no membership; unknown pairs and unknown
		// customers are ignored without failing the batch.
		must(t, s.WriteSpend(ctx, []core.SpendLog{mkLog("n-1", base), mkLog("n-2", base), mkLog("n-3", base)}, []core.SpendDelta{
			{RequestID: "n-1", KeyHash: "k1", TeamID: "t1", Cost: 1, At: base},
			{RequestID: "n-2", KeyHash: "k1", UserID: "u1", Cost: 1, At: base},
			{RequestID: "n-3", KeyHash: "k1", TeamID: "t9", UserID: "u9", EndUser: "ghost", Cost: 1, At: base},
		}))
		m, _ := s.GetTeamMember(ctx, "t1", "u1")
		if m.Spend != 5 {
			t.Fatalf("partial deltas charged the membership: %v", m.Spend)
		}
		mustNotFound(t, func() error { _, err := s.GetEndUser(ctx, "ghost"); return err }())

		// Concurrent writers of overlapping batches still charge every request once.
		wipe(t, s)
		must(t, s.UpsertTeamMember(ctx, &core.TeamMember{TeamID: "t1", UserID: "u1", Role: core.TeamRoleUser}))
		must(t, s.CreateEndUser(ctx, &core.EndUserRecord{ID: "c1"}))
		const workers, total, window = 8, 120, 15
		all := make([]core.SpendLog, total)
		ds := make([]core.SpendDelta, total)
		for i := range all {
			all[i] = mkLog(fmt.Sprintf("c-%03d", i), base)
			ds[i] = core.SpendDelta{RequestID: all[i].RequestID, TeamID: "t1", UserID: "u1", EndUser: "c1", Cost: 0.5, At: base}
		}
		var wg sync.WaitGroup
		errs := make(chan error, workers)
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				for start := (w * 7) % window; start < total; start += window - w%3 {
					end := min(start+window, total)
					if err := s.WriteSpend(ctx, append([]core.SpendLog(nil), all[start:end]...), ds[start:end]); err != nil {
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
		must(t, s.WriteSpend(ctx, all, ds)) // whatever the windows missed
		m, _ = s.GetTeamMember(ctx, "t1", "u1")
		c, _ := s.GetEndUser(ctx, "c1")
		if m.Spend != total*0.5 || c.Spend != total*0.5 {
			t.Fatalf("concurrent: member=%v customer=%v, want %v", m.Spend, c.Spend, total*0.5)
		}
	})

	run("MemberAndEndUserBudgetReset", func(t *testing.T) {
		now, next := base, base.Add(24*time.Hour)
		mustNotFound(t, s.ResetMemberBudget(ctx, "t1", "u1", now, next))
		mustNotFound(t, s.ResetEndUserBudget(ctx, "c1", now, next))

		must(t, s.UpsertTeamMember(ctx, &core.TeamMember{TeamID: "t1", UserID: "u1", Role: core.TeamRoleUser, Spend: 3, TotalSpend: 7, BudgetResetAt: ptr(now.Add(-time.Minute))}))
		must(t, s.UpsertTeamMember(ctx, &core.TeamMember{TeamID: "t1", UserID: "u2", Role: core.TeamRoleUser, Spend: 3, TotalSpend: 7, BudgetResetAt: ptr(now.Add(time.Minute))}))
		must(t, s.ResetMemberBudget(ctx, "t1", "u1", now, next))
		m, _ := s.GetTeamMember(ctx, "t1", "u1")
		if m.Spend != 0 || m.TotalSpend != 7 || !m.BudgetResetAt.Equal(next) {
			t.Fatalf("member reset: %+v", m)
		}
		// Lost compare-and-set (window not elapsed / already reset): no change, no error.
		must(t, s.ResetMemberBudget(ctx, "t1", "u2", now, next))
		must(t, s.ResetMemberBudget(ctx, "t1", "u1", now, next.Add(time.Hour)))
		m2, _ := s.GetTeamMember(ctx, "t1", "u2")
		m, _ = s.GetTeamMember(ctx, "t1", "u1")
		if m2.Spend != 3 || !m2.BudgetResetAt.Equal(now.Add(time.Minute)) || !m.BudgetResetAt.Equal(next) {
			t.Fatalf("member reset CAS: %+v / %+v", m, m2)
		}

		must(t, s.CreateEndUser(ctx, &core.EndUserRecord{ID: "c1", Spend: 2, TotalSpend: 5}))
		must(t, s.ResetEndUserBudget(ctx, "c1", now, next)) // NULL reset time counts as elapsed
		c, _ := s.GetEndUser(ctx, "c1")
		if c.Spend != 0 || c.TotalSpend != 5 || !c.BudgetResetAt.Equal(next) {
			t.Fatalf("customer reset: %+v", c)
		}
		must(t, s.ResetEndUserBudget(ctx, "c1", now, next.Add(time.Hour)))
		if c, _ = s.GetEndUser(ctx, "c1"); !c.BudgetResetAt.Equal(next) {
			t.Fatalf("customer reset CAS: %+v", c)
		}
	})

	run("EndUserCRUD", func(t *testing.T) {
		full := &core.EndUserRecord{ID: "c-full", Alias: "客户甲", Blocked: true, MaxBudget: ptr(10.0), BudgetDuration: "1mo",
			BudgetResetAt: ptr(base.Add(time.Hour)), Spend: 1, TotalSpend: 2, AllowedRegion: core.RegionCN, DefaultModel: "deepseek-chat",
			BudgetID: "b1", Metadata: map[string]any{"tier": "金牌"}, CreatedAt: base}
		must(t, s.CreateEndUser(ctx, full))
		mustConflict(t, s.CreateEndUser(ctx, full))
		got, err := s.GetEndUser(ctx, "c-full")
		must(t, err)
		mustEqual(t, "customer", got, full)

		minimal := &core.EndUserRecord{ID: "c-min", CreatedAt: base.Add(time.Second)}
		must(t, s.CreateEndUser(ctx, minimal))
		got, err = s.GetEndUser(ctx, "c-min")
		must(t, err)
		mustEqual(t, "minimal customer", got, minimal)

		upd := *full
		upd.Alias, upd.Blocked, upd.MaxBudget, upd.BudgetDuration, upd.BudgetResetAt = "改名", false, nil, "", nil
		upd.AllowedRegion, upd.DefaultModel, upd.BudgetID, upd.Metadata = "", "", "", nil
		upd.Spend, upd.TotalSpend, upd.CreatedAt = 99, 99, base.Add(time.Hour) // must be ignored
		must(t, s.UpdateEndUser(ctx, &upd))
		got, err = s.GetEndUser(ctx, "c-full")
		must(t, err)
		upd.Spend, upd.TotalSpend, upd.CreatedAt = 1, 2, base
		mustEqual(t, "updated customer", got, &upd)
		mustNotFound(t, s.UpdateEndUser(ctx, &core.EndUserRecord{ID: "nope"}))

		list, total, err := s.ListEndUsers(ctx, core.Page{Limit: 1})
		must(t, err)
		if total != 2 || len(list) != 1 || list[0].ID != "c-min" {
			t.Fatalf("ListEndUsers page 1: total=%d %+v", total, list)
		}
		list, _, err = s.ListEndUsers(ctx, core.Page{Limit: 1, Offset: 1})
		must(t, err)
		if len(list) != 1 || list[0].ID != "c-full" {
			t.Fatalf("ListEndUsers page 2: %+v", list)
		}
		must(t, s.DeleteEndUser(ctx, "c-full"))
		mustNotFound(t, s.DeleteEndUser(ctx, "c-full"))
		mustNotFound(t, func() error { _, err := s.GetEndUser(ctx, "c-full"); return err }())
	})

	run("Budgets", func(t *testing.T) {
		full := &core.BudgetRecord{ID: "b-full", MaxBudget: ptr(100.0), SoftBudget: ptr(80.0), BudgetDuration: "30d", RPM: 60, TPM: 1000,
			MaxParallel: 4, ModelMaxBudget: map[string]any{"gpt-4o": map[string]any{"budget_limit": 0.5, "time_period": "1d"}},
			CreatedAt: base, UpdatedAt: base, CreatedBy: "master"}
		must(t, s.CreateBudget(ctx, full))
		mustConflict(t, s.CreateBudget(ctx, full))
		got, err := s.GetBudget(ctx, "b-full")
		must(t, err)
		mustEqual(t, "budget", got, full)

		minimal := &core.BudgetRecord{ID: "b-min", CreatedAt: base.Add(time.Second), UpdatedAt: base.Add(time.Second)}
		must(t, s.CreateBudget(ctx, minimal))
		got, err = s.GetBudget(ctx, "b-min")
		must(t, err)
		mustEqual(t, "minimal budget", got, minimal)

		upd := &core.BudgetRecord{ID: "b-full", MaxBudget: nil, SoftBudget: nil, BudgetDuration: "", CreatedAt: base.Add(time.Hour), CreatedBy: "someone-else"}
		must(t, s.UpdateBudget(ctx, upd))
		got, err = s.GetBudget(ctx, "b-full")
		must(t, err)
		if got.MaxBudget != nil || got.SoftBudget != nil || got.BudgetDuration != "" || got.RPM != 0 || got.ModelMaxBudget != nil ||
			!got.CreatedAt.Equal(base) || got.CreatedBy != "master" || !got.UpdatedAt.After(base) {
			t.Fatalf("updated budget: %+v", got)
		}
		mustNotFound(t, s.UpdateBudget(ctx, &core.BudgetRecord{ID: "nope"}))

		list, err := s.ListBudgets(ctx)
		must(t, err)
		if len(list) != 2 || list[0].ID != "b-full" || list[1].ID != "b-min" {
			t.Fatalf("ListBudgets: %+v", list)
		}
		must(t, s.DeleteBudget(ctx, "b-min"))
		mustNotFound(t, s.DeleteBudget(ctx, "b-min"))
		mustNotFound(t, func() error { _, err := s.GetBudget(ctx, "b-min"); return err }())
	})

	run("KeyTombstones", func(t *testing.T) {
		mustNotFound(t, s.DeleteKeyTombstone(ctx, "missing", "master"))
		mustNotFound(t, func() error { _, err := s.GetDeletedKey(ctx, "missing"); return err }())

		k := fullKey("h-dead")
		must(t, s.CreateKey(ctx, k))
		must(t, s.CreateKey(ctx, &core.KeyRecord{Hash: "h-alive"}))
		must(t, s.DeleteKeyTombstone(ctx, "h-dead", "master"))
		mustNotFound(t, func() error { _, err := s.GetKey(ctx, "h-dead"); return err }())
		if _, err := s.GetKey(ctx, "h-alive"); err != nil {
			t.Fatalf("an unrelated key was deleted: %v", err)
		}
		d, err := s.GetDeletedKey(ctx, "h-dead")
		must(t, err)
		if d.DeletedBy != "master" || d.DeletedAt.IsZero() {
			t.Fatalf("tombstone: %+v", d)
		}
		mustEqual(t, "tombstone record", &d.Key, k)
		mustNotFound(t, s.DeleteKeyTombstone(ctx, "h-dead", "again"))
		if keys, total, _ := s.ListKeys(ctx, core.KeyFilter{}); total != 1 || keys[0].Hash != "h-alive" {
			t.Fatalf("a tombstone is listed as a key: %+v", keys)
		}

		// A hash that is created and deleted again keeps one tombstone (the latest).
		must(t, s.CreateKey(ctx, &core.KeyRecord{Hash: "h-dead", Alias: "second life"}))
		must(t, s.DeleteKeyTombstone(ctx, "h-dead", "admin-2"))
		d, err = s.GetDeletedKey(ctx, "h-dead")
		must(t, err)
		if d.DeletedBy != "admin-2" || d.Key.Alias != "second life" {
			t.Fatalf("second tombstone: %+v", d)
		}
	})

	run("AccessGroupsAndSettings", func(t *testing.T) {
		g := &core.AccessGroupRecord{Name: "研发组", Models: []string{"deepseek-chat", "qwen/*"}, CreatedAt: base, UpdatedAt: base, CreatedBy: "master"}
		must(t, s.UpsertAccessGroup(ctx, g))
		got, err := s.GetAccessGroup(ctx, "研发组")
		must(t, err)
		mustEqual(t, "access group", got, g)
		must(t, s.UpsertAccessGroup(ctx, &core.AccessGroupRecord{Name: "研发组", Models: []string{"glm-4"}, CreatedAt: base.Add(time.Hour), UpdatedAt: base.Add(time.Hour), CreatedBy: "x"}))
		got, err = s.GetAccessGroup(ctx, "研发组")
		must(t, err)
		mustEqual(t, "access group after upsert", got, &core.AccessGroupRecord{Name: "研发组", Models: []string{"glm-4"}, CreatedAt: base, UpdatedAt: base.Add(time.Hour), CreatedBy: "master"})
		must(t, s.UpsertAccessGroup(ctx, &core.AccessGroupRecord{Name: "b", CreatedAt: base.Add(time.Second)}))
		list, err := s.ListAccessGroups(ctx)
		must(t, err)
		if len(list) != 2 || list[0].Name != "研发组" || list[1].Name != "b" || list[1].Models != nil {
			t.Fatalf("ListAccessGroups: %+v", list)
		}
		must(t, s.DeleteAccessGroup(ctx, "b"))
		mustNotFound(t, s.DeleteAccessGroup(ctx, "b"))
		mustNotFound(t, func() error { _, err := s.GetAccessGroup(ctx, "b"); return err }())

		v, err := s.GetSetting(ctx, "k")
		must(t, err)
		if v != "" {
			t.Fatalf("unset setting = %q", v)
		}
		must(t, s.SetSetting(ctx, "k", `["a"]`))
		must(t, s.SetSetting(ctx, "k", `["a","b"]`))
		must(t, s.SetSetting(ctx, "other", "1"))
		if v, _ = s.GetSetting(ctx, "k"); v != `["a","b"]` {
			t.Fatalf("setting = %q", v)
		}
	})
}

// TestMigrationFromV1 upgrades a database that only has the version-1 schema (with data in it).
func TestMigrationFromV1(t *testing.T) {
	ctx := context.Background()
	s, err := open(ctx, "sqlite://"+t.TempDir()+"/old.db")
	must(t, err)
	// Rebuild the pre-upgrade state: drop everything versions 2 to 6 added and forget that they ran.
	dropV6Schema(t, s)
	for _, q := range []string{"DROP INDEX stllm_teams_org_idx", "DROP INDEX stllm_audit_logs_target_idx", "ALTER TABLE stllm_teams DROP COLUMN org_id", "ALTER TABLE stllm_keys DROP COLUMN extra",
		"ALTER TABLE stllm_teams DROP COLUMN extra", "ALTER TABLE stllm_users DROP COLUMN extra"} {
		_, err := s.w.ExecContext(ctx, q)
		must(t, err)
	}
	for _, tbl := range []string{"stllm_team_members", "stllm_end_users", "stllm_budgets", "stllm_deleted_keys", "stllm_access_groups", "stllm_settings",
		"stllm_spend_log_tags", "stllm_daily_spend", "stllm_objects", "stllm_budget_windows", "stllm_docs"} {
		_, err := s.w.ExecContext(ctx, "DROP TABLE "+tbl)
		must(t, err)
	}
	for _, idx := range []string{"stllm_users_email_idx", "stllm_spend_logs_end_user_idx", "stllm_spend_logs_resp_idx"} {
		_, err := s.w.ExecContext(ctx, "DROP INDEX "+idx)
		must(t, err)
	}
	_, err = s.w.ExecContext(ctx, "ALTER TABLE stllm_spend_logs DROP COLUMN response_id")
	must(t, err)
	_, err = s.w.ExecContext(ctx, `INSERT INTO stllm_spend_logs (request_id, start_ms, end_ms, log_day, key_hash, key_alias, team_id, user_id,
		end_user, endpoint, model_group, deployment_id, provider, upstream_model, prompt_tokens, completion_tokens, cache_read_tokens,
		total_tokens, cost, req_status, http_status, error_code, error_message, latency_ms, ttft_ms, is_stream, cache_hit, attempts,
		fallback_from, client_ip, user_agent, tags, request_body, response_body)
		VALUES ('req-old', 1, 2, '2026-01-01', 'h-old', '', '', '', '', 'chat', 'm', '', '', '', 1, 2, 0, 3, 0.5, 'success', 200, '', '',
		1, 1, 0, 0, 1, '', '', '', '["legacy"]', '', '')`)
	must(t, err)
	_, err = s.w.ExecContext(ctx, "ALTER TABLE stllm_keys DROP COLUMN model_max_budget")
	must(t, err)
	_, err = s.w.ExecContext(ctx, "DELETE FROM stllm_schema_migrations WHERE ver >= 2")
	must(t, err)
	old := fullKey("h-old")
	old.ModelMaxBudget = nil
	_, err = s.w.ExecContext(ctx, `INSERT INTO stllm_keys (key_hash, key_prefix, key_alias, team_id, user_id, role_name, models, budget_duration,
		spend, total_spend, rpm_limit, tpm_limit, max_parallel, blocked, cn_only, allowed_ips, guardrails, metadata, created_at, created_by)
		VALUES ('h-old', 'p', 'a', '', '', 'user', 'null', '', 0, 0, 0, 0, 0, 0, 0, 'null', 'null', 'null', 1, 'master')`)
	must(t, err)
	_, err = s.w.ExecContext(ctx, `INSERT INTO stllm_teams (team_id, team_alias, models, budget_duration, spend, total_spend, rpm_limit, tpm_limit, blocked, cn_only, metadata, created_at)
		VALUES ('t-old', '', 'null', '', 0, 0, 0, 0, 0, 0, 'null', 1)`)
	must(t, err)

	must(t, s.migrate(ctx))
	must(t, s.migrate(ctx)) // idempotent
	k, err := s.GetKey(ctx, "h-old")
	must(t, err)
	if k.Alias != "a" || k.ModelMaxBudget != nil {
		t.Fatalf("key after upgrade: %+v", k)
	}
	k.ModelMaxBudget = map[string]core.ModelBudget{"m": {BudgetLimit: 1, TimePeriod: "1d"}}
	must(t, s.UpdateKey(ctx, k))
	if k2, _ := s.GetKey(ctx, "h-old"); k2.ModelMaxBudget["m"].BudgetLimit != 1 {
		t.Fatalf("model budgets after upgrade: %+v", k2)
	}
	// A log row written before version 4 reads back with an empty response id and is still found by its own id;
	// rows written before the upgrade are not in the tag index or the rollup (no backfill).
	logs, total, err := s.QueryLogs(ctx, core.LogFilter{RequestID: "req-old"})
	must(t, err)
	if total != 1 || logs[0].ResponseID != "" || len(logs[0].Tags) != 1 {
		t.Fatalf("old log row after upgrade: %+v", logs)
	}
	nl := mkLog("req-new", base)
	nl.ResponseID, nl.Tags = "chatcmpl-new", []string{"t"}
	must(t, s.WriteSpend(ctx, []core.SpendLog{nl}, nil))
	if _, total, _ := s.QueryLogs(ctx, core.LogFilter{RequestID: "chatcmpl-new"}); total != 1 {
		t.Fatal("response id lookup after upgrade")
	}
	if rows, _, err := s.DailySpend(ctx, core.DailyQuery{}); err != nil || rows[0].Requests != 1 {
		t.Fatalf("rollup after upgrade: %+v %v", rows, err)
	}
	must(t, s.PutObject(ctx, &core.ObjectRecord{Kind: "file", ID: "f", Owner: "master"}))
	must(t, s.UpsertTeamMember(ctx, &core.TeamMember{TeamID: "t-old", UserID: "u", Role: core.TeamRoleAdmin}))
	must(t, s.DeleteKeyTombstone(ctx, "h-old", "master"))
	var n int
	must(t, s.w.QueryRowContext(ctx, "SELECT COUNT(*) FROM stllm_schema_migrations").Scan(&n))
	if n != len(migrations) {
		t.Fatalf("%d migrations recorded, want %d", n, len(migrations))
	}
	must(t, s.Close())
}
