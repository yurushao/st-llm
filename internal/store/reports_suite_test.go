package store

import (
	"context"
	"fmt"
	"math"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"stllm/internal/core"
)

// rollupTotals sums every bucket of one kind.
func rollupTotals(t *testing.T, s *Store, kind string) core.DailyRow {
	t.Helper()
	rows, _, err := s.DailySpend(context.Background(), core.DailyQuery{Kind: kind})
	must(t, err)
	if len(rows) != 1 {
		t.Fatalf("total query must return one row, got %d", len(rows))
	}
	return rows[0]
}

func deltasOf(logs []core.SpendLog) []core.SpendDelta {
	var out []core.SpendDelta
	for i := range logs {
		l := &logs[i]
		if l.Cost > 0 {
			out = append(out, core.SpendDelta{RequestID: l.RequestID, KeyHash: l.KeyHash, TeamID: l.TeamID, UserID: l.UserID,
				EndUser: l.EndUser, CreateEndUser: l.AutoCreateEndUser, Cost: l.Cost, At: l.EndTime})
		}
	}
	return out
}

// runReportSuite covers the response-id lookup, the request-tag index, the daily rollup (including its
// exactly-once behaviour under retries and replays), auto-created customers, team deletion with keys and the
// file/batch ownership index. Part of the conformance suite every dialect must pass (called from runSuite).
func runReportSuite(t *testing.T, s *Store) {
	ctx := context.Background()
	run := func(name string, fn func(t *testing.T)) {
		t.Run(name, func(t *testing.T) {
			wipe(t, s)
			fn(t)
		})
	}

	run("ResponseIDLookup", func(t *testing.T) {
		a, b, c := mkLog("req-a", base), mkLog("req-b", base.Add(time.Second)), mkLog("req-c", base.Add(2*time.Second))
		a.ResponseID, b.ResponseID = "chatcmpl-1", "chatcmpl-1_cache_hit17"
		must(t, s.WriteSpend(ctx, []core.SpendLog{a, b, c}, nil))
		for _, tc := range []struct{ q, want string }{
			{"req-a", "req-a"}, {"chatcmpl-1", "req-a"}, {"chatcmpl-1_cache_hit17", "req-b"}, {"req-c", "req-c"},
		} {
			logs, total, err := s.QueryLogs(ctx, core.LogFilter{RequestID: tc.q})
			must(t, err)
			if total != 1 || len(logs) != 1 || logs[0].RequestID != tc.want {
				t.Fatalf("lookup %q: total=%d rows=%+v", tc.q, total, logs)
			}
		}
		logs, _, err := s.QueryLogs(ctx, core.LogFilter{RequestID: "req-a"})
		must(t, err)
		mustEqual(t, "response id round trip", logs[0].ResponseID, "chatcmpl-1")
		if _, total, _ := s.QueryLogs(ctx, core.LogFilter{RequestID: "nope"}); total != 0 {
			t.Fatal("unknown id matched")
		}
		// A row without a response id is never matched by an empty lookup value turned into a filter.
		if _, total, _ := s.QueryLogs(ctx, core.LogFilter{RequestID: "chatcmpl-1", KeyHash: "other"}); total != 0 {
			t.Fatal("response id lookup must still honour the other filters")
		}
		// The response id never takes part in deduplication: same response id, new request id, is a new row.
		d := mkLog("req-d", base.Add(3*time.Second))
		d.ResponseID = "chatcmpl-1"
		must(t, s.WriteSpend(ctx, []core.SpendLog{d}, nil))
		if _, total, _ := s.QueryLogs(ctx, core.LogFilter{RequestID: "chatcmpl-1"}); total != 2 {
			t.Fatalf("two rows share the response id, got %d", total)
		}
	})

	run("TagsAndRollup", func(t *testing.T) {
		must(t, s.CreateKey(ctx, &core.KeyRecord{Hash: "k1", CreatedAt: base}))
		must(t, s.CreateTeam(ctx, &core.TeamRecord{ID: "t1", CreatedAt: base}))
		day1, day2 := base, base.Add(24*time.Hour)
		mk := func(id string, at time.Time, cost float64, status string, tags ...string) core.SpendLog {
			l := mkLog(id, at)
			l.Cost, l.Status, l.Tags = cost, status, tags
			return l
		}
		logs := []core.SpendLog{
			mk("r1", day1, 0.5, "success", "prod", "team:研发", "prod"), // duplicate tag counts once
			mk("r2", day1.Add(time.Second), 0.25, "success", "prod"),
			mk("r3", day1.Add(2*time.Second), 0, "failure"),
			mk("r4", day2, 1, "success", "batch"),
		}
		logs[1].EndUser, logs[3].EndUser = "cust-1", "cust-1"
		logs[3].KeyHash, logs[3].TeamID, logs[3].UserID, logs[3].ModelGroup, logs[3].Provider = "k2", "t2", "u2", "qwen-max", "dashscope"
		logs[2].CacheHit = true
		must(t, s.WriteSpend(ctx, logs, deltasOf(logs)))

		check := func(when string) {
			t.Helper()
			tot := rollupTotals(t, s, core.DailyEntity)
			if tot.Requests != 4 || tot.Successes != 3 || tot.Failures != 1 || tot.PromptTokens != 40 || tot.CompletionTokens != 80 ||
				tot.TotalTokens != 120 || tot.CacheHits != 1 || math.Abs(tot.Spend-1.75) > 1e-9 {
				t.Fatalf("%s: entity totals %+v", when, tot)
			}
			// by team per day, newest day first
			rows, n, err := s.DailySpend(ctx, core.DailyQuery{GroupBy: []string{"team", "day"}, DayDesc: true})
			must(t, err)
			if n != 2 || len(rows) != 2 || rows[0].Day != "2026-03-02" || rows[0].TeamID != "t2" || rows[0].Requests != 1 ||
				rows[1].Day != "2026-03-01" || rows[1].TeamID != "t1" || rows[1].Requests != 3 || math.Abs(rows[1].Spend-0.75) > 1e-9 {
				t.Fatalf("%s: by team/day %+v (n=%d)", when, rows, n)
			}
			// paging over groups
			rows, n, err = s.DailySpend(ctx, core.DailyQuery{GroupBy: []string{"day", "team"}, DayDesc: true, Page: core.Page{Limit: 1, Offset: 1}})
			must(t, err)
			if n != 2 || len(rows) != 1 || rows[0].TeamID != "t1" {
				t.Fatalf("%s: page 2 %+v (n=%d)", when, rows, n)
			}
			// filters
			rows, _, err = s.DailySpend(ctx, core.DailyQuery{TeamIDs: []string{"t1", "t2"}, StartDay: "2026-03-02", EndDay: "2026-03-02", GroupBy: []string{"key", "model", "provider"}})
			must(t, err)
			if len(rows) != 1 || rows[0].KeyHash != "k2" || rows[0].ModelGroup != "qwen-max" || rows[0].Provider != "dashscope" {
				t.Fatalf("%s: filtered %+v", when, rows)
			}
			rows, _, err = s.DailySpend(ctx, core.DailyQuery{UserIDs: []string{"u1"}, KeyHashes: []string{"k1"}, ModelGroup: "deepseek-chat", GroupBy: []string{"user"}})
			must(t, err)
			if len(rows) != 1 || rows[0].Requests != 3 {
				t.Fatalf("%s: user filter %+v", when, rows)
			}
			// tags: one bucket per distinct tag, ordered by spend
			rows, n, err = s.DailySpend(ctx, core.DailyQuery{Kind: core.DailyTag, GroupBy: []string{"tag"}, BySpend: true})
			must(t, err)
			if n != 3 || rows[0].Tag != "batch" || rows[0].Requests != 1 || rows[1].Tag != "prod" || rows[1].Requests != 2 ||
				math.Abs(rows[1].Spend-0.75) > 1e-9 || rows[2].Tag != "team:研发" || rows[2].Requests != 1 {
				t.Fatalf("%s: tags %+v", when, rows)
			}
			rows, _, err = s.DailySpend(ctx, core.DailyQuery{Kind: core.DailyTag, Tags: []string{"prod"}, GroupBy: []string{"day", "key"}})
			must(t, err)
			if len(rows) != 1 || rows[0].KeyHash != "k1" || rows[0].Requests != 2 {
				t.Fatalf("%s: one tag %+v", when, rows)
			}
			// customers
			rows, _, err = s.DailySpend(ctx, core.DailyQuery{Kind: core.DailyCustomer, EndUsers: []string{"cust-1"}, GroupBy: []string{"day", "end_user"}})
			must(t, err)
			if len(rows) != 2 || rows[0].Day != "2026-03-01" || rows[0].EndUser != "cust-1" || math.Abs(rows[0].Spend-0.25) > 1e-9 || math.Abs(rows[1].Spend-1) > 1e-9 {
				t.Fatalf("%s: customers %+v", when, rows)
			}
			// the tag index filters the log itself
			got, total, err := s.QueryLogs(ctx, core.LogFilter{Tag: "prod"})
			must(t, err)
			if total != 2 || len(got) != 2 || got[0].RequestID != "r2" || got[1].RequestID != "r1" {
				t.Fatalf("%s: logs by tag %+v", when, got)
			}
			if _, total, _ := s.QueryLogs(ctx, core.LogFilter{Tag: "prod", Start: day1.Add(time.Second)}); total != 1 {
				t.Fatalf("%s: logs by tag and time: %d", when, total)
			}
			if _, total, _ := s.QueryLogs(ctx, core.LogFilter{Tag: "pro"}); total != 0 {
				t.Fatalf("%s: tag filter must match whole tags", when)
			}
			if _, total, _ := s.QueryLogs(ctx, core.LogFilter{EndUser: "cust-1"}); total != 2 {
				t.Fatalf("%s: logs by end user", when)
			}
			sum, err := s.Summary(ctx, core.LogFilter{Tag: "prod"}, "")
			must(t, err)
			if len(sum) != 1 || sum[0].Requests != 2 || math.Abs(sum[0].Cost-0.75) > 1e-9 {
				t.Fatalf("%s: summary by tag %+v", when, sum)
			}
			k, err := s.GetKey(ctx, "k1")
			must(t, err)
			if math.Abs(k.Spend-0.75) > 1e-9 {
				t.Fatalf("%s: key spend %v", when, k.Spend)
			}
		}
		check("first write")

		// Exactly-once: the same batch again, a regrouped replay and a batch mixing old and new rows change
		// the rollup only by the new row.
		must(t, s.WriteSpend(ctx, logs, deltasOf(logs)))
		must(t, s.WriteSpend(ctx, logs[1:3], deltasOf(logs[1:3])))
		must(t, s.WriteSpend(ctx, append([]core.SpendLog{logs[0], logs[0]}, logs[3]), deltasOf(logs)))
		check("after replays")

		fresh := mk("r5", day2.Add(time.Minute), 2, "success", "prod")
		mixed := []core.SpendLog{logs[0], fresh, logs[3], fresh}
		must(t, s.WriteSpend(ctx, mixed, deltasOf(mixed)))
		must(t, s.WriteSpend(ctx, mixed, deltasOf(mixed)))
		tot := rollupTotals(t, s, core.DailyEntity)
		if tot.Requests != 5 || math.Abs(tot.Spend-3.75) > 1e-9 {
			t.Fatalf("after one new row: %+v", tot)
		}
		tag := rollupTotals(t, s, core.DailyTag)
		if tag.Requests != 5 { // r1 x2 tags, r2, r4, r5
			t.Fatalf("tag buckets after one new row: %+v", tag)
		}
		sumLogs, err := s.Summary(ctx, core.LogFilter{}, "")
		must(t, err)
		if sumLogs[0].Requests != tot.Requests || math.Abs(sumLogs[0].Cost-tot.Spend) > 1e-9 {
			t.Fatalf("rollup %+v disagrees with the log %+v", tot, sumLogs[0])
		}

		// Purging the log removes its tag index rows; the rollup stays until PurgeRollups.
		n, err := s.Purge(ctx, day2, time.Time{})
		must(t, err)
		mustEqual(t, "purged logs", n, int64(3))
		if _, total, _ := s.QueryLogs(ctx, core.LogFilter{Tag: "prod"}); total != 1 {
			t.Fatalf("logs by tag after purge: %d", total)
		}
		var left int
		must(t, s.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM stllm_spend_log_tags`).Scan(&left))
		mustEqual(t, "tag rows left", left, 2) // r4:batch, r5:prod
		if tot := rollupTotals(t, s, core.DailyEntity); tot.Requests != 5 {
			t.Fatalf("rollup must survive a log purge: %+v", tot)
		}
		del, err := s.PurgeRollups(ctx, "2026-03-02")
		must(t, err)
		if del == 0 {
			t.Fatal("PurgeRollups deleted nothing")
		}
		if tot := rollupTotals(t, s, core.DailyEntity); tot.Requests != 2 {
			t.Fatalf("after rollup purge: %+v", tot)
		}
		if _, _, err := s.DailySpend(ctx, core.DailyQuery{GroupBy: []string{"day; DROP TABLE x"}}); err == nil {
			t.Fatal("unknown dimension must be rejected")
		}
	})

	run("RollupConcurrentReplays", func(t *testing.T) {
		must(t, s.CreateKey(ctx, &core.KeyRecord{Hash: "k1", CreatedAt: base}))
		const writers, perBatch, batches = 8, 25, 6
		all := make([][]core.SpendLog, batches)
		for b := range all {
			for i := 0; i < perBatch; i++ {
				l := mkLog(fmt.Sprintf("c-%d-%d", b, i), base.Add(time.Duration(b*perBatch+i)*time.Millisecond))
				l.Cost, l.Tags, l.EndUser = 0.01, []string{"load"}, "cust-x"
				all[b] = append(all[b], l)
			}
		}
		var wg sync.WaitGroup
		var failed atomic.Int32
		for w := 0; w < writers; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				for i := 0; i < batches; i++ {
					batch := all[(i+w)%batches] // every writer submits every batch: 8-fold replay, interleaved
					if err := s.WriteSpend(ctx, batch, deltasOf(batch)); err != nil {
						failed.Add(1)
						t.Errorf("writer %d: %v", w, err)
						return
					}
				}
			}(w)
		}
		wg.Wait()
		if failed.Load() > 0 {
			return
		}
		want := int64(perBatch * batches)
		for _, kind := range []string{core.DailyEntity, core.DailyTag, core.DailyCustomer} {
			tot := rollupTotals(t, s, kind)
			if tot.Requests != want || math.Abs(tot.Spend-float64(want)*0.01) > 1e-6 || tot.TotalTokens != want*30 {
				t.Fatalf("kind %s after concurrent replays: %+v, want %d requests", kind, tot, want)
			}
		}
		k, err := s.GetKey(ctx, "k1")
		must(t, err)
		if math.Abs(k.Spend-float64(want)*0.01) > 1e-6 {
			t.Fatalf("key spend %v after concurrent replays", k.Spend)
		}
	})

	run("AutoCreateEndUser", func(t *testing.T) {
		must(t, s.CreateEndUser(ctx, &core.EndUserRecord{ID: "declared", MaxBudget: ptr(5.0), CreatedAt: base}))
		mk := func(id, eu string, create bool) core.SpendLog {
			l := mkLog(id, base)
			l.EndUser, l.AutoCreateEndUser, l.Cost = eu, create, 0.5
			return l
		}
		logs := []core.SpendLog{mk("e1", "walk-in", true), mk("e2", "walk-in", true), mk("e3", "not-flagged", false), mk("e4", "declared", true)}
		must(t, s.WriteSpend(ctx, logs, deltasOf(logs)))
		must(t, s.WriteSpend(ctx, logs, deltasOf(logs))) // replay
		u, err := s.GetEndUser(ctx, "walk-in")
		must(t, err)
		if math.Abs(u.Spend-1) > 1e-9 || math.Abs(u.TotalSpend-1) > 1e-9 || u.Blocked || u.MaxBudget != nil || u.Metadata["auto_created"] != true || u.CreatedAt.IsZero() {
			t.Fatalf("auto-created customer: %+v", u)
		}
		mustNotFound(t, func() error { _, err := s.GetEndUser(ctx, "not-flagged"); return err }())
		d, err := s.GetEndUser(ctx, "declared")
		must(t, err)
		if math.Abs(d.Spend-0.5) > 1e-9 || d.MaxBudget == nil || *d.MaxBudget != 5 || d.Metadata["auto_created"] != nil {
			t.Fatalf("a declared customer must not be touched by auto-creation: %+v", d)
		}
		n, err := s.CountEndUsers(ctx)
		must(t, err)
		mustEqual(t, "customers", n, 2)
		// An unlinked delta (no request id) can create too.
		must(t, s.WriteSpend(ctx, nil, []core.SpendDelta{{EndUser: "manual", CreateEndUser: true, Cost: 2, At: base}}))
		m, err := s.GetEndUser(ctx, "manual")
		must(t, err)
		mustEqual(t, "manual spend", m.Spend, 2.0)
	})

	run("DeleteTeamWithKeys", func(t *testing.T) {
		mustNotFound(t, func() error { _, err := s.DeleteTeamWithKeys(ctx, "nope", "master"); return err }())
		must(t, s.CreateTeam(ctx, &core.TeamRecord{ID: "t1", CreatedAt: base}))
		must(t, s.CreateTeam(ctx, &core.TeamRecord{ID: "t2", CreatedAt: base}))
		for i, team := range []string{"t1", "t1", "t2", ""} {
			k := fullKey(fmt.Sprintf("h%d", i))
			k.TeamID = team
			must(t, s.CreateKey(ctx, k))
		}
		must(t, s.UpsertTeamMember(ctx, &core.TeamMember{TeamID: "t1", UserID: "u1", Role: core.TeamRoleUser}))
		must(t, s.UpsertTeamMember(ctx, &core.TeamMember{TeamID: "t2", UserID: "u1", Role: core.TeamRoleUser}))
		got, err := s.DeleteTeamWithKeys(ctx, "t1", "admin-x")
		must(t, err)
		sort.Strings(got)
		mustEqual(t, "deleted key hashes", got, []string{"h0", "h1"})
		mustNotFound(t, func() error { _, err := s.GetTeam(ctx, "t1"); return err }())
		for _, h := range []string{"h0", "h1"} {
			mustNotFound(t, func() error { _, err := s.GetKey(ctx, h); return err }())
			d, err := s.GetDeletedKey(ctx, h)
			must(t, err)
			if d.DeletedBy != "admin-x" || d.Key.TeamID != "t1" || d.Key.Alias != "研发-"+h {
				t.Fatalf("tombstone %s: %+v", h, d)
			}
		}
		for _, h := range []string{"h2", "h3"} {
			if _, err := s.GetKey(ctx, h); err != nil {
				t.Fatalf("key %s of another team must survive: %v", h, err)
			}
		}
		mustNotFound(t, func() error { _, err := s.GetTeamMember(ctx, "t1", "u1"); return err }())
		if _, err := s.GetTeamMember(ctx, "t2", "u1"); err != nil {
			t.Fatalf("membership of another team must survive: %v", err)
		}
		// A team without keys.
		got, err = s.DeleteTeamWithKeys(ctx, "t2", "admin-x")
		must(t, err)
		mustEqual(t, "t2 keys", got, []string{"h2"})
	})

	run("BudgetDeleteGuardAndCustomerSearch", func(t *testing.T) {
		must(t, s.CreateBudget(ctx, &core.BudgetRecord{ID: "gold", MaxBudget: ptr(5.0)}))
		must(t, s.CreateBudget(ctx, &core.BudgetRecord{ID: "free"}))
		for i, id := range []string{"acme-1", "ACME-2", "100%_real", "别名客户"} {
			u := &core.EndUserRecord{ID: id, Alias: "", CreatedAt: base.Add(time.Duration(i) * time.Second)}
			if i < 2 {
				u.BudgetID = "gold"
			}
			if i == 3 {
				u.Alias = "Acme 分公司"
			}
			must(t, s.CreateEndUser(ctx, u))
		}
		refs, err := s.DeleteBudgetUnreferenced(ctx, "gold")
		must(t, err)
		mustEqual(t, "references", refs, 2)
		if _, err := s.GetBudget(ctx, "gold"); err != nil {
			t.Fatalf("a referenced budget must survive: %v", err)
		}
		refs, err = s.DeleteBudgetUnreferenced(ctx, "free")
		must(t, err)
		mustEqual(t, "references of an unused budget", refs, 0)
		mustNotFound(t, func() error { _, err := s.GetBudget(ctx, "free"); return err }())
		mustNotFound(t, func() error { _, err := s.DeleteBudgetUnreferenced(ctx, "free"); return err }())

		find := func(q string, p core.Page) (string, int) {
			t.Helper()
			us, total, err := s.SearchEndUsers(ctx, q, p)
			must(t, err)
			out := ""
			for _, u := range us {
				out += u.ID + ","
			}
			return out, total
		}
		if got, total := find("acme", core.Page{}); got != "别名客户,ACME-2,acme-1," || total != 3 { // id or alias, case-insensitive, newest first
			t.Fatalf("search acme: %q (%d)", got, total)
		}
		if got, total := find("acme", core.Page{Limit: 1, Offset: 1}); got != "ACME-2," || total != 3 {
			t.Fatalf("paged search: %q (%d)", got, total)
		}
		if got, total := find("%", core.Page{}); got != "100%_real," || total != 1 { // LIKE wildcards are literals
			t.Fatalf("search %%: %q (%d)", got, total)
		}
		if got, _ := find("_", core.Page{}); got != "100%_real," {
			t.Fatalf("search _: %q", got)
		}
		if got, total := find("", core.Page{}); total != 4 || got == "" {
			t.Fatalf("empty search lists everything: %q (%d)", got, total)
		}
		if _, total := find("nobody", core.Page{}); total != 0 {
			t.Fatal("no match expected")
		}
	})

	run("Objects", func(t *testing.T) {
		mk := func(kind, id, owner string) *core.ObjectRecord {
			return &core.ObjectRecord{Kind: kind, ID: id, Owner: owner, KeyHash: "kh-" + owner, KeyAlias: "别名", TeamID: "t", UserID: "u",
				DeploymentID: "dep-1", ModelGroup: "g", Model: "m", Provider: "openai", APIBase: "https://api.example/v1",
				Purpose: "batch", Checked: true, CreatedAt: 1700000000, Object: []byte(`{"id":"` + id + `"}`)}
		}
		mustNotFound(t, func() error { _, err := s.GetObject(ctx, "file", "file-0"); return err }())
		if err := s.PutObject(ctx, &core.ObjectRecord{Kind: "file", ID: "x"}); err == nil {
			t.Fatal("an object without owner must be rejected")
		}
		for i, owner := range []string{"key:0", "key:1", "team:a", "key:0"} {
			must(t, s.PutObject(ctx, mk("file", fmt.Sprintf("file-%d", i), owner)))
			time.Sleep(2 * time.Millisecond) // insertion order has millisecond resolution
		}
		must(t, s.PutObject(ctx, mk("batch", "file-1", "key:1"))) // kinds are separate namespaces
		got, err := s.GetObject(ctx, "file", "file-0")
		must(t, err)
		mustEqual(t, "object round trip", got, mk("file", "file-0", "key:0"))

		ids := func(objs []core.ObjectRecord, err error) string {
			t.Helper()
			must(t, err)
			out := ""
			for _, o := range objs {
				out += o.ID + ","
			}
			return out
		}
		mustEqual(t, "owner list", ids(s.ListObjects(ctx, "file", "key:0")), "file-0,file-3,")
		mustEqual(t, "all files", ids(s.ListObjects(ctx, "file", "")), "file-0,file-1,file-2,file-3,")
		mustEqual(t, "batches", ids(s.ListObjects(ctx, "batch", "")), "file-1,")
		mustEqual(t, "other owner", ids(s.ListObjects(ctx, "batch", "key:0")), "")

		// compare-and-set, also under concurrency
		if ok, err := s.MarkObjectBilled(ctx, "batch", "missing"); err != nil || ok {
			t.Fatalf("MarkObjectBilled on a missing object: %v %v", ok, err)
		}
		var flips atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ok, err := s.MarkObjectBilled(ctx, "batch", "file-1")
				if err != nil {
					t.Errorf("MarkObjectBilled: %v", err)
				}
				if ok {
					flips.Add(1)
				}
			}()
		}
		wg.Wait()
		mustEqual(t, "flips", flips.Load(), int32(1))
		if f, _ := s.GetObject(ctx, "file", "file-1"); f.Billed {
			t.Fatal("billing a batch must not touch the file of the same id")
		}

		// Put on an existing object replaces its data but neither the billed flag nor its list position.
		upd := mk("batch", "file-1", "key:1")
		upd.Object, upd.Billed = []byte(`{"status":"completed"}`), false
		must(t, s.PutObject(ctx, upd))
		b, err := s.GetObject(ctx, "batch", "file-1")
		must(t, err)
		if !b.Billed || string(b.Object) != `{"status":"completed"}` {
			t.Fatalf("after replace: %+v", b)
		}
		must(t, s.PutObject(ctx, mk("file", "file-0", "key:0")))
		mustEqual(t, "order kept", ids(s.ListObjects(ctx, "file", "key:0")), "file-0,file-3,")

		must(t, s.DeleteObject(ctx, "file", "file-3"))
		must(t, s.DeleteObject(ctx, "file", "file-3")) // idempotent
		mustNotFound(t, func() error { _, err := s.GetObject(ctx, "file", "file-3"); return err }())
		mustEqual(t, "after delete", ids(s.ListObjects(ctx, "file", "key:0")), "file-0,")
	})
}
