package store

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"stllm/internal/core"
)

var allTables = []string{"stllm_keys", "stllm_teams", "stllm_users", "stllm_spend_logs", "stllm_audit_logs", "stllm_models",
	"stllm_team_members", "stllm_end_users", "stllm_budgets", "stllm_deleted_keys", "stllm_access_groups", "stllm_settings",
	"stllm_spend_log_tags", "stllm_daily_spend", "stllm_objects", "stllm_budget_windows", "stllm_docs", "stllm_projects"}

// wipe empties every data table so each sub-test starts from a clean database.
func wipe(t *testing.T, s *Store) {
	t.Helper()
	for _, tbl := range allTables {
		if _, err := s.w.ExecContext(context.Background(), "DELETE FROM "+tbl); err != nil {
			t.Fatalf("wipe %s: %v", tbl, err)
		}
	}
}

func ptr[T any](v T) *T { return &v }

func ts(ms int64) time.Time { return time.UnixMilli(ms).UTC() }

var base = time.Date(2026, 3, 1, 8, 0, 0, 0, time.UTC)

func mustEqual(t *testing.T, what string, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s mismatch\n got: %+v\nwant: %+v", what, got, want)
	}
}

func mustConflict(t *testing.T, err error) {
	t.Helper()
	var ce *core.Error
	if !errors.As(err, &ce) || ce.Status != http.StatusConflict || ce.Code != core.CodeConflict {
		t.Fatalf("want 409 conflict, got %v", err)
	}
}

func mustNotFound(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, core.ErrStoreNotFound) {
		t.Fatalf("want ErrStoreNotFound, got %v", err)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func fullKey(hash string) *core.KeyRecord {
	return &core.KeyRecord{
		Hash: hash, Prefix: "sk-ab12...9f3c", Alias: "研发-" + hash, TeamID: "team-a", UserID: "user-a", Role: core.RoleUser,
		Models: []string{"deepseek-chat", "qwen/*"}, MaxBudget: ptr(123.45), BudgetDuration: "30d",
		BudgetResetAt: ptr(base.Add(24 * time.Hour)), Spend: 1.5, TotalSpend: 9.25, RPM: 60, TPM: 100000, MaxParallel: 8,
		ExpiresAt: ptr(base.Add(720 * time.Hour)), Blocked: true, CNOnly: true,
		AllowedIPs: []string{"10.0.0.0/8"}, Guardrails: []string{"pii", "keyword"},
		Metadata:  map[string]any{"dept": "研发部", "n": float64(3), "nested": map[string]any{"a": []any{"x", true}}},
		CreatedAt: base, CreatedBy: "master", LastUsedAt: ptr(base.Add(time.Minute)),
		ModelMaxBudget: map[string]core.ModelBudget{"deepseek-chat": {BudgetLimit: 1.5, TimePeriod: "1d"}, "qwen/*": {BudgetLimit: 20}},
	}
}

func mkLog(id string, at time.Time) core.SpendLog {
	return core.SpendLog{
		RequestID: id, StartTime: at, EndTime: at.Add(time.Second), Day: at.Format("2006-01-02"),
		KeyHash: "k1", KeyAlias: "alias-1", TeamID: "t1", UserID: "u1", Endpoint: core.EndpointChat,
		ModelGroup: "deepseek-chat", DeploymentID: "d1", Provider: "deepseek", UpstreamModel: "deepseek-chat",
		PromptTokens: 10, CompletionTokens: 20, TotalTokens: 30, Cost: 0.5, Status: "success", HTTPStatus: 200,
		LatencyMs: 100, Attempts: 1,
	}
}

// runSuite is the conformance suite every dialect must pass.
func runSuite(t *testing.T, st core.Store) {
	s := st.(*Store)
	ctx := context.Background()

	run := func(name string, fn func(t *testing.T)) {
		t.Run(name, func(t *testing.T) {
			wipe(t, s)
			fn(t)
		})
	}

	run("Ping", func(t *testing.T) {
		must(t, st.Ping(ctx))
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := st.GetKey(cctx, "x"); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled ctx: want context.Canceled, got %v", err)
		}
		if err := st.WriteSpend(cctx, []core.SpendLog{mkLog("c", base)}, nil); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled ctx: want context.Canceled, got %v", err)
		}
	})

	run("SpendLogCostBreakdown", func(t *testing.T) {
		with := mkLog("cb-1", base)
		with.CostBreakdown = &core.CostBreakdown{InputCost: 0.1, OutputCost: 0.4, ReasoningCost: 0.05, TotalCost: 0.5,
			Currency: "CNY", PricingSource: "config", PricingCurrency: "USD", UsdToCny: 7.2, InputPerMTok: 2, OutputPerMTok: 8}
		without := mkLog("cb-2", base.Add(time.Second))
		must(t, st.WriteSpend(ctx, []core.SpendLog{with, without}, nil))
		logs, _, err := st.QueryLogs(ctx, core.LogFilter{RequestID: "cb-1", Page: core.Page{Limit: 10}})
		must(t, err)
		if len(logs) != 1 || logs[0].CostBreakdown == nil || *logs[0].CostBreakdown != *with.CostBreakdown {
			t.Fatalf("cost breakdown did not round-trip: %+v", logs)
		}
		logs, _, err = st.QueryLogs(ctx, core.LogFilter{RequestID: "cb-2", Page: core.Page{Limit: 10}})
		must(t, err)
		if len(logs) != 1 || logs[0].CostBreakdown != nil {
			t.Fatalf("a row without a breakdown must read back without one: %+v", logs)
		}
	})

	run("KeyCRUD", func(t *testing.T) {
		full := fullKey("h-full")
		must(t, st.CreateKey(ctx, full))
		got, err := st.GetKey(ctx, "h-full")
		must(t, err)
		mustEqual(t, "full key", got, full)

		// Minimal record: nil pointers, nil slices and nil map must stay nil.
		minimal := &core.KeyRecord{Hash: "h-min"}
		must(t, st.CreateKey(ctx, minimal))
		if minimal.CreatedAt.IsZero() {
			t.Fatal("CreateKey must default CreatedAt")
		}
		got, err = st.GetKey(ctx, "h-min")
		must(t, err)
		mustEqual(t, "minimal key", got, minimal)
		if got.MaxBudget != nil || got.BudgetResetAt != nil || got.ExpiresAt != nil || got.LastUsedAt != nil ||
			got.Models != nil || got.Metadata != nil {
			t.Fatalf("nil fields did not round-trip: %+v", got)
		}

		// Empty (non-nil) slice round-trips as empty.
		empty := &core.KeyRecord{Hash: "h-empty", Models: []string{}, Metadata: map[string]any{}}
		must(t, st.CreateKey(ctx, empty))
		got, err = st.GetKey(ctx, "h-empty")
		must(t, err)
		if got.Models == nil || len(got.Models) != 0 || got.Metadata == nil {
			t.Fatalf("empty slice/map did not round-trip: %+v", got)
		}

		mustConflict(t, st.CreateKey(ctx, fullKey("h-full")))
		_, err = st.GetKey(ctx, "nope")
		mustNotFound(t, err)

		// Update everything mutable; spend/total_spend/last_used_at/created_* must survive.
		upd := &core.KeyRecord{
			Hash: "h-full", Prefix: "sk-new", Alias: "new-alias", TeamID: "team-b", UserID: "user-b", Role: core.RoleAdmin,
			Models: nil, MaxBudget: nil, BudgetDuration: "", BudgetResetAt: nil, RPM: 1, TPM: 2, MaxParallel: 3,
			ExpiresAt: nil, Blocked: false, CNOnly: false, AllowedIPs: nil, Guardrails: []string{"g"},
			Metadata: map[string]any{"k": "v"},
			// These must be ignored:
			Spend: 999, TotalSpend: 999, CreatedAt: base.Add(time.Hour), CreatedBy: "evil", LastUsedAt: nil,
		}
		must(t, st.UpdateKey(ctx, upd))
		got, err = st.GetKey(ctx, "h-full")
		must(t, err)
		want := *upd
		want.Spend, want.TotalSpend, want.CreatedAt, want.CreatedBy, want.LastUsedAt = full.Spend, full.TotalSpend, full.CreatedAt, full.CreatedBy, full.LastUsedAt
		mustEqual(t, "updated key", got, &want)

		// Updating with identical values is still a success (MySQL reports 0 affected rows).
		must(t, st.UpdateKey(ctx, upd))
		mustNotFound(t, st.UpdateKey(ctx, &core.KeyRecord{Hash: "nope"}))

		must(t, st.DeleteKey(ctx, "h-full"))
		_, err = st.GetKey(ctx, "h-full")
		mustNotFound(t, err)
		mustNotFound(t, st.DeleteKey(ctx, "h-full"))
	})

	run("ListKeys", func(t *testing.T) {
		for i := 0; i < 7; i++ {
			k := &core.KeyRecord{Hash: fmt.Sprintf("h%d", i), Alias: fmt.Sprintf("Alpha-%d", i), Prefix: fmt.Sprintf("sk-p%d", i),
				TeamID: "ta", UserID: "ua", CreatedAt: base.Add(time.Duration(i) * time.Minute)}
			if i >= 5 {
				k.TeamID, k.UserID = "tb", "ub"
			}
			must(t, st.CreateKey(ctx, k))
		}
		must(t, st.CreateKey(ctx, &core.KeyRecord{Hash: "hw", Alias: "100%_done", Prefix: "sk-wild", CreatedAt: base.Add(-time.Hour)}))

		keys, total, err := st.ListKeys(ctx, core.KeyFilter{})
		must(t, err)
		if total != 8 || len(keys) != 8 {
			t.Fatalf("all: total=%d len=%d", total, len(keys))
		}
		if keys[0].Hash != "h6" || keys[7].Hash != "hw" {
			t.Fatalf("want newest first, got %s .. %s", keys[0].Hash, keys[7].Hash)
		}

		keys, total, err = st.ListKeys(ctx, core.KeyFilter{TeamID: "ta", Page: core.Page{Limit: 2, Offset: 1}})
		must(t, err)
		if total != 5 || len(keys) != 2 || keys[0].Hash != "h3" || keys[1].Hash != "h2" {
			t.Fatalf("team page: total=%d keys=%v", total, hashes(keys))
		}
		_, total, err = st.ListKeys(ctx, core.KeyFilter{UserID: "ub"})
		must(t, err)
		if total != 2 {
			t.Fatalf("user filter total=%d", total)
		}
		keys, total, err = st.ListKeys(ctx, core.KeyFilter{TeamID: "ta", Page: core.Page{Limit: 10, Offset: 99}})
		must(t, err)
		if total != 5 || len(keys) != 0 {
			t.Fatalf("offset past end: total=%d len=%d", total, len(keys))
		}

		for search, want := range map[string]int{
			"alpha":                        7, // case-insensitive alias match
			"sk-p3":                        1, // prefix match
			"LPHA-4":                       1,
			"%":                            1, // wildcards are literals
			"_":                            1,
			"0%_d":                         1,
			"a%a":                          0,
			"zzz":                          0,
			"'; DROP TABLE stllm_keys; --": 0,
		} {
			_, total, err := st.ListKeys(ctx, core.KeyFilter{Search: search})
			must(t, err)
			if total != want {
				t.Fatalf("search %q: total=%d want %d", search, total, want)
			}
		}

		// Default limit 50, cap 1000.
		if l, o := normPage(core.Page{}); l != 50 || o != 0 {
			t.Fatalf("default page = %d,%d", l, o)
		}
		if l, o := normPage(core.Page{Limit: 5000, Offset: -3}); l != 1000 || o != 0 {
			t.Fatalf("capped page = %d,%d", l, o)
		}
	})

	run("TeamCRUD", func(t *testing.T) {
		full := &core.TeamRecord{ID: "t-full", Alias: "平台部", Models: []string{"m1"}, MaxBudget: ptr(1000.0), BudgetDuration: "1mo",
			BudgetResetAt: ptr(base), Spend: 2, TotalSpend: 4, RPM: 10, TPM: 20, Blocked: true, CNOnly: true,
			Metadata: map[string]any{"cost_center": "CC-1"}, CreatedAt: base}
		must(t, st.CreateTeam(ctx, full))
		got, err := st.GetTeam(ctx, "t-full")
		must(t, err)
		mustEqual(t, "team", got, full)
		mustConflict(t, st.CreateTeam(ctx, full))

		minimal := &core.TeamRecord{ID: "t-min", CreatedAt: base.Add(time.Minute)}
		must(t, st.CreateTeam(ctx, minimal))
		got, err = st.GetTeam(ctx, "t-min")
		must(t, err)
		mustEqual(t, "minimal team", got, minimal)

		upd := &core.TeamRecord{ID: "t-full", Alias: "x", Spend: 77, TotalSpend: 77, CreatedAt: base.Add(time.Hour)}
		must(t, st.UpdateTeam(ctx, upd))
		must(t, st.UpdateTeam(ctx, upd))
		got, err = st.GetTeam(ctx, "t-full")
		must(t, err)
		mustEqual(t, "updated team", got, &core.TeamRecord{ID: "t-full", Alias: "x", Spend: 2, TotalSpend: 4, CreatedAt: base})
		mustNotFound(t, st.UpdateTeam(ctx, &core.TeamRecord{ID: "nope"}))

		teams, total, err := st.ListTeams(ctx, core.Page{Limit: 1})
		must(t, err)
		if total != 2 || len(teams) != 1 || teams[0].ID != "t-min" {
			t.Fatalf("list teams: total=%d %+v", total, teams)
		}
		teams, _, err = st.ListTeams(ctx, core.Page{Limit: 1, Offset: 1})
		must(t, err)
		if len(teams) != 1 || teams[0].ID != "t-full" {
			t.Fatalf("list teams page 2: %+v", teams)
		}

		must(t, st.DeleteTeam(ctx, "t-min"))
		mustNotFound(t, st.DeleteTeam(ctx, "t-min"))
		_, err = st.GetTeam(ctx, "t-min")
		mustNotFound(t, err)
	})

	run("UserCRUD", func(t *testing.T) {
		full := &core.UserRecord{ID: "u-full", Alias: "张三", Email: "zhangsan@example.com", TeamID: "t1", MaxBudget: ptr(50.5),
			BudgetDuration: "7d", BudgetResetAt: ptr(base), Spend: 1, TotalSpend: 3, Blocked: true,
			Metadata: map[string]any{"level": "P7"}, CreatedAt: base}
		must(t, st.CreateUser(ctx, full))
		got, err := st.GetUser(ctx, "u-full")
		must(t, err)
		mustEqual(t, "user", got, full)
		mustConflict(t, st.CreateUser(ctx, full))

		minimal := &core.UserRecord{ID: "u-min", CreatedAt: base.Add(time.Minute)}
		must(t, st.CreateUser(ctx, minimal))
		got, err = st.GetUser(ctx, "u-min")
		must(t, err)
		mustEqual(t, "minimal user", got, minimal)

		upd := &core.UserRecord{ID: "u-full", Alias: "李四", Email: "lisi@example.com", TeamID: "t2", Spend: 77, TotalSpend: 77}
		must(t, st.UpdateUser(ctx, upd))
		must(t, st.UpdateUser(ctx, upd))
		got, err = st.GetUser(ctx, "u-full")
		must(t, err)
		mustEqual(t, "updated user", got, &core.UserRecord{ID: "u-full", Alias: "李四", Email: "lisi@example.com", TeamID: "t2", Spend: 1, TotalSpend: 3, CreatedAt: base})
		mustNotFound(t, st.UpdateUser(ctx, &core.UserRecord{ID: "nope"}))

		users, total, err := st.ListUsers(ctx, core.Page{})
		must(t, err)
		if total != 2 || len(users) != 2 || users[0].ID != "u-min" {
			t.Fatalf("list users: total=%d %+v", total, users)
		}
		must(t, st.DeleteUser(ctx, "u-min"))
		mustNotFound(t, st.DeleteUser(ctx, "u-min"))
		_, err = st.GetUser(ctx, "u-min")
		mustNotFound(t, err)
	})

	run("ResetBudget", func(t *testing.T) {
		now := base.Add(time.Hour)
		next := now.Add(24 * time.Hour)
		must(t, st.CreateKey(ctx, &core.KeyRecord{Hash: "due", Spend: 5, TotalSpend: 9, BudgetResetAt: ptr(base)}))
		must(t, st.CreateKey(ctx, &core.KeyRecord{Hash: "notdue", Spend: 5, TotalSpend: 9, BudgetResetAt: ptr(now.Add(time.Minute))}))
		must(t, st.CreateKey(ctx, &core.KeyRecord{Hash: "null", Spend: 5, TotalSpend: 9}))
		must(t, st.CreateTeam(ctx, &core.TeamRecord{ID: "t", Spend: 5, TotalSpend: 9, BudgetResetAt: ptr(now)}))
		must(t, st.CreateUser(ctx, &core.UserRecord{ID: "u", Spend: 5, TotalSpend: 9, BudgetResetAt: ptr(base)}))

		must(t, st.ResetBudget(ctx, "key", "due", now, next))
		k, _ := st.GetKey(ctx, "due")
		if k.Spend != 0 || k.TotalSpend != 9 || !k.BudgetResetAt.Equal(next) {
			t.Fatalf("due key not reset: %+v", k)
		}
		// Second replica with the same "now": CAS must lose and leave new spend alone.
		must(t, st.WriteSpend(ctx, nil, []core.SpendDelta{{KeyHash: "due", Cost: 2, At: now}}))
		must(t, st.ResetBudget(ctx, "key", "due", now, next.Add(time.Hour)))
		k, _ = st.GetKey(ctx, "due")
		if k.Spend != 2 || !k.BudgetResetAt.Equal(next) {
			t.Fatalf("CAS did not hold: %+v", k)
		}

		must(t, st.ResetBudget(ctx, "key", "notdue", now, next))
		k, _ = st.GetKey(ctx, "notdue")
		if k.Spend != 5 || !k.BudgetResetAt.Equal(now.Add(time.Minute)) {
			t.Fatalf("not-due key was reset: %+v", k)
		}
		must(t, st.ResetBudget(ctx, "key", "null", now, next))
		k, _ = st.GetKey(ctx, "null")
		if k.Spend != 0 || k.BudgetResetAt == nil || !k.BudgetResetAt.Equal(next) {
			t.Fatalf("null reset_at key not reset: %+v", k)
		}

		must(t, st.ResetBudget(ctx, "team", "t", now, next)) // reset_at == now is due
		tm, _ := st.GetTeam(ctx, "t")
		if tm.Spend != 0 || tm.TotalSpend != 9 || !tm.BudgetResetAt.Equal(next) {
			t.Fatalf("team not reset: %+v", tm)
		}
		must(t, st.ResetBudget(ctx, "user", "u", now, next))
		u, _ := st.GetUser(ctx, "u")
		if u.Spend != 0 || u.TotalSpend != 9 || !u.BudgetResetAt.Equal(next) {
			t.Fatalf("user not reset: %+v", u)
		}

		mustNotFound(t, st.ResetBudget(ctx, "key", "nope", now, next))
		if err := st.ResetBudget(ctx, "keys; DROP TABLE stllm_keys", "due", now, next); err == nil {
			t.Fatal("invalid entity must be rejected")
		}

		// Concurrent replicas: exactly one reset wins, the stored next is one of the candidates.
		must(t, st.CreateKey(ctx, &core.KeyRecord{Hash: "race", Spend: 5, BudgetResetAt: ptr(base)}))
		var wg sync.WaitGroup
		for i := 0; i < 8; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := st.ResetBudget(ctx, "key", "race", now, next); err != nil {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
		k, _ = st.GetKey(ctx, "race")
		if k.Spend != 0 || !k.BudgetResetAt.Equal(next) {
			t.Fatalf("race key: %+v", k)
		}
	})

	run("WriteSpend", func(t *testing.T) {
		must(t, st.CreateKey(ctx, &core.KeyRecord{Hash: "k1", Spend: 1, TotalSpend: 10}))
		must(t, st.CreateKey(ctx, &core.KeyRecord{Hash: "k2"}))
		must(t, st.CreateTeam(ctx, &core.TeamRecord{ID: "t1"}))
		must(t, st.CreateUser(ctx, &core.UserRecord{ID: "u1"}))
		must(t, st.WriteSpend(ctx, nil, nil))

		t1, t2 := base.Add(time.Minute), base.Add(2*time.Minute)
		full := core.SpendLog{
			RequestID: "r-full", StartTime: base, EndTime: base.Add(1500 * time.Millisecond), Day: "2026-03-01",
			KeyHash: "k1", KeyAlias: "alias", TeamID: "t1", UserID: "u1", EndUser: "eu", Endpoint: core.EndpointChat,
			ModelGroup: "g", DeploymentID: "d", Provider: "p", UpstreamModel: "um", PromptTokens: 1, CompletionTokens: 2,
			CacheReadTokens: 3, TotalTokens: 4, Cost: 0.125, Status: "failure", HTTPStatus: 502, ErrorCode: core.CodeUpstreamError,
			ErrorMessage: "上游错误 " + strings.Repeat("x", 600), LatencyMs: 1500, TTFTMs: 300, Stream: true, CacheHit: true, Attempts: 3,
			FallbackFrom: "orig", ClientIP: "10.1.2.3", UserAgent: "ua/1.0", Tags: []string{"a", "b"},
			RequestBody: `{"messages":[{"role":"user","content":"你好"}]}`, ResponseBody: strings.Repeat("r", 70000),
		}
		logs := []core.SpendLog{full, mkLog("r2", t1), mkLog("r3", t2)}
		deltas := []core.SpendDelta{
			{RequestID: "r-full", KeyHash: "k1", TeamID: "t1", UserID: "u1", Cost: 0.125, At: t1},
			{RequestID: "r2", KeyHash: "k1", TeamID: "t1", UserID: "u1", Cost: 0.5, At: t2},
			{RequestID: "r3", KeyHash: "k1", TeamID: "t1", Cost: 0.5, At: base}, // older At must not move last_used_at back
			{RequestID: "r3", KeyHash: "k2", Cost: 0, At: t1},                   // zero cost still marks the key as used
			{RequestID: "r3", KeyHash: "ghost", TeamID: "ghost", UserID: "ghost", Cost: 1, At: t1},
			{RequestID: "r3", Cost: 5, At: t1},                            // all ids empty: skipped
			{RequestID: "not-in-batch", KeyHash: "k1", Cost: 100, At: t1}, // linked to a row this call does not insert
		}
		must(t, st.WriteSpend(ctx, logs, deltas))

		check := func(stage string) {
			t.Helper()
			k, err := st.GetKey(ctx, "k1")
			must(t, err)
			if k.Spend != 2.125 || k.TotalSpend != 11.125 || k.LastUsedAt == nil || !k.LastUsedAt.Equal(t2) {
				t.Fatalf("%s: k1 = spend %v total %v last %v", stage, k.Spend, k.TotalSpend, k.LastUsedAt)
			}
			k2, _ := st.GetKey(ctx, "k2")
			if k2.Spend != 0 || k2.LastUsedAt == nil || !k2.LastUsedAt.Equal(t1) {
				t.Fatalf("%s: k2 = %+v", stage, k2)
			}
			tm, _ := st.GetTeam(ctx, "t1")
			if tm.Spend != 1.125 || tm.TotalSpend != 1.125 {
				t.Fatalf("%s: team = %+v", stage, tm)
			}
			u, _ := st.GetUser(ctx, "u1")
			if u.Spend != 0.625 || u.TotalSpend != 0.625 {
				t.Fatalf("%s: user = %+v", stage, u)
			}
			_, total, err := st.QueryLogs(ctx, core.LogFilter{})
			must(t, err)
			if total != 3 {
				t.Fatalf("%s: %d log rows", stage, total)
			}
		}
		check("first write")

		// Full round-trip of every log column.
		got, total, err := st.QueryLogs(ctx, core.LogFilter{RequestID: "r-full"})
		must(t, err)
		if total != 1 || len(got) != 1 {
			t.Fatalf("request id filter: total=%d", total)
		}
		mustEqual(t, "full log", got[0], full)

		// Retried batch: every row is a duplicate, deltas must not be applied again.
		must(t, st.WriteSpend(ctx, logs, deltas))
		check("retry")

		// Duplicate ids inside one batch collapse to a single row and a single charge.
		dup := mkLog("r-dup", t2)
		dupDelta := core.SpendDelta{RequestID: "r-dup", KeyHash: "k1", Cost: 0.25, At: t2}
		must(t, st.WriteSpend(ctx, []core.SpendLog{dup, dup}, []core.SpendDelta{dupDelta, dupDelta}))
		if _, total, _ := st.QueryLogs(ctx, core.LogFilter{RequestID: "r-dup"}); total != 1 {
			t.Fatalf("in-batch duplicate rows: %d", total)
		}
		k, _ := st.GetKey(ctx, "k1")
		if k.Spend != 2.375 {
			t.Fatalf("in-batch duplicate charged %v, want 2.375", k.Spend)
		}

		// Mixed batch: only the delta of the new row (r4) is charged.
		must(t, st.WriteSpend(ctx, []core.SpendLog{mkLog("r2", t1), mkLog("r4", t2)}, []core.SpendDelta{
			{RequestID: "r2", KeyHash: "k1", Cost: 50, At: t2},
			{RequestID: "r4", KeyHash: "k1", Cost: 0.75, At: t2},
		}))
		k, _ = st.GetKey(ctx, "k1")
		if k.Spend != 3.125 {
			t.Fatalf("mixed batch spend = %v", k.Spend)
		}

		// Hostile strings must not fail the batch on any backend.
		bad := mkLog("r-bad", t2)
		bad.ErrorMessage = "nul\x00byte and bad utf8 \xff\xfe"
		bad.UserAgent = strings.Repeat("u", 5000)
		bad.EndUser = strings.Repeat("长", 400)
		bad.Cost = math.NaN()
		must(t, st.WriteSpend(ctx, []core.SpendLog{bad}, []core.SpendDelta{{KeyHash: "k1", Cost: math.Inf(1), At: t2}}))
		got, _, err = st.QueryLogs(ctx, core.LogFilter{RequestID: "r-bad"})
		must(t, err)
		if len(got) != 1 || strings.ContainsRune(got[0].ErrorMessage, 0) || len([]rune(got[0].EndUser)) != maxStr ||
			len(got[0].UserAgent) != 5000 || got[0].Cost != 0 {
			t.Fatalf("sanitized log = %+v", got)
		}
		k, _ = st.GetKey(ctx, "k1")
		if k.Spend != 3.125 {
			t.Fatalf("non-finite delta changed spend: %v", k.Spend)
		}

		// Large batch crosses the multi-row insert chunk boundary.
		big := make([]core.SpendLog, 0, 2*insertChunk+37)
		for i := 0; i < cap(big); i++ {
			big = append(big, mkLog(fmt.Sprintf("big-%d", i), t2))
		}
		must(t, st.WriteSpend(ctx, big, nil))
		if _, total, _ := st.QueryLogs(ctx, core.LogFilter{Start: t2, Status: "success", ModelGroup: "deepseek-chat"}); total != len(big)+4 {
			t.Fatalf("big batch rows = %d", total)
		}
	})

	run("WriteSpendConcurrent", func(t *testing.T) {
		const workers, batches, rows = 16, 10, 5
		for i := 0; i < 4; i++ {
			must(t, st.CreateKey(ctx, &core.KeyRecord{Hash: fmt.Sprintf("ck%d", i)}))
		}
		must(t, st.CreateTeam(ctx, &core.TeamRecord{ID: "ct"}))
		must(t, st.CreateUser(ctx, &core.UserRecord{ID: "cu"}))

		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				for b := 0; b < batches; b++ {
					logs := make([]core.SpendLog, rows)
					deltas := make([]core.SpendDelta, rows)
					for r := 0; r < rows; r++ {
						// Each worker touches the keys in a different order to provoke lock-order problems.
						key := fmt.Sprintf("ck%d", (w+r)%4)
						logs[r] = mkLog(fmt.Sprintf("c-%d-%d-%d", w, b, r), base)
						logs[r].KeyHash = key
						deltas[r] = core.SpendDelta{RequestID: logs[r].RequestID, KeyHash: key, TeamID: "ct", UserID: "cu", Cost: 0.25, At: base}
					}
					if err := st.WriteSpend(ctx, logs, deltas); err != nil {
						t.Errorf("worker %d: %v", w, err)
						return
					}
					// Replay the same batch: must be a no-op.
					if err := st.WriteSpend(ctx, logs, deltas); err != nil {
						t.Errorf("worker %d replay: %v", w, err)
						return
					}
				}
			}(w)
		}
		wg.Wait()
		if t.Failed() {
			return
		}
		const n = workers * batches * rows
		want := float64(n) * 0.25
		var keySum float64
		for i := 0; i < 4; i++ {
			k, err := st.GetKey(ctx, fmt.Sprintf("ck%d", i))
			must(t, err)
			if k.Spend != k.TotalSpend {
				t.Fatalf("key spend %v != total %v", k.Spend, k.TotalSpend)
			}
			keySum += k.Spend
		}
		tm, _ := st.GetTeam(ctx, "ct")
		u, _ := st.GetUser(ctx, "cu")
		if keySum != want || tm.Spend != want || tm.TotalSpend != want || u.Spend != want {
			t.Fatalf("spend: keys=%v team=%v user=%v want %v", keySum, tm.Spend, u.Spend, want)
		}
		_, total, err := st.QueryLogs(ctx, core.LogFilter{})
		must(t, err)
		if total != n {
			t.Fatalf("log rows = %d want %d", total, n)
		}
		sum, err := st.Summary(ctx, core.LogFilter{}, "")
		must(t, err)
		if len(sum) != 1 || sum[0].Requests != n || sum[0].Cost != float64(n)*0.5 {
			t.Fatalf("summary = %+v", sum)
		}
	})

	run("WriteSpendExactlyOnce", func(t *testing.T) {
		must(t, st.CreateKey(ctx, &core.KeyRecord{Hash: "k1"}))
		must(t, st.CreateTeam(ctx, &core.TeamRecord{ID: "t1"}))
		must(t, st.CreateUser(ctx, &core.UserRecord{ID: "u1"}))
		const n = 20
		logs := make([]core.SpendLog, n)
		deltas := make([]core.SpendDelta, n)
		for i := range logs {
			logs[i] = mkLog(fmt.Sprintf("x-%02d", i), base.Add(time.Duration(i)*time.Second))
			deltas[i] = core.SpendDelta{RequestID: logs[i].RequestID, KeyHash: "k1", TeamID: "t1", UserID: "u1", Cost: 0.25, At: logs[i].StartTime}
		}
		want := func(stage string, spend float64, rows int) {
			t.Helper()
			k, err := st.GetKey(ctx, "k1")
			must(t, err)
			tm, _ := st.GetTeam(ctx, "t1")
			u, _ := st.GetUser(ctx, "u1")
			if k.Spend != spend || k.TotalSpend != spend || tm.Spend != spend || tm.TotalSpend != spend || u.Spend != spend || u.TotalSpend != spend {
				t.Fatalf("%s: key=%v team=%v user=%v, want %v", stage, k.Spend, tm.Spend, u.Spend, spend)
			}
			if _, total, _ := st.QueryLogs(ctx, core.LogFilter{}); total != rows {
				t.Fatalf("%s: %d rows, want %d", stage, total, rows)
			}
		}

		// First half, then a batch that is half duplicates: only the new half is charged.
		must(t, st.WriteSpend(ctx, logs[:10], deltas[:10]))
		want("first half", 2.5, 10)
		must(t, st.WriteSpend(ctx, logs[5:15], deltas[5:15]))
		want("half duplicates", 3.75, 15)
		must(t, st.WriteSpend(ctx, logs[10:], deltas[10:]))
		want("rest", 5, 20)

		// Replay everything three times in different groupings and orders.
		for round, size := range []int{1, 3, 7} {
			for start := 0; start < n; start += size {
				end := min(start+size, n)
				ls, ds := append([]core.SpendLog(nil), logs[start:end]...), append([]core.SpendDelta(nil), deltas[start:end]...)
				if round == 1 { // deltas in reverse order of their rows
					for i, j := 0, len(ds)-1; i < j; i, j = i+1, j-1 {
						ds[i], ds[j] = ds[j], ds[i]
					}
				}
				must(t, st.WriteSpend(ctx, ls, ds))
			}
			want(fmt.Sprintf("replay grouping %d", size), 5, 20)
		}
		// Deltas replayed without their rows are linked to nothing new: ignored.
		must(t, st.WriteSpend(ctx, nil, deltas))
		want("deltas only", 5, 20)

		// Unlinked deltas always apply, with or without rows, even next to duplicates.
		must(t, st.WriteSpend(ctx, nil, []core.SpendDelta{{KeyHash: "k1", TeamID: "t1", UserID: "u1", Cost: 0.5, At: base}}))
		want("unlinked", 5.5, 20)
		must(t, st.WriteSpend(ctx, logs[:3], []core.SpendDelta{deltas[0], {KeyHash: "k1", TeamID: "t1", UserID: "u1", Cost: 0.5, At: base}}))
		want("unlinked beside duplicates", 6, 20)

		// Request ids are compared in their stored (normalized) form.
		long := strings.Repeat("r", 300)
		must(t, st.WriteSpend(ctx, []core.SpendLog{mkLog(long, base), mkLog("pad ", base)}, []core.SpendDelta{
			{RequestID: long, KeyHash: "k1", TeamID: "t1", UserID: "u1", Cost: 0.25, At: base},
			{RequestID: "pad ", KeyHash: "k1", TeamID: "t1", UserID: "u1", Cost: 0.25, At: base},
		}))
		want("normalized ids", 6.5, 22)
		must(t, st.WriteSpend(ctx, []core.SpendLog{mkLog(long, base), mkLog("pad", base)}, []core.SpendDelta{
			{RequestID: long, KeyHash: "k1", TeamID: "t1", UserID: "u1", Cost: 0.25, At: base},
			{RequestID: "pad", KeyHash: "k1", TeamID: "t1", UserID: "u1", Cost: 0.25, At: base},
		}))
		want("normalized ids replay", 6.5, 22)
	})

	run("WriteSpendConcurrentMixedDuplicates", func(t *testing.T) {
		// 16 goroutines write overlapping windows of ONE shared set of records, so the same
		// request ids race against each other from several writers at once. Every record must
		// be stored and charged exactly once.
		const workers, total, window = 16, 400, 25
		for i := 0; i < 4; i++ {
			must(t, st.CreateKey(ctx, &core.KeyRecord{Hash: fmt.Sprintf("mk%d", i)}))
		}
		must(t, st.CreateTeam(ctx, &core.TeamRecord{ID: "mt"}))
		must(t, st.CreateUser(ctx, &core.UserRecord{ID: "mu"}))
		logs := make([]core.SpendLog, total)
		deltas := make([]core.SpendDelta, total)
		for i := range logs {
			logs[i] = mkLog(fmt.Sprintf("m-%03d", i), base)
			logs[i].KeyHash = fmt.Sprintf("mk%d", i%4)
			deltas[i] = core.SpendDelta{RequestID: logs[i].RequestID, KeyHash: logs[i].KeyHash, TeamID: "mt", UserID: "mu", Cost: 0.25, At: base}
		}
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(w int) {
				defer wg.Done()
				// Each worker walks the whole set with its own offset and stride, so batches
				// of different workers overlap partially and in different groupings.
				step := window - w%5*3
				for start := -(w * 7 % step); start < total; start += step {
					lo, hi := max(start, 0), min(start+window, total)
					if err := st.WriteSpend(ctx, logs[lo:hi], deltas[lo:hi]); err != nil {
						t.Errorf("worker %d: %v", w, err)
						return
					}
				}
			}(w)
		}
		wg.Wait()
		if t.Failed() {
			return
		}
		want := float64(total) * 0.25
		var keySum float64
		for i := 0; i < 4; i++ {
			k, err := st.GetKey(ctx, fmt.Sprintf("mk%d", i))
			must(t, err)
			if k.Spend != want/4 || k.TotalSpend != want/4 {
				t.Fatalf("key mk%d spend=%v total=%v, want %v", i, k.Spend, k.TotalSpend, want/4)
			}
			keySum += k.Spend
		}
		tm, _ := st.GetTeam(ctx, "mt")
		u, _ := st.GetUser(ctx, "mu")
		if keySum != want || tm.Spend != want || tm.TotalSpend != want || u.Spend != want || u.TotalSpend != want {
			t.Fatalf("spend: keys=%v team=%v user=%v want %v", keySum, tm.Spend, u.Spend, want)
		}
		if _, n, _ := st.QueryLogs(ctx, core.LogFilter{}); n != total {
			t.Fatalf("log rows = %d want %d", n, total)
		}
	})

	run("SetSpend", func(t *testing.T) {
		must(t, st.CreateKey(ctx, &core.KeyRecord{Hash: "k", Spend: 5, TotalSpend: 9}))
		must(t, st.CreateTeam(ctx, &core.TeamRecord{ID: "t", Spend: 5, TotalSpend: 9}))
		must(t, st.CreateUser(ctx, &core.UserRecord{ID: "u", Spend: 5, TotalSpend: 9}))
		must(t, s.SetSpend(ctx, "key", "k", 1.5))
		must(t, s.SetSpend(ctx, "key", "k", 1.5)) // unchanged value is still a success
		must(t, s.SetSpend(ctx, "team", "t", 0))
		must(t, s.SetSpend(ctx, "user", "u", 2))
		k, _ := st.GetKey(ctx, "k")
		tm, _ := st.GetTeam(ctx, "t")
		u, _ := st.GetUser(ctx, "u")
		if k.Spend != 1.5 || k.TotalSpend != 9 || tm.Spend != 0 || tm.TotalSpend != 9 || u.Spend != 2 || u.TotalSpend != 9 {
			t.Fatalf("SetSpend: key=%v/%v team=%v/%v user=%v/%v", k.Spend, k.TotalSpend, tm.Spend, tm.TotalSpend, u.Spend, u.TotalSpend)
		}
		mustNotFound(t, s.SetSpend(ctx, "key", "nope", 1))
		if err := s.SetSpend(ctx, "model", "k", 1); err == nil {
			t.Fatal("invalid entity must be rejected")
		}
		if err := s.SetSpend(ctx, "key", "k", math.NaN()); err == nil {
			t.Fatal("NaN must be rejected")
		}
	})

	run("QueryLogsAndSummary", func(t *testing.T) {
		type spec struct {
			id, day, key, alias, team, user, model, provider, status string
			offMin                                                   int
			prompt, completion                                       int64
			cost                                                     float64
			latency                                                  int64
			hit                                                      bool
		}
		specs := []spec{
			{"q1", "2026-03-01", "ka", "alias-a", "t1", "u1", "gpt", "openai", "success", 0, 10, 5, 1.0, 100, false},
			{"q2", "2026-03-01", "ka", "alias-a", "t1", "u1", "gpt", "openai", "failure", 1, 20, 0, 0.0, 300, false},
			{"q3", "2026-03-01", "kb", "", "t1", "u2", "qwen", "dashscope", "success", 2, 30, 10, 2.0, 200, true},
			{"q4", "2026-03-02", "kb", "", "t2", "u2", "qwen", "dashscope", "blocked", 3, 0, 0, 0.0, 50, false},
			{"q5", "2026-03-02", "kc", "alias-c", "t2", "u3", "gpt", "azure", "success", 4, 40, 20, 4.0, 500, true},
			{"q6", "2026-03-03", "kc", "alias-c", "", "", "glm", "zhipu", "success", 5, 50, 25, 0.5, 500, false},
		}
		var logs []core.SpendLog
		for _, sp := range specs {
			at := base.Add(time.Duration(sp.offMin) * time.Minute)
			logs = append(logs, core.SpendLog{RequestID: sp.id, StartTime: at, EndTime: at, Day: sp.day, KeyHash: sp.key, KeyAlias: sp.alias,
				TeamID: sp.team, UserID: sp.user, ModelGroup: sp.model, Provider: sp.provider, Status: sp.status,
				PromptTokens: sp.prompt, CompletionTokens: sp.completion, TotalTokens: sp.prompt + sp.completion,
				Cost: sp.cost, LatencyMs: sp.latency, CacheHit: sp.hit})
		}
		must(t, st.WriteSpend(ctx, logs, nil))

		ids := func(f core.LogFilter) (string, int) {
			t.Helper()
			got, total, err := st.QueryLogs(ctx, f)
			must(t, err)
			var out []string
			for _, l := range got {
				out = append(out, l.RequestID)
			}
			return strings.Join(out, ","), total
		}
		for _, c := range []struct {
			name  string
			f     core.LogFilter
			ids   string
			total int
		}{
			{"all newest first", core.LogFilter{}, "q6,q5,q4,q3,q2,q1", 6},
			{"page", core.LogFilter{Page: core.Page{Limit: 2, Offset: 1}}, "q5,q4", 6},
			{"start inclusive", core.LogFilter{Start: base.Add(4 * time.Minute)}, "q6,q5", 2},
			{"end exclusive", core.LogFilter{End: base.Add(2 * time.Minute)}, "q2,q1", 2},
			{"range", core.LogFilter{Start: base.Add(time.Minute), End: base.Add(4 * time.Minute)}, "q4,q3,q2", 3},
			{"key", core.LogFilter{KeyHash: "kb"}, "q4,q3", 2},
			{"team", core.LogFilter{TeamID: "t1"}, "q3,q2,q1", 3},
			{"user", core.LogFilter{UserID: "u2"}, "q4,q3", 2},
			{"model", core.LogFilter{ModelGroup: "gpt"}, "q5,q2,q1", 3},
			{"status", core.LogFilter{Status: "success"}, "q6,q5,q3,q1", 4},
			{"request id", core.LogFilter{RequestID: "q4"}, "q4", 1},
			{"combined", core.LogFilter{TeamID: "t1", ModelGroup: "gpt", Status: "failure"}, "q2", 1},
			{"none", core.LogFilter{KeyHash: "' OR 1=1 --"}, "", 0},
		} {
			if got, total := ids(c.f); got != c.ids || total != c.total {
				t.Fatalf("QueryLogs %s: got %q total %d, want %q total %d", c.name, got, total, c.ids, c.total)
			}
		}

		sum := func(f core.LogFilter, groupBy string) []core.SummaryRow {
			t.Helper()
			rows, err := st.Summary(ctx, f, groupBy)
			must(t, err)
			return rows
		}
		mustEqual(t, "summary total", sum(core.LogFilter{}, ""), []core.SummaryRow{
			{Group: "", Requests: 6, Failures: 2, PromptTokens: 150, CompletionTokens: 60, TotalTokens: 210, Cost: 7.5, AvgLatencyMs: 275, CacheHits: 2},
		})
		mustEqual(t, "summary empty total", sum(core.LogFilter{KeyHash: "nobody"}, ""), []core.SummaryRow{{}})
		mustEqual(t, "summary empty group", sum(core.LogFilter{KeyHash: "nobody"}, "day"), []core.SummaryRow{})
		mustEqual(t, "summary day", sum(core.LogFilter{}, "day"), []core.SummaryRow{
			{Group: "2026-03-01", Requests: 3, Failures: 1, PromptTokens: 60, CompletionTokens: 15, TotalTokens: 75, Cost: 3, AvgLatencyMs: 200, CacheHits: 1},
			{Group: "2026-03-02", Requests: 2, Failures: 1, PromptTokens: 40, CompletionTokens: 20, TotalTokens: 60, Cost: 4, AvgLatencyMs: 275, CacheHits: 1},
			{Group: "2026-03-03", Requests: 1, Failures: 0, PromptTokens: 50, CompletionTokens: 25, TotalTokens: 75, Cost: 0.5, AvgLatencyMs: 500, CacheHits: 0},
		})
		mustEqual(t, "summary model", sum(core.LogFilter{}, "model"), []core.SummaryRow{
			{Group: "gpt", Requests: 3, Failures: 1, PromptTokens: 70, CompletionTokens: 25, TotalTokens: 95, Cost: 5, AvgLatencyMs: 300, CacheHits: 1},
			{Group: "qwen", Requests: 2, Failures: 1, PromptTokens: 30, CompletionTokens: 10, TotalTokens: 40, Cost: 2, AvgLatencyMs: 125, CacheHits: 1},
			{Group: "glm", Requests: 1, Failures: 0, PromptTokens: 50, CompletionTokens: 25, TotalTokens: 75, Cost: 0.5, AvgLatencyMs: 500, CacheHits: 0},
		})
		// key: alias when present, else hash.
		mustEqual(t, "summary key", sum(core.LogFilter{}, "key"), []core.SummaryRow{
			{Group: "alias-c", Requests: 2, Failures: 0, PromptTokens: 90, CompletionTokens: 45, TotalTokens: 135, Cost: 4.5, AvgLatencyMs: 500, CacheHits: 1},
			{Group: "kb", Requests: 2, Failures: 1, PromptTokens: 30, CompletionTokens: 10, TotalTokens: 40, Cost: 2, AvgLatencyMs: 125, CacheHits: 1},
			{Group: "alias-a", Requests: 2, Failures: 1, PromptTokens: 30, CompletionTokens: 5, TotalTokens: 35, Cost: 1, AvgLatencyMs: 200, CacheHits: 0},
		})
		mustEqual(t, "summary team", sum(core.LogFilter{}, "team"), []core.SummaryRow{
			{Group: "t2", Requests: 2, Failures: 1, PromptTokens: 40, CompletionTokens: 20, TotalTokens: 60, Cost: 4, AvgLatencyMs: 275, CacheHits: 1},
			{Group: "t1", Requests: 3, Failures: 1, PromptTokens: 60, CompletionTokens: 15, TotalTokens: 75, Cost: 3, AvgLatencyMs: 200, CacheHits: 1},
			{Group: "", Requests: 1, Failures: 0, PromptTokens: 50, CompletionTokens: 25, TotalTokens: 75, Cost: 0.5, AvgLatencyMs: 500, CacheHits: 0},
		})
		mustEqual(t, "summary user", sum(core.LogFilter{}, "user"), []core.SummaryRow{
			{Group: "u3", Requests: 1, Failures: 0, PromptTokens: 40, CompletionTokens: 20, TotalTokens: 60, Cost: 4, AvgLatencyMs: 500, CacheHits: 1},
			{Group: "u2", Requests: 2, Failures: 1, PromptTokens: 30, CompletionTokens: 10, TotalTokens: 40, Cost: 2, AvgLatencyMs: 125, CacheHits: 1},
			{Group: "u1", Requests: 2, Failures: 1, PromptTokens: 30, CompletionTokens: 5, TotalTokens: 35, Cost: 1, AvgLatencyMs: 200, CacheHits: 0},
			{Group: "", Requests: 1, Failures: 0, PromptTokens: 50, CompletionTokens: 25, TotalTokens: 75, Cost: 0.5, AvgLatencyMs: 500, CacheHits: 0},
		})
		mustEqual(t, "summary provider", sum(core.LogFilter{}, "provider"), []core.SummaryRow{
			{Group: "azure", Requests: 1, Failures: 0, PromptTokens: 40, CompletionTokens: 20, TotalTokens: 60, Cost: 4, AvgLatencyMs: 500, CacheHits: 1},
			{Group: "dashscope", Requests: 2, Failures: 1, PromptTokens: 30, CompletionTokens: 10, TotalTokens: 40, Cost: 2, AvgLatencyMs: 125, CacheHits: 1},
			{Group: "openai", Requests: 2, Failures: 1, PromptTokens: 30, CompletionTokens: 5, TotalTokens: 35, Cost: 1, AvgLatencyMs: 200, CacheHits: 0},
			{Group: "zhipu", Requests: 1, Failures: 0, PromptTokens: 50, CompletionTokens: 25, TotalTokens: 75, Cost: 0.5, AvgLatencyMs: 500, CacheHits: 0},
		})
		// Filter + grouping together.
		mustEqual(t, "summary filtered", sum(core.LogFilter{TeamID: "t1", Start: base.Add(time.Minute)}, "model"), []core.SummaryRow{
			{Group: "qwen", Requests: 1, Failures: 0, PromptTokens: 30, CompletionTokens: 10, TotalTokens: 40, Cost: 2, AvgLatencyMs: 200, CacheHits: 1},
			{Group: "gpt", Requests: 1, Failures: 1, PromptTokens: 20, CompletionTokens: 0, TotalTokens: 20, Cost: 0, AvgLatencyMs: 300, CacheHits: 0},
		})

		var ce *core.Error
		if _, err := st.Summary(ctx, core.LogFilter{}, "request_id; DROP TABLE stllm_spend_logs"); !errors.As(err, &ce) || ce.Status != http.StatusBadRequest {
			t.Fatalf("groupBy outside whitelist must be a 400, got %v", err)
		}
	})

	run("AuditAndPurge", func(t *testing.T) {
		full := &core.AuditLog{ID: "a1", Time: base, Actor: "master", Action: "key.create", TargetType: "key", TargetID: "h1",
			Detail: map[string]any{"alias": "研发", "n": float64(1)}, ClientIP: "10.0.0.1", Success: true}
		must(t, st.InsertAudit(ctx, full))
		mustConflict(t, st.InsertAudit(ctx, full))
		auto := &core.AuditLog{Actor: "alice", Action: "key.delete"}
		must(t, st.InsertAudit(ctx, auto))
		if auto.ID == "" || auto.Time.IsZero() {
			t.Fatalf("InsertAudit must default ID/Time: %+v", auto)
		}
		must(t, st.InsertAudit(ctx, &core.AuditLog{ID: "a3", Time: base.Add(time.Minute), Actor: "alice", Action: "key.create"}))

		got, total, err := st.QueryAudit(ctx, core.AuditFilter{})
		must(t, err)
		if total != 3 || len(got) != 3 || got[0].ID != auto.ID || got[2].ID != "a1" {
			t.Fatalf("audit newest first: total=%d %+v", total, got)
		}
		mustEqual(t, "audit round-trip", got[2], *full)
		mustEqual(t, "audit defaults", got[0], *auto)

		for _, c := range []struct {
			f     core.AuditFilter
			total int
		}{
			{core.AuditFilter{Actor: "alice"}, 2},
			{core.AuditFilter{Action: "key.create"}, 2},
			{core.AuditFilter{Actor: "alice", Action: "key.create"}, 1},
			{core.AuditFilter{Start: base, End: base.Add(time.Minute)}, 1},
			{core.AuditFilter{Start: base.Add(time.Minute)}, 2},
			{core.AuditFilter{Actor: "nobody"}, 0},
		} {
			_, total, err := st.QueryAudit(ctx, c.f)
			must(t, err)
			if total != c.total {
				t.Fatalf("audit filter %+v: total=%d want %d", c.f, total, c.total)
			}
		}
		got, total, err = st.QueryAudit(ctx, core.AuditFilter{Page: core.Page{Limit: 1, Offset: 1}})
		must(t, err)
		if total != 3 || len(got) != 1 || got[0].ID != "a3" {
			t.Fatalf("audit page: total=%d %+v", total, got)
		}

		// Purge: more old rows than one chunk, plus rows that must survive.
		cutoff := base.Add(time.Hour)
		const old = purgeChunk*2 + 123
		logs := make([]core.SpendLog, 0, old+10)
		for i := 0; i < old; i++ {
			logs = append(logs, mkLog(fmt.Sprintf("old-%d", i), base.Add(time.Duration(i)*time.Millisecond)))
		}
		for i := 0; i < 10; i++ {
			logs = append(logs, mkLog(fmt.Sprintf("new-%d", i), cutoff.Add(time.Duration(i)*time.Millisecond)))
		}
		must(t, st.WriteSpend(ctx, logs, nil))

		n, err := st.Purge(ctx, time.Time{}, time.Time{})
		must(t, err)
		if n != 0 {
			t.Fatalf("zero cutoffs purged %d rows", n)
		}
		n, err = st.Purge(ctx, cutoff, time.Time{})
		must(t, err)
		if n != old {
			t.Fatalf("purged %d spend logs, want %d", n, old)
		}
		if _, total, _ := st.QueryLogs(ctx, core.LogFilter{}); total != 10 {
			t.Fatalf("%d spend logs survived, want 10", total)
		}
		if _, total, _ := st.QueryAudit(ctx, core.AuditFilter{}); total != 3 {
			t.Fatalf("audit rows touched by log purge: %d", total)
		}
		n, err = st.Purge(ctx, time.Time{}, base.Add(time.Minute))
		must(t, err)
		if n != 1 {
			t.Fatalf("purged %d audit rows, want 1", n)
		}
		n, err = st.Purge(ctx, cutoff.Add(time.Hour), time.Now().Add(time.Hour))
		must(t, err)
		if n != 12 {
			t.Fatalf("combined purge removed %d rows, want 12", n)
		}
	})

	run("Models", func(t *testing.T) {
		list, err := st.ListModels(ctx)
		must(t, err)
		if len(list) != 0 {
			t.Fatalf("expected no models, got %d", len(list))
		}
		m1 := &core.ModelRecord{ID: "m1", ModelName: "deepseek-chat",
			Params:    map[string]any{"model": "deepseek/deepseek-chat", "api_key": "enc:abc", "rpm": float64(100)},
			Info:      map[string]any{"mode": "chat", "tags": []any{"cn"}},
			CreatedAt: base, UpdatedAt: base}
		m2 := &core.ModelRecord{ID: "m2", ModelName: "qwen-max", CreatedAt: base.Add(time.Minute), UpdatedAt: base.Add(time.Minute)}
		must(t, st.UpsertModel(ctx, m1))
		must(t, st.UpsertModel(ctx, m2))
		list, err = st.ListModels(ctx)
		must(t, err)
		mustEqual(t, "models", list, []core.ModelRecord{*m1, *m2})

		// Upsert replaces the definition but keeps the original created_at.
		repl := &core.ModelRecord{ID: "m1", ModelName: "deepseek-v3", Params: map[string]any{"model": "x"},
			CreatedAt: base.Add(time.Hour), UpdatedAt: base.Add(2 * time.Hour)}
		must(t, st.UpsertModel(ctx, repl))
		must(t, st.UpsertModel(ctx, repl)) // identical upsert is fine
		list, err = st.ListModels(ctx)
		must(t, err)
		want := *repl
		want.CreatedAt = base
		mustEqual(t, "models after upsert", list, []core.ModelRecord{want, *m2})

		auto := &core.ModelRecord{ID: "m3", ModelName: "auto"}
		must(t, st.UpsertModel(ctx, auto))
		if auto.CreatedAt.IsZero() || auto.UpdatedAt.IsZero() {
			t.Fatal("UpsertModel must default timestamps")
		}
		must(t, st.DeleteModel(ctx, "m1"))
		mustNotFound(t, st.DeleteModel(ctx, "m1"))
		list, _ = st.ListModels(ctx)
		if len(list) != 2 {
			t.Fatalf("models after delete: %d", len(list))
		}
	})

	run("TimePrecision", func(t *testing.T) {
		// Times are stored as UTC milliseconds regardless of the input zone / precision.
		loc := time.FixedZone("CST", 8*3600)
		in := time.Date(2026, 3, 1, 16, 0, 0, 123456789, loc)
		must(t, st.CreateKey(ctx, &core.KeyRecord{Hash: "tp", CreatedAt: in, ExpiresAt: &in}))
		k, err := st.GetKey(ctx, "tp")
		must(t, err)
		want := ts(in.UnixMilli())
		if !k.CreatedAt.Equal(want) || k.CreatedAt.Location() != time.UTC || !k.ExpiresAt.Equal(want) {
			t.Fatalf("time round-trip: %v / %v, want %v", k.CreatedAt, k.ExpiresAt, want)
		}
	})

	runIdentitySuite(t, s)
	runReportSuite(t, s)
	runBudgetSuite(t, s)
	runSessionSuite(t, s)
	runProjectSuite(t, s)
	runObjectMetaSuite(t, s)
}

func hashes(keys []core.KeyRecord) []string {
	out := make([]string, len(keys))
	for i, k := range keys {
		out[i] = k.Hash
	}
	return out
}
