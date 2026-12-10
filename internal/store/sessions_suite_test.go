package store

import (
	"context"
	"testing"
	"time"

	"stllm/internal/core"
)

// runSessionSuite covers the version-6 spend-log columns (session id, route info) and the session listing.
func runSessionSuite(t *testing.T, s *Store) {
	ctx := context.Background()
	t.Run("Sessions", func(t *testing.T) {
		wipe(t, s)
		mk := func(id, session string, at time.Time, cost float64, status string) core.SpendLog {
			l := mkLog(id, at)
			l.SessionID, l.Cost, l.Status = session, cost, status
			return l
		}
		logs := []core.SpendLog{
			mk("s-1", "sess-a", base, 0.5, "success"),
			mk("s-2", "sess-a", base.Add(time.Minute), 0.25, "failure"),
			mk("s-3", "sess-b", base.Add(2*time.Minute), 1, "success"),
			mk("s-4", "", base.Add(3*time.Minute), 4, "success"),
		}
		logs[2].KeyHash = "k2"
		logs[0].RouteInfo = "auto=smart;via=rule;target=deepseek-chat;reason=tokens"
		must(t, s.WriteSpend(ctx, logs, nil))
		must(t, s.WriteSpend(ctx, logs[:2], nil)) // replay: no duplicates

		got, total, err := s.QueryLogs(ctx, core.LogFilter{SessionID: "sess-a"})
		must(t, err)
		if total != 2 || len(got) != 2 || got[0].RequestID != "s-2" || got[1].SessionID != "sess-a" {
			t.Fatalf("logs of sess-a: total=%d %+v", total, got)
		}
		if got[1].RouteInfo != logs[0].RouteInfo {
			t.Fatalf("route info round trip: %q", got[1].RouteInfo)
		}
		rows, total, err := s.Sessions(ctx, core.LogFilter{})
		must(t, err)
		if total != 2 || len(rows) != 2 {
			t.Fatalf("sessions: total=%d %+v", total, rows)
		}
		if a, b := rows[1], rows[0]; b.SessionID != "sess-b" || a.SessionID != "sess-a" || a.Requests != 2 || a.Failures != 1 ||
			!near(a.Cost, 0.75) || a.TotalTokens != 60 || !a.FirstStart.Equal(base) || !a.LastStart.Equal(base.Add(time.Minute)) {
			t.Fatalf("session rows: %+v", rows)
		}
		rows, total, err = s.Sessions(ctx, core.LogFilter{KeyHash: "k2"})
		must(t, err)
		if total != 1 || rows[0].SessionID != "sess-b" {
			t.Fatalf("sessions of k2: total=%d %+v", total, rows)
		}
		rows, total, err = s.Sessions(ctx, core.LogFilter{Page: core.Page{Limit: 1, Offset: 1}})
		must(t, err)
		if total != 2 || len(rows) != 1 || rows[0].SessionID != "sess-a" {
			t.Fatalf("sessions page 2: total=%d %+v", total, rows)
		}
		if _, total, _ := s.Sessions(ctx, core.LogFilter{Start: base.Add(time.Hour)}); total != 0 {
			t.Fatalf("sessions after the window: %d", total)
		}
	})
}
