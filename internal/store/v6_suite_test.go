package store

import (
	"context"
	"testing"
)

// What migration version 6 adds to tables that existed before it (table, name), and the table it creates.
var (
	v6Indexes = [][2]string{
		{"stllm_spend_logs", "stllm_spend_logs_project_idx"}, {"stllm_spend_logs", "stllm_spend_logs_session_idx"},
		{"stllm_keys", "stllm_keys_project_idx"}, {"stllm_daily_spend", "stllm_daily_spend_project_idx"},
	}
	v6Columns = [][2]string{
		{"stllm_spend_logs", "project_id"}, {"stllm_spend_logs", "session_id"}, {"stllm_spend_logs", "route_info"},
		{"stllm_keys", "project_id"}, {"stllm_daily_spend", "project_id"},
	}
	v6Tables = []string{"stllm_projects"}
)

// dropV6Schema removes everything migration version 6 and the later versions added, so an upgrade test can rebuild an older schema.
// The caller is responsible for deleting the stllm_schema_migrations rows.
func dropV6Schema(t *testing.T, s *Store) {
	t.Helper()
	ctx := context.Background()
	exec := func(q string) {
		t.Helper()
		if _, err := s.w.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec("ALTER TABLE stllm_spend_logs DROP COLUMN extra") // migration version 7, which builds on version 6
	exec("ALTER TABLE stllm_objects DROP COLUMN meta")     // migration version 8
	for _, idx := range v6Indexes {
		if s.d == dialectMySQL {
			exec("DROP INDEX " + idx[1] + " ON " + idx[0])
		} else {
			exec("DROP INDEX " + idx[1])
		}
	}
	for _, col := range v6Columns {
		exec("ALTER TABLE " + col[0] + " DROP COLUMN " + col[1])
	}
	for _, tbl := range v6Tables {
		exec("DROP TABLE " + tbl)
	}
}
