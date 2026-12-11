package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

type migration struct {
	version int64
	stmts   []string
}

// migrations is append-only: never edit a released entry, add a new version instead.
// Every statement must be idempotent (IF NOT EXISTS) because MySQL DDL is not transactional
// and a crashed migration is re-run from its first statement.
var migrations = []migration{
	{version: 1, stmts: []string{
		`CREATE TABLE IF NOT EXISTS stllm_keys (
			key_hash {{str}} NOT NULL PRIMARY KEY,
			key_prefix {{str}} NOT NULL,
			key_alias {{str}} NOT NULL,
			team_id {{str}} NOT NULL,
			user_id {{str}} NOT NULL,
			role_name {{str}} NOT NULL,
			models {{text}} NOT NULL,
			max_budget DOUBLE PRECISION,
			budget_duration {{str}} NOT NULL,
			budget_reset_at BIGINT,
			spend DOUBLE PRECISION NOT NULL,
			total_spend DOUBLE PRECISION NOT NULL,
			rpm_limit BIGINT NOT NULL,
			tpm_limit BIGINT NOT NULL,
			max_parallel BIGINT NOT NULL,
			expires_at BIGINT,
			blocked SMALLINT NOT NULL,
			cn_only SMALLINT NOT NULL,
			allowed_ips {{text}} NOT NULL,
			guardrails {{text}} NOT NULL,
			metadata {{text}} NOT NULL,
			created_at BIGINT NOT NULL,
			created_by {{str}} NOT NULL,
			last_used_at BIGINT
		){{topt}}`,
		`CREATE INDEX {{ine}} stllm_keys_team_idx ON stllm_keys (team_id)`,
		`CREATE INDEX {{ine}} stllm_keys_user_idx ON stllm_keys (user_id)`,
		`CREATE INDEX {{ine}} stllm_keys_created_idx ON stllm_keys (created_at)`,

		`CREATE TABLE IF NOT EXISTS stllm_teams (
			team_id {{str}} NOT NULL PRIMARY KEY,
			team_alias {{str}} NOT NULL,
			models {{text}} NOT NULL,
			max_budget DOUBLE PRECISION,
			budget_duration {{str}} NOT NULL,
			budget_reset_at BIGINT,
			spend DOUBLE PRECISION NOT NULL,
			total_spend DOUBLE PRECISION NOT NULL,
			rpm_limit BIGINT NOT NULL,
			tpm_limit BIGINT NOT NULL,
			blocked SMALLINT NOT NULL,
			cn_only SMALLINT NOT NULL,
			metadata {{text}} NOT NULL,
			created_at BIGINT NOT NULL
		){{topt}}`,

		`CREATE TABLE IF NOT EXISTS stllm_users (
			user_id {{str}} NOT NULL PRIMARY KEY,
			user_alias {{str}} NOT NULL,
			email {{str}} NOT NULL,
			team_id {{str}} NOT NULL,
			max_budget DOUBLE PRECISION,
			budget_duration {{str}} NOT NULL,
			budget_reset_at BIGINT,
			spend DOUBLE PRECISION NOT NULL,
			total_spend DOUBLE PRECISION NOT NULL,
			blocked SMALLINT NOT NULL,
			metadata {{text}} NOT NULL,
			created_at BIGINT NOT NULL
		){{topt}}`,
		`CREATE INDEX {{ine}} stllm_users_team_idx ON stllm_users (team_id)`,

		`CREATE TABLE IF NOT EXISTS stllm_spend_logs (
			request_id {{str}} NOT NULL PRIMARY KEY,
			start_ms BIGINT NOT NULL,
			end_ms BIGINT NOT NULL,
			log_day {{str}} NOT NULL,
			key_hash {{str}} NOT NULL,
			key_alias {{str}} NOT NULL,
			team_id {{str}} NOT NULL,
			user_id {{str}} NOT NULL,
			end_user {{str}} NOT NULL,
			endpoint {{str}} NOT NULL,
			model_group {{str}} NOT NULL,
			deployment_id {{str}} NOT NULL,
			provider {{str}} NOT NULL,
			upstream_model {{str}} NOT NULL,
			prompt_tokens BIGINT NOT NULL,
			completion_tokens BIGINT NOT NULL,
			cache_read_tokens BIGINT NOT NULL,
			total_tokens BIGINT NOT NULL,
			cost DOUBLE PRECISION NOT NULL,
			req_status {{str}} NOT NULL,
			http_status BIGINT NOT NULL,
			error_code {{str}} NOT NULL,
			error_message {{text}} NOT NULL,
			latency_ms BIGINT NOT NULL,
			ttft_ms BIGINT NOT NULL,
			is_stream SMALLINT NOT NULL,
			cache_hit SMALLINT NOT NULL,
			attempts BIGINT NOT NULL,
			fallback_from {{str}} NOT NULL,
			client_ip {{str}} NOT NULL,
			user_agent {{text}} NOT NULL,
			tags {{text}} NOT NULL,
			request_body {{text}} NOT NULL,
			response_body {{text}} NOT NULL
		){{topt}}`,
		`CREATE INDEX {{ine}} stllm_spend_logs_start_idx ON stllm_spend_logs (start_ms)`,
		`CREATE INDEX {{ine}} stllm_spend_logs_key_idx ON stllm_spend_logs (key_hash, start_ms)`,
		`CREATE INDEX {{ine}} stllm_spend_logs_team_idx ON stllm_spend_logs (team_id, start_ms)`,
		`CREATE INDEX {{ine}} stllm_spend_logs_model_idx ON stllm_spend_logs (model_group, start_ms)`,
		`CREATE INDEX {{ine}} stllm_spend_logs_day_idx ON stllm_spend_logs (log_day)`,

		`CREATE TABLE IF NOT EXISTS stllm_audit_logs (
			audit_id {{str}} NOT NULL PRIMARY KEY,
			event_ms BIGINT NOT NULL,
			actor {{str}} NOT NULL,
			action_name {{str}} NOT NULL,
			target_type {{str}} NOT NULL,
			target_id {{str}} NOT NULL,
			detail {{text}} NOT NULL,
			client_ip {{str}} NOT NULL,
			succeeded SMALLINT NOT NULL
		){{topt}}`,
		`CREATE INDEX {{ine}} stllm_audit_logs_time_idx ON stllm_audit_logs (event_ms)`,

		`CREATE TABLE IF NOT EXISTS stllm_models (
			model_id {{str}} NOT NULL PRIMARY KEY,
			model_name {{str}} NOT NULL,
			params {{text}} NOT NULL,
			info {{text}} NOT NULL,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL
		){{topt}}`,
	}},
	// 2: team membership with per-member budgets, customers (end users), reusable budgets, key tombstones,
	// runtime model access groups and gateway settings.
	{version: 2, stmts: []string{
		`CREATE TABLE IF NOT EXISTS stllm_team_members (
			team_id {{str}} NOT NULL,
			user_id {{str}} NOT NULL,
			member_role {{str}} NOT NULL,
			max_budget DOUBLE PRECISION,
			budget_duration {{str}} NOT NULL,
			budget_reset_at BIGINT,
			spend DOUBLE PRECISION NOT NULL,
			total_spend DOUBLE PRECISION NOT NULL,
			created_at BIGINT NOT NULL,
			PRIMARY KEY (team_id, user_id)
		){{topt}}`,
		`CREATE INDEX {{ine}} stllm_team_members_user_idx ON stllm_team_members (user_id)`,

		`CREATE TABLE IF NOT EXISTS stllm_end_users (
			end_user_id {{str}} NOT NULL PRIMARY KEY,
			alias {{str}} NOT NULL,
			blocked SMALLINT NOT NULL,
			max_budget DOUBLE PRECISION,
			budget_duration {{str}} NOT NULL,
			budget_reset_at BIGINT,
			spend DOUBLE PRECISION NOT NULL,
			total_spend DOUBLE PRECISION NOT NULL,
			allowed_region {{str}} NOT NULL,
			default_model {{str}} NOT NULL,
			budget_id {{str}} NOT NULL,
			metadata {{text}} NOT NULL,
			created_at BIGINT NOT NULL
		){{topt}}`,
		`CREATE INDEX {{ine}} stllm_end_users_created_idx ON stllm_end_users (created_at)`,

		`CREATE TABLE IF NOT EXISTS stllm_budgets (
			budget_id {{str}} NOT NULL PRIMARY KEY,
			max_budget DOUBLE PRECISION,
			soft_budget DOUBLE PRECISION,
			budget_duration {{str}} NOT NULL,
			rpm_limit BIGINT NOT NULL,
			tpm_limit BIGINT NOT NULL,
			max_parallel BIGINT NOT NULL,
			model_max_budget {{text}} NOT NULL,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL,
			created_by {{str}} NOT NULL
		){{topt}}`,

		`CREATE TABLE IF NOT EXISTS stllm_deleted_keys (
			key_hash {{str}} NOT NULL PRIMARY KEY,
			deleted_at BIGINT NOT NULL,
			deleted_by {{str}} NOT NULL,
			record {{text}} NOT NULL
		){{topt}}`,
		`CREATE INDEX {{ine}} stllm_deleted_keys_time_idx ON stllm_deleted_keys (deleted_at)`,

		`CREATE TABLE IF NOT EXISTS stllm_access_groups (
			group_name {{str}} NOT NULL PRIMARY KEY,
			models {{text}} NOT NULL,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL,
			created_by {{str}} NOT NULL
		){{topt}}`,

		`CREATE TABLE IF NOT EXISTS stllm_settings (
			setting_key {{str}} NOT NULL PRIMARY KEY,
			setting_value {{text}} NOT NULL,
			updated_at BIGINT NOT NULL
		){{topt}}`,

		`CREATE INDEX {{ine}} stllm_users_email_idx ON stllm_users (email)`,
		`CREATE INDEX {{ine}} stllm_spend_logs_end_user_idx ON stllm_spend_logs (end_user, start_ms)`,
	}},
	// 3: per-model budgets on keys. The column is nullable so existing rows need no backfill. A re-run after
	// a crash on MySQL hits "duplicate column", which isAlreadyExists tolerates.
	{version: 3, stmts: []string{
		`ALTER TABLE stllm_keys ADD COLUMN model_max_budget {{text}}`,
	}},
	// 4: response-id lookup for spend logs, the request-tag index, the daily spend rollup and the ownership
	// index of uploaded files / batches.
	//
	// Operational note for an existing large PostgreSQL table: CREATE INDEX on stllm_spend_logs blocks
	// writes while it builds (it cannot be CONCURRENTLY inside the migration transaction). The recorder
	// spools to disk meanwhile and replays afterwards.
	{version: 4, stmts: []string{
		`ALTER TABLE stllm_spend_logs ADD COLUMN response_id {{str}} NOT NULL DEFAULT ''`,
		`CREATE INDEX {{ine}} stllm_spend_logs_resp_idx ON stllm_spend_logs (response_id)`,

		`CREATE TABLE IF NOT EXISTS stllm_spend_log_tags (
			request_id {{str}} NOT NULL,
			tag {{str}} NOT NULL,
			start_ms BIGINT NOT NULL,
			PRIMARY KEY (request_id, tag)
		){{topt}}`,
		`CREATE INDEX {{ine}} stllm_spend_log_tags_tag_idx ON stllm_spend_log_tags (tag, start_ms)`,
		`CREATE INDEX {{ine}} stllm_spend_log_tags_start_idx ON stllm_spend_log_tags (start_ms)`,

		// One row per (kind, day, dimensions). bucket_id is the SHA-256 of the dimensions: a single short
		// primary key that works within MySQL's index length limit.
		`CREATE TABLE IF NOT EXISTS stllm_daily_spend (
			bucket_id VARCHAR(64) NOT NULL PRIMARY KEY,
			bucket_kind VARCHAR(8) NOT NULL,
			log_day VARCHAR(16) NOT NULL,
			key_hash {{str}} NOT NULL,
			team_id {{str}} NOT NULL,
			user_id {{str}} NOT NULL,
			end_user {{str}} NOT NULL,
			model_group {{str}} NOT NULL,
			provider {{str}} NOT NULL,
			tag {{str}} NOT NULL,
			requests BIGINT NOT NULL,
			successes BIGINT NOT NULL,
			failures BIGINT NOT NULL,
			prompt_tokens BIGINT NOT NULL,
			completion_tokens BIGINT NOT NULL,
			cache_read_tokens BIGINT NOT NULL,
			total_tokens BIGINT NOT NULL,
			cache_hits BIGINT NOT NULL,
			spend DOUBLE PRECISION NOT NULL,
			updated_at BIGINT NOT NULL
		){{topt}}`,
		`CREATE INDEX {{ine}} stllm_daily_spend_day_idx ON stllm_daily_spend (bucket_kind, log_day)`,
		`CREATE INDEX {{ine}} stllm_daily_spend_team_idx ON stllm_daily_spend (team_id, bucket_kind, log_day)`,
		`CREATE INDEX {{ine}} stllm_daily_spend_user_idx ON stllm_daily_spend (user_id, bucket_kind, log_day)`,
		`CREATE INDEX {{ine}} stllm_daily_spend_key_idx ON stllm_daily_spend (key_hash, bucket_kind, log_day)`,
		`CREATE INDEX {{ine}} stllm_daily_spend_end_user_idx ON stllm_daily_spend (end_user, log_day)`,
		`CREATE INDEX {{ine}} stllm_daily_spend_tag_idx ON stllm_daily_spend (tag, log_day)`,

		`CREATE TABLE IF NOT EXISTS stllm_objects (
			obj_kind VARCHAR(16) NOT NULL,
			obj_id {{str}} NOT NULL,
			owner {{str}} NOT NULL,
			key_hash {{str}} NOT NULL,
			key_alias {{str}} NOT NULL,
			team_id {{str}} NOT NULL,
			user_id {{str}} NOT NULL,
			deployment_id {{str}} NOT NULL,
			model_group {{str}} NOT NULL,
			model {{str}} NOT NULL,
			provider {{str}} NOT NULL,
			api_base {{text}} NOT NULL,
			purpose {{str}} NOT NULL,
			checked SMALLINT NOT NULL,
			created_at BIGINT NOT NULL,
			inserted_ms BIGINT NOT NULL,
			object {{text}} NOT NULL,
			billed SMALLINT NOT NULL,
			PRIMARY KEY (obj_kind, obj_id)
		){{topt}}`,
		`CREATE INDEX {{ine}} stllm_objects_owner_idx ON stllm_objects (obj_kind, owner, inserted_ms)`,
	}},
	// Version 5: multi-window budgets and pooled budgets (one row per scope and slot; slot "" is the main
	// budget of a pool scope such as an organization, a tag or a model access group, any other slot is the
	// duration of one budget_limits window), low-cardinality management documents (organizations, tags),
	// the team -> organization link, and an "extra" JSON column per entity for optional settings that are
	// never filtered on (soft budget, linked budget id, model aliases, window configuration).
	{version: 5, stmts: []string{
		`CREATE TABLE IF NOT EXISTS stllm_budget_windows (
			scope_kind VARCHAR(16) NOT NULL,
			scope_id {{str}} NOT NULL,
			slot VARCHAR(32) NOT NULL,
			budget_duration VARCHAR(32) NOT NULL,
			max_budget DOUBLE PRECISION,
			soft_budget DOUBLE PRECISION,
			spend DOUBLE PRECISION NOT NULL,
			total_spend DOUBLE PRECISION NOT NULL,
			reset_at BIGINT,
			updated_at BIGINT NOT NULL,
			PRIMARY KEY (scope_kind, scope_id, slot)
		){{topt}}`,
		`CREATE INDEX {{ine}} stllm_budget_windows_id_idx ON stllm_budget_windows (scope_id)`,
		`CREATE TABLE IF NOT EXISTS stllm_docs (
			doc_kind VARCHAR(16) NOT NULL,
			doc_id {{str}} NOT NULL,
			body {{text}} NOT NULL,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL,
			PRIMARY KEY (doc_kind, doc_id)
		){{topt}}`,
		`CREATE INDEX {{ine}} stllm_audit_logs_target_idx ON stllm_audit_logs (target_id)`,
		`ALTER TABLE stllm_teams ADD COLUMN org_id {{str}} NOT NULL DEFAULT ''`,
		`CREATE INDEX {{ine}} stllm_teams_org_idx ON stllm_teams (org_id)`,
		`ALTER TABLE stllm_keys ADD COLUMN extra {{text}}`,
		`ALTER TABLE stllm_teams ADD COLUMN extra {{text}}`,
		`ALTER TABLE stllm_users ADD COLUMN extra {{text}}`,
		`ALTER TABLE stllm_team_members ADD COLUMN extra {{text}}`,
		`ALTER TABLE stllm_end_users ADD COLUMN extra {{text}}`,
	}},
	// Version 6: projects (a level below teams), the session id and the auto-router decision of a request.
	// A project is a row of stllm_projects (its settings as JSON, the owning team as an indexed column so a
	// team's projects are found and deleted without a scan) and its budget a stllm_budget_windows scope
	// (kind "project"), like an organization's. Keys point at their project through stllm_keys.project_id;
	// the daily rollup gets a project dimension that only buckets of the new kind "p" fill, so the bucket
	// ids of existing rows are unchanged.
	{version: 6, stmts: []string{
		`ALTER TABLE stllm_spend_logs ADD COLUMN project_id {{str}} NOT NULL DEFAULT ''`,
		`ALTER TABLE stllm_spend_logs ADD COLUMN session_id {{str}} NOT NULL DEFAULT ''`,
		`ALTER TABLE stllm_spend_logs ADD COLUMN route_info {{str}} NOT NULL DEFAULT ''`,
		`CREATE INDEX {{ine}} stllm_spend_logs_project_idx ON stllm_spend_logs (project_id, start_ms)`,
		`CREATE INDEX {{ine}} stllm_spend_logs_session_idx ON stllm_spend_logs (session_id, start_ms)`,

		`CREATE TABLE IF NOT EXISTS stllm_projects (
			project_id {{str}} NOT NULL PRIMARY KEY,
			team_id {{str}} NOT NULL,
			body {{text}} NOT NULL,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL
		){{topt}}`,
		`CREATE INDEX {{ine}} stllm_projects_team_idx ON stllm_projects (team_id)`,
		`ALTER TABLE stllm_keys ADD COLUMN project_id {{str}} NOT NULL DEFAULT ''`,
		`CREATE INDEX {{ine}} stllm_keys_project_idx ON stllm_keys (project_id)`,
		`ALTER TABLE stllm_daily_spend ADD COLUMN project_id {{str}} NOT NULL DEFAULT ''`,
		`CREATE INDEX {{ine}} stllm_daily_spend_project_idx ON stllm_daily_spend (project_id, log_day)`,
	}},
	// Version 7: an "extra" JSON column on request records for optional per-row details that are never
	// filtered on (today: the cost breakdown). NULL for rows that carry none.
	{version: 7, stmts: []string{
		`ALTER TABLE stllm_spend_logs ADD COLUMN extra {{text}}`,
	}},
	// Version 8: gateway-side metadata of an owned upstream object (videos, vector stores, fine-tuning jobs,
	// assistants, threads, runs ...): what the gateway itself knows about it and the upstream representation
	// does not carry — the parent object, the billed quantity and cost. JSON, never filtered on; NULL for
	// the files and batches written before this version.
	{version: 8, stmts: []string{
		`ALTER TABLE stllm_objects ADD COLUMN meta {{text}}`,
	}},
}

const (
	migrationLockName = "stllm_schema_migrations"
	migrationLockKey  = int64(0x73746c6c6d5f6d67) // "stllm_mg"
)

// migrate applies all pending migrations. Concurrent replicas are serialized by a
// PostgreSQL advisory lock / MySQL named lock / SQLite write lock; every step is also
// idempotent so a lost race is harmless.
func (s *Store) migrate(ctx context.Context) error {
	conn, err := s.w.Conn(ctx)
	if err != nil {
		return fmt.Errorf("store: migrate: acquire connection: %w", err)
	}
	defer conn.Close()

	switch s.d {
	case dialectPostgres:
		if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, migrationLockKey); err != nil {
			return fmt.Errorf("store: migrate: advisory lock: %w", err)
		}
		defer conn.ExecContext(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, migrationLockKey)
	case dialectMySQL:
		var got sql.NullInt64
		if err := conn.QueryRowContext(ctx, `SELECT GET_LOCK(?, 120)`, migrationLockName).Scan(&got); err != nil {
			return fmt.Errorf("store: migrate: named lock: %w", err)
		}
		if got.Int64 != 1 {
			return fmt.Errorf("store: migrate: 等待数据库迁移锁超时")
		}
		defer conn.ExecContext(context.WithoutCancel(ctx), `SELECT RELEASE_LOCK(?)`, migrationLockName)
	}

	create := s.d.ddl(`CREATE TABLE IF NOT EXISTS stllm_schema_migrations (
		ver BIGINT NOT NULL PRIMARY KEY,
		applied_at BIGINT NOT NULL
	){{topt}}`)
	if _, err := conn.ExecContext(ctx, create); err != nil && !s.d.isAlreadyExists(err) {
		return fmt.Errorf("store: migrate: create migrations table: %w", err)
	}

	for _, m := range migrations {
		if err := s.applyMigration(ctx, conn, m); err != nil {
			return fmt.Errorf("store: migrate: version %d: %w", m.version, err)
		}
	}
	return nil
}

func (s *Store) applyMigration(ctx context.Context, conn *sql.Conn, m migration) error {
	record := s.d.rebind(`INSERT INTO stllm_schema_migrations (ver, applied_at) VALUES (?, ?)` + s.d.onConflictIgnore("ver"))
	check := s.d.rebind(`SELECT COUNT(*) FROM stllm_schema_migrations WHERE ver = ?`)

	if s.d == dialectMySQL {
		// DDL auto-commits on MySQL, so there is nothing to gain from a transaction.
		var n int
		if err := conn.QueryRowContext(ctx, check, m.version).Scan(&n); err != nil {
			return err
		}
		if n > 0 {
			return nil
		}
		for _, stmt := range m.stmts {
			if _, err := conn.ExecContext(ctx, s.d.ddl(stmt)); err != nil && !s.d.isAlreadyExists(err) {
				return err
			}
		}
		_, err := conn.ExecContext(ctx, record, m.version, time.Now().UnixMilli())
		return err
	}

	// SQLite transactions are BEGIN IMMEDIATE (see DSN), so the check below is race-free
	// across processes; PostgreSQL is protected by the advisory lock.
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRowContext(ctx, check, m.version).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	for _, stmt := range m.stmts {
		if _, err := tx.ExecContext(ctx, s.d.ddl(stmt)); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, record, m.version, time.Now().UnixMilli()); err != nil {
		return err
	}
	return tx.Commit()
}
