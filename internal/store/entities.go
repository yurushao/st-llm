package store

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"strings"
	"time"

	"stllm/internal/core"
)

// ---------------------------------------------------------------- keys

const keyCols = `key_hash, key_prefix, key_alias, team_id, user_id, role_name, models, max_budget,
	budget_duration, budget_reset_at, spend, total_spend, rpm_limit, tpm_limit, max_parallel, expires_at,
	blocked, cn_only, allowed_ips, guardrails, metadata, created_at, created_by, last_used_at, model_max_budget, extra,
	project_id`

func scanKey(r rowScanner) (*core.KeyRecord, error) {
	var (
		k                          core.KeyRecord
		maxBudget                  sql.NullFloat64
		resetAt, expires, lastUsed sql.NullInt64
		created, blocked, cnOnly   int64
		models, ips, guards, meta  string
		modelBudgets, extra        sql.NullString
	)
	if err := r.Scan(&k.Hash, &k.Prefix, &k.Alias, &k.TeamID, &k.UserID, &k.Role, &models, &maxBudget,
		&k.BudgetDuration, &resetAt, &k.Spend, &k.TotalSpend, &k.RPM, &k.TPM, &k.MaxParallel, &expires,
		&blocked, &cnOnly, &ips, &guards, &meta, &created, &k.CreatedBy, &lastUsed, &modelBudgets, &extra, &k.ProjectID); err != nil {
		return nil, err
	}
	k.MaxBudget = fromNullFloat(maxBudget)
	k.BudgetResetAt = fromMsPtr(resetAt)
	k.ExpiresAt = fromMsPtr(expires)
	k.LastUsedAt = fromMsPtr(lastUsed)
	k.CreatedAt = fromMs(created)
	k.Blocked, k.CNOnly = blocked != 0, cnOnly != 0
	if err := errors.Join(fromJSON(models, &k.Models), fromJSON(ips, &k.AllowedIPs),
		fromJSON(guards, &k.Guardrails), fromJSON(meta, &k.Metadata), fromJSON(modelBudgets.String, &k.ModelMaxBudget)); err != nil {
		return nil, err
	}
	x, err := decodeExtra(extra)
	if err != nil {
		return nil, err
	}
	k.SoftBudget, k.BudgetID, k.BudgetLimits, k.Aliases, k.BudgetFallbacks = x.SoftBudget, x.BudgetID, x.windows(), x.Aliases, x.Fallbacks
	return &k, nil
}

type keyJSON struct {
	models, ips, guards, meta string
	modelBudgets              sql.NullString // NULL when the key has no per-model budgets
	extra                     sql.NullString
}

func encodeKey(k *core.KeyRecord) (j keyJSON, err error) {
	if j.models, err = toJSON(k.Models); err != nil {
		return
	}
	if j.ips, err = toJSON(k.AllowedIPs); err != nil {
		return
	}
	if j.guards, err = toJSON(k.Guardrails); err != nil {
		return
	}
	if j.meta, err = toJSON(k.Metadata); err != nil {
		return
	}
	if k.ModelMaxBudget != nil {
		j.modelBudgets.Valid = true
		if j.modelBudgets.String, err = toJSON(k.ModelMaxBudget); err != nil {
			return
		}
	}
	j.extra, err = encodeExtra(extraJSON{SoftBudget: k.SoftBudget, BudgetID: k.BudgetID, Limits: windowCfg(k.BudgetLimits),
		Aliases: k.Aliases, Fallbacks: k.BudgetFallbacks})
	return
}

// CreateKey inserts a key. A zero CreatedAt is set to now (and written back to k).
func (s *Store) CreateKey(ctx context.Context, k *core.KeyRecord) error {
	if k == nil || k.Hash == "" {
		return core.ErrBadRequest("密钥哈希不能为空")
	}
	j, err := encodeKey(k)
	if err != nil {
		return wrap("create key", err)
	}
	if k.CreatedAt.IsZero() {
		k.CreatedAt = nowMs()
	}
	return s.insert(ctx, "create key", "密钥已存在",
		`INSERT INTO stllm_keys (`+keyCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		k.Hash, k.Prefix, k.Alias, k.TeamID, k.UserID, k.Role, j.models, toNullFloat(k.MaxBudget),
		k.BudgetDuration, toMsPtr(k.BudgetResetAt), k.Spend, k.TotalSpend, k.RPM, k.TPM, k.MaxParallel, toMsPtr(k.ExpiresAt),
		b2i(k.Blocked), b2i(k.CNOnly), j.ips, j.guards, j.meta, toMs(k.CreatedAt), k.CreatedBy, toMsPtr(k.LastUsedAt), j.modelBudgets, j.extra, k.ProjectID)
}

// GetKey returns the key with the given hash or core.ErrStoreNotFound.
func (s *Store) GetKey(ctx context.Context, hash string) (*core.KeyRecord, error) {
	k, err := scanKey(s.queryRow(ctx, `SELECT `+keyCols+` FROM stllm_keys WHERE key_hash = ?`, hash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, core.ErrStoreNotFound
	}
	if err != nil {
		return nil, wrap("get key", err)
	}
	return k, nil
}

// UpdateKey overwrites the mutable columns; spend, total_spend, last_used_at, created_at and
// created_by are never touched.
func (s *Store) UpdateKey(ctx context.Context, k *core.KeyRecord) error {
	if k == nil {
		return core.ErrBadRequest("密钥不能为空")
	}
	j, err := encodeKey(k)
	if err != nil {
		return wrap("update key", err)
	}
	return s.update(ctx, "update key", "stllm_keys", "key_hash", k.Hash,
		`UPDATE stllm_keys SET key_prefix = ?, key_alias = ?, team_id = ?, user_id = ?, role_name = ?, models = ?,
			max_budget = ?, budget_duration = ?, budget_reset_at = ?, rpm_limit = ?, tpm_limit = ?, max_parallel = ?,
			expires_at = ?, blocked = ?, cn_only = ?, allowed_ips = ?, guardrails = ?, metadata = ?, model_max_budget = ?, extra = ?,
			project_id = ?
		WHERE key_hash = ?`,
		k.Prefix, k.Alias, k.TeamID, k.UserID, k.Role, j.models,
		toNullFloat(k.MaxBudget), k.BudgetDuration, toMsPtr(k.BudgetResetAt), k.RPM, k.TPM, k.MaxParallel,
		toMsPtr(k.ExpiresAt), b2i(k.Blocked), b2i(k.CNOnly), j.ips, j.guards, j.meta, j.modelBudgets, j.extra, k.ProjectID, k.Hash)
}

// DeleteKey removes a key; core.ErrStoreNotFound when it does not exist.
func (s *Store) DeleteKey(ctx context.Context, hash string) error {
	if err := s.deleteByID(ctx, "delete key", "stllm_keys", "key_hash", hash); err != nil {
		return err
	}
	return s.DeleteBudgetScope(ctx, core.ScopeKey, hash)
}

// ListKeys returns one page of keys (newest first) and the total number of matches.
func (s *Store) ListKeys(ctx context.Context, f core.KeyFilter) ([]core.KeyRecord, int, error) {
	var w where
	if f.TeamID != "" {
		w.add("team_id = ?", f.TeamID)
	}
	if f.UserID != "" {
		w.add("user_id = ?", f.UserID)
	}
	if f.ProjectID != "" {
		w.add("project_id = ?", f.ProjectID)
	}
	if f.Search != "" {
		p := likeContains(strings.ToLower(f.Search))
		w.add("(LOWER(key_alias) LIKE ? ESCAPE '!' OR LOWER(key_prefix) LIKE ? ESCAPE '!')", p, p)
	}
	total, err := s.count(ctx, `SELECT COUNT(*) FROM stllm_keys`+w.sql(), w.args...)
	if err != nil {
		return nil, 0, wrap("list keys", err)
	}
	limit, offset := normPage(f.Page)
	rows, err := s.query(ctx, `SELECT `+keyCols+` FROM stllm_keys`+w.sql()+
		` ORDER BY created_at DESC, key_hash ASC LIMIT ? OFFSET ?`, append(w.args, limit, offset)...)
	if err != nil {
		return nil, 0, wrap("list keys", err)
	}
	defer rows.Close()
	out := make([]core.KeyRecord, 0, min(limit, 64))
	for rows.Next() {
		k, err := scanKey(rows)
		if err != nil {
			return nil, 0, wrap("list keys", err)
		}
		out = append(out, *k)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, wrap("list keys", err)
	}
	return out, total, nil
}

// ---------------------------------------------------------------- teams

const teamCols = `team_id, team_alias, models, max_budget, budget_duration, budget_reset_at, spend, total_spend,
	rpm_limit, tpm_limit, blocked, cn_only, metadata, created_at, org_id, extra`

func scanTeam(r rowScanner) (*core.TeamRecord, error) {
	var (
		t                        core.TeamRecord
		maxBudget                sql.NullFloat64
		resetAt                  sql.NullInt64
		created, blocked, cnOnly int64
		models, meta             string
		extra                    sql.NullString
	)
	if err := r.Scan(&t.ID, &t.Alias, &models, &maxBudget, &t.BudgetDuration, &resetAt, &t.Spend, &t.TotalSpend,
		&t.RPM, &t.TPM, &blocked, &cnOnly, &meta, &created, &t.OrgID, &extra); err != nil {
		return nil, err
	}
	t.MaxBudget = fromNullFloat(maxBudget)
	t.BudgetResetAt = fromMsPtr(resetAt)
	t.CreatedAt = fromMs(created)
	t.Blocked, t.CNOnly = blocked != 0, cnOnly != 0
	if err := errors.Join(fromJSON(models, &t.Models), fromJSON(meta, &t.Metadata)); err != nil {
		return nil, err
	}
	x, err := decodeExtra(extra)
	if err != nil {
		return nil, err
	}
	t.SoftBudget, t.BudgetLimits, t.ModelAliases = x.SoftBudget, x.windows(), x.Aliases
	return &t, nil
}

// CreateTeam inserts a team. A zero CreatedAt is set to now (and written back to t).
func (s *Store) CreateTeam(ctx context.Context, t *core.TeamRecord) error {
	if t == nil || t.ID == "" {
		return core.ErrBadRequest("团队 ID 不能为空")
	}
	models, err1 := toJSON(t.Models)
	meta, err2 := toJSON(t.Metadata)
	extra, err3 := encodeExtra(extraJSON{SoftBudget: t.SoftBudget, Limits: windowCfg(t.BudgetLimits), Aliases: t.ModelAliases})
	if err := errors.Join(err1, err2, err3); err != nil {
		return wrap("create team", err)
	}
	if t.CreatedAt.IsZero() {
		t.CreatedAt = nowMs()
	}
	return s.insert(ctx, "create team", "团队已存在",
		`INSERT INTO stllm_teams (`+teamCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		t.ID, t.Alias, models, toNullFloat(t.MaxBudget), t.BudgetDuration, toMsPtr(t.BudgetResetAt), t.Spend, t.TotalSpend,
		t.RPM, t.TPM, b2i(t.Blocked), b2i(t.CNOnly), meta, toMs(t.CreatedAt), t.OrgID, extra)
}

// GetTeam returns the team or core.ErrStoreNotFound.
func (s *Store) GetTeam(ctx context.Context, id string) (*core.TeamRecord, error) {
	t, err := scanTeam(s.queryRow(ctx, `SELECT `+teamCols+` FROM stllm_teams WHERE team_id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, core.ErrStoreNotFound
	}
	if err != nil {
		return nil, wrap("get team", err)
	}
	return t, nil
}

// UpdateTeam overwrites the mutable columns; spend, total_spend and created_at are never touched.
func (s *Store) UpdateTeam(ctx context.Context, t *core.TeamRecord) error {
	if t == nil {
		return core.ErrBadRequest("团队不能为空")
	}
	models, err1 := toJSON(t.Models)
	meta, err2 := toJSON(t.Metadata)
	extra, err3 := encodeExtra(extraJSON{SoftBudget: t.SoftBudget, Limits: windowCfg(t.BudgetLimits), Aliases: t.ModelAliases})
	if err := errors.Join(err1, err2, err3); err != nil {
		return wrap("update team", err)
	}
	return s.update(ctx, "update team", "stllm_teams", "team_id", t.ID,
		`UPDATE stllm_teams SET team_alias = ?, models = ?, max_budget = ?, budget_duration = ?, budget_reset_at = ?,
			rpm_limit = ?, tpm_limit = ?, blocked = ?, cn_only = ?, metadata = ?, org_id = ?, extra = ?
		WHERE team_id = ?`,
		t.Alias, models, toNullFloat(t.MaxBudget), t.BudgetDuration, toMsPtr(t.BudgetResetAt),
		t.RPM, t.TPM, b2i(t.Blocked), b2i(t.CNOnly), meta, t.OrgID, extra, t.ID)
}

// DeleteTeam removes a team and its memberships; core.ErrStoreNotFound when it does not exist.
func (s *Store) DeleteTeam(ctx context.Context, id string) error {
	return s.deleteWithMembers(ctx, "delete team", "stllm_teams", "team_id", id)
}

// ListTeams returns one page of teams (newest first) and the total count.
func (s *Store) ListTeams(ctx context.Context, p core.Page) ([]core.TeamRecord, int, error) {
	total, err := s.count(ctx, `SELECT COUNT(*) FROM stllm_teams`)
	if err != nil {
		return nil, 0, wrap("list teams", err)
	}
	limit, offset := normPage(p)
	rows, err := s.query(ctx, `SELECT `+teamCols+` FROM stllm_teams ORDER BY created_at DESC, team_id ASC LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, 0, wrap("list teams", err)
	}
	defer rows.Close()
	out := make([]core.TeamRecord, 0, min(limit, 64))
	for rows.Next() {
		t, err := scanTeam(rows)
		if err != nil {
			return nil, 0, wrap("list teams", err)
		}
		out = append(out, *t)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, wrap("list teams", err)
	}
	return out, total, nil
}

// ---------------------------------------------------------------- users

const userCols = `user_id, user_alias, email, team_id, max_budget, budget_duration, budget_reset_at, spend, total_spend,
	blocked, metadata, created_at, extra`

func scanUser(r rowScanner) (*core.UserRecord, error) {
	var (
		u                core.UserRecord
		maxBudget        sql.NullFloat64
		resetAt          sql.NullInt64
		created, blocked int64
		meta             string
		extra            sql.NullString
	)
	if err := r.Scan(&u.ID, &u.Alias, &u.Email, &u.TeamID, &maxBudget, &u.BudgetDuration, &resetAt, &u.Spend, &u.TotalSpend,
		&blocked, &meta, &created, &extra); err != nil {
		return nil, err
	}
	u.MaxBudget = fromNullFloat(maxBudget)
	u.BudgetResetAt = fromMsPtr(resetAt)
	u.CreatedAt = fromMs(created)
	u.Blocked = blocked != 0
	if err := fromJSON(meta, &u.Metadata); err != nil {
		return nil, err
	}
	x, err := decodeExtra(extra)
	if err != nil {
		return nil, err
	}
	u.SoftBudget, u.BudgetLimits = x.SoftBudget, x.windows()
	return &u, nil
}

// CreateUser inserts a user. A zero CreatedAt is set to now (and written back to u).
func (s *Store) CreateUser(ctx context.Context, u *core.UserRecord) error {
	if u == nil || u.ID == "" {
		return core.ErrBadRequest("用户 ID 不能为空")
	}
	meta, err := toJSON(u.Metadata)
	if err != nil {
		return wrap("create user", err)
	}
	extra, err := encodeExtra(extraJSON{SoftBudget: u.SoftBudget, Limits: windowCfg(u.BudgetLimits)})
	if err != nil {
		return wrap("create user", err)
	}
	if u.CreatedAt.IsZero() {
		u.CreatedAt = nowMs()
	}
	return s.insert(ctx, "create user", "用户已存在",
		`INSERT INTO stllm_users (`+userCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		u.ID, u.Alias, u.Email, u.TeamID, toNullFloat(u.MaxBudget), u.BudgetDuration, toMsPtr(u.BudgetResetAt), u.Spend, u.TotalSpend,
		b2i(u.Blocked), meta, toMs(u.CreatedAt), extra)
}

// GetUser returns the user or core.ErrStoreNotFound.
func (s *Store) GetUser(ctx context.Context, id string) (*core.UserRecord, error) {
	u, err := scanUser(s.queryRow(ctx, `SELECT `+userCols+` FROM stllm_users WHERE user_id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, core.ErrStoreNotFound
	}
	if err != nil {
		return nil, wrap("get user", err)
	}
	return u, nil
}

// UpdateUser overwrites the mutable columns; spend, total_spend and created_at are never touched.
func (s *Store) UpdateUser(ctx context.Context, u *core.UserRecord) error {
	if u == nil {
		return core.ErrBadRequest("用户不能为空")
	}
	meta, err := toJSON(u.Metadata)
	if err != nil {
		return wrap("update user", err)
	}
	extra, err := encodeExtra(extraJSON{SoftBudget: u.SoftBudget, Limits: windowCfg(u.BudgetLimits)})
	if err != nil {
		return wrap("update user", err)
	}
	return s.update(ctx, "update user", "stllm_users", "user_id", u.ID,
		`UPDATE stllm_users SET user_alias = ?, email = ?, team_id = ?, max_budget = ?, budget_duration = ?,
			budget_reset_at = ?, blocked = ?, metadata = ?, extra = ?
		WHERE user_id = ?`,
		u.Alias, u.Email, u.TeamID, toNullFloat(u.MaxBudget), u.BudgetDuration,
		toMsPtr(u.BudgetResetAt), b2i(u.Blocked), meta, extra, u.ID)
}

// DeleteUser removes a user and its team memberships; core.ErrStoreNotFound when it does not exist.
func (s *Store) DeleteUser(ctx context.Context, id string) error {
	return s.deleteWithMembers(ctx, "delete user", "stllm_users", "user_id", id)
}

// ListUsers returns one page of users (newest first) and the total count.
func (s *Store) ListUsers(ctx context.Context, p core.Page) ([]core.UserRecord, int, error) {
	total, err := s.count(ctx, `SELECT COUNT(*) FROM stllm_users`)
	if err != nil {
		return nil, 0, wrap("list users", err)
	}
	limit, offset := normPage(p)
	rows, err := s.query(ctx, `SELECT `+userCols+` FROM stllm_users ORDER BY created_at DESC, user_id ASC LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, 0, wrap("list users", err)
	}
	defer rows.Close()
	out := make([]core.UserRecord, 0, min(limit, 64))
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, 0, wrap("list users", err)
		}
		out = append(out, *u)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, wrap("list users", err)
	}
	return out, total, nil
}

// ---------------------------------------------------------------- budgets

// entityTable maps the ResetBudget entity whitelist to (table, id column).
func entityTable(entity string) (table, idCol string, ok bool) {
	switch entity {
	case "key":
		return "stllm_keys", "key_hash", true
	case "team":
		return "stllm_teams", "team_id", true
	case "user":
		return "stllm_users", "user_id", true
	}
	return "", "", false
}

// ResetBudget zeroes the window spend and stores the next reset time, but only while the
// stored budget_reset_at is NULL or <= now. Losing that compare-and-set (another replica
// already reset) is not an error; a missing entity is core.ErrStoreNotFound.
func (s *Store) ResetBudget(ctx context.Context, entity, id string, now time.Time, next time.Time) error {
	table, idCol, ok := entityTable(entity)
	if !ok {
		return core.ErrBadRequest("预算重置对象类型无效，应为 key、team 或 user")
	}
	n, err := s.exec(ctx, `UPDATE `+table+` SET spend = 0, budget_reset_at = ?
		WHERE `+idCol+` = ? AND (budget_reset_at IS NULL OR budget_reset_at <= ?)`,
		next.UnixMilli(), id, now.UnixMilli())
	if err != nil {
		return wrap("reset budget", err)
	}
	if n > 0 {
		return nil
	}
	found, err := s.exists(ctx, table, idCol, id)
	if err != nil {
		return wrap("reset budget", err)
	}
	if !found {
		return core.ErrStoreNotFound
	}
	return nil
}

// SetSpend overwrites the current-window spend of an entity ("key" | "team" | "user"), e.g.
// for an administrative correction. total_spend is not touched.
func (s *Store) SetSpend(ctx context.Context, entity, id string, spend float64) error {
	table, idCol, ok := entityTable(entity)
	if !ok {
		return core.ErrBadRequest("对象类型无效，应为 key、team 或 user")
	}
	if math.IsNaN(spend) || math.IsInf(spend, 0) {
		return core.ErrBadRequest("消费金额必须是有限数值")
	}
	return s.update(ctx, "set spend", table, idCol, id, `UPDATE `+table+` SET spend = ? WHERE `+idCol+` = ?`, spend, id)
}
