package store

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"strings"
	"time"

	"stllm/internal/core"
)

var _ core.IdentityStore = (*Store)(nil)

// ---------------------------------------------------------------- team members

const memberCols = `team_id, user_id, member_role, max_budget, budget_duration, budget_reset_at, spend, total_spend, created_at, extra`

func scanMember(r rowScanner) (*core.TeamMember, error) {
	var (
		m         core.TeamMember
		maxBudget sql.NullFloat64
		resetAt   sql.NullInt64
		created   int64
		extra     sql.NullString
	)
	if err := r.Scan(&m.TeamID, &m.UserID, &m.Role, &maxBudget, &m.BudgetDuration, &resetAt, &m.Spend, &m.TotalSpend, &created, &extra); err != nil {
		return nil, err
	}
	m.MaxBudget = fromNullFloat(maxBudget)
	m.BudgetResetAt = fromMsPtr(resetAt)
	m.CreatedAt = fromMs(created)
	x, err := decodeExtra(extra)
	if err != nil {
		return nil, err
	}
	m.BudgetID, m.BudgetLimits = x.BudgetID, x.windows()
	return &m, nil
}

// UpsertTeamMember creates the membership or overwrites its role and budget settings. Spend, total_spend and
// created_at of an existing membership are kept. A zero CreatedAt is set to now (and written back to m).
func (s *Store) UpsertTeamMember(ctx context.Context, m *core.TeamMember) error {
	if m == nil || m.TeamID == "" || m.UserID == "" {
		return core.ErrBadRequest("团队成员的 team_id 与 user_id 不能为空")
	}
	if m.Role != core.TeamRoleAdmin && m.Role != core.TeamRoleUser {
		return core.ErrBadRequest("团队成员角色仅支持 admin / user")
	}
	if m.CreatedAt.IsZero() {
		m.CreatedAt = nowMs()
	}
	extra, err := encodeExtra(extraJSON{BudgetID: m.BudgetID, Limits: windowCfg(m.BudgetLimits)})
	if err != nil {
		return wrap("upsert team member", err)
	}
	_, err = s.exec(ctx, `INSERT INTO stllm_team_members (`+memberCols+`) VALUES (?,?,?,?,?,?,?,?,?,?)`+
		s.d.upsert("team_id, user_id", "member_role", "max_budget", "budget_duration", "budget_reset_at", "extra"),
		m.TeamID, m.UserID, m.Role, toNullFloat(m.MaxBudget), m.BudgetDuration, toMsPtr(m.BudgetResetAt),
		m.Spend, m.TotalSpend, toMs(m.CreatedAt), extra)
	if err != nil {
		return wrap("upsert team member", err)
	}
	return nil
}

// GetTeamMember returns the membership or core.ErrStoreNotFound.
func (s *Store) GetTeamMember(ctx context.Context, teamID, userID string) (*core.TeamMember, error) {
	m, err := scanMember(s.queryRow(ctx, `SELECT `+memberCols+` FROM stllm_team_members WHERE team_id = ? AND user_id = ?`, teamID, userID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, core.ErrStoreNotFound
	}
	if err != nil {
		return nil, wrap("get team member", err)
	}
	return m, nil
}

// DeleteTeamMember removes a membership; core.ErrStoreNotFound when it does not exist.
func (s *Store) DeleteTeamMember(ctx context.Context, teamID, userID string) error {
	n, err := s.exec(ctx, `DELETE FROM stllm_team_members WHERE team_id = ? AND user_id = ?`, teamID, userID)
	if err != nil {
		return wrap("delete team member", err)
	}
	if n == 0 {
		return core.ErrStoreNotFound
	}
	return s.DeleteBudgetScope(ctx, core.ScopeMember, core.MemberScopeID(teamID, userID))
}

// ListTeamMembers returns every member of a team, oldest first, with the e-mail address of each member's
// user record (empty when the user has none or no longer exists).
func (s *Store) ListTeamMembers(ctx context.Context, teamID string) ([]core.TeamMember, error) {
	const op = "list team members"
	rows, err := s.query(ctx, `SELECT m.team_id, m.user_id, m.member_role, m.max_budget, m.budget_duration, m.budget_reset_at,
			m.spend, m.total_spend, m.created_at, m.extra, u.email
		FROM stllm_team_members m LEFT JOIN stllm_users u ON u.user_id = m.user_id
		WHERE m.team_id = ? ORDER BY m.created_at ASC, m.user_id ASC`, teamID)
	if err != nil {
		return nil, wrap(op, err)
	}
	defer rows.Close()
	out := []core.TeamMember{}
	for rows.Next() {
		var (
			m         core.TeamMember
			maxBudget sql.NullFloat64
			resetAt   sql.NullInt64
			created   int64
			email     sql.NullString
			extra     sql.NullString
		)
		if err := rows.Scan(&m.TeamID, &m.UserID, &m.Role, &maxBudget, &m.BudgetDuration, &resetAt, &m.Spend, &m.TotalSpend, &created, &extra, &email); err != nil {
			return nil, wrap(op, err)
		}
		x, xerr := decodeExtra(extra)
		if xerr != nil {
			return nil, wrap(op, xerr)
		}
		m.BudgetID, m.BudgetLimits = x.BudgetID, x.windows()
		m.MaxBudget, m.BudgetResetAt, m.CreatedAt, m.Email = fromNullFloat(maxBudget), fromMsPtr(resetAt), fromMs(created), email.String
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, wrap(op, err)
	}
	return out, nil
}

// ListUserMemberships returns every team membership of a user, oldest first.
func (s *Store) ListUserMemberships(ctx context.Context, userID string) ([]core.TeamMember, error) {
	const op = "list user memberships"
	rows, err := s.query(ctx, `SELECT `+memberCols+` FROM stllm_team_members WHERE user_id = ? ORDER BY created_at ASC, team_id ASC`, userID)
	if err != nil {
		return nil, wrap(op, err)
	}
	defer rows.Close()
	out := []core.TeamMember{}
	for rows.Next() {
		m, err := scanMember(rows)
		if err != nil {
			return nil, wrap(op, err)
		}
		out = append(out, *m)
	}
	if err := rows.Err(); err != nil {
		return nil, wrap(op, err)
	}
	return out, nil
}

// ResetMemberBudget zeroes the member's window spend and stores the next reset time while the stored
// budget_reset_at is NULL or <= now (compare-and-set, like ResetBudget).
func (s *Store) ResetMemberBudget(ctx context.Context, teamID, userID string, now, next time.Time) error {
	n, err := s.exec(ctx, `UPDATE stllm_team_members SET spend = 0, budget_reset_at = ?
		WHERE team_id = ? AND user_id = ? AND (budget_reset_at IS NULL OR budget_reset_at <= ?)`,
		next.UnixMilli(), teamID, userID, now.UnixMilli())
	if err != nil {
		return wrap("reset member budget", err)
	}
	if n > 0 {
		return nil
	}
	if _, err := s.GetTeamMember(ctx, teamID, userID); err != nil {
		return err
	}
	return nil
}

// GetUserByEmail returns the oldest user with the given e-mail address (compared case-insensitively) or
// core.ErrStoreNotFound.
func (s *Store) GetUserByEmail(ctx context.Context, email string) (*core.UserRecord, error) {
	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return nil, core.ErrStoreNotFound
	}
	u, err := scanUser(s.queryRow(ctx, `SELECT `+userCols+` FROM stllm_users WHERE LOWER(email) = ?
		ORDER BY created_at ASC, user_id ASC LIMIT 1`, email))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, core.ErrStoreNotFound
	}
	if err != nil {
		return nil, wrap("get user by email", err)
	}
	return u, nil
}

// deleteWithMembers removes an entity row together with its memberships in one transaction, so a deleted
// team or user can never leave a membership (and the rights it carries) behind.
func (s *Store) deleteWithMembers(ctx context.Context, op, table, idCol, id string) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return wrap(op, err)
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, s.d.rebind(`DELETE FROM `+table+` WHERE `+idCol+` = ?`), id)
	if err != nil {
		return wrap(op, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return wrap(op, err)
	}
	// Budget windows follow their entity: the team's (or user's) own and those of its memberships, so an id
	// that is used again later never inherits old counters.
	if idCol == "team_id" {
		if err := errors.Join(dropScope(ctx, s, tx, core.ScopeTeam, id), dropMemberScopesOfTeam(ctx, s, tx, id),
			dropProjectsOfTeam(ctx, s, tx, id)); err != nil {
			return wrap(op, err)
		}
	} else {
		if err := dropScope(ctx, s, tx, core.ScopeUser, id); err != nil {
			return wrap(op, err)
		}
		rows, err := tx.QueryContext(ctx, s.d.rebind(`SELECT team_id FROM stllm_team_members WHERE user_id = ?`), id)
		if err != nil {
			return wrap(op, err)
		}
		var teams []string
		for rows.Next() {
			var t string
			if err := rows.Scan(&t); err != nil {
				rows.Close()
				return wrap(op, err)
			}
			teams = append(teams, t)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return wrap(op, err)
		}
		for _, t := range teams {
			if err := dropScope(ctx, s, tx, core.ScopeMember, core.MemberScopeID(t, id)); err != nil {
				return wrap(op, err)
			}
		}
	}
	if _, err := tx.ExecContext(ctx, s.d.rebind(`DELETE FROM stllm_team_members WHERE `+idCol+` = ?`), id); err != nil {
		return wrap(op, err)
	}
	if err := tx.Commit(); err != nil {
		return wrap(op, err)
	}
	if n == 0 {
		return core.ErrStoreNotFound
	}
	return nil
}

// ---------------------------------------------------------------- end users (customers)

const endUserCols = `end_user_id, alias, blocked, max_budget, budget_duration, budget_reset_at, spend, total_spend,
	allowed_region, default_model, budget_id, metadata, created_at, extra`

func scanEndUser(r rowScanner) (*core.EndUserRecord, error) {
	var (
		u                core.EndUserRecord
		maxBudget        sql.NullFloat64
		resetAt          sql.NullInt64
		created, blocked int64
		meta             string
		extra            sql.NullString
	)
	if err := r.Scan(&u.ID, &u.Alias, &blocked, &maxBudget, &u.BudgetDuration, &resetAt, &u.Spend, &u.TotalSpend,
		&u.AllowedRegion, &u.DefaultModel, &u.BudgetID, &meta, &created, &extra); err != nil {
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
	u.BudgetLimits = x.windows()
	return &u, nil
}

// CreateEndUser inserts a customer. A zero CreatedAt is set to now (and written back to u).
func (s *Store) CreateEndUser(ctx context.Context, u *core.EndUserRecord) error {
	if u == nil || u.ID == "" {
		return core.ErrBadRequest("客户 ID 不能为空")
	}
	meta, err := toJSON(u.Metadata)
	if err != nil {
		return wrap("create end user", err)
	}
	extra, err := encodeExtra(extraJSON{Limits: windowCfg(u.BudgetLimits)})
	if err != nil {
		return wrap("create end user", err)
	}
	if u.CreatedAt.IsZero() {
		u.CreatedAt = nowMs()
	}
	return s.insert(ctx, "create end user", "客户已存在",
		`INSERT INTO stllm_end_users (`+endUserCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		u.ID, u.Alias, b2i(u.Blocked), toNullFloat(u.MaxBudget), u.BudgetDuration, toMsPtr(u.BudgetResetAt), u.Spend, u.TotalSpend,
		u.AllowedRegion, u.DefaultModel, u.BudgetID, meta, toMs(u.CreatedAt), extra)
}

// GetEndUser returns the customer or core.ErrStoreNotFound.
func (s *Store) GetEndUser(ctx context.Context, id string) (*core.EndUserRecord, error) {
	u, err := scanEndUser(s.queryRow(ctx, `SELECT `+endUserCols+` FROM stllm_end_users WHERE end_user_id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, core.ErrStoreNotFound
	}
	if err != nil {
		return nil, wrap("get end user", err)
	}
	return u, nil
}

// UpdateEndUser overwrites the mutable columns; spend, total_spend and created_at are never touched.
func (s *Store) UpdateEndUser(ctx context.Context, u *core.EndUserRecord) error {
	if u == nil {
		return core.ErrBadRequest("客户不能为空")
	}
	meta, err := toJSON(u.Metadata)
	if err != nil {
		return wrap("update end user", err)
	}
	extra, err := encodeExtra(extraJSON{Limits: windowCfg(u.BudgetLimits)})
	if err != nil {
		return wrap("update end user", err)
	}
	return s.update(ctx, "update end user", "stllm_end_users", "end_user_id", u.ID,
		`UPDATE stllm_end_users SET alias = ?, blocked = ?, max_budget = ?, budget_duration = ?, budget_reset_at = ?,
			allowed_region = ?, default_model = ?, budget_id = ?, metadata = ?, extra = ?
		WHERE end_user_id = ?`,
		u.Alias, b2i(u.Blocked), toNullFloat(u.MaxBudget), u.BudgetDuration, toMsPtr(u.BudgetResetAt),
		u.AllowedRegion, u.DefaultModel, u.BudgetID, meta, extra, u.ID)
}

// DeleteEndUser removes a customer; core.ErrStoreNotFound when it does not exist.
func (s *Store) DeleteEndUser(ctx context.Context, id string) error {
	if err := s.deleteByID(ctx, "delete end user", "stllm_end_users", "end_user_id", id); err != nil {
		return err
	}
	return s.DeleteBudgetScope(ctx, core.ScopeEndUser, id)
}

// ListEndUsers returns one page of customers (newest first) and the total count.
func (s *Store) ListEndUsers(ctx context.Context, p core.Page) ([]core.EndUserRecord, int, error) {
	total, err := s.count(ctx, `SELECT COUNT(*) FROM stllm_end_users`)
	if err != nil {
		return nil, 0, wrap("list end users", err)
	}
	limit, offset := normPage(p)
	rows, err := s.query(ctx, `SELECT `+endUserCols+` FROM stllm_end_users ORDER BY created_at DESC, end_user_id ASC LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, 0, wrap("list end users", err)
	}
	defer rows.Close()
	out := make([]core.EndUserRecord, 0, min(limit, 64))
	for rows.Next() {
		u, err := scanEndUser(rows)
		if err != nil {
			return nil, 0, wrap("list end users", err)
		}
		out = append(out, *u)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, wrap("list end users", err)
	}
	return out, total, nil
}

// ResetEndUserBudget is ResetBudget for a customer.
func (s *Store) ResetEndUserBudget(ctx context.Context, id string, now, next time.Time) error {
	n, err := s.exec(ctx, `UPDATE stllm_end_users SET spend = 0, budget_reset_at = ?
		WHERE end_user_id = ? AND (budget_reset_at IS NULL OR budget_reset_at <= ?)`,
		next.UnixMilli(), id, now.UnixMilli())
	if err != nil {
		return wrap("reset end user budget", err)
	}
	if n > 0 {
		return nil
	}
	found, err := s.exists(ctx, "stllm_end_users", "end_user_id", id)
	if err != nil {
		return wrap("reset end user budget", err)
	}
	if !found {
		return core.ErrStoreNotFound
	}
	return nil
}

// ---------------------------------------------------------------- reusable budgets

const budgetCols = `budget_id, max_budget, soft_budget, budget_duration, rpm_limit, tpm_limit, max_parallel,
	model_max_budget, created_at, updated_at, created_by`

func scanBudget(r rowScanner) (*core.BudgetRecord, error) {
	var (
		b                core.BudgetRecord
		maxBudget, soft  sql.NullFloat64
		created, updated int64
		models           string
	)
	if err := r.Scan(&b.ID, &maxBudget, &soft, &b.BudgetDuration, &b.RPM, &b.TPM, &b.MaxParallel,
		&models, &created, &updated, &b.CreatedBy); err != nil {
		return nil, err
	}
	b.MaxBudget, b.SoftBudget = fromNullFloat(maxBudget), fromNullFloat(soft)
	b.CreatedAt, b.UpdatedAt = fromMs(created), fromMs(updated)
	if err := fromJSON(models, &b.ModelMaxBudget); err != nil {
		return nil, err
	}
	return &b, nil
}

// CreateBudget inserts a reusable budget. Zero CreatedAt/UpdatedAt are set to now (and written back to b).
func (s *Store) CreateBudget(ctx context.Context, b *core.BudgetRecord) error {
	if b == nil || b.ID == "" {
		return core.ErrBadRequest("预算 ID 不能为空")
	}
	models, err := toJSON(b.ModelMaxBudget)
	if err != nil {
		return wrap("create budget", err)
	}
	now := nowMs()
	if b.CreatedAt.IsZero() {
		b.CreatedAt = now
	}
	if b.UpdatedAt.IsZero() {
		b.UpdatedAt = now
	}
	return s.insert(ctx, "create budget", "预算已存在",
		`INSERT INTO stllm_budgets (`+budgetCols+`) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		b.ID, toNullFloat(b.MaxBudget), toNullFloat(b.SoftBudget), b.BudgetDuration, b.RPM, b.TPM, b.MaxParallel,
		models, toMs(b.CreatedAt), toMs(b.UpdatedAt), b.CreatedBy)
}

// GetBudget returns the budget or core.ErrStoreNotFound.
func (s *Store) GetBudget(ctx context.Context, id string) (*core.BudgetRecord, error) {
	b, err := scanBudget(s.queryRow(ctx, `SELECT `+budgetCols+` FROM stllm_budgets WHERE budget_id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, core.ErrStoreNotFound
	}
	if err != nil {
		return nil, wrap("get budget", err)
	}
	return b, nil
}

// UpdateBudget overwrites the mutable columns and stamps updated_at; created_at and created_by are kept.
func (s *Store) UpdateBudget(ctx context.Context, b *core.BudgetRecord) error {
	if b == nil {
		return core.ErrBadRequest("预算不能为空")
	}
	models, err := toJSON(b.ModelMaxBudget)
	if err != nil {
		return wrap("update budget", err)
	}
	b.UpdatedAt = nowMs()
	return s.update(ctx, "update budget", "stllm_budgets", "budget_id", b.ID,
		`UPDATE stllm_budgets SET max_budget = ?, soft_budget = ?, budget_duration = ?, rpm_limit = ?, tpm_limit = ?,
			max_parallel = ?, model_max_budget = ?, updated_at = ?
		WHERE budget_id = ?`,
		toNullFloat(b.MaxBudget), toNullFloat(b.SoftBudget), b.BudgetDuration, b.RPM, b.TPM,
		b.MaxParallel, models, toMs(b.UpdatedAt), b.ID)
}

// DeleteBudget removes a budget; core.ErrStoreNotFound when it does not exist.
func (s *Store) DeleteBudget(ctx context.Context, id string) error {
	return s.deleteByID(ctx, "delete budget", "stllm_budgets", "budget_id", id)
}

// ListBudgets returns every reusable budget, oldest first (capped at maxLimit*10 rows).
func (s *Store) ListBudgets(ctx context.Context) ([]core.BudgetRecord, error) {
	rows, err := s.query(ctx, `SELECT `+budgetCols+` FROM stllm_budgets ORDER BY created_at ASC, budget_id ASC LIMIT ?`, maxLimit*10)
	if err != nil {
		return nil, wrap("list budgets", err)
	}
	defer rows.Close()
	out := []core.BudgetRecord{}
	for rows.Next() {
		b, err := scanBudget(rows)
		if err != nil {
			return nil, wrap("list budgets", err)
		}
		out = append(out, *b)
	}
	if err := rows.Err(); err != nil {
		return nil, wrap("list budgets", err)
	}
	return out, nil
}

// ---------------------------------------------------------------- key tombstones

// DeleteKeyTombstone deletes a key and keeps a tombstone of its last state, in one transaction.
// core.ErrStoreNotFound when the key does not exist (an existing tombstone is left as it is).
func (s *Store) DeleteKeyTombstone(ctx context.Context, hash, deletedBy string) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return wrap("delete key", err)
	}
	defer tx.Rollback()
	k, err := scanKey(tx.QueryRowContext(ctx, s.d.rebind(`SELECT `+keyCols+` FROM stllm_keys WHERE key_hash = ?`), hash))
	if errors.Is(err, sql.ErrNoRows) {
		return core.ErrStoreNotFound
	}
	if err != nil {
		return wrap("delete key", err)
	}
	rec, err := toJSON(k)
	if err != nil {
		return wrap("delete key", err)
	}
	if _, err := tx.ExecContext(ctx, s.d.rebind(`INSERT INTO stllm_deleted_keys (key_hash, deleted_at, deleted_by, record)
		VALUES (?,?,?,?)`+s.d.upsert("key_hash", "deleted_at", "deleted_by", "record")),
		hash, nowMs().UnixMilli(), clean(deletedBy, maxStr), rec); err != nil {
		return wrap("delete key", err)
	}
	if _, err := tx.ExecContext(ctx, s.d.rebind(`DELETE FROM stllm_keys WHERE key_hash = ?`), hash); err != nil {
		return wrap("delete key", err)
	}
	if err := dropScope(ctx, s, tx, core.ScopeKey, hash); err != nil {
		return wrap("delete key", err)
	}
	if err := tx.Commit(); err != nil {
		return wrap("delete key", err)
	}
	return nil
}

// GetDeletedKey returns the tombstone of a deleted key or core.ErrStoreNotFound.
func (s *Store) GetDeletedKey(ctx context.Context, hash string) (*core.DeletedKey, error) {
	var (
		at      int64
		by, rec string
	)
	err := s.queryRow(ctx, `SELECT deleted_at, deleted_by, record FROM stllm_deleted_keys WHERE key_hash = ?`, hash).Scan(&at, &by, &rec)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, core.ErrStoreNotFound
	}
	if err != nil {
		return nil, wrap("get deleted key", err)
	}
	d := &core.DeletedKey{DeletedAt: fromMs(at), DeletedBy: by}
	if err := fromJSON(rec, &d.Key); err != nil {
		return nil, wrap("get deleted key", err)
	}
	return d, nil
}

// ---------------------------------------------------------------- access groups / settings

// UpsertAccessGroup inserts or replaces a runtime access group; created_at and created_by of an existing
// row are kept. Zero CreatedAt/UpdatedAt are set to now (and written back to g).
func (s *Store) UpsertAccessGroup(ctx context.Context, g *core.AccessGroupRecord) error {
	if g == nil || g.Name == "" {
		return core.ErrBadRequest("访问组名称不能为空")
	}
	models, err := toJSON(g.Models)
	if err != nil {
		return wrap("upsert access group", err)
	}
	now := nowMs()
	if g.CreatedAt.IsZero() {
		g.CreatedAt = now
	}
	if g.UpdatedAt.IsZero() {
		g.UpdatedAt = now
	}
	_, err = s.exec(ctx, `INSERT INTO stllm_access_groups (group_name, models, created_at, updated_at, created_by)
		VALUES (?,?,?,?,?)`+s.d.upsert("group_name", "models", "updated_at"),
		g.Name, models, toMs(g.CreatedAt), toMs(g.UpdatedAt), g.CreatedBy)
	if err != nil {
		return wrap("upsert access group", err)
	}
	return nil
}

func scanAccessGroup(r rowScanner) (*core.AccessGroupRecord, error) {
	var (
		g                core.AccessGroupRecord
		models           string
		created, updated int64
	)
	if err := r.Scan(&g.Name, &models, &created, &updated, &g.CreatedBy); err != nil {
		return nil, err
	}
	g.CreatedAt, g.UpdatedAt = fromMs(created), fromMs(updated)
	if err := fromJSON(models, &g.Models); err != nil {
		return nil, err
	}
	return &g, nil
}

// GetAccessGroup returns the runtime access group or core.ErrStoreNotFound.
func (s *Store) GetAccessGroup(ctx context.Context, name string) (*core.AccessGroupRecord, error) {
	g, err := scanAccessGroup(s.queryRow(ctx, `SELECT group_name, models, created_at, updated_at, created_by
		FROM stllm_access_groups WHERE group_name = ?`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, core.ErrStoreNotFound
	}
	if err != nil {
		return nil, wrap("get access group", err)
	}
	return g, nil
}

// DeleteAccessGroup removes a runtime access group; core.ErrStoreNotFound when it does not exist.
func (s *Store) DeleteAccessGroup(ctx context.Context, name string) error {
	return s.deleteByID(ctx, "delete access group", "stllm_access_groups", "group_name", name)
}

// ListAccessGroups returns every runtime access group, oldest first.
func (s *Store) ListAccessGroups(ctx context.Context) ([]core.AccessGroupRecord, error) {
	rows, err := s.query(ctx, `SELECT group_name, models, created_at, updated_at, created_by
		FROM stllm_access_groups ORDER BY created_at ASC, group_name ASC LIMIT ?`, maxLimit*10)
	if err != nil {
		return nil, wrap("list access groups", err)
	}
	defer rows.Close()
	out := []core.AccessGroupRecord{}
	for rows.Next() {
		g, err := scanAccessGroup(rows)
		if err != nil {
			return nil, wrap("list access groups", err)
		}
		out = append(out, *g)
	}
	if err := rows.Err(); err != nil {
		return nil, wrap("list access groups", err)
	}
	return out, nil
}

// GetSetting returns a runtime setting, "" when it was never set.
func (s *Store) GetSetting(ctx context.Context, key string) (string, error) {
	var v string
	err := s.queryRow(ctx, `SELECT setting_value FROM stllm_settings WHERE setting_key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", wrap("get setting", err)
	}
	return v, nil
}

// SetSetting stores a runtime setting, replacing any previous value.
func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	if key == "" {
		return core.ErrBadRequest("设置项名称不能为空")
	}
	_, err := s.exec(ctx, `INSERT INTO stllm_settings (setting_key, setting_value, updated_at) VALUES (?,?,?)`+
		s.d.upsert("setting_key", "setting_value", "updated_at"), key, value, nowMs().UnixMilli())
	if err != nil {
		return wrap("set setting", err)
	}
	return nil
}

// ---------------------------------------------------------------- spend counters

// memberKey addresses one (team, user) membership counter. NUL never occurs in ids.
func memberKey(teamID, userID string) string { return teamID + "\x00" + userID }

// applyMemberCost adds the aggregated cost to the memberships that exist; (team, user) pairs without a
// membership row are simply not counted. Rows are visited in sorted order like every other counter.
func applyMemberCost(ctx context.Context, tx execer, q string, m map[string]*spendAgg) error {
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		a := m[id]
		if a.cost == 0 {
			continue
		}
		teamID, userID, _ := strings.Cut(id, "\x00")
		if _, err := tx.ExecContext(ctx, q, a.cost, a.cost, teamID, userID); err != nil {
			return err
		}
	}
	return nil
}
