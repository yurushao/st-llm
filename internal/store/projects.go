package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"strings"

	"stllm/internal/core"
)

// Projects: one row per project in stllm_projects. The settings are a JSON document (they are never filtered
// on); the owning team is a column of its own, because "the projects of team X" is asked on every team
// deletion and by every team-scoped listing. A project's budget is the pool scope (ScopeProject, id) in
// stllm_budget_windows; the keys of a project carry its id in stllm_keys.project_id.

var _ core.ProjectStore = (*Store)(nil)

const projectCols = `project_id, team_id, body, created_at, updated_at`

func scanProject(r rowScanner) (*core.ProjectRecord, error) {
	var (
		p                core.ProjectRecord
		id, team, body   string
		created, updated int64
	)
	if err := r.Scan(&id, &team, &body, &created, &updated); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(body), &p); err != nil {
		return nil, err
	}
	// The columns are authoritative for what they hold.
	p.ID, p.TeamID, p.CreatedAt, p.UpdatedAt = id, team, fromMs(created), fromMs(updated)
	return &p, nil
}

func validProject(p *core.ProjectRecord) error {
	if p == nil || p.ID == "" || len(p.ID) > maxStr || strings.TrimRight(p.ID, " ") != p.ID {
		return core.ErrBadRequest("项目标识无效")
	}
	if p.TeamID == "" || len(p.TeamID) > maxStr {
		return core.ErrBadRequest("项目必须属于一个团队")
	}
	return nil
}

// CreateProject inserts the project together with a fresh pool budget, in one transaction. See
// core.ProjectStore.
func (s *Store) CreateProject(ctx context.Context, p *core.ProjectRecord, pool *core.PoolBudget, windows []core.BudgetWindow) error {
	const op = "create project"
	if err := validProject(p); err != nil {
		return err
	}
	if pool == nil {
		pool = &core.PoolBudget{}
	}
	if len(pool.BudgetDuration) > maxSlot {
		return core.ErrBadRequest("budget_duration 过长")
	}
	seen := map[string]bool{}
	for _, w := range windows {
		if w.Duration == "" || len(w.Duration) > maxSlot || seen[w.Duration] {
			return core.ErrBadRequest("budget_limits 中的 budget_duration 不能为空或重复")
		}
		seen[w.Duration] = true
	}
	now := nowMs()
	if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	}
	p.UpdatedAt = now
	body, err := json.Marshal(p)
	if err != nil {
		return wrap(op, err)
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return wrap(op, err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, s.d.rebind(`INSERT INTO stllm_projects (`+projectCols+`) VALUES (?,?,?,?,?)`),
		p.ID, p.TeamID, string(body), toMs(p.CreatedAt), toMs(p.UpdatedAt)); err != nil {
		if s.d.isDuplicate(err) {
			return conflict("项目已存在", err)
		}
		return wrap(op, err)
	}
	if err := dropScope(ctx, s, tx, core.ScopeProject, p.ID); err != nil {
		return wrap(op, err)
	}
	const ins = `INSERT INTO stllm_budget_windows
		(scope_kind, scope_id, slot, budget_duration, max_budget, soft_budget, spend, total_spend, reset_at, updated_at)
		VALUES (?,?,?,?,?,?,0,0,?,?)`
	if _, err := tx.ExecContext(ctx, s.d.rebind(ins), core.ScopeProject, p.ID, "", pool.BudgetDuration,
		toNullFloat(pool.MaxBudget), toNullFloat(pool.SoftBudget), toMsPtr(pool.BudgetResetAt), now.UnixMilli()); err != nil {
		return wrap(op, err)
	}
	sorted := append([]core.BudgetWindow(nil), windows...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Duration < sorted[j].Duration })
	for _, w := range sorted {
		if _, err := tx.ExecContext(ctx, s.d.rebind(ins), core.ScopeProject, p.ID, w.Duration, w.Duration,
			w.MaxBudget, sql.NullFloat64{}, toMsPtr(w.ResetAt), now.UnixMilli()); err != nil {
			return wrap(op, err)
		}
	}
	return wrap2(op, tx.Commit())
}

// GetProject returns the project or core.ErrStoreNotFound.
func (s *Store) GetProject(ctx context.Context, id string) (*core.ProjectRecord, error) {
	p, err := scanProject(s.queryRow(ctx, `SELECT `+projectCols+` FROM stllm_projects WHERE project_id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, core.ErrStoreNotFound
	}
	if err != nil {
		return nil, wrap("get project", err)
	}
	return p, nil
}

// UpdateProject overwrites the project's settings. The team is NOT changed here: moving a project is
// MoveProject, which refuses while keys are attached.
func (s *Store) UpdateProject(ctx context.Context, p *core.ProjectRecord) error {
	if err := validProject(p); err != nil {
		return err
	}
	p.UpdatedAt = nowMs()
	body, err := json.Marshal(p)
	if err != nil {
		return wrap("update project", err)
	}
	return s.update(ctx, "update project", "stllm_projects", "project_id", p.ID,
		`UPDATE stllm_projects SET body = ?, updated_at = ? WHERE project_id = ?`,
		string(body), toMs(p.UpdatedAt), p.ID)
}

// ListProjects returns one page of projects, oldest first, and the total number of matches.
func (s *Store) ListProjects(ctx context.Context, f core.ProjectFilter) ([]core.ProjectRecord, int, error) {
	const op = "list projects"
	var w where
	if f.TeamIDs != nil {
		if len(f.TeamIDs) == 0 {
			return []core.ProjectRecord{}, 0, nil
		}
		inList(&w, "team_id", f.TeamIDs)
	}
	total, err := s.count(ctx, `SELECT COUNT(*) FROM stllm_projects`+w.sql(), w.args...)
	if err != nil {
		return nil, 0, wrap(op, err)
	}
	limit, offset := normPage(f.Page)
	rows, err := s.query(ctx, `SELECT `+projectCols+` FROM stllm_projects`+w.sql()+
		` ORDER BY created_at ASC, project_id ASC LIMIT ? OFFSET ?`, append(w.args, limit, offset)...)
	if err != nil {
		return nil, 0, wrap(op, err)
	}
	defer rows.Close()
	out := make([]core.ProjectRecord, 0, min(limit, 64))
	for rows.Next() {
		p, err := scanProject(rows)
		if err != nil {
			return nil, 0, wrap(op, err)
		}
		out = append(out, *p)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, wrap(op, err)
	}
	return out, total, nil
}

func countProjectKeys(ctx context.Context, s *Store, tx *sql.Tx, id string) (int, error) {
	var n int
	err := tx.QueryRowContext(ctx, s.d.rebind(`SELECT COUNT(*) FROM stllm_keys WHERE project_id = ?`), id).Scan(&n)
	return n, err
}

// DeleteProject deletes a project and its budget rows unless keys are still attached. The project row is
// deleted (and thereby locked) before the keys are counted, and everything is rolled back when there are
// any. A key attached by a concurrent transaction after the count cannot be seen here; authentication
// refuses keys that name a project which does not exist, so such a key is unusable rather than uncapped.
func (s *Store) DeleteProject(ctx context.Context, id string) (int, error) {
	const op = "delete project"
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return 0, wrap(op, err)
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, s.d.rebind(`DELETE FROM stllm_projects WHERE project_id = ?`), id)
	if err != nil {
		return 0, wrap(op, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, wrap(op, err)
	}
	if n == 0 {
		return 0, core.ErrStoreNotFound
	}
	keys, err := countProjectKeys(ctx, s, tx, id)
	if err != nil {
		return 0, wrap(op, err)
	}
	if keys > 0 {
		return keys, nil // rolled back by the deferred Rollback
	}
	if err := dropScope(ctx, s, tx, core.ScopeProject, id); err != nil {
		return 0, wrap(op, err)
	}
	return 0, wrap2(op, tx.Commit())
}

// MoveProject stores the project with a new team unless keys are attached to it: a key always belongs to
// its project's team, so a project with keys cannot change teams.
func (s *Store) MoveProject(ctx context.Context, p *core.ProjectRecord) (int, error) {
	const op = "move project"
	if err := validProject(p); err != nil {
		return 0, err
	}
	p.UpdatedAt = nowMs()
	body, err := json.Marshal(p)
	if err != nil {
		return 0, wrap(op, err)
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return 0, wrap(op, err)
	}
	defer tx.Rollback()
	// The existence probe doubles as the row lock on PostgreSQL / MySQL.
	var one int
	lock := `SELECT 1 FROM stllm_projects WHERE project_id = ?`
	if s.d != dialectSQLite {
		lock += ` FOR UPDATE`
	}
	if err := tx.QueryRowContext(ctx, s.d.rebind(lock), p.ID).Scan(&one); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, core.ErrStoreNotFound
		}
		return 0, wrap(op, err)
	}
	keys, err := countProjectKeys(ctx, s, tx, p.ID)
	if err != nil {
		return 0, wrap(op, err)
	}
	if keys > 0 {
		return keys, nil
	}
	if _, err := tx.ExecContext(ctx, s.d.rebind(`UPDATE stllm_projects SET team_id = ?, body = ?, updated_at = ? WHERE project_id = ?`),
		p.TeamID, string(body), toMs(p.UpdatedAt), p.ID); err != nil {
		return 0, wrap(op, err)
	}
	return 0, wrap2(op, tx.Commit())
}

// ProjectBudgets reads the budget rows of many projects at once (a listing would otherwise cost two reads
// per project).
func (s *Store) ProjectBudgets(ctx context.Context, ids []string) (map[string]*core.PoolBudget, error) {
	const op = "project budgets"
	out := make(map[string]*core.PoolBudget, len(ids))
	for start := 0; start < len(ids); start += scopeChunk {
		chunk := ids[start:min(start+scopeChunk, len(ids))]
		args := make([]any, 0, len(chunk)+1)
		args = append(args, core.ScopeProject)
		for _, id := range chunk {
			args = append(args, id)
		}
		rows, err := s.query(ctx, `SELECT scope_id, slot, budget_duration, max_budget, soft_budget, spend, total_spend, reset_at, updated_at
			FROM stllm_budget_windows WHERE scope_kind = ? AND scope_id IN (`+strings.TrimSuffix(strings.Repeat("?,", len(chunk)), ",")+`)
			ORDER BY scope_id ASC, slot ASC`, args...)
		if err != nil {
			return nil, wrap(op, err)
		}
		for rows.Next() {
			var (
				id, slot, duration string
				max, soft          sql.NullFloat64
				spend, total       float64
				reset              sql.NullInt64
				updated            int64
			)
			if err := rows.Scan(&id, &slot, &duration, &max, &soft, &spend, &total, &reset, &updated); err != nil {
				rows.Close()
				return nil, wrap(op, err)
			}
			p := out[id]
			if p == nil {
				p = &core.PoolBudget{Kind: core.ScopeProject, ID: id}
				out[id] = p
			}
			if slot == "" {
				p.BudgetDuration, p.MaxBudget, p.SoftBudget = duration, fromNullFloat(max), fromNullFloat(soft)
				p.Spend, p.TotalSpend, p.BudgetResetAt, p.UpdatedAt = spend, total, fromMsPtr(reset), fromMs(updated)
			} else {
				p.Windows = append(p.Windows, core.BudgetWindow{Duration: duration, MaxBudget: max.Float64, Spend: spend, ResetAt: fromMsPtr(reset)})
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, wrap(op, err)
		}
	}
	return out, nil
}

// dropProjectsOfTeam removes every project of a team with its budget rows. Called inside the transaction
// that deletes the team, so no project can be left pointing at a team that is gone.
func dropProjectsOfTeam(ctx context.Context, s *Store, tx *sql.Tx, teamID string) error {
	rows, err := tx.QueryContext(ctx, s.d.rebind(`SELECT project_id FROM stllm_projects WHERE team_id = ? ORDER BY project_id`), teamID)
	if err != nil {
		return err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if len(ids) == 0 {
		return nil
	}
	for _, id := range ids {
		if err := dropScope(ctx, s, tx, core.ScopeProject, id); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, s.d.rebind(`DELETE FROM stllm_projects WHERE team_id = ?`), teamID)
	return err
}
