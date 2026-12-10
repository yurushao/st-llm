package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"stllm/internal/core"
)

var _ core.BudgetStore = (*Store)(nil)

// ---------------------------------------------------------------- "extra" column

// extraJSON is the optional, never-filtered-on part of an entity row, stored as JSON in its "extra" column
// (NULL when everything is unset, so rows written before the column existed read the same as empty ones).
type extraJSON struct {
	SoftBudget *float64            `json:"soft_budget,omitempty"`
	BudgetID   string              `json:"budget_id,omitempty"`
	Limits     []windowJSON        `json:"budget_limits,omitempty"`
	Aliases    map[string]string   `json:"aliases,omitempty"`
	Fallbacks  map[string][]string `json:"budget_fallbacks,omitempty"`
}

// windowJSON is the stored configuration of one budget window; its counters live in stllm_budget_windows.
type windowJSON struct {
	Duration  string  `json:"d"`
	MaxBudget float64 `json:"max"`
}

func windowCfg(ws []core.BudgetWindow) []windowJSON {
	if len(ws) == 0 {
		return nil
	}
	out := make([]windowJSON, len(ws))
	for i, w := range ws {
		out[i] = windowJSON{Duration: w.Duration, MaxBudget: w.MaxBudget}
	}
	return out
}

func (x *extraJSON) windows() []core.BudgetWindow {
	if len(x.Limits) == 0 {
		return nil
	}
	out := make([]core.BudgetWindow, len(x.Limits))
	for i, w := range x.Limits {
		out[i] = core.BudgetWindow{Duration: w.Duration, MaxBudget: w.MaxBudget}
	}
	return out
}

func encodeExtra(x extraJSON) (sql.NullString, error) {
	if x.SoftBudget == nil && x.BudgetID == "" && len(x.Limits) == 0 && len(x.Aliases) == 0 && len(x.Fallbacks) == 0 {
		return sql.NullString{}, nil
	}
	b, err := json.Marshal(x)
	if err != nil {
		return sql.NullString{}, err
	}
	return sql.NullString{String: string(b), Valid: true}, nil
}

func decodeExtra(v sql.NullString) (extraJSON, error) {
	var x extraJSON
	if !v.Valid || v.String == "" {
		return x, nil
	}
	err := json.Unmarshal([]byte(v.String), &x)
	return x, err
}

// ---------------------------------------------------------------- budget windows

const (
	maxSlot = 32 // slot / duration column width
	// scopeChunk bounds the IN list of the "which scopes have rows" probe in WriteSpend.
	scopeChunk = 400
)

func validScope(kind, id string) error {
	if kind == "" || len(kind) > 16 || id == "" || len(id) > maxStr {
		return core.ErrBadRequest("预算对象无效")
	}
	return nil
}

// ListBudgetWindows returns the windows of a scope (never its main pool budget), ordered by duration.
func (s *Store) ListBudgetWindows(ctx context.Context, kind, id string) ([]core.BudgetWindow, error) {
	rows, err := s.query(ctx, `SELECT budget_duration, max_budget, spend, reset_at FROM stllm_budget_windows
		WHERE scope_kind = ? AND scope_id = ? AND slot <> '' ORDER BY slot ASC`, kind, id)
	if err != nil {
		return nil, wrap("list budget windows", err)
	}
	defer rows.Close()
	out := []core.BudgetWindow{}
	for rows.Next() {
		var (
			w     core.BudgetWindow
			max   sql.NullFloat64
			reset sql.NullInt64
		)
		if err := rows.Scan(&w.Duration, &max, &w.Spend, &reset); err != nil {
			return nil, wrap("list budget windows", err)
		}
		w.MaxBudget, w.ResetAt = max.Float64, fromMsPtr(reset)
		out = append(out, w)
	}
	if err := rows.Err(); err != nil {
		return nil, wrap("list budget windows", err)
	}
	return out, nil
}

// SetBudgetWindows makes ws the scope's set of windows, in one transaction. See core.BudgetStore.
func (s *Store) SetBudgetWindows(ctx context.Context, kind, id string, ws []core.BudgetWindow, fresh bool) error {
	const op = "set budget windows"
	if err := validScope(kind, id); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, w := range ws {
		if w.Duration == "" || len(w.Duration) > maxSlot || seen[w.Duration] {
			return core.ErrBadRequest("budget_limits 中的 budget_duration 不能为空或重复")
		}
		seen[w.Duration] = true
	}
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return wrap(op, err)
	}
	defer tx.Rollback()
	if fresh {
		if _, err := tx.ExecContext(ctx, s.d.rebind(`DELETE FROM stllm_budget_windows WHERE scope_kind = ? AND scope_id = ? AND slot <> ''`), kind, id); err != nil {
			return wrap(op, err)
		}
	} else {
		rows, err := tx.QueryContext(ctx, s.d.rebind(`SELECT slot FROM stllm_budget_windows WHERE scope_kind = ? AND scope_id = ? AND slot <> ''`), kind, id)
		if err != nil {
			return wrap(op, err)
		}
		var stale []string
		for rows.Next() {
			var slot string
			if err := rows.Scan(&slot); err != nil {
				rows.Close()
				return wrap(op, err)
			}
			if !seen[slot] {
				stale = append(stale, slot)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return wrap(op, err)
		}
		for _, slot := range stale {
			if _, err := tx.ExecContext(ctx, s.d.rebind(`DELETE FROM stllm_budget_windows WHERE scope_kind = ? AND scope_id = ? AND slot = ?`), kind, id, slot); err != nil {
				return wrap(op, err)
			}
		}
	}
	now := nowMs().UnixMilli()
	// An existing window keeps its counters: only the limit (and updated_at) are overwritten.
	q := s.d.rebind(`INSERT INTO stllm_budget_windows
		(scope_kind, scope_id, slot, budget_duration, max_budget, soft_budget, spend, total_spend, reset_at, updated_at)
		VALUES (?,?,?,?,?,NULL,?,?,?,?)` + s.d.upsert("scope_kind, scope_id, slot", "max_budget", "updated_at"))
	sorted := append([]core.BudgetWindow(nil), ws...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Duration < sorted[j].Duration })
	for _, w := range sorted {
		if _, err := tx.ExecContext(ctx, q, kind, id, w.Duration, w.Duration, w.MaxBudget, w.Spend, w.Spend, toMsPtr(w.ResetAt), now); err != nil {
			return wrap(op, err)
		}
	}
	return wrap2(op, tx.Commit())
}

func wrap2(op string, err error) error {
	if err == nil {
		return nil
	}
	return wrap(op, err)
}

// ResetBudgetWindow zeroes one slot's window spend when its reset time has passed (compare-and-set). A slot
// that does not exist is not an error: the entity or the window was removed meanwhile.
func (s *Store) ResetBudgetWindow(ctx context.Context, kind, id, slot string, now, next time.Time) error {
	_, err := s.exec(ctx, `UPDATE stllm_budget_windows SET spend = 0, reset_at = ?, updated_at = ?
		WHERE scope_kind = ? AND scope_id = ? AND slot = ? AND (reset_at IS NULL OR reset_at <= ?)`,
		next.UnixMilli(), nowMs().UnixMilli(), kind, id, slot, now.UnixMilli())
	return wrap2("reset budget window", err)
}

// DeleteBudgetScope removes every row (windows and pool budget) of a scope.
func (s *Store) DeleteBudgetScope(ctx context.Context, kind, id string) error {
	return wrap2("delete budget scope", dropScope(ctx, s, s.w, kind, id))
}

func dropScope(ctx context.Context, s *Store, ex execer, kind, id string) error {
	_, err := ex.ExecContext(ctx, s.d.rebind(`DELETE FROM stllm_budget_windows WHERE scope_kind = ? AND scope_id = ?`), kind, id)
	return err
}

// dropMemberScopesOfTeam removes the windows of every membership of a team (scope ids share the
// length-prefixed team id, see core.MemberScopeID).
func dropMemberScopesOfTeam(ctx context.Context, s *Store, ex execer, teamID string) error {
	prefix := core.MemberScopeID(teamID, "")
	pat := strings.NewReplacer("!", "!!", "%", "!%", "_", "!_").Replace(prefix) + "%"
	_, err := ex.ExecContext(ctx, s.d.rebind(`DELETE FROM stllm_budget_windows WHERE scope_kind = ? AND scope_id LIKE ? ESCAPE '!'`),
		core.ScopeMember, pat)
	return err
}

// ---------------------------------------------------------------- pool budgets

const poolCols = `scope_id, budget_duration, max_budget, soft_budget, spend, total_spend, reset_at, updated_at`

func scanPool(r rowScanner, kind string) (*core.PoolBudget, error) {
	var (
		p         core.PoolBudget
		max, soft sql.NullFloat64
		reset     sql.NullInt64
		updated   int64
	)
	if err := r.Scan(&p.ID, &p.BudgetDuration, &max, &soft, &p.Spend, &p.TotalSpend, &reset, &updated); err != nil {
		return nil, err
	}
	p.Kind = kind
	p.MaxBudget, p.SoftBudget, p.BudgetResetAt, p.UpdatedAt = fromNullFloat(max), fromNullFloat(soft), fromMsPtr(reset), fromMs(updated)
	return &p, nil
}

// GetPool returns the pool budget of a scope with its windows, or core.ErrStoreNotFound.
func (s *Store) GetPool(ctx context.Context, kind, id string) (*core.PoolBudget, error) {
	p, err := scanPool(s.queryRow(ctx, `SELECT `+poolCols+` FROM stllm_budget_windows
		WHERE scope_kind = ? AND scope_id = ? AND slot = ''`, kind, id), kind)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, core.ErrStoreNotFound
	}
	if err != nil {
		return nil, wrap("get pool budget", err)
	}
	if p.Windows, err = s.ListBudgetWindows(ctx, kind, id); err != nil {
		return nil, err
	}
	return p, nil
}

// PutPool creates the pool budget or overwrites its settings; counters of an existing pool are kept.
func (s *Store) PutPool(ctx context.Context, p *core.PoolBudget) error {
	if p == nil {
		return core.ErrBadRequest("预算对象无效")
	}
	if err := validScope(p.Kind, p.ID); err != nil {
		return err
	}
	if len(p.BudgetDuration) > maxSlot {
		return core.ErrBadRequest("budget_duration 过长")
	}
	p.UpdatedAt = nowMs()
	_, err := s.exec(ctx, `INSERT INTO stllm_budget_windows
		(scope_kind, scope_id, slot, budget_duration, max_budget, soft_budget, spend, total_spend, reset_at, updated_at)
		VALUES (?,?,'',?,?,?,0,0,?,?)`+
		s.d.upsert("scope_kind, scope_id, slot", "budget_duration", "max_budget", "soft_budget", "reset_at", "updated_at"),
		p.Kind, p.ID, p.BudgetDuration, toNullFloat(p.MaxBudget), toNullFloat(p.SoftBudget), toMsPtr(p.BudgetResetAt), toMs(p.UpdatedAt))
	return wrap2("put pool budget", err)
}

// ListPools returns the pool budgets of one kind ordered by id (windows are not loaded).
func (s *Store) ListPools(ctx context.Context, kind string) ([]core.PoolBudget, error) {
	rows, err := s.query(ctx, `SELECT `+poolCols+` FROM stllm_budget_windows WHERE scope_kind = ? AND slot = '' ORDER BY scope_id ASC`, kind)
	if err != nil {
		return nil, wrap("list pool budgets", err)
	}
	defer rows.Close()
	out := []core.PoolBudget{}
	for rows.Next() {
		p, err := scanPool(rows, kind)
		if err != nil {
			return nil, wrap("list pool budgets", err)
		}
		out = append(out, *p)
	}
	return out, wrap2("list pool budgets", rows.Err())
}

// ---------------------------------------------------------------- documents

func validDoc(kind, id string) error {
	if kind == "" || len(kind) > 16 || id == "" || len(id) > maxStr {
		return core.ErrBadRequest("对象标识无效")
	}
	return nil
}

// PutDoc stores a JSON document. With create an existing document is a 409 conflict; otherwise the body is
// replaced and created_at kept.
func (s *Store) PutDoc(ctx context.Context, kind, id string, body []byte, create bool) error {
	if err := validDoc(kind, id); err != nil {
		return err
	}
	now := nowMs().UnixMilli()
	const ins = `INSERT INTO stllm_docs (doc_kind, doc_id, body, created_at, updated_at) VALUES (?,?,?,?,?)`
	if create {
		return s.insert(ctx, "put document", "对象已存在", ins, kind, id, string(body), now, now)
	}
	_, err := s.exec(ctx, ins+s.d.upsert("doc_kind, doc_id", "body", "updated_at"), kind, id, string(body), now, now)
	return wrap2("put document", err)
}

// GetDoc returns the document body or core.ErrStoreNotFound.
func (s *Store) GetDoc(ctx context.Context, kind, id string) ([]byte, error) {
	var body string
	err := s.queryRow(ctx, `SELECT body FROM stllm_docs WHERE doc_kind = ? AND doc_id = ?`, kind, id).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, core.ErrStoreNotFound
	}
	if err != nil {
		return nil, wrap("get document", err)
	}
	return []byte(body), nil
}

// DeleteDoc removes a document; core.ErrStoreNotFound when it does not exist.
func (s *Store) DeleteDoc(ctx context.Context, kind, id string) error {
	n, err := s.exec(ctx, `DELETE FROM stllm_docs WHERE doc_kind = ? AND doc_id = ?`, kind, id)
	if err != nil {
		return wrap("delete document", err)
	}
	if n == 0 {
		return core.ErrStoreNotFound
	}
	return nil
}

// ListDocs returns every document of a kind ordered by id.
func (s *Store) ListDocs(ctx context.Context, kind string) ([][]byte, error) {
	rows, err := s.query(ctx, `SELECT body FROM stllm_docs WHERE doc_kind = ? ORDER BY doc_id ASC`, kind)
	if err != nil {
		return nil, wrap("list documents", err)
	}
	defer rows.Close()
	out := [][]byte{}
	for rows.Next() {
		var body string
		if err := rows.Scan(&body); err != nil {
			return nil, wrap("list documents", err)
		}
		out = append(out, []byte(body))
	}
	return out, wrap2("list documents", rows.Err())
}

// ListTeamsByOrg returns the teams of an organization, oldest first.
func (s *Store) ListTeamsByOrg(ctx context.Context, orgID string) ([]core.TeamRecord, error) {
	if orgID == "" {
		return []core.TeamRecord{}, nil
	}
	rows, err := s.query(ctx, `SELECT `+teamCols+` FROM stllm_teams WHERE org_id = ? ORDER BY created_at ASC, team_id ASC`, orgID)
	if err != nil {
		return nil, wrap("list teams by org", err)
	}
	defer rows.Close()
	out := []core.TeamRecord{}
	for rows.Next() {
		t, err := scanTeam(rows)
		if err != nil {
			return nil, wrap("list teams by org", err)
		}
		out = append(out, *t)
	}
	return out, wrap2("list teams by org", rows.Err())
}

// ---------------------------------------------------------------- spend counters of scopes

// scopeRef addresses the rows of one scope in stllm_budget_windows.
type scopeRef struct{ kind, id string }

// applyScopeCost adds the aggregated cost to every row (each window and the pool budget) of the scopes
// that have any. One probe finds which of the batch's scopes have rows at all, so a deployment that uses
// none pays a single indexed read per batch; rows are then updated in sorted order like every other counter.
func (s *Store) applyScopeCost(ctx context.Context, tx *sql.Tx, scopes map[scopeRef]*spendAgg) error {
	if len(scopes) == 0 {
		return nil
	}
	ids := make([]string, 0, len(scopes))
	seen := map[string]struct{}{}
	for ref, a := range scopes {
		if a.cost == 0 {
			continue
		}
		if _, ok := seen[ref.id]; !ok {
			seen[ref.id] = struct{}{}
			ids = append(ids, ref.id)
		}
	}
	sort.Strings(ids)
	var present []scopeRef
	for start := 0; start < len(ids); start += scopeChunk {
		chunk := ids[start:min(start+scopeChunk, len(ids))]
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}
		rows, err := tx.QueryContext(ctx, `SELECT DISTINCT scope_kind, scope_id FROM stllm_budget_windows WHERE scope_id IN `+s.d.values(1, len(chunk)), args...)
		if err != nil {
			return err
		}
		for rows.Next() {
			var ref scopeRef
			if err := rows.Scan(&ref.kind, &ref.id); err != nil {
				rows.Close()
				return err
			}
			if a := scopes[ref]; a != nil && a.cost != 0 {
				present = append(present, ref)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
	}
	if len(present) == 0 {
		return nil
	}
	sort.Slice(present, func(i, j int) bool {
		if present[i].kind != present[j].kind {
			return present[i].kind < present[j].kind
		}
		return present[i].id < present[j].id
	})
	q := s.d.rebind(`UPDATE stllm_budget_windows SET spend = spend + ?, total_spend = total_spend + ? WHERE scope_kind = ? AND scope_id = ?`)
	for _, ref := range present {
		a := scopes[ref]
		if _, err := tx.ExecContext(ctx, q, a.cost, a.cost, ref.kind, ref.id); err != nil {
			return err
		}
	}
	return nil
}
