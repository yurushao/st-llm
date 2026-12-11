package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"math/rand/v2"
	"sort"
	"strings"
	"time"

	"stllm/internal/core"
)

const (
	logCols = `request_id, start_ms, end_ms, log_day, key_hash, key_alias, team_id, user_id, end_user, endpoint,
	model_group, deployment_id, provider, upstream_model, prompt_tokens, completion_tokens, cache_read_tokens,
	total_tokens, cost, req_status, http_status, error_code, error_message, latency_ms, ttft_ms, is_stream,
	cache_hit, attempts, fallback_from, client_ip, user_agent, tags, request_body, response_body, response_id,
	project_id, session_id, route_info, extra`
	logColCount = 39
	// insertChunk keeps a multi-row insert well under every driver's parameter limit
	// (SQLite 32766, PostgreSQL 65535).
	insertChunk = 200
	// purgeChunk bounds one DELETE so purging never holds long locks.
	purgeChunk = 2000
	// summaryMaxRows caps the number of buckets a Summary call may return.
	summaryMaxRows = 10000
	spendRetries   = 5
)

type spendAgg struct {
	cost float64
	at   time.Time
}

// errSpendRace reports that another transaction inserted one of our request ids between
// the existence check and the insert (only possible on the non-RETURNING path). The
// transaction is rolled back and retried, so the next attempt sees those rows as existing.
var errSpendRace = errors.New("store: concurrent insert of the same request id")

// normRequestID is the canonical form of a request id as stored and compared. Trailing
// spaces are dropped because MySQL's PAD SPACE collations treat "a" and "a " as equal.
func normRequestID(id string) string {
	return strings.TrimRight(clean(id, maxStr), " ")
}

// dedupeLogs drops repeated request ids inside one batch (first occurrence wins) and
// returns the canonical id of every remaining row.
func dedupeLogs(logs []core.SpendLog) ([]*core.SpendLog, []string) {
	uniq := make([]*core.SpendLog, 0, len(logs))
	ids := make([]string, 0, len(logs))
	seen := make(map[string]struct{}, len(logs))
	for i := range logs {
		id := normRequestID(logs[i].RequestID)
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		uniq = append(uniq, &logs[i])
		ids = append(ids, id)
	}
	return uniq, ids
}

// deltaKey identifies a linked delta so a batch that carries the same record twice
// charges it once.
type deltaKey struct {
	requestID, key, team, user, endUser string
	cost                                float64
	at                                  int64
	skipUser                            bool
	charges                             string
}

// chargeSig folds a delta's pool charges into a comparable string ("" for none, the common case).
func chargeSig(cs []core.Charge) string {
	if len(cs) == 0 {
		return ""
	}
	var b strings.Builder
	for _, c := range cs {
		b.WriteString(c.Kind)
		b.WriteByte(0)
		b.WriteString(c.ID)
		b.WriteByte(0)
	}
	return b.String()
}

// aggregateDeltas folds the applicable deltas per entity. A delta applies when it is
// unlinked (empty RequestID) or when its request id is in inserted, i.e. its log row was
// newly written by this very transaction. Exact repeats of a linked delta count once.
func aggregateDeltas(deltas []core.SpendDelta, inserted map[string]struct{}) (keys, teams, users, members, endUsers map[string]*spendAgg, create map[string]struct{}, scopes map[scopeRef]*spendAgg) {
	keys, teams, users = map[string]*spendAgg{}, map[string]*spendAgg{}, map[string]*spendAgg{}
	members, endUsers = map[string]*spendAgg{}, map[string]*spendAgg{}
	scopes = map[scopeRef]*spendAgg{}
	addScope := func(kind, id string, cost float64, at time.Time) {
		if id == "" || kind == "" {
			return
		}
		ref := scopeRef{kind, id}
		a := scopes[ref]
		if a == nil {
			a = &spendAgg{}
			scopes[ref] = a
		}
		a.cost += cost
		if at.After(a.at) {
			a.at = at
		}
	}
	add := func(m map[string]*spendAgg, id string, cost float64, at time.Time) {
		if id == "" {
			return
		}
		a := m[id]
		if a == nil {
			a = &spendAgg{}
			m[id] = a
		}
		a.cost += cost
		if at.After(a.at) {
			a.at = at
		}
	}
	var seen map[deltaKey]struct{}
	for _, d := range deltas {
		cost := d.Cost
		if math.IsNaN(cost) || math.IsInf(cost, 0) {
			cost = 0 // never let a corrupt number poison the counters
		}
		if d.RequestID != "" {
			id := normRequestID(d.RequestID)
			if _, ok := inserted[id]; !ok {
				continue // row already existed (replay) or is not part of this call
			}
			k := deltaKey{id, d.KeyHash, d.TeamID, d.UserID, d.EndUser, cost, d.At.UnixNano(), d.SkipUserSpend, chargeSig(d.Charges)}
			if _, dup := seen[k]; dup {
				continue
			}
			if seen == nil {
				seen = make(map[deltaKey]struct{}, len(deltas))
			}
			seen[k] = struct{}{}
		}
		at := d.At
		if at.IsZero() {
			at = time.Now()
		}
		add(keys, d.KeyHash, cost, at)
		add(teams, d.TeamID, cost, at)
		if !d.SkipUserSpend {
			add(users, d.UserID, cost, at)
		}
		// The member counter follows the same delta: a key that belongs to a team and a user charges that
		// user's membership in that team (when one exists), so it shares the exactly-once guarantee.
		if d.TeamID != "" && d.UserID != "" {
			add(members, memberKey(d.TeamID, d.UserID), cost, at)
		}
		add(endUsers, d.EndUser, cost, at)
		// The same delta feeds the budget windows of each entity and the pool scopes it names. A scope
		// listed twice in one delta is charged once.
		addScope(core.ScopeKey, d.KeyHash, cost, at)
		addScope(core.ScopeTeam, d.TeamID, cost, at)
		if !d.SkipUserSpend {
			addScope(core.ScopeUser, d.UserID, cost, at)
		}
		if d.TeamID != "" && d.UserID != "" {
			addScope(core.ScopeMember, core.MemberScopeID(d.TeamID, d.UserID), cost, at)
		}
		addScope(core.ScopeEndUser, d.EndUser, cost, at)
		for i, c := range d.Charges {
			dup := false
			for _, p := range d.Charges[:i] {
				if p == c {
					dup = true
					break
				}
			}
			if !dup {
				addScope(c.Kind, c.ID, cost, at)
			}
		}
		if d.CreateEndUser && d.EndUser != "" {
			if create == nil {
				create = map[string]struct{}{}
			}
			create[d.EndUser] = struct{}{}
		}
	}
	return
}

// sortedIDs returns the ids in sorted order, so concurrent transactions always lock rows
// in the same order.
func sortedIDs(m map[string]*spendAgg) []string {
	ids := make([]string, 0, len(m))
	for id := range m {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// WriteSpend inserts the log rows and applies the spend deltas in ONE transaction.
//
// Log rows whose request_id already exists (or repeats inside the batch) are skipped. A
// delta with a RequestID is applied only when that row was newly inserted by this call, so
// retries and replays in any grouping charge every request exactly once. Deltas without a
// RequestID are unlinked and always applied.
func (s *Store) WriteSpend(ctx context.Context, logs []core.SpendLog, deltas []core.SpendDelta) error {
	if len(logs) == 0 && len(deltas) == 0 {
		return nil
	}
	uniq, ids := dedupeLogs(logs)

	for attempt := 1; ; attempt++ {
		err := s.writeSpendOnce(ctx, uniq, ids, deltas)
		if err == nil {
			return nil
		}
		if attempt >= spendRetries || ctx.Err() != nil || !(errors.Is(err, errSpendRace) || s.d.isRetryable(err)) {
			return wrap("write spend", err)
		}
		// Deadlock / serialization failure / lost insert race: the transaction was rolled
		// back, retry it.
		backoff := time.Duration(attempt*attempt)*10*time.Millisecond + time.Duration(rand.IntN(10))*time.Millisecond
		t := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			t.Stop()
			return wrap("write spend", ctx.Err())
		case <-t.C:
		}
	}
}

func (s *Store) writeSpendOnce(ctx context.Context, logs []*core.SpendLog, ids []string, deltas []core.SpendDelta) error {
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// inserted holds the request ids of the rows this transaction really wrote.
	inserted := make(map[string]struct{}, len(logs))
	returning := s.d != dialectMySQL && !s.noReturning
	for start := 0; start < len(logs); start += insertChunk {
		end := min(start+insertChunk, len(logs))
		if returning {
			err = s.insertLogsReturning(ctx, tx, logs[start:end], ids[start:end], inserted)
		} else {
			err = s.insertLogsVerified(ctx, tx, logs[start:end], ids[start:end], inserted)
		}
		if err != nil {
			return err
		}
	}

	if len(inserted) > 0 {
		if err := s.insertLogTags(ctx, tx, logs, ids, inserted); err != nil {
			return err
		}
		if err := s.applyRollup(ctx, tx, logs, ids, inserted); err != nil {
			return err
		}
	}

	keys, teams, users, members, endUsers, create, scopes := aggregateDeltas(deltas, inserted)
	keyQ := s.d.rebind(`UPDATE stllm_keys SET spend = spend + ?, total_spend = total_spend + ?,
		last_used_at = CASE WHEN last_used_at IS NULL OR last_used_at < ? THEN ? ELSE last_used_at END
		WHERE key_hash = ?`)
	for _, id := range sortedIDs(keys) {
		a := keys[id]
		at := a.at.UnixMilli()
		if _, err := tx.ExecContext(ctx, keyQ, a.cost, a.cost, at, at, id); err != nil {
			return err
		}
	}
	if err := applyCost(ctx, tx, s.d.rebind(`UPDATE stllm_teams SET spend = spend + ?, total_spend = total_spend + ? WHERE team_id = ?`), teams); err != nil {
		return err
	}
	if err := applyCost(ctx, tx, s.d.rebind(`UPDATE stllm_users SET spend = spend + ?, total_spend = total_spend + ? WHERE user_id = ?`), users); err != nil {
		return err
	}
	if err := applyMemberCost(ctx, tx, s.d.rebind(`UPDATE stllm_team_members SET spend = spend + ?, total_spend = total_spend + ?
		WHERE team_id = ? AND user_id = ?`), members); err != nil {
		return err
	}
	// Customers are counted when their record exists. A delta flagged CreateEndUser creates the missing
	// record first (the gateway sets the flag only within its auto-creation caps); every request is
	// attributed in the log rows either way.
	if err := s.createEndUsers(ctx, tx, create); err != nil {
		return err
	}
	if err := applyCost(ctx, tx, s.d.rebind(`UPDATE stllm_end_users SET spend = spend + ?, total_spend = total_spend + ? WHERE end_user_id = ?`), endUsers); err != nil {
		return err
	}
	// Budget windows (budget_limits) of those entities and the pool budgets (organization, tag, access
	// group): same transaction, same exactly-once rule.
	if err := s.applyScopeCost(ctx, tx, scopes); err != nil {
		return err
	}
	return tx.Commit()
}

func insertLogsSQL(d dialect, logs []*core.SpendLog, ids []string) (string, []any, error) {
	args := make([]any, 0, len(logs)*logColCount)
	for i, l := range logs {
		a, err := logArgs(l, ids[i])
		if err != nil {
			return "", nil, err
		}
		args = append(args, a[:]...)
	}
	q := `INSERT INTO stllm_spend_logs (` + logCols + `) VALUES ` +
		d.values(len(logs), logColCount) + d.onConflictIgnore("request_id")
	return q, args, nil
}

// insertLogsReturning (SQLite, PostgreSQL) lets the database report exactly which rows it
// inserted; a row lost to a concurrent writer is simply not returned.
func (s *Store) insertLogsReturning(ctx context.Context, tx *sql.Tx, logs []*core.SpendLog, ids []string, inserted map[string]struct{}) error {
	q, args, err := insertLogsSQL(s.d, logs, ids)
	if err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, q+` RETURNING request_id`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		inserted[id] = struct{}{}
	}
	return rows.Err()
}

// insertLogsVerified (MySQL, which has no RETURNING) reads the ids that already exist,
// inserts the rest and verifies that every one of them was really inserted. If a concurrent
// transaction slipped one of the same ids in between, the affected-row count is short and
// errSpendRace makes the caller roll back and retry.
func (s *Store) insertLogsVerified(ctx context.Context, tx *sql.Tx, logs []*core.SpendLog, ids []string, inserted map[string]struct{}) error {
	idArgs := make([]any, len(ids))
	for i, id := range ids {
		idArgs[i] = id
	}
	rows, err := tx.QueryContext(ctx, `SELECT request_id FROM stllm_spend_logs WHERE request_id IN `+s.d.values(1, len(ids)), idArgs...)
	if err != nil {
		return err
	}
	existing := map[string]struct{}{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		existing[id] = struct{}{}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	fresh, freshIDs := logs, ids
	if len(existing) > 0 {
		fresh, freshIDs = make([]*core.SpendLog, 0, len(logs)), make([]string, 0, len(ids))
		for i, id := range ids {
			if _, ok := existing[id]; !ok {
				fresh, freshIDs = append(fresh, logs[i]), append(freshIDs, id)
			}
		}
	}
	if len(fresh) == 0 {
		return nil
	}
	q, args, err := insertLogsSQL(s.d, fresh, freshIDs)
	if err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, q, args...)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n != int64(len(fresh)) {
		return errSpendRace
	}
	for _, id := range freshIDs {
		inserted[id] = struct{}{}
	}
	return nil
}

func applyCost(ctx context.Context, tx execer, q string, m map[string]*spendAgg) error {
	for _, id := range sortedIDs(m) {
		a := m[id]
		if a.cost == 0 {
			continue
		}
		if _, err := tx.ExecContext(ctx, q, a.cost, a.cost, id); err != nil {
			return err
		}
	}
	return nil
}

func logArgs(l *core.SpendLog, requestID string) ([logColCount]any, error) {
	tags, err := toJSON(l.Tags)
	if err != nil {
		return [logColCount]any{}, err
	}
	cost := l.Cost
	if math.IsNaN(cost) || math.IsInf(cost, 0) {
		cost = 0
	}
	extra, err := logExtra(l)
	if err != nil {
		return [logColCount]any{}, err
	}
	return [logColCount]any{
		requestID, toMs(l.StartTime), toMs(l.EndTime), clean(l.Day, maxStr),
		clean(l.KeyHash, maxStr), clean(l.KeyAlias, maxStr), clean(l.TeamID, maxStr), clean(l.UserID, maxStr),
		clean(l.EndUser, maxStr), clean(l.Endpoint, maxStr), clean(l.ModelGroup, maxStr), clean(l.DeploymentID, maxStr),
		clean(l.Provider, maxStr), clean(l.UpstreamModel, maxStr),
		l.PromptTokens, l.CompletionTokens, l.CacheReadTokens, l.TotalTokens, cost,
		clean(l.Status, maxStr), l.HTTPStatus, clean(l.ErrorCode, maxStr), clean(l.ErrorMessage, 0),
		l.LatencyMs, l.TTFTMs, b2i(l.Stream), b2i(l.CacheHit), l.Attempts,
		clean(l.FallbackFrom, maxStr), clean(l.ClientIP, maxStr), clean(l.UserAgent, 0), clean(tags, 0),
		clean(l.RequestBody, 0), clean(l.ResponseBody, 0), clean(l.ResponseID, maxStr),
		clean(l.ProjectID, maxStr), clean(l.SessionID, maxStr), clean(l.RouteInfo, maxStr), extra,
	}, nil
}

// spendExtra is the JSON document of stllm_spend_logs.extra: optional per-row details nothing filters on.
type spendExtra struct {
	CostBreakdown *core.CostBreakdown `json:"cost_breakdown,omitempty"`
	GuardrailInfo json.RawMessage     `json:"guardrail_information,omitempty"`
	Prompt        *core.PromptUse     `json:"prompt_management_metadata,omitempty"`
}

// logExtra returns the value of the extra column: NULL when the row carries no optional detail.
func logExtra(l *core.SpendLog) (any, error) {
	if l.CostBreakdown == nil && len(l.GuardrailInfo) == 0 && l.Prompt == nil {
		return nil, nil
	}
	s, err := toJSON(spendExtra{CostBreakdown: l.CostBreakdown, GuardrailInfo: l.GuardrailInfo, Prompt: l.Prompt})
	if err != nil {
		return nil, err
	}
	return s, nil
}

func scanLog(r rowScanner) (*core.SpendLog, error) {
	var (
		l                core.SpendLog
		start, end       int64
		stream, cacheHit int64
		tags             string
		extra            sql.NullString
	)
	if err := r.Scan(&l.RequestID, &start, &end, &l.Day, &l.KeyHash, &l.KeyAlias, &l.TeamID, &l.UserID, &l.EndUser, &l.Endpoint,
		&l.ModelGroup, &l.DeploymentID, &l.Provider, &l.UpstreamModel, &l.PromptTokens, &l.CompletionTokens, &l.CacheReadTokens,
		&l.TotalTokens, &l.Cost, &l.Status, &l.HTTPStatus, &l.ErrorCode, &l.ErrorMessage, &l.LatencyMs, &l.TTFTMs, &stream,
		&cacheHit, &l.Attempts, &l.FallbackFrom, &l.ClientIP, &l.UserAgent, &tags, &l.RequestBody, &l.ResponseBody, &l.ResponseID,
		&l.ProjectID, &l.SessionID, &l.RouteInfo, &extra); err != nil {
		return nil, err
	}
	if extra.Valid && extra.String != "" {
		var x spendExtra
		if err := fromJSON(extra.String, &x); err == nil { // an unreadable detail never hides the row
			l.CostBreakdown = x.CostBreakdown
			l.GuardrailInfo = x.GuardrailInfo
			l.Prompt = x.Prompt
		}
	}
	l.StartTime, l.EndTime = fromMs(start), fromMs(end)
	l.Stream, l.CacheHit = stream != 0, cacheHit != 0
	if err := fromJSON(tags, &l.Tags); err != nil {
		return nil, err
	}
	return &l, nil
}

// logWhere translates a LogFilter. The time range is half-open: Start <= start_time < End.
func logWhere(f core.LogFilter) where {
	var w where
	if !f.Start.IsZero() {
		w.add("start_ms >= ?", f.Start.UnixMilli())
	}
	if !f.End.IsZero() {
		w.add("start_ms < ?", f.End.UnixMilli())
	}
	if f.KeyHash != "" {
		w.add("key_hash = ?", f.KeyHash)
	}
	if f.TeamID != "" {
		w.add("team_id = ?", f.TeamID)
	}
	if f.UserID != "" {
		w.add("user_id = ?", f.UserID)
	}
	if f.ModelGroup != "" {
		w.add("model_group = ?", f.ModelGroup)
	}
	if f.Status != "" {
		w.add("req_status = ?", f.Status)
	}
	if f.RequestID != "" {
		// Either the gateway's own request id or the id the client saw in the response body. Both columns
		// are indexed, so the OR is answered by two index probes.
		w.add("(request_id = ? OR response_id = ?)", f.RequestID, f.RequestID)
	}
	if f.EndUser != "" {
		w.add("end_user = ?", f.EndUser)
	}
	if f.ProjectID != "" {
		w.add("project_id = ?", f.ProjectID)
	}
	if f.SessionID != "" {
		w.add("session_id = ?", f.SessionID)
	}
	if n := len(f.Endpoints); n > 0 {
		args := make([]any, n)
		for i, e := range f.Endpoints {
			args[i] = e
		}
		w.add("endpoint IN (?"+strings.Repeat(", ?", n-1)+")", args...)
	}
	if f.Tag != "" {
		sub := "request_id IN (SELECT request_id FROM stllm_spend_log_tags WHERE tag = ?"
		args := []any{clean(f.Tag, maxStr)}
		if !f.Start.IsZero() {
			sub += " AND start_ms >= ?"
			args = append(args, f.Start.UnixMilli())
		}
		if !f.End.IsZero() {
			sub += " AND start_ms < ?"
			args = append(args, f.End.UnixMilli())
		}
		w.add(sub+")", args...)
	}
	return w
}

// QueryLogs returns one page of spend logs, newest first, and the total number of matches.
func (s *Store) QueryLogs(ctx context.Context, f core.LogFilter) ([]core.SpendLog, int, error) {
	w := logWhere(f)
	total, err := s.count(ctx, `SELECT COUNT(*) FROM stllm_spend_logs`+w.sql(), w.args...)
	if err != nil {
		return nil, 0, wrap("query logs", err)
	}
	limit, offset := normPage(f.Page)
	rows, err := s.query(ctx, `SELECT `+logCols+` FROM stllm_spend_logs`+w.sql()+
		` ORDER BY start_ms DESC, request_id DESC LIMIT ? OFFSET ?`, append(w.args, limit, offset)...)
	if err != nil {
		return nil, 0, wrap("query logs", err)
	}
	defer rows.Close()
	out := make([]core.SpendLog, 0, min(limit, 64))
	for rows.Next() {
		l, err := scanLog(rows)
		if err != nil {
			return nil, 0, wrap("query logs", err)
		}
		out = append(out, *l)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, wrap("query logs", err)
	}
	return out, total, nil
}

// summaryGroupExpr is the groupBy whitelist: user input only ever selects one of these
// constant SQL expressions.
func summaryGroupExpr(groupBy string) (expr string, ok bool) {
	switch groupBy {
	case "":
		return "", true
	case "day":
		return "log_day", true
	case "model":
		return "model_group", true
	case "key":
		return "CASE WHEN key_alias <> '' THEN key_alias ELSE key_hash END", true
	case "team":
		return "team_id", true
	case "user":
		return "user_id", true
	case "provider":
		return "provider", true
	case "deployment":
		return "deployment_id", true
	case "project":
		return "project_id", true
	}
	return "", false
}

// Summary aggregates the logs matching f. groupBy "day" is ordered by day ascending, every
// other grouping by cost descending; "" returns exactly one total row. At most
// summaryMaxRows buckets are returned (f.Limit, when set, lowers that).
func (s *Store) Summary(ctx context.Context, f core.LogFilter, groupBy string) ([]core.SummaryRow, error) {
	expr, ok := summaryGroupExpr(groupBy)
	if !ok {
		return nil, core.ErrBadRequest("不支持的分组维度，可选值：day、model、key、team、user、provider、deployment、project")
	}
	const aggs = `COUNT(*) AS requests,
		COALESCE(SUM(CASE WHEN req_status <> 'success' THEN 1 ELSE 0 END), 0) AS failures,
		COALESCE(SUM(prompt_tokens), 0) AS prompt_sum,
		COALESCE(SUM(completion_tokens), 0) AS completion_sum,
		COALESCE(SUM(total_tokens), 0) AS total_sum,
		COALESCE(SUM(cost), 0) AS cost_sum,
		COALESCE(AVG(latency_ms), 0) AS latency_avg,
		COALESCE(SUM(cache_hit), 0) AS cache_hits`
	w := logWhere(f)
	var q string
	args := w.args
	if expr == "" {
		q = `SELECT '' AS grp, ` + aggs + ` FROM stllm_spend_logs` + w.sql()
	} else {
		order := "cost_sum DESC, grp ASC"
		if groupBy == "day" {
			order = "grp ASC"
		}
		limit := summaryMaxRows
		if f.Limit > 0 && f.Limit < limit {
			limit = f.Limit
		}
		q = `SELECT ` + expr + ` AS grp, ` + aggs + ` FROM stllm_spend_logs` + w.sql() +
			` GROUP BY grp ORDER BY ` + order + ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := s.query(ctx, q, args...)
	if err != nil {
		return nil, wrap("summary", err)
	}
	defer rows.Close()
	out := []core.SummaryRow{}
	for rows.Next() {
		var (
			r core.SummaryRow
			// SUM/AVG come back as NUMERIC/DECIMAL on PostgreSQL/MySQL; scanning through
			// float64 accepts every representation the drivers produce.
			failures, prompt, completion, total, hits sql.NullFloat64
		)
		if err := rows.Scan(&r.Group, &r.Requests, &failures, &prompt, &completion, &total, &r.Cost, &r.AvgLatencyMs, &hits); err != nil {
			return nil, wrap("summary", err)
		}
		r.Failures, r.CacheHits = int64(failures.Float64), int64(hits.Float64)
		r.PromptTokens, r.CompletionTokens, r.TotalTokens = int64(prompt.Float64), int64(completion.Float64), int64(total.Float64)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, wrap("summary", err)
	}
	return out, nil
}

// Purge deletes spend logs / audit logs older than the cutoffs (zero time = skip) in
// bounded chunks, each its own short transaction. Returns the number of rows deleted,
// including those removed before an error or cancellation.
func (s *Store) Purge(ctx context.Context, logsBefore, auditBefore time.Time) (int64, error) {
	var deleted int64
	if !logsBefore.IsZero() {
		n, err := s.purgeTable(ctx, "stllm_spend_logs", "request_id", "start_ms", logsBefore.UnixMilli())
		deleted += n
		if err != nil {
			return deleted, wrap("purge spend logs", err)
		}
		// The tag index follows its log rows (not counted: it holds no records of its own).
		if _, err := s.purgeLogTags(ctx, logsBefore.UnixMilli()); err != nil {
			return deleted, wrap("purge spend log tags", err)
		}
	}
	if !auditBefore.IsZero() {
		n, err := s.purgeTable(ctx, "stllm_audit_logs", "audit_id", "event_ms", auditBefore.UnixMilli())
		deleted += n
		if err != nil {
			return deleted, wrap("purge audit logs", err)
		}
	}
	return deleted, nil
}

// purgeTable arguments are compile-time constants.
func (s *Store) purgeTable(ctx context.Context, table, pk, timeCol string, cutoff int64) (int64, error) {
	var q string
	if s.d == dialectMySQL {
		// MySQL cannot use LIMIT inside an IN subquery but supports DELETE ... LIMIT.
		q = `DELETE FROM ` + table + ` WHERE ` + timeCol + ` < ? LIMIT ?`
	} else {
		q = `DELETE FROM ` + table + ` WHERE ` + pk + ` IN (SELECT ` + pk + ` FROM ` + table +
			` WHERE ` + timeCol + ` < ? LIMIT ?)`
	}
	var deleted int64
	for {
		if err := ctx.Err(); err != nil {
			return deleted, err
		}
		n, err := s.exec(ctx, q, cutoff, purgeChunk)
		if err != nil {
			return deleted, err
		}
		deleted += n
		if n < purgeChunk {
			return deleted, nil
		}
	}
}
