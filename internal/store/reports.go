package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"sort"
	"strings"

	"stllm/internal/core"
)

// This file holds what WriteSpend maintains next to the log rows — the request-tag index and the daily
// spend rollup — and the report queries served from them.
//
// Both are written in the WriteSpend transaction and only for log rows that transaction really inserted,
// so they share the exactly-once guarantee of the spend counters: a retried or replayed batch changes
// neither.

var _ core.ReportStore = (*Store)(nil)

const (
	tagCols     = 3
	maxLogTags  = 32 // tags indexed per request (the gateway itself caps a request at 16)
	rollupCols  = 21
	rollupChunk = 200
	// dailyMaxRows caps one DailySpend page.
	dailyMaxRows = 50000
)

// uniqueTags returns the distinct, non-empty tags of a log row in their stored form.
func uniqueTags(l *core.SpendLog) []string {
	if len(l.Tags) == 0 {
		return nil
	}
	out := make([]string, 0, len(l.Tags))
	for _, t := range l.Tags {
		t = strings.TrimRight(clean(t, maxStr), " ")
		if t == "" {
			continue
		}
		dup := false
		for _, o := range out {
			if o == t {
				dup = true
				break
			}
		}
		if !dup && len(out) < maxLogTags {
			out = append(out, t)
		}
	}
	return out
}

// insertLogTags indexes the tags of the rows this transaction inserted.
func (s *Store) insertLogTags(ctx context.Context, tx *sql.Tx, logs []*core.SpendLog, ids []string, inserted map[string]struct{}) error {
	var args []any
	rows := 0
	flush := func() error {
		if rows == 0 {
			return nil
		}
		q := `INSERT INTO stllm_spend_log_tags (request_id, tag, start_ms) VALUES ` +
			s.d.values(rows, tagCols) + s.d.onConflictIgnore("request_id, tag")
		_, err := tx.ExecContext(ctx, q, args...)
		args, rows = args[:0], 0
		return err
	}
	for i, l := range logs {
		if len(l.Tags) == 0 {
			continue
		}
		if _, ok := inserted[ids[i]]; !ok {
			continue
		}
		for _, t := range uniqueTags(l) {
			args = append(args, ids[i], t, toMs(l.StartTime))
			if rows++; rows >= insertChunk {
				if err := flush(); err != nil {
					return err
				}
			}
		}
	}
	return flush()
}

func (s *Store) purgeLogTags(ctx context.Context, cutoff int64) (int64, error) {
	var q string
	if s.d == dialectMySQL {
		q = `DELETE FROM stllm_spend_log_tags WHERE start_ms < ? LIMIT ?`
	} else {
		// The chunk is chosen by request id: every (old) tag row of the chosen requests goes with it.
		q = `DELETE FROM stllm_spend_log_tags WHERE request_id IN (SELECT request_id FROM stllm_spend_log_tags
			WHERE start_ms < ? LIMIT ?) AND start_ms < ?`
	}
	var deleted int64
	for {
		if err := ctx.Err(); err != nil {
			return deleted, err
		}
		var (
			n   int64
			err error
		)
		if s.d == dialectMySQL {
			n, err = s.exec(ctx, q, cutoff, purgeChunk)
		} else {
			n, err = s.exec(ctx, q, cutoff, purgeChunk, cutoff)
		}
		if err != nil {
			return deleted, err
		}
		deleted += n
		if n == 0 || (s.d == dialectMySQL && n < purgeChunk) {
			return deleted, nil
		}
	}
}

// ---------------------------------------------------------------- daily rollup

type rollupBucket struct {
	kind, day, key, team, user, endUser, model, provider, tag string
	project                                                   string // core.DailyProject buckets only

	requests, successes, failures               int64
	prompt, completion, cacheRead, total, cache int64
	spend                                       float64
}

func bucketID(b *rollupBucket) string {
	h := sha256.New()
	for _, p := range [...]string{b.kind, b.day, b.key, b.team, b.user, b.endUser, b.model, b.provider, b.tag} {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	// The project dimension was added later and is only ever set on project buckets: buckets of the older
	// kinds hash exactly as before, so rows written before the column existed keep their ids.
	if b.project != "" {
		h.Write([]byte(b.project))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// rollupOf folds the newly inserted rows into their buckets: one entity bucket per row, one customer
// bucket when the row names an end user, one bucket per distinct tag and one project bucket when the row
// belongs to a project.
func rollupOf(logs []*core.SpendLog, ids []string, inserted map[string]struct{}) map[string]*rollupBucket {
	out := map[string]*rollupBucket{}
	add := func(l *core.SpendLog, b rollupBucket) {
		id := bucketID(&b)
		cur := out[id]
		if cur == nil {
			cur = &b
			out[id] = cur
		}
		cur.requests++
		if l.Status == "success" {
			cur.successes++
		} else {
			cur.failures++
		}
		cur.prompt += l.PromptTokens
		cur.completion += l.CompletionTokens
		cur.cacheRead += l.CacheReadTokens
		cur.total += l.TotalTokens
		if l.CacheHit {
			cur.cache++
		}
		if !math.IsNaN(l.Cost) && !math.IsInf(l.Cost, 0) {
			cur.spend += l.Cost
		}
	}
	for i, l := range logs {
		if _, ok := inserted[ids[i]]; !ok {
			continue
		}
		day := clean(l.Day, 16)
		key, team := clean(l.KeyHash, maxStr), clean(l.TeamID, maxStr)
		model, provider := clean(l.ModelGroup, maxStr), clean(l.Provider, maxStr)
		add(l, rollupBucket{kind: core.DailyEntity, day: day, key: key, team: team, user: clean(l.UserID, maxStr), model: model, provider: provider})
		if eu := strings.TrimRight(clean(l.EndUser, maxStr), " "); eu != "" {
			add(l, rollupBucket{kind: core.DailyCustomer, day: day, key: key, team: team, endUser: eu, model: model, provider: provider})
		}
		for _, t := range uniqueTags(l) {
			add(l, rollupBucket{kind: core.DailyTag, day: day, key: key, team: team, model: model, provider: provider, tag: t})
		}
		if l.ProjectID != "" {
			if pid := strings.TrimRight(clean(l.ProjectID, maxStr), " "); pid != "" {
				add(l, rollupBucket{kind: core.DailyProject, day: day, key: key, team: team, model: model, provider: provider, project: pid})
			}
		}
	}
	return out
}

var rollupCounters = []string{"requests", "successes", "failures", "prompt_tokens", "completion_tokens",
	"cache_read_tokens", "total_tokens", "cache_hits", "spend"}

// applyRollup adds the inserted rows to the daily rollup. Buckets are written in id order so concurrent
// transactions lock rows in the same order.
func (s *Store) applyRollup(ctx context.Context, tx *sql.Tx, logs []*core.SpendLog, ids []string, inserted map[string]struct{}) error {
	buckets := rollupOf(logs, ids, inserted)
	if len(buckets) == 0 {
		return nil
	}
	order := make([]string, 0, len(buckets))
	for id := range buckets {
		order = append(order, id)
	}
	sort.Strings(order)
	now := nowMs().UnixMilli()
	tail := s.d.upsertAdd("stllm_daily_spend", "bucket_id", rollupCounters, []string{"updated_at"})
	for start := 0; start < len(order); start += rollupChunk {
		chunk := order[start:min(start+rollupChunk, len(order))]
		args := make([]any, 0, len(chunk)*rollupCols)
		for _, id := range chunk {
			b := buckets[id]
			args = append(args, id, b.kind, b.day, b.key, b.team, b.user, b.endUser, b.model, b.provider, b.tag, b.project,
				b.requests, b.successes, b.failures, b.prompt, b.completion, b.cacheRead, b.total, b.cache, b.spend, now)
		}
		q := `INSERT INTO stllm_daily_spend (bucket_id, bucket_kind, log_day, key_hash, team_id, user_id, end_user,
			model_group, provider, tag, project_id, requests, successes, failures, prompt_tokens, completion_tokens,
			cache_read_tokens, total_tokens, cache_hits, spend, updated_at) VALUES ` + s.d.values(len(chunk), rollupCols) + tail
		if _, err := tx.ExecContext(ctx, q, args...); err != nil {
			return err
		}
	}
	return nil
}

// createEndUsers inserts the missing customer records among ids (unlimited budget, not blocked).
func (s *Store) createEndUsers(ctx context.Context, tx *sql.Tx, ids map[string]struct{}) error {
	if len(ids) == 0 {
		return nil
	}
	order := make([]string, 0, len(ids))
	for id := range ids {
		order = append(order, id)
	}
	sort.Strings(order)
	q := s.d.rebind(`INSERT INTO stllm_end_users (` + endUserCols + `) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)` +
		s.d.onConflictIgnore("end_user_id"))
	now := nowMs().UnixMilli()
	for _, id := range order {
		if _, err := tx.ExecContext(ctx, q, id, "", 0, sql.NullFloat64{}, "", sql.NullInt64{}, 0.0, 0.0,
			"", "", "", `{"auto_created":true}`, now, sql.NullString{}); err != nil {
			return err
		}
	}
	return nil
}

// CountEndUsers returns the number of customer records.
func (s *Store) CountEndUsers(ctx context.Context) (int, error) {
	n, err := s.count(ctx, `SELECT COUNT(*) FROM stllm_end_users`)
	if err != nil {
		return 0, wrap("count end users", err)
	}
	return n, nil
}

var dailyDims = map[string]string{
	"day": "log_day", "key": "key_hash", "team": "team_id", "user": "user_id", "end_user": "end_user",
	"model": "model_group", "provider": "provider", "tag": "tag", "project": "project_id",
}

func inList(w *where, col string, vals []string) {
	switch len(vals) {
	case 0:
	case 1:
		w.add(col+" = ?", vals[0])
	default:
		args := make([]any, len(vals))
		for i, v := range vals {
			args[i] = v
		}
		w.add(col+" IN ("+strings.TrimSuffix(strings.Repeat("?,", len(vals)), ",")+")", args...)
	}
}

// DailySpend aggregates the daily rollup. It never touches the request log, so its cost depends on the
// number of (day, key, model, ...) buckets in range, not on the number of requests.
func (s *Store) DailySpend(ctx context.Context, q core.DailyQuery) ([]core.DailyRow, int, error) {
	kind := q.Kind
	if kind == "" {
		kind = core.DailyEntity
	}
	switch kind {
	case core.DailyEntity, core.DailyCustomer, core.DailyTag, core.DailyProject:
	default:
		return nil, 0, core.ErrBadRequest("不支持的汇总类型")
	}
	var w where
	// Equality on the leading index column first; every filter below is a prefix of one of the indexes.
	inList(&w, "team_id", q.TeamIDs)
	inList(&w, "user_id", q.UserIDs)
	inList(&w, "key_hash", q.KeyHashes)
	inList(&w, "end_user", q.EndUsers)
	inList(&w, "tag", q.Tags)
	inList(&w, "project_id", q.ProjectIDs)
	w.add("bucket_kind = ?", kind)
	if q.StartDay != "" {
		w.add("log_day >= ?", q.StartDay)
	}
	if q.EndDay != "" {
		w.add("log_day <= ?", q.EndDay)
	}
	if q.ModelGroup != "" {
		w.add("model_group = ?", q.ModelGroup)
	}
	var cols []string
	hasDay := false
	for _, g := range q.GroupBy {
		col, ok := dailyDims[g]
		if !ok {
			return nil, 0, core.ErrBadRequest("不支持的分组维度: " + g)
		}
		for _, c := range cols {
			if c == col {
				return nil, 0, core.ErrBadRequest("重复的分组维度: " + g)
			}
		}
		cols = append(cols, col)
		hasDay = hasDay || g == "day"
	}
	const aggs = `COALESCE(SUM(requests), 0), COALESCE(SUM(successes), 0), COALESCE(SUM(failures), 0),
		COALESCE(SUM(prompt_tokens), 0), COALESCE(SUM(completion_tokens), 0), COALESCE(SUM(cache_read_tokens), 0),
		COALESCE(SUM(total_tokens), 0), COALESCE(SUM(cache_hits), 0), COALESCE(SUM(spend), 0) AS spend_sum`

	scan := func(rows *sql.Rows) ([]core.DailyRow, error) {
		defer rows.Close()
		out := []core.DailyRow{}
		for rows.Next() {
			var r core.DailyRow
			dst := make([]any, 0, len(cols)+9)
			for _, g := range q.GroupBy {
				switch g {
				case "day":
					dst = append(dst, &r.Day)
				case "key":
					dst = append(dst, &r.KeyHash)
				case "team":
					dst = append(dst, &r.TeamID)
				case "user":
					dst = append(dst, &r.UserID)
				case "end_user":
					dst = append(dst, &r.EndUser)
				case "model":
					dst = append(dst, &r.ModelGroup)
				case "provider":
					dst = append(dst, &r.Provider)
				case "tag":
					dst = append(dst, &r.Tag)
				case "project":
					dst = append(dst, &r.ProjectID)
				}
			}
			// SUM comes back as NUMERIC/DECIMAL on PostgreSQL/MySQL: scan through float64.
			var n [8]sql.NullFloat64
			for i := range n {
				dst = append(dst, &n[i])
			}
			dst = append(dst, &r.Spend)
			if err := rows.Scan(dst...); err != nil {
				return nil, err
			}
			r.Requests, r.Successes, r.Failures = int64(n[0].Float64), int64(n[1].Float64), int64(n[2].Float64)
			r.PromptTokens, r.CompletionTokens, r.CacheReadTokens = int64(n[3].Float64), int64(n[4].Float64), int64(n[5].Float64)
			r.TotalTokens, r.CacheHits = int64(n[6].Float64), int64(n[7].Float64)
			out = append(out, r)
		}
		return out, rows.Err()
	}

	if len(cols) == 0 {
		rows, err := s.query(ctx, `SELECT `+aggs+` FROM stllm_daily_spend`+w.sql(), w.args...)
		if err != nil {
			return nil, 0, wrap("daily spend", err)
		}
		out, err := scan(rows)
		if err != nil {
			return nil, 0, wrap("daily spend", err)
		}
		return out, len(out), nil
	}

	group := strings.Join(cols, ", ")
	total, err := s.count(ctx, `SELECT COUNT(*) FROM (SELECT 1 AS one FROM stllm_daily_spend`+w.sql()+` GROUP BY `+group+`) g`, w.args...)
	if err != nil {
		return nil, 0, wrap("daily spend", err)
	}
	var order []string
	if q.BySpend {
		order = append(order, "spend_sum DESC")
	}
	for _, c := range cols {
		if c == "log_day" && q.DayDesc {
			order = append(order, c+" DESC")
		} else {
			order = append(order, c+" ASC")
		}
	}
	if hasDay && !q.BySpend { // the day leads the ordering wherever it sits in GroupBy
		sort.SliceStable(order, func(i, j int) bool {
			return strings.HasPrefix(order[i], "log_day") && !strings.HasPrefix(order[j], "log_day")
		})
	}
	limit, offset := q.Limit, q.Offset
	if limit <= 0 || limit > dailyMaxRows {
		limit = dailyMaxRows
	}
	if offset < 0 {
		offset = 0
	}
	rows, err := s.query(ctx, `SELECT `+group+`, `+aggs+` FROM stllm_daily_spend`+w.sql()+
		` GROUP BY `+group+` ORDER BY `+strings.Join(order, ", ")+` LIMIT ? OFFSET ?`, append(w.args, limit, offset)...)
	if err != nil {
		return nil, 0, wrap("daily spend", err)
	}
	out, err := scan(rows)
	if err != nil {
		return nil, 0, wrap("daily spend", err)
	}
	return out, total, nil
}

// PurgeRollups deletes rollup buckets of days before beforeDay, in bounded chunks.
func (s *Store) PurgeRollups(ctx context.Context, beforeDay string) (int64, error) {
	if beforeDay == "" {
		return 0, nil
	}
	var q string
	if s.d == dialectMySQL {
		q = `DELETE FROM stllm_daily_spend WHERE log_day < ? LIMIT ?`
	} else {
		q = `DELETE FROM stllm_daily_spend WHERE bucket_id IN (SELECT bucket_id FROM stllm_daily_spend WHERE log_day < ? LIMIT ?)`
	}
	var deleted int64
	for {
		if err := ctx.Err(); err != nil {
			return deleted, wrap("purge rollups", err)
		}
		n, err := s.exec(ctx, q, beforeDay, purgeChunk)
		if err != nil {
			return deleted, wrap("purge rollups", err)
		}
		deleted += n
		if n < purgeChunk {
			return deleted, nil
		}
	}
}

// DeleteTeamWithKeys deletes a team together with its memberships, its projects and every key bound to it;
// the keys leave tombstones like individually deleted keys. One transaction: no key or project can be left
// pointing at a deleted team.
func (s *Store) DeleteTeamWithKeys(ctx context.Context, teamID, deletedBy string) ([]string, error) {
	const op = "delete team"
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return nil, wrap(op, err)
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, s.d.rebind(`DELETE FROM stllm_teams WHERE team_id = ?`), teamID)
	if err != nil {
		return nil, wrap(op, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return nil, wrap(op, err)
	}
	if n == 0 {
		return nil, core.ErrStoreNotFound
	}
	if _, err := tx.ExecContext(ctx, s.d.rebind(`DELETE FROM stllm_team_members WHERE team_id = ?`), teamID); err != nil {
		return nil, wrap(op, err)
	}
	if err := errors.Join(dropScope(ctx, s, tx, core.ScopeTeam, teamID), dropMemberScopesOfTeam(ctx, s, tx, teamID),
		dropProjectsOfTeam(ctx, s, tx, teamID)); err != nil {
		return nil, wrap(op, err)
	}
	rows, err := tx.QueryContext(ctx, s.d.rebind(`SELECT `+keyCols+` FROM stllm_keys WHERE team_id = ? ORDER BY key_hash`), teamID)
	if err != nil {
		return nil, wrap(op, err)
	}
	var keys []*core.KeyRecord
	for rows.Next() {
		k, serr := scanKey(rows)
		if serr != nil {
			rows.Close()
			return nil, wrap(op, serr)
		}
		keys = append(keys, k)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, wrap(op, err)
	}
	tomb := s.d.rebind(`INSERT INTO stllm_deleted_keys (key_hash, deleted_at, deleted_by, record)
		VALUES (?,?,?,?)` + s.d.upsert("key_hash", "deleted_at", "deleted_by", "record"))
	now := nowMs().UnixMilli()
	hashes := make([]string, 0, len(keys))
	for _, k := range keys {
		rec, jerr := toJSON(k)
		if jerr != nil {
			return nil, wrap(op, jerr)
		}
		if _, err := tx.ExecContext(ctx, tomb, k.Hash, now, clean(deletedBy, maxStr), rec); err != nil {
			return nil, wrap(op, err)
		}
		if err := dropScope(ctx, s, tx, core.ScopeKey, k.Hash); err != nil {
			return nil, wrap(op, err)
		}
		hashes = append(hashes, k.Hash)
	}
	if len(keys) > 0 {
		if _, err := tx.ExecContext(ctx, s.d.rebind(`DELETE FROM stllm_keys WHERE team_id = ?`), teamID); err != nil {
			return nil, wrap(op, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, wrap(op, err)
	}
	return hashes, nil
}

// ---------------------------------------------------------------- file / batch ownership

var _ core.ObjectStore = (*Store)(nil)

const objectCols = `obj_kind, obj_id, owner, key_hash, key_alias, team_id, user_id, deployment_id, model_group, model,
	provider, api_base, purpose, checked, created_at, inserted_ms, object, billed`

// objectSelect adds the gateway-side metadata column (migration 8; NULL for rows written before it).
const objectSelect = objectCols + `, COALESCE(meta, '')`

// PutObject inserts the record, or overwrites an existing one except for its billed flag, its gateway-side
// metadata (that only changes through SetObjectMeta) and its position in the listing order.
func (s *Store) PutObject(ctx context.Context, o *core.ObjectRecord) error {
	if o == nil || o.ID == "" || o.Kind == "" || o.Owner == "" {
		return core.ErrBadRequest("object store: incomplete object")
	}
	var meta any // NULL when the object carries none
	if len(o.Meta) > 0 {
		meta = string(o.Meta)
	}
	_, err := s.exec(ctx, `INSERT INTO stllm_objects (`+objectCols+`, meta) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`+
		s.d.upsert("obj_kind, obj_id", "owner", "key_hash", "key_alias", "team_id", "user_id", "deployment_id", "model_group",
			"model", "provider", "api_base", "purpose", "checked", "created_at", "object"),
		clean(o.Kind, 16), clean(o.ID, maxStr), clean(o.Owner, maxStr), clean(o.KeyHash, maxStr), clean(o.KeyAlias, maxStr),
		clean(o.TeamID, maxStr), clean(o.UserID, maxStr), clean(o.DeploymentID, maxStr), clean(o.ModelGroup, maxStr),
		clean(o.Model, maxStr), clean(o.Provider, maxStr), clean(o.APIBase, 0), clean(o.Purpose, maxStr), b2i(o.Checked),
		o.CreatedAt, nowMs().UnixMilli(), string(o.Object), b2i(o.Billed), meta)
	if err != nil {
		return wrap("put object", err)
	}
	return nil
}

// SetObjectMeta replaces the gateway-side metadata of an existing object (a missing object is not an error:
// it was deleted meanwhile).
func (s *Store) SetObjectMeta(ctx context.Context, kind, id string, meta []byte) error {
	var v any
	if len(meta) > 0 {
		v = string(meta)
	}
	if _, err := s.exec(ctx, `UPDATE stllm_objects SET meta = ? WHERE obj_kind = ? AND obj_id = ?`, v, kind, id); err != nil {
		return wrap("set object meta", err)
	}
	return nil
}

func scanObject(r rowScanner) (*core.ObjectRecord, error) {
	var (
		o               core.ObjectRecord
		checked, billed int64
		inserted        int64
		object, meta    string
	)
	if err := r.Scan(&o.Kind, &o.ID, &o.Owner, &o.KeyHash, &o.KeyAlias, &o.TeamID, &o.UserID, &o.DeploymentID, &o.ModelGroup,
		&o.Model, &o.Provider, &o.APIBase, &o.Purpose, &checked, &o.CreatedAt, &inserted, &object, &billed, &meta); err != nil {
		return nil, err
	}
	o.Checked, o.Billed = checked != 0, billed != 0
	if object != "" {
		o.Object = []byte(object)
	}
	if meta != "" {
		o.Meta = []byte(meta)
	}
	return &o, nil
}

// GetObject returns the record or core.ErrStoreNotFound.
func (s *Store) GetObject(ctx context.Context, kind, id string) (*core.ObjectRecord, error) {
	o, err := scanObject(s.queryRow(ctx, `SELECT `+objectSelect+` FROM stllm_objects WHERE obj_kind = ? AND obj_id = ?`, kind, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, core.ErrStoreNotFound
	}
	if err != nil {
		return nil, wrap("get object", err)
	}
	return o, nil
}

// DeleteObject removes the record; a missing one is not an error.
func (s *Store) DeleteObject(ctx context.Context, kind, id string) error {
	if _, err := s.exec(ctx, `DELETE FROM stllm_objects WHERE obj_kind = ? AND obj_id = ?`, kind, id); err != nil {
		return wrap("delete object", err)
	}
	return nil
}

// ListObjects returns the objects of one kind in insertion order; owner "" lists every tenant's.
func (s *Store) ListObjects(ctx context.Context, kind, owner string) ([]core.ObjectRecord, error) {
	var w where
	w.add("obj_kind = ?", kind)
	if owner != "" {
		w.add("owner = ?", owner)
	}
	rows, err := s.query(ctx, `SELECT `+objectSelect+` FROM stllm_objects`+w.sql()+` ORDER BY inserted_ms ASC, obj_id ASC`, w.args...)
	if err != nil {
		return nil, wrap("list objects", err)
	}
	defer rows.Close()
	out := []core.ObjectRecord{}
	for rows.Next() {
		o, err := scanObject(rows)
		if err != nil {
			return nil, wrap("list objects", err)
		}
		out = append(out, *o)
	}
	if err := rows.Err(); err != nil {
		return nil, wrap("list objects", err)
	}
	return out, nil
}

// MarkObjectBilled flips billed from 0 to 1 in a single conditional UPDATE: the database serializes
// concurrent callers, so exactly one of them sees one affected row.
func (s *Store) MarkObjectBilled(ctx context.Context, kind, id string) (bool, error) {
	n, err := s.exec(ctx, `UPDATE stllm_objects SET billed = 1 WHERE obj_kind = ? AND obj_id = ? AND billed = 0`, kind, id)
	if err != nil {
		return false, wrap("mark object billed", err)
	}
	return n == 1, nil
}

// DeleteBudgetUnreferenced deletes a reusable budget unless customers, keys or team members still reference
// it: deleting a referenced budget would leave them without the limit it supplied. It returns the number
// of referencing rows (the budget is deleted only when that is 0) and core.ErrStoreNotFound when the
// budget does not exist. Check and delete run in one transaction. Keys and members hold the link in their
// "extra" JSON, so that part of the check is a scan — acceptable for a rare administrative operation.
func (s *Store) DeleteBudgetUnreferenced(ctx context.Context, id string) (int, error) {
	const op = "delete budget"
	tx, err := s.w.BeginTx(ctx, nil)
	if err != nil {
		return 0, wrap(op, err)
	}
	defer tx.Rollback()
	var refs int
	if err := tx.QueryRowContext(ctx, s.d.rebind(`SELECT COUNT(*) FROM stllm_end_users WHERE budget_id = ?`), id).Scan(&refs); err != nil {
		return 0, wrap(op, err)
	}
	link, jerr := json.Marshal(id)
	if jerr != nil {
		return 0, wrap(op, jerr)
	}
	pat := likeContains(`"budget_id":` + string(link))
	for _, table := range []string{"stllm_keys", "stllm_team_members"} {
		var n int
		if err := tx.QueryRowContext(ctx, s.d.rebind(`SELECT COUNT(*) FROM `+table+` WHERE extra LIKE ? ESCAPE '!'`), pat).Scan(&n); err != nil {
			return 0, wrap(op, err)
		}
		refs += n
	}
	if refs > 0 {
		return refs, nil
	}
	res, err := tx.ExecContext(ctx, s.d.rebind(`DELETE FROM stllm_budgets WHERE budget_id = ?`), id)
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
	if err := tx.Commit(); err != nil {
		return 0, wrap(op, err)
	}
	return 0, nil
}

// SearchEndUsers is ListEndUsers restricted to customers whose id or alias contains search ("" = all).
func (s *Store) SearchEndUsers(ctx context.Context, search string, p core.Page) ([]core.EndUserRecord, int, error) {
	if search == "" {
		return s.ListEndUsers(ctx, p)
	}
	pat := likeContains(strings.ToLower(search))
	const cond = ` WHERE (LOWER(end_user_id) LIKE ? ESCAPE '!' OR LOWER(alias) LIKE ? ESCAPE '!')`
	total, err := s.count(ctx, `SELECT COUNT(*) FROM stllm_end_users`+cond, pat, pat)
	if err != nil {
		return nil, 0, wrap("search end users", err)
	}
	limit, offset := normPage(p)
	rows, err := s.query(ctx, `SELECT `+endUserCols+` FROM stllm_end_users`+cond+` ORDER BY created_at DESC, end_user_id ASC LIMIT ? OFFSET ?`, pat, pat, limit, offset)
	if err != nil {
		return nil, 0, wrap("search end users", err)
	}
	defer rows.Close()
	out := []core.EndUserRecord{}
	for rows.Next() {
		u, err := scanEndUser(rows)
		if err != nil {
			return nil, 0, wrap("search end users", err)
		}
		out = append(out, *u)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, wrap("search end users", err)
	}
	return out, total, nil
}
