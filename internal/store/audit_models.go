package store

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"

	"stllm/internal/core"
)

// ---------------------------------------------------------------- audit

const auditCols = `audit_id, event_ms, actor, action_name, target_type, target_id, detail, client_ip, succeeded`

// InsertAudit appends an audit record. An empty ID is replaced by a random one and a zero
// Time by now (both written back to a).
func (s *Store) InsertAudit(ctx context.Context, a *core.AuditLog) error {
	if a == nil {
		return core.ErrBadRequest("审计记录不能为空")
	}
	detail, err := toJSON(a.Detail)
	if err != nil {
		return wrap("insert audit", err)
	}
	if a.ID == "" {
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return wrap("insert audit", err)
		}
		a.ID = hex.EncodeToString(b[:])
	}
	if a.Time.IsZero() {
		a.Time = nowMs()
	}
	return s.insert(ctx, "insert audit", "审计记录已存在",
		`INSERT INTO stllm_audit_logs (`+auditCols+`) VALUES (?,?,?,?,?,?,?,?,?)`,
		a.ID, toMs(a.Time), clean(a.Actor, maxStr), clean(a.Action, maxStr), clean(a.TargetType, maxStr),
		clean(a.TargetID, maxStr), clean(detail, 0), clean(a.ClientIP, maxStr), b2i(a.Success))
}

// QueryAudit returns one page of audit records, newest first, and the total number of
// matches. The time range is half-open: Start <= time < End.
func (s *Store) QueryAudit(ctx context.Context, f core.AuditFilter) ([]core.AuditLog, int, error) {
	var w where
	if !f.Start.IsZero() {
		w.add("event_ms >= ?", f.Start.UnixMilli())
	}
	if !f.End.IsZero() {
		w.add("event_ms < ?", f.End.UnixMilli())
	}
	if f.Actor != "" {
		w.add("actor = ?", f.Actor)
	}
	if f.Action != "" {
		w.add("action_name = ?", f.Action)
	}
	if len(f.Actions) > 0 {
		inList(&w, "action_name", f.Actions)
	}
	if f.TargetType != "" {
		w.add("target_type = ?", f.TargetType)
	}
	if f.TargetID != "" {
		w.add("target_id = ?", f.TargetID)
	}
	total, err := s.count(ctx, `SELECT COUNT(*) FROM stllm_audit_logs`+w.sql(), w.args...)
	if err != nil {
		return nil, 0, wrap("query audit", err)
	}
	limit, offset := normPage(f.Page)
	rows, err := s.query(ctx, `SELECT `+auditCols+` FROM stllm_audit_logs`+w.sql()+
		` ORDER BY event_ms DESC, audit_id DESC LIMIT ? OFFSET ?`, append(w.args, limit, offset)...)
	if err != nil {
		return nil, 0, wrap("query audit", err)
	}
	defer rows.Close()
	out := make([]core.AuditLog, 0, min(limit, 64))
	for rows.Next() {
		var (
			a           core.AuditLog
			ts, success int64
			detail      string
		)
		if err := rows.Scan(&a.ID, &ts, &a.Actor, &a.Action, &a.TargetType, &a.TargetID, &detail, &a.ClientIP, &success); err != nil {
			return nil, 0, wrap("query audit", err)
		}
		a.Time, a.Success = fromMs(ts), success != 0
		if err := fromJSON(detail, &a.Detail); err != nil {
			return nil, 0, wrap("query audit", err)
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, wrap("query audit", err)
	}
	return out, total, nil
}

// ---------------------------------------------------------------- models

// UpsertModel inserts or replaces a runtime model definition. created_at of an existing
// row is preserved; zero CreatedAt/UpdatedAt are set to now (and written back to m).
func (s *Store) UpsertModel(ctx context.Context, m *core.ModelRecord) error {
	if m == nil || m.ID == "" {
		return core.ErrBadRequest("模型 ID 不能为空")
	}
	params, err1 := toJSON(m.Params)
	info, err2 := toJSON(m.Info)
	if err := errors.Join(err1, err2); err != nil {
		return wrap("upsert model", err)
	}
	now := nowMs()
	if m.CreatedAt.IsZero() {
		m.CreatedAt = now
	}
	if m.UpdatedAt.IsZero() {
		m.UpdatedAt = now
	}
	_, err := s.exec(ctx, `INSERT INTO stllm_models (model_id, model_name, params, info, created_at, updated_at)
		VALUES (?,?,?,?,?,?)`+s.d.upsert("model_id", "model_name", "params", "info", "updated_at"),
		m.ID, m.ModelName, params, info, toMs(m.CreatedAt), toMs(m.UpdatedAt))
	if err != nil {
		return wrap("upsert model", err)
	}
	return nil
}

// DeleteModel removes a model; core.ErrStoreNotFound when it does not exist.
func (s *Store) DeleteModel(ctx context.Context, id string) error {
	return s.deleteByID(ctx, "delete model", "stllm_models", "model_id", id)
}

// ListModels returns every runtime model definition, oldest first.
func (s *Store) ListModels(ctx context.Context) ([]core.ModelRecord, error) {
	rows, err := s.query(ctx, `SELECT model_id, model_name, params, info, created_at, updated_at
		FROM stllm_models ORDER BY created_at ASC, model_id ASC`)
	if err != nil {
		return nil, wrap("list models", err)
	}
	defer rows.Close()
	out := []core.ModelRecord{}
	for rows.Next() {
		var (
			m                core.ModelRecord
			params, info     string
			created, updated int64
		)
		if err := rows.Scan(&m.ID, &m.ModelName, &params, &info, &created, &updated); err != nil {
			return nil, wrap("list models", err)
		}
		m.CreatedAt, m.UpdatedAt = fromMs(created), fromMs(updated)
		if err := errors.Join(fromJSON(params, &m.Params), fromJSON(info, &m.Info)); err != nil {
			return nil, wrap("list models", err)
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, wrap("list models", err)
	}
	return out, nil
}
