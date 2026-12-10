package store

import (
	"context"

	"stllm/internal/core"
)

// Sessions groups the spend-log rows matching f by session id. Rows without a session id are left out.
func (s *Store) Sessions(ctx context.Context, f core.LogFilter) ([]core.SessionRow, int, error) {
	w := logWhere(f)
	w.add("session_id <> ''")
	total, err := s.count(ctx, `SELECT COUNT(*) FROM (SELECT session_id FROM stllm_spend_logs`+w.sql()+` GROUP BY session_id) g`, w.args...)
	if err != nil {
		return nil, 0, wrap("sessions", err)
	}
	limit, offset := normPage(f.Page)
	rows, err := s.query(ctx, `SELECT session_id, COUNT(*), SUM(CASE WHEN req_status = 'success' THEN 0 ELSE 1 END),
		SUM(total_tokens), SUM(cost), MIN(start_ms), MAX(start_ms) FROM stllm_spend_logs`+w.sql()+`
		GROUP BY session_id ORDER BY MAX(start_ms) DESC, session_id LIMIT ? OFFSET ?`, append(w.args, limit, offset)...)
	if err != nil {
		return nil, 0, wrap("sessions", err)
	}
	defer rows.Close()
	out := make([]core.SessionRow, 0, min(limit, 64))
	for rows.Next() {
		var (
			r           core.SessionRow
			first, last int64
		)
		if err := rows.Scan(&r.SessionID, &r.Requests, &r.Failures, &r.TotalTokens, &r.Cost, &first, &last); err != nil {
			return nil, 0, wrap("sessions", err)
		}
		r.FirstStart, r.LastStart = fromMs(first), fromMs(last)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, wrap("sessions", err)
	}
	return out, total, nil
}
