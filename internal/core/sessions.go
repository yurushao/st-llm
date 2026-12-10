package core

import (
	"context"
	"time"
)

// SessionRow summarizes the spend-log rows that share one session id.
type SessionRow struct {
	SessionID   string    `json:"session_id"`
	Requests    int64     `json:"requests"`
	Failures    int64     `json:"failures"`
	TotalTokens int64     `json:"total_tokens"`
	Cost        float64   `json:"cost"`
	FirstStart  time.Time `json:"first_start_time"`
	LastStart   time.Time `json:"last_start_time"`
}

// SessionStore lists sessions (groups of spend-log rows carrying the same SpendLog.SessionID).
type SessionStore interface {
	// Sessions returns one page of sessions matching f (rows without a session id never match), most recently
	// active first, and the total number of matching sessions.
	Sessions(ctx context.Context, f LogFilter) ([]SessionRow, int, error)
}
