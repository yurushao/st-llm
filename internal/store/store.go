// Package store implements core.Store on top of database/sql for SQLite, PostgreSQL and MySQL.
//
// One code path serves all three databases; the differences (placeholders, upsert syntax,
// DDL types, error codes) live in dialect.go. Times are stored as unix milliseconds (UTC),
// JSON-like fields as TEXT.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-sql-driver/mysql"
	_ "github.com/jackc/pgx/v5/stdlib" // registers the "pgx" driver
	_ "modernc.org/sqlite"             // registers the "sqlite" driver

	"stllm/internal/core"
)

const (
	defaultLimit = 50
	maxLimit     = 1000
	// maxStr bounds short string columns of log rows (VARCHAR(255) on MySQL).
	maxStr = 255
)

// Store is the database/sql backed implementation of core.Store.
type Store struct {
	d dialect
	// w executes all writes. For SQLite it is a single-connection handle so writes are
	// serialized in-process and "database is locked" can never surface.
	w *sql.DB
	// r executes reads. Same handle as w except for file-backed SQLite (WAL read pool).
	r *sql.DB
	// noReturning forces the MySQL-style "select existing, insert, verify" path of
	// WriteSpend on dialects that support RETURNING. Tests only.
	noReturning bool
}

var _ core.Store = (*Store)(nil)

// Open parses the URL, connects, runs migrations and returns a ready store.
//
//	sqlite://./data/stllm.db   sqlite://:memory:   sqlite:/abs/path.db
//	postgres://user:pass@host:5432/db?sslmode=disable   (postgresql:// too)
//	mysql://user:pass@host:3306/db?tls=true
func Open(ctx context.Context, databaseURL string) (core.Store, error) {
	s, err := open(ctx, databaseURL)
	if err != nil {
		return nil, err
	}
	return s, nil
}

func open(ctx context.Context, databaseURL string) (*Store, error) {
	raw := strings.TrimSpace(databaseURL)
	scheme, rest, ok := strings.Cut(raw, ":")
	if !ok || scheme == "" {
		return nil, errors.New("store: 数据库地址格式无效，应为 sqlite://、postgres:// 或 mysql:// 开头")
	}
	var (
		s   *Store
		err error
	)
	switch strings.ToLower(scheme) {
	case "sqlite", "sqlite3":
		s, err = openSQLite(strings.TrimPrefix(rest, "//"))
	case "postgres", "postgresql":
		s, err = openPostgres(raw)
	case "mysql":
		s, err = openMySQL(raw)
	default:
		return nil, fmt.Errorf("store: 不支持的数据库类型 %q（支持 sqlite、postgres、mysql）", scheme)
	}
	if err != nil {
		return nil, err
	}
	if err := s.pingReady(ctx); err != nil {
		s.Close()
		return nil, fmt.Errorf("store: 连接 %s 数据库失败: %w", s.d, err)
	}
	if err := s.migrate(ctx); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func openSQLite(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("store: sqlite 数据库路径不能为空")
	}
	if path == ":memory:" {
		// A single shared connection: every pooled connection would otherwise get its own
		// private in-memory database.
		db, err := sql.Open("sqlite", "file::memory:?_pragma=busy_timeout(10000)&_txlock=immediate")
		if err != nil {
			return nil, fmt.Errorf("store: open sqlite: %w", err)
		}
		db.SetMaxOpenConns(1)
		db.SetMaxIdleConns(1)
		db.SetConnMaxLifetime(0)
		db.SetConnMaxIdleTime(0)
		return &Store{d: dialectSQLite, w: db, r: db}, nil
	}

	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("store: sqlite 数据库路径无效: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
		return nil, fmt.Errorf("store: 创建数据库目录失败: %w", err)
	}
	// Pre-create the file with owner-only permissions; SQLite derives the -wal/-shm modes from it.
	if f, err := os.OpenFile(abs, os.O_RDWR|os.O_CREATE, 0o600); err != nil {
		return nil, fmt.Errorf("store: 无法打开数据库文件: %w", err)
	} else {
		f.Close()
	}

	uriPath := filepath.ToSlash(abs)
	if !strings.HasPrefix(uriPath, "/") {
		uriPath = "/" + uriPath // Windows drive letters
	}
	uriPath = strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23").Replace(uriPath)
	base := "file:" + uriPath + "?_pragma=busy_timeout(10000)&_pragma=synchronous(NORMAL)"

	// journal_mode is persistent in the file, so only the writer sets it; readers then never
	// need more than a shared lock to connect.
	w, err := sql.Open("sqlite", base+"&_pragma=journal_mode(WAL)&_txlock=immediate")
	if err != nil {
		return nil, fmt.Errorf("store: open sqlite: %w", err)
	}
	w.SetMaxOpenConns(1)
	w.SetMaxIdleConns(1)

	r, err := sql.Open("sqlite", base+"&_pragma=query_only(1)")
	if err != nil {
		w.Close()
		return nil, fmt.Errorf("store: open sqlite: %w", err)
	}
	n := min(max(runtime.GOMAXPROCS(0), 4), 16)
	r.SetMaxOpenConns(n)
	r.SetMaxIdleConns(n)
	r.SetConnMaxIdleTime(10 * time.Minute)
	return &Store{d: dialectSQLite, w: w, r: r}, nil
}

func openPostgres(rawURL string) (*Store, error) {
	db, err := sql.Open("pgx", rawURL)
	if err != nil {
		return nil, fmt.Errorf("store: open postgres: %w", err)
	}
	setPool(db)
	return &Store{d: dialectPostgres, w: db, r: db}, nil
}

func openMySQL(rawURL string) (*Store, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		// Do not echo the URL or the parse error: both may contain the password.
		return nil, errors.New("store: mysql 数据库地址格式无效，应为 mysql://user:pass@host:3306/db")
	}
	dbName := strings.TrimPrefix(u.Path, "/")
	if dbName == "" {
		return nil, errors.New("store: mysql 数据库地址缺少库名")
	}
	// Let the driver interpret user-supplied options (tls, timeout, ...) by parsing a
	// credential-free DSN, then set the sensitive fields directly on the config.
	cfg, err := mysql.ParseDSN("tcp(placeholder)/" + url.PathEscape(dbName) + "?" + u.RawQuery)
	if err != nil {
		return nil, fmt.Errorf("store: mysql 连接参数无效: %w", err)
	}
	host, port := u.Hostname(), u.Port()
	if port == "" {
		port = "3306"
	}
	cfg.Net = "tcp"
	cfg.Addr = net.JoinHostPort(host, port)
	cfg.DBName = dbName
	cfg.User = u.User.Username()
	cfg.Passwd, _ = u.User.Password()
	cfg.ParseTime = true
	cfg.Loc = time.UTC
	cfg.MultiStatements = false
	// Affected-row counts must mean "changed rows": WriteSpend relies on it for dedup.
	cfg.ClientFoundRows = false
	// Client-side interpolation saves a prepare round trip per statement; safe with utf8mb4.
	cfg.InterpolateParams = true
	if cfg.Timeout == 0 {
		cfg.Timeout = 10 * time.Second
	}
	conn, err := mysql.NewConnector(cfg)
	if err != nil {
		return nil, fmt.Errorf("store: mysql 连接参数无效: %w", err)
	}
	db := sql.OpenDB(conn)
	setPool(db)
	return &Store{d: dialectMySQL, w: db, r: db}, nil
}

func setPool(db *sql.DB) {
	db.SetMaxOpenConns(32)
	db.SetMaxIdleConns(16)
	db.SetConnMaxLifetime(30 * time.Minute)
	db.SetConnMaxIdleTime(5 * time.Minute)
}

// pingReady is the initial connectivity check. Switching a fresh SQLite file to WAL needs an
// exclusive lock that ignores busy_timeout, so replicas starting together on one file can
// see SQLITE_BUSY for a moment; that case is retried.
func (s *Store) pingReady(ctx context.Context) error {
	deadline := time.Now().Add(15 * time.Second)
	for wait := 5 * time.Millisecond; ; wait = min(wait*2, 200*time.Millisecond) {
		err := s.Ping(ctx)
		if err == nil || s.d != dialectSQLite || !s.d.isRetryable(err) || time.Now().After(deadline) {
			return err
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

// Ping verifies the database is reachable.
func (s *Store) Ping(ctx context.Context) error {
	if err := s.w.PingContext(ctx); err != nil {
		return fmt.Errorf("store: ping: %w", err)
	}
	if s.r != s.w {
		if err := s.r.PingContext(ctx); err != nil {
			return fmt.Errorf("store: ping: %w", err)
		}
	}
	return nil
}

// Close releases all connections.
func (s *Store) Close() error {
	var err error
	if s.r != s.w {
		err = s.r.Close()
	}
	return errors.Join(err, s.w.Close())
}

// ---- small shared helpers ----

type rowScanner interface {
	Scan(dest ...any) error
}

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func wrap(op string, err error) error {
	return fmt.Errorf("store: %s: %w", op, err)
}

func conflict(msg string, cause error) error {
	e := core.NewError(http.StatusConflict, core.CodeConflict, msg)
	e.Cause = cause
	return e
}

func (s *Store) exec(ctx context.Context, q string, args ...any) (int64, error) {
	res, err := s.w.ExecContext(ctx, s.d.rebind(q), args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Store) query(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	return s.r.QueryContext(ctx, s.d.rebind(q), args...)
}

func (s *Store) queryRow(ctx context.Context, q string, args ...any) *sql.Row {
	return s.r.QueryRowContext(ctx, s.d.rebind(q), args...)
}

// insert runs a single-row INSERT and maps a duplicate key to a 409 conflict.
func (s *Store) insert(ctx context.Context, op, dupMsg, q string, args ...any) error {
	if _, err := s.exec(ctx, q, args...); err != nil {
		if s.d.isDuplicate(err) {
			return conflict(dupMsg, err)
		}
		return wrap(op, err)
	}
	return nil
}

// exists reports whether a row with the given id exists. table/idCol are compile-time constants.
func (s *Store) exists(ctx context.Context, table, idCol, id string) (bool, error) {
	var n int
	err := s.w.QueryRowContext(ctx, s.d.rebind(`SELECT COUNT(*) FROM `+table+` WHERE `+idCol+` = ?`), id).Scan(&n)
	return n > 0, err
}

// update runs an UPDATE addressed at one row and returns core.ErrStoreNotFound when it is missing.
// MySQL reports 0 affected rows when the new values equal the old ones, so there a zero
// count is confirmed with an existence check.
func (s *Store) update(ctx context.Context, op, table, idCol, id, q string, args ...any) error {
	n, err := s.exec(ctx, q, args...)
	if err != nil {
		return wrap(op, err)
	}
	if n > 0 {
		return nil
	}
	if s.d == dialectMySQL {
		ok, err := s.exists(ctx, table, idCol, id)
		if err != nil {
			return wrap(op, err)
		}
		if ok {
			return nil
		}
	}
	return core.ErrStoreNotFound
}

func (s *Store) deleteByID(ctx context.Context, op, table, idCol, id string) error {
	n, err := s.exec(ctx, `DELETE FROM `+table+` WHERE `+idCol+` = ?`, id)
	if err != nil {
		return wrap(op, err)
	}
	if n == 0 {
		return core.ErrStoreNotFound
	}
	return nil
}

func (s *Store) count(ctx context.Context, q string, args ...any) (int, error) {
	var n int
	err := s.queryRow(ctx, q, args...).Scan(&n)
	return n, err
}

// where accumulates AND-ed conditions with their parameters.
type where struct {
	conds []string
	args  []any
}

func (w *where) add(cond string, args ...any) {
	w.conds = append(w.conds, cond)
	w.args = append(w.args, args...)
}

func (w *where) sql() string {
	if len(w.conds) == 0 {
		return ""
	}
	return " WHERE " + strings.Join(w.conds, " AND ")
}

func normPage(p core.Page) (limit, offset int) {
	limit, offset = p.Limit, p.Offset
	if limit <= 0 {
		limit = defaultLimit
	}
	if limit > maxLimit {
		limit = maxLimit
	}
	if offset < 0 {
		offset = 0
	}
	return limit, offset
}

// likeContains builds a LIKE pattern matching s as a literal substring; pair with ESCAPE '!'.
func likeContains(s string) string {
	return "%" + strings.NewReplacer("!", "!!", "%", "!%", "_", "!_").Replace(s) + "%"
}

func toMs(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

func toMsPtr(t *time.Time) sql.NullInt64 {
	if t == nil {
		return sql.NullInt64{}
	}
	return sql.NullInt64{Int64: t.UnixMilli(), Valid: true}
}

func fromMs(v int64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	return time.UnixMilli(v).UTC()
}

func fromMsPtr(v sql.NullInt64) *time.Time {
	if !v.Valid {
		return nil
	}
	t := time.UnixMilli(v.Int64).UTC()
	return &t
}

func toNullFloat(f *float64) sql.NullFloat64 {
	if f == nil {
		return sql.NullFloat64{}
	}
	return sql.NullFloat64{Float64: *f, Valid: true}
}

func fromNullFloat(v sql.NullFloat64) *float64 {
	if !v.Valid {
		return nil
	}
	f := v.Float64
	return &f
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// toJSON encodes a slice/map column. nil encodes as "null" so nil vs empty round-trips.
func toJSON(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func fromJSON(s string, dst any) error {
	if s == "" || s == "null" {
		return nil
	}
	return json.Unmarshal([]byte(s), dst)
}

// clean makes a string safe for every backend: valid UTF-8 and no NUL bytes (PostgreSQL
// rejects both), optionally truncated to limit runes. A single bad log row must never be
// able to poison a whole spend batch.
func clean(s string, limit int) string {
	if strings.IndexByte(s, 0) >= 0 {
		s = strings.ReplaceAll(s, "\x00", "")
	}
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	if limit > 0 && len(s) > limit && utf8.RuneCountInString(s) > limit {
		n := 0
		for i := range s {
			if n == limit {
				return s[:i]
			}
			n++
		}
	}
	return s
}

func nowMs() time.Time {
	return time.Now().UTC().Truncate(time.Millisecond)
}
