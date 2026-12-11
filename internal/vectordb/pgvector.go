package vectordb

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

// pgvector: a PostgreSQL table with a vector column, reached directly through the pgx driver the gateway
// already uses for its own database. The table is created by the gateway (text primary key, scope, store_id,
// file_id, filename, chunk, content, attributes jsonb, embedding vector(n)) with a B-tree index on
// (scope, store_id, file_id) and an HNSW index with vector_cosine_ops. Every statement is parameterized; the
// table name is a validated identifier. Searches restrict scope and store_id in the WHERE clause; with
// pgvector >= 0.8 the HNSW scan is iterative (hnsw.iterative_scan = relaxed_order), so a selective tenant
// filter still yields up to k results.
//
// Connection hardening for an address that comes from the management API: the URL may name one host only
// (no unix socket, no host list), no password (it is a separate, encrypted field), and only the sslmode
// parameter; the password is always the configured one (never PGPASSWORD or a .pgpass entry of the gateway
// host), and every connection is dialed through the address policy.
type pgvector struct {
	cfg       Config
	db        *sql.DB
	table     string // quoted identifier
	iterative bool   // pgvector >= 0.8: hnsw.iterative_scan is available
}

func pgConnConfig(cfg Config) (*pgx.ConnConfig, error) {
	u, err := url.Parse(strings.TrimSpace(cfg.URL))
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return nil, errors.New("pgvector 的 api_base 必须是 postgres://user@host:port/database 形式的地址")
	}
	if u.User == nil || u.User.Username() == "" {
		return nil, errors.New("pgvector 的 api_base 必须包含用户名")
	}
	if _, has := u.User.Password(); has {
		return nil, errors.New("pgvector 的 api_base 不能包含密码 (请使用 password 字段)")
	}
	host := u.Hostname()
	if host == "" || strings.ContainsAny(host, ",/") || strings.Contains(u.Host, ",") {
		return nil, errors.New("pgvector 的 api_base 只能指定一个主机 (不支持 unix socket 与多主机)")
	}
	if strings.Trim(u.Path, "/") == "" {
		return nil, errors.New("pgvector 的 api_base 必须指定数据库名")
	}
	for k := range u.Query() {
		if k != "sslmode" {
			return nil, fmt.Errorf("pgvector 的 api_base 不支持参数 %q (只允许 sslmode)", truncateStr(k, 32))
		}
	}
	pc, err := pgx.ParseConfig(u.String())
	if err != nil {
		return nil, errors.New("pgvector 的 api_base 无法解析")
	}
	pc.Password = cfg.Password
	pc.Host = host
	kept := pc.Fallbacks[:0]
	for _, fb := range pc.Fallbacks { // sslmode=prefer / allow: the same host with and without TLS
		if fb.Host == pc.Host && fb.Port == pc.Port {
			kept = append(kept, fb)
		}
	}
	pc.Fallbacks = kept
	pc.RuntimeParams = map[string]string{"application_name": "stllm-vectordb"}
	d := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second, Control: cfg.Control}
	pc.DialFunc = d.DialContext
	pc.ConnectTimeout = 10 * time.Second
	return pc, nil
}

func newPgvector(cfg Config) (*pgvector, error) {
	if strings.Contains(cfg.Index, "-") {
		return nil, errors.New("pgvector 表名不能包含 '-'")
	}
	pc, err := pgConnConfig(cfg)
	if err != nil {
		return nil, err
	}
	db := stdlib.OpenDB(*pc)
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(2)
	db.SetConnMaxIdleTime(5 * time.Minute)
	return &pgvector{cfg: cfg, db: db, table: `"` + cfg.Index + `"`}, nil
}

func (p *pgvector) Kind() string { return KindPgvector }
func (p *pgvector) Close() error { return p.db.Close() }

func pgErr(err error) error {
	if err == nil {
		return nil
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return &Error{Backend: KindPgvector, Msg: pe.Code + ": " + truncateStr(pe.Message, 300)}
	}
	return &Error{Backend: KindPgvector, Msg: scrubErr(err)}
}

func (p *pgvector) Ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, p.cfg.Timeout)
	defer cancel()
	return pgErr(p.db.PingContext(ctx))
}

func (p *pgvector) Ensure(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, p.cfg.Timeout)
	defer cancel()
	var ver string
	if err := p.db.QueryRowContext(ctx, `SELECT extversion FROM pg_extension WHERE extname = 'vector'`).Scan(&ver); err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			return pgErr(err)
		}
		if _, err := p.db.ExecContext(ctx, `CREATE EXTENSION IF NOT EXISTS vector`); err != nil {
			var pe *pgconn.PgError
			if !errors.As(err, &pe) || pe.Code != "23505" { // concurrent creation
				return &Error{Backend: KindPgvector, Msg: "无法启用 vector 扩展 (需要该数据库的 CREATE 权限, 或由 DBA 先执行 CREATE EXTENSION vector): " + pgErr(err).Error()}
			}
		}
		_ = p.db.QueryRowContext(ctx, `SELECT extversion FROM pg_extension WHERE extname = 'vector'`).Scan(&ver)
	}
	p.iterative = versionAtLeast(ver, 0, 8)
	var typ sql.NullString
	err := p.db.QueryRowContext(ctx, `SELECT format_type(atttypid, atttypmod) FROM pg_attribute WHERE attrelid = to_regclass($1) AND attname = 'embedding' AND NOT attisdropped`, p.cfg.Index).Scan(&typ)
	if err == nil && typ.Valid {
		if typ.String != fmt.Sprintf("vector(%d)", p.cfg.Dimensions) {
			return &Error{Backend: KindPgvector, Msg: fmt.Sprintf("表 %s 的 embedding 列是 %s, 与配置的维度 %d 不一致", p.cfg.Index, typ.String, p.cfg.Dimensions)}
		}
		return p.checkColumns(ctx)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return pgErr(err)
	}
	stmts := []string{
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (id text PRIMARY KEY, scope text NOT NULL, store_id text NOT NULL, file_id text NOT NULL, `+
			`filename text NOT NULL DEFAULT '', chunk integer NOT NULL, content text NOT NULL, attributes jsonb NOT NULL DEFAULT '{}'::jsonb, embedding vector(%d) NOT NULL)`,
			p.table, p.cfg.Dimensions),
		fmt.Sprintf(`CREATE INDEX IF NOT EXISTS "%s_scope_idx" ON %s (scope, store_id, file_id)`, p.cfg.Index, p.table),
		fmt.Sprintf(`CREATE INDEX IF NOT EXISTS "%s_emb_idx" ON %s USING hnsw (embedding vector_cosine_ops)`, p.cfg.Index, p.table),
	}
	for _, s := range stmts {
		if _, err := p.db.ExecContext(ctx, s); err != nil {
			var pe *pgconn.PgError
			if errors.As(err, &pe) && (pe.Code == "23505" || pe.Code == "42P07") { // created concurrently
				continue
			}
			return pgErr(err)
		}
	}
	return nil
}

func (p *pgvector) checkColumns(ctx context.Context) error {
	rows, err := p.db.QueryContext(ctx, `SELECT attname FROM pg_attribute WHERE attrelid = to_regclass($1) AND attnum > 0 AND NOT attisdropped`, p.cfg.Index)
	if err != nil {
		return pgErr(err)
	}
	defer rows.Close()
	seen := map[string]bool{}
	for rows.Next() {
		var n string
		if rows.Scan(&n) == nil {
			seen[n] = true
		}
	}
	for _, c := range []string{"id", "scope", "store_id", "file_id", "filename", "chunk", "content", "attributes"} {
		if !seen[c] {
			return &Error{Backend: KindPgvector, Msg: "表 " + p.cfg.Index + " 缺少列 " + c + " (不是网关创建的表)"}
		}
	}
	return nil
}

func versionAtLeast(v string, major, minor int) bool {
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return false
	}
	ma, _ := strconv.Atoi(parts[0])
	mi, _ := strconv.Atoi(parts[1])
	return ma > major || (ma == major && mi >= minor)
}

func vectorLiteral(v []float32) string {
	var b strings.Builder
	b.Grow(len(v) * 10)
	b.WriteByte('[')
	for i, x := range v {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.FormatFloat(float64(x), 'g', -1, 32))
	}
	b.WriteByte(']')
	return b.String()
}

func (p *pgvector) Upsert(ctx context.Context, docs []Doc) error {
	if len(docs) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, p.cfg.Timeout)
	defer cancel()
	tx, err := p.db.BeginTx(ctx, nil)
	if err != nil {
		return pgErr(err)
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.PrepareContext(ctx, fmt.Sprintf(`INSERT INTO %s (id, scope, store_id, file_id, filename, chunk, content, attributes, embedding)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9::vector)
		ON CONFLICT (id) DO UPDATE SET scope = EXCLUDED.scope, store_id = EXCLUDED.store_id, file_id = EXCLUDED.file_id,
		filename = EXCLUDED.filename, chunk = EXCLUDED.chunk, content = EXCLUDED.content, attributes = EXCLUDED.attributes, embedding = EXCLUDED.embedding`, p.table))
	if err != nil {
		return pgErr(err)
	}
	defer stmt.Close()
	for i := range docs {
		d := &docs[i]
		if len(d.Vector) != p.cfg.Dimensions {
			return &Error{Backend: KindPgvector, Msg: fmt.Sprintf("向量维度 %d 与表的 %d 不一致", len(d.Vector), p.cfg.Dimensions)}
		}
		attrs := d.Attributes
		if attrs == nil {
			attrs = map[string]any{}
		}
		aj, _ := json.Marshal(attrs)
		// PostgreSQL text cannot hold NUL bytes.
		text := strings.ReplaceAll(d.Text, "\x00", "")
		if _, err := stmt.ExecContext(ctx, d.ID(), d.Scope, d.StoreID, d.FileID, strings.ReplaceAll(d.Filename, "\x00", ""), d.Chunk, text, string(aj), vectorLiteral(normalize(d.Vector))); err != nil {
			return pgErr(err)
		}
	}
	return pgErr(tx.Commit())
}

// pgFilter translates an attribute filter into a SQL condition, appending its parameters to args.
func pgFilter(f *Filter, args *[]any) string {
	arg := func(v any) string {
		*args = append(*args, v)
		return "$" + strconv.Itoa(len(*args))
	}
	contains := func(v any) string {
		b, _ := json.Marshal(map[string]any{f.Key: v})
		return "attributes @> " + arg(string(b)) + "::jsonb"
	}
	switch f.Op {
	case "and", "or":
		parts := make([]string, 0, len(f.Filters))
		for i := range f.Filters {
			parts = append(parts, "("+pgFilter(&f.Filters[i], args)+")")
		}
		return strings.Join(parts, " "+strings.ToUpper(f.Op)+" ")
	case "eq":
		return contains(f.Value)
	case "ne":
		return "NOT (" + contains(f.Value) + ")"
	case "in", "nin":
		parts := []string{}
		for _, v := range f.Value.([]any) {
			parts = append(parts, contains(v))
		}
		e := "(" + strings.Join(parts, " OR ") + ")"
		if f.Op == "nin" {
			e = "NOT " + e
		}
		return e
	}
	ops := map[string]string{"gt": ">", "gte": ">=", "lt": "<", "lte": "<="}
	k := arg(f.Key)
	if fv, isNum := f.Value.(float64); isNum {
		return "(CASE WHEN jsonb_typeof(attributes -> " + k + "::text) = 'number' THEN (attributes ->> " + k + "::text)::float8 END) " + ops[f.Op] + " " + arg(fv)
	}
	return "(CASE WHEN jsonb_typeof(attributes -> " + k + "::text) = 'string' THEN attributes ->> " + k + "::text END) " + ops[f.Op] + " " + arg(fmt.Sprint(f.Value))
}

func (p *pgvector) Search(ctx context.Context, q Query) ([]Hit, error) {
	if q.Scope == "" || q.StoreID == "" {
		return nil, errors.New("vectordb: search without scope")
	}
	if len(q.Vector) != p.cfg.Dimensions {
		return nil, &Error{Backend: KindPgvector, Msg: fmt.Sprintf("查询向量维度 %d 与表的 %d 不一致", len(q.Vector), p.cfg.Dimensions)}
	}
	ctx, cancel := context.WithTimeout(ctx, p.cfg.Timeout)
	defer cancel()
	args := []any{vectorLiteral(normalize(q.Vector)), q.Scope, q.StoreID}
	where := "scope = $2 AND store_id = $3"
	if q.Filter != nil {
		where += " AND (" + pgFilter(q.Filter, &args) + ")"
	}
	args = append(args, max(q.TopK, 1))
	query := fmt.Sprintf(`SELECT file_id, filename, chunk, content, attributes, scope, store_id, 1 - (embedding <=> $1::vector) AS score
		FROM %s WHERE %s ORDER BY embedding <=> $1::vector LIMIT $%d`, p.table, where, len(args))
	tx, err := p.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, pgErr(err)
	}
	defer func() { _ = tx.Rollback() }()
	if p.iterative {
		if _, err := tx.ExecContext(ctx, `SET LOCAL hnsw.iterative_scan = relaxed_order`); err != nil {
			return nil, pgErr(err)
		}
	}
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, pgErr(err)
	}
	defer rows.Close()
	var hits []Hit
	for rows.Next() {
		var h Hit
		var attrs []byte
		var scope, store string
		if err := rows.Scan(&h.FileID, &h.Filename, &h.Chunk, &h.Text, &attrs, &scope, &store, &h.Score); err != nil {
			return nil, pgErr(err)
		}
		if scope != q.Scope || store != q.StoreID {
			continue
		}
		h.Score = clip01(h.Score)
		if h.Score < q.MinScore {
			continue
		}
		_ = json.Unmarshal(attrs, &h.Attributes)
		hits = append(hits, h)
	}
	if err := rows.Err(); err != nil {
		return nil, pgErr(err)
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].Score > hits[j].Score }) // relaxed_order
	return hits, nil
}

func (p *pgvector) Delete(ctx context.Context, scope, storeID, fileID string) error {
	if scope == "" || storeID == "" {
		return errors.New("vectordb: delete without scope")
	}
	ctx, cancel := context.WithTimeout(ctx, p.cfg.Timeout)
	defer cancel()
	q := fmt.Sprintf(`DELETE FROM %s WHERE scope = $1 AND store_id = $2`, p.table)
	args := []any{scope, storeID}
	if fileID != "" {
		q += " AND file_id = $3"
		args = append(args, fileID)
	}
	_, err := p.db.ExecContext(ctx, q, args...)
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "42P01" { // table does not exist: nothing to delete
		return nil
	}
	return pgErr(err)
}
