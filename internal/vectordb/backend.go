package vectordb

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// Backend kinds.
const (
	KindOpenSearch    = "opensearch"
	KindElasticsearch = "elasticsearch"
	KindMilvus        = "milvus"
	KindPgvector      = "pgvector"
)

// Kinds lists the supported backend kinds.
var Kinds = []string{KindOpenSearch, KindElasticsearch, KindMilvus, KindPgvector}

// Config describes one backend connection.
type Config struct {
	Kind string
	// URL is the HTTP(S) base of OpenSearch / Elasticsearch / Milvus, or a postgres:// URL (without password)
	// for pgvector.
	URL      string
	Username string
	Password string
	// APIKey: Elasticsearch "ApiKey <key>" credential; Milvus token (sent as a Bearer token).
	APIKey string
	// Index is the index (OpenSearch / Elasticsearch), collection (Milvus) or table (pgvector) holding the
	// documents. Several gateway stores share one index; they are told apart by scope and store id.
	Index string
	// Database is the Milvus database ("" = default).
	Database string
	// Dimensions of the embedding vectors; fixed when the index is created.
	Dimensions int
	// Control is the dial-time address policy (SSRF guard); nil = no restriction (trusted configuration).
	Control func(network, address string, c syscall.RawConn) error
	// Timeout of one backend call; default 30s.
	Timeout time.Duration
}

// Doc is one chunk written to a backend.
type Doc struct {
	Scope      string // tenant scope ("team:<id>", "key:<hash>", "master")
	StoreID    string
	FileID     string
	Filename   string
	Chunk      int
	Text       string
	Attributes map[string]any
	Vector     []float32
}

// ID is the backend document id: stable for (scope, store, file, chunk), so re-ingesting a file overwrites.
func (d *Doc) ID() string {
	h := sha256.Sum256([]byte(d.Scope + "\x00" + d.StoreID + "\x00" + d.FileID + "\x00" + fmt.Sprint(d.Chunk)))
	return hex.EncodeToString(h[:16])
}

// Query is one kNN search. Scope and StoreID are mandatory and always enforced by the backend query.
type Query struct {
	Scope    string
	StoreID  string
	Vector   []float32
	TopK     int
	Filter   *Filter
	MinScore float64 // results below are dropped (score = cosine similarity clipped to [0, 1])
}

// Hit is one search result.
type Hit struct {
	FileID     string
	Filename   string
	Chunk      int
	Text       string
	Score      float64
	Attributes map[string]any
}

// Backend is one vector database connection.
type Backend interface {
	Kind() string
	// Ensure creates the index / collection / table (and its vector index) when it does not exist yet. It is
	// idempotent; an existing index with another dimension is an error.
	Ensure(ctx context.Context) error
	Upsert(ctx context.Context, docs []Doc) error
	Search(ctx context.Context, q Query) ([]Hit, error)
	// Delete removes the documents of one store (fileID "" = all of its files) in one tenant scope.
	Delete(ctx context.Context, scope, storeID, fileID string) error
	// Ping checks connectivity and credentials.
	Ping(ctx context.Context) error
	Close() error
}

var identPattern = regexp.MustCompile(`^[a-z][a-z0-9_\-]{0,62}$`)

// ValidIndexName reports whether an index / collection / table name is acceptable for every backend: lower
// case (OpenSearch requires it), starting with a letter, letters, digits, '_' and '-' (pgvector and Milvus
// additionally refuse '-', checked by their constructors).
func ValidIndexName(s string) bool { return identPattern.MatchString(s) }

// New returns the backend for a configuration.
func New(cfg Config) (Backend, error) {
	if cfg.Dimensions <= 0 || cfg.Dimensions > 16000 {
		return nil, errors.New("dimensions 必须在 1-16000 之间")
	}
	if !ValidIndexName(cfg.Index) {
		return nil, errors.New("index 名称无效 (小写字母开头, 仅含小写字母、数字、_ 与 -, 最长 63)")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	switch cfg.Kind {
	case KindOpenSearch, KindElasticsearch:
		return newSearchEngine(cfg)
	case KindMilvus:
		return newMilvus(cfg)
	case KindPgvector:
		return newPgvector(cfg)
	}
	if f := extraKind(cfg.Kind); f != nil {
		return f(cfg)
	}
	return nil, fmt.Errorf("不支持的向量库类型: %q", truncateStr(cfg.Kind, 32))
}

// ---------- shared helpers ----------

// normalize returns v scaled to unit length (cosine similarity becomes an inner product).
func normalize(v []float32) []float32 {
	var s float64
	for _, x := range v {
		s += float64(x) * float64(x)
	}
	if s == 0 {
		return v
	}
	n := float32(1 / math.Sqrt(s))
	out := make([]float32, len(v))
	for i, x := range v {
		out[i] = x * n
	}
	return out
}

func clip01(x float64) float64 {
	if math.IsNaN(x) || x < 0 {
		return 0
	}
	if x > 1 {
		return 1
	}
	return x
}

// httpBase validates an HTTP backend URL.
func httpBase(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", errors.New("api_base 必须是 http(s):// 地址")
	}
	if u.User != nil {
		return "", errors.New("api_base 不能包含用户名或密码 (请使用 username / password 字段)")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("api_base 不能包含查询参数或 fragment")
	}
	return strings.TrimRight(u.String(), "/"), nil
}

// httpClient builds the client of an HTTP backend: dial-time address policy, no redirects, no proxy from the
// environment (a proxy would connect to an address the policy never sees).
func httpClient(cfg Config) *http.Client {
	d := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second, Control: cfg.Control}
	tr := &http.Transport{
		DialContext: d.DialContext, MaxIdleConnsPerHost: 16, IdleConnTimeout: 90 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: cfg.Timeout, ForceAttemptHTTP2: true,
	}
	return &http.Client{Timeout: cfg.Timeout, Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

const maxResponse = 32 << 20

// Error is a backend failure. Status is the backend's HTTP status (0 = transport failure).
type Error struct {
	Backend string
	Status  int
	Msg     string
}

func (e *Error) Error() string {
	if e.Status > 0 {
		return fmt.Sprintf("%s: HTTP %d: %s", e.Backend, e.Status, e.Msg)
	}
	return e.Backend + ": " + e.Msg
}

// doJSON sends a JSON request and decodes a JSON answer into out (may be nil). Non-2xx answers become *Error
// with a bounded excerpt of the body.
func doJSON(ctx context.Context, c *http.Client, kind, method, u string, hdr http.Header, in, out any) (int, error) {
	var body io.Reader
	if in != nil {
		switch b := in.(type) {
		case []byte:
			body = bytes.NewReader(b)
		default:
			raw, err := json.Marshal(in)
			if err != nil {
				return 0, err
			}
			body = bytes.NewReader(raw)
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return 0, &Error{Backend: kind, Msg: "无效的请求地址"}
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	if in != nil && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return 0, &Error{Backend: kind, Msg: "连接失败: " + scrubErr(err)}
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse))
	if err != nil {
		return resp.StatusCode, &Error{Backend: kind, Status: resp.StatusCode, Msg: "读取响应失败"}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return resp.StatusCode, &Error{Backend: kind, Status: resp.StatusCode, Msg: excerpt(raw)}
	}
	if out != nil && len(raw) > 0 {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(out); err != nil {
			return resp.StatusCode, &Error{Backend: kind, Status: resp.StatusCode, Msg: "响应不是合法的 JSON"}
		}
	}
	return resp.StatusCode, nil
}

// scrubErr keeps a transport error message without the URL (which could carry nothing secret here, but is
// noise in an API error).
func scrubErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	return truncateStr(err.Error(), 200)
}

func excerpt(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 300 {
		s = s[:300]
		for len(s) > 0 && s[len(s)-1]&0xC0 == 0x80 {
			s = s[:len(s)-1]
		}
	}
	return s
}

func num(v any) float64 {
	switch t := v.(type) {
	case json.Number:
		f, _ := t.Float64()
		return f
	case float64:
		return t
	}
	return 0
}

func str(v any) string { s, _ := v.(string); return s }
