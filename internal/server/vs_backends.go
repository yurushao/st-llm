package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"stllm/internal/auth"
	"stllm/internal/config"
	"stllm/internal/core"
	"stllm/internal/mcp"
	"stllm/internal/vectordb"
)

// Vector database backends of gateway-managed vector stores (see vs_managed.go).
//
//	GET    /vector_store/backends               every backend (configuration file and database)
//	POST   /vector_store/backends               register {"name", "type", "api_base", "index", "dimensions", "embedding_model",
//	                                            "username", "password", "api_key", "database", "timeout_seconds", "description"}
//	GET    /vector_store/backends/{name}
//	PATCH  /vector_store/backends/{name}        change credentials / description / embedding_model / timeout
//	DELETE /vector_store/backends/{name}        refused while a store lives on it
//	POST   /vector_store/backends/{name}/test   connect, check credentials, create the index when missing
//
// A backend is a connection (OpenSearch / Elasticsearch / Milvus over HTTP, pgvector over the PostgreSQL wire
// protocol) plus the index, collection or table every store on it shares, the vector dimension and the
// default embedding model. All management routes require a global administrator.
//
// Secrets (password, api_key) are encrypted at rest with the gateway's secret key and never returned by any
// route; reads list which of them are set under secret_fields. Changing the address or the user name of a
// backend requires the secrets to be supplied again (they would otherwise be sent to a new destination).
//
// Addresses that arrive over the API are held to the SSRF policy of a model api_base when saved and again at
// dial time on every connection (loopback, link-local and cloud metadata addresses are refused unless
// general.allow_loopback_model_endpoints); "os.environ/" references are not accepted here. Backends declared in
// the configuration file are trusted (loopback allowed; link-local and metadata addresses still refused at dial
// time) and cannot be changed through the API.

const (
	docVSBackend   = "vsbackend"
	maxVSBackends  = 100
	vsEnsureWindow = 30 * time.Second
)

type vsBackendDoc struct {
	Name           string            `json:"name"`
	Type           string            `json:"type"`
	APIBase        string            `json:"api_base"`
	Index          string            `json:"index"`
	Database       string            `json:"database,omitempty"`
	Dimensions     int               `json:"dimensions"`
	EmbeddingModel string            `json:"embedding_model"`
	Username       string            `json:"username,omitempty"`
	Secrets        map[string]string `json:"secrets,omitempty"` // password / api_key → ciphertext
	TimeoutSeconds int               `json:"timeout_seconds,omitempty"`
	Description    string            `json:"description,omitempty"`
	CreatedAt      time.Time         `json:"created_at"`
	UpdatedAt      time.Time         `json:"updated_at"`
	CreatedBy      string            `json:"created_by,omitempty"`
	UpdatedBy      string            `json:"updated_by,omitempty"`
}

// vsConn is an open backend connection.
type vsConn struct {
	name, typ      string
	dims           int
	embedding      string
	fromFile       bool
	be             vectordb.Backend
	hash           string
	mu             sync.Mutex
	ensured        bool
	lastEnsureFail time.Time
	ensureErr      error
}

// vsRegistry caches backend connections by name; a connection is rebuilt when its definition changes.
type vsRegistry struct {
	mu    sync.Mutex
	conns map[string]*vsConn
}

func (r *vsRegistry) closeAll() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, c := range r.conns {
		_ = c.be.Close()
	}
	r.conns = nil
}

// ensure creates the index on first use (and retries a failed creation at most every vsEnsureWindow).
func (c *vsConn) ensure(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ensured {
		return nil
	}
	if c.ensureErr != nil && time.Since(c.lastEnsureFail) < vsEnsureWindow {
		return c.ensureErr
	}
	if err := c.be.Ensure(ctx); err != nil {
		c.ensureErr, c.lastEnsureFail = err, time.Now()
		return err
	}
	c.ensured, c.ensureErr = true, nil
	return nil
}

// vsSpec is a backend definition with its secrets in plain text.
type vsSpec struct {
	config.VectorBackend
	fromFile bool
}

func (s *vsSpec) hash(loopback bool) string {
	h := sha256.New()
	b, _ := json.Marshal(s.VectorBackend)
	h.Write(b)
	fmt.Fprintf(h, "|%v|%v", s.fromFile, loopback)
	return hex.EncodeToString(h.Sum(nil))
}

func (a *App) fileBackend(name string) *vsSpec {
	for _, b := range a.cfg.Load().VectorStores.Backends {
		if b.Name == name {
			b.Type = strings.ToLower(b.Type)
			return &vsSpec{VectorBackend: b, fromFile: true}
		}
	}
	return nil
}

func (a *App) getVSBackendDoc(ctx context.Context, name string) (*vsBackendDoc, error) {
	bs, err := a.budgets()
	if err != nil {
		return nil, err
	}
	raw, err := bs.GetDoc(ctx, docVSBackend, name)
	if err != nil {
		return nil, err
	}
	var d vsBackendDoc
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, core.ErrInternal("向量库后端记录损坏", err)
	}
	return &d, nil
}

func (a *App) specOf(d *vsBackendDoc) (*vsSpec, error) {
	s := &vsSpec{VectorBackend: config.VectorBackend{Name: d.Name, Type: d.Type, APIBase: d.APIBase, Index: d.Index, Database: d.Database,
		Dimensions: d.Dimensions, EmbeddingModel: d.EmbeddingModel, Username: d.Username, TimeoutSeconds: d.TimeoutSeconds}}
	for field, enc := range d.Secrets {
		plain, err := a.suite.Decrypt(enc)
		if err != nil {
			return nil, core.ErrInternal("无法解密向量库后端凭据", err)
		}
		switch field {
		case "password":
			s.Password = plain
		case "api_key":
			s.APIKey = plain
		}
	}
	return s, nil
}

// backendSpec resolves a backend name (configuration file first). ok=false: no such backend.
func (a *App) backendSpec(ctx context.Context, name string) (*vsSpec, bool, error) {
	if s := a.fileBackend(name); s != nil {
		return s, true, nil
	}
	d, err := a.getVSBackendDoc(ctx, name)
	if errors.Is(err, core.ErrStoreNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	s, err := a.specOf(d)
	return s, err == nil, err
}

// vsControl is the dial-time address policy of a backend.
func (a *App) vsControl(fromFile bool) *mcp.GuardPolicy {
	if fromFile || a.cfg.Load().General.AllowLoopbackModelEndpoints {
		p := mcp.TrustedPolicy
		return &p
	}
	p := modelGuard
	return &p
}

func buildBackend(s *vsSpec, policy *mcp.GuardPolicy) (vectordb.Backend, error) {
	cfg := vectordb.Config{Kind: s.Type, URL: s.APIBase, Username: s.Username, Password: s.Password, APIKey: s.APIKey,
		Index: s.Index, Database: s.Database, Dimensions: s.Dimensions, Control: policy.Control}
	if s.TimeoutSeconds > 0 {
		cfg.Timeout = time.Duration(s.TimeoutSeconds) * time.Second
	}
	return vectordb.New(cfg)
}

// vsBackend returns the open connection of a backend.
func (a *App) vsBackend(ctx context.Context, name string) (*vsConn, error) {
	s, ok, err := a.backendSpec(ctx, name)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, core.NewError(http.StatusServiceUnavailable, core.CodeNoDeployment, "向量库后端不存在: "+truncate(name, 64))
	}
	loopback := a.cfg.Load().General.AllowLoopbackModelEndpoints
	h := s.hash(loopback)
	a.vs.mu.Lock()
	defer a.vs.mu.Unlock()
	if c := a.vs.conns[name]; c != nil && c.hash == h {
		return c, nil
	}
	be, err := buildBackend(s, a.vsControl(s.fromFile))
	if err != nil {
		return nil, core.NewError(http.StatusServiceUnavailable, core.CodeNoDeployment, "向量库后端配置无效: "+err.Error())
	}
	if a.vs.conns == nil {
		a.vs.conns = map[string]*vsConn{}
	}
	if old := a.vs.conns[name]; old != nil {
		go func() { time.Sleep(time.Minute); _ = old.be.Close() }() // in-flight calls on the old connection finish first
	}
	c := &vsConn{name: name, typ: s.Type, dims: s.Dimensions, embedding: s.EmbeddingModel, fromFile: s.fromFile, be: be, hash: h}
	a.vs.conns[name] = c
	return c, nil
}

// backendError turns a backend failure into a gateway error (502; the message names the backend kind only).
func backendError(err error) *core.Error {
	var ce *core.Error
	if errors.As(err, &ce) {
		return ce
	}
	e := core.NewError(http.StatusBadGateway, core.CodeUpstreamError, "向量库后端调用失败: "+truncate(err.Error(), 400))
	e.Cause = err
	return e
}

// ---------- management routes ----------

func (a *App) registerVSBackendRoutes(mux *routeMux) {
	mux.HandleFunc("GET /vector_store/backends", a.admin(false, a.vsBackendList))
	mux.HandleFunc("POST /vector_store/backends", a.admin(true, a.vsBackendCreate))
	mux.HandleFunc("GET /vector_store/backends/{name}", a.admin(false, a.vsBackendGet))
	mux.HandleFunc("PATCH /vector_store/backends/{name}", a.admin(true, a.vsBackendUpdate))
	mux.HandleFunc("DELETE /vector_store/backends/{name}", a.admin(true, a.vsBackendDelete))
	mux.HandleFunc("POST /vector_store/backends/{name}/test", a.admin(true, a.vsBackendTest))
}

func (a *App) vsBackendView(s *vsSpec, d *vsBackendDoc) map[string]any {
	secrets := []string{}
	if s.Password != "" || (d != nil && d.Secrets["password"] != "") {
		secrets = append(secrets, "password")
	}
	if s.APIKey != "" || (d != nil && d.Secrets["api_key"] != "") {
		secrets = append(secrets, "api_key")
	}
	v := map[string]any{
		"name": s.Name, "type": s.Type, "api_base": s.APIBase, "index": s.Index, "dimensions": s.Dimensions,
		"embedding_model": s.EmbeddingModel, "username": s.Username, "database": s.Database, "timeout_seconds": s.TimeoutSeconds,
		"secret_fields": secrets, "location": "config", "stores": a.vsStoreCount(s.Name),
	}
	if d != nil {
		v["location"] = "db"
		v["description"], v["created_at"], v["updated_at"], v["created_by"], v["updated_by"] = d.Description, d.CreatedAt, d.UpdatedAt, d.CreatedBy, d.UpdatedBy
	}
	return v
}

func (a *App) vsBackendList(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	out := []any{}
	for _, b := range a.cfg.Load().VectorStores.Backends {
		b.Type = strings.ToLower(b.Type)
		out = append(out, a.vsBackendView(&vsSpec{VectorBackend: b, fromFile: true}, nil))
	}
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	raws, err := bs.ListDocs(r.Context(), docVSBackend)
	if err != nil {
		return err
	}
	for _, raw := range raws {
		var d vsBackendDoc
		if json.Unmarshal(raw, &d) != nil || d.Name == "" || a.fileBackend(d.Name) != nil {
			continue
		}
		s := &vsSpec{VectorBackend: config.VectorBackend{Name: d.Name, Type: d.Type, APIBase: d.APIBase, Index: d.Index, Database: d.Database,
			Dimensions: d.Dimensions, EmbeddingModel: d.EmbeddingModel, Username: d.Username, TimeoutSeconds: d.TimeoutSeconds}}
		out = append(out, a.vsBackendView(s, &d))
	}
	writeJSON(w, http.StatusOK, map[string]any{"object": "list", "data": out, "types": vectordb.Kinds})
	return nil
}

func (a *App) vsBackendGet(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	name := r.PathValue("name")
	if s := a.fileBackend(name); s != nil {
		writeJSON(w, http.StatusOK, a.vsBackendView(s, nil))
		return nil
	}
	d, err := a.getVSBackendDoc(r.Context(), name)
	if errors.Is(err, core.ErrStoreNotFound) {
		return core.ErrNotFound("向量库后端不存在: " + truncate(name, 64))
	}
	if err != nil {
		return err
	}
	s := &vsSpec{VectorBackend: config.VectorBackend{Name: d.Name, Type: d.Type, APIBase: d.APIBase, Index: d.Index, Database: d.Database,
		Dimensions: d.Dimensions, EmbeddingModel: d.EmbeddingModel, Username: d.Username, TimeoutSeconds: d.TimeoutSeconds}}
	writeJSON(w, http.StatusOK, a.vsBackendView(s, d))
	return nil
}

type vsBackendReq struct {
	Name           *string `json:"name"`
	Type           *string `json:"type"`
	APIBase        *string `json:"api_base"`
	Index          *string `json:"index"`
	Database       *string `json:"database"`
	Dimensions     *int    `json:"dimensions"`
	EmbeddingModel *string `json:"embedding_model"`
	Username       *string `json:"username"`
	Password       *string `json:"password"`
	APIKey         *string `json:"api_key"`
	TimeoutSeconds *int    `json:"timeout_seconds"`
	Description    *string `json:"description"`
}

func decodeStrict(w http.ResponseWriter, r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return core.ErrBadRequest("请求体不是合法的 JSON 对象或包含未知字段: " + truncate(err.Error(), 200))
	}
	return nil
}

// checkBackendAddress applies the API's SSRF policy to a backend address.
func (a *App) checkBackendAddress(typ, raw string) error {
	if a.cfg.Load().General.AllowLoopbackModelEndpoints {
		return nil
	}
	target := raw
	if typ == vectordb.KindPgvector {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || u.Host == "" {
			return paramErr("api_base", "api_base 无效")
		}
		host := u.Hostname()
		port := u.Port()
		if port == "" {
			port = "5432"
		}
		target = "http://" + net.JoinHostPort(host, port)
	}
	if err := modelGuard.CheckURL(target); err != nil {
		return paramErr("api_base", "api_base 不被允许: "+err.Error())
	}
	return nil
}

func validSecretValue(field, v string) error {
	if strings.HasPrefix(strings.TrimSpace(v), "os.environ/") {
		return paramErr(field, field+" 不接受 os.environ/ 引用 (请在配置文件中声明此类后端)")
	}
	if len(v) > 8192 {
		return paramErr(field, field+" 过长")
	}
	return nil
}

// validateBackend checks a complete definition by constructing its client (no connection is made).
func validateBackend(s *vsSpec) error {
	if !config.ValidVectorBackendName(s.Name) {
		return paramErr("name", "name 只能包含字母、数字和 _ . - , 以字母或数字开头, 长度不超过 64")
	}
	if !vectordb.Known(s.Type) {
		return paramErr("type", "type 只能是 "+strings.Join(vectordb.Kinds, "、"))
	}
	if strings.TrimSpace(s.EmbeddingModel) == "" {
		return paramErr("embedding_model", "embedding_model 不能为空 (网关中 mode: embedding 的模型名)")
	}
	if s.TimeoutSeconds < 0 || s.TimeoutSeconds > 600 {
		return paramErr("timeout_seconds", "timeout_seconds 必须在 0-600 之间")
	}
	p := mcp.TrustedPolicy
	be, err := buildBackend(s, &p)
	if err != nil {
		return core.ErrBadRequest(err.Error())
	}
	_ = be.Close()
	return nil
}

func (a *App) vsBackendCreate(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	var req vsBackendReq
	if err := decodeStrict(w, r, &req); err != nil {
		return err
	}
	get := func(p *string) string {
		if p == nil {
			return ""
		}
		return strings.TrimSpace(*p)
	}
	s := &vsSpec{VectorBackend: config.VectorBackend{Name: get(req.Name), Type: strings.ToLower(get(req.Type)), APIBase: get(req.APIBase),
		Index: get(req.Index), Database: get(req.Database), EmbeddingModel: get(req.EmbeddingModel), Username: get(req.Username)}}
	if req.Dimensions != nil {
		s.Dimensions = *req.Dimensions
	}
	if req.TimeoutSeconds != nil {
		s.TimeoutSeconds = *req.TimeoutSeconds
	}
	if req.Password != nil {
		s.Password = *req.Password
	}
	if req.APIKey != nil {
		s.APIKey = *req.APIKey
	}
	for f, v := range map[string]string{"password": s.Password, "api_key": s.APIKey} {
		if err := validSecretValue(f, v); err != nil {
			return err
		}
	}
	if err := validateBackend(s); err != nil {
		return err
	}
	if a.fileBackend(s.Name) != nil {
		return core.NewError(http.StatusConflict, core.CodeConflict, "配置文件中已有同名向量库后端: "+s.Name)
	}
	if err := a.checkBackendAddress(s.Type, s.APIBase); err != nil {
		return err
	}
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	if raws, lerr := bs.ListDocs(r.Context(), docVSBackend); lerr == nil && len(raws) >= maxVSBackends {
		return core.ErrBadRequest(fmt.Sprintf("向量库后端数量已达上限 %d", maxVSBackends))
	}
	now := time.Now().UTC()
	d := &vsBackendDoc{Name: s.Name, Type: s.Type, APIBase: s.APIBase, Index: s.Index, Database: s.Database, Dimensions: s.Dimensions,
		EmbeddingModel: s.EmbeddingModel, Username: s.Username, TimeoutSeconds: s.TimeoutSeconds, Description: truncate(get(req.Description), 500),
		CreatedAt: now, UpdatedAt: now, CreatedBy: actor(id), UpdatedBy: actor(id)}
	if err := a.encryptBackendSecrets(d, s.Password, s.APIKey); err != nil {
		return err
	}
	body, _ := json.Marshal(d)
	if err := bs.PutDoc(r.Context(), docVSBackend, d.Name, body, true); err != nil {
		var ce *core.Error
		if errors.As(err, &ce) && ce.Status == http.StatusConflict {
			return core.NewError(http.StatusConflict, core.CodeConflict, "向量库后端已存在: "+d.Name)
		}
		return err
	}
	a.audit(r, id, "vector_store_backend.create", "vector_store_backend", d.Name, map[string]any{"type": d.Type, "api_base": d.APIBase, "index": d.Index})
	writeJSON(w, http.StatusOK, a.vsBackendView(s, d))
	return nil
}

func (a *App) encryptBackendSecrets(d *vsBackendDoc, password, apiKey string) error {
	if d.Secrets == nil {
		d.Secrets = map[string]string{}
	}
	for field, v := range map[string]string{"password": password, "api_key": apiKey} {
		if v == "" {
			delete(d.Secrets, field)
			continue
		}
		enc, err := a.suite.Encrypt(v)
		if err != nil {
			return err
		}
		d.Secrets[field] = enc
	}
	return nil
}

func (a *App) vsBackendUpdate(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	name := r.PathValue("name")
	if a.fileBackend(name) != nil {
		return core.ErrBadRequest("该向量库后端定义在配置文件中, 不能通过接口修改")
	}
	d, err := a.getVSBackendDoc(r.Context(), name)
	if errors.Is(err, core.ErrStoreNotFound) {
		return core.ErrNotFound("向量库后端不存在: " + truncate(name, 64))
	}
	if err != nil {
		return err
	}
	var req vsBackendReq
	if err := decodeStrict(w, r, &req); err != nil {
		return err
	}
	if req.Name != nil && strings.TrimSpace(*req.Name) != d.Name {
		return paramErr("name", "向量库后端不能改名")
	}
	inUse := a.vsStoreCount(d.Name) > 0
	if inUse && ((req.Type != nil && strings.ToLower(strings.TrimSpace(*req.Type)) != d.Type) || (req.Index != nil && strings.TrimSpace(*req.Index) != d.Index) ||
		(req.Dimensions != nil && *req.Dimensions != d.Dimensions) || (req.Database != nil && strings.TrimSpace(*req.Database) != d.Database)) {
		return core.ErrBadRequest("该后端上已有向量库: type / index / dimensions / database 不能修改 (现有数据会无法访问)")
	}
	s, err := a.specOf(d)
	if err != nil {
		return err
	}
	moved := false
	if req.Type != nil {
		s.Type = strings.ToLower(strings.TrimSpace(*req.Type))
	}
	if req.APIBase != nil && strings.TrimSpace(*req.APIBase) != s.APIBase {
		s.APIBase, moved = strings.TrimSpace(*req.APIBase), true
	}
	if req.Username != nil && strings.TrimSpace(*req.Username) != s.Username {
		s.Username, moved = strings.TrimSpace(*req.Username), true
	}
	if req.Index != nil {
		s.Index = strings.TrimSpace(*req.Index)
	}
	if req.Database != nil {
		s.Database = strings.TrimSpace(*req.Database)
	}
	if req.Dimensions != nil {
		s.Dimensions = *req.Dimensions
	}
	if req.EmbeddingModel != nil {
		s.EmbeddingModel = strings.TrimSpace(*req.EmbeddingModel)
	}
	if req.TimeoutSeconds != nil {
		s.TimeoutSeconds = *req.TimeoutSeconds
	}
	if moved && req.Password == nil && req.APIKey == nil && len(d.Secrets) > 0 {
		return core.ErrBadRequest("修改 api_base 或 username 时必须重新提供 password / api_key (凭据不会被发往新的地址)")
	}
	if moved {
		s.Password, s.APIKey = "", ""
	}
	if req.Password != nil {
		s.Password = *req.Password
	}
	if req.APIKey != nil {
		s.APIKey = *req.APIKey
	}
	for f, v := range map[string]string{"password": s.Password, "api_key": s.APIKey} {
		if err := validSecretValue(f, v); err != nil {
			return err
		}
	}
	if err := validateBackend(s); err != nil {
		return err
	}
	if err := a.checkBackendAddress(s.Type, s.APIBase); err != nil {
		return err
	}
	d.Type, d.APIBase, d.Index, d.Database, d.Dimensions, d.EmbeddingModel, d.Username, d.TimeoutSeconds =
		s.Type, s.APIBase, s.Index, s.Database, s.Dimensions, s.EmbeddingModel, s.Username, s.TimeoutSeconds
	if req.Description != nil {
		d.Description = truncate(strings.TrimSpace(*req.Description), 500)
	}
	if err := a.encryptBackendSecrets(d, s.Password, s.APIKey); err != nil {
		return err
	}
	d.UpdatedAt, d.UpdatedBy = time.Now().UTC(), actor(id)
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	body, _ := json.Marshal(d)
	if err := bs.PutDoc(r.Context(), docVSBackend, d.Name, body, false); err != nil {
		return err
	}
	a.audit(r, id, "vector_store_backend.update", "vector_store_backend", d.Name, map[string]any{"api_base": d.APIBase, "secrets_changed": req.Password != nil || req.APIKey != nil})
	writeJSON(w, http.StatusOK, a.vsBackendView(s, d))
	return nil
}

func (a *App) vsBackendDelete(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	name := r.PathValue("name")
	if a.fileBackend(name) != nil {
		return core.ErrBadRequest("该向量库后端定义在配置文件中, 不能通过接口删除")
	}
	if n := a.vsStoreCount(name); n > 0 {
		return core.ErrBadRequest(fmt.Sprintf("该后端上还有 %d 个向量库, 请先删除它们", n))
	}
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	if err := bs.DeleteDoc(r.Context(), docVSBackend, name); err != nil {
		if errors.Is(err, core.ErrStoreNotFound) {
			return core.ErrNotFound("向量库后端不存在: " + truncate(name, 64))
		}
		return err
	}
	a.vs.mu.Lock()
	if c := a.vs.conns[name]; c != nil {
		_ = c.be.Close()
		delete(a.vs.conns, name)
	}
	a.vs.mu.Unlock()
	a.audit(r, id, "vector_store_backend.delete", "vector_store_backend", name, nil)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "name": name})
	return nil
}

func (a *App) vsBackendTest(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	name := r.PathValue("name")
	c, err := a.vsBackend(r.Context(), name)
	if err != nil {
		var ce *core.Error
		if errors.As(err, &ce) && ce.Code == core.CodeNoDeployment && strings.Contains(ce.Message, "不存在") {
			return core.ErrNotFound(ce.Message)
		}
		return err
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	t0 := time.Now()
	out := map[string]any{"name": name, "type": c.typ}
	if err := c.be.Ping(ctx); err != nil {
		out["ok"], out["stage"], out["error"] = false, "connect", truncate(err.Error(), 500)
	} else if err := c.be.Ensure(ctx); err != nil {
		out["ok"], out["stage"], out["error"] = false, "ensure_index", truncate(err.Error(), 500)
	} else {
		c.mu.Lock()
		c.ensured, c.ensureErr = true, nil
		c.mu.Unlock()
		out["ok"] = true
	}
	out["latency_ms"] = time.Since(t0).Milliseconds()
	writeJSON(w, http.StatusOK, out)
	return nil
}

// vsStoreCount counts the gateway-managed stores on a backend.
func (a *App) vsStoreCount(name string) int {
	n := 0
	for _, o := range a.ext.objects.List(kindGWStore, "") {
		if o.Provider == name {
			n++
		}
	}
	return n
}

// backendNames lists the names of every backend (for error messages and the console).
func (a *App) backendNames(ctx context.Context) []string {
	var out []string
	for _, b := range a.cfg.Load().VectorStores.Backends {
		out = append(out, b.Name)
	}
	if bs, err := a.budgets(); err == nil {
		if raws, err := bs.ListDocs(ctx, docVSBackend); err == nil {
			for _, raw := range raws {
				var d vsBackendDoc
				if json.Unmarshal(raw, &d) == nil && d.Name != "" && a.fileBackend(d.Name) == nil {
					out = append(out, d.Name)
				}
			}
		}
	}
	sort.Strings(out)
	return out
}
