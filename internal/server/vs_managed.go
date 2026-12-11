package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"stllm/internal/auth"
	"stllm/internal/convert"
	"stllm/internal/core"
	"stllm/internal/guardrail"
	"stllm/internal/provider"
	"stllm/internal/vectordb"
)

// Gateway-managed vector stores: OpenAI's Vector Stores API served by the gateway itself on a self-hosted
// vector database (OpenSearch / Elasticsearch, Milvus, pgvector; see vs_backends.go), next to the stores that
// live in an OpenAI-format provider account (vector_stores.go). The same /v1/vector_stores routes serve both;
// a store id the gateway minted ("vs_gw_…") is served here, any other id by the pass-through code.
//
// Creation: POST /v1/vector_stores with "backend": "<name>" (or custom_llm_provider naming a backend, or a
// backend type that has exactly one backend), optional "embedding_model" (a gateway embedding model; default:
// the backend's), "chunking_strategy" (auto | static {max_chunk_size_tokens, chunk_overlap_tokens}), "name",
// "description", "metadata", "file_ids". The caller must be allowed to use the embedding model.
//
// Ingestion (POST …/files, …/file_batches, file_ids at creation, /v1/rag/ingest): the text of a file the caller
// uploaded through the gateway (/v1/files; UTF-8 text only) or of an upload to /v1/rag/ingest is split into
// chunks by estimated tokens (vectordb.ChunkText: UTF-8 / CJK safe), each chunk passes the caller's input
// guardrails as document text (a block fails the file, a mask is stored masked), the chunks are embedded through
// the gateway's embedding model (router, retries, residency; every embedding call is a request-log row billed
// to the caller) and written to the backend with the tenant scope, store id, file id, chunk index and the
// file's attributes. Ingestion is synchronous: the answer carries the final status.
//
// Search (POST …/search) answers in OpenAI's vector_store.search_results.page shape whatever the backend;
// filters (eq ne gt gte lt lte in nin and or), max_num_results (1-50), ranking_options.score_threshold. The query
// passes the input guardrails, the embedding is billed to the caller, the results pass the output guardrails.
//
// Tenant isolation. The store record lives in the ownership index (stllm_objects, kind "gwvs") with the
// caller's scope as owner (team, else key; the master key's stores are the master's). Every chunk written to a
// backend carries that scope and the store id, and every backend query and delete filters on both (the values
// come from the store record, never from the request). A foreign store id is answered exactly like an unknown
// one. Backend credentials never leave the gateway (vs_backends.go).

const (
	kindGWStore = "gwvs"
	kindGWFile  = "gwvs_file"
	kindGWBatch = "gwvs_batch"

	gwStorePrefix  = "vs_gw_"
	maxAttrKeys    = 16
	maxSearchQuery = 4096
)

func init() {
	kindLabels[kindGWStore] = "vector store"
	kindLabels[kindGWFile] = "vector store file"
	kindLabels[kindGWBatch] = "vector store file batch"
}

// gwStoreMeta is the gateway-side description of a managed store (ownedObject.Meta).
type gwStoreMeta struct {
	Name          string         `json:"name,omitempty"`
	Description   string         `json:"description,omitempty"`
	Metadata      map[string]any `json:"metadata,omitempty"`
	ChunkTokens   int            `json:"chunk_tokens"`
	OverlapTokens int            `json:"overlap_tokens"`
	LastActive    int64          `json:"last_active_at,omitempty"`
}

// gwFileMeta describes one ingested file (ownedObject.Meta of a kindGWFile record, id "<store>:<file>").
type gwFileMeta struct {
	Store         string         `json:"store"`
	FileID        string         `json:"file_id"`
	Filename      string         `json:"filename,omitempty"`
	Source        string         `json:"source,omitempty"` // "file" (a /v1/files upload) | "upload" (/v1/rag/ingest)
	Bytes         int64          `json:"bytes"`
	Chunks        int            `json:"chunks"`
	Tokens        int64          `json:"tokens"`
	Status        string         `json:"status"`
	ErrCode       string         `json:"error_code,omitempty"`
	ErrMsg        string         `json:"error_message,omitempty"`
	Attributes    map[string]any `json:"attributes,omitempty"`
	ChunkTokens   int            `json:"chunk_tokens"`
	OverlapTokens int            `json:"overlap_tokens"`
	EmbedCost     float64        `json:"embedding_cost,omitempty"`
}

func storeMeta(o *ownedObject) gwStoreMeta {
	var m gwStoreMeta
	if len(o.Meta) > 0 {
		_ = json.Unmarshal(o.Meta, &m)
	}
	if m.ChunkTokens <= 0 {
		m.ChunkTokens, m.OverlapTokens = vectordb.DefaultChunkTokens, vectordb.DefaultOverlapTokens
	}
	return m
}

func fileMeta(o *ownedObject) gwFileMeta {
	var m gwFileMeta
	if len(o.Meta) > 0 {
		_ = json.Unmarshal(o.Meta, &m)
	}
	return m
}

func rawJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func chunkingView(chunk, overlap int) map[string]any {
	return map[string]any{"type": "static", "static": map[string]any{"max_chunk_size_tokens": chunk, "chunk_overlap_tokens": overlap}}
}

// gwStoreFiles lists the file records of a store.
func (a *App) gwStoreFiles(o *ownedObject) []*ownedObject {
	var out []*ownedObject
	for _, f := range a.ext.objects.List(kindGWFile, o.Owner) {
		if strings.HasPrefix(f.ID, o.ID+":") {
			out = append(out, f)
		}
	}
	return out
}

// renderGWStore builds the vector_store object of a managed store. files may be nil (they are listed).
func (a *App) renderGWStore(o *ownedObject, files []*ownedObject) json.RawMessage {
	if files == nil {
		files = a.gwStoreFiles(o)
	}
	m := storeMeta(o)
	counts := map[string]int{"in_progress": 0, "completed": 0, "failed": 0, "cancelled": 0}
	var usage int64
	for _, f := range files {
		fm := fileMeta(f)
		counts[fm.Status]++
		if fm.Status == "completed" {
			usage += fm.Bytes
		}
	}
	status := "completed"
	if counts["in_progress"] > 0 {
		status = "in_progress"
	}
	md := m.Metadata
	if md == nil {
		md = map[string]any{}
	}
	var name any
	if m.Name != "" {
		name = m.Name
	}
	obj := map[string]any{
		"id": o.ID, "object": "vector_store", "created_at": o.Created, "name": name, "usage_bytes": usage,
		"file_counts": map[string]any{"in_progress": counts["in_progress"], "completed": counts["completed"], "failed": counts["failed"],
			"cancelled": counts["cancelled"], "total": len(files)},
		"status": status, "expires_after": nil, "expires_at": nil, "last_active_at": max(m.LastActive, o.Created), "metadata": md,
		"description": m.Description,
		// stllm extensions (no credential, no address)
		"backend": o.Provider, "embedding_model": o.Model, "chunking_strategy": chunkingView(m.ChunkTokens, m.OverlapTokens),
	}
	return rawJSON(obj)
}

func renderGWFile(o *ownedObject) json.RawMessage {
	m := fileMeta(o)
	var lastErr any
	if m.ErrCode != "" {
		lastErr = map[string]any{"code": m.ErrCode, "message": m.ErrMsg}
	}
	attrs := m.Attributes
	if attrs == nil {
		attrs = map[string]any{}
	}
	return rawJSON(map[string]any{
		"id": m.FileID, "object": "vector_store.file", "created_at": o.Created, "vector_store_id": m.Store, "status": m.Status,
		"usage_bytes": m.Bytes, "last_error": lastErr, "attributes": attrs, "chunking_strategy": chunkingView(m.ChunkTokens, m.OverlapTokens),
		"filename": m.Filename, "chunks": m.Chunks,
	})
}

// gwLookup returns the managed store named by raw when it exists and the caller may access it.
func (a *App) gwLookup(id *auth.Identity, raw string) *ownedObject {
	return a.lookup(id, kindGWStore, raw)
}

// isGWStoreID reports whether an id names an existing managed store (whoever owns it): such ids are routed to
// this file's handlers, which answer "not found" for a foreign one exactly as the pass-through code does for an
// unknown id.
func (a *App) isGWStoreID(raw string) bool {
	if !strings.HasPrefix(raw, gwStorePrefix) {
		return false
	}
	id, ok := resourceID(raw)
	if !ok {
		return false
	}
	_, found := a.ext.objects.Get(kindGWStore, id)
	return found
}

// ---------- parameters ----------

// parseChunking reads chunking_strategy: nil / auto = the defaults, static = validated sizes (OpenAI's rules:
// max_chunk_size_tokens 100-4096, chunk_overlap_tokens at most half of it). LiteLLM's RAG form {chunk_size,
// chunk_overlap} is accepted too.
func parseChunking(v any, def gwStoreMeta) (int, int, *core.Error) {
	bad := func(msg string) (int, int, *core.Error) {
		e := core.ErrBadRequest(msg)
		e.Param = "chunking_strategy"
		return 0, 0, e
	}
	chunk, overlap := def.ChunkTokens, def.OverlapTokens
	if v == nil {
		return chunk, overlap, nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return bad("chunking_strategy 必须是对象")
	}
	intOf := func(x any) (int, bool) {
		switch t := x.(type) {
		case json.Number:
			n, err := t.Int64()
			return int(n), err == nil
		case float64:
			return int(t), t == float64(int(t))
		}
		return 0, false
	}
	switch typ, _ := m["type"].(string); typ {
	case "auto":
		return vectordb.DefaultChunkTokens, vectordb.DefaultOverlapTokens, nil
	case "static":
		s, _ := m["static"].(map[string]any)
		c, ok1 := intOf(s["max_chunk_size_tokens"])
		o, ok2 := intOf(s["chunk_overlap_tokens"])
		if !ok1 || !ok2 {
			return bad("chunking_strategy.static 需要整数 max_chunk_size_tokens 与 chunk_overlap_tokens")
		}
		chunk, overlap = c, o
	case "":
		c, ok1 := intOf(m["chunk_size"])
		o, ok2 := intOf(m["chunk_overlap"])
		if !ok1 {
			return bad("chunking_strategy.type 必须是 auto 或 static")
		}
		chunk, overlap = c, 0
		if ok2 {
			overlap = o
		}
	default:
		return bad("chunking_strategy.type 必须是 auto 或 static")
	}
	if chunk < vectordb.MinChunkTokens || chunk > vectordb.MaxChunkTokens {
		return bad(fmt.Sprintf("max_chunk_size_tokens 必须在 %d-%d 之间", vectordb.MinChunkTokens, vectordb.MaxChunkTokens))
	}
	if overlap < 0 || overlap > chunk/2 {
		return bad("chunk_overlap_tokens 必须非负且不超过 max_chunk_size_tokens 的一半")
	}
	return chunk, overlap, nil
}

// parseAttributes validates file attributes (OpenAI: at most 16 keys; string values up to 512 characters,
// numbers, booleans).
func parseAttributes(v any) (map[string]any, *core.Error) {
	if v == nil {
		return nil, nil
	}
	m, ok := v.(map[string]any)
	if !ok || len(m) > maxAttrKeys {
		e := core.ErrBadRequest(fmt.Sprintf("attributes 必须是至多 %d 个键的对象", maxAttrKeys))
		e.Param = "attributes"
		return nil, e
	}
	out := make(map[string]any, len(m))
	for k, val := range m {
		if !vectordb.ValidKey(k) {
			e := core.ErrBadRequest("attributes 的键只能包含字母、数字、_ 与 - (1-64 个字符): " + truncate(k, 64))
			e.Param = "attributes"
			return nil, e
		}
		switch t := val.(type) {
		case string:
			if utf8.RuneCountInString(t) > 512 {
				e := core.ErrBadRequest("attributes 的字符串值不能超过 512 个字符")
				e.Param = "attributes"
				return nil, e
			}
			out[k] = t
		case bool:
			out[k] = t
		case json.Number:
			f, err := t.Float64()
			if err != nil {
				return nil, core.ErrBadRequest("attributes 的数值无效")
			}
			out[k] = f
		case float64:
			out[k] = t
		default:
			e := core.ErrBadRequest("attributes 的值只能是字符串、数字或布尔值")
			e.Param = "attributes"
			return nil, e
		}
	}
	return out, nil
}

// resolveBackendName picks the backend a store is created on: "backend", else custom_llm_provider naming a
// backend, else a backend type with exactly one backend of that type. ok=false: the request names no backend
// (it is then not a managed-store request).
func (a *App) resolveBackendName(ctx context.Context, body map[string]any, r *http.Request) (string, bool, *core.Error) {
	name, _ := body["backend"].(string)
	name = strings.TrimSpace(name)
	if name != "" {
		return name, true, nil
	}
	p, _ := body["custom_llm_provider"].(string)
	p = strings.TrimSpace(firstNonBlank(p, firstNonBlank(r.Header.Get("Custom-Llm-Provider"), r.URL.Query().Get("custom_llm_provider"))))
	if p == "" {
		return "", false, nil
	}
	names := a.backendNames(ctx)
	for _, n := range names {
		if n == p {
			return n, true, nil
		}
	}
	if !vectordb.Known(strings.ToLower(p)) {
		return "", false, nil
	}
	var match []string
	for _, n := range names {
		if s, ok, _ := a.backendSpec(ctx, n); ok && strings.EqualFold(s.Type, p) {
			match = append(match, n)
		}
	}
	switch len(match) {
	case 1:
		return match[0], true, nil
	case 0:
		e := core.ErrBadRequest("没有类型为 " + truncate(p, 32) + " 的向量库后端 (请先由管理员在 /vector_store/backends 注册)")
		e.Param = "custom_llm_provider"
		return "", true, e
	}
	e := core.ErrBadRequest("有多个类型为 " + truncate(p, 32) + " 的向量库后端, 请用 backend 指定其一: " + strings.Join(match, ", "))
	e.Param = "backend"
	return "", true, e
}

// embeddingGroup resolves and access-checks the embedding model of a store for the caller.
func (st *state) embeddingGroup(model string) (string, bool) {
	if target, isAlias := st.id.ResolveAlias(model); isAlias {
		model = target
	}
	group, ok := st.a.router.Resolve(model)
	if !ok {
		st.fail(errUnknownModel(model))
		return "", false
	}
	if err := st.a.auth.CheckModel(st.id, model, group); err != nil {
		st.fail(core.AsError(err))
		return "", false
	}
	return group, true
}

// ---------- embedding ----------

// vsEmbed embeds texts with a store's embedding model through the router. Every upstream call is a request-log
// row billed to the caller (endpoint embeddings, route_info "vector_store=<id>;purpose=<p>").
func (st *state) vsEmbed(ctx context.Context, store *ownedObject, texts []string, purpose string) ([][]float32, error) {
	if st.rag == nil {
		st.rag = &ragState{}
	}
	vecs, hc, err := st.a.embedVia(ctx, st.cfg, store.Model, texts, func(d *core.Deployment) bool {
		return notAnthropic(d) && st.regionAdmits(d) && endpointServes(d, core.EndpointEmbeddings)
	})
	if hc != nil {
		st.rag.embedSeq++
		st.rag.embedCost += hc.cost
		seq := st.rag.embedSeq
		st.a.helperRow(hc, core.EndpointEmbeddings, fmt.Sprintf("%s-vs-emb-%d", st.log.RequestID, seq), "", "", func(l *core.SpendLog) {
			l.ClientIP, l.UserAgent = st.log.ClientIP, st.log.UserAgent
			l.KeyHash, l.KeyAlias, l.TeamID, l.UserID, l.ProjectID = st.log.KeyHash, st.log.KeyAlias, st.log.TeamID, st.log.UserID, st.log.ProjectID
			l.RouteInfo = "vector_store=" + store.ID + ";purpose=" + purpose
			l.Tags = []string{"vector_store:" + store.ID}
			if !st.id.IsMaster {
				st.a.auth.AddSpend(st.id, l.Cost)
			}
			l.SkipUserSpend = st.id.SkipUserSpend()
			l.Charges = st.id.Charges()
		})
	}
	if err != nil {
		var ce *core.Error
		if errors.As(err, &ce) {
			return nil, ce
		}
		e := core.NewError(http.StatusBadGateway, core.CodeUpstreamError, "向量模型返回的结果无法使用: "+truncate(err.Error(), 200))
		e.Cause = err
		return nil, e
	}
	return vecs, nil
}

// ---------- retrieval ----------

// vsRetrieve embeds the queries and searches one store; hits of several queries are merged (best score per
// chunk), sorted by score and cut to k.
func (st *state) vsRetrieve(ctx context.Context, store *ownedObject, queries []string, k int, filter *vectordb.Filter, minScore float64, purpose string) ([]vectordb.Hit, error) {
	conn, err := st.a.vsBackend(ctx, store.Provider)
	if err != nil {
		return nil, err
	}
	if err := conn.ensure(ctx); err != nil {
		return nil, backendError(err)
	}
	vecs, err := st.vsEmbed(ctx, store, queries, purpose)
	if err != nil {
		return nil, err
	}
	type key struct {
		file  string
		chunk int
	}
	best := map[key]vectordb.Hit{}
	for _, v := range vecs {
		if len(v) != conn.dims {
			return nil, core.NewError(http.StatusBadGateway, core.CodeUpstreamError,
				fmt.Sprintf("向量模型 %s 返回 %d 维向量, 后端 %s 需要 %d 维", store.Model, len(v), conn.name, conn.dims))
		}
		hits, err := conn.be.Search(ctx, vectordb.Query{Scope: store.Owner, StoreID: store.ID, Vector: v, TopK: k, Filter: filter, MinScore: minScore})
		if err != nil {
			return nil, backendError(err)
		}
		for _, h := range hits {
			kk := key{h.FileID, h.Chunk}
			if old, ok := best[kk]; !ok || h.Score > old.Score {
				best[kk] = h
			}
		}
	}
	out := make([]vectordb.Hit, 0, len(best))
	for _, h := range best {
		out = append(out, h)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		if out[i].FileID != out[j].FileID {
			return out[i].FileID < out[j].FileID
		}
		return out[i].Chunk < out[j].Chunk
	})
	if len(out) > k {
		out = out[:k]
	}
	return out, nil
}

func searchPage(queries []string, hits []vectordb.Hit) map[string]any {
	data := make([]any, 0, len(hits))
	for _, h := range hits {
		attrs := h.Attributes
		if attrs == nil {
			attrs = map[string]any{}
		}
		data = append(data, map[string]any{"file_id": h.FileID, "filename": h.Filename, "score": h.Score, "attributes": attrs,
			"content": []any{map[string]any{"type": "text", "text": h.Text}}})
	}
	return map[string]any{"object": "vector_store.search_results.page", "search_query": strings.Join(queries, " "), "data": data,
		"has_more": false, "next_page": nil}
}

// searchQueries reads "query": a string or a list of strings.
func searchQueries(v any) ([]string, bool) {
	switch t := v.(type) {
	case string:
		if strings.TrimSpace(t) == "" || len(t) > maxSearchQuery {
			return nil, false
		}
		return []string{t}, true
	case []any:
		if len(t) == 0 || len(t) > 10 {
			return nil, false
		}
		var out []string
		for _, e := range t {
			s, ok := e.(string)
			if !ok || strings.TrimSpace(s) == "" || len(s) > maxSearchQuery {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	}
	return nil, false
}

func intParam(v any, def, lo, hi int) (int, bool) {
	if v == nil {
		return def, true
	}
	var n int64
	switch t := v.(type) {
	case json.Number:
		x, err := t.Int64()
		if err != nil {
			return 0, false
		}
		n = x
	case float64:
		n = int64(t)
	default:
		return 0, false
	}
	if n < int64(lo) || n > int64(hi) {
		return 0, false
	}
	return int(n), true
}

func scoreThreshold(v any) (float64, bool) {
	ro, _ := v.(map[string]any)
	if ro == nil {
		return 0, v == nil
	}
	switch t := ro["score_threshold"].(type) {
	case nil:
		return 0, true
	case json.Number:
		f, err := t.Float64()
		return f, err == nil && f >= 0 && f <= 1
	case float64:
		return t, t >= 0 && t <= 1
	}
	return 0, false
}

// ---------- handlers ----------

// gwOr routes requests on a managed store id to managed, anything else to fallback.
func (a *App) gwOr(fallback http.HandlerFunc, managed func(w http.ResponseWriter, r *http.Request)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if a.isGWStoreID(r.PathValue("id")) {
			managed(w, r)
			return
		}
		fallback(w, r)
	}
}

// gwState authenticates a request on a managed store and loads it (caller-owned); ok=false after the error.
func (a *App) gwState(w http.ResponseWriter, r *http.Request, body bool) (*state, *ownedObject, bool) {
	st := a.newState(w, r, core.EndpointVectorStores, core.FormatOpenAI)
	if !st.authenticate() {
		return nil, nil, false
	}
	if body && !st.readJSON() {
		return nil, nil, false
	}
	o := a.gwLookup(st.id, r.PathValue("id"))
	if o == nil {
		st.fail(objNotFound(kindVectorStore, r.PathValue("id")))
		return nil, nil, false
	}
	st.model, st.group = o.Model, o.Group
	st.log.ModelGroup = o.Group
	st.log.Tags = appendTag(st.log.Tags, "vector_store:"+o.ID)
	st.w.Header().Set("X-Stllm-Vector-Store-Backend", o.Provider)
	return st, o, true
}

// gwCreateOr routes POST /v1/vector_stores: a body naming a backend creates a managed store.
func (a *App) gwCreateOr(fallback http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cfg := a.cfg.Load()
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(cfg.Server.MaxBodyMB)<<20))
		r.Body = io.NopCloser(bytes.NewReader(raw))
		if err != nil {
			fallback(w, r) // the regular handler reports the oversized / unreadable body
			return
		}
		var peek map[string]any
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if dec.Decode(&peek) != nil || peek == nil {
			fallback(w, r)
			return
		}
		name, managed, berr := a.resolveBackendName(r.Context(), peek, r)
		if !managed {
			fallback(w, r)
			return
		}
		a.gwCreate(w, r, peek, name, berr)
	}
}

func (a *App) gwCreate(w http.ResponseWriter, r *http.Request, body map[string]any, backend string, berr *core.Error) {
	st := a.newState(w, r, core.EndpointVectorStores, core.FormatOpenAI)
	if !st.authenticate() || !st.canOwn() {
		return
	}
	st.body = body
	if berr != nil {
		st.fail(berr)
		return
	}
	if !st.selectGuards() {
		return
	}
	rec, ok := st.gwNewStore(backend, body, false)
	if !ok {
		return
	}
	// files named at creation are ingested now
	if ids, _ := body["file_ids"].([]any); len(ids) > 0 {
		attrs, aerr := parseAttributes(body["attributes"])
		if aerr != nil {
			st.fail(aerr)
			return
		}
		m := storeMeta(rec)
		for _, v := range ids {
			fid, _ := v.(string)
			if _, ok := st.gwIngestFileID(rec, fid, attrs, m.ChunkTokens, m.OverlapTokens); !ok {
				return
			}
		}
	}
	a.audit(r, st.id, "vector_store.create", kindGWStore, rec.ID, map[string]any{"backend": rec.Provider, "embedding_model": rec.Model, "owner": rec.Owner})
	st.guardHeaders()
	writeRaw(w, http.StatusOK, "", a.renderGWStore(rec, nil))
	st.finish(core.Usage{}, 0, nil)
}

// gwNewStore validates a creation request and records the store; ok=false after the error was written.
// admin: the caller is a global administrator using /vector_store/new, who may name the store id and assign
// the store to a team (team_id).
func (st *state) gwNewStore(backend string, body map[string]any, admin bool) (*ownedObject, bool) {
	a := st.a
	ctx := st.r.Context()
	conn, err := a.vsBackend(ctx, backend)
	if err != nil {
		e := core.AsError(err)
		if strings.Contains(e.Message, "不存在") {
			e = core.ErrBadRequest("向量库后端不存在: " + truncate(backend, 64))
			e.Param = "backend"
		}
		st.fail(e)
		return nil, false
	}
	model, _ := body["embedding_model"].(string)
	if model = strings.TrimSpace(model); model == "" {
		model = conn.embedding
	}
	group, ok := st.embeddingGroup(model)
	if !ok {
		return nil, false
	}
	st.model, st.group, st.log.ModelGroup = model, group, group
	if err := a.auth.CheckBudget(ctx, st.id); err != nil {
		st.fail(budgetError(err))
		return nil, false
	}
	chunk, overlap, cerr := parseChunking(body["chunking_strategy"], gwStoreMeta{ChunkTokens: vectordb.DefaultChunkTokens, OverlapTokens: vectordb.DefaultOverlapTokens})
	if cerr != nil {
		st.fail(cerr)
		return nil, false
	}
	name, _ := body["name"].(string)
	desc, _ := body["description"].(string)
	md, _ := body["metadata"].(map[string]any)
	if len(md) > 16 {
		st.fail(paramErr("metadata", "metadata 至多 16 个键"))
		return nil, false
	}
	owner, _ := objOwner(st.id)
	if n := len(a.ext.objects.List(kindGWStore, owner)); n >= st.cfg.VectorStores.MaxStoresPerOwner {
		st.fail(core.ErrBadRequest(fmt.Sprintf("向量库数量已达上限 %d", st.cfg.VectorStores.MaxStoresPerOwner)))
		return nil, false
	}
	if !st.rateLimit() {
		return nil, false
	}
	if err := conn.ensure(ctx); err != nil {
		st.fail(backendError(err))
		return nil, false
	}
	id := newID(gwStorePrefix)
	if v, _ := body["vector_store_id"].(string); v != "" && admin {
		rid, valid := resourceID(v)
		if !valid || !strings.HasPrefix(rid, gwStorePrefix) {
			st.fail(paramErr("vector_store_id", "vector_store_id 必须以 "+gwStorePrefix+" 开头且只含字母、数字、_ - . :"))
			return nil, false
		}
		_, taken := a.ext.objects.Get(kindGWStore, rid)
		_, takenHosted := a.ext.objects.Get(kindVectorStore, rid)
		if taken || takenHosted {
			st.fail(core.NewError(http.StatusConflict, core.CodeConflict, "Vector store with ID "+rid+" already exists"))
			return nil, false
		}
		id = rid
	}
	teamID := st.id.TeamID
	if t, _ := body["team_id"].(string); t != "" && admin { // the administrator assigns the store to a team
		lctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_, terr := a.auth.LookupTeam(lctx, t)
		cancel()
		if terr != nil {
			st.fail(paramErr("team_id", "团队不存在: "+truncate(t, 64)))
			return nil, false
		}
		owner, teamID = "team:"+t, t
	}
	meta := gwStoreMeta{Name: truncate(name, 256), Description: truncate(desc, 512), Metadata: md, ChunkTokens: chunk, OverlapTokens: overlap, LastActive: time.Now().Unix()}
	rec := &ownedObject{Kind: kindGWStore, ID: id, Owner: owner, KeyHash: st.id.KeyHash, KeyAlias: st.id.KeyAlias, TeamID: teamID, UserID: st.id.UserID,
		Group: group, Model: model, Provider: conn.name, Created: time.Now().Unix(), Meta: rawJSON(meta)}
	rec.Object = a.renderGWStore(rec, []*ownedObject{})
	if err := a.ext.objects.Put(rec); err != nil {
		st.fail(core.ErrInternal("无法保存向量库记录", err))
		return nil, false
	}
	st.log.Tags = appendTag(st.log.Tags, "vector_store:"+id)
	st.w.Header().Set("X-Stllm-Vector-Store-Backend", conn.name)
	return rec, true
}

func (a *App) gwGet(w http.ResponseWriter, r *http.Request) {
	st, o, ok := a.gwState(w, r, false)
	if !ok {
		return
	}
	writeRaw(w, http.StatusOK, "", a.renderGWStore(o, nil))
	st.finish(core.Usage{}, 0, nil)
}

func (a *App) gwModify(w http.ResponseWriter, r *http.Request) {
	st, o, ok := a.gwState(w, r, true)
	if !ok {
		return
	}
	m := storeMeta(o)
	if v, has := st.body["name"]; has {
		s, _ := v.(string)
		m.Name = truncate(s, 256)
	}
	if v, has := st.body["description"]; has {
		s, _ := v.(string)
		m.Description = truncate(s, 512)
	}
	if v, has := st.body["metadata"]; has {
		md, _ := v.(map[string]any)
		if len(md) > 16 {
			st.fail(paramErr("metadata", "metadata 至多 16 个键"))
			return
		}
		m.Metadata = md
	}
	if v, has := st.body["chunking_strategy"]; has {
		c, ov, cerr := parseChunking(v, m)
		if cerr != nil {
			st.fail(cerr)
			return
		}
		m.ChunkTokens, m.OverlapTokens = c, ov // applies to files ingested from now on
	}
	a.setGWStoreMeta(o, m)
	a.audit(r, st.id, "vector_store.update", kindGWStore, o.ID, map[string]any{"owner": o.Owner})
	writeRaw(w, http.StatusOK, "", a.renderGWStore(o, nil))
	st.finish(core.Usage{}, 0, nil)
}

func (a *App) setGWStoreMeta(o *ownedObject, m gwStoreMeta) {
	o.Meta = rawJSON(m)
	if err := a.ext.objects.SetMeta(o.Kind, o.ID, o.Meta); err != nil {
		a.log.Error("更新向量库元数据失败", "id", o.ID, "err", err)
	}
	a.refresh(o, a.renderGWStore(o, nil))
}

func (a *App) gwDelete(w http.ResponseWriter, r *http.Request) {
	st, o, ok := a.gwState(w, r, false)
	if !ok || !st.rateLimit() {
		return
	}
	if err := a.gwDeleteStore(r.Context(), o); err != nil {
		st.fail(core.AsError(err))
		return
	}
	a.audit(r, st.id, "vector_store.delete", kindGWStore, o.ID, map[string]any{"owner": o.Owner, "backend": o.Provider})
	writeJSON(w, http.StatusOK, map[string]any{"id": o.ID, "object": "vector_store.deleted", "deleted": true})
	st.finish(core.Usage{}, 0, nil)
}

// gwDeleteStore removes a store's chunks from the backend, then its records. A backend failure keeps the
// records (the delete can be retried).
func (a *App) gwDeleteStore(ctx context.Context, o *ownedObject) error {
	conn, err := a.vsBackend(ctx, o.Provider)
	if err != nil {
		return err
	}
	if err := conn.be.Delete(ctx, o.Owner, o.ID, ""); err != nil {
		return backendError(err)
	}
	for _, f := range a.gwStoreFiles(o) {
		_ = a.ext.objects.Delete(kindGWFile, f.ID)
	}
	for _, b := range a.ext.objects.List(kindGWBatch, o.Owner) {
		if strings.HasPrefix(b.ID, o.ID+":") {
			_ = a.ext.objects.Delete(kindGWBatch, b.ID)
		}
	}
	return a.ext.objects.Delete(kindGWStore, o.ID)
}

func (a *App) gwSearch(w http.ResponseWriter, r *http.Request) {
	st, o, ok := a.gwState(w, r, true)
	if !ok {
		return
	}
	queries, valid := searchQueries(st.body["query"])
	if !valid {
		e := core.ErrBadRequest("query 必须是非空字符串或至多 10 个非空字符串的数组 (query is required)")
		e.Param = "query"
		st.fail(e)
		return
	}
	k, valid := intParam(st.body["max_num_results"], 10, 1, 50)
	if !valid {
		st.fail(paramErr("max_num_results", "max_num_results 必须是 1-50 之间的整数"))
		return
	}
	minScore, valid := scoreThreshold(st.body["ranking_options"])
	if !valid {
		st.fail(paramErr("ranking_options", "ranking_options.score_threshold 必须是 0-1 之间的数"))
		return
	}
	filter, ferr := vectordb.ParseFilter(st.body["filters"])
	if ferr != nil {
		st.fail(paramErr("filters", ferr.Error()))
		return
	}
	if _, ok := st.guardBody("query"); !ok { // input guardrails on the query (masked text is what is embedded)
		return
	}
	queries, _ = searchQueries(st.body["query"])
	if !st.checkSpend(o) {
		return
	}
	var est int64
	for _, q := range queries {
		est += convert.EstimateTokens(q)
	}
	st.est = est
	if !st.rateLimit() {
		return
	}
	hits, err := st.vsRetrieve(r.Context(), o, queries, k, filter, minScore, "search")
	if err != nil {
		st.fail(core.AsError(err))
		return
	}
	st.touchStore(o)
	st.log.RouteInfo = fmt.Sprintf("vector_store=%s;hits=%d", o.ID, len(hits))
	body := rawJSON(searchPage(queries, hits))
	out, blocked := st.guardRetrieved(body, func(m map[string]any, fn func(string) string) {
		data, _ := m["data"].([]any)
		for _, d := range data {
			dm, _ := d.(map[string]any)
			parts, _ := dm["content"].([]any)
			for _, p := range parts {
				if pm, _ := p.(map[string]any); pm != nil {
					if s, ok := pm["text"].(string); ok {
						pm["text"] = fn(s)
					}
				}
			}
		}
	})
	if blocked {
		st.finish(core.Usage{}, 0, nil)
		return
	}
	st.guardHeaders()
	writeRaw(w, http.StatusOK, "", st.attachGuardInfo(out))
	st.finish(core.Usage{}, 0, nil)
}

// touchStore records the store's last activity (at most once a minute).
func (st *state) touchStore(o *ownedObject) {
	m := storeMeta(o)
	if now := time.Now().Unix(); now-m.LastActive > 60 {
		m.LastActive = now
		st.a.setGWStoreMeta(o, m)
	}
}

// ---------- files ----------

func (a *App) gwFileAttach(w http.ResponseWriter, r *http.Request) {
	st, o, ok := a.gwState(w, r, true)
	if !ok || !st.selectGuards() {
		return
	}
	fid, _ := st.body["file_id"].(string)
	attrs, aerr := parseAttributes(st.body["attributes"])
	if aerr != nil {
		st.fail(aerr)
		return
	}
	m := storeMeta(o)
	chunk, overlap, cerr := parseChunking(st.body["chunking_strategy"], m)
	if cerr != nil {
		st.fail(cerr)
		return
	}
	rec, ok := st.gwIngestFileID(o, fid, attrs, chunk, overlap)
	if !ok {
		return
	}
	a.audit(r, st.id, "vector_store.file.attach", kindGWStore, o.ID, map[string]any{"file_id": fid, "status": fileMeta(rec).Status})
	st.guardHeaders()
	writeRaw(w, http.StatusOK, "", renderGWFile(rec))
	st.finish(core.Usage{}, 0, nil)
}

// gwIngestFileID ingests a file the caller uploaded through /v1/files. ok=false after the error was written
// (an unusable request); a file whose ingestion failed is returned with status "failed".
func (st *state) gwIngestFileID(store *ownedObject, fid string, attrs map[string]any, chunk, overlap int) (*ownedObject, bool) {
	a := st.a
	f := a.lookup(st.id, kindFile, fid)
	if f == nil {
		e := core.ErrBadRequest(fmt.Sprintf("file_id: No file found with id '%s'. (不存在或无权访问)", truncate(fid, 128)))
		e.Param = "file_id"
		st.fail(e)
		return nil, false
	}
	dep := a.objectDeployment(f)
	if dep == nil {
		st.fail(core.NewError(http.StatusServiceUnavailable, core.CodeNoDeployment, "保存该文件的部署已不存在"))
		return nil, false
	}
	if !st.regionAdmits(dep) {
		st.fail(core.ErrForbidden(core.CodeDataResidency, "数据驻留策略不允许读取该部署上的文件"))
		return nil, false
	}
	var head struct {
		Filename string `json:"filename"`
	}
	_ = json.Unmarshal(f.Object, &head)
	limit := int64(st.cfg.VectorStores.MaxFileMB) << 20
	resp, err := a.upstream.Do(st.r.Context(), dep, provider.Call{Endpoint: core.EndpointFiles, Method: http.MethodGet, Path: "/" + f.ID + "/content", RawBody: true})
	if err != nil {
		st.fail(core.AsError(err))
		return nil, false
	}
	raw, rerr := io.ReadAll(io.LimitReader(resp.Raw, limit+1))
	_ = resp.Raw.Close()
	if rerr != nil {
		st.fail(core.NewError(http.StatusBadGateway, core.CodeUpstreamError, "读取文件内容失败"))
		return nil, false
	}
	return st.gwIngest(store, f.ID, firstNonBlank(head.Filename, f.ID), raw, "file", attrs, chunk, overlap)
}

// textOf validates and normalizes file content for ingestion: UTF-8 text (a BOM is removed), no NUL bytes.
func textOf(raw []byte, limit int64) (string, string, string) {
	if int64(len(raw)) > limit {
		return "", "file_too_large", fmt.Sprintf("文件超过 %d MB 上限", limit>>20)
	}
	raw = bytes.TrimPrefix(raw, []byte("\xef\xbb\xbf"))
	if !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 {
		return "", "unsupported_file", "只支持 UTF-8 文本文件 (txt / md / csv / json / html 等); PDF、Office 等二进制格式需先转换为文本"
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return "", "invalid_file", "文件没有文本内容"
	}
	return string(raw), "", ""
}

// gwIngest chunks, guards, embeds and writes one file into a store and records the outcome. ok=false only
// when the request cannot continue at all (the error was written).
func (st *state) gwIngest(store *ownedObject, fileID, filename string, raw []byte, source string, attrs map[string]any, chunk, overlap int) (*ownedObject, bool) {
	a := st.a
	ctx := st.r.Context()
	recID := store.ID + ":" + fileID
	if _, ok := resourceID(recID); !ok {
		st.fail(paramErr("file_id", "file_id 无效"))
		return nil, false
	}
	if _, exists := a.ext.objects.Get(kindGWFile, recID); !exists && len(a.gwStoreFiles(store)) >= st.cfg.VectorStores.MaxFilesPerStore {
		st.fail(core.ErrBadRequest(fmt.Sprintf("向量库的文件数已达上限 %d", st.cfg.VectorStores.MaxFilesPerStore)))
		return nil, false
	}
	if !st.checkSpend(store) {
		return nil, false
	}
	if st.ticket == nil && !st.rateLimit() { // the caller's request limits (once per request)
		return nil, false
	}
	meta := gwFileMeta{Store: store.ID, FileID: fileID, Filename: truncate(filename, 256), Source: source, Bytes: int64(len(raw)),
		Status: "in_progress", Attributes: attrs, ChunkTokens: chunk, OverlapTokens: overlap}
	rec := &ownedObject{Kind: kindGWFile, ID: recID, Owner: store.Owner, KeyHash: st.id.KeyHash, KeyAlias: st.id.KeyAlias, TeamID: store.TeamID,
		UserID: st.id.UserID, Group: store.Group, Model: store.Model, Provider: store.Provider, Created: time.Now().Unix(), Meta: rawJSON(meta)}
	rec.Object = renderGWFile(rec)
	_ = a.ext.objects.Delete(kindGWFile, recID) // re-ingest: start from a fresh record (Meta is only written on insert)
	if err := a.ext.objects.Put(rec); err != nil {
		st.fail(core.ErrInternal("无法保存文件记录", err))
		return nil, false
	}
	finish := func(code, msg string) (*ownedObject, bool) {
		if code != "" {
			meta.Status, meta.ErrCode, meta.ErrMsg = "failed", code, truncate(msg, 500)
		} else {
			meta.Status = "completed"
		}
		rec.Meta = rawJSON(meta)
		if err := a.ext.objects.SetMeta(kindGWFile, recID, rec.Meta); err != nil {
			a.log.Error("更新向量库文件记录失败", "id", recID, "err", err)
		}
		a.refresh(rec, renderGWFile(rec))
		st.log.Tags = appendTag(st.log.Tags, "file:"+fileID)
		return rec, true
	}
	text, code, msg := textOf(raw, int64(st.cfg.VectorStores.MaxFileMB)<<20)
	if code != "" {
		return finish(code, msg)
	}
	chunks := vectordb.ChunkText(text, chunk, overlap)
	if len(chunks) > st.cfg.VectorStores.MaxChunksPerFile {
		return finish("file_too_large", fmt.Sprintf("文件切分为 %d 块, 超过上限 %d", len(chunks), st.cfg.VectorStores.MaxChunksPerFile))
	}
	meta.Chunks = len(chunks)
	texts := make([]string, len(chunks))
	for i, c := range chunks {
		meta.Tokens += c.Tokens
		texts[i] = c.Text
	}
	// The chunks are about to be sent to the embedding model: the caller's input guardrails apply to them as
	// document text (a block fails the file; a mask is what gets embedded and stored).
	if st.guards != nil && st.guards.HasInput() {
		dctx := guardrail.WithOrigin(ctx, guardrail.OriginDocument)
		for i, t := range texts {
			out, v := st.guards.CheckInputRec(dctx, t, st.gr.rec)
			st.noteVerdict(v)
			if v.Blocked {
				st.a.metrics.GuardrailEvent(v.Guardrail, "block")
				return finish("content_policy", guardBlockMessage(v, fmt.Sprintf("第 %d 块内容触发了内容安全策略", i+1)))
			}
			texts[i] = out
		}
	}
	st.est += meta.Tokens
	conn, err := a.vsBackend(ctx, store.Provider)
	if err != nil {
		return finish("server_error", core.AsError(err).Message)
	}
	if err := conn.ensure(ctx); err != nil {
		return finish("server_error", backendError(err).Message)
	}
	batch := st.cfg.VectorStores.EmbeddingBatch
	docs := make([]vectordb.Doc, 0, len(texts))
	costBefore := 0.0
	if st.rag != nil {
		costBefore = st.rag.embedCost
	}
	for i := 0; i < len(texts); i += batch {
		end := min(i+batch, len(texts))
		vecs, err := st.vsEmbed(ctx, store, texts[i:end], "ingest")
		if err != nil {
			return finish("server_error", core.AsError(err).Message)
		}
		for j, v := range vecs {
			if len(v) != conn.dims {
				return finish("server_error", fmt.Sprintf("向量模型 %s 返回 %d 维向量, 后端 %s 需要 %d 维", store.Model, len(v), conn.name, conn.dims))
			}
			docs = append(docs, vectordb.Doc{Scope: store.Owner, StoreID: store.ID, FileID: fileID, Filename: meta.Filename, Chunk: i + j,
				Text: texts[i+j], Attributes: attrs, Vector: v})
		}
	}
	if st.rag != nil {
		meta.EmbedCost = st.rag.embedCost - costBefore
	}
	if err := conn.be.Delete(ctx, store.Owner, store.ID, fileID); err != nil { // the previous version of the file
		return finish("server_error", backendError(err).Message)
	}
	for i := 0; i < len(docs); i += 256 {
		if err := conn.be.Upsert(ctx, docs[i:min(i+256, len(docs))]); err != nil {
			return finish("server_error", backendError(err).Message)
		}
	}
	st.touchStore(store)
	return finish("", "")
}

// gwFileGet / gwFileList / gwFileDelete serve the files sub-resource.
func (a *App) gwFileGet(w http.ResponseWriter, r *http.Request) {
	st, o, ok := a.gwState(w, r, false)
	if !ok {
		return
	}
	f := a.gwFileRec(o, r.PathValue("file_id"))
	if f == nil {
		st.fail(objNotFound(kindGWFile, r.PathValue("file_id")))
		return
	}
	writeRaw(w, http.StatusOK, "", renderGWFile(f))
	st.finish(core.Usage{}, 0, nil)
}

func (a *App) gwFileRec(store *ownedObject, raw string) *ownedObject {
	fid, ok := resourceID(raw)
	if !ok {
		return nil
	}
	f, found := a.ext.objects.Get(kindGWFile, store.ID+":"+fid)
	if !found || f.Owner != store.Owner {
		return nil
	}
	return f
}

func (a *App) gwFileList(w http.ResponseWriter, r *http.Request) {
	st, o, ok := a.gwState(w, r, false)
	if !ok {
		return
	}
	files := a.gwStoreFiles(o)
	if want := r.URL.Query().Get("filter"); want != "" {
		kept := files[:0]
		for _, f := range files {
			if fileMeta(f).Status == want {
				kept = append(kept, f)
			}
		}
		files = kept
	}
	for _, f := range files {
		f.Object = renderGWFile(f)
		f.ID = fileMeta(f).FileID // paging cursors are file ids
	}
	st.serveObjects(files, nil, 20, 100)
}

func (a *App) gwFileDelete(w http.ResponseWriter, r *http.Request) {
	st, o, ok := a.gwState(w, r, false)
	if !ok || !st.rateLimit() {
		return
	}
	f := a.gwFileRec(o, r.PathValue("file_id"))
	if f == nil {
		st.fail(objNotFound(kindGWFile, r.PathValue("file_id")))
		return
	}
	fm := fileMeta(f)
	conn, err := a.vsBackend(r.Context(), o.Provider)
	if err != nil {
		st.fail(core.AsError(err))
		return
	}
	if err := conn.be.Delete(r.Context(), o.Owner, o.ID, fm.FileID); err != nil {
		st.fail(backendError(err))
		return
	}
	_ = a.ext.objects.Delete(kindGWFile, f.ID)
	a.audit(r, st.id, "vector_store.file.detach", kindGWStore, o.ID, map[string]any{"file_id": fm.FileID})
	writeJSON(w, http.StatusOK, map[string]any{"id": fm.FileID, "object": "vector_store.file.deleted", "deleted": true})
	st.finish(core.Usage{}, 0, nil)
}

// gwUnsupported answers the sub-resources a managed store does not offer.
func (a *App) gwUnsupported(what string) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		st, _, ok := a.gwState(w, r, false)
		if !ok {
			return
		}
		st.fail(core.ErrBadRequest(what + " 不适用于网关托管的向量库 (not supported for gateway-managed vector stores)"))
	}
}

// ---------- file batches ----------

func (a *App) gwBatchCreate(w http.ResponseWriter, r *http.Request) {
	st, o, ok := a.gwState(w, r, true)
	if !ok || !st.selectGuards() {
		return
	}
	ids, _ := st.body["file_ids"].([]any)
	if files, _ := st.body["files"].([]any); len(files) > 0 { // [{file_id, attributes, chunking_strategy}]
		ids = nil
		for _, f := range files {
			if fm, _ := f.(map[string]any); fm != nil {
				ids = append(ids, fm["file_id"])
			}
		}
	}
	if len(ids) == 0 || len(ids) > 500 {
		st.fail(paramErr("file_ids", "file_ids 必须包含 1-500 个文件"))
		return
	}
	attrs, aerr := parseAttributes(st.body["attributes"])
	if aerr != nil {
		st.fail(aerr)
		return
	}
	m := storeMeta(o)
	chunk, overlap, cerr := parseChunking(st.body["chunking_strategy"], m)
	if cerr != nil {
		st.fail(cerr)
		return
	}
	counts := map[string]int{"in_progress": 0, "completed": 0, "failed": 0, "cancelled": 0}
	var fids []string
	for _, v := range ids {
		fid, _ := v.(string)
		rec, ok := st.gwIngestFileID(o, fid, attrs, chunk, overlap)
		if !ok {
			return
		}
		counts[fileMeta(rec).Status]++
		fids = append(fids, fileMeta(rec).FileID)
	}
	bid := newID("vsfb_gw_")
	obj := map[string]any{"id": bid, "object": "vector_store.files_batch", "created_at": time.Now().Unix(), "vector_store_id": o.ID,
		"status": "completed", "file_counts": map[string]any{"in_progress": 0, "completed": counts["completed"], "failed": counts["failed"],
			"cancelled": 0, "total": len(fids)}}
	rec := &ownedObject{Kind: kindGWBatch, ID: o.ID + ":" + bid, Owner: o.Owner, KeyHash: st.id.KeyHash, Provider: o.Provider, Created: time.Now().Unix(),
		Object: rawJSON(obj), Meta: rawJSON(map[string]any{"file_ids": fids})}
	if err := a.ext.objects.Put(rec); err != nil {
		a.log.Error("保存向量库文件批次失败", "id", bid, "err", err)
	}
	a.audit(r, st.id, "vector_store.file_batch.create", kindGWStore, o.ID, map[string]any{"batch_id": bid, "files": len(fids)})
	st.guardHeaders()
	writeRaw(w, http.StatusOK, "", rec.Object)
	st.finish(core.Usage{}, 0, nil)
}

func (a *App) gwBatchRec(store *ownedObject, raw string) *ownedObject {
	bid, ok := resourceID(raw)
	if !ok {
		return nil
	}
	b, found := a.ext.objects.Get(kindGWBatch, store.ID+":"+bid)
	if !found || b.Owner != store.Owner {
		return nil
	}
	return b
}

func (a *App) gwBatchGet(w http.ResponseWriter, r *http.Request) {
	st, o, ok := a.gwState(w, r, r.Method == http.MethodPost && r.ContentLength > 0)
	if !ok {
		return
	}
	b := a.gwBatchRec(o, r.PathValue("batch_id"))
	if b == nil {
		st.fail(objNotFound(kindGWBatch, r.PathValue("batch_id")))
		return
	}
	writeRaw(w, http.StatusOK, "", b.Object) // ingestion is synchronous: a batch is complete (cancel is a no-op)
	st.finish(core.Usage{}, 0, nil)
}

func (a *App) gwBatchFiles(w http.ResponseWriter, r *http.Request) {
	st, o, ok := a.gwState(w, r, false)
	if !ok {
		return
	}
	b := a.gwBatchRec(o, r.PathValue("batch_id"))
	if b == nil {
		st.fail(objNotFound(kindGWBatch, r.PathValue("batch_id")))
		return
	}
	var bm struct {
		FileIDs []string `json:"file_ids"`
	}
	_ = json.Unmarshal(b.Meta, &bm)
	var files []*ownedObject
	for _, fid := range bm.FileIDs {
		if f := a.gwFileRec(o, fid); f != nil {
			f.Object = renderGWFile(f)
			f.ID = fid
			files = append(files, f)
		}
	}
	st.serveObjects(files, nil, 20, 100)
}

// ---------- list (both kinds) ----------

// vectorStoreList serves GET /v1/vector_stores from the ownership index: the caller's provider-hosted stores
// (refreshed from upstream) and its gateway-managed ones, in one page.
func (a *App) vectorStoreList(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, vsAPI.endpoint, core.FormatOpenAI)
	if !st.authenticate() || !st.rateLimit() {
		return
	}
	owner, ok := objOwner(st.id)
	if !ok {
		st.fail(core.ErrForbidden(core.CodePermissionDenied, "当前身份无法拥有对象"))
		return
	}
	if st.id.IsMaster {
		owner = ""
	}
	objs := a.ext.objects.List(kindVectorStore, owner)
	gw := a.ext.objects.List(kindGWStore, owner)
	if len(gw) > 0 {
		byStore := map[string][]*ownedObject{}
		for _, f := range a.ext.objects.List(kindGWFile, owner) {
			if i := strings.IndexByte(f.ID, ':'); i > 0 {
				byStore[f.ID[:i]] = append(byStore[f.ID[:i]], f)
			}
		}
		for _, o := range gw {
			files := byStore[o.ID]
			if files == nil {
				files = []*ownedObject{}
			}
			o.Object = a.renderGWStore(o, files)
		}
		objs = append(objs, gw...)
		sort.SliceStable(objs, func(i, j int) bool { return objs[i].Created < objs[j].Created })
	}
	st.serveObjects(objs, func(page []*ownedObject) {
		var hosted []*ownedObject
		for _, o := range page {
			if o.Kind == kindVectorStore {
				hosted = append(hosted, o)
			}
		}
		a.refreshObjects(r, vsAPI, st, hosted)
	}, 20, 100)
}

// ---------- registration ----------

// managedRoute wraps the pass-through handler of a /vector_stores/{id}... route with its managed counterpart.
func (a *App) managedRoute(path, method string, fallback http.HandlerFunc) http.HandlerFunc {
	var managed func(w http.ResponseWriter, r *http.Request)
	switch method + " " + path {
	case "GET /vector_stores/{id}":
		managed = a.gwGet
	case "POST /vector_stores/{id}":
		managed = a.gwModify
	case "DELETE /vector_stores/{id}":
		managed = a.gwDelete
	case "POST /vector_stores/{id}/search":
		managed = a.gwSearch
	case "POST /vector_stores/{id}/files":
		managed = a.gwFileAttach
	case "GET /vector_stores/{id}/files":
		managed = a.gwFileList
	case "GET /vector_stores/{id}/files/{file_id}":
		managed = a.gwFileGet
	case "DELETE /vector_stores/{id}/files/{file_id}":
		managed = a.gwFileDelete
	case "POST /vector_stores/{id}/file_batches":
		managed = a.gwBatchCreate
	case "GET /vector_stores/{id}/file_batches/{batch_id}", "POST /vector_stores/{id}/file_batches/{batch_id}/cancel":
		managed = a.gwBatchGet
	case "GET /vector_stores/{id}/file_batches/{batch_id}/files":
		managed = a.gwBatchFiles
	case "POST /vector_stores/{id}/files/{file_id}":
		managed = a.gwUnsupported("修改文件属性 (请删除后重新添加文件)")
	case "GET /vector_stores/{id}/files/{file_id}/content":
		managed = a.gwUnsupported("读取文件切片内容")
	}
	if managed == nil {
		return fallback
	}
	return a.gwOr(fallback, managed)
}
