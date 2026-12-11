package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"stllm/internal/core"
)

// LiteLLM's vector store management and RAG routes, on gateway-managed stores (vs_managed.go):
//
//	POST /vector_store/new        global admin: create a managed store {vector_store_id?, custom_llm_provider (backend
//	                              name or type), vector_store_name, vector_store_description, vector_store_metadata,
//	                              team_id?, litellm_params: {backend?, embedding_model? | litellm_embedding_model?,
//	                              chunking_strategy?}}
//	GET  /vector_store/list       the caller's stores (managed and provider-hosted), LiteLLM's paging (page, page_size)
//	POST /vector_store/info       {vector_store_id}
//	POST /vector_store/update     global admin: {vector_store_id, vector_store_name, vector_store_description, vector_store_metadata}
//	POST /vector_store/delete     global admin: {vector_store_id} (deletes the store and its chunks)
//	POST /v1/rag/ingest           multipart (file + "request" JSON part) or JSON ({file: {filename, content (base64),
//	                              content_type}} | {file_id}, ingest_options: {name, chunking_strategy, embedding: {model},
//	                              vector_store: {custom_llm_provider | backend, vector_store_id?}})
//	POST /v1/rag/query            {model, messages, retrieval_config: {vector_store_id, top_k, filters}} → a chat completion
//	                              answered with the retrieved context (vs_rag.go)
//
// Differences from LiteLLM: a store is visible to its owner only (LiteLLM shows a store without team_id to
// everyone); the management routes act on managed stores (registering a provider-hosted store id is not
// supported: provider-hosted stores are created through /v1/vector_stores and isolated by the ownership index);
// file_url ingestion is refused (the gateway does not fetch arbitrary URLs); rerank in /v1/rag/query is refused.

func (a *App) registerVectorStoreRegistry(mux *routeMux) {
	mux.HandleFunc("POST /vector_store/new", a.vsRegNew)
	mux.HandleFunc("GET /vector_store/list", a.vsRegList)
	mux.HandleFunc("GET /v1/vector_store/list", a.vsRegList)
	mux.HandleFunc("POST /vector_store/info", a.vsRegInfo)
	mux.HandleFunc("POST /vector_store/update", a.vsRegUpdate)
	mux.HandleFunc("POST /vector_store/delete", a.vsRegDelete)
	for _, p := range []string{"/v1/rag/ingest", "/rag/ingest"} {
		mux.HandleFunc("POST "+p, a.ragIngest)
	}
	for _, p := range []string{"/v1/rag/query", "/rag/query"} {
		mux.HandleFunc("POST "+p, a.ragQuery)
	}
	a.registerVSBackendRoutes(mux)
}

// adminState is a data-plane state for a management route that needs the request pipeline (model access,
// billing) and a global administrator.
func (a *App) adminState(w http.ResponseWriter, r *http.Request, write bool) (*state, bool) {
	id, ok := a.adminAuth(w, r, write)
	if !ok {
		return nil, false
	}
	st := a.newState(w, r, core.EndpointVectorStores, core.FormatOpenAI)
	st.id = id
	st.log.KeyHash, st.log.KeyAlias, st.log.TeamID, st.log.UserID, st.log.ProjectID = id.KeyHash, id.KeyAlias, id.TeamID, id.UserID, id.ProjectID
	return st, true
}

// registryView is LiteLLM's LiteLLM_ManagedVectorStore shape of a store (no credential: litellm_params holds
// only the backend name, embedding model and chunking).
func (a *App) registryView(o *ownedObject) map[string]any {
	var team, user any
	if strings.HasPrefix(o.Owner, "team:") {
		team = strings.TrimPrefix(o.Owner, "team:")
	}
	if o.UserID != "" {
		user = o.UserID
	}
	created := time.Unix(o.Created, 0).UTC()
	v := map[string]any{"vector_store_id": o.ID, "created_at": created, "updated_at": created, "team_id": team, "user_id": user,
		"litellm_credential_name": nil, "is_config": false}
	if o.Kind == kindGWStore {
		m := storeMeta(o)
		md := m.Metadata
		if md == nil {
			md = map[string]any{}
		}
		v["custom_llm_provider"] = o.Provider
		v["vector_store_name"], v["vector_store_description"], v["vector_store_metadata"] = m.Name, m.Description, md
		v["litellm_params"] = map[string]any{"backend": o.Provider, "embedding_model": o.Model, "chunking_strategy": chunkingView(m.ChunkTokens, m.OverlapTokens)}
		if m.LastActive > 0 {
			v["updated_at"] = time.Unix(m.LastActive, 0).UTC()
		}
		return v
	}
	var obj struct {
		Name     string         `json:"name"`
		Metadata map[string]any `json:"metadata"`
	}
	_ = json.Unmarshal(o.Object, &obj)
	v["custom_llm_provider"] = firstNonBlank(o.Provider, "openai")
	v["vector_store_name"], v["vector_store_description"], v["vector_store_metadata"] = obj.Name, nil, obj.Metadata
	v["litellm_params"] = map[string]any{"model": o.Model}
	return v
}

func readJSONBody(w http.ResponseWriter, r *http.Request) (map[string]any, *core.Error) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		return nil, core.ErrBadRequest("读取请求体失败")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if dec.Decode(&m) != nil || m == nil {
		return nil, core.ErrBadRequest("请求体不是合法的 JSON 对象")
	}
	return m, nil
}

func (a *App) vsRegNew(w http.ResponseWriter, r *http.Request) {
	st, ok := a.adminState(w, r, true)
	if !ok {
		return
	}
	body, berr := readJSONBody(w, r)
	if berr != nil {
		st.fail(berr)
		return
	}
	id, _ := body["vector_store_id"].(string)
	prov, _ := body["custom_llm_provider"].(string)
	lp, _ := body["litellm_params"].(map[string]any)
	if prov == "" && lp != nil {
		prov, _ = lp["custom_llm_provider"].(string)
	}
	if prov == "" {
		st.fail(core.ErrBadRequest("custom_llm_provider is required (向量库后端名或类型)"))
		return
	}
	req := map[string]any{"custom_llm_provider": prov, "team_id": body["team_id"]}
	if id != "" {
		req["vector_store_id"] = id
	}
	if lp != nil {
		if b, _ := lp["backend"].(string); b != "" {
			req["backend"] = b
		}
		req["embedding_model"] = firstNonBlank(strOf(lp["embedding_model"]), strOf(lp["litellm_embedding_model"]))
		req["chunking_strategy"] = lp["chunking_strategy"]
	}
	req["name"], req["description"] = body["vector_store_name"], body["vector_store_description"]
	switch md := body["vector_store_metadata"].(type) {
	case map[string]any:
		req["metadata"] = md
	case string:
		var m map[string]any
		if json.Unmarshal([]byte(md), &m) == nil {
			req["metadata"] = m
		}
	}
	st.body = req
	backend, managed, rerr := a.resolveBackendName(r.Context(), req, r)
	if rerr != nil {
		st.fail(rerr)
		return
	}
	if !managed {
		st.fail(core.ErrBadRequest("custom_llm_provider 必须是已注册的向量库后端名或类型 (" + strings.Join(a.backendNames(r.Context()), ", ") +
			"); 厂商托管的向量库请通过 /v1/vector_stores 创建"))
		return
	}
	if !st.canOwn() {
		return
	}
	rec, ok := st.gwNewStore(backend, req, true)
	if !ok {
		return
	}
	a.audit(r, st.id, "vector_store.create", kindGWStore, rec.ID, map[string]any{"backend": rec.Provider, "owner": rec.Owner, "via": "/vector_store/new"})
	writeJSON(w, http.StatusOK, map[string]any{"status": "success", "message": "Vector store " + rec.ID + " created successfully", "vector_store": a.registryView(rec)})
	st.finish(core.Usage{}, 0, nil)
}

func strOf(v any) string { s, _ := v.(string); return s }

func (a *App) vsRegList(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointVectorStores, core.FormatOpenAI)
	if !st.authenticate() {
		return
	}
	q := r.URL.Query()
	page, size := 1, 100
	if v := q.Get("page"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			st.fail(paramErr("page", "page 必须是非负整数"))
			return
		}
		page = n
	}
	if v := q.Get("page_size"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			st.fail(paramErr("page_size", fmt.Sprintf("page_size must be >= 1, got page_size=%s", truncate(v, 16))))
			return
		}
		size = min(n, 1000)
	}
	owner, ok := objOwner(st.id)
	if !ok {
		st.fail(core.ErrForbidden(core.CodePermissionDenied, "当前身份无法拥有对象"))
		return
	}
	if st.id.IsMaster {
		owner = ""
	}
	objs := append(a.ext.objects.List(kindGWStore, owner), a.ext.objects.List(kindVectorStore, owner)...)
	sort.SliceStable(objs, func(i, j int) bool { return objs[i].Created > objs[j].Created })
	total := len(objs)
	start := (max(page, 1) - 1) * size
	end := min(start+size, total)
	data := []any{}
	for i := start; i < end; i++ {
		data = append(data, a.registryView(objs[i]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"object": "list", "data": data, "total_count": total, "current_page": page,
		"total_pages": int(math.Ceil(float64(total) / float64(size)))})
	st.finish(core.Usage{}, 0, nil)
}

// regLookup finds a store of either kind the caller may access, by the body's vector_store_id.
func (a *App) regLookup(st *state) (*ownedObject, bool) {
	body, berr := readJSONBody(st.w, st.r)
	if berr != nil {
		st.fail(berr)
		return nil, false
	}
	st.body = body
	id, _ := body["vector_store_id"].(string)
	if id == "" {
		st.fail(paramErr("vector_store_id", "vector_store_id is required"))
		return nil, false
	}
	o := a.gwLookup(st.id, id)
	if o == nil {
		o = a.lookup(st.id, kindVectorStore, id)
	}
	if o == nil {
		st.fail(core.ErrNotFound("Vector store with ID " + truncate(id, 128) + " not found"))
		return nil, false
	}
	return o, true
}

func (a *App) vsRegInfo(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointVectorStores, core.FormatOpenAI)
	if !st.authenticate() {
		return
	}
	o, ok := a.regLookup(st)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"vector_store": a.registryView(o)})
	st.finish(core.Usage{}, 0, nil)
}

func (a *App) vsRegUpdate(w http.ResponseWriter, r *http.Request) {
	st, ok := a.adminState(w, r, true)
	if !ok {
		return
	}
	o, ok := a.regLookup(st)
	if !ok {
		return
	}
	if o.Kind != kindGWStore {
		st.fail(core.ErrBadRequest("厂商托管的向量库请通过 POST /v1/vector_stores/{id} 修改"))
		return
	}
	m := storeMeta(o)
	if v, has := st.body["vector_store_name"]; has {
		m.Name = truncate(strOf(v), 256)
	}
	if v, has := st.body["vector_store_description"]; has {
		m.Description = truncate(strOf(v), 512)
	}
	if v, has := st.body["vector_store_metadata"]; has {
		switch md := v.(type) {
		case map[string]any:
			m.Metadata = md
		case string:
			var mm map[string]any
			if json.Unmarshal([]byte(md), &mm) == nil {
				m.Metadata = mm
			}
		case nil:
			m.Metadata = nil
		}
	}
	a.setGWStoreMeta(o, m)
	a.audit(r, st.id, "vector_store.update", kindGWStore, o.ID, map[string]any{"via": "/vector_store/update"})
	writeJSON(w, http.StatusOK, map[string]any{"status": "success", "message": "Vector store " + o.ID + " updated successfully", "vector_store": a.registryView(o)})
	st.finish(core.Usage{}, 0, nil)
}

func (a *App) vsRegDelete(w http.ResponseWriter, r *http.Request) {
	st, ok := a.adminState(w, r, true)
	if !ok {
		return
	}
	o, ok := a.regLookup(st)
	if !ok {
		return
	}
	if o.Kind != kindGWStore {
		st.fail(core.ErrBadRequest("厂商托管的向量库请通过 DELETE /v1/vector_stores/{id} 删除"))
		return
	}
	if err := a.gwDeleteStore(r.Context(), o); err != nil {
		st.fail(core.AsError(err))
		return
	}
	a.audit(r, st.id, "vector_store.delete", kindGWStore, o.ID, map[string]any{"via": "/vector_store/delete", "owner": o.Owner})
	writeJSON(w, http.StatusOK, map[string]any{"status": "success", "message": "Vector store " + o.ID + " deleted successfully"})
	st.finish(core.Usage{}, 0, nil)
}

// ---------- /v1/rag/ingest ----------

func (a *App) ragIngest(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointVectorStores, core.FormatOpenAI)
	if !st.authenticate() || !st.canOwn() {
		return
	}
	var req map[string]any
	var upload []byte
	var filename string
	ct := r.Header.Get("Content-Type")
	if strings.HasPrefix(strings.ToLower(ct), "multipart/") {
		if !st.readUploadForm() {
			return
		}
		form := r.MultipartForm
		if v := form.Value["request"]; len(v) > 0 {
			dec := json.NewDecoder(strings.NewReader(v[0]))
			dec.UseNumber()
			if dec.Decode(&req) != nil {
				st.fail(paramErr("request", "request 部分不是合法的 JSON 对象"))
				return
			}
		}
		if v := form.Value["ingest_options"]; len(v) > 0 && req == nil { // the form LiteLLM documents
			var io map[string]any
			dec := json.NewDecoder(strings.NewReader(v[0]))
			dec.UseNumber()
			if dec.Decode(&io) != nil {
				st.fail(paramErr("ingest_options", "ingest_options 不是合法的 JSON 对象"))
				return
			}
			req = map[string]any{"ingest_options": io}
		}
		if fhs := form.File["file"]; len(fhs) > 0 {
			f, err := fhs[0].Open()
			if err != nil {
				st.fail(core.ErrBadRequest("无法读取上传的文件"))
				return
			}
			upload, err = io.ReadAll(io.LimitReader(f, int64(st.cfg.VectorStores.MaxFileMB)<<20+1))
			_ = f.Close()
			if err != nil {
				st.fail(core.ErrBadRequest("无法读取上传的文件"))
				return
			}
			filename = fhs[0].Filename
		}
	} else {
		if !st.readJSON() {
			return
		}
		req = st.body
		if fm, _ := req["file"].(map[string]any); fm != nil {
			content, _ := fm["content"].(string)
			raw, err := base64.StdEncoding.DecodeString(content)
			if err != nil {
				st.fail(paramErr("file", "file.content 必须是 base64 编码的文件内容"))
				return
			}
			upload, filename = raw, strOf(fm["filename"])
		}
	}
	if req == nil {
		req = map[string]any{}
	}
	st.body = req
	if !st.selectGuards() {
		return
	}
	if _, has := req["file_url"]; has {
		st.fail(paramErr("file_url", "不支持 file_url: 网关不代为下载任意地址 (请先上传到 /v1/files 再用 file_id, 或直接上传文件)"))
		return
	}
	fileID, _ := req["file_id"].(string)
	if upload == nil && fileID == "" {
		st.fail(core.ErrBadRequest("Must provide file, file_url, or file_id"))
		return
	}
	opts, _ := req["ingest_options"].(map[string]any)
	vsOpts, _ := opts["vector_store"].(map[string]any)
	if vsOpts == nil {
		st.fail(core.ErrBadRequest("ingest_options must contain 'vector_store' configuration"))
		return
	}
	for k := range vsOpts {
		switch k {
		case "custom_llm_provider", "vector_store_id", "backend":
		default:
			st.fail(paramErr("ingest_options.vector_store", "'"+truncate(k, 64)+"' cannot be set in ingest_options.vector_store (连接与凭据由管理员在向量库后端中配置)"))
			return
		}
	}
	ingestID := newID("ingest_")
	var store *ownedObject
	if vid, _ := vsOpts["vector_store_id"].(string); vid != "" {
		if store = a.gwLookup(st.id, vid); store == nil {
			st.fail(ragNotFound("ingest_options.vector_store.vector_store_id", vid))
			return
		}
	} else {
		backend, managed, rerr := a.resolveBackendName(r.Context(), vsOpts, r)
		if rerr != nil {
			st.fail(rerr)
			return
		}
		if !managed {
			st.fail(paramErr("ingest_options.vector_store.custom_llm_provider", "Provider '"+truncate(strOf(vsOpts["custom_llm_provider"]), 32)+
				"' is not supported for RAG ingestion. Supported: 网关的向量库后端 ("+strings.Join(a.backendNames(r.Context()), ", ")+")"))
			return
		}
		create := map[string]any{"name": firstNonBlank(strOf(opts["name"]), "RAG Vector Store"), "chunking_strategy": opts["chunking_strategy"]}
		if emb, _ := opts["embedding"].(map[string]any); emb != nil {
			create["embedding_model"] = strOf(emb["model"])
		}
		rec, ok := st.gwNewStore(backend, create, false)
		if !ok {
			return
		}
		store = rec
	}
	st.model, st.group, st.log.ModelGroup = store.Model, store.Group, store.Group
	m := storeMeta(store)
	chunk, overlap, cerr := parseChunking(opts["chunking_strategy"], m)
	if cerr != nil {
		st.fail(cerr)
		return
	}
	var rec *ownedObject
	var ok bool
	if upload != nil {
		fid := newID("file-gw-")
		rec, ok = st.gwIngest(store, fid, firstNonBlank(filename, fid+".txt"), upload, "upload", nil, chunk, overlap)
	} else {
		rec, ok = st.gwIngestFileID(store, fileID, nil, chunk, overlap)
	}
	if !ok {
		return
	}
	fm := fileMeta(rec)
	a.audit(r, st.id, "vector_store.file.attach", kindGWStore, store.ID, map[string]any{"file_id": fm.FileID, "via": "/v1/rag/ingest", "status": fm.Status})
	if fm.Status != "completed" {
		status := http.StatusBadRequest
		if fm.ErrCode == "server_error" {
			status = http.StatusBadGateway
		}
		e := core.NewError(status, core.CodeInvalidRequest, fmt.Sprintf("%s failed: %s", ingestID, fm.ErrMsg))
		if fm.ErrCode == "content_policy" {
			e.Code = core.CodeContentPolicy
		}
		st.fail(e)
		return
	}
	st.guardHeaders()
	writeJSON(w, http.StatusOK, map[string]any{"id": ingestID, "status": "completed", "vector_store_id": store.ID, "file_id": fm.FileID})
	st.finish(core.Usage{}, 0, nil)
}

// ---------- /v1/rag/query ----------

// ragQuery turns LiteLLM's RAG query into a chat completion with a file_search tool on the store, served by
// the regular chat pipeline (access, budget, guardrails, retrieval, billing).
func (a *App) ragQuery(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(a.cfg.Load().Server.MaxBodyMB)<<20))
	fail := func(e *core.Error) { writeErr(w, r, e, core.FormatOpenAI) }
	if err != nil {
		fail(core.ErrBadRequest("读取请求体失败"))
		return
	}
	caller, aerr := a.authenticate(r) // nothing is said about the request before the caller is known
	if aerr != nil {
		fail(aerr)
		return
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var body map[string]any
	if dec.Decode(&body) != nil || body == nil {
		fail(core.ErrBadRequest("请求体不是合法的 JSON 对象"))
		return
	}
	if strOf(body["model"]) == "" {
		fail(core.ErrBadRequest("model is required"))
		return
	}
	if msgs, _ := body["messages"].([]any); len(msgs) == 0 {
		fail(core.ErrBadRequest("messages is required"))
		return
	}
	rc, _ := body["retrieval_config"].(map[string]any)
	if rc == nil {
		fail(core.ErrBadRequest("retrieval_config is required"))
		return
	}
	vid, isStr := rc["vector_store_id"].(string)
	if !isStr || vid == "" {
		fail(core.ErrBadRequest("retrieval_config must contain 'vector_store_id'"))
		return
	}
	if a.gwLookup(caller, vid) == nil { // provider-hosted, foreign and unknown ids alike
		fail(ragNotFound("retrieval_config.vector_store_id", vid))
		return
	}
	if rr, _ := body["rerank"].(map[string]any); rr != nil {
		if on, _ := rr["enabled"].(bool); on {
			fail(paramErr("rerank", "网关暂不支持 /v1/rag/query 的 rerank"))
			return
		}
	}
	tool := map[string]any{"type": "file_search", "vector_store_ids": []any{vid}}
	if k, has := rc["top_k"]; has {
		tool["max_num_results"] = k
	}
	if f := rc["filters"]; f != nil {
		tool["filters"] = f
	} else if f := rc["retrieval_filter"]; f != nil {
		tool["filters"] = f
	}
	delete(body, "retrieval_config")
	delete(body, "rerank")
	tools, _ := body["tools"].([]any)
	body["tools"] = append(tools, tool)
	nb, err := json.Marshal(body)
	if err != nil {
		fail(core.ErrBadRequest("请求体无法序列化"))
		return
	}
	r2 := r.Clone(r.Context())
	r2.Body = io.NopCloser(bytes.NewReader(nb))
	r2.ContentLength = int64(len(nb))
	a.handleChat(core.FormatOpenAI)(w, r2)
}
