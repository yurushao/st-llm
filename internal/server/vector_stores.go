package server

import (
	"encoding/json"
	"net/http"
	"strings"

	"stllm/internal/core"
)

// OpenAI Vector Stores API: /v1/vector_stores (create, list, retrieve, modify, delete), /search, and the
// /files and /file_batches sub-resources.
//
// A vector store is model-less: it is created on the deployment that holds the files it is given (`file_ids`),
// else on the deployment named the LiteLLM way (`custom_llm_provider`, `target_model_names`, `model`), else on
// the configured default (see objects.go). A store may only attach files the caller owns, and only files that
// live on the store's own deployment; this is enforced for `file_ids` at creation, for POST .../files and for
// POST .../file_batches. Everything is tenant-isolated through the ownership index.
//
// Search. The query passes the input guardrails; the retrieved text is content the caller did not write in
// this request (it comes from stored files), so it passes the output guardrails before it is returned —
// blocked results are refused with 400 (the search is still accounted for), masked results are rewritten.
// Usage: one search unit per query, priced with cost_per_1k_search_units (LiteLLM: input_cost_per_query) and
// cost_per_request of the store's deployment; one spend row per search.

var vsAPI = objAPI{endpoint: core.EndpointVectorStores, kind: kindVectorStore, what: "Vector Stores", nameField: "name"}

func (a *App) registerVectorStores(route func(method, path string, h http.HandlerFunc)) {
	// Ids of gateway-managed stores (vs_managed.go) are served by the gateway itself; every other id passes
	// through to the store's provider account.
	gw := func(method, path string, h http.HandlerFunc) { route(method, path, a.managedRoute(path, method, h)) }
	route("POST", "/vector_stores", a.gwCreateOr(a.objCreate(vsAPI, createOpts{audit: "vector_store.create"})))
	route("GET", "/vector_stores", a.vectorStoreList)
	gw("GET", "/vector_stores/{id}", a.objGet(vsAPI))
	gw("POST", "/vector_stores/{id}", a.objModify(vsAPI, createOpts{audit: "vector_store.update"}))
	gw("DELETE", "/vector_stores/{id}", a.objDelete(vsAPI, "vector_store.delete"))
	gw("POST", "/vector_stores/{id}/search", a.objSub(vsAPI, subSpec{method: "POST", path: "/search", body: true,
		guard: []string{"query"}, spend: true, reply: vectorSearchReply}))

	page := []string{"limit", "after", "before", "order", "filter"}
	gw("POST", "/vector_stores/{id}/files", a.objSub(vsAPI, subSpec{method: "POST", path: "/files", body: true, audit: "vector_store.file.attach"}))
	gw("GET", "/vector_stores/{id}/files", a.objSub(vsAPI, subSpec{method: "GET", path: "/files", query: page}))
	gw("GET", "/vector_stores/{id}/files/{file_id}", a.objSub(vsAPI, subSpec{method: "GET", path: "/files/{file_id}"}))
	gw("POST", "/vector_stores/{id}/files/{file_id}", a.objSub(vsAPI, subSpec{method: "POST", path: "/files/{file_id}", body: true, audit: "vector_store.file.update"}))
	gw("DELETE", "/vector_stores/{id}/files/{file_id}", a.objSub(vsAPI, subSpec{method: "DELETE", path: "/files/{file_id}", audit: "vector_store.file.detach"}))
	gw("GET", "/vector_stores/{id}/files/{file_id}/content", a.objSub(vsAPI, subSpec{method: "GET", path: "/files/{file_id}/content"}))
	gw("POST", "/vector_stores/{id}/file_batches", a.objSub(vsAPI, subSpec{method: "POST", path: "/file_batches", body: true, audit: "vector_store.file_batch.create"}))
	gw("GET", "/vector_stores/{id}/file_batches/{batch_id}", a.objSub(vsAPI, subSpec{method: "GET", path: "/file_batches/{batch_id}"}))
	gw("POST", "/vector_stores/{id}/file_batches/{batch_id}/cancel", a.objSub(vsAPI, subSpec{method: "POST", path: "/file_batches/{batch_id}/cancel", audit: "vector_store.file_batch.cancel"}))
	gw("GET", "/vector_stores/{id}/file_batches/{batch_id}/files", a.objSub(vsAPI, subSpec{method: "GET", path: "/file_batches/{batch_id}/files", query: page}))
}

// vectorSearchReply meters a search and runs the output guardrails over the retrieved text.
func vectorSearchReply(st *state, _ *ownedObject, dep *core.Deployment, body []byte) ([]byte, core.Usage, float64, bool) {
	usage := core.Usage{SearchUnits: 1}
	if qs, ok := st.body["query"].([]any); ok && len(qs) > 1 {
		usage.SearchUnits = int64(len(qs))
	}
	cost := st.usageCost(dep, usage)
	out, blocked := st.guardRetrieved(body, func(m map[string]any, fn func(string) string) {
		results, _ := m["data"].([]any)
		for _, r := range results {
			rm, _ := r.(map[string]any)
			parts, _ := rm["content"].([]any)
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
		st.finishOn(dep, usage, cost)
		return nil, usage, cost, false
	}
	return out, usage, cost, true
}

// guardRetrieved runs the output guardrails over the text fields of a JSON answer that carries retrieved
// content. each visits those fields (it is called twice: once to collect, once to rewrite when a guardrail
// masks). It returns the body to send, or blocked=true after the refusal was written.
func (st *state) guardRetrieved(body []byte, each func(m map[string]any, fn func(string) string)) ([]byte, bool) {
	if st.guards == nil || !st.guards.HasOutput() {
		return body, false
	}
	m := jsonObject(body)
	if m == nil {
		return body, false
	}
	var sb strings.Builder
	each(m, func(s string) string { sb.WriteString(s); sb.WriteByte('\n'); return s })
	mask, blocked := st.guardOutput(sb.String())
	if blocked {
		return nil, true
	}
	if mask == nil {
		return body, false
	}
	each(m, mask)
	if out, err := json.Marshal(m); err == nil {
		return out, false
	}
	return body, false
}
