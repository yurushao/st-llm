package server

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// The gateway end to end (configuration-file backend, ingestion through /v1/files, search, retrieval in chat,
// tenant isolation, delete) against real vector databases; skipped unless the environment names one:
//
//	STLLM_TEST_OPENSEARCH_URL, STLLM_TEST_ES_URL [+ STLLM_TEST_ES_USER / STLLM_TEST_ES_PASSWORD],
//	STLLM_TEST_MILVUS_URL [+ STLLM_TEST_MILVUS_TOKEN], STLLM_TEST_PGVECTOR_URL + STLLM_TEST_PGVECTOR_PASSWORD
func TestManagedVectorStoreRealBackends(t *testing.T) {
	type backend struct{ typ, urlEnv, extra string }
	ran := 0
	for _, b := range []backend{
		{"opensearch", "STLLM_TEST_OPENSEARCH_URL", ""},
		{"elasticsearch", "STLLM_TEST_ES_URL", fmt.Sprintf("username: %q, password: %q", os.Getenv("STLLM_TEST_ES_USER"), os.Getenv("STLLM_TEST_ES_PASSWORD"))},
		{"milvus", "STLLM_TEST_MILVUS_URL", fmt.Sprintf("api_key: %q", os.Getenv("STLLM_TEST_MILVUS_TOKEN"))},
		{"pgvector", "STLLM_TEST_PGVECTOR_URL", fmt.Sprintf("password: %q", os.Getenv("STLLM_TEST_PGVECTOR_PASSWORD"))},
	} {
		u := os.Getenv(b.urlEnv)
		if u == "" {
			continue
		}
		ran++
		t.Run(b.typ, func(t *testing.T) {
			index := fmt.Sprintf("stllm_gw_%s_%d", b.typ, time.Now().UnixNano()%1_000_000_000)
			extra := ""
			if b.extra != "" {
				extra = ", " + b.extra
			}
			tail := fmt.Sprintf("vector_stores:\n  backends:\n    - { name: real, type: %s, api_base: %q, index: %s, dimensions: 64, embedding_model: embed%s }\n",
				b.typ, u, index, extra)
			h := newObjHarness(t, "", tail)
			if r := h.must(200, "POST", "/vector_store/backends/real/test", masterKey, nil); r["ok"] != true {
				t.Fatalf("backend test: %v", r)
			}
			if r := h.do("GET", "/vector_store/backends", masterKey, nil); strings.Contains(string(r.Body), os.Getenv("STLLM_TEST_PGVECTOR_PASSWORD")+`"`) && os.Getenv("STLLM_TEST_PGVECTOR_PASSWORD") != "" {
				t.Fatalf("password returned: %s", r.Body)
			}
			keyA, _ := h.genKey(nil)
			keyB, _ := h.genKey(nil)
			mk := func(key string) string {
				return h.must(200, "POST", "/v1/vector_stores", key, map[string]any{"name": "real", "backend": "real",
					"chunking_strategy": map[string]any{"type": "static", "static": map[string]any{"max_chunk_size_tokens": 100, "chunk_overlap_tokens": 10}}})["id"].(string)
			}
			idA, idB := mk(keyA), mk(keyB)
			fa := h.uploadFile(keyA, "obj-a", "assistants", kbText+strings.Repeat("附加段落: 关于售后服务网点的说明. ", 20))
			if f := h.vsAttach(keyA, idA, fa, map[string]any{"lang": "zh", "year": 2024}); f["status"] != "completed" {
				t.Fatalf("attach: %v", f)
			}
			fb := h.uploadFile(keyB, "obj-a", "assistants", "B 的保修政策: 整机保修三年\n")
			h.vsAttach(keyB, idB, fb, map[string]any{"lang": "en"})

			s := h.must(200, "POST", "/v1/vector_stores/"+idA+"/search", keyA, map[string]any{"query": "保修政策 整机保修一年", "max_num_results": 3})
			data := s["data"].([]any)
			if len(data) == 0 || !strings.Contains(string(jsonOf(data[0])), "整机保修一年") {
				t.Fatalf("search: %v", s)
			}
			for _, d := range data {
				if d.(map[string]any)["file_id"] != fa {
					t.Fatalf("foreign chunk: %v", d)
				}
			}
			if s := h.must(200, "POST", "/v1/vector_stores/"+idA+"/search", keyA, map[string]any{"query": "保修", "filters": map[string]any{"type": "eq", "key": "lang", "value": "en"}}); len(s["data"].([]any)) != 0 {
				t.Fatalf("filter: %v", s)
			}
			if s := h.must(200, "POST", "/v1/vector_stores/"+idA+"/search", keyA, map[string]any{"query": "保修", "filters": map[string]any{"type": "and", "filters": []any{
				map[string]any{"type": "eq", "key": "lang", "value": "zh"}, map[string]any{"type": "gte", "key": "year", "value": 2024}}}}); len(s["data"].([]any)) == 0 {
				t.Fatalf("compound filter: %v", s)
			}
			sB := h.must(200, "POST", "/v1/vector_stores/"+idB+"/search", keyB, map[string]any{"query": "保修政策 整机保修一年 七天无理由退货"})
			for _, d := range sB["data"].([]any) {
				if d.(map[string]any)["file_id"] != fb {
					t.Fatalf("B sees A: %v", d)
				}
			}
			h.must(404, "POST", "/v1/vector_stores/"+idA+"/search", keyB, map[string]any{"query": "保修"})
			r := h.do("POST", "/v1/chat/completions", keyA, map[string]any{"model": "chat-ok", "messages": []any{map[string]any{"role": "user", "content": "保修政策"}},
				"tools": []any{map[string]any{"type": "file_search", "vector_store_ids": []string{idA}}}})
			if r.Status != 200 || !strings.Contains(string(jsonOf(h.mock.LastBody("/chat/completions")["messages"])), "整机保修一年") {
				t.Fatalf("rag chat: %d %s", r.Status, r.Body)
			}
			h.must(200, "DELETE", "/v1/vector_stores/"+idA+"/files/"+fa, keyA, nil)
			if s := h.must(200, "POST", "/v1/vector_stores/"+idA+"/search", keyA, map[string]any{"query": "保修政策"}); len(s["data"].([]any)) != 0 {
				t.Fatalf("after detach: %v", s)
			}
			h.must(200, "DELETE", "/v1/vector_stores/"+idA, keyA, nil)
			h.must(200, "DELETE", "/v1/vector_stores/"+idB, keyB, nil)
		})
	}
	if ran == 0 {
		t.Skip("no real vector database configured")
	}
}
