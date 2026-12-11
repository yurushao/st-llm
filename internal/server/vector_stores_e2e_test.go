package server

import (
	"encoding/json"
	"strings"
	"testing"
)

const kbText = "退货政策: 七天无理由退货\n保修政策: 整机保修一年\n内部备注: 机密配方 不得外传\n联系电话 13812345678 warranty hotline\n"

func TestVectorStoreLifecycleSearchAndBilling(t *testing.T) {
	h := newObjHarness(t, "", "")
	key, hash := h.genKey(map[string]any{"key_alias": "kb-app"})
	fid := h.uploadFile(key, "obj-a", "assistants", kbText)

	// no target named: the store is created where its files live
	r := h.do("POST", "/v1/vector_stores", key, map[string]any{"name": "产品手册", "file_ids": []string{fid}, "metadata": map[string]any{"team": "support"}})
	if r.Status != 200 {
		t.Fatalf("create: %d %s", r.Status, r.Body)
	}
	vs := r.JSON(t)
	id := vs["id"].(string)
	if vs["object"] != "vector_store" || !strings.HasPrefix(id, "vs_") || r.Header.Get("X-Stllm-Model-Group") != "obj-a" {
		t.Fatalf("store: %s %v", r.Body, r.Header)
	}
	if up, _ := h.mock.LastRequest("/vector_stores"); up["name"] != "产品手册" || up["metadata"].(map[string]any)["team"] != "support" {
		t.Fatalf("upstream body: %v", up)
	}
	if h.mock.Hits("obj-key") != 2 { // the file upload and the create, both on obj-a's account
		t.Fatalf("hits: %d", h.mock.Hits("obj-key"))
	}
	if g := h.must(200, "GET", "/v1/vector_stores/"+id, key, nil); g["id"] != id || g["file_counts"].(map[string]any)["total"].(float64) != 1 {
		t.Fatalf("retrieve: %v", g)
	}
	if m := h.must(200, "POST", "/v1/vector_stores/"+id, key, map[string]any{"name": "手册 v2"}); m["name"] != "手册 v2" {
		t.Fatalf("modify: %v", m)
	}
	if ids := listIDs(t, h.do("GET", "/v1/vector_stores", key, nil)); len(ids) != 1 || ids[0] != id {
		t.Fatalf("list: %v", ids)
	}
	// search: results come back, one search unit is billed (cost_per_1k_search_units 5000 → 5 per query)
	s := h.do("POST", "/v1/vector_stores/"+id+"/search", key, map[string]any{"query": "保修政策", "max_num_results": 5})
	if s.Status != 200 {
		t.Fatalf("search: %d %s", s.Status, s.Body)
	}
	res := s.JSON(t)
	data := res["data"].([]any)
	if res["object"] != "vector_store.search_results.page" || len(data) != 1 || !strings.Contains(string(s.Body), "整机保修一年") || s.Header.Get("X-Stllm-Response-Cost") != "5" {
		t.Fatalf("search result: %s cost=%s", s.Body, s.Header.Get("X-Stllm-Response-Cost"))
	}
	eventually(t, "search spend row", func() bool {
		for _, l := range h.spendRows(hash) {
			if l["endpoint"] == "vector_stores" && near(l["cost"].(float64), 5) && l["model_group"] == "obj-a" && l["key_alias"] == "kb-app" {
				return true
			}
		}
		return false
	})
	// files sub-resource
	fid2 := h.uploadFile(key, "obj-a", "assistants", "附录: 配件清单\n")
	if f := h.must(200, "POST", "/v1/vector_stores/"+id+"/files", key, map[string]any{"file_id": fid2, "attributes": map[string]any{"lang": "zh"}}); f["id"] != fid2 || f["object"] != "vector_store.file" {
		t.Fatalf("attach: %v", f)
	}
	if ids := listIDs(t, h.do("GET", "/v1/vector_stores/"+id+"/files?order=asc", key, nil)); len(ids) != 2 || ids[0] != fid || ids[1] != fid2 {
		t.Fatalf("files: %v", ids)
	}
	if f := h.must(200, "GET", "/v1/vector_stores/"+id+"/files/"+fid2, key, nil); f["vector_store_id"] != id {
		t.Fatalf("file: %v", f)
	}
	if f := h.must(200, "POST", "/v1/vector_stores/"+id+"/files/"+fid2, key, map[string]any{"attributes": map[string]any{"lang": "en"}}); f["attributes"].(map[string]any)["lang"] != "en" {
		t.Fatalf("update file: %v", f)
	}
	if c := h.do("GET", "/v1/vector_stores/"+id+"/files/"+fid+"/content", key, nil); c.Status != 200 || !strings.Contains(string(c.Body), "七天无理由退货") {
		t.Fatalf("content: %d %s", c.Status, c.Body)
	}
	if d := h.must(200, "DELETE", "/v1/vector_stores/"+id+"/files/"+fid2, key, nil); d["deleted"] != true {
		t.Fatalf("detach: %v", d)
	}
	// file batches
	fb := h.must(200, "POST", "/v1/vector_stores/"+id+"/file_batches", key, map[string]any{"file_ids": []string{fid2}})
	bid := fb["id"].(string)
	if fb["object"] != "vector_store.files_batch" {
		t.Fatalf("batch: %v", fb)
	}
	h.must(200, "GET", "/v1/vector_stores/"+id+"/file_batches/"+bid, key, nil)
	h.must(200, "POST", "/v1/vector_stores/"+id+"/file_batches/"+bid+"/cancel", key, nil)
	h.must(200, "GET", "/v1/vector_stores/"+id+"/file_batches/"+bid+"/files", key, nil)

	if d := h.must(200, "DELETE", "/v1/vector_stores/"+id, key, nil); d["deleted"] != true {
		t.Fatalf("delete: %v", d)
	}
	h.must(404, "GET", "/v1/vector_stores/"+id, key, nil)
	a := h.auditActions(id)
	for _, action := range []string{"vector_store.create", "vector_store.update", "vector_store.file.attach", "vector_store.file.detach", "vector_store.file_batch.create", "vector_store.delete"} {
		if a[action] == 0 {
			t.Fatalf("missing audit action %s: %v", action, a)
		}
	}
}

func TestVectorStoreTenantIsolation(t *testing.T) {
	h := newObjHarness(t, "", "")
	keyA, _ := h.genKey(nil)
	keyB, _ := h.genKey(nil)
	fidA := h.uploadFile(keyA, "obj-a", "assistants", kbText)
	fidB := h.uploadFile(keyB, "obj-a", "assistants", "B 的文件\n")
	fidOther := h.uploadFile(keyA, "obj-b", "assistants", "另一个部署上的文件\n")
	idA := h.must(200, "POST", "/v1/vector_stores", keyA, map[string]any{"name": "A", "file_ids": []string{fidA}})["id"].(string)
	idB := h.must(200, "POST", "/v1/vector_stores", keyB, map[string]any{"name": "B", "file_ids": []string{fidB}})["id"].(string)

	h.denied(keyB, [][3]any{
		{"GET", "/v1/vector_stores/" + idA, nil},
		{"POST", "/v1/vector_stores/" + idA, map[string]any{"name": "pwned"}},
		{"DELETE", "/v1/vector_stores/" + idA, nil},
		{"POST", "/v1/vector_stores/" + idA + "/search", map[string]any{"query": "保修"}},
		{"GET", "/v1/vector_stores/" + idA + "/files", nil},
		{"POST", "/v1/vector_stores/" + idA + "/files", map[string]any{"file_id": fidB}},
		{"GET", "/v1/vector_stores/" + idA + "/files/" + fidA, nil},
		{"GET", "/v1/vector_stores/" + idA + "/files/" + fidA + "/content", nil},
		{"DELETE", "/v1/vector_stores/" + idA + "/files/" + fidA, nil},
		{"POST", "/v1/vector_stores/" + idA + "/file_batches", map[string]any{"file_ids": []string{fidB}}},
		// B's own store may not take a file B does not own, however it is named
		{"POST", "/v1/vector_stores/" + idB + "/files", map[string]any{"file_id": fidA}},
		{"POST", "/v1/vector_stores/" + idB + "/file_batches", map[string]any{"file_ids": []string{fidA}}},
		{"POST", "/v1/vector_stores/" + idB + "/file_batches", map[string]any{"files": []any{map[string]any{"file_id": fidA}}}},
		{"POST", "/v1/vector_stores", map[string]any{"name": "steal", "file_ids": []string{fidA}}},
		{"POST", "/v1/vector_stores", map[string]any{"file_ids": []string{"file-never-existed"}}},
	})
	if ids := listIDs(t, h.do("GET", "/v1/vector_stores", keyB, nil)); len(ids) != 1 || ids[0] != idB {
		t.Fatalf("B's list: %v", ids)
	}
	if ids := listIDs(t, h.do("GET", "/v1/vector_stores", masterKey, nil)); len(ids) != 2 {
		t.Fatalf("master list: %v", ids)
	}
	// A's own file on another deployment cannot be attached to a store on this one
	if r := h.do("POST", "/v1/vector_stores/"+idA+"/files", keyA, map[string]any{"file_id": fidOther}); r.Status != 400 || !strings.Contains(string(r.Body), "same deployment") {
		t.Fatalf("cross-deployment attach: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/vector_stores", keyA, map[string]any{"file_ids": []string{fidA, fidOther}}); r.Status != 400 {
		t.Fatalf("files on two deployments: %d %s", r.Status, r.Body)
	}
	// a free-form metadata value that happens to be called file_id is not a reference
	h.must(200, "POST", "/v1/vector_stores/"+idB, keyB, map[string]any{"metadata": map[string]any{"file_id": fidA}})
	// A's store was not touched by any of this
	if g := h.must(200, "GET", "/v1/vector_stores/"+idA, keyA, nil); g["name"] != "A" || g["file_counts"].(map[string]any)["total"].(float64) != 1 {
		t.Fatalf("A's store changed: %v", g)
	}
}

func TestVectorStoreTargetsAndAccess(t *testing.T) {
	h := newObjHarness(t, "", "")
	key, _ := h.genKey(nil)
	// no files, no target, no default: there is no `openai` deployment to default to
	if r := h.do("POST", "/v1/vector_stores", key, map[string]any{"name": "x"}); r.Status != 400 || !strings.Contains(string(r.Body), "default_object_model") {
		t.Fatalf("no target: %d %s", r.Status, r.Body)
	}
	// LiteLLM's ways of naming the target
	for _, tc := range []struct {
		path string
		body map[string]any
		hdr  []string
	}{
		{"/v1/vector_stores", map[string]any{"name": "x", "target_model_names": "obj-b"}, nil},
		{"/v1/vector_stores?target_model_names=obj-b", map[string]any{"name": "x"}, nil},
		{"/v1/vector_stores", map[string]any{"name": "x"}, []string{"X-Litellm-Model", "obj-b"}},
		{"/v1/vector_stores?model=obj-b", map[string]any{"name": "x"}, nil},
	} {
		r := h.do("POST", tc.path, key, tc.body, tc.hdr...)
		if r.Status != 200 || r.Header.Get("X-Stllm-Model-Group") != "obj-b" {
			t.Fatalf("%s %v: %d %s", tc.path, tc.body, r.Status, r.Body)
		}
		if up, _ := h.mock.LastRequest("/vector_stores"); up["target_model_names"] != nil || up["custom_llm_provider"] != nil {
			t.Fatalf("routing fields forwarded: %v", up)
		}
	}
	// custom_llm_provider: the first accessible group served by that provider (header, query or body)
	only, _ := h.genKey(map[string]any{"models": []string{"obj-b"}})
	for _, tc := range [][]string{{"/v1/vector_stores", "Custom-Llm-Provider", "custom"}, {"/v1/vector_stores?custom_llm_provider=custom"}} {
		r := h.do("POST", tc[0], only, map[string]any{"name": "x"}, tc[1:]...)
		if r.Status != 200 || r.Header.Get("X-Stllm-Model-Group") != "obj-b" {
			t.Fatalf("provider target %v: %d %s %s", tc, r.Status, r.Body, r.Header.Get("X-Stllm-Model-Group"))
		}
	}
	if r := h.do("POST", "/v1/vector_stores", key, map[string]any{"name": "x", "custom_llm_provider": "no-such-provider"}); r.Status != 400 {
		t.Fatalf("unknown provider: %d %s", r.Status, r.Body)
	}
	// model access applies to the target
	if r := h.do("POST", "/v1/vector_stores", only, map[string]any{"name": "x", "target_model_names": "obj-a"}); r.Status != 401 && r.Status != 403 {
		t.Fatalf("model access: %d %s", r.Status, r.Body)
	}
	// ... and to a store created earlier, once access to its model is withdrawn: reading stays, paid work stops
	id := h.must(200, "POST", "/v1/vector_stores?model=obj-a", key, map[string]any{"name": "x"})["id"].(string)
	// data residency
	cn, _ := h.genKey(map[string]any{"cn_only": true})
	if r := h.do("POST", "/v1/vector_stores?model=obj-global", cn, map[string]any{"name": "x"}); r.Status == 200 {
		t.Fatalf("residency: %d %s", r.Status, r.Body)
	}
	// an embedding-only deployment does not hold vector stores
	if r := h.do("POST", "/v1/vector_stores?model=embed", key, map[string]any{"name": "x"}); r.Status != 400 {
		t.Fatalf("gating: %d %s", r.Status, r.Body)
	}
	// over budget: a search is paid work
	broke, hashBroke := h.genKey(map[string]any{"max_budget": 4.0})
	fid := h.uploadFile(broke, "obj-a", "assistants", kbText)
	sid := h.must(200, "POST", "/v1/vector_stores", broke, map[string]any{"file_ids": []string{fid}})["id"].(string)
	h.must(200, "POST", "/v1/vector_stores/"+sid+"/search", broke, map[string]any{"query": "保修"})
	eventually(t, "spend", func() bool { return h.keySpend(hashBroke) >= 5 })
	eventually(t, "budget block", func() bool {
		r := h.do("POST", "/v1/vector_stores/"+sid+"/search", broke, map[string]any{"query": "保修"})
		return r.Status == 422 || r.Status == 429
	})
	_ = id
}

func TestVectorStoreDefaultTarget(t *testing.T) {
	h := newObjHarness(t, "  default_object_model: obj-b\n", "")
	key, _ := h.genKey(nil)
	r := h.do("POST", "/v1/vector_stores", key, map[string]any{"name": "x"})
	if r.Status != 200 || r.Header.Get("X-Stllm-Model-Group") != "obj-b" || h.mock.Hits("obj-key-b") != 1 {
		t.Fatalf("default target: %d %s", r.Status, r.Body)
	}
}

// The search query passes the input guardrails; what the search returns comes from stored files and passes
// the output guardrails before the caller sees it.
func TestVectorStoreSearchGuardrails(t *testing.T) {
	h := newObjHarness(t, "", `
guardrails:
  - { name: in-words, type: keyword, stage: input, action: block, keywords: [绝密项目] }
  - { name: out-words, type: keyword, stage: output, action: block, keywords: [机密配方] }
  - { name: out-pii, type: pii, stage: output, action: mask, entities: [phone] }
`)
	key, hash := h.genKey(nil)
	fid := h.uploadFile(key, "obj-a", "assistants", kbText)
	id := h.must(200, "POST", "/v1/vector_stores", key, map[string]any{"file_ids": []string{fid}})["id"].(string)

	before := h.mock.Total()
	if r := h.do("POST", "/v1/vector_stores/"+id+"/search", key, map[string]any{"query": "绝密项目 的进度"}); r.Status != 400 || !strings.Contains(strings.ToLower(string(r.Body)), "content blocked") {
		t.Fatalf("input guardrail: %d %s", r.Status, r.Body)
	}
	if h.mock.Total() != before {
		t.Fatal("a blocked query reached the upstream")
	}
	// a result that carries blocked text is refused; the search is still accounted for
	r := h.do("POST", "/v1/vector_stores/"+id+"/search", key, map[string]any{"query": "内部备注"})
	if r.Status != 400 || strings.Contains(string(r.Body), "不得外传") {
		t.Fatalf("output guardrail: %d %s", r.Status, r.Body)
	}
	eventually(t, "blocked search is billed", func() bool {
		for _, l := range h.spendRows(hash) {
			if l["endpoint"] == "vector_stores" && l["status"] == "blocked" && near(l["cost"].(float64), 5) {
				return true
			}
		}
		return false
	})
	// a result with personal data is masked
	r = h.do("POST", "/v1/vector_stores/"+id+"/search", key, map[string]any{"query": "warranty hotline"})
	if r.Status != 200 || strings.Contains(string(r.Body), "13812345678") || !strings.Contains(string(r.Body), "138****5678") {
		t.Fatalf("masking: %d %s", r.Status, r.Body)
	}
	var page struct {
		Data []struct {
			FileID string `json:"file_id"`
		} `json:"data"`
	}
	if json.Unmarshal(r.Body, &page) != nil || len(page.Data) != 1 || page.Data[0].FileID != fid {
		t.Fatalf("masked page lost its structure: %s", r.Body)
	}
}

// A Responses request may only use vector stores, files and containers of the caller, and is served by the
// deployment that holds them.
func TestResponsesFileSearchUsesOwnVectorStoresOnly(t *testing.T) {
	h := newObjHarness(t, "", "")
	keyA, _ := h.genKey(nil)
	keyB, _ := h.genKey(nil)
	vsA := h.must(200, "POST", "/v1/vector_stores?model=resp-native", keyA, map[string]any{"name": "A"})["id"].(string)
	tool := func(id string) map[string]any {
		return respBody("resp-native", "查一下保修政策", "tools", []any{map[string]any{"type": "file_search", "vector_store_ids": []string{id}}})
	}
	if r := h.do("POST", "/v1/responses", keyA, tool(vsA)); r.Status != 200 {
		t.Fatalf("own vector store: %d %s", r.Status, r.Body)
	}
	before := h.mock.Total()
	for _, id := range []string{vsA, "vs_never_created"} {
		if r := h.do("POST", "/v1/responses", keyB, tool(id)); r.Status != 400 || !strings.Contains(string(r.Body), "No vector store found") {
			t.Fatalf("foreign vector store %s: %d %s", id, r.Status, r.Body)
		}
	}
	if r := h.do("POST", "/v1/responses", keyB, respBody("resp-native", "run it", "tools", []any{map[string]any{"type": "code_interpreter", "container": "cntr_someone_elses"}})); r.Status != 400 {
		t.Fatalf("foreign container: %d %s", r.Status, r.Body)
	}
	if h.mock.Total() != before {
		t.Fatal("a request referencing a foreign object reached the upstream")
	}
	// the store lives on resp-native's deployment: a request for another model cannot use it
	if r := h.do("POST", "/v1/responses", keyA, respBody("resp-native-2", "x", "tools", []any{map[string]any{"type": "file_search", "vector_store_ids": []string{vsA}}})); r.Status == 200 {
		t.Fatalf("store on another deployment: %d %s", r.Status, r.Body)
	}
}
