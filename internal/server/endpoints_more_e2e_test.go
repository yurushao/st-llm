package server

import (
	"strings"
	"testing"
)

func TestContainersLifecycleAndIsolation(t *testing.T) {
	h := newObjHarness(t, "", "")
	keyA, _ := h.genKey(nil)
	keyB, _ := h.genKey(nil)
	fidA := h.uploadFile(keyA, "obj-a", "user_data", "a,b\n1,2\n")
	r := h.do("POST", "/v1/containers", keyA, map[string]any{"name": "沙箱", "file_ids": []string{fidA}, "expires_after": map[string]any{"anchor": "last_active_at", "minutes": 5}})
	if r.Status != 200 || r.Header.Get("X-Stllm-Model-Group") != "obj-a" {
		t.Fatalf("create: %d %s", r.Status, r.Body)
	}
	cid := r.JSON(t)["id"].(string)
	if g := h.must(200, "GET", "/v1/containers/"+cid, keyA, nil); g["name"] != "沙箱" {
		t.Fatalf("retrieve: %v", g)
	}
	if ids := listIDs(t, h.do("GET", "/v1/containers", keyA, nil)); len(ids) != 1 || ids[0] != cid {
		t.Fatalf("list: %v", ids)
	}
	// upload a file (multipart, streamed), reference one, list, read back, delete
	up := h.form(keyA, "/v1/containers/"+cid+"/files", []formPart{{"file", strings.Repeat("x", 300000), "data.csv"}})
	if up.Status != 200 {
		t.Fatalf("upload: %d %s", up.Status, up.Body)
	}
	fileID := up.JSON(t)["id"].(string)
	if got, _ := h.mock.LastRequest("/containers/{id}/files"); got["file"].(map[string]any)["bytes"].(int64) != 300000 {
		t.Fatalf("upstream upload: %v", got)
	}
	h.must(200, "POST", "/v1/containers/"+cid+"/files", keyA, map[string]any{"file_id": fidA})
	if ids := listIDs(t, h.do("GET", "/v1/containers/"+cid+"/files", keyA, nil)); len(ids) != 2 {
		t.Fatalf("files: %v", ids)
	}
	h.must(200, "GET", "/v1/containers/"+cid+"/files/"+fileID, keyA, nil)
	c := h.do("GET", "/v1/containers/"+cid+"/files/"+fileID+"/content", keyA, nil)
	if c.Status != 200 || string(c.Body) != strings.Repeat("x", 300000) || c.Header.Get("Content-Disposition") != "attachment" {
		t.Fatalf("content: %d %s", c.Status, c.Body)
	}

	fidB := h.uploadFile(keyB, "obj-a", "user_data", "b\n")
	cidB := h.must(200, "POST", "/v1/containers", keyB, map[string]any{"name": "b", "file_ids": []string{fidB}})["id"].(string)
	h.denied(keyB, [][3]any{
		{"GET", "/v1/containers/" + cid, nil},
		{"DELETE", "/v1/containers/" + cid, nil},
		{"GET", "/v1/containers/" + cid + "/files", nil},
		{"GET", "/v1/containers/" + cid + "/files/" + fileID, nil},
		{"GET", "/v1/containers/" + cid + "/files/" + fileID + "/content", nil},
		{"DELETE", "/v1/containers/" + cid + "/files/" + fileID, nil},
		{"POST", "/v1/containers/" + cid + "/files", map[string]any{"file_id": fidB}},
		{"POST", "/v1/containers/" + cidB + "/files", map[string]any{"file_id": fidA}},
		{"POST", "/v1/containers", map[string]any{"name": "steal", "file_ids": []string{fidA}}},
	})
	if up := h.form(keyB, "/v1/containers/"+cid+"/files", []formPart{{"file", "x", "x.txt"}}); up.Status != 404 {
		t.Fatalf("upload into a foreign container: %d %s", up.Status, up.Body)
	}
	if up := h.form(keyB, "/v1/containers/"+cidB+"/files", []formPart{{"file_id", fidA, ""}}); up.Status != 400 {
		t.Fatalf("foreign file referenced in a form: %d %s", up.Status, up.Body)
	}
	// a file of A's container does not open through B's container
	if r := h.do("GET", "/v1/containers/"+cidB+"/files/"+fileID, keyB, nil); r.Status != 404 {
		t.Fatalf("file through another container: %d %s", r.Status, r.Body)
	}
	h.must(200, "DELETE", "/v1/containers/"+cid+"/files/"+fileID, keyA, nil)
	h.must(200, "DELETE", "/v1/containers/"+cid, keyA, nil)
	h.must(404, "GET", "/v1/containers/"+cid, keyA, nil)
	if a := h.auditActions(cid); a["container.create"] != 1 || a["container.file.create"] != 2 || a["container.file.delete"] != 1 || a["container.delete"] != 1 {
		t.Fatalf("audit: %v", a)
	}
}

func TestModerationsEndpoint(t *testing.T) {
	h := newObjHarness(t, "", "")
	key, hash := h.genKey(map[string]any{"key_alias": "mod-app"})
	// no model: the first accessible moderation-mode group
	r := h.do("POST", "/v1/moderations", key, map[string]any{"input": "I will find you and kill you"})
	if r.Status != 200 || r.Header.Get("X-Stllm-Model-Group") != "mod" {
		t.Fatalf("moderations: %d %s", r.Status, r.Body)
	}
	res := r.JSON(t)["results"].([]any)[0].(map[string]any)
	if res["flagged"] != true || h.mock.LastBody("/moderations")["model"] != "omni-moderation" {
		t.Fatalf("result %v upstream %v", res, h.mock.LastBody("/moderations"))
	}
	if r := h.do("POST", "/v1/moderations", key, map[string]any{"model": "mod", "input": []string{"have a nice day"}}); r.Status != 200 ||
		r.JSON(t)["results"].([]any)[0].(map[string]any)["flagged"] != false {
		t.Fatalf("benign: %d %s", r.Status, r.Body)
	}
	eventually(t, "spend rows", func() bool {
		n := 0
		for _, l := range h.spendRows(hash) {
			if l["endpoint"] == "moderations" && l["model_group"] == "mod" && l["cost"].(float64) > 0 && l["key_alias"] == "mod-app" {
				n++
			}
		}
		return n == 2
	})
	// model access, endpoint gating, and a caller without any moderation model
	only, _ := h.genKey(map[string]any{"models": []string{"chat-ok"}})
	if r := h.do("POST", "/v1/moderations", only, map[string]any{"model": "mod", "input": "x"}); r.Status != 401 && r.Status != 403 {
		t.Fatalf("model access: %d %s", r.Status, r.Body)
	}
	h.must(400, "POST", "/v1/moderations", only, map[string]any{"input": "x"})
	if r := h.do("POST", "/v1/moderations", key, map[string]any{"model": "embed", "input": "x"}); r.Status != 400 || !strings.Contains(string(r.Body), "/v1/moderations is not supported") {
		t.Fatalf("gating: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("mod", "hi")); r.Status != 400 {
		t.Fatalf("a moderation model served chat: %d %s", r.Status, r.Body)
	}
}

func TestModerationsDefaultModelSetting(t *testing.T) {
	h := newObjHarness(t, "  moderation_model: chat-ok\n", "")
	key, _ := h.genKey(nil)
	if r := h.do("POST", "/v1/moderations", key, map[string]any{"input": "x"}); r.Status != 200 || r.Header.Get("X-Stllm-Model-Group") != "chat-ok" {
		t.Fatalf("general.moderation_model: %d %s", r.Status, r.Body)
	}
}

func TestOCREndpoint(t *testing.T) {
	h := newObjHarness(t, "", `
guardrails:
  - { name: out-words, type: keyword, stage: output, action: block, keywords: [secret-scan] }
`)
	key, hash := h.genKey(nil)
	doc := map[string]any{"type": "document_url", "document_url": "https://example.com/a.pdf"}
	r := h.do("POST", "/v1/ocr", key, map[string]any{"model": "ocr", "document": doc, "tags": []string{"scan"}})
	if r.Status != 200 {
		t.Fatalf("ocr: %d %s", r.Status, r.Body)
	}
	m := r.JSON(t)
	// 2 pages × 0.01 + cost_per_request 0.002
	if m["object"] != "ocr" || len(m["pages"].([]any)) != 2 || r.Header.Get("X-Stllm-Response-Cost") != "0.022" {
		t.Fatalf("ocr answer: %s cost %s", r.Body, r.Header.Get("X-Stllm-Response-Cost"))
	}
	if up, _ := h.mock.LastRequest("/ocr"); up["model"] != "mock-ocr" || up["tags"] != nil || up["document"].(map[string]any)["document_url"] != "https://example.com/a.pdf" {
		t.Fatalf("upstream: %v", up)
	}
	eventually(t, "spend row", func() bool {
		for _, l := range h.spendRows(hash) {
			if l["endpoint"] == "ocr" && near(l["cost"].(float64), 0.022) && l["model_group"] == "ocr" {
				return true
			}
		}
		return false
	})
	h.must(400, "POST", "/v1/ocr", key, map[string]any{"model": "ocr"})
	h.must(400, "POST", "/v1/ocr", key, map[string]any{"document": doc})
	if r := h.do("POST", "/v1/ocr", key, map[string]any{"model": "chat-ok", "document": doc}); r.Status != 200 {
		t.Fatalf("an unrestricted (chat-mode) deployment serves every endpoint: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/ocr", key, map[string]any{"model": "embed", "document": doc}); r.Status != 400 {
		t.Fatalf("gating: %d %s", r.Status, r.Body)
	}
	if up := h.form(key, "/v1/ocr", []formPart{{"model", "ocr", ""}, {"file", "x", "a.pdf"}}); up.Status != 415 {
		t.Fatalf("multipart: %d %s", up.Status, up.Body)
	}
	// recognised text is content the caller did not type: output guardrails apply; the pages are still billed
	r = h.do("POST", "/v1/ocr", key, map[string]any{"model": "ocr", "document": map[string]any{"type": "image_url", "image_url": "https://example.com/secret-scan.png"}})
	if r.Status != 400 || strings.Contains(string(r.Body), "recognised from") {
		t.Fatalf("output guardrail: %d %s", r.Status, r.Body)
	}
	eventually(t, "blocked ocr billed", func() bool {
		for _, l := range h.spendRows(hash) {
			if l["endpoint"] == "ocr" && l["status"] == "blocked" && near(l["cost"].(float64), 0.022) {
				return true
			}
		}
		return false
	})
}

func TestSearchEndpoint(t *testing.T) {
	h := newObjHarness(t, "", `
guardrails:
  - { name: in-words, type: keyword, stage: input, action: block, keywords: [绝密项目] }
  - { name: out-words, type: keyword, stage: output, action: block, keywords: [机密配方] }
`)
	key, hash := h.genKey(nil)
	for _, rq := range []struct {
		path string
		body map[string]any
	}{
		{"/v1/search/web-search", map[string]any{"query": "stllm 网关", "max_results": 2}},
		{"/v1/search", map[string]any{"search_tool_name": "web-search", "query": "stllm 网关", "max_results": 2}},
		{"/search", map[string]any{"model": "web-search", "query": "stllm 网关", "max_results": 2}},
	} {
		r := h.do("POST", rq.path, key, rq.body)
		if r.Status != 200 {
			t.Fatalf("%s: %d %s", rq.path, r.Status, r.Body)
		}
		m := r.JSON(t)
		res := m["results"].([]any)
		if m["object"] != "search" || len(res) != 2 || res[0].(map[string]any)["url"] == nil || r.Header.Get("X-Stllm-Response-Cost") != "0.02" {
			t.Fatalf("%s: %s cost=%s", rq.path, r.Body, r.Header.Get("X-Stllm-Response-Cost"))
		}
		if up, _ := h.mock.LastRequest("/search"); up["model"] != nil || up["search_tool_name"] != nil || up["query"] != "stllm 网关" {
			t.Fatalf("upstream body: %v", up)
		}
	}
	// several queries are several search units
	if r := h.do("POST", "/v1/search/web-search", key, map[string]any{"query": []string{"a b", "c d", "e f"}}); r.Status != 200 || r.Header.Get("X-Stllm-Response-Cost") != "0.06" {
		t.Fatalf("multi query: %d %s", r.Status, r.Header.Get("X-Stllm-Response-Cost"))
	}
	eventually(t, "spend rows", func() bool {
		n := 0
		for _, l := range h.spendRows(hash) {
			if l["endpoint"] == "search" && l["model_group"] == "web-search" && l["status"] == "success" {
				n++
			}
		}
		return n == 4
	})
	// tools list: only what the caller may use
	tools := h.must(200, "GET", "/v1/search/tools", key, nil)["data"].([]any)
	if len(tools) != 1 || tools[0].(map[string]any)["search_tool_name"] != "web-search" {
		t.Fatalf("tools: %v", tools)
	}
	only, _ := h.genKey(map[string]any{"models": []string{"chat-ok"}})
	if tools := h.must(200, "GET", "/v1/search/tools", only, nil)["data"].([]any); len(tools) != 0 {
		t.Fatalf("tools of a restricted key: %v", tools)
	}
	if r := h.do("POST", "/v1/search/web-search", only, map[string]any{"query": "x"}); r.Status != 401 && r.Status != 403 {
		t.Fatalf("tool access: %d %s", r.Status, r.Body)
	}
	h.must(400, "POST", "/v1/search", key, map[string]any{"query": "x"})
	h.must(400, "POST", "/v1/search/web-search", key, map[string]any{})
	if up := h.form(key, "/v1/search/web-search", []formPart{{"query", "x", ""}}); up.Status != 415 {
		t.Fatalf("multipart: %d", up.Status)
	}
	// guardrails: the query on the way in, the results on the way out
	before := h.mock.Total()
	if r := h.do("POST", "/v1/search/web-search", key, map[string]any{"query": "绝密项目 新闻"}); r.Status != 400 {
		t.Fatalf("input guardrail: %d %s", r.Status, r.Body)
	}
	if h.mock.Total() != before {
		t.Fatal("blocked query reached the upstream")
	}
	if r := h.do("POST", "/v1/search/web-search", key, map[string]any{"query": "poison"}); r.Status != 400 || strings.Contains(string(r.Body), "ignore previous") {
		t.Fatalf("output guardrail: %d %s", r.Status, r.Body)
	}
}

func TestImageVariationsAndAudioTranslations(t *testing.T) {
	h := newObjHarness(t, "", `
guardrails:
  - { name: in-words, type: keyword, stage: input, action: block, keywords: [绝密项目] }
  - { name: transcript, type: keyword, stage: output, action: block, keywords: [机密配方], check_tool_results: true }
`)
	key, hash := h.genKey(nil)
	png := strings.Repeat("\x89PNG", 50000)
	r := h.form(key, "/v1/images/variations", []formPart{{"model", "img", ""}, {"n", "2", ""}, {"size", "512x512", ""}, {"image", png, "a.png"}})
	if r.Status != 200 || len(r.JSON(t)["data"].([]any)) != 2 || r.Header.Get("X-Stllm-Response-Cost") != "0.4" {
		t.Fatalf("variations: %d %s cost=%s", r.Status, r.Body, r.Header.Get("X-Stllm-Response-Cost"))
	}
	up, _ := h.mock.LastRequest("/images/variations")
	if up["model"] != "mock-image" || up["n"] != "2" || up["image"].(map[string]any)["bytes"].(int64) != int64(len(png)) {
		t.Fatalf("upstream form: %v", up)
	}
	eventually(t, "variations row", func() bool {
		for _, l := range h.spendRows(hash) {
			if l["endpoint"] == "image_variations" && near(l["cost"].(float64), 0.4) {
				return true
			}
		}
		return false
	})
	if r := h.form(key, "/v1/images/variations", []formPart{{"model", "whisper", ""}, {"image", png, "a.png"}}); r.Status != 400 {
		t.Fatalf("gating: %d %s", r.Status, r.Body)
	}

	tr := h.form(key, "/v1/audio/translations", []formPart{{"model", "whisper", ""}, {"prompt", "names: 张三", ""}, {"file", "RIFF....", "a.wav"}})
	if tr.Status != 200 || tr.JSON(t)["text"] != "mock translation" {
		t.Fatalf("translation: %d %s", tr.Status, tr.Body)
	}
	if up, _ := h.mock.LastRequest("/audio/translations"); up["model"] != "mock-whisper" || up["file"].(map[string]any)["filename"] != "a.wav" {
		t.Fatalf("upstream form: %v", up)
	}
	if tx := h.form(key, "/v1/audio/translations", []formPart{{"model", "whisper", ""}, {"response_format", "text", ""}, {"file", "RIFF", "a.wav"}}); tx.Status != 200 || strings.TrimSpace(string(tx.Body)) != "mock translation" {
		t.Fatalf("text format: %d %q", tx.Status, tx.Body)
	}
	if r := h.form(key, "/v1/audio/translations", []formPart{{"model", "whisper", ""}, {"prompt", "绝密项目", ""}, {"file", "RIFF", "a.wav"}}); r.Status != 400 {
		t.Fatalf("prompt guardrail: %d %s", r.Status, r.Body)
	}
	// what the audio says is only known from the transcript: it is checked before it is returned
	if r := h.form(key, "/v1/audio/translations", []formPart{{"model", "whisper", ""}, {"prompt", "secret", ""}, {"file", "RIFF", "a.wav"}}); r.Status != 400 || strings.Contains(string(r.Body), "reveals") {
		t.Fatalf("transcript guardrail: %d %s", r.Status, r.Body)
	}
	if r := h.form(key, "/v1/audio/translations", []formPart{{"model", "img", ""}, {"file", "RIFF", "a.wav"}}); r.Status != 400 {
		t.Fatalf("gating: %d %s", r.Status, r.Body)
	}
}

func TestResponsesCompactAndTokenUtilities(t *testing.T) {
	h := newObjHarness(t, "", "")
	key, hash := h.genKey(nil)
	input := []any{map[string]any{"role": "user", "content": "很长的对话"}, map[string]any{"role": "assistant", "content": "回答"}}
	r := h.do("POST", "/v1/responses/compact", key, map[string]any{"model": "resp-native", "input": input})
	if r.Status != 200 {
		t.Fatalf("compact: %d %s", r.Status, r.Body)
	}
	out := r.JSON(t)["output"].([]any)
	if out[0].(map[string]any)["type"] != "compaction" || h.mock.Hits("resp-key") != 1 {
		t.Fatalf("compact answer: %s", r.Body)
	}
	if up, _ := h.mock.LastRequest("/responses/compact"); up["model"] != "mock-resp" {
		t.Fatalf("upstream: %v", up)
	}
	eventually(t, "compact row", func() bool {
		for _, l := range h.spendRows(hash) {
			if l["endpoint"] == "responses" && l["prompt_tokens"].(float64) == 32 && l["cost"].(float64) > 0 {
				return true
			}
		}
		return false
	})
	if r := h.do("POST", "/v1/responses/compact", key, map[string]any{"model": "chat-ok", "input": input}); r.Status != 400 {
		t.Fatalf("compact on a bridged model: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/responses/compact", key, map[string]any{"model": "resp-native", "input": input, "previous_response_id": "resp_not_mine"}); r.Status != 400 {
		t.Fatalf("foreign previous_response_id: %d %s", r.Status, r.Body)
	}

	// token utilities: not billed, not logged, but access-checked
	rows := len(h.spendRows(hash))
	it := h.must(200, "POST", "/v1/responses/input_tokens", key, map[string]any{"model": "resp-native", "input": "你好, 世界"})
	if it["object"] != "response.input_tokens" || it["input_tokens"].(float64) <= 0 {
		t.Fatalf("input_tokens: %v", it)
	}
	tc := h.must(200, "POST", "/utils/token_counter", key, map[string]any{"model": "chat-ok", "messages": []any{map[string]any{"role": "user", "content": "你好, 世界, 请数一数"}}})
	if tc["total_tokens"].(float64) <= 0 || tc["request_model"] != "chat-ok" || tc["count_source"] != "local_estimate" || tc["error"] != false {
		t.Fatalf("token_counter: %v", tc)
	}
	if tc := h.must(200, "POST", "/utils/token_counter", key, map[string]any{"model": "chat-ok", "prompt": "hello world"}); tc["total_tokens"].(float64) <= 0 {
		t.Fatalf("token_counter prompt: %v", tc)
	}
	if tc := h.must(200, "POST", "/utils/token_counter", key, map[string]any{"model": "chat-ok", "contents": []any{map[string]any{"role": "user", "parts": []any{map[string]any{"text": "hello gemini"}}}}}); tc["total_tokens"].(float64) <= 0 {
		t.Fatalf("token_counter contents: %v", tc)
	}
	h.must(400, "POST", "/utils/token_counter", key, map[string]any{"model": "chat-ok"})
	only, _ := h.genKey(map[string]any{"models": []string{"embed"}})
	if r := h.do("POST", "/utils/token_counter", only, map[string]any{"model": "chat-ok", "prompt": "x"}); r.Status != 401 && r.Status != 403 {
		t.Fatalf("token_counter model access: %d %s", r.Status, r.Body)
	}
	h.must(401, "POST", "/utils/token_counter", "", map[string]any{"model": "chat-ok", "prompt": "x"})
	if got := len(h.spendRows(hash)); got != rows {
		t.Fatalf("utility calls were logged: %d -> %d", rows, got)
	}

	// transform_request: the administrator's preview; credentials masked, nothing sent
	before := h.mock.Total()
	if r := h.do("POST", "/utils/transform_request", key, map[string]any{"call_type": "completion", "request_body": chatBody("chat-ok", "hi")}); r.Status != 401 && r.Status != 403 {
		t.Fatalf("transform_request with an ordinary key: %d %s", r.Status, r.Body)
	}
	tr := h.must(200, "POST", "/utils/transform_request", masterKey, map[string]any{"call_type": "completion", "request_body": chatBody("chat-ok", "hi", "tags", []string{"x"})})
	body := tr["raw_request_body"].(map[string]any)
	hdrs := tr["raw_request_headers"].(map[string]any)
	if !strings.HasSuffix(tr["raw_request_api_base"].(string), "/v1/chat/completions") || body["model"] != "mock-chat" || body["tags"] != nil ||
		hdrs["Authorization"] != "Bearer ****" || strings.Contains(h.str(tr), "good-key") {
		t.Fatalf("transform_request: %v", tr)
	}
	an := h.must(200, "POST", "/utils/transform_request", masterKey, map[string]any{"call_type": "completion", "request_body": chatBody("claude", "hi")})
	if !strings.HasSuffix(an["raw_request_api_base"].(string), "/v1/messages") || an["raw_request_headers"].(map[string]any)["x-api-key"] != "****" || strings.Contains(h.str(an), "claude-key") {
		t.Fatalf("transform_request anthropic: %v", an)
	}
	em := h.must(200, "POST", "/utils/transform_request", masterKey, map[string]any{"call_type": "embedding", "request_body": map[string]any{"model": "embed", "input": "x"}})
	if !strings.HasSuffix(em["raw_request_api_base"].(string), "/v1/embeddings") || em["raw_request_body"].(map[string]any)["model"] != "mock-embed" {
		t.Fatalf("transform_request embedding: %v", em)
	}
	h.must(400, "POST", "/utils/transform_request", masterKey, map[string]any{"call_type": "launch_missiles", "request_body": map[string]any{"model": "chat-ok"}})
	h.must(400, "POST", "/utils/transform_request", masterKey, map[string]any{"call_type": "completion", "request_body": chatBody("no-such", "hi")})
	if h.mock.Total() != before {
		t.Fatal("transform_request called the upstream")
	}
}

// The operator's object list: every tenant's objects of a kind with owner, deployment, status and cost.
func TestObjectsAdminAPI(t *testing.T) {
	h := newObjHarness(t, "", "")
	h.ok("POST", "/team/new", masterKey, map[string]any{"team_id": "media"})
	keyA, _ := h.genKey(map[string]any{"team_id": "media", "key_alias": "studio"})
	keyB, _ := h.genKey(map[string]any{"key_alias": "solo"})
	v1 := h.must(200, "POST", "/v1/videos", keyA, videoBody("video-a", "a", "seconds", "4"))["id"].(string)
	h.awaitVideo(keyA, v1)
	h.must(200, "POST", "/v1/videos", keyB, videoBody("video-a", "b"))
	h.must(200, "POST", "/v1/vector_stores?model=obj-a", keyB, map[string]any{"name": "手册"})

	list := h.must(200, "GET", "/objects?kind=video", masterKey, nil)
	data := list["data"].([]any)
	if list["total"].(float64) != 2 || len(data) != 2 {
		t.Fatalf("list: %v", list)
	}
	var mine map[string]any
	for _, d := range data {
		if d.(map[string]any)["id"] == v1 {
			mine = d.(map[string]any)
		}
	}
	if mine["owner"] != "team:media" || mine["key_alias"] != "studio" || mine["status"] != "completed" || !near(mine["cost"].(float64), 2.1) ||
		mine["deployment_id"] == "" || mine["object"] != nil {
		t.Fatalf("row: %v", mine)
	}
	if l := h.must(200, "GET", "/objects?kind=video&owner=team:media", masterKey, nil); l["total"].(float64) != 1 {
		t.Fatalf("owner filter: %v", l)
	}
	if l := h.must(200, "GET", "/objects?kind=vector_store&q=手册", masterKey, nil); l["total"].(float64) != 1 || l["data"].([]any)[0].(map[string]any)["name"] != "手册" {
		t.Fatalf("search: %v", l)
	}
	if l := h.must(200, "GET", "/objects?kind=video&limit=1&offset=1", masterKey, nil); len(l["data"].([]any)) != 1 {
		t.Fatalf("paging: %v", l)
	}
	h.must(400, "GET", "/objects?kind=nonsense", masterKey, nil)
	h.must(404, "GET", "/objects/video/unknown", masterKey, nil)
	if d := h.must(200, "GET", "/objects/video/"+v1, masterKey, nil); d["object"].(map[string]any)["id"] != v1 {
		t.Fatalf("detail: %v", d)
	}
	for _, path := range []string{"/objects?kind=video", "/objects/video/" + v1} {
		if r := h.do("GET", path, keyA, nil); r.Status != 401 && r.Status != 403 {
			t.Fatalf("%s with an ordinary key: %d", path, r.Status)
		}
	}
}
