package server

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"runtime"
	"strings"
	"testing"
	"time"
)

func videoBody(model, prompt string, kv ...any) map[string]any {
	b := map[string]any{"model": model, "prompt": prompt}
	for i := 0; i+1 < len(kv); i += 2 {
		b[kv[i].(string)] = kv[i+1]
	}
	return b
}

// awaitVideo polls a video until it is completed or failed and returns the last object.
func (h *harness) awaitVideo(key, id string) map[string]any {
	h.t.Helper()
	for i := 0; i < 10; i++ {
		m := h.must(200, "GET", "/v1/videos/"+id, key, nil)
		if m["status"] == "completed" || m["status"] == "failed" {
			return m
		}
	}
	h.t.Fatal("video never finished")
	return nil
}

func TestVideoLifecycleAndBilling(t *testing.T) {
	h := newObjHarness(t, "", "")
	key, hash := h.genKey(map[string]any{"key_alias": "video-app"})
	r := h.do("POST", "/v1/videos", key, videoBody("video-a", "一只蓝色的球缓缓滚动", "seconds", "8", "size", "1280x720",
		"tags", []string{"campaign"}, "metadata", map[string]any{"guardrails": []string{}}))
	if r.Status != 200 {
		t.Fatalf("create: %d %s", r.Status, r.Body)
	}
	v := r.JSON(t)
	id, _ := v["id"].(string)
	if v["object"] != "video" || v["status"] != "queued" || !strings.HasPrefix(id, "video_") {
		t.Fatalf("video object: %s", r.Body)
	}
	if r.Header.Get("X-Stllm-Model-Group") != "video-a" || r.Header.Get("X-Stllm-Deployment-Id") == "" {
		t.Fatalf("headers: %v", r.Header)
	}
	// the upstream got its own model id and none of the gateway's fields
	up, _ := h.mock.LastRequest("/videos")
	if up["model"] != "mock-video" || up["seconds"] != "8" || up["tags"] != nil || up["metadata"] != nil {
		t.Fatalf("upstream body: %v", up)
	}
	if h.mock.Hits("video-key") != 1 {
		t.Fatalf("hits: %d", h.mock.Hits("video-key"))
	}
	// nothing is billed while the job runs
	if m := h.must(200, "GET", "/v1/videos/"+id, key, nil); m["status"] != "in_progress" {
		t.Fatalf("first poll: %v", m)
	}
	time.Sleep(150 * time.Millisecond)
	if n := h.countRows(hash, "video-"+id); n != 0 || h.keySpend(hash) != 0 {
		t.Fatalf("billed before completion: rows=%d spend=%v", n, h.keySpend(hash))
	}
	if m := h.awaitVideo(key, id); m["status"] != "completed" {
		t.Fatalf("final: %v", m)
	}
	// 8 s × 0.8 (the price of 1280x720) + cost_per_request 0.1, once, charged to the creator
	row := h.spendRow(hash, "video-"+id)
	want := 8*0.8 + 0.1
	if !near(row["cost"].(float64), want) || row["endpoint"] != "videos" || row["model_group"] != "video-a" || row["key_alias"] != "video-app" ||
		row["upstream_model"] != "mock-video" {
		t.Fatalf("spend row: %v", row)
	}
	for i := 0; i < 3; i++ { // more polls, a list and a download never bill again
		h.must(200, "GET", "/v1/videos/"+id, key, nil)
	}
	if ids := listIDs(t, h.do("GET", "/v1/videos", key, nil)); len(ids) != 1 || ids[0] != id {
		t.Fatalf("list: %v", ids)
	}
	dl := h.do("GET", "/v1/videos/"+id+"/content", key, nil)
	if dl.Status != 200 || dl.Header.Get("Content-Type") != "video/mp4" || len(dl.Body) != 64<<10 || dl.Header.Get("Content-Disposition") != "attachment" {
		t.Fatalf("content: %d %v len=%d", dl.Status, dl.Header, len(dl.Body))
	}
	if th := h.do("GET", "/v1/videos/"+id+"/content?variant=thumbnail", key, nil); th.Status != 200 || th.Header.Get("Content-Type") != "image/webp" || len(th.Body) != 1024 {
		t.Fatalf("thumbnail: %d %v", th.Status, th.Header)
	}
	eventually(t, "key spend", func() bool { return near(h.keySpend(hash), want) })
	if n := h.countRows(hash, "video-"+id); n != 1 {
		t.Fatalf("video billed %d times", n)
	}
	// the operator's view carries owner, deployment, status and cost
	ov := h.must(200, "GET", "/objects/video/"+id, masterKey, nil)
	if ov["status"] != "completed" || !near(ov["cost"].(float64), want) || ov["seconds"].(float64) != 8 || ov["size"] != "1280x720" ||
		ov["owner"] != "key:"+hash || ov["model_group"] != "video-a" || ov["settled"] != true {
		t.Fatalf("operator view: %v", ov)
	}
	// delete
	if d := h.must(200, "DELETE", "/v1/videos/"+id, key, nil); d["deleted"] != true {
		t.Fatalf("delete: %v", d)
	}
	h.must(404, "GET", "/v1/videos/"+id, key, nil)
	if ids := listIDs(t, h.do("GET", "/v1/videos", key, nil)); len(ids) != 0 {
		t.Fatalf("list after delete: %v", ids)
	}
	if a := h.auditActions(id); a["video.create"] != 1 || a["video.delete"] != 1 {
		t.Fatalf("audit: %v", a)
	}
}

func TestVideoPricingVariants(t *testing.T) {
	h := newObjHarness(t, "", "")
	key, hash := h.genKey(nil)
	// no size-specific price: the per-second price; the duration comes from the finished job
	id1 := h.must(200, "POST", "/v1/videos", key, videoBody("video-a", "a", "seconds", "4"))["id"].(string)
	h.awaitVideo(key, id1)
	if row := h.spendRow(hash, "video-"+id1); !near(row["cost"].(float64), 4*0.5+0.1) {
		t.Fatalf("per-second: %v", row["cost"])
	}
	// a 1080p size is priced by its resolution class
	id2 := h.must(200, "POST", "/v1/videos", key, videoBody("video-a", "a", "seconds", "4", "size", "1920x1080"))["id"].(string)
	h.awaitVideo(key, id2)
	if row := h.spendRow(hash, "video-"+id2); !near(row["cost"].(float64), 4*2+0.1) {
		t.Fatalf("1080p: %v", row["cost"])
	}
	// LiteLLM's output_cost_per_video_per_second is a USD price
	id3 := h.must(200, "POST", "/v1/videos", key, videoBody("video-usd", "a", "seconds", 12))["id"].(string)
	h.awaitVideo(key, id3)
	usd := h.app.cfg.Load().General.USDToCNY
	if row := h.spendRow(hash, "video-"+id3); !near(row["cost"].(float64), 12*0.1*usd) {
		t.Fatalf("usd: %v (rate %v)", row["cost"], usd)
	}
	// an upstream that echoes neither seconds nor size (the shape TokenJet answered with): the requested values price the job
	bare := h.must(200, "POST", "/v1/videos", key, videoBody("video-bare", "a", "seconds", "5", "size", "1280x720"))
	id5 := bare["id"].(string)
	if !strings.HasPrefix(id5, "task_") || bare["seconds"] != nil {
		t.Fatalf("bare job: %v", bare)
	}
	h.awaitVideo(key, id5)
	if row := h.spendRow(hash, "video-"+id5); !near(row["cost"].(float64), 5*0.2) {
		t.Fatalf("bare: %v", row["cost"])
	}
	// the router retries the create on the next deployment; the job is pinned to and priced by the one that took it
	r := h.do("POST", "/v1/videos", key, videoBody("video-lb", "a"))
	if r.Status != 200 || r.Header.Get("X-Stllm-Attempts") == "1" {
		t.Fatalf("lb create: %d %s attempts=%s", r.Status, r.Body, r.Header.Get("X-Stllm-Attempts"))
	}
	id4 := r.JSON(t)["id"].(string)
	before := h.mock.Hits("fail-500")
	h.awaitVideo(key, id4)
	if h.mock.Hits("fail-500") != before {
		t.Fatal("follow-up calls were not pinned to the deployment holding the job")
	}
	if row := h.spendRow(hash, "video-"+id4); !near(row["cost"].(float64), 3) {
		t.Fatalf("flat per-video price: %v", row["cost"])
	}
}

func TestVideoFailedJobIsNotBilled(t *testing.T) {
	h := newObjHarness(t, "", "")
	key, hash := h.genKey(nil)
	id := h.must(200, "POST", "/v1/videos", key, videoBody("video-fail", "a"))["id"].(string)
	if m := h.awaitVideo(key, id); m["status"] != "failed" {
		t.Fatalf("status: %v", m)
	}
	h.must(200, "GET", "/v1/videos/"+id, key, nil)
	time.Sleep(200 * time.Millisecond)
	if n := h.countRows(hash, "video-"+id); n != 0 || h.keySpend(hash) != 0 {
		t.Fatalf("a failed job was billed: rows=%d spend=%v", n, h.keySpend(hash))
	}
	if ov := h.must(200, "GET", "/objects/video/"+id, masterKey, nil); ov["status"] != "failed" || ov["settled"] != true || ov["cost"].(float64) != 0 {
		t.Fatalf("operator view: %v", ov)
	}
}

// A caller that submits a job and never looks at it again is still billed: the gateway polls the job itself.
func TestVideoReconcilerBillsUnpolledJobs(t *testing.T) {
	h := newObjHarness(t, "  object_poll_interval: 40ms\n", "")
	key, hash := h.genKey(nil)
	id := h.must(200, "POST", "/v1/videos", key, videoBody("video-a", "a", "seconds", "4"))["id"].(string)
	row := h.spendRow(hash, "video-"+id) // no client poll at all
	if !near(row["cost"].(float64), 4*0.5+0.1) {
		t.Fatalf("cost: %v", row)
	}
	eventually(t, "budget counters", func() bool { return near(h.keySpend(hash), 2.1) })
	polls := h.mock.Hits("video-key")
	time.Sleep(200 * time.Millisecond)
	if h.mock.Hits("video-key") != polls {
		t.Fatal("the reconciler keeps polling a settled job")
	}
	if n := h.countRows(hash, "video-"+id); n != 1 {
		t.Fatalf("billed %d times", n)
	}
}

func TestVideoTenantIsolation(t *testing.T) {
	h := newObjHarness(t, "", "")
	h.ok("POST", "/team/new", masterKey, map[string]any{"team_id": "t1"})
	keyA, _ := h.genKey(map[string]any{"team_id": "t1"})
	keyA2, _ := h.genKey(map[string]any{"team_id": "t1"})
	keyB, _ := h.genKey(nil)
	id := h.must(200, "POST", "/v1/videos", keyA, videoBody("video-a", "a"))["id"].(string)
	h.awaitVideo(keyA, id)

	h.denied(keyB, [][3]any{
		{"GET", "/v1/videos/" + id, nil},
		{"DELETE", "/v1/videos/" + id, nil},
		{"GET", "/v1/videos/" + id + "/content", nil},
		{"POST", "/v1/videos/" + id + "/remix", map[string]any{"prompt": "x"}},
		{"POST", "/v1/videos/edits", map[string]any{"prompt": "x", "video": map[string]any{"id": id}}},
		{"POST", "/v1/videos/extensions", map[string]any{"prompt": "x", "seconds": "4", "video": map[string]any{"id": id}}},
		{"GET", "/v1/videos/video_does_not_exist", nil},
		{"GET", "/v1/videos/..%2F..%2Ffiles", nil},
	})
	if ids := listIDs(t, h.do("GET", "/v1/videos", keyB, nil)); len(ids) != 0 {
		t.Fatalf("another tenant's list: %v", ids)
	}
	// a file referenced by id in a video request must be the caller's own
	fidA := h.uploadFile(keyA, "video-a", "vision", "png")
	h.denied(keyB, [][3]any{
		{"POST", "/v1/videos", videoBody("video-a", "x", "input_reference", map[string]any{"file_id": fidA})},
		{"POST", "/v1/ocr", map[string]any{"model": "ocr", "document": map[string]any{"type": "file", "file_id": fidA}}},
	})
	h.must(200, "POST", "/v1/videos", keyA, videoBody("video-a", "x", "input_reference", map[string]any{"file_id": fidA}))
	// the upstream's own list returns every tenant's jobs; the gateway never forwards it
	idB := h.must(200, "POST", "/v1/videos", keyB, videoBody("video-a", "b"))["id"].(string)
	if ids := listIDs(t, h.do("GET", "/v1/videos", keyB, nil)); len(ids) != 1 || ids[0] != idB {
		t.Fatalf("B's list: %v", ids)
	}
	// a team mate shares the team's objects; the master key sees everything
	h.must(200, "GET", "/v1/videos/"+id, keyA2, nil)
	if ids := listIDs(t, h.do("GET", "/v1/videos", masterKey, nil)); len(ids) != 3 {
		t.Fatalf("master list: %v", ids)
	}
	// a remix belongs to the caller and is billed like any job
	rm := h.must(200, "POST", "/v1/videos/"+id+"/remix", keyA2, map[string]any{"prompt": "换成红色"})
	rid := rm["id"].(string)
	if rm["remixed_from_video_id"] != id {
		t.Fatalf("remix: %v", rm)
	}
	h.must(404, "GET", "/v1/videos/"+rid, keyB, nil)
	h.awaitVideo(keyA, rid)
	if ov := h.must(200, "GET", "/objects/video/"+rid, masterKey, nil); ov["source"] != id || ov["cost"].(float64) <= 0 || ov["owner"] != "team:t1" {
		t.Fatalf("remix view: %v", ov)
	}
}

func TestVideoAccessBudgetResidencyGuardrails(t *testing.T) {
	h := newObjHarness(t, "", `
guardrails:
  - { name: words, type: keyword, stage: input, action: block, keywords: [绝密项目] }
  - { name: pii, type: pii, stage: input, action: mask, entities: [phone] }
`)
	// model access
	restricted, _ := h.genKey(map[string]any{"models": []string{"chat-ok"}})
	if r := h.do("POST", "/v1/videos", restricted, videoBody("video-a", "a")); r.Status != 401 && r.Status != 403 {
		t.Fatalf("model access: %d %s", r.Status, r.Body)
	}
	key, _ := h.genKey(nil)
	// required fields, unknown model
	h.must(400, "POST", "/v1/videos", key, map[string]any{"prompt": "a"})
	h.must(400, "POST", "/v1/videos", key, map[string]any{"model": "video-a"})
	h.must(400, "POST", "/v1/videos", key, videoBody("no-such-model", "a"))
	// endpoint gating by model capability, both ways
	if r := h.do("POST", "/v1/videos", key, videoBody("embed", "a")); r.Status != 400 || !strings.Contains(string(r.Body), "/v1/videos is not supported by model=embed") {
		t.Fatalf("gating: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("video-a", "hi")); r.Status != 400 || !strings.Contains(string(r.Body), "Supported endpoints: /v1/videos") {
		t.Fatalf("gating of a video model: %d %s", r.Status, r.Body)
	}
	// guardrails on the prompt: blocked before any upstream call, masked text is what the upstream sees
	before := h.mock.Total()
	if r := h.do("POST", "/v1/videos", key, videoBody("video-a", "为绝密项目制作宣传片")); r.Status != 400 || !strings.Contains(strings.ToLower(string(r.Body)), "content blocked") {
		t.Fatalf("guardrail: %d %s", r.Status, r.Body)
	}
	if h.mock.Total() != before {
		t.Fatal("a blocked prompt reached the upstream")
	}
	h.must(200, "POST", "/v1/videos", key, videoBody("video-a", "联系电话13812345678"))
	if up, _ := h.mock.LastRequest("/videos"); strings.Contains(up["prompt"].(string), "13812345678") {
		t.Fatalf("unmasked prompt upstream: %v", up)
	}
	// budget
	broke, hashBroke := h.genKey(map[string]any{"max_budget": 1.0})
	id := h.must(200, "POST", "/v1/videos", broke, videoBody("video-a", "a", "seconds", "4"))["id"].(string)
	h.awaitVideo(broke, id)
	eventually(t, "spend", func() bool { return h.keySpend(hashBroke) > 1 })
	if r := h.blockedVideo(broke); r.Status != 422 && r.Status != 429 {
		t.Fatalf("over budget: %d %s", r.Status, r.Body)
	}
	// data residency: a cn_only key cannot create on, nor read from, a deployment abroad
	cn, _ := h.genKey(map[string]any{"cn_only": true})
	if r := h.do("POST", "/v1/videos", cn, videoBody("video-global", "a")); r.Status == 200 {
		t.Fatalf("residency: %d %s", r.Status, r.Body)
	}
	// rate limit
	rl, _ := h.genKey(map[string]any{"rpm_limit": 1})
	h.must(200, "POST", "/v1/videos", rl, videoBody("video-a", "a"))
	h.must(429, "POST", "/v1/videos", rl, videoBody("video-a", "a"))
	// unauthenticated
	if r := h.do("POST", "/v1/videos", "sk-wrong", videoBody("video-a", "a")); r.Status != 401 {
		t.Fatalf("auth: %d", r.Status)
	}
	h.must(401, "GET", "/v1/videos", "", nil)
}

// blockedVideo retries until the budget cache notices the spend.
func (h *harness) blockedVideo(key string) resp {
	var r resp
	for i := 0; i < 40; i++ {
		if r = h.do("POST", "/v1/videos", key, videoBody("video-a", "a")); r.Status != 200 {
			return r
		}
		time.Sleep(50 * time.Millisecond)
	}
	return r
}

// A multipart create carries an input_reference file: it is streamed to the upstream with the model rewritten.
func TestVideoMultipartCreate(t *testing.T) {
	h := newObjHarness(t, "", "")
	key, _ := h.genKey(nil)
	ref := strings.Repeat("\x89PNG-not-really", 40000)
	r := h.form(key, "/v1/videos", []formPart{{"model", "video-a", ""}, {"prompt", "让图片动起来", ""}, {"seconds", "4", ""}, {"size", "1280x720", ""},
		{"guardrails", "[]", ""}, {"input_reference", ref, "ref.png"}})
	if r.Status != 200 {
		t.Fatalf("multipart create: %d %s", r.Status, r.Body)
	}
	up, hdr := h.mock.LastRequest("/videos")
	file, _ := up["input_reference"].(map[string]any)
	if up["model"] != "mock-video" || up["prompt"] != "让图片动起来" || up["guardrails"] != nil || file["filename"] != "ref.png" || file["bytes"].(int64) != int64(len(ref)) {
		t.Fatalf("upstream form: %v", up)
	}
	if !strings.HasPrefix(hdr.Get("Content-Type"), "multipart/form-data") {
		t.Fatalf("content type: %s", hdr.Get("Content-Type"))
	}
	id := r.JSON(t)["id"].(string)
	if ov := h.must(200, "GET", "/objects/video/"+id, masterKey, nil); ov["seconds"].(float64) != 4 || ov["size"] != "1280x720" {
		t.Fatalf("recorded request: %v", ov)
	}
}

// A large video is relayed as it arrives: the client sees the first bytes while the upstream is still sending,
// and the gateway never holds the body.
func TestVideoContentIsStreamed(t *testing.T) {
	h := newObjHarness(t, "", "")
	key, _ := h.genKey(nil)
	id := h.must(200, "POST", "/v1/videos", key, videoBody("video-a", "a"))["id"].(string)
	h.awaitVideo(key, id)
	const size = 96 << 20
	h.mock.SetVideoBytes(size)

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	req, _ := http.NewRequest("GET", h.gw.URL+"/v1/videos/"+id+"/content", nil)
	req.Header.Set("Authorization", "Bearer "+key)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || res.Header.Get("Content-Length") != "100663296" {
		t.Fatalf("status %d headers %v", res.StatusCode, res.Header)
	}
	// read 1 MiB, then check that the upstream has not been drained into the gateway
	head := make([]byte, 1<<20)
	if _, err := io.ReadFull(res.Body, head); err != nil {
		t.Fatal(err)
	}
	if served := h.mock.ServedBytes(); served >= size {
		t.Fatalf("the gateway buffered the whole body: upstream already sent %d bytes", served)
	}
	sum := sha256.New()
	sum.Write(head)
	n, err := io.Copy(sum, res.Body)
	if err != nil || n+int64(len(head)) != size {
		t.Fatalf("download: %d bytes, %v", n+int64(len(head)), err)
	}
	runtime.ReadMemStats(&after)
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > size/2 {
		t.Fatalf("download allocated %d MiB for a %d MiB body", allocated>>20, size>>20)
	}
	want := sha256.New()
	chunk := []byte("mockmp4\x00")
	for i := 0; i < size/len(chunk); i++ {
		want.Write(chunk)
	}
	if hex.EncodeToString(sum.Sum(nil)) != hex.EncodeToString(want.Sum(nil)) {
		t.Fatal("content was altered in transit")
	}
	// content of a job that is not ready: the upstream's error is passed on
	id2 := h.must(200, "POST", "/v1/videos", key, videoBody("video-a", "a"))["id"].(string)
	if r := h.do("GET", "/v1/videos/"+id2+"/content", key, nil); r.Status != 400 {
		t.Fatalf("not ready: %d %s", r.Status, r.Body)
	}
}

// Many concurrent observers of a finished job (client polls, list, download, the reconciler) bill it once.
func TestVideoConcurrentObserversBillOnce(t *testing.T) {
	h := newObjHarness(t, "  object_poll_interval: 20ms\n", "")
	key, hash := h.genKey(nil)
	var ids []string
	for i := 0; i < 4; i++ {
		ids = append(ids, h.must(200, "POST", "/v1/videos", key, videoBody("video-a", "a", "seconds", "4"))["id"].(string))
	}
	done := make(chan struct{})
	for w := 0; w < 12; w++ {
		go func(w int) {
			defer func() { done <- struct{}{} }()
			for i := 0; i < 6; i++ {
				switch w % 3 {
				case 0:
					h.do("GET", "/v1/videos/"+ids[i%len(ids)], key, nil)
				case 1:
					h.do("GET", "/v1/videos", key, nil)
				default:
					h.do("GET", "/v1/videos/"+ids[i%len(ids)]+"/content", key, nil)
				}
			}
		}(w)
	}
	for w := 0; w < 12; w++ {
		<-done
	}
	for _, id := range ids {
		h.spendRow(hash, "video-"+id)
	}
	time.Sleep(200 * time.Millisecond)
	for _, id := range ids {
		if n := h.countRows(hash, "video-"+id); n != 1 {
			t.Fatalf("video %s billed %d times", id, n)
		}
	}
	eventually(t, "key spend", func() bool { return near(h.keySpend(hash), 4*2.1) })
}
