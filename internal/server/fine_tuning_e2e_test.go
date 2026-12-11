package server

import (
	"strings"
	"testing"
	"time"
)

const ftData = `{"messages":[{"role":"user","content":"你好"},{"role":"assistant","content":"您好, 有什么可以帮您"}]}` + "\n"

func (h *harness) awaitFineTune(key, id string) map[string]any {
	h.t.Helper()
	for i := 0; i < 10; i++ {
		m := h.must(200, "GET", "/v1/fine_tuning/jobs/"+id, key, nil)
		if m["status"] == "succeeded" || m["status"] == "failed" || m["status"] == "cancelled" {
			return m
		}
	}
	h.t.Fatal("fine-tuning job never finished")
	return nil
}

func TestFineTuningLifecycleBillingAndRegistration(t *testing.T) {
	h := newObjHarness(t, "", "")
	key, hash := h.genKey(map[string]any{"key_alias": "ft-app"})
	tf := h.uploadFile(key, "obj-a", "fine-tune", ftData)
	vf := h.uploadFile(key, "obj-a", "fine-tune", ftData)

	r := h.do("POST", "/v1/fine_tuning/jobs", key, map[string]any{"model": "obj-a-mini", "training_file": tf, "validation_file": vf, "suffix": "客服",
		"custom_llm_provider": "openai"})
	if r.Status != 200 {
		t.Fatalf("create: %d %s", r.Status, r.Body)
	}
	job := r.JSON(t)
	id := job["id"].(string)
	if job["object"] != "fine_tuning.job" || job["status"] != "validating_files" || !strings.HasPrefix(id, "ftjob-") {
		t.Fatalf("job: %s", r.Body)
	}
	// the model was rewritten to the upstream id of the model group on the account that holds the file
	up, _ := h.mock.LastRequest("/fine_tuning/jobs")
	if up["model"] != "mock-obj-mini" || up["training_file"] != tf || up["custom_llm_provider"] != nil || r.Header.Get("X-Stllm-Model-Group") != "obj-a-mini" {
		t.Fatalf("upstream body: %v headers %v", up, r.Header)
	}
	if ev := h.must(200, "GET", "/v1/fine_tuning/jobs/"+id+"/events?limit=5", key, nil); len(ev["data"].([]any)) != 1 {
		t.Fatalf("events: %v", ev)
	}
	if cp := h.must(200, "GET", "/v1/fine_tuning/jobs/"+id+"/checkpoints", key, nil); len(cp["data"].([]any)) != 1 {
		t.Fatalf("checkpoints: %v", cp)
	}
	// an unfinished job cannot be registered as a model
	h.must(409, "POST", "/fine_tuning/jobs/"+id+"/register", masterKey, map[string]any{"model_name": "kefu-ft"})

	done := h.awaitFineTune(key, id)
	ftModel, _ := done["fine_tuned_model"].(string)
	if done["status"] != "succeeded" || !strings.HasPrefix(ftModel, "ft:mock-obj-mini:") {
		t.Fatalf("finished job: %v", done)
	}
	// trained tokens are recorded once; obj-a-mini has no training price, so the row costs nothing
	row := h.spendRow(hash, "ftjob-"+strings.TrimPrefix(id, "ftjob-"))
	if row["endpoint"] != "fine_tuning" || row["prompt_tokens"].(float64) != 12000 || row["cost"].(float64) != 0 || row["model_group"] != "obj-a-mini" || row["key_alias"] != "ft-app" {
		t.Fatalf("spend row: %v", row)
	}
	h.must(200, "GET", "/v1/fine_tuning/jobs/"+id, key, nil)
	if ids := listIDs(t, h.do("GET", "/v1/fine_tuning/jobs", key, nil)); len(ids) != 1 || ids[0] != id {
		t.Fatalf("list: %v", ids)
	}
	if n := h.countRows(hash, "ftjob-"+strings.TrimPrefix(id, "ftjob-")); n != 1 {
		t.Fatalf("billed %d times", n)
	}

	// The fine-tuned model is not callable by anyone until an administrator registers it.
	if r := h.do("POST", "/v1/chat/completions", key, chatBody(ftModel, "hi")); r.Status == 200 {
		t.Fatalf("the fine-tuned model was exposed automatically: %s", r.Body)
	}
	if r := h.do("POST", "/fine_tuning/jobs/"+id+"/register", key, map[string]any{"model_name": "kefu-ft"}); r.Status != 401 && r.Status != 403 {
		t.Fatalf("an ordinary key registered a model: %d %s", r.Status, r.Body)
	}
	h.must(409, "POST", "/fine_tuning/jobs/"+id+"/register", masterKey, map[string]any{"model_name": "chat-ok"}) // name taken
	reg := h.must(200, "POST", "/fine_tuning/jobs/"+id+"/register", masterKey, map[string]any{"model_name": "kefu-ft",
		"model_info": map[string]any{"input_cost_per_mtok": 5, "output_cost_per_mtok": 7}})
	if reg["fine_tuned_model"] != ftModel || reg["model_name"] != "kefu-ft" {
		t.Fatalf("register: %v", reg)
	}
	restricted, _ := h.genKey(map[string]any{"models": []string{"chat-ok"}})
	if r := h.do("POST", "/v1/chat/completions", restricted, chatBody("kefu-ft", "hi")); r.Status == 200 {
		t.Fatalf("a key without access called the registered model: %s", r.Body)
	}
	allowed, _ := h.genKey(map[string]any{"models": []string{"kefu-ft"}})
	if r := h.do("POST", "/v1/chat/completions", allowed, chatBody("kefu-ft", "hi")); r.Status != 200 {
		t.Fatalf("registered model: %d %s", r.Status, r.Body)
	}
	if got := h.mock.LastBody("/chat/completions"); got["model"] != ftModel {
		t.Fatalf("upstream model of the registered deployment: %v", got["model"])
	}
	// the stored credential is never returned
	if raw := h.do("GET", "/model/info", masterKey, nil); strings.Contains(string(raw.Body), "obj-key") {
		t.Fatalf("model info leaks the credential")
	}
	a := h.auditActions(id)
	if a["fine_tuning.create"] != 1 || a["fine_tuning.register"] != 1 {
		t.Fatalf("audit: %v", a)
	}

	// priced training: obj-a has training_cost_per_mtok 100 → 12000 tokens cost 1.2
	id2 := h.must(200, "POST", "/v1/fine_tuning/jobs", key, map[string]any{"model": "obj-a", "training_file": tf})["id"].(string)
	h.awaitFineTune(key, id2)
	if row := h.spendRow(hash, "ftjob-"+strings.TrimPrefix(id2, "ftjob-")); !near(row["cost"].(float64), 1.2) {
		t.Fatalf("priced training: %v", row)
	}
	// cancel / pause / resume are forwarded and audited
	id3 := h.must(200, "POST", "/v1/fine_tuning/jobs", key, map[string]any{"model": "obj-a", "training_file": tf})["id"].(string)
	if c := h.must(200, "POST", "/v1/fine_tuning/jobs/"+id3+"/cancel", key, nil); c["status"] != "cancelled" {
		t.Fatalf("cancel: %v", c)
	}
	time.Sleep(100 * time.Millisecond)
	if a := h.auditActions(id3); a["fine_tuning.cancel"] != 1 {
		t.Fatalf("audit cancel: %v", a)
	}
	if n := h.countRows(hash, "ftjob-"+strings.TrimPrefix(id3, "ftjob-")); n != 0 {
		t.Fatal("a cancelled job was billed")
	}
}

func TestFineTuningIsolationAndAccess(t *testing.T) {
	h := newObjHarness(t, "", "")
	keyA, _ := h.genKey(nil)
	keyB, _ := h.genKey(nil)
	tfA := h.uploadFile(keyA, "obj-a", "fine-tune", ftData)
	tfB := h.uploadFile(keyB, "obj-a", "fine-tune", ftData)
	id := h.must(200, "POST", "/v1/fine_tuning/jobs", keyA, map[string]any{"model": "obj-a", "training_file": tfA})["id"].(string)

	h.denied(keyB, [][3]any{
		{"GET", "/v1/fine_tuning/jobs/" + id, nil},
		{"POST", "/v1/fine_tuning/jobs/" + id + "/cancel", nil},
		{"POST", "/v1/fine_tuning/jobs/" + id + "/pause", nil},
		{"POST", "/v1/fine_tuning/jobs/" + id + "/resume", nil},
		{"GET", "/v1/fine_tuning/jobs/" + id + "/events", nil},
		{"GET", "/v1/fine_tuning/jobs/" + id + "/checkpoints", nil},
		{"POST", "/v1/fine_tuning/jobs", map[string]any{"model": "obj-a", "training_file": tfA}},                         // A's training file
		{"POST", "/v1/fine_tuning/jobs", map[string]any{"model": "obj-a", "training_file": tfB, "validation_file": tfA}}, // A's validation file
		{"POST", "/v1/fine_tuning/jobs", map[string]any{"model": "obj-a", "training_file": "file-unknown"}},
	})
	if ids := listIDs(t, h.do("GET", "/v1/fine_tuning/jobs", keyB, nil)); len(ids) != 0 {
		t.Fatalf("B's list: %v", ids)
	}
	// required fields
	h.must(400, "POST", "/v1/fine_tuning/jobs", keyB, map[string]any{"training_file": tfB})
	h.must(400, "POST", "/v1/fine_tuning/jobs", keyB, map[string]any{"model": "obj-a"})
	// the model must be one the caller may use ...
	only, _ := h.genKey(map[string]any{"models": []string{"obj-a-mini"}})
	tfOnly := h.uploadFile(only, "obj-a-mini", "fine-tune", ftData)
	if r := h.do("POST", "/v1/fine_tuning/jobs", only, map[string]any{"model": "obj-a", "training_file": tfOnly}); r.Status != 401 && r.Status != 403 {
		t.Fatalf("model access: %d %s", r.Status, r.Body)
	}
	// ... a gateway model, not an upstream id ...
	if r := h.do("POST", "/v1/fine_tuning/jobs", keyB, map[string]any{"model": "mock-obj", "training_file": tfB}); r.Status != 400 {
		t.Fatalf("upstream model id accepted: %d %s", r.Status, r.Body)
	}
	// ... and served from the account that holds the training file
	before := h.mock.Total()
	if r := h.do("POST", "/v1/fine_tuning/jobs", keyB, map[string]any{"model": "obj-b", "training_file": tfB}); r.Status != 400 || !strings.Contains(string(r.Body), "deployment") {
		t.Fatalf("model on another account: %d %s", r.Status, r.Body)
	}
	if h.mock.Total() != before {
		t.Fatal("a refused job reached the upstream")
	}
	// budget
	broke, _ := h.genKey(map[string]any{"max_budget": 0.000001})
	tfBroke := h.uploadFile(broke, "obj-a", "fine-tune", ftData)
	h.must(200, "POST", "/v1/chat/completions", broke, chatBody("chat-ok", "hi"))
	eventually(t, "budget block", func() bool {
		r := h.do("POST", "/v1/fine_tuning/jobs", broke, map[string]any{"model": "obj-a", "training_file": tfBroke})
		return r.Status == 422 || r.Status == 429
	})
	// the registration API is the administrator's, and only for jobs the gateway knows
	h.must(404, "POST", "/fine_tuning/jobs/ftjob-unknown/register", masterKey, map[string]any{"model_name": "x"})
}

func TestFineTuningReconcilerBillsUnpolledJobs(t *testing.T) {
	h := newObjHarness(t, "  object_poll_interval: 40ms\n", "")
	key, hash := h.genKey(nil)
	tf := h.uploadFile(key, "obj-a", "fine-tune", ftData)
	id := h.must(200, "POST", "/v1/fine_tuning/jobs", key, map[string]any{"model": "obj-a", "training_file": tf})["id"].(string)
	if row := h.spendRow(hash, "ftjob-"+strings.TrimPrefix(id, "ftjob-")); !near(row["cost"].(float64), 1.2) {
		t.Fatalf("row: %v", row)
	}
	if ov := h.must(200, "GET", "/objects/ft_job/"+id, masterKey, nil); ov["status"] != "succeeded" || !strings.HasPrefix(ov["result"].(string), "ft:mock-obj:") || ov["tokens"].(float64) != 12000 {
		t.Fatalf("operator view: %v", ov)
	}
}
