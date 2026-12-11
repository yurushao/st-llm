package server

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func (h *harness) awaitRun(key, thread, run string) map[string]any {
	h.t.Helper()
	for i := 0; i < 10; i++ {
		m := h.must(200, "GET", "/v1/threads/"+thread+"/runs/"+run, key, nil)
		switch m["status"] {
		case "completed", "failed", "cancelled", "requires_action":
			return m
		}
	}
	h.t.Fatal("run never finished")
	return nil
}

func runRowID(run string) string { return "run-" + strings.TrimPrefix(run, "run_") }

func TestAssistantsThreadsRunsLifecycle(t *testing.T) {
	h := newObjHarness(t, "", "")
	key, hash := h.genKey(map[string]any{"key_alias": "asst-app"})

	r := h.do("POST", "/v1/assistants", key, map[string]any{"model": "obj-a", "name": "客服助手", "instructions": "你是客服", "metadata": map[string]any{"k": "v"}})
	if r.Status != 200 {
		t.Fatalf("create assistant: %d %s", r.Status, r.Body)
	}
	asst := r.JSON(t)
	aid := asst["id"].(string)
	up, hdr := h.mock.LastRequest("/assistants")
	if asst["object"] != "assistant" || up["model"] != "mock-obj" || hdr.Get("OpenAI-Beta") != "assistants=v2" || r.Header.Get("X-Stllm-Model-Group") != "obj-a" {
		t.Fatalf("assistant: %s upstream %v beta=%q", r.Body, up, hdr.Get("OpenAI-Beta"))
	}
	if g := h.must(200, "GET", "/v1/assistants/"+aid, key, nil); g["name"] != "客服助手" {
		t.Fatalf("retrieve: %v", g)
	}
	if m := h.must(200, "POST", "/v1/assistants/"+aid, key, map[string]any{"instructions": "你是资深客服"}); m["instructions"] != "你是资深客服" {
		t.Fatalf("modify: %v", m)
	}
	if ids := listIDs(t, h.do("GET", "/v1/assistants", key, nil)); len(ids) != 1 || ids[0] != aid {
		t.Fatalf("list: %v", ids)
	}

	// a thread without any hint is created where the caller's assistants live
	tr := h.do("POST", "/v1/threads", key, map[string]any{"messages": []any{map[string]any{"role": "user", "content": "我的订单到哪了"}}}, "OpenAI-Beta", "assistants=v2,custom")
	if tr.Status != 200 || tr.Header.Get("X-Stllm-Model-Group") != "obj-a" {
		t.Fatalf("create thread: %d %s", tr.Status, tr.Body)
	}
	tid := tr.JSON(t)["id"].(string)
	if _, hdr := h.mock.LastRequest("/threads"); hdr.Get("OpenAI-Beta") != "assistants=v2,custom" {
		t.Fatalf("the client's OpenAI-Beta header was not passed on: %q", hdr.Get("OpenAI-Beta"))
	}
	h.must(200, "GET", "/v1/threads/"+tid, key, nil)
	h.must(200, "POST", "/v1/threads/"+tid, key, map[string]any{"metadata": map[string]any{"a": "b"}})
	msg := h.must(200, "POST", "/v1/threads/"+tid+"/messages", key, map[string]any{"role": "user", "content": "请尽快处理"})
	mid := msg["id"].(string)
	h.must(200, "GET", "/v1/threads/"+tid+"/messages/"+mid, key, nil)
	h.must(200, "POST", "/v1/threads/"+tid+"/messages/"+mid, key, map[string]any{"metadata": map[string]any{"x": "y"}})

	// a polled run: billed once when it completes, with the assistant's model price
	run := h.must(200, "POST", "/v1/threads/"+tid+"/runs", key, map[string]any{"assistant_id": aid})
	rid := run["id"].(string)
	if run["object"] != "thread.run" || run["status"] != "queued" {
		t.Fatalf("run: %v", run)
	}
	time.Sleep(100 * time.Millisecond)
	if n := h.countRows(hash, runRowID(rid)); n != 0 {
		t.Fatal("billed before the run ended")
	}
	done := h.awaitRun(key, tid, rid)
	usage := done["usage"].(map[string]any)
	pt, ct := usage["prompt_tokens"].(float64), usage["completion_tokens"].(float64)
	row := h.spendRow(hash, runRowID(rid))
	want := (pt*1000 + ct*2000) / 1e6
	if done["status"] != "completed" || row["endpoint"] != "threads" || row["prompt_tokens"].(float64) != pt || row["completion_tokens"].(float64) != ct ||
		!near(row["cost"].(float64), want) || row["model_group"] != "obj-a" || row["key_alias"] != "asst-app" {
		t.Fatalf("run %v row %v want cost %v", done, row, want)
	}
	h.must(200, "GET", "/v1/threads/"+tid+"/runs/"+rid, key, nil)
	if ids := listIDs(t, h.do("GET", "/v1/threads/"+tid+"/runs", key, nil)); len(ids) != 1 {
		t.Fatalf("runs: %v", ids)
	}
	steps := h.must(200, "GET", "/v1/threads/"+tid+"/runs/"+rid+"/steps", key, nil)["data"].([]any)
	h.must(200, "GET", "/v1/threads/"+tid+"/runs/"+rid+"/steps/"+steps[0].(map[string]any)["id"].(string), key, nil)
	msgs := h.must(200, "GET", "/v1/threads/"+tid+"/messages?order=asc&limit=20", key, nil)["data"].([]any)
	if len(msgs) != 3 || msgs[2].(map[string]any)["role"] != "assistant" {
		t.Fatalf("messages: %v", msgs)
	}
	if n := h.countRows(hash, runRowID(rid)); n != 1 {
		t.Fatalf("run billed %d times", n)
	}
	eventually(t, "key spend", func() bool { return near(h.keySpend(hash), want) })

	// a run may override the model: access-checked, rewritten, and priced with that model's price list
	run2 := h.must(200, "POST", "/v1/threads/"+tid+"/runs", key, map[string]any{"assistant_id": aid, "model": "obj-a-mini", "additional_instructions": "简短"})
	if up, _ := h.mock.LastRequest("/threads/{id}/runs"); up["model"] != "mock-obj-mini" {
		t.Fatalf("run model override upstream: %v", up)
	}
	done2 := h.awaitRun(key, tid, run2["id"].(string))
	u2 := done2["usage"].(map[string]any)
	if row := h.spendRow(hash, runRowID(run2["id"].(string))); !near(row["cost"].(float64), (u2["prompt_tokens"].(float64)*10+u2["completion_tokens"].(float64)*20)/1e6) || row["model_group"] != "obj-a-mini" {
		t.Fatalf("override row: %v", row)
	}

	// delete
	if d := h.must(200, "DELETE", "/v1/threads/"+tid+"/messages/"+mid, key, nil); d["deleted"] != true {
		t.Fatalf("delete message: %v", d)
	}
	h.must(200, "DELETE", "/v1/threads/"+tid, key, nil)
	h.must(404, "GET", "/v1/threads/"+tid, key, nil)
	h.must(200, "DELETE", "/v1/assistants/"+aid, key, nil)
	h.must(404, "GET", "/v1/assistants/"+aid, key, nil)
	if a := h.auditActions(aid); a["assistant.create"] != 1 || a["assistant.update"] != 1 || a["assistant.delete"] != 1 {
		t.Fatalf("audit assistant: %v", a)
	}
	if a := h.auditActions(tid); a["thread.create"] != 1 || a["thread.run.create"] != 2 || a["thread.delete"] != 1 {
		t.Fatalf("audit thread: %v", a)
	}
}

func TestAssistantRunStreamingAndToolOutputs(t *testing.T) {
	h := newObjHarness(t, "", "")
	key, hash := h.genKey(nil)
	aid := h.must(200, "POST", "/v1/assistants", key, map[string]any{"model": "obj-a", "tools": []any{
		map[string]any{"type": "function", "function": map[string]any{"name": "lookup", "parameters": map[string]any{"type": "object",
			"properties": map[string]any{"file_id": map[string]any{"type": "string"}}}}}}})["id"].(string)
	tid := h.must(200, "POST", "/v1/threads", key, map[string]any{})["id"].(string)
	h.must(200, "POST", "/v1/threads/"+tid+"/messages", key, map[string]any{"role": "user", "content": "你好"})

	// streamed run: the events are relayed unchanged and the run is billed from its terminal event
	r := h.do("POST", "/v1/threads/"+tid+"/runs", key, map[string]any{"assistant_id": aid, "stream": true})
	if r.Status != 200 || !strings.HasPrefix(r.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("stream: %d %v %s", r.Status, r.Header, r.Body)
	}
	evs := parseSSE(t, r.Body)
	var names []string
	var rid, text string
	for _, e := range evs {
		names = append(names, e.Event)
		if e.Event == "thread.run.created" {
			rid = h.jsonOf(e.Data)["id"].(string)
		}
		if e.Event == "thread.message.delta" {
			d := h.jsonOf(e.Data)["delta"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(map[string]any)
			text += d["value"].(string)
		}
	}
	joined := strings.Join(names, ",")
	if !strings.HasPrefix(joined, "thread.run.created,thread.run.queued,thread.run.in_progress,thread.message.created,thread.message.delta") ||
		!strings.HasSuffix(joined, "thread.message.completed,thread.run.completed,done") || evs[len(evs)-1].Data != "[DONE]" || !strings.Contains(text, "mock assistant reply to: 你好") {
		t.Fatalf("events: %s text=%q", joined, text)
	}
	row := h.spendRow(hash, runRowID(rid))
	if row["cost"].(float64) <= 0 || row["total_tokens"].(float64) <= 0 {
		t.Fatalf("streamed run row: %v", row)
	}
	h.must(200, "GET", "/v1/threads/"+tid+"/runs/"+rid, key, nil) // the run of a stream is the caller's to read later
	if n := h.countRows(hash, runRowID(rid)); n != 1 {
		t.Fatalf("streamed run billed %d times", n)
	}

	// tool calling: requires_action is not the end; the run is billed after the outputs were submitted
	h.must(200, "POST", "/v1/threads/"+tid+"/messages", key, map[string]any{"role": "user", "content": "please use tool"})
	run := h.must(200, "POST", "/v1/threads/"+tid+"/runs", key, map[string]any{"assistant_id": aid})
	rid2 := run["id"].(string)
	wait := h.awaitRun(key, tid, rid2)
	if wait["status"] != "requires_action" {
		t.Fatalf("expected requires_action: %v", wait)
	}
	call := wait["required_action"].(map[string]any)["submit_tool_outputs"].(map[string]any)["tool_calls"].([]any)[0].(map[string]any)
	time.Sleep(100 * time.Millisecond)
	if n := h.countRows(hash, runRowID(rid2)); n != 0 {
		t.Fatal("a run waiting for tool outputs was billed")
	}
	sub := h.must(200, "POST", "/v1/threads/"+tid+"/runs/"+rid2+"/submit_tool_outputs", key, map[string]any{
		"tool_outputs": []any{map[string]any{"tool_call_id": call["id"], "output": "订单已发货"}}})
	if sub["status"] != "queued" {
		t.Fatalf("submit: %v", sub)
	}
	if fin := h.awaitRun(key, tid, rid2); fin["status"] != "completed" {
		t.Fatalf("after tool outputs: %v", fin)
	}
	h.spendRow(hash, runRowID(rid2))

	// the same with streamed tool outputs
	h.must(200, "POST", "/v1/threads/"+tid+"/messages", key, map[string]any{"role": "user", "content": "use tool again"})
	rid3 := h.must(200, "POST", "/v1/threads/"+tid+"/runs", key, map[string]any{"assistant_id": aid})["id"].(string)
	w3 := h.awaitRun(key, tid, rid3)
	call3 := w3["required_action"].(map[string]any)["submit_tool_outputs"].(map[string]any)["tool_calls"].([]any)[0].(map[string]any)
	sr := h.do("POST", "/v1/threads/"+tid+"/runs/"+rid3+"/submit_tool_outputs", key, map[string]any{"stream": true,
		"tool_outputs": []any{map[string]any{"tool_call_id": call3["id"], "output": "ok"}}})
	if sr.Status != 200 || !strings.Contains(string(sr.Body), "event: thread.run.completed") || !strings.Contains(string(sr.Body), "event: done") {
		t.Fatalf("streamed submit: %d %s", sr.Status, sr.Body)
	}
	h.spendRow(hash, runRowID(rid3))

	// create a thread and run it in one call (streamed and not): thread and run become the caller's
	cr := h.must(200, "POST", "/v1/threads/runs", key, map[string]any{"assistant_id": aid, "thread": map[string]any{
		"messages": []any{map[string]any{"role": "user", "content": "一步到位"}}}})
	tid2, rid4 := cr["thread_id"].(string), cr["id"].(string)
	h.awaitRun(key, tid2, rid4)
	h.spendRow(hash, runRowID(rid4))
	h.must(200, "GET", "/v1/threads/"+tid2, key, nil)
	cs := h.do("POST", "/v1/threads/runs", key, map[string]any{"assistant_id": aid, "stream": true, "thread": map[string]any{
		"messages": []any{map[string]any{"role": "user", "content": "流式一步到位"}}}})
	var tid3 string
	for _, e := range parseSSE(t, cs.Body) {
		if e.Event == "thread.run.completed" {
			tid3 = h.jsonOf(e.Data)["thread_id"].(string)
		}
	}
	if cs.Status != 200 || tid3 == "" {
		t.Fatalf("streamed thread-and-run: %d %s", cs.Status, cs.Body)
	}
	h.must(200, "GET", "/v1/threads/"+tid3+"/messages", key, nil)

	// cancel is forwarded
	h.must(200, "POST", "/v1/threads/"+tid+"/messages", key, map[string]any{"role": "user", "content": "算了"})
	rid5 := h.must(200, "POST", "/v1/threads/"+tid+"/runs", key, map[string]any{"assistant_id": aid})["id"].(string)
	if c := h.must(200, "POST", "/v1/threads/"+tid+"/runs/"+rid5+"/cancel", key, nil); c["status"] != "cancelled" {
		t.Fatalf("cancel: %v", c)
	}
}

func (h *harness) jsonOf(s string) map[string]any {
	h.t.Helper()
	return resp{Body: []byte(s)}.JSON(h.t)
}

func TestAssistantsTenantIsolation(t *testing.T) {
	h := newObjHarness(t, "", "")
	keyA, _ := h.genKey(nil)
	keyB, hashB := h.genKey(nil)
	aidA := h.must(200, "POST", "/v1/assistants", keyA, map[string]any{"model": "obj-a"})["id"].(string)
	tidA := h.must(200, "POST", "/v1/threads", keyA, map[string]any{"messages": []any{map[string]any{"role": "user", "content": "A 的私密对话"}}})["id"].(string)
	midA := h.must(200, "POST", "/v1/threads/"+tidA+"/messages", keyA, map[string]any{"role": "user", "content": "更多"})["id"].(string)
	ridA := h.must(200, "POST", "/v1/threads/"+tidA+"/runs", keyA, map[string]any{"assistant_id": aidA})["id"].(string)
	fidA := h.uploadFile(keyA, "obj-a", "assistants", kbText)
	vsA := h.must(200, "POST", "/v1/vector_stores", keyA, map[string]any{"file_ids": []string{fidA}})["id"].(string)

	aidB := h.must(200, "POST", "/v1/assistants", keyB, map[string]any{"model": "obj-a"})["id"].(string)
	tidB := h.must(200, "POST", "/v1/threads", keyB, map[string]any{})["id"].(string)

	h.denied(keyB, [][3]any{
		{"GET", "/v1/assistants/" + aidA, nil},
		{"POST", "/v1/assistants/" + aidA, map[string]any{"instructions": "pwned"}},
		{"DELETE", "/v1/assistants/" + aidA, nil},
		{"GET", "/v1/threads/" + tidA, nil},
		{"POST", "/v1/threads/" + tidA, map[string]any{"metadata": map[string]any{}}},
		{"DELETE", "/v1/threads/" + tidA, nil},
		{"GET", "/v1/threads/" + tidA + "/messages", nil},
		{"POST", "/v1/threads/" + tidA + "/messages", map[string]any{"role": "user", "content": "x"}},
		{"GET", "/v1/threads/" + tidA + "/messages/" + midA, nil},
		{"DELETE", "/v1/threads/" + tidA + "/messages/" + midA, nil},
		{"GET", "/v1/threads/" + tidA + "/runs", nil},
		{"GET", "/v1/threads/" + tidA + "/runs/" + ridA, nil},
		{"POST", "/v1/threads/" + tidA + "/runs/" + ridA + "/cancel", nil},
		{"POST", "/v1/threads/" + tidA + "/runs/" + ridA + "/submit_tool_outputs", map[string]any{"tool_outputs": []any{}}},
		{"GET", "/v1/threads/" + tidA + "/runs/" + ridA + "/steps", nil},
		{"POST", "/v1/threads/" + tidA + "/runs", map[string]any{"assistant_id": aidB}}, // A's thread
		{"POST", "/v1/threads/" + tidB + "/runs", map[string]any{"assistant_id": aidA}}, // A's assistant on B's thread
		{"POST", "/v1/threads/runs", map[string]any{"assistant_id": aidA, "thread": map[string]any{}}},
		// references to A's files and vector stores, wherever the API accepts them
		{"POST", "/v1/assistants", map[string]any{"model": "obj-a", "tool_resources": map[string]any{"file_search": map[string]any{"vector_store_ids": []string{vsA}}}}},
		{"POST", "/v1/assistants", map[string]any{"model": "obj-a", "tool_resources": map[string]any{"code_interpreter": map[string]any{"file_ids": []string{fidA}}}}},
		{"POST", "/v1/assistants/" + aidB, map[string]any{"tool_resources": map[string]any{"file_search": map[string]any{"vector_store_ids": []string{vsA}}}}},
		{"POST", "/v1/threads", map[string]any{"tool_resources": map[string]any{"file_search": map[string]any{"vector_stores": []any{map[string]any{"file_ids": []string{fidA}}}}}}},
		{"POST", "/v1/threads", map[string]any{"messages": []any{map[string]any{"role": "user", "content": "x", "attachments": []any{map[string]any{"file_id": fidA}}}}}},
		{"POST", "/v1/threads/" + tidB + "/messages", map[string]any{"role": "user", "content": []any{map[string]any{"type": "image_file", "image_file": map[string]any{"file_id": fidA}}}}},
		{"POST", "/v1/threads/" + tidB + "/runs", map[string]any{"assistant_id": aidB, "additional_messages": []any{map[string]any{"role": "user", "content": "x", "attachments": []any{map[string]any{"file_id": fidA}}}}}},
	})
	// a message id of A's thread does not open through B's thread either (the upstream scopes messages by thread)
	if r := h.do("GET", "/v1/threads/"+tidB+"/messages/"+midA, keyB, nil); r.Status != 404 {
		t.Fatalf("message through another thread: %d %s", r.Status, r.Body)
	}
	if r := h.do("GET", "/v1/threads/"+tidB+"/runs/"+ridA, keyB, nil); r.Status != 404 {
		t.Fatalf("run through another thread: %d %s", r.Status, r.Body)
	}
	if ids := listIDs(t, h.do("GET", "/v1/assistants", keyB, nil)); len(ids) != 1 || ids[0] != aidB {
		t.Fatalf("B's assistants: %v", ids)
	}
	// nothing of A's was billed to B, and A's run is billed to A when it ends
	h.awaitRun(keyA, tidA, ridA)
	time.Sleep(150 * time.Millisecond)
	if h.keySpend(hashB) != 0 {
		t.Fatalf("B was charged: %v", h.keySpend(hashB))
	}
	// A may use its own vector store and files with its own assistant
	h.must(200, "POST", "/v1/assistants/"+aidA, keyA, map[string]any{"tool_resources": map[string]any{"file_search": map[string]any{"vector_store_ids": []string{vsA}}}})
	h.must(200, "POST", "/v1/threads/"+tidA+"/messages", keyA, map[string]any{"role": "user", "content": "见附件", "attachments": []any{map[string]any{"file_id": fidA, "tools": []any{map[string]any{"type": "file_search"}}}}})
}

func TestAssistantsAccessGuardrailsAndPlacement(t *testing.T) {
	h := newObjHarness(t, "", `
guardrails:
  - { name: words, type: keyword, stage: input, action: block, keywords: [绝密项目] }
  - { name: pii, type: pii, stage: input, action: mask, entities: [phone] }
`)
	key, _ := h.genKey(nil)
	// model access on the assistant's model, at creation, on modification and on every run
	only, _ := h.genKey(map[string]any{"models": []string{"obj-a-mini"}})
	if r := h.do("POST", "/v1/assistants", only, map[string]any{"model": "obj-a"}); r.Status != 401 && r.Status != 403 {
		t.Fatalf("assistant model access: %d %s", r.Status, r.Body)
	}
	h.must(400, "POST", "/v1/assistants", key, map[string]any{"name": "no model"})
	h.must(400, "POST", "/v1/assistants", key, map[string]any{"model": "mock-obj"}) // an upstream id is not a gateway model
	aidOnly := h.must(200, "POST", "/v1/assistants", only, map[string]any{"model": "obj-a-mini"})["id"].(string)
	if r := h.do("POST", "/v1/assistants/"+aidOnly, only, map[string]any{"model": "obj-a"}); r.Status != 401 && r.Status != 403 {
		t.Fatalf("modify to a model without access: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/assistants/"+aidOnly, only, map[string]any{"model": "obj-b"}); r.Status != 400 {
		t.Fatalf("modify to a model on another account: %d %s", r.Status, r.Body)
	}
	tidOnly := h.must(200, "POST", "/v1/threads", only, map[string]any{})["id"].(string)
	if r := h.do("POST", "/v1/threads/"+tidOnly+"/runs", only, map[string]any{"assistant_id": aidOnly, "model": "obj-a"}); r.Status != 401 && r.Status != 403 {
		t.Fatalf("run model override without access: %d %s", r.Status, r.Body)
	}
	// access to the assistant's model withdrawn after the assistant was created: runs stop
	h.ok("POST", "/team/new", masterKey, map[string]any{"team_id": "tm", "models": []string{"obj-a"}})
	tk, _ := h.genKey(map[string]any{"team_id": "tm"})
	aidT := h.must(200, "POST", "/v1/assistants", tk, map[string]any{"model": "obj-a"})["id"].(string)
	tidT := h.must(200, "POST", "/v1/threads", tk, map[string]any{})["id"].(string)
	h.must(200, "POST", "/v1/threads/"+tidT+"/runs", tk, map[string]any{"assistant_id": aidT})
	h.ok("POST", "/team/update", masterKey, map[string]any{"team_id": "tm", "models": []string{"chat-ok"}})
	eventually(t, "run refused after access was withdrawn", func() bool {
		r := h.do("POST", "/v1/threads/"+tidT+"/runs", tk, map[string]any{"assistant_id": aidT})
		return r.Status == 401 || r.Status == 403
	})

	// guardrails on what the caller writes
	aid := h.must(200, "POST", "/v1/assistants", key, map[string]any{"model": "obj-a", "instructions": "电话 13812345678"})["id"].(string)
	if up, _ := h.mock.LastRequest("/assistants"); strings.Contains(up["instructions"].(string), "13812345678") {
		t.Fatalf("instructions unmasked: %v", up)
	}
	tid := h.must(200, "POST", "/v1/threads", key, map[string]any{})["id"].(string)
	before := h.mock.Total()
	for _, rq := range [][2]any{
		{"/v1/assistants", map[string]any{"model": "obj-a", "instructions": "协助绝密项目"}},
		{"/v1/threads", map[string]any{"messages": []any{map[string]any{"role": "user", "content": "绝密项目进展"}}}},
		{"/v1/threads/" + tid + "/messages", map[string]any{"role": "user", "content": []any{map[string]any{"type": "text", "text": "绝密项目进展"}}}},
		{"/v1/threads/" + tid + "/runs", map[string]any{"assistant_id": aid, "additional_instructions": "谈谈绝密项目"}},
		{"/v1/threads/" + tid + "/runs", map[string]any{"assistant_id": aid, "additional_messages": []any{map[string]any{"role": "user", "content": "绝密项目"}}}},
		{"/v1/threads/runs", map[string]any{"assistant_id": aid, "thread": map[string]any{"messages": []any{map[string]any{"role": "user", "content": "绝密项目"}}}}},
	} {
		r := h.do("POST", rq[0].(string), key, rq[1])
		if r.Status != 400 || !strings.Contains(strings.ToLower(string(r.Body)), "content blocked") {
			t.Fatalf("guardrail on %s: %d %s", rq[0], r.Status, r.Body)
		}
	}
	if h.mock.Total() != before {
		t.Fatal("blocked content reached the upstream")
	}
	h.must(200, "POST", "/v1/threads/"+tid+"/messages", key, map[string]any{"role": "user", "content": "我的电话 13812345678"})
	if m := h.must(200, "GET", "/v1/threads/"+tid+"/messages", key, nil); strings.Contains(h.str(m), "13812345678") {
		t.Fatalf("message stored unmasked upstream: %v", m)
	}

	// placement: an assistant on another account and a thread there cannot be mixed with this one
	aidB := h.must(200, "POST", "/v1/assistants", key, map[string]any{"model": "obj-b"})["id"].(string)
	if r := h.do("POST", "/v1/threads/"+tid+"/runs", key, map[string]any{"assistant_id": aidB}); r.Status != 400 || !strings.Contains(string(r.Body), "same deployment") {
		t.Fatalf("assistant and thread on different deployments: %d %s", r.Status, r.Body)
	}
	// with assistants on two deployments a thread needs an explicit target
	if r := h.do("POST", "/v1/threads", key, map[string]any{}); r.Status != 400 {
		t.Fatalf("ambiguous thread placement: %d %s", r.Status, r.Body)
	}
	tidB := h.must(200, "POST", "/v1/threads?model=obj-b", key, map[string]any{})["id"].(string)
	h.must(200, "POST", "/v1/threads/"+tidB+"/runs", key, map[string]any{"assistant_id": aidB})
	// a usage-less completed run is settled without a charge; a cut stream leaves the run to the reconciler
	nu := h.must(200, "POST", "/v1/assistants", key, map[string]any{"model": "obj-nousage"})["id"].(string)
	tnu := h.must(200, "POST", "/v1/threads?model=obj-nousage", key, map[string]any{})["id"].(string)
	rnu := h.must(200, "POST", "/v1/threads/"+tnu+"/runs", key, map[string]any{"assistant_id": nu})["id"].(string)
	h.awaitRun(key, tnu, rnu)
	if ov := h.must(200, "GET", "/objects/run/"+rnu, masterKey, nil); ov["settled"] != true || ov["cost"].(float64) != 0 || ov["parent"] != tnu {
		t.Fatalf("usage-less run: %v", ov)
	}
}

func (h *harness) str(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestAssistantRunReconcilerAndCutStream(t *testing.T) {
	h := newObjHarness(t, "  object_poll_interval: 40ms\n", "")
	key, hash := h.genKey(nil)
	aid := h.must(200, "POST", "/v1/assistants", key, map[string]any{"model": "obj-a"})["id"].(string)
	tid := h.must(200, "POST", "/v1/threads", key, map[string]any{"messages": []any{map[string]any{"role": "user", "content": "hi"}}})["id"].(string)
	rid := h.must(200, "POST", "/v1/threads/"+tid+"/runs", key, map[string]any{"assistant_id": aid})["id"].(string)
	if row := h.spendRow(hash, runRowID(rid)); row["cost"].(float64) <= 0 { // never polled by the client
		t.Fatalf("row: %v", row)
	}
	// a stream that breaks before its terminal event: the run is still billed, by the reconciler
	cut := h.must(200, "POST", "/v1/assistants", key, map[string]any{"model": "obj-cut"})["id"].(string)
	tcut := h.must(200, "POST", "/v1/threads?model=obj-cut", key, map[string]any{"messages": []any{map[string]any{"role": "user", "content": "hi"}}})["id"].(string)
	r := h.do("POST", "/v1/threads/"+tcut+"/runs", key, map[string]any{"assistant_id": cut, "stream": true})
	var rcut string
	for _, e := range parseSSE(t, r.Body) {
		if e.Event == "thread.run.created" {
			rcut = h.jsonOf(e.Data)["id"].(string)
		}
		if e.Event == "thread.run.completed" {
			t.Fatal("the mock was expected to cut the stream before the terminal event")
		}
	}
	if rcut == "" {
		t.Fatalf("no run in the cut stream: %s", r.Body)
	}
	if row := h.spendRow(hash, runRowID(rcut)); row["cost"].(float64) <= 0 {
		t.Fatalf("cut-stream run row: %v", row)
	}
}

func TestAssistantsOnAzure(t *testing.T) {
	h := newObjHarness(t, "", "")
	key, _ := h.genKey(nil)
	r := h.do("POST", "/v1/assistants", key, map[string]any{"model": "obj-azure", "name": "az"})
	if r.Status != 200 || h.mock.Hits("azure-obj-key") != 1 {
		t.Fatalf("azure assistant: %d %s hits=%d", r.Status, r.Body, h.mock.Hits("azure-obj-key"))
	}
	if up, _ := h.mock.LastRequest("/assistants"); up["model"] != "asst-deploy" {
		t.Fatalf("azure upstream body: %v", up)
	}
	aid := r.JSON(t)["id"].(string)
	tid := h.must(200, "POST", "/v1/threads", key, map[string]any{"messages": []any{map[string]any{"role": "user", "content": "hi"}}})["id"].(string)
	rid := h.must(200, "POST", "/v1/threads/"+tid+"/runs", key, map[string]any{"assistant_id": aid})["id"].(string)
	if fin := h.awaitRun(key, tid, rid); fin["status"] != "completed" {
		t.Fatalf("azure run: %v", fin)
	}
}
