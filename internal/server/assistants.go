package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"stllm/internal/auth"
	"stllm/internal/convert"
	"stllm/internal/core"
	"stllm/internal/observe"
	"stllm/internal/provider"
)

// OpenAI Assistants API (deprecated by OpenAI in favour of the Responses API; kept because LiteLLM proxies
// it and existing applications use it): /v1/assistants, /v1/threads, /v1/threads/{id}/messages,
// /v1/threads/{id}/runs (streamed or polled, with submit_tool_outputs and run steps) and /v1/threads/runs.
// An authenticated pass-through to OpenAI-format and Azure upstreams; `OpenAI-Beta: assistants=v2` is added
// when the client did not send the header.
//
// Placement and isolation. An assistant is created with a gateway model name: the caller needs access to it,
// the assistant lives on a deployment of that model group and its `model` is rewritten to the upstream id. A
// thread is model-less: it goes where the objects it references live, else where the caller's assistants live
// (when they are all on one deployment), else to the explicit / default target (objects.go). A run needs a
// thread and an assistant of the caller on the same deployment; a `model` override on the run is
// access-checked like the assistant's model. Assistants, threads and runs are recorded in the ownership
// index; messages, runs and run steps are reached only through a thread the caller owns.
//
// Guardrails. The input guardrails check the text the caller writes: an assistant's instructions, the
// messages of a new thread, a new message, a run's instructions / additional_instructions /
// additional_messages. The text an assistant generates is produced by the upstream after the request
// returned and is read back with GET .../messages; it is not passed through output guardrails.
//
// Metering. A run's tokens are known when it ends. The run object (polled, or the terminal event of a
// streamed run) carries `usage`; the gateway writes one spend row per run (request id "run-<id>"), priced
// with the price list of the run's model, exactly once — on the caller's poll, on the stream's terminal event
// or from the gateway's reconciler when the caller never looks again. LiteLLM does not meter assistant runs.

var (
	asstAPI   = objAPI{endpoint: core.EndpointAssistants, kind: kindAssistant, what: "Assistants", beta: true, nameField: "name"}
	threadAPI = objAPI{endpoint: core.EndpointThreads, kind: kindThread, what: "Threads", beta: true}
)

func (a *App) registerAssistants(route func(method, path string, h http.HandlerFunc)) {
	asstOpts := func(action string) createOpts {
		return createOpts{modelInBody: true, guard: []string{"instructions"}, audit: action}
	}
	route("POST", "/assistants", a.objCreate(asstAPI, asstOpts("assistant.create")))
	route("GET", "/assistants", a.objList(asstAPI, false))
	route("GET", "/assistants/{id}", a.objGet(asstAPI))
	route("POST", "/assistants/{id}", a.objModify(asstAPI, asstOpts("assistant.update")))
	route("DELETE", "/assistants/{id}", a.objDelete(asstAPI, "assistant.delete"))

	route("POST", "/threads", a.objCreate(threadAPI, createOpts{guard: []string{"messages"}, audit: "thread.create", fallback: a.callerAssistant}))
	route("POST", "/threads/runs", a.handleRunCreate(true))
	route("GET", "/threads/{id}", a.objGet(threadAPI))
	route("POST", "/threads/{id}", a.objModify(threadAPI, createOpts{audit: "thread.update"}))
	route("DELETE", "/threads/{id}", a.objDelete(threadAPI, "thread.delete"))

	page := []string{"limit", "after", "before", "order", "run_id", "include[]"}
	route("POST", "/threads/{id}/messages", a.objSub(threadAPI, subSpec{method: "POST", path: "/messages", body: true, guard: []string{"content"}}))
	route("GET", "/threads/{id}/messages", a.objSub(threadAPI, subSpec{method: "GET", path: "/messages", query: page}))
	route("GET", "/threads/{id}/messages/{message_id}", a.objSub(threadAPI, subSpec{method: "GET", path: "/messages/{message_id}"}))
	route("POST", "/threads/{id}/messages/{message_id}", a.objSub(threadAPI, subSpec{method: "POST", path: "/messages/{message_id}", body: true}))
	route("DELETE", "/threads/{id}/messages/{message_id}", a.objSub(threadAPI, subSpec{method: "DELETE", path: "/messages/{message_id}", audit: "thread.message.delete"}))

	route("POST", "/threads/{id}/runs", a.handleRunCreate(false))
	route("GET", "/threads/{id}/runs", a.objSub(threadAPI, subSpec{method: "GET", path: "/runs", query: page}))
	route("GET", "/threads/{id}/runs/{run_id}", a.objSub(threadAPI, subSpec{method: "GET", path: "/runs/{run_id}", reply: a.runReply}))
	route("POST", "/threads/{id}/runs/{run_id}", a.objSub(threadAPI, subSpec{method: "POST", path: "/runs/{run_id}", body: true, reply: a.runReply}))
	route("POST", "/threads/{id}/runs/{run_id}/cancel", a.objSub(threadAPI, subSpec{method: "POST", path: "/runs/{run_id}/cancel", audit: "thread.run.cancel", reply: a.runReply}))
	route("POST", "/threads/{id}/runs/{run_id}/submit_tool_outputs", a.objSub(threadAPI, subSpec{method: "POST", path: "/runs/{run_id}/submit_tool_outputs",
		body: true, spend: true, reply: a.runReply, stream: a.runSubStream}))
	route("GET", "/threads/{id}/runs/{run_id}/steps", a.objSub(threadAPI, subSpec{method: "GET", path: "/runs/{run_id}/steps", query: page}))
	route("GET", "/threads/{id}/runs/{run_id}/steps/{step_id}", a.objSub(threadAPI, subSpec{method: "GET", path: "/runs/{run_id}/steps/{step_id}", query: []string{"include[]"}}))
}

// callerAssistant proposes where a thread without any hint should live: with the caller's assistants, when
// they all live on one deployment.
func (a *App) callerAssistant(st *state) *ownedObject {
	owner, ok := objOwner(st.id)
	if !ok || st.id.IsMaster {
		return nil
	}
	var last *ownedObject
	for _, o := range a.ext.objects.List(kindAssistant, owner) {
		if last != nil && o.DepID != last.DepID {
			return nil
		}
		last = o
	}
	return last
}

func runTerminal(status string) bool {
	switch status {
	case "completed", "failed", "cancelled", "expired", "incomplete":
		return true
	}
	return false
}

// observeRun records what a fresh upstream run object says and, once, the tokens of a run that has ended.
// It reports whether the run is settled.
func (a *App) observeRun(caller *auth.Identity, o *ownedObject, dep *core.Deployment, body []byte) bool {
	var run struct {
		Status string `json:"status"`
		Model  string `json:"model"`
	}
	if json.Unmarshal(body, &run) != nil {
		return false
	}
	a.refresh(o, body)
	m := o.meta()
	if !runTerminal(run.Status) {
		if run.Status != "" && run.Status != m.Status {
			m.Status = run.Status
			a.setMeta(o, m)
		}
		return false
	}
	flipped, err := a.ext.objects.MarkBilled(kindRun, o.ID)
	if err != nil {
		return false
	}
	o.Billed = true
	if !flipped {
		return true
	}
	m.Status = run.Status
	usage, has := convert.UsageFromOpenAI(body)
	if !has || usage.Total() == 0 {
		if run.Status == "completed" {
			a.log.Warn("助手 run 已完成但上游未返回 usage, 其 token 消耗未计入账单", "run", o.ID, "deployment", dep.ID)
		}
		a.setMeta(o, m)
		return true
	}
	priced := dep // the price list of the run's model on this provider account
	if d := a.groupDeploymentOn(o.Group, dep); d != nil {
		priced = d
	}
	cost := observe.Cost(priced.Pricing, usage, a.cfg.Load().General.USDToCNY)
	a.recordObjectSpend(caller, o, priced, core.EndpointThreads, "run-"+strings.TrimPrefix(o.ID, "run_"), usage, cost,
		firstNonBlank(run.Model, m.UpModel), nil, "run_reconciliation")
	m.Tokens, m.Cost, m.BilledAt = usage.Total(), cost, time.Now().Unix()
	a.setMeta(o, m)
	return true
}

// runReply observes the run object a sub-resource call returned.
func (a *App) runReply(st *state, _ *ownedObject, dep *core.Deployment, body []byte) ([]byte, core.Usage, float64, bool) {
	if id, ok := resourceID(st.r.PathValue("run_id")); ok {
		if run, found := a.ext.objects.Get(kindRun, id); found && mayAccess(st.id, run) {
			if a.observeRun(st.id, run, dep, body) {
				a.untrackJob(kindRun, id)
			}
		}
	}
	return body, core.Usage{}, 0, true
}

// runSubStream relays the event stream of submit_tool_outputs.
func (a *App) runSubStream(st *state, thread *ownedObject, dep *core.Deployment, src core.Stream) {
	rc := &runCall{st: st, dep: dep, threadID: thread.ID}
	if id, ok := resourceID(st.r.PathValue("run_id")); ok {
		if run, found := a.ext.objects.Get(kindRun, id); found && mayAccess(st.id, run) {
			rc.run = run
		}
	}
	rc.relay(src)
}

// runCall is the state of one run-creating request.
type runCall struct {
	st       *state
	dep      *core.Deployment // deployment holding the thread and the assistant
	threadID string           // "" until known (create-thread-and-run)
	combined bool
	upModel  string
	run      *ownedObject
}

// adoptThread records the thread a create-thread-and-run call made.
func (rc *runCall) adoptThread(id string) {
	if _, ok := resourceID(id); !ok || rc.threadID != "" {
		return
	}
	rc.threadID = id
	if !rc.combined {
		return
	}
	snap, _ := json.Marshal(map[string]any{"id": id, "object": "thread", "created_at": time.Now().Unix(), "metadata": map[string]any{}})
	st := rc.st
	owner, _ := objOwner(st.id)
	rec := &ownedObject{Kind: kindThread, ID: id, Owner: owner, KeyHash: st.id.KeyHash, KeyAlias: st.id.KeyAlias, TeamID: st.id.TeamID, UserID: st.id.UserID,
		DepID: rc.dep.ID, Group: st.group, Model: st.model, Provider: rc.dep.Provider, APIBase: rc.dep.APIBase, Created: time.Now().Unix(), Object: snap}
	if err := st.a.ext.objects.Put(rec); err != nil {
		st.a.log.Error("无法保存 thread 归属记录", "thread", id, "err", err)
	}
	st.log.Tags = appendTag(st.log.Tags, "thread:"+id)
}

// seen handles a run object from the response or from a stream event: the first one records the run, a
// terminal one settles it.
func (rc *runCall) seen(body []byte) {
	st := rc.st
	var run struct {
		ID       string `json:"id"`
		Object   string `json:"object"`
		ThreadID string `json:"thread_id"`
	}
	if json.Unmarshal(body, &run) != nil || run.Object != "thread.run" {
		return
	}
	if _, ok := resourceID(run.ID); !ok {
		return
	}
	rc.adoptThread(run.ThreadID)
	if rc.run == nil {
		owner, _ := objOwner(st.id)
		rec := &ownedObject{Kind: kindRun, ID: run.ID, Owner: owner, KeyHash: st.id.KeyHash, KeyAlias: st.id.KeyAlias, TeamID: st.id.TeamID, UserID: st.id.UserID,
			DepID: rc.dep.ID, Group: st.group, Model: st.model, Provider: rc.dep.Provider, APIBase: rc.dep.APIBase, Created: time.Now().Unix(),
			Object: body, Meta: metaJSON(objMeta{Parent: rc.threadID, UpModel: rc.upModel})}
		if err := st.a.ext.objects.Put(rec); err != nil {
			st.a.log.Error("无法保存 run 归属记录, 该 run 的 token 消耗将无法计费", "run", run.ID, "err", err)
			return
		}
		rc.run = rec
		st.log.Tags = appendTag(st.log.Tags, "run:"+run.ID)
		st.a.trackJob(kindRun, run.ID)
	}
	if rc.run.ID == run.ID && st.a.observeRun(st.id, rc.run, rc.dep, body) {
		st.a.untrackJob(kindRun, run.ID)
	}
}

// relay forwards an Assistants event stream to the client unchanged, watching it for the thread and run it
// creates and for the run's terminal event.
func (rc *runCall) relay(src core.Stream) {
	st := rc.st
	defer src.Close()
	first, err := src.Recv()
	if err != nil && !errors.Is(err, io.EOF) {
		st.fail(core.AsError(err))
		return
	}
	sw := newSSEWriter(st.w)
	sw.start()
	var streamErr *core.Error
	sawDone := false
	ev, rerr := first, err
	for rerr == nil {
		if st.ttft == 0 {
			st.ttft = time.Since(st.start)
		}
		switch {
		case ev.Event == "done":
			sawDone = true
		case ev.Event == "thread.created":
			rc.adoptThread(objectID(ev.Data))
		case strings.HasPrefix(ev.Event, "thread.run.") && !strings.HasPrefix(ev.Event, "thread.run.step."):
			rc.seen(ev.Data)
		}
		if werr := sw.write(ev); werr != nil {
			streamErr = &core.Error{Status: 499, Code: core.CodeInvalidRequest, Message: "客户端已断开连接", Cause: werr}
			break
		}
		ev, rerr = src.Recv()
	}
	switch {
	case streamErr != nil:
	case !errors.Is(rerr, io.EOF):
		streamErr = core.AsError(rerr)
		_ = sw.write(core.StreamEvent{Event: "error", Data: streamErr.OpenAIBody()})
	case !sawDone: // the upstream's parser consumed the terminator
		_ = sw.write(core.StreamEvent{Event: "done", Data: []byte("[DONE]")})
	}
	st.log.DeploymentID, st.log.Provider = rc.dep.ID, rc.dep.Provider
	if streamErr != nil {
		st.finishErr(streamErr) // the run itself is settled by the reconciler
		return
	}
	st.finish(core.Usage{}, 0, nil)
}

// handleRunCreate serves POST /threads/{id}/runs and, with combined, POST /threads/runs (create a thread and
// run it in one call).
func (a *App) handleRunCreate(combined bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		st := a.newState(w, r, core.EndpointThreads, core.FormatOpenAI)
		if !st.authenticate() || !st.canOwn() || !st.readJSON() {
			return
		}
		rc := &runCall{st: st, combined: combined}
		var dep *core.Deployment
		if !combined {
			thread, d, ok := a.ownedObj(st, kindThread, r.PathValue("id"))
			if !ok {
				return
			}
			dep, rc.threadID = d, thread.ID
		}
		readTarget(r, st.body)
		refs, ok := st.checkRefs(st.body, &dep)
		if !ok {
			return
		}
		var asst *ownedObject
		for _, o := range refs {
			if o.Kind == kindAssistant {
				asst = o
			}
		}
		if asst == nil || dep == nil {
			e := core.ErrBadRequest("assistant_id 必须是通过本网关创建的助手 (Missing required parameter: 'assistant_id')")
			e.Param = "assistant_id"
			st.fail(e)
			return
		}
		if !st.regionAdmits(dep) {
			st.fail(core.ErrForbidden(core.CodeDataResidency, "数据驻留策略不允许使用该部署"))
			return
		}
		// The run's model: an override in the request, else the assistant's. Either way the caller must be
		// allowed to use it now, and it must be served from the account that holds the thread.
		model, overridden := st.body["model"].(string)
		if !overridden || strings.TrimSpace(model) == "" {
			model, overridden = asst.Model, false
		}
		_, upModel, ok := st.modelOn(model, dep)
		if !ok {
			return
		}
		rc.dep, rc.upModel = dep, upModel
		a.noteDeployment(st, dep)
		st.log.EndUser = endUser(st.body)
		st.log.Tags = requestTags(r, st.body)

		body := shallowCopy(st.body)
		var text strings.Builder
		fields := []string{"instructions", "additional_instructions", "additional_messages"}
		guarded := st.applyInputGuardrails(func(fn func(string) string) {
			for _, f := range fields {
				if v, exists := body[f]; exists {
					body[f] = guardValue(v, fn)
				}
			}
			if th, isMap := body["thread"].(map[string]any); isMap {
				nt := shallowCopy(th)
				if v, exists := nt["messages"]; exists {
					nt["messages"] = guardValue(v, fn)
				}
				body["thread"] = nt
			}
		})
		if !guarded {
			return
		}
		stripGuardMetadata(body)
		collect := func(s string) string { text.WriteString(s); text.WriteByte('\n'); return s }
		for _, f := range fields {
			guardValue(body[f], collect)
		}
		if th, isMap := body["thread"].(map[string]any); isMap {
			guardValue(th["messages"], collect)
		}
		st.body = body
		st.est = convert.EstimateTokens(text.String())
		if !st.rateLimit() {
			return
		}
		out := body
		if overridden {
			out = shallowCopy(body)
			out["model"] = upModel
		}
		raw, berr := upstreamBody(out, dep)
		if berr != nil {
			st.fail(berr)
			return
		}
		st.stream, _ = body["stream"].(bool)
		st.log.Stream = st.stream
		path := "/runs"
		if !combined {
			path = "/" + rc.threadID + "/runs"
		}
		resp, ok := st.call(dep, provider.Call{Endpoint: core.EndpointThreads, Path: path, Body: raw, Stream: st.stream, Header: assistantsBeta(r)})
		if !ok {
			return
		}
		a.audit(r, st.id, "thread.run.create", kindThread, rc.threadID, map[string]any{
			"assistant_id": asst.ID, "model": st.model, "deployment_id": dep.ID, "stream": st.stream,
		})
		if st.stream && resp.Stream != nil && len(resp.Body) == 0 {
			rc.relay(resp.Stream)
			return
		}
		if resp.Stream != nil {
			_ = resp.Stream.Close()
		}
		if objectID(resp.Body) == "" {
			st.fail(badUpstreamObject("run"))
			return
		}
		rc.seen(resp.Body)
		st.guardHeaders()
		writeRaw(w, http.StatusOK, "", st.attachGuardInfo(resp.Body))
		st.finishOn(dep, core.Usage{}, 0)
	}
}
