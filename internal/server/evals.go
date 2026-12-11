package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"stllm/internal/auth"
	"stllm/internal/convert"
	"stllm/internal/core"
	"stllm/internal/observe"
	"stllm/internal/provider"
)

// OpenAI Evals API (what LiteLLM proxies at /v1/evals), on OpenAI-format deployments:
//
//	POST   /v1/evals                                   create {name, data_source_config, testing_criteria, metadata}
//	GET    /v1/evals                                   the caller's evals (ownership index)
//	GET    /v1/evals/{id}  POST /v1/evals/{id} (name, metadata)  DELETE /v1/evals/{id}
//	POST   /v1/evals/{id}/runs                         create a run {name, data_source, metadata}
//	GET    /v1/evals/{id}/runs   GET|POST(cancel)|DELETE /v1/evals/{id}/runs/{run_id}
//	GET    /v1/evals/{id}/runs/{run_id}/output_items[/{output_item_id}]
//
// A run spends tokens upstream on the models its configuration names, long after the request returned. The
// rules that keep that inside the caller's rights:
//
//   - Every model the eval or the run references — data_source.model, every grader's model (label_model,
//     score_model, nested graders of multi), any other "model" field — must be a gateway model the caller may
//     use, served on the provider account that holds the eval; it is rewritten to that deployment's upstream id.
//     The grader models of the eval are checked again at every run (access may have been revoked since).
//   - A run needs budget left (checked before it is submitted); the usage it reports when it ends
//     (per_model_usage) is billed once, priced per model with the gateway's price list, through the same
//     billed-flag compare-and-set as video, fine-tuning and assistant runs; the gateway polls unfinished runs
//     itself, so a run nobody looks at again is billed too. A run that is still going cannot be deleted (it
//     would escape billing): cancel it first. An eval with runs still going cannot be deleted either.
//   - Data sources that read the provider account's stored completions / responses (data_source_config of
//     type logs / stored_completions, run sources of type stored_completions / responses) would read every
//     tenant's traffic in the shared account: refused except for the master key. A file_id source must be a
//     file the caller uploaded through the gateway, on the same account.
//   - Evals are tenant-isolated through the ownership index (kind "eval"); runs are reached through their eval.
//   - Text the graders and templates send to models passes the input guardrails.

const (
	kindEval    = "eval"
	kindEvalRun = "eval_run"
)

var evalAPI = objAPI{endpoint: core.EndpointEvals, kind: kindEval, what: "Evals", nameField: "name"}

func init() {
	kindLabels[kindEval], kindLabels[kindEvalRun] = "eval", "eval run"
	gatedEndpoints[core.EndpointEvals] = [2]string{"/evals", "/v1/evals"}
}

func (a *App) registerEvals(route func(method, path string, h http.HandlerFunc)) {
	route("POST", "/evals", a.evalCreate)
	route("GET", "/evals", a.objList(evalAPI, false))
	route("GET", "/evals/{id}", a.objGet(evalAPI))
	route("POST", "/evals/{id}", a.evalUpdate)
	route("DELETE", "/evals/{id}", a.evalDelete)
	route("POST", "/evals/{id}/runs", a.evalRunCreate)
	page := []string{"limit", "after", "order", "status"}
	route("GET", "/evals/{id}/runs", a.objSub(evalAPI, subSpec{method: "GET", path: "/runs", query: page, reply: a.evalRunsReply}))
	route("GET", "/evals/{id}/runs/{run_id}", a.objSub(evalAPI, subSpec{method: "GET", path: "/runs/{run_id}", reply: a.evalRunsReply}))
	route("POST", "/evals/{id}/runs/{run_id}", a.objSub(evalAPI, subSpec{method: "POST", path: "/runs/{run_id}", audit: "eval.run.cancel", reply: a.evalRunsReply}))
	route("DELETE", "/evals/{id}/runs/{run_id}", a.evalRunDelete)
	route("GET", "/evals/{id}/runs/{run_id}/output_items", a.objSub(evalAPI, subSpec{method: "GET", path: "/runs/{run_id}/output_items", query: page}))
	route("GET", "/evals/{id}/runs/{run_id}/output_items/{output_item_id}", a.objSub(evalAPI, subSpec{method: "GET", path: "/runs/{run_id}/output_items/{output_item_id}"}))
}

// evalModels checks and rewrites every "model" field of v (an eval's testing_criteria, a run's body): the model
// must be a gateway model the caller may use with a deployment on dep's provider account. It returns the model
// groups referenced.
func (st *state) evalModels(ctx context.Context, v any, dep *core.Deployment, path string, groups map[string]bool) *core.Error {
	switch t := v.(type) {
	case map[string]any:
		for k, e := range t {
			if k == "metadata" {
				continue
			}
			p := path + "." + k
			if k == "model" {
				name, isStr := e.(string)
				if !isStr || strings.TrimSpace(name) == "" {
					if e == nil {
						continue
					}
					return paramErr(strings.TrimPrefix(p, "."), strings.TrimPrefix(p, ".")+" 必须是网关模型名")
				}
				if target, isAlias := st.id.ResolveAlias(name); isAlias {
					name = target
				}
				group, ok := st.a.router.Resolve(name)
				if !ok {
					e := errUnknownModel(name)
					e.Param = strings.TrimPrefix(p, ".")
					return e
				}
				if err := st.a.auth.CheckModel(st.id, name, group); err != nil {
					return core.AsError(err)
				}
				d := st.a.groupDeploymentOn(group, dep)
				if d == nil {
					return paramErr(strings.TrimPrefix(p, "."), fmt.Sprintf("模型 %s 不在该评测所在的厂商账号上提供 (the eval's provider account does not serve this model)", truncate(name, 128)))
				}
				up, err := st.a.upstreamModelFor(ctx, d, name)
				if err != nil {
					return core.AsError(err)
				}
				t[k] = up
				groups[group] = true
				continue
			}
			if err := st.evalModels(ctx, e, dep, p, groups); err != nil {
				return err
			}
		}
	case []any:
		for i, e := range t {
			if err := st.evalModels(ctx, e, dep, fmt.Sprintf("%s[%d]", path, i), groups); err != nil {
				return err
			}
		}
	}
	return nil
}

// evalTexts applies fn to the prompt text an eval or run sends to models (message contents, templates,
// grader inputs); it returns the number of texts seen.
func evalTexts(v any, fn func(string) string, depth int) {
	if depth > 24 {
		return
	}
	switch t := v.(type) {
	case map[string]any:
		for k, e := range t {
			switch k {
			case "metadata", "item_schema", "schema":
				continue
			case "content", "text", "prompt", "input", "template":
				if s, ok := e.(string); ok {
					t[k] = fn(s)
					continue
				}
			}
			evalTexts(e, fn, depth+1)
		}
	case []any:
		for _, e := range t {
			evalTexts(e, fn, depth+1)
		}
	}
}

// guardEval runs the input guardrails over the prompt texts of fields of the body; false after an error.
func (st *state) guardEval(fields ...string) bool {
	body := deepCopyJSON(st.body)
	ok := st.applyInputGuardrails(func(fn func(string) string) {
		for _, f := range fields {
			evalTexts(body[f], fn, 0)
		}
	})
	if !ok {
		return false
	}
	stripGuardMetadata(body)
	st.body = body
	var sb strings.Builder
	for _, f := range fields {
		evalTexts(deepCopyJSON(map[string]any{"x": body[f]})["x"], func(s string) string { sb.WriteString(s); sb.WriteByte('\n'); return s }, 0)
	}
	st.est = convert.EstimateTokens(sb.String())
	return true
}

func deepCopyJSON(m map[string]any) map[string]any {
	b, err := json.Marshal(m)
	if err != nil {
		return shallowCopy(m)
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.UseNumber()
	var out map[string]any
	if dec.Decode(&out) != nil {
		return shallowCopy(m)
	}
	return out
}

func joinGroups(groups map[string]bool) string {
	var out []string
	for g := range groups {
		out = append(out, g)
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

func (a *App) evalCreate(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointEvals, core.FormatOpenAI)
	if !st.authenticate() || !st.canOwn() || !st.readJSON() {
		return
	}
	t := readTarget(r, st.body)
	if m, _ := st.body["model"].(string); m != "" && t.model == "" { // LiteLLM reads the target model from the body too
		t.model = m
	}
	delete(st.body, "model")
	if dsc, _ := st.body["data_source_config"].(map[string]any); dsc == nil {
		st.fail(paramErr("data_source_config", "data_source_config is required"))
		return
	} else if typ, _ := dsc["type"].(string); typ != "custom" && !st.id.IsMaster {
		st.fail(paramErr("data_source_config.type", "只支持 type: custom (logs / stored_completions 会读取共享厂商账号中所有租户的存储数据, 仅主密钥可用)"))
		return
	}
	if _, ok := st.body["testing_criteria"].([]any); !ok {
		st.fail(paramErr("testing_criteria", "testing_criteria is required"))
		return
	}
	dep, ok := a.bindObject(st, t, "Evals")
	if !ok {
		return
	}
	groups := map[string]bool{}
	if err := st.evalModels(r.Context(), st.body["testing_criteria"], dep, "testing_criteria", groups); err != nil {
		st.fail(err)
		return
	}
	if !st.guardEval("testing_criteria") || !st.rateLimit() {
		return
	}
	raw, berr := upstreamBody(st.body, dep)
	if berr != nil {
		st.fail(berr)
		return
	}
	resp, ok := st.call(dep, provider.Call{Endpoint: core.EndpointEvals, Body: raw})
	if !ok {
		return
	}
	id := objectID(resp.Body)
	if id == "" {
		st.fail(badUpstreamObject("eval"))
		return
	}
	name, _ := st.body["name"].(string)
	rec, ok := st.adopt(kindEval, dep, id, resp.Body, objMeta{Name: truncate(name, 200)}, func(ctx context.Context) {
		_, _ = a.upstream.Do(ctx, dep, provider.Call{Endpoint: core.EndpointEvals, Method: http.MethodDelete, Path: "/" + id})
	})
	if !ok {
		return
	}
	if g := joinGroups(groups); g != "" { // the grader models, re-checked at every run
		rec.Purpose = "graders:" + g
		if err := a.ext.objects.Put(rec); err != nil {
			a.log.Error("保存评测的评分模型失败", "id", id, "err", err)
		}
	}
	a.audit(r, st.id, "eval.create", kindEval, id, map[string]any{"model": st.model, "deployment_id": dep.ID, "owner": rec.Owner, "graders": joinGroups(groups)})
	st.guardHeaders()
	writeRaw(w, http.StatusOK, "", st.attachGuardInfo(resp.Body))
	st.finish(core.Usage{}, 0, nil)
}

func (a *App) evalUpdate(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointEvals, core.FormatOpenAI)
	if !st.authenticate() || !st.readJSON() {
		return
	}
	o, dep, ok := a.ownedObj(st, kindEval, r.PathValue("id"))
	if !ok {
		return
	}
	for k := range st.body {
		if k != "name" && k != "metadata" {
			st.fail(paramErr(k, "只能修改 name 与 metadata"))
			return
		}
	}
	if !st.rateLimit() {
		return
	}
	raw, _ := json.Marshal(st.body)
	resp, ok := st.call(dep, provider.Call{Endpoint: core.EndpointEvals, Path: "/" + o.ID, Body: raw})
	if !ok {
		return
	}
	a.refresh(o, resp.Body)
	a.audit(r, st.id, "eval.update", kindEval, o.ID, map[string]any{"owner": o.Owner})
	writeRaw(w, http.StatusOK, "", resp.Body)
	st.finish(core.Usage{}, 0, nil)
}

// evalRuns lists the run records of an eval.
func (a *App) evalRuns(o *ownedObject) []*ownedObject {
	var out []*ownedObject
	for _, run := range a.ext.objects.List(kindEvalRun, o.Owner) {
		if run.meta().Parent == o.ID {
			out = append(out, run)
		}
	}
	return out
}

func (a *App) evalDelete(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointEvals, core.FormatOpenAI)
	if !st.authenticate() {
		return
	}
	o, dep, ok := a.ownedObj(st, kindEval, r.PathValue("id"))
	if !ok {
		return
	}
	for _, run := range a.evalRuns(o) {
		if !run.Billed && !a.pollJob(r.Context(), kindEvalRun, run.ID) {
			st.fail(core.ErrBadRequest("该评测还有未结束的 run (" + run.ID + "), 请先取消并等待其结束后再删除"))
			return
		}
	}
	if !st.rateLimit() {
		return
	}
	resp, ok := st.call(dep, provider.Call{Endpoint: core.EndpointEvals, Method: http.MethodDelete, Path: "/" + o.ID})
	if !ok {
		return
	}
	if derr := a.ext.objects.Delete(kindEval, o.ID); derr != nil {
		a.log.Error("删除评测归属记录失败", "id", o.ID, "err", derr)
	}
	a.audit(r, st.id, "eval.delete", kindEval, o.ID, map[string]any{"owner": o.Owner})
	writeRaw(w, http.StatusOK, "", resp.Body)
	st.finish(core.Usage{}, 0, nil)
}

func (a *App) evalRunCreate(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointEvals, core.FormatOpenAI)
	if !st.authenticate() || !st.readJSON() {
		return
	}
	o, dep, ok := a.ownedObj(st, kindEval, r.PathValue("id"))
	if !ok {
		return
	}
	readTarget(r, st.body)
	ds, _ := st.body["data_source"].(map[string]any)
	if ds == nil {
		st.fail(paramErr("data_source", "data_source is required"))
		return
	}
	switch typ, _ := ds["type"].(string); typ {
	case "jsonl", "completions", "responses":
	default:
		st.fail(paramErr("data_source.type", "data_source.type 必须是 jsonl、completions 或 responses"))
		return
	}
	if src, _ := ds["source"].(map[string]any); src != nil {
		switch styp, _ := src["type"].(string); styp {
		case "file_content":
		case "file_id":
			fid, _ := src["id"].(string)
			f := a.lookup(st.id, kindFile, fid)
			if f == nil {
				st.fail(paramErr("data_source.source.id", fmt.Sprintf("No file found with id '%s'. (不存在或无权访问)", truncate(fid, 128))))
				return
			}
			if fd := a.objectDeployment(f); fd == nil || !(fd.ID == dep.ID || sameAccount(fd, dep)) {
				st.fail(paramErr("data_source.source.id", "文件与评测不在同一个厂商账号上"))
				return
			}
		case "stored_completions", "responses":
			if !st.id.IsMaster {
				st.fail(paramErr("data_source.source.type", "stored_completions / responses 数据源会读取共享厂商账号中所有租户的存储数据, 仅主密钥可用"))
				return
			}
		default:
			st.fail(paramErr("data_source.source.type", "不支持的 data_source.source.type"))
			return
		}
	}
	if _, ok := st.checkRefs(map[string]any{"x": ds["input_messages"], "y": ds["sampling_params"]}, &dep); !ok {
		return
	}
	// the run's own models, then the eval's graders again
	groups := map[string]bool{}
	if err := st.evalModels(r.Context(), st.body, dep, "", groups); err != nil {
		st.fail(err)
		return
	}
	if g, has := strings.CutPrefix(o.Purpose, "graders:"); has {
		for _, name := range strings.Split(g, ",") {
			if err := a.auth.CheckModel(st.id, name, name); err != nil {
				st.fail(core.AsError(err))
				return
			}
			groups[name] = true
		}
	}
	if err := a.auth.CheckBudget(r.Context(), st.id); err != nil {
		st.fail(budgetError(err))
		return
	}
	if !st.guardEval("data_source") || !st.rateLimit() {
		return
	}
	raw, berr := upstreamBody(st.body, dep)
	if berr != nil {
		st.fail(berr)
		return
	}
	resp, ok := st.call(dep, provider.Call{Endpoint: core.EndpointEvals, Path: "/" + o.ID + "/runs", Body: raw})
	if !ok {
		return
	}
	id := objectID(resp.Body)
	if id == "" {
		st.fail(badUpstreamObject("eval run"))
		return
	}
	upModel, _ := ds["model"].(string)
	run, ok := st.adopt(kindEvalRun, dep, id, resp.Body, objMeta{Parent: o.ID, UpModel: upModel, Status: "queued"}, func(ctx context.Context) {
		_, _ = a.upstream.Do(ctx, dep, provider.Call{Endpoint: core.EndpointEvals, Method: http.MethodPost, Path: "/" + o.ID + "/runs/" + id})
	})
	if !ok {
		return
	}
	run.Purpose = "models:" + joinGroups(groups)
	if err := a.ext.objects.Put(run); err != nil {
		a.log.Error("保存评测 run 的模型失败", "id", id, "err", err)
	}
	a.trackJob(kindEvalRun, id)
	a.observeEvalRun(st.id, run, dep, resp.Body)
	a.audit(r, st.id, "eval.run.create", kindEval, o.ID, map[string]any{"run_id": id, "models": joinGroups(groups), "owner": o.Owner})
	st.log.Tags = appendTag(st.log.Tags, "eval_run:"+id)
	st.guardHeaders()
	writeRaw(w, http.StatusOK, "", st.attachGuardInfo(resp.Body))
	st.finish(core.Usage{}, 0, nil)
}

func (a *App) evalRunDelete(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointEvals, core.FormatOpenAI)
	if !st.authenticate() {
		return
	}
	o, dep, ok := a.ownedObj(st, kindEval, r.PathValue("id"))
	if !ok {
		return
	}
	rid, valid := resourceID(r.PathValue("run_id"))
	run, found := a.ext.objects.Get(kindEvalRun, rid)
	if !valid || !found || run.meta().Parent != o.ID {
		st.fail(objNotFound(kindEvalRun, r.PathValue("run_id")))
		return
	}
	if !run.Billed && !a.pollJob(r.Context(), kindEvalRun, run.ID) {
		st.fail(core.ErrBadRequest("run 尚未结束, 不能删除: 请先取消 (POST /v1/evals/{id}/runs/{run_id}) 并等待其结束"))
		return
	}
	if !st.rateLimit() {
		return
	}
	resp, ok := st.call(dep, provider.Call{Endpoint: core.EndpointEvals, Method: http.MethodDelete, Path: "/" + o.ID + "/runs/" + run.ID})
	if !ok {
		return
	}
	a.audit(r, st.id, "eval.run.delete", kindEval, o.ID, map[string]any{"run_id": run.ID})
	writeRaw(w, http.StatusOK, "", resp.Body)
	st.finish(core.Usage{}, 0, nil)
}

// evalRunsReply observes the run objects a runs call returned (one run, or a list page) for billing.
func (a *App) evalRunsReply(st *state, _ *ownedObject, dep *core.Deployment, body []byte) ([]byte, core.Usage, float64, bool) {
	var page struct {
		Object string            `json:"object"`
		Data   []json.RawMessage `json:"data"`
	}
	runs := []json.RawMessage{body}
	if json.Unmarshal(body, &page) == nil && page.Object == "list" {
		runs = page.Data
	}
	for _, rb := range runs {
		if id := objectID(rb); id != "" {
			if run, found := a.ext.objects.Get(kindEvalRun, id); found && mayAccess(st.id, run) && !run.Billed {
				if a.observeEvalRun(st.id, run, dep, rb) {
					a.untrackJob(kindEvalRun, id)
				}
			}
		}
	}
	return body, core.Usage{}, 0, true
}

func evalRunTerminal(s string) bool {
	switch s {
	case "completed", "failed", "canceled", "cancelled":
		return true
	}
	return false
}

// observeEvalRun bills a finished run once, from its per_model_usage. It reports whether the run is settled.
func (a *App) observeEvalRun(caller *auth.Identity, o *ownedObject, dep *core.Deployment, body []byte) bool {
	var run struct {
		Status        string `json:"status"`
		PerModelUsage []struct {
			Model            string `json:"model_name"`
			Invocations      int64  `json:"invocation_count"`
			PromptTokens     int64  `json:"prompt_tokens"`
			CompletionTokens int64  `json:"completion_tokens"`
			CachedTokens     int64  `json:"cached_tokens"`
		} `json:"per_model_usage"`
	}
	if json.Unmarshal(body, &run) != nil {
		return false
	}
	a.refresh(o, body)
	m := o.meta()
	if !evalRunTerminal(run.Status) {
		if run.Status != "" && run.Status != m.Status {
			m.Status = run.Status
			a.setMeta(o, m)
		}
		return false
	}
	flipped, err := a.ext.objects.MarkBilled(kindEvalRun, o.ID)
	if err != nil {
		return false
	}
	o.Billed = true
	if !flipped {
		return true
	}
	m.Status = run.Status
	groups := strings.Split(strings.TrimPrefix(o.Purpose, "models:"), ",")
	usd := a.cfg.Load().General.USDToCNY
	var total float64
	var tokens int64
	for i, u := range run.PerModelUsage {
		usage := core.Usage{PromptTokens: u.PromptTokens, CompletionTokens: u.CompletionTokens, CacheReadTokens: u.CachedTokens}
		if usage.Total() == 0 {
			continue
		}
		priced, group := a.evalPriceFor(dep, o, groups, u.Model)
		cost := observe.Cost(priced.Pricing, usage, usd)
		row := *o
		row.Group = group
		a.recordObjectSpend(caller, &row, priced, core.EndpointEvals, fmt.Sprintf("evalrun-%s-%d", strings.TrimPrefix(o.ID, "evalrun_"), i),
			usage, cost, u.Model, nil, "eval_run_reconciliation")
		total += cost
		tokens += usage.Total()
	}
	if len(run.PerModelUsage) == 0 && run.Status == "completed" {
		a.log.Warn("评测 run 已完成但上游未返回 per_model_usage, 其 token 消耗未计入账单", "run", o.ID, "deployment", dep.ID)
	}
	m.Tokens, m.Cost, m.BilledAt = tokens, total, time.Now().Unix()
	a.setMeta(o, m)
	return true
}

// evalPriceFor finds the deployment whose price list applies to an upstream model id a run reported: a
// deployment on the run's provider account, of one of the model groups the run referenced, whose upstream
// model is that id (or the id is a dated snapshot of it); else the run's own deployment.
func (a *App) evalPriceFor(dep *core.Deployment, o *ownedObject, groups []string, upModel string) (*core.Deployment, string) {
	var prefix *core.Deployment
	prefixGroup := ""
	for _, g := range groups {
		if g == "" {
			continue
		}
		d := a.groupDeploymentOn(g, dep)
		if d == nil {
			continue
		}
		if d.UpstreamModel == upModel {
			return d, g
		}
		if prefix == nil && d.UpstreamModel != "" && strings.HasPrefix(upModel, d.UpstreamModel+"-") {
			prefix, prefixGroup = d, g
		}
	}
	if prefix != nil {
		return prefix, prefixGroup
	}
	return dep, o.Group
}
