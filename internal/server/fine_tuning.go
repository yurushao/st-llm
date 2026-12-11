package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"stllm/internal/auth"
	"stllm/internal/core"
	"stllm/internal/provider"
)

// OpenAI Fine-tuning API: POST|GET /v1/fine_tuning/jobs, GET /v1/fine_tuning/jobs/{id}, POST .../cancel|pause|
// resume, GET .../events, GET .../checkpoints.
//
// Where a job runs is decided by its training file: the file must have been uploaded through the gateway by
// the caller's tenant, and the job is created on the deployment (provider account) that holds it; a
// validation file must live there too. `model` is a gateway model name: it must resolve to a model group that
// has a deployment on that same account and that the caller may use; it is rewritten to that deployment's
// upstream model id. Budgets are checked at creation. Every job is recorded in the ownership index and every
// mutating call is audited.
//
// Billing. When a job has succeeded, its `trained_tokens` are written to the spend log once (request id
// "ftjob-<id>", counted as input tokens) and priced with model_info.training_cost_per_mtok of the deployment
// (0 = unpriced: the tokens are still recorded). LiteLLM does not meter fine-tuning.
//
// The fine-tuned model. A finished job names a new upstream model ("ft:..."). It is NOT exposed to anyone
// automatically: an administrator registers it as a model group with POST /fine_tuning/jobs/{id}/register
// (objects_admin.go), choosing its public name and who may use it through the usual model access controls.

var ftAPI = objAPI{endpoint: core.EndpointFineTuning, kind: kindFineTune, what: "Fine-tuning"}

func (a *App) registerFineTuning(route func(method, path string, h http.HandlerFunc)) {
	route("POST", "/fine_tuning/jobs", a.handleFineTuneCreate)
	route("GET", "/fine_tuning/jobs", a.handleFineTuneList)
	route("GET", "/fine_tuning/jobs/{id}", a.handleFineTuneGet)
	for _, action := range []string{"cancel", "pause", "resume"} {
		route("POST", "/fine_tuning/jobs/{id}/"+action, a.objSub(ftAPI, subSpec{method: "POST", path: "/" + action,
			audit: "fine_tuning." + action, reply: a.fineTuneReply}))
	}
	page := []string{"limit", "after"}
	route("GET", "/fine_tuning/jobs/{id}/events", a.objSub(ftAPI, subSpec{method: "GET", path: "/events", query: page}))
	route("GET", "/fine_tuning/jobs/{id}/checkpoints", a.objSub(ftAPI, subSpec{method: "GET", path: "/checkpoints", query: page}))
}

// sameAccount reports whether two deployments reach the same provider account: the same endpoint with the
// same credential. (Two deployments on one endpoint with different keys are different accounts: an object
// created with one key is not visible to the other.)
func sameAccount(a, b *core.Deployment) bool {
	return a.Provider == b.Provider && a.APIBase == b.APIBase && a.APIKey == b.APIKey && a.CredentialName == b.CredentialName &&
		a.APIVersion == b.APIVersion
}

// groupDeploymentOn returns the deployment of a model group that lives on the same provider account as dep.
func (a *App) groupDeploymentOn(group string, dep *core.Deployment) *core.Deployment {
	var same *core.Deployment
	for _, d := range a.router.GroupDeployments(group) {
		if d.ID == dep.ID {
			return d
		}
		if same == nil && sameAccount(d, dep) && objectFormat(d) {
			same = d
		}
	}
	return same
}

// modelOn checks that the caller may use a gateway model name and that it is served from the provider account
// of dep, and returns the deployment serving it there and its upstream model id.
func (st *state) modelOn(model string, dep *core.Deployment) (*core.Deployment, string, bool) {
	a := st.a
	if target, isAlias := st.id.ResolveAlias(model); isAlias {
		model = target
	}
	group, found := a.router.Resolve(model)
	if !found {
		if err := a.auth.CheckModel(st.id, model, ""); err != nil && (len(st.id.KeyModels) > 0 || len(st.id.TeamModels) > 0) {
			st.fail(core.AsError(err))
			return nil, "", false
		}
		st.fail(errUnknownModel(model))
		return nil, "", false
	}
	st.model, st.group, st.log.ModelGroup = model, group, group
	if a.auth.SelectTeamForModel(st.id, model, group) {
		st.log.TeamID = st.id.TeamID
	}
	if err := a.auth.CheckModel(st.id, model, group); err != nil {
		st.fail(core.AsError(err))
		return nil, "", false
	}
	on := a.groupDeploymentOn(group, dep)
	if on == nil {
		e := core.ErrBadRequest(fmt.Sprintf("模型 %s 不在所引用对象所在的部署上 (the model is not served by the deployment holding the referenced objects)", truncate(model, 128)))
		e.Param = "model"
		st.fail(e)
		return nil, "", false
	}
	if !st.gateEndpoint() {
		return nil, "", false
	}
	if err := a.auth.CheckBudget(st.r.Context(), st.id); err != nil {
		st.fail(budgetError(err))
		return nil, "", false
	}
	up, err := a.upstreamModelFor(st.r.Context(), on, model)
	if err != nil {
		st.fail(core.AsError(err))
		return nil, "", false
	}
	return on, up, true
}

func (a *App) handleFineTuneCreate(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointFineTuning, core.FormatOpenAI)
	if !st.authenticate() || !st.canOwn() || !st.readJSON() {
		return
	}
	readTarget(r, st.body) // the training file decides the deployment; routing fields are dropped
	model, _ := st.body["model"].(string)
	if strings.TrimSpace(model) == "" {
		st.fail(errMissingModel())
		return
	}
	if tf, _ := st.body["training_file"].(string); tf == "" {
		e := core.ErrBadRequest("缺少必填参数 training_file (Missing required parameter: 'training_file')")
		e.Param = "training_file"
		st.fail(e)
		return
	}
	var fileDep *core.Deployment
	if _, ok := st.checkRefs(st.body, &fileDep); !ok {
		return
	}
	if fileDep == nil { // only the master key can get here (references it may use without a record)
		e := core.ErrBadRequest("training_file 必须是通过本网关上传的文件")
		e.Param = "training_file"
		st.fail(e)
		return
	}
	if !st.regionAdmits(fileDep) {
		st.fail(core.ErrForbidden(core.CodeDataResidency, "数据驻留策略不允许使用该部署"))
		return
	}
	dep, upModel, ok := st.modelOn(model, fileDep)
	if !ok {
		return
	}
	a.noteDeployment(st, dep)
	st.log.Tags = requestTags(r, st.body)
	if _, ok := st.guardBody(); !ok { // no text fields: selects guardrails and consumes the gateway's own fields
		return
	}
	if !st.rateLimit() {
		return
	}
	out := shallowCopy(st.body)
	out["model"] = upModel
	raw, berr := upstreamBody(out, dep)
	if berr != nil {
		st.fail(berr)
		return
	}
	resp, ok := st.call(dep, provider.Call{Endpoint: core.EndpointFineTuning, Body: raw})
	if !ok {
		return
	}
	id := objectID(resp.Body)
	if id == "" {
		st.fail(badUpstreamObject("微调任务"))
		return
	}
	rec, ok := st.adopt(kindFineTune, dep, id, resp.Body, objMeta{UpModel: upModel}, func(ctx context.Context) {
		_, _ = a.upstream.Do(ctx, dep, provider.Call{Endpoint: core.EndpointFineTuning, Path: "/" + id + "/cancel"})
	})
	if !ok {
		return
	}
	a.audit(r, st.id, "fine_tuning.create", kindFineTune, id, map[string]any{
		"model": st.model, "upstream_model": upModel, "training_file": st.body["training_file"], "validation_file": st.body["validation_file"],
		"deployment_id": dep.ID, "owner": rec.Owner,
	})
	a.trackJob(kindFineTune, id)
	a.observeFineTune(st.id, rec, dep, resp.Body)
	writeRaw(w, http.StatusOK, "", resp.Body)
	st.finishOn(dep, core.Usage{}, 0)
}

func (a *App) handleFineTuneGet(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointFineTuning, core.FormatOpenAI)
	if !st.authenticate() {
		return
	}
	o, dep, ok := a.ownedObj(st, kindFineTune, r.PathValue("id"))
	if !ok || !st.rateLimit() {
		return
	}
	resp, ok := st.call(dep, provider.Call{Endpoint: core.EndpointFineTuning, Method: http.MethodGet, Path: "/" + o.ID})
	if !ok {
		return
	}
	if a.observeFineTune(st.id, o, dep, resp.Body) {
		a.untrackJob(kindFineTune, o.ID)
	}
	st.log.Tags = appendTag(st.log.Tags, kindFineTune+":"+o.ID)
	writeRaw(w, http.StatusOK, "", resp.Body)
	st.finish(core.Usage{}, 0, nil)
}

func (a *App) fineTuneReply(st *state, o *ownedObject, dep *core.Deployment, body []byte) ([]byte, core.Usage, float64, bool) {
	if a.observeFineTune(st.id, o, dep, body) {
		a.untrackJob(kindFineTune, o.ID)
	}
	return body, core.Usage{}, 0, true
}

func (a *App) handleFineTuneList(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointFineTuning, core.FormatOpenAI)
	if !st.authenticate() || !st.rateLimit() {
		return
	}
	st.serveIndex(kindFineTune, nil, func(objs []*ownedObject) {
		sem := make(chan struct{}, 8)
		var wg sync.WaitGroup
		for _, o := range objs {
			dep := a.objectDeployment(o)
			if o.Billed || dep == nil || !st.regionAdmits(dep) { // a settled job's snapshot is final
				continue
			}
			wg.Add(1)
			go func(o *ownedObject, dep *core.Deployment) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
				defer cancel()
				resp, err := a.upstream.Do(ctx, dep, provider.Call{Endpoint: core.EndpointFineTuning, Method: http.MethodGet, Path: "/" + o.ID})
				if err == nil && a.observeFineTune(st.id, o, dep, resp.Body) {
					a.untrackJob(kindFineTune, o.ID)
				}
			}(o, dep)
		}
		wg.Wait()
	}, 20, 100)
}

// observeFineTune records what a fresh upstream job object says and, once, the tokens a succeeded job
// trained on. It reports whether the job is settled.
func (a *App) observeFineTune(caller *auth.Identity, o *ownedObject, dep *core.Deployment, body []byte) bool {
	var j struct {
		Status         string      `json:"status"`
		TrainedTokens  json.Number `json:"trained_tokens"`
		FineTunedModel string      `json:"fine_tuned_model"`
		Model          string      `json:"model"`
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.UseNumber()
	if dec.Decode(&j) != nil {
		return false
	}
	a.refresh(o, body)
	m := o.meta()
	switch j.Status {
	case "succeeded":
	case "failed", "cancelled":
		if _, err := a.ext.objects.MarkBilled(kindFineTune, o.ID); err != nil {
			return false
		}
		o.Billed = true
		m.Status = j.Status
		a.setMeta(o, m)
		return true
	default:
		if j.Status != "" && j.Status != m.Status {
			m.Status = j.Status
			a.setMeta(o, m)
		}
		return false
	}
	flipped, err := a.ext.objects.MarkBilled(kindFineTune, o.ID)
	if err != nil {
		return false
	}
	o.Billed = true
	if !flipped {
		return true
	}
	tokens, _ := j.TrainedTokens.Int64()
	if tokens < 0 {
		tokens = 0
	}
	cfg := a.cfg.Load()
	fx := priceFX(dep.Pricing, cfg.General.USDToCNY)
	cost := float64(tokens) * max(dep.Pricing.TrainingPerMTok, 0) / 1e6 * fx
	source := dep.Source
	if source == "" {
		source = "config"
	}
	bd := &core.CostBreakdown{InputCost: cost, TotalCost: cost, Currency: "CNY", PricingSource: source,
		PricingCurrency: firstNonBlank(dep.Pricing.Currency, "CNY"), InputPerMTok: dep.Pricing.TrainingPerMTok}
	if fx != 1 {
		bd.UsdToCny = fx
	}
	a.recordObjectSpend(caller, o, dep, core.EndpointFineTuning, "ftjob-"+strings.TrimPrefix(o.ID, "ftjob-"),
		core.Usage{PromptTokens: tokens}, cost, firstNonBlank(j.Model, m.UpModel), bd, "fine_tuning_reconciliation")
	m.Status, m.Tokens, m.Cost, m.Result, m.BilledAt = j.Status, tokens, cost, truncate(j.FineTunedModel, 256), time.Now().Unix()
	a.setMeta(o, m)
	return true
}
