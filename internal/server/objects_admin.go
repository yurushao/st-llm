package server

import (
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"stllm/internal/auth"
	"stllm/internal/core"
)

// Operator views of the ownership index (console pages "对象") and the registration of fine-tuned models.
//
//	GET  /objects?kind=video|vector_store|ft_job|assistant|thread|run|container|file|batch|eval|eval_run|skill[&owner=&q=&limit=&offset=]
//	GET  /objects/{kind}/{id}
//	POST /fine_tuning/jobs/{id}/register   {"model_name": "...", "model_info": {...}}

var objectKinds = []string{kindVideo, kindVectorStore, kindFineTune, kindAssistant, kindThread, kindRun, kindContainer, kindFile, kindBatch,
	kindEval, kindEvalRun, kindSkill}

func validObjectKind(k string) bool {
	for _, v := range objectKinds {
		if v == k {
			return true
		}
	}
	return false
}

// objectView is the operator's view of an owned object. The upstream snapshot is only part of the detail view.
func objectView(o *ownedObject, detail bool) map[string]any {
	m := o.meta()
	var snap struct {
		Status string `json:"status"`
		Name   string `json:"name"`
		Model  string `json:"model"`
	}
	_ = json.Unmarshal(o.Object, &snap)
	v := map[string]any{
		"kind": o.Kind, "id": o.ID, "owner": o.Owner, "key_alias": o.KeyAlias, "key_hash": o.KeyHash, "team_id": o.TeamID, "user_id": o.UserID,
		"deployment_id": o.DepID, "model_group": o.Group, "model": o.Model, "provider": o.Provider, "created_at": o.Created,
		"status": firstNonBlank(snap.Status, m.Status), "name": firstNonBlank(m.Name, snap.Name), "upstream_model": firstNonBlank(m.UpModel, snap.Model),
		"settled": o.Billed, "cost": m.Cost, "billed_at": m.BilledAt, "seconds": m.Seconds, "size": m.Size, "tokens": m.Tokens,
		"parent": m.Parent, "source": m.Source, "result": m.Result, "purpose": o.Purpose,
	}
	if detail {
		v["object"] = json.RawMessage(o.Object)
		if len(o.Object) == 0 {
			v["object"] = nil
		}
	}
	return v
}

func (a *App) objectsList(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	q := r.URL.Query()
	kind := q.Get("kind")
	if !validObjectKind(kind) {
		return core.ErrBadRequest("kind 必须是以下之一: " + strings.Join(objectKinds, ", "))
	}
	objs := a.ext.objects.List(kind, q.Get("owner"))
	if needle := strings.ToLower(strings.TrimSpace(q.Get("q"))); needle != "" {
		kept := objs[:0]
		for _, o := range objs {
			if strings.Contains(strings.ToLower(o.ID+" "+o.Owner+" "+o.KeyAlias+" "+o.TeamID+" "+o.Group+" "+o.meta().Name), needle) {
				kept = append(kept, o)
			}
		}
		objs = kept
	}
	sort.SliceStable(objs, func(i, j int) bool { return objs[i].Created > objs[j].Created }) // newest first
	total := len(objs)
	limit, offset := 50, 0
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 {
		limit = min(n, 500)
	}
	if n, err := strconv.Atoi(q.Get("offset")); err == nil && n > 0 {
		offset = min(n, total)
	}
	objs = objs[offset:min(offset+limit, total)]
	data := make([]any, 0, len(objs))
	for _, o := range objs {
		data = append(data, objectView(o, false))
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": data, "total": total, "kinds": objectKinds})
	return nil
}

func (a *App) objectInfo(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	kind := r.PathValue("kind")
	id, valid := resourceID(r.PathValue("id"))
	if !validObjectKind(kind) || !valid {
		return core.ErrNotFound("对象不存在")
	}
	o, ok := a.ext.objects.Get(kind, id)
	if !ok {
		return core.ErrNotFound("对象不存在")
	}
	writeJSON(w, http.StatusOK, objectView(o, true))
	return nil
}

// fineTuneRegister turns the model a succeeded fine-tuning job produced into a model group. Nothing exposes
// a fine-tuned model automatically: the administrator chooses its public name here, and who may call it is
// governed by the usual model access controls (key / team / organization model lists, access groups — pass
// model_info.access_groups to place the new model in a group). Keys without any model restriction can call
// every model group, this one included.
func (a *App) fineTuneRegister(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	var req struct {
		ModelName string         `json:"model_name"`
		ModelInfo map[string]any `json:"model_info"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		return core.ErrBadRequest("请求体不是合法的 JSON 对象")
	}
	req.ModelName = strings.TrimSpace(req.ModelName)
	if req.ModelName == "" {
		return core.ErrBadRequest("缺少参数 model_name (新模型组的对外名称)")
	}
	jobID, valid := resourceID(r.PathValue("id"))
	var job *ownedObject
	if valid {
		job, _ = a.ext.objects.Get(kindFineTune, jobID)
	}
	if job == nil {
		return objNotFound(kindFineTune, r.PathValue("id"))
	}
	var snap struct {
		Status         string `json:"status"`
		FineTunedModel string `json:"fine_tuned_model"`
	}
	_ = json.Unmarshal(job.Object, &snap)
	if snap.Status != "succeeded" || snap.FineTunedModel == "" {
		return core.NewError(http.StatusConflict, core.CodeConflict, "该微调任务尚未成功完成 (最近一次查询到的状态: "+truncate(snap.Status, 32)+"), 请先查询任务使网关获得最新状态")
	}
	dep := a.objectDeployment(job)
	if dep == nil {
		return core.NewError(http.StatusServiceUnavailable, core.CodeNoDeployment, "执行该任务的部署已不存在")
	}
	if _, exists := a.router.Resolve(req.ModelName); exists {
		return core.NewError(http.StatusConflict, core.CodeConflict, "模型名称已存在: "+truncate(req.ModelName, 128))
	}
	// The new deployment reuses the endpoint and credential of the deployment that ran the job.
	params := map[string]any{"model": dep.Provider + "/" + snap.FineTunedModel, "api_base": dep.APIBase, "region": dep.Region}
	if dep.Format != "" {
		params["format"] = dep.Format
	}
	if dep.APIVersion != "" {
		params["api_version"] = dep.APIVersion
	}
	if dep.CredentialName != "" {
		params["credential_name"] = dep.CredentialName
	} else {
		params["api_key"] = dep.APIKey
	}
	info := map[string]any{}
	for k, v := range req.ModelInfo {
		info[k] = v
	}
	info["fine_tuning_job"] = job.ID
	rec := &core.ModelRecord{ID: newID("m-"), ModelName: req.ModelName, Params: params, Info: info, CreatedAt: time.Now()}
	if err := a.saveModel(r.Context(), rec, id); err != nil {
		return err
	}
	a.audit(r, id, "fine_tuning.register", kindFineTune, job.ID, map[string]any{
		"model_name": req.ModelName, "model_id": rec.ID, "fine_tuned_model": snap.FineTunedModel, "deployment_id": dep.ID, "owner": job.Owner,
	})
	writeJSON(w, http.StatusOK, map[string]any{"model_id": rec.ID, "model_name": req.ModelName, "fine_tuned_model": snap.FineTunedModel,
		"deployment_of": dep.ID, "job_owner": job.Owner})
	return nil
}
