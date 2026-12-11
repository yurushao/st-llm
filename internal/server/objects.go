package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"stllm/internal/auth"
	"stllm/internal/core"
	"stllm/internal/provider"
)

// Shared machinery of the object-style OpenAI-compatible APIs: videos (videos.go), vector stores
// (vector_stores.go), fine-tuning (fine_tuning.go), assistants / threads / runs (assistants.go) and containers
// (containers.go). They all follow the rules files and batches established (files_batches.go):
//
// Tenant isolation. Every object lives in a provider account that all tenants of a deployment share, so the
// gateway records who created it (objectStore) and answers "not found" for any id it did not hand out to the
// caller's scope — the key's team when it has one, else the key itself; the master key sees everything. A
// foreign id is indistinguishable from an unknown one, in a path and in a request body alike: a request that
// REFERENCES another object (a file attached to a vector store, a training file, an assistant used by a run,
// a vector store listed in tool_resources ...) is checked field by field (checkRefs) before anything is sent.
// Lists are served from the gateway's index, never from the upstream's account-wide listing; the lists of
// sub-resources (messages of a thread, files of a vector store) are the upstream's, scoped by a parent the
// caller owns.
//
// Deployment pinning. An object is created on one deployment — chosen by the request's model, or for
// model-less APIs by `model` / `target_model_names` / `custom_llm_provider` (query, header or body, as
// LiteLLM reads them), general.default_object_model, general.default_batch_model, or the first accessible
// `openai` deployment. Every follow-up call goes to that deployment; objects referenced together must live on
// the same one.
//
// Asynchronous billing. Work that finishes after the request returned (a video job, a fine-tuning job, an
// assistant run) is billed when the gateway sees it finished — on the caller's own poll or, when nobody polls,
// by the gateway's reconciler (objectJobs) — exactly once per object: the database flips the object's billed
// flag with a compare-and-set before the spend row is written.

const (
	kindVideo       = "video"
	kindVectorStore = "vector_store"
	kindFineTune    = "ft_job"
	kindAssistant   = "assistant"
	kindThread      = "thread"
	kindRun         = "run"
	kindContainer   = "container"
)

// kindLabels are the names used in "not found" messages (OpenAI's wording).
var kindLabels = map[string]string{
	kindFile: "file", kindBatch: "batch", kindVideo: "video", kindVectorStore: "vector store", kindFineTune: "fine_tuning.job",
	kindAssistant: "assistant", kindThread: "thread", kindRun: "run", kindContainer: "container",
}

// objMeta is what the gateway itself records about an owned object (ownedObject.Meta).
type objMeta struct {
	Parent   string  `json:"parent,omitempty"`         // thread of a run
	Source   string  `json:"source,omitempty"`         // video this one was remixed / edited / extended from
	Name     string  `json:"name,omitempty"`           // display name for the console (vector store, assistant, container)
	Status   string  `json:"status,omitempty"`         // last status seen upstream
	Seconds  float64 `json:"seconds,omitempty"`        // videos: billed (or requested) duration
	Size     string  `json:"size,omitempty"`           // videos: size the price was looked up with
	Tokens   int64   `json:"tokens,omitempty"`         // runs / fine-tuning: tokens billed
	Cost     float64 `json:"cost,omitempty"`           // billed cost in the accounting currency (CNY)
	BilledAt int64   `json:"billed_at,omitempty"`      // unix seconds
	UpModel  string  `json:"upstream_model,omitempty"` // upstream model id the object was created with
	Result   string  `json:"result,omitempty"`         // fine-tuning: the fine-tuned model id
}

func (o *ownedObject) meta() objMeta {
	var m objMeta
	if len(o.Meta) > 0 {
		_ = json.Unmarshal(o.Meta, &m)
	}
	return m
}

func metaJSON(m objMeta) json.RawMessage {
	b, _ := json.Marshal(m)
	if string(b) == "{}" {
		return nil
	}
	return b
}

// setMeta stores the metadata of an existing object (and updates the in-memory copy).
func (a *App) setMeta(o *ownedObject, m objMeta) {
	o.Meta = metaJSON(m)
	if err := a.ext.objects.SetMeta(o.Kind, o.ID, o.Meta); err != nil {
		a.log.Error("更新对象元数据失败", "kind", o.Kind, "id", o.ID, "err", err)
	}
}

func objNotFound(kind, id string) *core.Error {
	e := core.ErrNotFound(fmt.Sprintf("No %s found with id '%s'.", kindLabels[kind], truncate(id, 128)))
	e.Type, e.Param = "invalid_request_error", "id"
	return e
}

// lookup returns the object when it exists AND belongs to the caller's scope; nil otherwise (malformed,
// unknown and foreign ids are the same answer).
func (a *App) lookup(id *auth.Identity, kind, raw string) *ownedObject {
	oid, valid := resourceID(raw)
	if !valid {
		return nil
	}
	if got, ok := a.ext.objects.Get(kind, oid); ok && mayAccess(id, got) {
		return got
	}
	return nil
}

// ownedObj loads the caller's object and the deployment holding it. Returns false after writing the error.
func (a *App) ownedObj(st *state, kind, raw string) (*ownedObject, *core.Deployment, bool) {
	o := a.lookup(st.id, kind, raw)
	if o == nil {
		st.fail(objNotFound(kind, raw))
		return nil, nil, false
	}
	st.model, st.group = o.Model, o.Group
	st.log.ModelGroup = o.Group
	dep := a.objectDeployment(o)
	if dep == nil {
		st.fail(core.NewError(http.StatusServiceUnavailable, core.CodeNoDeployment, "保存该对象的部署已不存在, 无法访问"))
		return nil, nil, false
	}
	if !st.regionAdmits(dep) {
		st.fail(core.ErrForbidden(core.CodeDataResidency, "数据驻留策略不允许访问该部署上的对象"))
		return nil, nil, false
	}
	a.noteDeployment(st, dep)
	st.log.UpstreamModel = o.meta().UpModel
	return o, dep, true
}

// checkSpend is run before a follow-up call that consumes paid upstream work (a remix, a run, a search): the
// caller must still be allowed to use the object's model and must have budget left.
func (st *state) checkSpend(o *ownedObject) bool {
	if st.a.auth.SelectTeamForModel(st.id, o.Model, o.Group) {
		st.log.TeamID = st.id.TeamID
	}
	if err := st.a.auth.CheckModel(st.id, o.Model, o.Group); err != nil {
		st.fail(core.AsError(err))
		return false
	}
	if err := st.a.auth.CheckBudget(st.r.Context(), st.id); err != nil {
		st.fail(budgetError(err))
		return false
	}
	return true
}

// ---------- target selection for model-less creation ----------

// objTarget is how a model-less request names where its object should live.
type objTarget struct{ model, targets, provider string }

func (t objTarget) explicit() bool { return t.model != "" || t.targets != "" || t.provider != "" }

// readTarget collects the target the LiteLLM way: `custom-llm-provider` header, then query, then body; the
// model from the query or the X-Stllm-Model / X-Litellm-Model header; `target_model_names` from query or body.
// The body's routing fields are removed (they are the gateway's, not the upstream's).
func readTarget(r *http.Request, body map[string]any) objTarget {
	q := r.URL.Query()
	t := objTarget{
		model:    firstNonBlank(q.Get("model"), firstNonBlank(r.Header.Get("X-Stllm-Model"), r.Header.Get("X-Litellm-Model"))),
		targets:  q.Get("target_model_names"),
		provider: firstNonBlank(r.Header.Get("Custom-Llm-Provider"), q.Get("custom_llm_provider")),
	}
	if body != nil {
		switch v := body["target_model_names"].(type) {
		case string:
			t.targets = firstNonBlank(t.targets, v)
		case []any:
			var names []string
			for _, e := range v {
				if s, ok := e.(string); ok {
					names = append(names, s)
				}
			}
			t.targets = firstNonBlank(t.targets, strings.Join(names, ","))
		}
		if v, ok := body["custom_llm_provider"].(string); ok {
			t.provider = firstNonBlank(t.provider, v)
		}
		delete(body, "target_model_names")
		delete(body, "custom_llm_provider")
	}
	t.model, t.targets, t.provider = strings.TrimSpace(t.model), strings.TrimSpace(t.targets), strings.TrimSpace(t.provider)
	return t
}

// objectFormat: the object APIs exist on OpenAI-compatible and Azure upstreams only.
func objectFormat(d *core.Deployment) bool {
	return d.Format == core.FormatOpenAI || d.Format == core.FormatAzure || d.Format == ""
}

// pickObjDeployment returns the first deployment of a group that can hold objects of the state's endpoint.
func (a *App) pickObjDeployment(st *state, group, providerName string) *core.Deployment {
	for _, d := range a.router.GroupDeployments(group) {
		if !d.Blocked && objectFormat(d) && st.regionAdmits(d) && st.tagAdmits(d) && endpointServes(d, st.endpoint) && providerMatches(d, providerName) {
			return d
		}
	}
	return nil
}

// bindObject resolves the deployment a model-less object is created on and runs the model access, endpoint,
// budget and residency checks on the resolved model group. what names the API in error messages.
func (a *App) bindObject(st *state, t objTarget, what string) (*core.Deployment, bool) {
	bad := func(param, msg string) (*core.Deployment, bool) {
		e := core.ErrBadRequest(msg)
		e.Param = param
		st.fail(e)
		return nil, false
	}
	model, providerName := t.model, t.provider
	if model == "" && t.targets != "" {
		var names []string
		for _, n := range strings.Split(t.targets, ",") {
			if n = strings.TrimSpace(n); n != "" {
				names = append(names, n)
			}
		}
		if len(names) > 1 {
			return bad("target_model_names", "target_model_names 仅支持一个模型 (only one target model is supported)")
		}
		if len(names) == 1 {
			model = names[0]
		}
	}
	implicit := false
	if model == "" && providerName == "" {
		model = firstNonBlank(st.cfg.General.DefaultObjectModel, st.cfg.General.DefaultBatchModel)
		if model == "" {
			providerName, implicit = "openai", true // LiteLLM's default provider for these APIs
		}
	}
	if model == "" {
		for _, g := range a.router.Groups() {
			if a.auth.CheckModel(st.id, g, g) == nil && a.pickObjDeployment(st, g, providerName) != nil {
				model = g
				break
			}
		}
		if model == "" && implicit {
			return bad("model", fmt.Sprintf("%s 需要指定目标: 请通过 model、target_model_names 或 custom_llm_provider 指定, 或配置 general.default_object_model "+
				"(no target: pass model, target_model_names or custom_llm_provider)", what))
		}
		if model == "" {
			return bad("custom_llm_provider", fmt.Sprintf("没有可用的 %s 部署支持 %s", truncate(providerName, 64), what))
		}
	}
	if target, isAlias := st.id.ResolveAlias(model); isAlias {
		model = target
	}
	st.model = model
	st.log.ModelGroup = truncate(model, 128)
	group, ok := a.router.Resolve(model)
	if !ok {
		if err := a.auth.CheckModel(st.id, model, ""); err != nil && (len(st.id.KeyModels) > 0 || len(st.id.TeamModels) > 0) {
			st.fail(core.AsError(err))
			return nil, false
		}
		st.fail(errUnknownModel(model))
		return nil, false
	}
	st.group, st.log.ModelGroup = group, group
	if a.auth.SelectTeamForModel(st.id, model, group) {
		st.log.TeamID = st.id.TeamID
	}
	if err := a.auth.CheckModel(st.id, model, group); err != nil {
		st.fail(core.AsError(err))
		return nil, false
	}
	if !st.gateEndpoint() {
		return nil, false
	}
	if err := a.auth.CheckBudget(st.r.Context(), st.id); err != nil {
		st.fail(budgetError(err))
		return nil, false
	}
	dep := a.pickObjDeployment(st, group, providerName)
	if dep == nil {
		st.fail(core.NewError(http.StatusBadRequest, core.CodeNoDeployment,
			fmt.Sprintf("模型 %s 没有支持 %s 且符合数据驻留策略的 OpenAI 兼容部署", truncate(model, 128), what)))
		return nil, false
	}
	a.noteDeployment(st, dep)
	return dep, true
}

// pinTo makes an already resolved object deployment the target of the request (after access was checked).
func (st *state) pinTo(o *ownedObject, dep *core.Deployment) {
	st.model, st.group = o.Model, o.Group
	st.log.ModelGroup = o.Group
	st.a.noteDeployment(st, dep)
}

// ---------- references to other objects ----------

// refKinds maps the request fields that reference another upstream object to the kind referenced.
var refKinds = map[string]string{
	"file_id": kindFile, "file_ids": kindFile, "training_file": kindFile, "validation_file": kindFile, "input_file_id": kindFile,
	"vector_store_id": kindVectorStore, "vector_store_ids": kindVectorStore,
	"assistant_id":  kindAssistant,
	"container_ids": kindContainer, // synthesized by responseRefs from code_interpreter tools
}

// refOpaque are fields whose content is the caller's free-form data, not API structure: a key called
// "file_id" in there is not a reference.
var refOpaque = map[string]bool{"metadata": true, "attributes": true, "parameters": true, "filters": true, "arguments": true, "output": true}

const maxRefs = 2048

// checkRefs walks a request body and verifies that every object it references belongs to the caller and lives
// on one deployment: *dep when it is already pinned, else the deployment of the first reference (returned
// through dep). It returns the referenced objects. A reference the caller may not use is a 400 that reads
// like an unknown id.
func (st *state) checkRefs(body any, dep **core.Deployment) ([]*ownedObject, bool) {
	var refs []*ownedObject
	var fail *core.Error
	seen := map[string]bool{}
	check := func(field, kind, id string) {
		if fail != nil || id == "" || seen[kind+"\x00"+id] {
			return
		}
		if len(seen) >= maxRefs {
			fail = core.ErrBadRequest("请求引用的对象过多")
			return
		}
		seen[kind+"\x00"+id] = true
		o := st.a.lookup(st.id, kind, id)
		if o == nil && st.id.IsMaster {
			if _, known := st.a.ext.objects.Get(kind, id); !known {
				return // the master key may reference objects created outside the gateway
			}
		}
		if o == nil {
			fail = core.ErrBadRequest(fmt.Sprintf("%s: No %s found with id '%s'. (不存在或无权访问)", field, kindLabels[kind], truncate(id, 128)))
			fail.Param = field
			return
		}
		d := st.a.objectDeployment(o)
		if d == nil {
			fail = core.NewError(http.StatusServiceUnavailable, core.CodeNoDeployment, fmt.Sprintf("%s: 保存该对象的部署已不存在", field))
			return
		}
		if *dep == nil {
			*dep = d
		} else if d.ID != (*dep).ID {
			fail = core.ErrBadRequest(fmt.Sprintf("%s: %s '%s' 位于另一个部署上, 不能在本次请求中引用 (objects referenced together must live on the same deployment)",
				field, kindLabels[kind], truncate(id, 128)))
			fail.Param = field
			return
		}
		refs = append(refs, o)
	}
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if fail != nil || depth > 24 {
			return
		}
		switch t := v.(type) {
		case map[string]any:
			for k, e := range t {
				if refOpaque[k] {
					continue
				}
				if kind, isRef := refKinds[k]; isRef {
					switch ev := e.(type) {
					case string:
						check(k, kind, ev)
						continue
					case []any:
						for _, x := range ev {
							if s, ok := x.(string); ok {
								check(k, kind, s)
							} else {
								walk(x, depth+1)
							}
						}
						continue
					}
				}
				walk(e, depth+1)
			}
		case []any:
			for _, e := range t {
				walk(e, depth+1)
			}
		}
	}
	walk(body, 0)
	if fail != nil {
		st.fail(fail)
		return nil, false
	}
	return refs, true
}

// ---------- forwarding ----------

// call performs one upstream call on a pinned deployment. Returns false after writing the error.
func (st *state) call(dep *core.Deployment, c provider.Call) (*provider.Response, bool) {
	st.noteAttempt()
	resp, err := st.a.upstream.Do(st.r.Context(), dep, c)
	if err != nil {
		st.fail(core.AsError(err))
		return nil, false
	}
	return resp, true
}

// passQuery re-encodes the allowed query parameters of the client's request for the upstream.
func passQuery(r *http.Request, allowed ...string) string {
	q := r.URL.Query()
	out := url.Values{}
	for _, k := range allowed {
		for _, v := range q[k] {
			if len(v) <= 512 {
				out.Add(k, v)
			}
		}
	}
	return out.Encode()
}

// upstreamBody serializes a request body for the upstream without the gateway's own fields.
func upstreamBody(body map[string]any, dep *core.Deployment) ([]byte, *core.Error) {
	out := shallowCopy(body)
	for _, f := range gatewayFields {
		delete(out, f)
	}
	delete(out, "target_model_names")
	delete(out, "custom_llm_provider")
	if dep != nil {
		for _, p := range dep.DropParams {
			delete(out, p)
		}
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return nil, core.ErrBadRequest("请求体无法序列化")
	}
	return raw, nil
}

// objectID extracts "id" from an upstream object.
func objectID(body []byte) string {
	var obj struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(body, &obj) != nil {
		return ""
	}
	if _, ok := resourceID(obj.ID); !ok {
		return ""
	}
	return obj.ID
}

func badUpstreamObject(what string) *core.Error {
	e := core.NewError(http.StatusBadGateway, core.CodeUpstreamError, "上游返回了无法解析的"+what+"对象")
	e.Upstream = true
	return e
}

// adopt records the ownership of an object the upstream just created. When the record cannot be written the
// object is unreachable for everyone, so undo (may be nil) is given the chance to remove it upstream.
func (st *state) adopt(kind string, dep *core.Deployment, id string, snapshot []byte, meta objMeta, undo func(ctx context.Context)) (*ownedObject, bool) {
	owner, ok := objOwner(st.id)
	if !ok {
		st.fail(core.ErrForbidden(core.CodePermissionDenied, "当前身份无法拥有对象"))
		return nil, false
	}
	rec := &ownedObject{
		Kind: kind, ID: id, Owner: owner, KeyHash: st.id.KeyHash, KeyAlias: st.id.KeyAlias, TeamID: st.id.TeamID, UserID: st.id.UserID,
		DepID: dep.ID, Group: st.group, Model: st.model, Provider: dep.Provider, APIBase: dep.APIBase,
		Created: time.Now().Unix(), Object: snapshot, Meta: metaJSON(meta),
	}
	if err := st.a.ext.objects.Put(rec); err != nil {
		if undo != nil {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(st.r.Context()), 10*time.Second)
			undo(ctx)
			cancel()
		}
		st.fail(core.ErrInternal("无法保存对象归属记录", err))
		return nil, false
	}
	st.log.Tags = appendTag(st.log.Tags, kind+":"+id)
	return rec, true
}

func appendTag(tags []string, t string) []string {
	for _, have := range tags {
		if have == t {
			return tags
		}
	}
	return append(tags, truncate(t, 64))
}

// canOwn refuses callers that have no tenant scope before anything is created for them.
func (st *state) canOwn() bool {
	if _, ok := objOwner(st.id); !ok {
		st.fail(core.ErrForbidden(core.CodePermissionDenied, "当前身份无法拥有对象"))
		return false
	}
	return true
}

// refresh stores a newer upstream representation of an owned object.
func (a *App) refresh(o *ownedObject, body []byte) {
	if len(body) == 0 || string(body) == string(o.Object) {
		return
	}
	o.Object = body
	if err := a.ext.objects.Put(o); err != nil {
		a.log.Error("更新对象归属记录失败", "kind", o.Kind, "id", o.ID, "err", err)
	}
}

// ---------- index-backed lists ----------

// serveIndex answers a list call from the ownership index: the caller's objects of one kind (every tenant's
// for the master key), paged with OpenAI's limit / after / before / order. keep may narrow the set; refresh
// may re-read the page from upstream before it is written.
func (st *state) serveIndex(kind string, keep func(*ownedObject) bool, refresh func([]*ownedObject), defLimit, maxLimit int) {
	owner, ok := objOwner(st.id)
	if !ok {
		st.fail(core.ErrForbidden(core.CodePermissionDenied, "当前身份无法拥有对象"))
		return
	}
	if st.id.IsMaster {
		owner = ""
	}
	objs := st.a.ext.objects.List(kind, owner)
	if keep != nil {
		kept := objs[:0]
		for _, o := range objs {
			if keep(o) {
				kept = append(kept, o)
			}
		}
		objs = kept
	}
	st.serveObjects(objs, refresh, defLimit, maxLimit)
}

// serveObjects writes one page of objects (in creation order) as an OpenAI list, paged with limit / after /
// before / order; refresh may re-read the page before it is written.
func (st *state) serveObjects(objs []*ownedObject, refresh func([]*ownedObject), defLimit, maxLimit int) {
	q := st.r.URL.Query()
	if q.Get("order") != "asc" { // newest first by default
		for i, j := 0, len(objs)-1; i < j; i, j = i+1, j-1 {
			objs[i], objs[j] = objs[j], objs[i]
		}
	}
	if after := q.Get("after"); after != "" {
		for i, o := range objs {
			if o.ID == after {
				objs = objs[i+1:]
				break
			}
		}
	}
	if before := q.Get("before"); before != "" {
		for i, o := range objs {
			if o.ID == before {
				objs = objs[:i]
				break
			}
		}
	}
	limit := defLimit
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 {
		limit = min(n, maxLimit)
	}
	hasMore := len(objs) > limit
	if hasMore {
		objs = objs[:limit]
	}
	if refresh != nil {
		refresh(objs)
	}
	data := make([]json.RawMessage, 0, len(objs))
	for _, o := range objs {
		if len(o.Object) > 0 {
			data = append(data, o.Object)
		}
	}
	out := map[string]any{"object": "list", "data": data, "has_more": hasMore}
	if len(objs) > 0 {
		out["first_id"], out["last_id"] = objs[0].ID, objs[len(objs)-1].ID
	}
	writeJSON(st.w, http.StatusOK, out)
	st.finish(core.Usage{}, 0, nil)
}

// ---------- guardrail text ----------

// guardValue applies fn to the user-written text inside a request value: a string, a list of strings, a list
// of content parts ({"type":"text","text":"..."} and the input_text / output_text variants), or a list of
// messages ({"role":..., "content": <any of the former>}). Other values are returned unchanged.
func guardValue(v any, fn func(string) string) any {
	switch t := v.(type) {
	case string:
		return fn(t)
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			switch et := e.(type) {
			case string:
				out[i] = fn(et)
			case map[string]any:
				m := shallowCopy(et)
				if s, ok := m["text"].(string); ok {
					m["text"] = fn(s)
				}
				if c, has := m["content"]; has {
					m["content"] = guardValue(c, fn)
				}
				out[i] = m
			default:
				out[i] = e
			}
		}
		return out
	}
	return v
}

// guardBody runs the input guardrails over the named fields of the JSON body (see guardValue) and returns the
// text that was checked, for token estimation. Returns false after writing the error.
func (st *state) guardBody(fields ...string) (string, bool) {
	body := shallowCopy(st.body)
	ok := st.applyInputGuardrails(func(fn func(string) string) {
		for _, f := range fields {
			if v, exists := body[f]; exists {
				body[f] = guardValue(v, fn)
			}
		}
	})
	if !ok {
		return "", false
	}
	stripGuardMetadata(body)
	st.body = body
	var sb strings.Builder
	for _, f := range fields {
		guardValue(body[f], func(s string) string { sb.WriteString(s); sb.WriteByte('\n'); return s })
	}
	return sb.String(), true
}

// guardOutputText runs the output guardrails over text an upstream returned (search results, retrieved
// chunks). It returns the possibly masked text function to apply, or blocked=true after the request was
// refused (the caller must still finish the request with the usage it owes).
func (st *state) guardOutput(text string) (mask func(string) string, blocked bool) {
	if st.guards == nil || !st.guards.HasOutput() || text == "" {
		return nil, false
	}
	ctx := st.r.Context()
	t0 := st.tr.now()
	_, v := st.guards.CheckOutputRec(ctx, text, st.gr.rec)
	st.tr.guard("output", t0, &v)
	st.noteVerdict(v)
	if v.Blocked {
		st.a.metrics.GuardrailEvent(v.Guardrail, "block")
		e := core.NewError(http.StatusBadRequest, core.CodeContentPolicy, guardBlockMessage(v, "返回内容触发了内容安全策略, 已被拦截"))
		st.guardHeaders()
		writeErr(st.w, st.r, e, st.format)
		st.log.Status, st.log.HTTPStatus, st.log.ErrorCode, st.log.ErrorMessage = "blocked", e.Status, e.Code, e.Message
		return nil, true
	}
	if v.Masked > 0 {
		return func(s string) string {
			m, _ := st.guards.CheckOutput(ctx, s)
			return m
		}, false
	}
	return nil, false
}

// ---------- multipart ----------

// readUploadForm parses a multipart request under the upload size limit. Parts above 8 MiB in total are kept
// in temporary files (removed by net/http when the request ends), never in memory. st.body receives the
// form's model so resolveModel works.
func (st *state) readUploadForm() bool {
	st.r.Body = http.MaxBytesReader(st.w, st.r.Body, int64(st.cfg.Server.MaxUploadMB)<<20)
	if err := st.r.ParseMultipartForm(8 << 20); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			st.fail(core.NewError(http.StatusRequestEntityTooLarge, core.CodeBodyTooLarge,
				fmt.Sprintf("上传内容超过上限 %d MB", st.cfg.Server.MaxUploadMB)))
		} else {
			st.fail(core.ErrBadRequest("请求体不是合法的 multipart/form-data"))
		}
		return false
	}
	st.body = map[string]any{"model": st.r.FormValue("model")}
	return true
}

// formStream encodes a parsed multipart form for an upstream as a stream: the text fields (with overrides
// applied; an empty override removes the field), then every file part copied from the form's own storage.
// Nothing is assembled in memory, and the stream can be produced again for a retry. The caller must Close the
// reader (provider.Do's transport does) so the writer goroutine ends.
func formStream(form *multipart.Form, override map[string]string) (io.ReadCloser, string) {
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	go func() {
		err := func() error {
			keys := make([]string, 0, len(form.Value))
			for k := range form.Value {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				if ov, has := override[k]; has {
					if ov != "" {
						if err := mw.WriteField(k, ov); err != nil {
							return err
						}
					}
					continue
				}
				for _, v := range form.Value[k] {
					if err := mw.WriteField(k, v); err != nil {
						return err
					}
				}
			}
			for k, ov := range override {
				if _, has := form.Value[k]; !has && ov != "" {
					if err := mw.WriteField(k, ov); err != nil {
						return err
					}
				}
			}
			fkeys := make([]string, 0, len(form.File))
			for k := range form.File {
				fkeys = append(fkeys, k)
			}
			sort.Strings(fkeys)
			for _, k := range fkeys {
				for _, fh := range form.File[k] {
					hdr := textproto.MIMEHeader{}
					hdr.Set("Content-Disposition", mime.FormatMediaType("form-data", map[string]string{"name": k, "filename": firstNonBlank(fh.Filename, "upload")}))
					hdr.Set("Content-Type", firstNonBlank(fh.Header.Get("Content-Type"), "application/octet-stream"))
					part, err := mw.CreatePart(hdr)
					if err != nil {
						return err
					}
					f, err := fh.Open()
					if err != nil {
						return err
					}
					_, err = io.Copy(part, f)
					_ = f.Close()
					if err != nil {
						return err
					}
				}
			}
			return mw.Close()
		}()
		_ = pw.CloseWithError(err)
	}()
	return pr, mw.FormDataContentType()
}

// streamDownload relays an unbuffered upstream body to the client. The content was fetched with a credential
// shared by all tenants, so it is always served as an attachment and never sniffed.
func (st *state) streamDownload(resp *provider.Response, fallbackType string) {
	defer resp.Raw.Close()
	h := st.w.Header()
	h.Set("Content-Type", firstNonBlank(resp.ContentType, fallbackType))
	if cl := resp.Header.Get("Content-Length"); cl != "" && resp.Header.Get("Content-Encoding") == "" {
		h.Set("Content-Length", cl)
	}
	for _, k := range []string{"Content-Range", "Accept-Ranges", "Etag", "Last-Modified"} {
		if v := resp.Header.Get(k); v != "" {
			h.Set(k, v)
		}
	}
	h.Set("Content-Disposition", "attachment")
	status := http.StatusOK
	if resp.Status == http.StatusPartialContent {
		status = resp.Status
	}
	st.w.WriteHeader(status)
	st.ttft = time.Since(st.start)
	if _, err := io.Copy(st.w, resp.Raw); err != nil {
		st.finishErr(&core.Error{Status: 499, Code: core.CodeInvalidRequest, Message: "内容传输中断", Cause: err})
		return
	}
	st.finish(core.Usage{}, 0, nil)
}

// ---------- asynchronous billing ----------

// recordObjectSpend writes the spend row of work that finished asynchronously, charged to the creator of the
// object. The caller has already won the object's billed flag.
func (a *App) recordObjectSpend(caller *auth.Identity, o *ownedObject, dep *core.Deployment, endpoint, requestID string,
	usage core.Usage, cost float64, upModel string, bd *core.CostBreakdown, tags ...string) {
	cfg := a.cfg.Load()
	now := time.Now()
	l := core.SpendLog{
		RequestID: requestID, StartTime: now, EndTime: now, Day: now.In(a.loc).Format("2006-01-02"),
		KeyHash: o.KeyHash, KeyAlias: o.KeyAlias, TeamID: o.TeamID, UserID: o.UserID,
		Endpoint: endpoint, ModelGroup: o.Group, DeploymentID: dep.ID, Provider: dep.Provider,
		UpstreamModel: firstNonBlank(upModel, dep.UpstreamModel),
		PromptTokens:  usage.PromptTokens, CompletionTokens: usage.CompletionTokens, CacheReadTokens: usage.CacheReadTokens,
		TotalTokens: usage.Total(), Cost: cost, Status: "success", HTTPStatus: http.StatusOK, Attempts: 1,
		Tags: append([]string{o.Kind + ":" + truncate(o.ID, 48)}, tags...), CostBreakdown: bd,
		SkipUserSpend: o.TeamID != "" && o.UserID != "" && !cfg.General.UserBudgetAppliesToTeamKeys && !strings.HasPrefix(o.KeyHash, "jwt:"),
	}
	if l.CostBreakdown == nil {
		l.CostBreakdown = costBreakdown(dep, usage, cost, cfg.General.USDToCNY)
	}
	if caller != nil && !caller.IsMaster && caller.KeyHash != "" && caller.KeyHash == o.KeyHash {
		a.auth.AddSpend(caller, cost) // in-memory budget counters; other replicas / keys catch up from the store
	}
	if o.TeamID != "" {
		lctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		if t, terr := a.auth.LookupTeam(lctx, o.TeamID); terr == nil && t.OrgID != "" {
			l.Charges = []core.Charge{{Kind: core.ScopeOrg, ID: t.OrgID}}
		}
		cancel()
	}
	if o.KeyHash != "" {
		lctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		a.attributeKeyProject(lctx, &l)
		cancel()
	}
	a.metrics.ObserveRequest(&l)
	a.recorder.Record(&l)
}

// priceFX is the factor that converts a deployment's prices into the accounting currency.
func priceFX(p core.Pricing, usdToCNY float64) float64 {
	if strings.EqualFold(strings.TrimSpace(p.Currency), "USD") {
		return usdToCNY
	}
	return 1
}

// The object and auxiliary endpoints are gated by model capability like the original ones (endpoint_gate.go):
// a deployment that declares the endpoints it serves — model_info.supported_endpoints with
// enforce_supported_endpoints, or a restricting mode such as embedding / video_generation / ocr / search —
// is never sent a call of another endpoint family.
func init() {
	for endpoint, paths := range map[string][2]string{
		core.EndpointVideos:          {"/videos", "/v1/videos"},
		core.EndpointVectorStores:    {"/vector_stores", "/v1/vector_stores"},
		core.EndpointFineTuning:      {"/fine_tuning/jobs", "/v1/fine_tuning/jobs"},
		core.EndpointAssistants:      {"/assistants", "/v1/assistants"},
		core.EndpointThreads:         {"/threads", "/v1/threads"},
		core.EndpointContainers:      {"/containers", "/v1/containers"},
		core.EndpointModerations:     {"/moderations", "/v1/moderations"},
		core.EndpointOCR:             {"/ocr", "/v1/ocr"},
		core.EndpointSearch:          {"/search", "/v1/search"},
		core.EndpointImageVariations: {"/images/variations", "/v1/images/variations"},
		core.EndpointTranslation:     {"/audio/translations", "/v1/audio/translations"},
	} {
		gatedEndpoints[endpoint] = paths
	}
}
