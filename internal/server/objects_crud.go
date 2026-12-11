package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"stllm/internal/convert"
	"stllm/internal/core"
	"stllm/internal/observe"
	"stllm/internal/provider"
)

// Generic handlers of the object APIs: create / retrieve / modify / delete / list of a top-level object kind
// and calls on the sub-resources of an owned object. See objects.go for the rules they implement.

// objAPI describes one top-level object family.
type objAPI struct {
	endpoint string // core.Endpoint* (upstream collection path and spend-log endpoint)
	kind     string // ownership kind
	what     string // name of the API in error messages
	beta     bool   // send OpenAI-Beta: assistants=v2 (Assistants API)
	// nameField is the request / object field shown as the object's name in the console.
	nameField string
}

// assistantsBeta returns the OpenAI-Beta header for an Assistants API call: the client's own value when it
// sent one, else assistants=v2.
func assistantsBeta(r *http.Request) http.Header {
	v := "assistants=v2"
	if r != nil {
		if c := r.Header.Get("OpenAI-Beta"); c != "" && len(c) < 128 {
			v = c
		}
	}
	return http.Header{"Openai-Beta": {v}}
}

func (api objAPI) header(r *http.Request) http.Header {
	if api.beta {
		return assistantsBeta(r)
	}
	return nil
}

// placeObject decides where a new object goes. An explicit target (model / target_model_names /
// custom_llm_provider) is bound first and every referenced object must live there; without one the object
// goes where the objects it references live (their model must still be accessible and within budget); with
// neither, fallback (may be nil) proposes an object to co-locate with, else the configured default applies.
func (st *state) placeObject(t objTarget, what string, fallback func() *ownedObject) (*core.Deployment, []*ownedObject, bool) {
	var dep *core.Deployment
	if t.explicit() {
		d, ok := st.a.bindObject(st, t, what)
		if !ok {
			return nil, nil, false
		}
		dep = d
		refs, ok := st.checkRefs(st.body, &dep)
		return dep, refs, ok
	}
	refs, ok := st.checkRefs(st.body, &dep)
	if !ok {
		return nil, nil, false
	}
	near := (*ownedObject)(nil)
	if len(refs) > 0 {
		near = refs[0]
	} else if fallback != nil {
		if near = fallback(); near != nil {
			if dep = st.a.objectDeployment(near); dep == nil {
				near = nil
			}
		}
	}
	if near != nil {
		if !st.regionAdmits(dep) {
			st.fail(core.ErrForbidden(core.CodeDataResidency, "数据驻留策略不允许使用该部署"))
			return nil, nil, false
		}
		if !st.checkSpend(near) {
			return nil, nil, false
		}
		st.pinTo(near, dep)
		return dep, refs, true
	}
	d, ok := st.a.bindObject(st, t, what)
	return d, refs, ok
}

// createOpts tunes objCreate.
type createOpts struct {
	// modelInBody: the body's `model` names the gateway model the object is created with (assistants); it is
	// access-checked and rewritten to the deployment's upstream model id.
	modelInBody bool
	guard       []string // text fields the input guardrails check
	audit       string   // audit action
	fallback    func(*state) *ownedObject
	// after runs once the object is recorded (may add related ownership records).
	after func(st *state, rec *ownedObject, dep *core.Deployment, body []byte)
}

// objCreate handles POST /<collection> with a JSON body.
func (a *App) objCreate(api objAPI, opts createOpts) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		st := a.newState(w, r, api.endpoint, core.FormatOpenAI)
		if !st.authenticate() || !st.canOwn() || !st.readJSON() {
			return
		}
		t := readTarget(r, st.body)
		if opts.modelInBody {
			m, _ := st.body["model"].(string)
			if strings.TrimSpace(m) == "" {
				st.fail(errMissingModel())
				return
			}
			t = objTarget{model: m, provider: t.provider}
		}
		var fb func() *ownedObject
		if opts.fallback != nil {
			fb = func() *ownedObject { return opts.fallback(st) }
		}
		dep, _, ok := st.placeObject(t, api.what, fb)
		if !ok {
			return
		}
		st.log.EndUser = endUser(st.body)
		st.log.Tags = requestTags(r, st.body)
		text, ok := st.guardBody(opts.guard...)
		if !ok {
			return
		}
		st.est = convert.EstimateTokens(text)
		if !st.rateLimit() {
			return
		}
		out := st.body
		if opts.modelInBody {
			up, err := a.upstreamModelFor(r.Context(), dep, st.model)
			if err != nil {
				st.fail(core.AsError(err))
				return
			}
			out = shallowCopy(st.body)
			out["model"] = up
		}
		raw, berr := upstreamBody(out, dep)
		if berr != nil {
			st.fail(berr)
			return
		}
		resp, ok := st.call(dep, provider.Call{Endpoint: api.endpoint, Body: raw, Header: api.header(r)})
		if !ok {
			return
		}
		id := objectID(resp.Body)
		if id == "" {
			st.fail(badUpstreamObject(api.what))
			return
		}
		meta := objMeta{}
		if api.nameField != "" {
			name, _ := st.body[api.nameField].(string)
			meta.Name = truncate(name, 200)
		}
		rec, ok := st.adopt(api.kind, dep, id, resp.Body, meta, func(ctx context.Context) {
			_, _ = a.upstream.Do(ctx, dep, provider.Call{Endpoint: api.endpoint, Method: http.MethodDelete, Path: "/" + id, Header: api.header(nil)})
		})
		if !ok {
			return
		}
		if opts.after != nil {
			opts.after(st, rec, dep, resp.Body)
		}
		a.audit(r, st.id, opts.audit, api.kind, id, map[string]any{"model": st.model, "deployment_id": dep.ID, "owner": rec.Owner, "name": meta.Name})
		st.guardHeaders()
		writeRaw(w, http.StatusOK, "", st.attachGuardInfo(resp.Body))
		st.finish(core.Usage{}, 0, nil)
	}
}

// objGet handles GET /<collection>/{id}.
func (a *App) objGet(api objAPI) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		st := a.newState(w, r, api.endpoint, core.FormatOpenAI)
		if !st.authenticate() {
			return
		}
		o, dep, ok := a.ownedObj(st, api.kind, r.PathValue("id"))
		if !ok || !st.rateLimit() {
			return
		}
		resp, ok := st.call(dep, provider.Call{Endpoint: api.endpoint, Method: http.MethodGet, Path: "/" + o.ID, Header: api.header(r)})
		if !ok {
			return
		}
		a.refresh(o, resp.Body)
		st.log.Tags = appendTag(st.log.Tags, api.kind+":"+o.ID)
		writeRaw(w, http.StatusOK, "", resp.Body)
		st.finish(core.Usage{}, 0, nil)
	}
}

// objModify handles POST /<collection>/{id}: the body may reference other objects, which must be the caller's
// and live on the object's deployment.
func (a *App) objModify(api objAPI, opts createOpts) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		st := a.newState(w, r, api.endpoint, core.FormatOpenAI)
		if !st.authenticate() || !st.readJSON() {
			return
		}
		o, dep, ok := a.ownedObj(st, api.kind, r.PathValue("id"))
		if !ok {
			return
		}
		readTarget(r, st.body) // routing fields are not the upstream's
		if _, ok := st.checkRefs(st.body, &dep); !ok {
			return
		}
		out := st.body
		if m, has := st.body["model"].(string); has && opts.modelInBody {
			// Changing an assistant's model is a model access decision like creating it.
			group, found := a.router.Resolve(m)
			if !found || !a.groupHolds(group, dep) {
				e := core.ErrBadRequest("model 必须是由该对象所在部署提供的网关模型 (the model must be served by the deployment holding this object)")
				e.Param = "model"
				st.fail(e)
				return
			}
			if err := a.auth.CheckModel(st.id, m, group); err != nil {
				st.fail(core.AsError(err))
				return
			}
			up, err := a.upstreamModelFor(r.Context(), dep, m)
			if err != nil {
				st.fail(core.AsError(err))
				return
			}
			out = shallowCopy(st.body)
			out["model"] = up
			o.Model, o.Group = m, group
			st.body = out
		}
		text, ok := st.guardBody(opts.guard...)
		if !ok {
			return
		}
		st.est = convert.EstimateTokens(text)
		if !st.rateLimit() {
			return
		}
		raw, berr := upstreamBody(st.body, dep)
		if berr != nil {
			st.fail(berr)
			return
		}
		resp, ok := st.call(dep, provider.Call{Endpoint: api.endpoint, Path: "/" + o.ID, Body: raw, Header: api.header(r)})
		if !ok {
			return
		}
		if string(resp.Body) == string(o.Object) {
			o.Object = nil // force the Put: model / group may have changed
		}
		a.refresh(o, resp.Body)
		a.audit(r, st.id, opts.audit, api.kind, o.ID, map[string]any{"model": o.Model, "deployment_id": dep.ID, "owner": o.Owner})
		st.log.Tags = appendTag(st.log.Tags, api.kind+":"+o.ID)
		st.guardHeaders()
		writeRaw(w, http.StatusOK, "", st.attachGuardInfo(resp.Body))
		st.finish(core.Usage{}, 0, nil)
	}
}

// groupHolds reports whether a model group has a deployment on the provider account of dep.
func (a *App) groupHolds(group string, dep *core.Deployment) bool {
	for _, d := range a.router.GroupDeployments(group) {
		if d.ID == dep.ID || sameAccount(d, dep) {
			return true
		}
	}
	return false
}

// objDelete handles DELETE /<collection>/{id}.
func (a *App) objDelete(api objAPI, auditAction string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		st := a.newState(w, r, api.endpoint, core.FormatOpenAI)
		if !st.authenticate() {
			return
		}
		o, dep, ok := a.ownedObj(st, api.kind, r.PathValue("id"))
		if !ok || !st.rateLimit() {
			return
		}
		resp, err := a.upstream.Do(r.Context(), dep, provider.Call{Endpoint: api.endpoint, Method: http.MethodDelete, Path: "/" + o.ID, Header: api.header(r)})
		if err != nil {
			e := core.AsError(err)
			if e.Status == http.StatusNotFound { // already gone upstream: forget it here as well
				_ = a.ext.objects.Delete(api.kind, o.ID)
			}
			st.fail(e)
			return
		}
		if derr := a.ext.objects.Delete(api.kind, o.ID); derr != nil {
			a.log.Error("删除对象归属记录失败", "kind", api.kind, "id", o.ID, "err", derr)
		}
		a.audit(r, st.id, auditAction, api.kind, o.ID, map[string]any{"model": o.Model, "deployment_id": dep.ID, "owner": o.Owner})
		st.log.Tags = appendTag(st.log.Tags, api.kind+":"+o.ID)
		writeRaw(w, http.StatusOK, "", resp.Body)
		st.finish(core.Usage{}, 0, nil)
	}
}

// objList handles GET /<collection> from the ownership index. With live=true the page is re-read from the
// objects' deployments first (their status changes upstream).
func (a *App) objList(api objAPI, live bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		st := a.newState(w, r, api.endpoint, core.FormatOpenAI)
		if !st.authenticate() || !st.rateLimit() {
			return
		}
		var refresh func([]*ownedObject)
		if live {
			refresh = func(objs []*ownedObject) { a.refreshObjects(r, api, st, objs) }
		}
		st.serveIndex(api.kind, nil, refresh, 20, 100)
	}
}

// refreshObjects re-reads objects from their deployments (their status changes upstream), at most 8 at a time.
func (a *App) refreshObjects(r *http.Request, api objAPI, st *state, objs []*ownedObject) {
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, o := range objs {
		dep := a.objectDeployment(o)
		if dep == nil || !st.regionAdmits(dep) {
			continue
		}
		wg.Add(1)
		go func(o *ownedObject, dep *core.Deployment) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
			defer cancel()
			resp, err := a.upstream.Do(ctx, dep, provider.Call{Endpoint: api.endpoint, Method: http.MethodGet, Path: "/" + o.ID, Header: api.header(nil)})
			if err == nil {
				a.refresh(o, resp.Body)
			}
		}(o, dep)
	}
	wg.Wait()
}

// subSpec describes a call on a sub-resource of an owned object: /<collection>/{id}<path>.
type subSpec struct {
	method string
	// path is appended to the parent's upstream path; "{name}" segments are filled from the request's path
	// values after validation ("/files/{file_id}/content").
	path  string
	query []string // query parameters passed to the upstream
	body  bool     // the request carries a JSON body (references are checked)
	guard []string // text fields the input guardrails check
	spend bool     // consumes paid upstream work: model access and budget are re-checked
	audit string   // audit action ("" = not audited)
	raw   bool     // the answer is a download: stream it
	// reply post-processes a JSON answer before it is written (billing, ownership of what was created). It
	// returns the usage and cost of the call and may replace the body; ok=false means it already answered.
	reply func(st *state, parent *ownedObject, dep *core.Deployment, body []byte) (out []byte, usage core.Usage, cost float64, ok bool)
	// stream: when the body asks for stream=true the answer is relayed as SSE through streamReply.
	stream func(st *state, parent *ownedObject, dep *core.Deployment, src core.Stream)
}

// subPath fills the "{name}" segments of a sub-resource path from validated path values.
func subPath(r *http.Request, pattern string) (string, bool) {
	var sb strings.Builder
	for pattern != "" {
		i := strings.IndexByte(pattern, '{')
		if i < 0 {
			sb.WriteString(pattern)
			break
		}
		j := strings.IndexByte(pattern, '}')
		if j < i {
			return "", false
		}
		id, ok := resourceID(r.PathValue(pattern[i+1 : j]))
		if !ok {
			return "", false
		}
		sb.WriteString(pattern[:i])
		sb.WriteString(id)
		pattern = pattern[j+1:]
	}
	return sb.String(), true
}

// objSub handles a call on a sub-resource of the caller's object.
func (a *App) objSub(api objAPI, spec subSpec) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		st := a.newState(w, r, api.endpoint, core.FormatOpenAI)
		if !st.authenticate() {
			return
		}
		if spec.body && !st.readJSON() {
			return
		}
		o, dep, ok := a.ownedObj(st, api.kind, r.PathValue("id"))
		if !ok {
			return
		}
		sub, valid := subPath(r, spec.path)
		if !valid {
			st.fail(objNotFound(api.kind, r.URL.Path[strings.LastIndexByte(r.URL.Path, '/')+1:]))
			return
		}
		if spec.spend && !st.checkSpend(o) {
			return
		}
		call := provider.Call{Endpoint: api.endpoint, Method: spec.method, Path: "/" + o.ID + sub, Query: passQuery(r, spec.query...),
			Header: api.header(r), RawBody: spec.raw}
		if spec.body {
			readTarget(r, st.body)
			if _, ok := st.checkRefs(st.body, &dep); !ok {
				return
			}
			st.log.EndUser = endUser(st.body)
			text, ok := st.guardBody(spec.guard...)
			if !ok {
				return
			}
			st.est = convert.EstimateTokens(text)
			raw, berr := upstreamBody(st.body, dep)
			if berr != nil {
				st.fail(berr)
				return
			}
			call.Body = raw
			if stream, _ := st.body["stream"].(bool); stream && spec.stream != nil {
				call.Stream = true
				st.stream, st.log.Stream = true, true
			}
		}
		if !st.rateLimit() {
			return
		}
		resp, ok := st.call(dep, call)
		if !ok {
			return
		}
		st.log.Tags = appendTag(st.log.Tags, api.kind+":"+o.ID)
		if spec.audit != "" {
			a.audit(r, st.id, spec.audit, api.kind, o.ID, map[string]any{"path": truncate(sub, 200), "model": o.Model, "deployment_id": dep.ID, "owner": o.Owner})
		}
		if spec.raw {
			st.streamDownload(resp, "application/octet-stream")
			return
		}
		if call.Stream && resp.Stream != nil {
			spec.stream(st, o, dep, resp.Stream)
			return
		}
		out, usage, cost := resp.Body, core.Usage{}, 0.0
		if spec.reply != nil {
			var cont bool
			if out, usage, cost, cont = spec.reply(st, o, dep, resp.Body); !cont {
				return
			}
		}
		if cost > 0 {
			setCostHeader(w, cost)
		}
		st.guardHeaders()
		writeRaw(w, http.StatusOK, firstNonBlank(resp.ContentType, ""), st.attachGuardInfo(out))
		st.finishOn(dep, usage, cost)
	}
}

// finishOn records a request served by a pinned deployment (no router lease) with its usage and cost.
func (st *state) finishOn(dep *core.Deployment, usage core.Usage, cost float64) {
	st.log.DeploymentID, st.log.Provider = dep.ID, dep.Provider
	if st.log.UpstreamModel == "" && !strings.Contains(dep.UpstreamModel, "*") {
		st.log.UpstreamModel = dep.UpstreamModel
	}
	if cost > 0 || usage.Total() > 0 {
		st.log.CostBreakdown = costBreakdown(dep, usage, cost, st.cfg.General.USDToCNY)
	}
	st.finish(usage, cost, nil)
}

// usageCost prices a usage with a deployment's price list.
func (st *state) usageCost(dep *core.Deployment, usage core.Usage) float64 {
	return observe.Cost(dep.Pricing, usage, st.cfg.General.USDToCNY)
}

// jsonObject decodes an upstream JSON object keeping numbers exact.
func jsonObject(body []byte) map[string]any {
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.UseNumber()
	var m map[string]any
	if dec.Decode(&m) != nil {
		return nil
	}
	return m
}
