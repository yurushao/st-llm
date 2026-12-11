package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"stllm/internal/auth"
	"stllm/internal/convert"
	"stllm/internal/core"
	"stllm/internal/provider"
)

// OpenAI Videos API: POST /v1/videos, GET /v1/videos, GET|DELETE /v1/videos/{id}, GET /v1/videos/{id}/content,
// POST /v1/videos/{id}/remix, POST /v1/videos/edits, POST /v1/videos/extensions.
//
// Create is a model call like any other: `model` is required, resolved to a model group, and the request runs
// through model access, budgets, tags, guardrails on the prompt, rate limits and the router (load balancing,
// retries, fallbacks). The body may be JSON or multipart/form-data (an `input_reference` file is streamed to
// the upstream from the parsed form, never assembled in memory). The job the upstream returns is recorded in
// the ownership index; every follow-up call — retrieve, content, delete, remix, edit, extension — goes to the
// deployment that holds it and only for the tenant that created it. The list is the gateway's.
//
// Billing. A video is billed when its job completes, never before: providers do not charge failed jobs, and
// the duration and size that were actually generated are only authoritative on the finished job. The price is
//
//	seconds × rate + video_cost_per_video + cost_per_request
//
// where rate is video_cost_per_second_by_size[size] (the exact size such as "1280x720", else its resolution
// class such as "720p"), else video_cost_per_second (LiteLLM: output_cost_per_video_per_second), else for a
// video_generation deployment output_cost_per_second; seconds is the finished job's `seconds`, else what the
// request asked for. The job is observed on the caller's polls, on list / content / delete, and by the
// gateway's own reconciler (objjobs.go), and billed exactly once (request id "video-<id>"). This differs
// from LiteLLM, which charges when the job is submitted: a failed job costs the tenant nothing here. Calls
// that only read a job are logged with zero cost.

func (a *App) handleVideoCreate(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointVideos, core.FormatOpenAI)
	if !st.authenticate() || !st.canOwn() {
		return
	}
	isForm := strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/")
	if isForm {
		if !st.readUploadForm() {
			return
		}
	} else if !st.readJSON() {
		return
	}
	if !st.expandPrompt() || !st.resolveModel() {
		return
	}
	var prompt string
	var meta objMeta
	if isForm {
		if !st.guardFormText("prompt") {
			return
		}
		form := r.MultipartForm
		if vs := form.Value["prompt"]; len(vs) > 0 {
			prompt = vs[0]
		}
		meta.Seconds, meta.Size = secondsOf(r.FormValue("seconds")), r.FormValue("size")
	} else {
		text, ok := st.guardBody("prompt")
		if !ok {
			return
		}
		prompt = text
		meta.Seconds = secondsOf(st.body["seconds"])
		meta.Size, _ = st.body["size"].(string)
	}
	if strings.TrimSpace(prompt) == "" {
		e := core.ErrBadRequest("缺少必填参数 prompt (Missing required parameter: 'prompt')")
		e.Param = "prompt"
		st.fail(e)
		return
	}
	st.stream = false
	st.est = convert.EstimateTokens(prompt)
	if !st.rateLimit() {
		return
	}
	// An uploaded file referenced by id (instead of sent inline) must be the caller's, and the job is then
	// created on the deployment that holds it.
	var refDep *core.Deployment
	if !isForm {
		if _, ok := st.checkRefs(st.body, &refDep); !ok {
			return
		}
	} else if fid := r.FormValue("file_id"); fid != "" {
		if _, ok := st.checkRefs(map[string]any{"file_id": fid}, &refDep); !ok {
			return
		}
	}
	var resp *provider.Response
	rreq := st.routeRequest(st.residencyFilter(func(d *core.Deployment) bool { return objectFormat(d) && (refDep == nil || d.ID == refDep.ID) }))
	rreq.DisableFallbacks = refDep != nil
	lease, err := a.router.Execute(r.Context(), rreq, func(ctx context.Context, dep *core.Deployment, upModel string) error {
		call := provider.Call{Endpoint: core.EndpointVideos, Model: upModel}
		if isForm {
			rd, ct := formStream(r.MultipartForm, map[string]string{"model": upModel})
			call.BodyReader, call.ContentType = rd, ct
			defer rd.Close()
		} else {
			out := shallowCopy(st.body)
			out["model"] = upModel
			for k, v := range dep.ExtraBody {
				out[k] = v
			}
			raw, berr := upstreamBody(out, dep)
			if berr != nil {
				return berr
			}
			call.Body = raw
		}
		rs, derr := a.upstream.Do(ctx, dep, call)
		if derr != nil {
			return derr
		}
		resp = rs
		return nil
	})
	if err != nil {
		st.fail(core.AsError(err))
		return
	}
	st.lease = lease
	st.group = lease.Group // the group that actually served owns the job (differs after a fallback)
	st.setRouteHeaders("MISS")
	dep := lease.Dep
	id := objectID(resp.Body)
	if id == "" {
		st.fail(badUpstreamObject("视频任务"))
		return
	}
	meta.UpModel = lease.UpstreamModel
	rec, ok := st.adopt(kindVideo, dep, id, resp.Body, meta, func(ctx context.Context) {
		_, _ = a.upstream.Do(ctx, dep, provider.Call{Endpoint: core.EndpointVideos, Method: http.MethodDelete, Path: "/" + id})
	})
	if !ok {
		return
	}
	a.audit(r, st.id, "video.create", kindVideo, id, map[string]any{
		"model": st.model, "deployment_id": dep.ID, "owner": rec.Owner, "seconds": meta.Seconds, "size": meta.Size,
	})
	a.trackJob(kindVideo, id)
	a.observeVideo(st.id, rec, dep, resp.Body)
	st.ttft = time.Since(st.start)
	st.guardHeaders()
	writeRaw(w, http.StatusOK, "", st.attachGuardInfo(resp.Body))
	st.finish(core.Usage{PromptTokens: 0}, 0, nil)
}

// secondsOf reads a duration given as a JSON number or a numeric string ("4"); 0 when absent or invalid.
func secondsOf(v any) float64 {
	switch t := v.(type) {
	case string:
		f, err := strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(t), "s"), 64)
		if err == nil && f > 0 && f < 86400 {
			return f
		}
	case json.Number:
		f, err := t.Float64()
		if err == nil && f > 0 && f < 86400 {
			return f
		}
	case float64:
		if t > 0 && t < 86400 {
			return t
		}
	}
	return 0
}

// videoRate picks the per-second price of a video of the given size.
func videoRate(d *core.Deployment, size string) float64 {
	p := d.Pricing
	size = strings.ToLower(strings.TrimSpace(size))
	if len(p.VideoPerSecondBySize) > 0 && size != "" {
		if v, ok := p.VideoPerSecondBySize[size]; ok {
			return v
		}
		if class := resolutionClass(size); class != "" {
			if v, ok := p.VideoPerSecondBySize[class]; ok {
				return v
			}
		}
	}
	if p.VideoPerSecond > 0 {
		return p.VideoPerSecond
	}
	if d.Mode == core.ModeVideo {
		return max(p.AudioOutputPerSecond, 0) // LiteLLM's output_cost_per_second on a video model
	}
	return 0
}

// resolutionClass maps "1280x720" / "720x1280" to "720p" (the smaller side); "" when size is not WxH.
func resolutionClass(size string) string {
	w, h, ok := strings.Cut(size, "x")
	if !ok {
		return ""
	}
	wi, err1 := strconv.Atoi(w)
	hi, err2 := strconv.Atoi(h)
	if err1 != nil || err2 != nil || wi <= 0 || hi <= 0 {
		return ""
	}
	return strconv.Itoa(min(wi, hi)) + "p"
}

func videoDone(status string) bool {
	switch strings.ToLower(status) {
	case "completed", "succeeded", "success":
		return true
	}
	return false
}

func videoFailed(status string) bool {
	switch strings.ToLower(status) {
	case "failed", "cancelled", "canceled", "expired", "error":
		return true
	}
	return false
}

// observeVideo records what a fresh upstream video object says: the new snapshot and status, and — once, when
// the job has completed — its cost. It reports whether the job is settled (finished and accounted for).
func (a *App) observeVideo(caller *auth.Identity, o *ownedObject, dep *core.Deployment, body []byte) bool {
	var v struct {
		Status     string `json:"status"`
		Seconds    any    `json:"seconds"`
		Duration   any    `json:"duration"`
		Size       string `json:"size"`
		Resolution string `json:"resolution"`
		Model      string `json:"model"`
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.UseNumber()
	if dec.Decode(&v) != nil {
		return false
	}
	a.refresh(o, body)
	m := o.meta()
	if v.Status != "" && v.Status != m.Status && !videoDone(v.Status) {
		m.Status = v.Status
		a.setMeta(o, m)
	}
	switch {
	case videoFailed(v.Status):
		if _, err := a.ext.objects.MarkBilled(kindVideo, o.ID); err != nil {
			return false
		}
		o.Billed = true
		return true
	case !videoDone(v.Status):
		return false
	}
	flipped, err := a.ext.objects.MarkBilled(kindVideo, o.ID)
	if err != nil {
		return false
	}
	o.Billed = true
	if !flipped { // billed by another poll or replica
		return true
	}
	seconds := secondsOf(v.Seconds)
	if seconds == 0 {
		seconds = secondsOf(v.Duration)
	}
	if seconds == 0 {
		seconds = m.Seconds
	}
	size := firstNonBlank(firstNonBlank(v.Size, v.Resolution), m.Size)
	cfg := a.cfg.Load()
	fx := priceFX(dep.Pricing, cfg.General.USDToCNY)
	rate := videoRate(dep, size)
	flat := max(dep.Pricing.VideoPerVideo, 0) + max(dep.Pricing.PerRequest, 0)
	cost := (seconds*rate + flat) * fx
	if rate == 0 && flat == 0 {
		a.log.Warn("视频任务已完成但部署未配置视频单价, 未计费", "video", o.ID, "deployment", dep.ID)
	}
	source := dep.Source
	if source == "" {
		source = "config"
	}
	bd := &core.CostBreakdown{DurationCost: seconds * rate * fx, RequestCost: flat * fx, TotalCost: cost, Currency: "CNY",
		PricingSource: source, PricingCurrency: firstNonBlank(dep.Pricing.Currency, "CNY")}
	if fx != 1 {
		bd.UsdToCny = fx
	}
	a.recordObjectSpend(caller, o, dep, core.EndpointVideos, "video-"+o.ID, core.Usage{}, cost, firstNonBlank(v.Model, m.UpModel), bd,
		"video_reconciliation", fmt.Sprintf("video_seconds:%g", seconds))
	m.Status, m.Seconds, m.Size, m.Cost, m.BilledAt = v.Status, seconds, size, cost, time.Now().Unix()
	a.setMeta(o, m)
	return true
}

// settleVideo makes sure a job that may have finished unobserved is accounted for before the request goes on
// (content download, delete). Failures to reach the upstream are left to the reconciler.
func (a *App) settleVideo(st *state, o *ownedObject, dep *core.Deployment) {
	if o.Billed {
		return
	}
	ctx, cancel := context.WithTimeout(st.r.Context(), 20*time.Second)
	defer cancel()
	resp, err := a.upstream.Do(ctx, dep, provider.Call{Endpoint: core.EndpointVideos, Method: http.MethodGet, Path: "/" + o.ID})
	if err == nil && a.observeVideo(st.id, o, dep, resp.Body) {
		a.untrackJob(kindVideo, o.ID)
	}
}

func (a *App) handleVideoGet(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointVideos, core.FormatOpenAI)
	if !st.authenticate() {
		return
	}
	o, dep, ok := a.ownedObj(st, kindVideo, r.PathValue("id"))
	if !ok || !st.rateLimit() {
		return
	}
	resp, ok := st.call(dep, provider.Call{Endpoint: core.EndpointVideos, Method: http.MethodGet, Path: "/" + o.ID})
	if !ok {
		return
	}
	if a.observeVideo(st.id, o, dep, resp.Body) {
		a.untrackJob(kindVideo, o.ID)
	}
	st.log.Tags = appendTag(st.log.Tags, "video:"+o.ID)
	writeRaw(w, http.StatusOK, "", resp.Body)
	st.finish(core.Usage{}, 0, nil)
}

func (a *App) handleVideoList(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointVideos, core.FormatOpenAI)
	if !st.authenticate() || !st.rateLimit() {
		return
	}
	st.serveIndex(kindVideo, nil, func(objs []*ownedObject) {
		// Only unfinished jobs are re-read: a settled job's snapshot is final.
		sem := make(chan struct{}, 8)
		var wg sync.WaitGroup
		for _, o := range objs {
			dep := a.objectDeployment(o)
			if o.Billed || dep == nil || !st.regionAdmits(dep) {
				continue
			}
			wg.Add(1)
			go func(o *ownedObject, dep *core.Deployment) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
				defer cancel()
				resp, err := a.upstream.Do(ctx, dep, provider.Call{Endpoint: core.EndpointVideos, Method: http.MethodGet, Path: "/" + o.ID})
				if err == nil && a.observeVideo(st.id, o, dep, resp.Body) {
					a.untrackJob(kindVideo, o.ID)
				}
			}(o, dep)
		}
		wg.Wait()
	}, 20, 100)
}

func (a *App) handleVideoDelete(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointVideos, core.FormatOpenAI)
	if !st.authenticate() {
		return
	}
	o, dep, ok := a.ownedObj(st, kindVideo, r.PathValue("id"))
	if !ok || !st.rateLimit() {
		return
	}
	a.settleVideo(st, o, dep) // a finished job is billed before its record goes away
	resp, err := a.upstream.Do(r.Context(), dep, provider.Call{Endpoint: core.EndpointVideos, Method: http.MethodDelete, Path: "/" + o.ID})
	if err != nil {
		e := core.AsError(err)
		if e.Status == http.StatusNotFound { // already gone upstream: forget it here as well
			_ = a.ext.objects.Delete(kindVideo, o.ID)
			a.untrackJob(kindVideo, o.ID)
		}
		st.fail(e)
		return
	}
	if derr := a.ext.objects.Delete(kindVideo, o.ID); derr != nil {
		a.log.Error("删除视频归属记录失败", "video", o.ID, "err", derr)
	}
	a.untrackJob(kindVideo, o.ID)
	a.audit(r, st.id, "video.delete", kindVideo, o.ID, map[string]any{"model": o.Model, "deployment_id": dep.ID, "owner": o.Owner})
	st.log.Tags = appendTag(st.log.Tags, "video:"+o.ID)
	writeRaw(w, http.StatusOK, "", resp.Body)
	st.finish(core.Usage{}, 0, nil)
}

// handleVideoContent streams the generated video (or a variant: thumbnail, spritesheet) without buffering it.
// A Range request is passed through.
func (a *App) handleVideoContent(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointVideos, core.FormatOpenAI)
	if !st.authenticate() {
		return
	}
	o, dep, ok := a.ownedObj(st, kindVideo, r.PathValue("id"))
	if !ok || !st.rateLimit() {
		return
	}
	a.settleVideo(st, o, dep)
	call := provider.Call{Endpoint: core.EndpointVideos, Method: http.MethodGet, Path: "/" + o.ID + "/content",
		Query: passQuery(r, "variant"), RawBody: true}
	if rng := r.Header.Get("Range"); rng != "" && len(rng) < 128 {
		call.Header = http.Header{"Range": {rng}}
	}
	resp, ok := st.call(dep, call)
	if !ok {
		return
	}
	st.log.Tags = appendTag(st.log.Tags, "video:"+o.ID)
	st.streamDownload(resp, "video/mp4")
}

// handleVideoDerive serves the calls that create a new video from an existing one: remix (the source in the
// path), edits and extensions (the source as {"video": {"id": ...}} in the body). The source must belong to
// the caller; the new job is created on the source's deployment and owned by the caller.
func (a *App) handleVideoDerive(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		st := a.newState(w, r, core.EndpointVideos, core.FormatOpenAI)
		if !st.authenticate() || !st.canOwn() {
			return
		}
		if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/") {
			st.fail(core.NewError(http.StatusUnsupportedMediaType, core.CodeInvalidRequest,
				"该接口仅支持 JSON 请求体, 并以 video.id 引用已有视频 (send JSON; reference the source as {\"video\": {\"id\": ...}})"))
			return
		}
		if !st.readJSON() {
			return
		}
		srcID, path := r.PathValue("id"), "/"+r.PathValue("id")+"/remix"
		if action != "remix" {
			vid, _ := st.body["video"].(map[string]any)
			srcID, _ = vid["id"].(string)
			path = "/" + action
		}
		src, dep, ok := a.ownedObj(st, kindVideo, srcID)
		if !ok || !st.checkSpend(src) {
			return
		}
		if _, ok := st.checkRefs(st.body, &dep); !ok { // files referenced by id: the caller's, on this deployment
			return
		}
		text, ok := st.guardBody("prompt")
		if !ok {
			return
		}
		if strings.TrimSpace(text) == "" {
			e := core.ErrBadRequest("缺少必填参数 prompt (Missing required parameter: 'prompt')")
			e.Param = "prompt"
			st.fail(e)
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
		resp, ok := st.call(dep, provider.Call{Endpoint: core.EndpointVideos, Path: path, Body: raw})
		if !ok {
			return
		}
		id := objectID(resp.Body)
		if id == "" {
			st.fail(badUpstreamObject("视频任务"))
			return
		}
		sm := src.meta()
		meta := objMeta{Source: src.ID, Seconds: secondsOf(st.body["seconds"]), Size: sm.Size, UpModel: sm.UpModel}
		if meta.Seconds == 0 {
			meta.Seconds = sm.Seconds
		}
		rec, ok := st.adopt(kindVideo, dep, id, resp.Body, meta, func(ctx context.Context) {
			_, _ = a.upstream.Do(ctx, dep, provider.Call{Endpoint: core.EndpointVideos, Method: http.MethodDelete, Path: "/" + id})
		})
		if !ok {
			return
		}
		a.audit(r, st.id, "video."+action, kindVideo, id, map[string]any{
			"source": src.ID, "model": src.Model, "deployment_id": dep.ID, "owner": rec.Owner,
		})
		a.trackJob(kindVideo, id)
		a.observeVideo(st.id, rec, dep, resp.Body)
		st.guardHeaders()
		writeRaw(w, http.StatusOK, "", st.attachGuardInfo(resp.Body))
		st.finish(core.Usage{}, 0, nil)
	}
}
