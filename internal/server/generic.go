package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"sort"
	"sync"
	"time"

	"stllm/internal/auth"
	"stllm/internal/cache"
	"stllm/internal/convert"
	"stllm/internal/core"
	"stllm/internal/observe"
	"stllm/internal/provider"
)

// textFields lists the request fields holding user text per endpoint (guardrails + token estimation).
var textFields = map[string][]string{
	core.EndpointCompletions: {"prompt"},
	core.EndpointEmbeddings:  {"input"},
	core.EndpointImages:      {"prompt"},
	core.EndpointRerank:      {"query", "documents"},
	core.EndpointSpeech:      {"input"},
}

// mapStrings applies fn to a string or to each string element of an array, returning the replacement value.
func mapStrings(v any, fn func(string) string) any {
	switch t := v.(type) {
	case string:
		return fn(t)
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			if s, ok := e.(string); ok {
				out[i] = fn(s)
			} else {
				out[i] = e
			}
		}
		return out
	}
	return v
}

func notAnthropic(d *core.Deployment) bool { return d.Format != core.FormatAnthropic }

// handleGeneric proxies OpenAI-compatible endpoints that need no format translation.
func (a *App) handleGeneric(endpoint string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		st := a.newState(w, r, endpoint, core.FormatOpenAI)
		if !st.authenticate() {
			return
		}
		var multipartBody []byte
		var multipartCT string
		if endpoint == core.EndpointTranscription {
			if !st.readMultipart() {
				return
			}
		} else if !st.readJSON() {
			return
		}
		if !st.expandPrompt() || !st.resolveModel() { // expandPrompt: prompt_id is refused here; see prompt_request.go
			return
		}
		var text bytes.Buffer
		if endpoint != core.EndpointTranscription {
			body := shallowCopy(st.body)
			ok := st.applyInputGuardrails(func(fn func(string) string) {
				for _, f := range textFields[endpoint] {
					if v, exists := body[f]; exists {
						body[f] = mapStrings(v, fn)
					}
				}
			})
			if !ok {
				return
			}
			st.body = body
			stripGuardMetadata(st.body) // the gateway's guardrail fields are not forwarded
			for _, f := range textFields[endpoint] {
				mapStrings(body[f], func(s string) string { text.WriteString(s); text.WriteByte('\n'); return s })
			}
		} else if !st.guardFormText("prompt") { // guardrails on the transcription prompt; see guardrail_request.go
			return
		}
		st.est = convert.EstimateTokens(text.String())
		if !st.rateLimit() {
			return
		}

		var cacheKey string
		var cacheTTL time.Duration
		if a.cache != nil && endpoint == core.EndpointEmbeddings {
			if okc, noStore, ttl := cache.Cacheable(st.body, false); okc {
				key := cache.RequestKey(st.cacheScope(), endpoint, st.group, st.body)
				if data, hit := a.cache.Get(r.Context(), key); hit {
					a.metrics.CacheEvent(true)
					st.stream = false
					st.serveCached(data)
					return
				}
				a.metrics.CacheEvent(false)
				if !noStore {
					cacheKey, cacheTTL = key, ttl
					if cacheTTL <= 0 {
						cacheTTL = st.cfg.Cache.TTL.D()
					}
				}
			}
		}

		var resp *provider.Response
		stream := st.stream && endpoint == core.EndpointCompletions
		lease, err := a.router.Execute(r.Context(), st.routeRequest(st.residencyFilter(notAnthropic)), func(ctx context.Context, dep *core.Deployment, upModel string) error {
			call := provider.Call{Endpoint: endpoint, Model: upModel, Stream: stream}
			if endpoint == core.EndpointTranscription {
				var berr error
				if multipartBody, multipartCT, berr = st.buildMultipart(upModel); berr != nil {
					return core.ErrBadRequest("无法处理上传的音频表单")
				}
				call.Body, call.ContentType = multipartBody, multipartCT
			} else {
				out := shallowCopy(st.body)
				for _, f := range gatewayFields {
					delete(out, f)
				}
				out["model"] = upModel
				if stream && dep.StreamUsage {
					so, _ := out["stream_options"].(map[string]any)
					so = shallowCopy(so)
					so["include_usage"] = true
					out["stream_options"] = so
				}
				for _, p := range dep.DropParams {
					delete(out, p)
				}
				for k, v := range dep.ExtraBody {
					out[k] = v
				}
				raw, merr := json.Marshal(out)
				if merr != nil {
					return core.ErrBadRequest("请求体无法序列化")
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
		st.setRouteHeaders("MISS")
		dep := lease.Dep

		if stream && resp.Stream != nil {
			st.passStream(resp.Stream)
			return
		}
		usage, ok := convert.UsageFromOpenAI(resp.Body)
		if !ok {
			usage = core.Usage{PromptTokens: st.est, Estimated: true}
		}
		if endpoint == core.EndpointRerank { // search units and token usage of the normalised answer (rerank_usage.go)
			usage = st.rerankUsage(dep, resp.Body)
		}
		if endpoint == core.EndpointImages {
			var img struct {
				Data []json.RawMessage `json:"data"`
			}
			if json.Unmarshal(resp.Body, &img) == nil {
				usage.Images = int64(len(img.Data))
			}
		}
		cost := observe.Cost(dep.Pricing, usage, st.cfg.General.USDToCNY)
		st.ttft = time.Since(st.start)
		if endpoint == core.EndpointTranscription && st.transcriptBlocked(resp, usage, cost) {
			return
		}
		if endpoint == core.EndpointCompletions {
			st.log.ResponseID = responseID(resp.Body)
		}
		setCostHeader(w, cost)
		st.guardHeaders()
		writeRaw(w, http.StatusOK, resp.ContentType, st.attachGuardInfo(resp.Body))
		if cacheKey != "" && len(resp.Body) <= st.cfg.Cache.MaxEntryKB<<10 {
			a.cache.Set(context.WithoutCancel(r.Context()), cacheKey, resp.Body, cacheTTL)
		}
		st.finish(usage, cost, nil)
	}
}

// passStream forwards an OpenAI-format SSE stream untouched (legacy /completions).
func (st *state) passStream(src core.Stream) {
	defer src.Close()
	meter := convert.NewMeter(core.FormatOpenAI, false, 0)
	first, err := src.Recv()
	if err != nil && !errors.Is(err, io.EOF) {
		e := core.AsError(err)
		st.fail(e)
		return
	}
	if err == nil {
		st.log.ResponseID = streamEventID(first.Data)
	}
	sw := newSSEWriter(st.w)
	sw.start()
	var streamErr *core.Error
	ev, rerr := first, err
	for rerr == nil {
		if st.ttft == 0 {
			st.ttft = time.Since(st.start)
		}
		meter.Observe(ev)
		if werr := sw.write(ev); werr != nil {
			streamErr = &core.Error{Status: 499, Code: core.CodeInvalidRequest, Message: "客户端已断开连接", Cause: werr}
			break
		}
		ev, rerr = src.Recv()
	}
	if rerr != nil && !errors.Is(rerr, io.EOF) && streamErr == nil {
		streamErr = core.AsError(rerr)
		sw.terminate(st.format, st.model, streamErr, false)
	} else if streamErr == nil {
		sw.done()
	}
	usage, ok := meter.Usage()
	if !ok {
		usage = core.Usage{PromptTokens: st.est, CompletionTokens: int64(meter.OutputChars()) / 3, Estimated: true}
	}
	cost := observe.Cost(st.lease.Dep.Pricing, usage, st.cfg.General.USDToCNY)
	if streamErr != nil {
		st.log.Status = "failure"
		if streamErr.Status == 499 {
			st.log.Status = "cancelled"
		}
		st.log.HTTPStatus, st.log.ErrorCode, st.log.ErrorMessage = streamErr.Status, streamErr.Code, truncate(streamErr.Message, 500)
	}
	st.finish(usage, cost, streamErr)
}

// readMultipart parses an audio upload, keeping the form so it can be re-encoded per upstream attempt.
func (st *state) readMultipart() bool {
	limit := int64(st.cfg.Server.MaxBodyMB) << 20
	st.r.Body = http.MaxBytesReader(st.w, st.r.Body, limit)
	if err := st.r.ParseMultipartForm(8 << 20); err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			st.fail(core.NewError(http.StatusRequestEntityTooLarge, core.CodeBodyTooLarge,
				fmt.Sprintf("请求体超过上限 %d MB", st.cfg.Server.MaxBodyMB)))
		} else {
			st.fail(core.ErrBadRequest("请求体不是合法的 multipart/form-data"))
		}
		return false
	}
	st.body = map[string]any{"model": st.r.FormValue("model")}
	return true
}

func (st *state) buildMultipart(upModel string) ([]byte, string, error) {
	form := st.r.MultipartForm
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, vs := range form.Value {
		for _, v := range vs {
			if k == "model" {
				v = upModel
			}
			if err := mw.WriteField(k, v); err != nil {
				return nil, "", err
			}
		}
	}
	for k, fhs := range form.File {
		for _, fh := range fhs {
			f, err := fh.Open()
			if err != nil {
				return nil, "", err
			}
			part, err := mw.CreatePart(fh.Header)
			if err == nil {
				_, err = io.Copy(part, f)
			}
			_ = f.Close()
			if err != nil {
				return nil, "", fmt.Errorf("field %s: %w", k, err)
			}
		}
	}
	if err := mw.Close(); err != nil {
		return nil, "", err
	}
	return buf.Bytes(), mw.FormDataContentType(), nil
}

// handleCountTokens implements Anthropic's /v1/messages/count_tokens with the gateway's estimator.
func (a *App) handleCountTokens(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, "count_tokens", core.FormatAnthropic)
	if !st.authenticate() || !st.readJSON() {
		return
	}
	n := convert.EstimateRequestTokens(st.body, core.FormatAnthropic)
	exact, ok, stop := st.upstreamCountTokens() // Gemini deployments: the provider's countTokens (cloud_params.go)
	if stop {
		return
	}
	if ok {
		n = exact
	}
	st.done = true // utility call: not billed, not logged
	a.metrics.InFlight(-1)
	writeJSON(w, 200, map[string]any{"input_tokens": n})
}

// handleModels lists the model groups visible to the caller.
func (a *App) handleModels(w http.ResponseWriter, r *http.Request) {
	if isGoogleClient(r) { // GET /v1/models with a Google-style credential: the Gemini API's model list (google_native.go)
		a.handleGoogleModels(w, r)
		return
	}
	id, aerr := a.authenticate(r)
	if aerr != nil {
		writeErr(w, r, aerr, core.FormatOpenAI)
		return
	}
	writeJSON(w, 200, map[string]any{"object": "list", "data": a.visibleModels(id)})
}

// visibleModels lists the model groups, aliases and auto-router models the caller may see, as OpenAI model
// objects sorted by id.
func (a *App) visibleModels(id *auth.Identity) []any {
	cfg := a.cfg.Load()
	cnOnly := cfg.General.DataResidency == "cn_only" || id.CNOnly
	data := []any{}
	for _, g := range a.router.Groups() {
		if !id.IsMaster && (!a.auth.ListAllows(id.KeyModels, g) || !a.auth.ListAllows(id.TeamModels, g) || !a.auth.ListAllows(id.OrgModels, g)) {
			continue
		}
		owner, visible := "", false
		for _, d := range a.router.GroupDeployments(g) {
			if cnOnly && d.Region == core.RegionGlobal {
				continue
			}
			owner, visible = d.Provider, true
			break
		}
		if visible {
			data = append(data, map[string]any{"id": g, "object": "model", "created": a.started.Unix(), "owned_by": owner})
		}
	}
	for alias, target := range cfg.Router.ModelAliases {
		group, _ := a.router.Resolve(target)
		orgOK := auth.ModelAllowed(id.OrgModels, alias) || a.auth.ListAllows(id.OrgModels, group)
		if id.IsMaster || (auth.ModelAllowed(id.KeyModels, alias) && auth.ModelAllowed(id.TeamModels, alias) && orgOK) {
			data = append(data, map[string]any{"id": alias, "object": "model", "created": a.started.Unix(), "owned_by": "alias:" + target})
		}
	}
	// The caller's private aliases (key `aliases`, team `model_aliases`) whose target it may actually call.
	for _, alias := range sortedAliasNames(id.Aliases) {
		target := id.Aliases[alias]
		group, ok := a.router.Resolve(target)
		if !ok || a.auth.CheckModel(id, target, group) != nil {
			continue
		}
		dup := false
		for _, d := range data {
			if d.(map[string]any)["id"] == alias {
				dup = true
				break
			}
		}
		if !dup {
			data = append(data, map[string]any{"id": alias, "object": "model", "created": a.started.Unix(), "owned_by": "alias:" + target})
		}
	}
	data = a.appendAutoRouterModels(data, id)
	sort.Slice(data, func(i, j int) bool {
		return data[i].(map[string]any)["id"].(string) < data[j].(map[string]any)["id"].(string)
	})
	return data
}

// HealthResult is one deployment probe outcome.
type HealthResult struct {
	DeploymentID string `json:"deployment_id"`
	ModelGroup   string `json:"model_group"`
	Provider     string `json:"provider"`
	Model        string `json:"model"`
	Healthy      bool   `json:"healthy"`
	Skipped      bool   `json:"skipped,omitempty"`
	LatencyMs    int64  `json:"latency_ms"`
	Error        string `json:"error,omitempty"`
}

// runHealthChecks probes every chat deployment with a 1-token request. With mark=true results feed the router.
func (a *App) runHealthChecks(ctx context.Context, mark bool) []HealthResult {
	return a.runHealthChecksFor(ctx, mark, "")
}

// runHealthChecksFor probes the chat deployments of one model group, or of every group when group is "".
// Every probe that reached the upstream is written to the spend log under the health-check service account
// (see health_log.go).
func (a *App) runHealthChecksFor(ctx context.Context, mark bool, group string) []HealthResult {
	var deps []*core.Deployment
	for _, g := range a.router.Groups() {
		if group == "" || g == group {
			deps = append(deps, a.router.GroupDeployments(g)...)
		}
	}
	results := make([]HealthResult, len(deps))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, d := range deps {
		results[i] = HealthResult{DeploymentID: d.ID, ModelGroup: d.ModelName, Provider: d.Provider, Model: d.UpstreamModel}
		if d.Mode != core.ModeChat || len(d.UpstreamModel) == 0 || d.UpstreamModel[len(d.UpstreamModel)-1] == '*' {
			results[i].Skipped = true
			continue
		}
		wg.Add(1)
		go func(i int, d *core.Deployment) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			probe := map[string]any{"messages": []any{map[string]any{"role": "user", "content": "hi"}}, "max_tokens": json.Number("1")}
			raw, _, err := buildChatBody(probe, core.FormatOpenAI, d, d.UpstreamModel, false)
			if err != nil {
				results[i].Error = err.Error()
				return
			}
			ep := core.EndpointChat
			if isAnthropic(d) {
				ep = core.EndpointMessages
			}
			pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			t0 := time.Now()
			rs, derr := a.upstream.Do(pctx, d, provider.Call{Endpoint: ep, Model: d.UpstreamModel, Body: raw})
			results[i].LatencyMs = time.Since(t0).Milliseconds()
			a.logHealthProbe(d, ep, t0, rs, derr)
			if derr != nil {
				e := core.AsError(derr)
				// A 400 for our tiny probe still proves the endpoint and credential work.
				if e.Status == 400 || e.Status == 422 {
					results[i].Healthy = true
				} else {
					results[i].Error = truncate(e.Message, 300)
				}
			} else {
				results[i].Healthy = true
			}
			if mark {
				a.router.MarkHealth(d.ID, results[i].Healthy, derr)
			}
		}(i, d)
	}
	wg.Wait()
	return results
}
