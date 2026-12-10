package server

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"stllm/internal/convert"
	"stllm/internal/core"
	"stllm/internal/observe"
	"stllm/internal/provider"
)

// POST /v1/images/edits (and /images/edits): OpenAI's image edit endpoint. The request is multipart/form-data
// — one or more image files, an optional mask, the prompt, and the usual options — and runs through the same
// pipeline as /v1/images/generations: authentication, model access, budgets, guardrails on the prompt
// (configuration, registry, key- and team-attached, per-request), rate limits, routing with retries and
// fallbacks, usage-based cost (per image) and one spend-log row.
//
// The form may carry the gateway's own fields like a JSON body does — guardrails (a JSON list or a comma
// separated list), metadata / litellm_metadata (a JSON object), include_guardrail_response, tags — they are
// read by the gateway and never forwarded. The uploaded files are forwarded as received; the gateway does not
// inspect image content.

func (a *App) handleImageEdit(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointImageEdits, core.FormatOpenAI)
	if !st.authenticate() || !st.readMultipart() {
		return
	}
	if !st.resolveModel() {
		return
	}
	if !st.guardFormText("prompt") { // guardrails on the prompt; the gateway's own form fields are consumed
		return
	}
	form := r.MultipartForm
	prompt := ""
	if vs := form.Value["prompt"]; len(vs) > 0 {
		prompt = vs[0] // as the guardrails left it
	}
	st.stream = false // a streamed edit (partial images) is not relayed; the final image is returned
	delete(form.Value, "stream")
	delete(form.Value, "partial_images")
	st.est = convert.EstimateTokens(prompt)
	if !st.rateLimit() {
		return
	}

	var resp *provider.Response
	lease, err := a.router.Execute(r.Context(), st.routeRequest(st.residencyFilter(notAnthropic)), func(ctx context.Context, dep *core.Deployment, upModel string) error {
		body, ct, berr := st.buildMultipart(upModel)
		if berr != nil {
			return core.ErrBadRequest("无法处理上传的图片表单")
		}
		rs, derr := a.upstream.Do(ctx, dep, provider.Call{Endpoint: core.EndpointImageEdits, Model: upModel, Body: body, ContentType: ct})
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
	usage, okUsage := convert.UsageFromOpenAI(resp.Body)
	if !okUsage {
		usage = core.Usage{PromptTokens: st.est, Estimated: true}
	}
	var img struct {
		Data []json.RawMessage `json:"data"`
	}
	if json.Unmarshal(resp.Body, &img) == nil {
		usage.Images = int64(len(img.Data))
	}
	cost := observe.Cost(lease.Dep.Pricing, usage, st.cfg.General.USDToCNY)
	st.ttft = time.Since(st.start)
	setCostHeader(w, cost)
	st.guardHeaders()
	writeRaw(w, http.StatusOK, resp.ContentType, st.attachGuardInfo(resp.Body))
	st.finish(usage, cost, nil)
}
