package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"stllm/internal/auth"
	"stllm/internal/convert"
	"stllm/internal/core"
	"stllm/internal/observe"
	"stllm/internal/provider"
)

// Stateless OpenAI-compatible endpoints that complete the surface LiteLLM proxies:
//
//	POST /v1/moderations                 OpenAI Moderations (model optional: general.moderation_model, else the
//	                                     first accessible moderation-mode model group)
//	POST /v1/ocr                         Mistral OCR shape; priced per processed page (ocr_cost_per_page)
//	POST /v1/search[/{search_tool_name}] web search in the shape LiteLLM's /v1/search returns (Perplexity Search);
//	GET  /v1/search/tools                a "search tool" is a model group of mode `search`
//	POST /v1/images/variations           multipart; priced per image
//	POST /v1/audio/translations          multipart; like transcriptions
//	POST /v1/responses/compact           native Responses deployments only
//	POST /v1/responses/input_tokens      the gateway's token estimate (not billed, not logged)
//	POST /utils/token_counter            the gateway's token estimate (not billed, not logged)
//	POST /utils/transform_request        administrators only: the upstream request a call would produce
//
// All of them run the full pipeline of a model call: authentication, model access, endpoint gating, budgets,
// tags, input guardrails on the text the caller wrote, rate limits, routing with retries and fallbacks,
// usage-based cost and one spend-log row. Text that comes back and that the caller did not write (search
// results, OCR output, a translation transcript) passes the output-side guardrails before it is returned.

// simpleCall runs one JSON model call through the router and returns the response and the lease.
func (st *state) simpleCall(endpoint, path string, prepare func(out map[string]any, dep *core.Deployment, upModel string)) (*provider.Response, bool) {
	a := st.a
	// An upstream object named in the body (an uploaded file given to OCR, for instance) must be the caller's,
	// and the call then goes to the deployment that holds it.
	var refDep *core.Deployment
	if _, ok := st.checkRefs(st.body, &refDep); !ok {
		return nil, false
	}
	var resp *provider.Response
	rreq := st.routeRequest(st.residencyFilter(func(d *core.Deployment) bool { return objectFormat(d) && (refDep == nil || d.ID == refDep.ID) }))
	rreq.DisableFallbacks = refDep != nil
	lease, err := a.router.Execute(st.r.Context(), rreq, func(ctx context.Context, dep *core.Deployment, upModel string) error {
		out := shallowCopy(st.body)
		out["model"] = upModel
		for k, v := range dep.ExtraBody {
			out[k] = v
		}
		if prepare != nil {
			prepare(out, dep, upModel)
		}
		raw, berr := upstreamBody(out, dep)
		if berr != nil {
			return berr
		}
		rs, derr := a.upstream.Do(ctx, dep, provider.Call{Endpoint: endpoint, Model: upModel, Path: path, Body: raw})
		if derr != nil {
			return derr
		}
		resp = rs
		return nil
	})
	if err != nil {
		st.fail(core.AsError(err))
		return nil, false
	}
	st.lease = lease
	st.setRouteHeaders("MISS")
	return resp, true
}

// serveSimple writes the answer of a stateless call and records it.
func (st *state) serveSimple(resp *provider.Response, out []byte, usage core.Usage, cost float64) {
	st.ttft = time.Since(st.start)
	setCostHeader(st.w, cost)
	st.guardHeaders()
	writeRaw(st.w, http.StatusOK, resp.ContentType, st.attachGuardInfo(out))
	st.finish(usage, cost, nil)
}

func (a *App) handleModerations(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointModerations, core.FormatOpenAI)
	if !st.authenticate() || !st.readJSON() {
		return
	}
	if m, _ := st.body["model"].(string); strings.TrimSpace(m) == "" {
		// LiteLLM lets the model be omitted (general_settings.moderation_model, else the provider's default).
		def := st.cfg.General.ModerationModel
		if def == "" {
			for _, g := range a.router.Groups() {
				if a.groupMode(g) == core.ModeModeration && a.auth.CheckModel(st.id, g, g) == nil {
					def = g
					break
				}
			}
		}
		if def != "" {
			st.body["model"] = def
		}
	}
	if !st.expandPrompt() || !st.resolveModel() {
		return
	}
	text, ok := st.guardBody("input")
	if !ok {
		return
	}
	st.stream = false
	st.est = convert.EstimateTokens(text)
	if !st.rateLimit() {
		return
	}
	resp, ok := st.simpleCall(core.EndpointModerations, "", nil)
	if !ok {
		return
	}
	usage, has := convert.UsageFromOpenAI(resp.Body)
	if !has {
		usage = core.Usage{PromptTokens: st.est, Estimated: true}
	}
	st.serveSimple(resp, resp.Body, usage, st.usageCost(st.lease.Dep, usage))
}

// groupMode returns the mode shared by the deployments of a model group ("" when they differ).
func (a *App) groupMode(group string) string {
	mode := ""
	for i, d := range a.router.GroupDeployments(group) {
		if i > 0 && d.Mode != mode {
			return ""
		}
		mode = d.Mode
	}
	return mode
}

// handleOCR serves POST /v1/ocr for upstreams that speak Mistral's OCR API ({"model", "document": {...}}).
func (a *App) handleOCR(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointOCR, core.FormatOpenAI)
	if !st.authenticate() {
		return
	}
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/") {
		st.fail(core.NewError(http.StatusUnsupportedMediaType, core.CodeInvalidRequest,
			"/v1/ocr 仅支持 JSON 请求体 (document.document_url / document.image_url); 不支持直接上传文件"))
		return
	}
	if !st.readJSON() || !st.expandPrompt() || !st.resolveModel() {
		return
	}
	if _, ok := st.body["document"].(map[string]any); !ok {
		e := core.ErrBadRequest("缺少必填参数 document (Missing required parameter: 'document')")
		e.Param = "document"
		st.fail(e)
		return
	}
	if _, ok := st.guardBody(); !ok {
		return
	}
	st.stream = false
	if !st.rateLimit() {
		return
	}
	resp, ok := st.simpleCall(core.EndpointOCR, "", nil)
	if !ok {
		return
	}
	dep := st.lease.Dep
	var o struct {
		Pages     []json.RawMessage `json:"pages"`
		UsageInfo struct {
			PagesProcessed int64 `json:"pages_processed"`
		} `json:"usage_info"`
	}
	_ = json.Unmarshal(resp.Body, &o)
	pages := o.UsageInfo.PagesProcessed
	if pages <= 0 {
		pages = int64(len(o.Pages))
	}
	fx := priceFX(dep.Pricing, st.cfg.General.USDToCNY)
	pageCost := float64(pages) * max(dep.Pricing.OCRPerPage, 0) * fx
	cost := st.usageCost(dep, core.Usage{}) + pageCost
	st.log.Tags = appendTag(st.log.Tags, fmt.Sprintf("ocr_pages:%d", pages))
	bd := costBreakdown(dep, core.Usage{}, cost-pageCost, st.cfg.General.USDToCNY)
	bd.ImageCost, bd.TotalCost = pageCost, cost // pages are billed like images: a per-unit price
	st.log.CostBreakdown = bd
	out, blocked := st.guardRetrieved(resp.Body, func(m map[string]any, fn func(string) string) {
		ps, _ := m["pages"].([]any)
		for _, p := range ps {
			if pm, _ := p.(map[string]any); pm != nil {
				if s, ok := pm["markdown"].(string); ok {
					pm["markdown"] = fn(s)
				}
			}
		}
	})
	if blocked {
		st.finish(core.Usage{}, cost, nil) // the provider did the work: billed, not delivered
		return
	}
	st.serveSimple(resp, out, core.Usage{}, cost)
}

// handleSearch serves POST /v1/search and /v1/search/{search_tool_name}. The search tool is a model group of
// mode `search` whose upstream speaks the Perplexity Search API (POST {api_base}/search → {"results":
// [{"title","url","snippet","date","last_updated"}]}), the shape LiteLLM's unified search answers in.
func (a *App) handleSearch(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointSearch, core.FormatOpenAI)
	if !st.authenticate() {
		return
	}
	if !strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "json") {
		st.fail(core.NewError(http.StatusUnsupportedMediaType, core.CodeInvalidRequest,
			"Send the request body as JSON with the header 'Content-Type: application/json'"))
		return
	}
	if !st.readJSON() {
		return
	}
	tool := r.PathValue("search_tool_name")
	if tool == "" {
		tool, _ = st.body["search_tool_name"].(string)
	}
	if tool == "" {
		tool, _ = st.body["model"].(string)
	}
	if strings.TrimSpace(tool) == "" {
		e := core.ErrBadRequest("/search: Missing required parameter: 'search_tool_name'.")
		e.Param = "search_tool_name"
		st.fail(e)
		return
	}
	st.body["model"] = tool
	if !st.resolveModel() {
		return
	}
	text, ok := st.guardBody("query")
	if !ok {
		return
	}
	if strings.TrimSpace(text) == "" {
		e := core.ErrBadRequest("缺少必填参数 query (Missing required parameter: 'query')")
		e.Param = "query"
		st.fail(e)
		return
	}
	st.stream = false
	st.est = convert.EstimateTokens(text)
	if !st.rateLimit() {
		return
	}
	resp, ok := st.simpleCall(core.EndpointSearch, "", func(out map[string]any, _ *core.Deployment, _ string) {
		delete(out, "model") // the search API has no model: the tool is the deployment
		delete(out, "search_tool_name")
	})
	if !ok {
		return
	}
	usage := core.Usage{SearchUnits: 1}
	if qs, isList := st.body["query"].([]any); isList && len(qs) > 1 {
		usage.SearchUnits = int64(len(qs))
	}
	cost := st.usageCost(st.lease.Dep, usage)
	out, blocked := st.guardRetrieved(resp.Body, func(m map[string]any, fn func(string) string) {
		results, _ := m["results"].([]any)
		for _, res := range results {
			if rm, _ := res.(map[string]any); rm != nil {
				for _, f := range []string{"title", "snippet"} {
					if s, ok := rm[f].(string); ok {
						rm[f] = fn(s)
					}
				}
			}
		}
	})
	if blocked {
		st.finish(usage, cost, nil)
		return
	}
	st.serveSimple(resp, out, usage, cost)
}

// handleSearchTools lists the search tools (model groups of mode `search`) the caller may use.
func (a *App) handleSearchTools(w http.ResponseWriter, r *http.Request) {
	id, aerr := a.authenticate(r)
	if aerr != nil {
		writeErr(w, r, aerr, core.FormatOpenAI)
		return
	}
	data := []any{}
	for _, g := range a.router.Groups() {
		if a.groupMode(g) != core.ModeSearch || (!id.IsMaster && a.auth.CheckModel(id, g, g) != nil) {
			continue
		}
		deps := a.router.GroupDeployments(g)
		data = append(data, map[string]any{"search_tool_name": g, "search_provider": deps[0].Provider})
	}
	writeJSON(w, http.StatusOK, map[string]any{"object": "list", "data": data})
}

// handleFormModel serves the multipart model endpoints added here: image variations and audio translations.
// The form is streamed to the upstream from its parsed storage, with `model` rewritten.
func (a *App) handleFormModel(endpoint string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		st := a.newState(w, r, endpoint, core.FormatOpenAI)
		if !st.authenticate() || !st.readUploadForm() || !st.resolveModel() {
			return
		}
		if !st.guardFormText("prompt") {
			return
		}
		form := r.MultipartForm
		prompt := ""
		if vs := form.Value["prompt"]; len(vs) > 0 {
			prompt = vs[0]
		}
		st.stream = false
		delete(form.Value, "stream")
		st.est = convert.EstimateTokens(prompt)
		if !st.rateLimit() {
			return
		}
		var resp *provider.Response
		lease, err := a.router.Execute(r.Context(), st.routeRequest(st.residencyFilter(objectFormat)), func(ctx context.Context, dep *core.Deployment, upModel string) error {
			rd, ct := formStream(form, map[string]string{"model": upModel})
			defer rd.Close()
			rs, derr := a.upstream.Do(ctx, dep, provider.Call{Endpoint: endpoint, Model: upModel, BodyReader: rd, ContentType: ct})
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
		usage, has := convert.UsageFromOpenAI(resp.Body)
		if !has {
			usage = core.Usage{PromptTokens: st.est, Estimated: true}
		}
		if endpoint == core.EndpointImageVariations {
			var img struct {
				Data []json.RawMessage `json:"data"`
			}
			if json.Unmarshal(resp.Body, &img) == nil {
				usage.Images = int64(len(img.Data))
			}
		}
		cost := observe.Cost(lease.Dep.Pricing, usage, st.cfg.General.USDToCNY)
		st.ttft = time.Since(st.start)
		if endpoint == core.EndpointTranslation && st.transcriptBlocked(resp, usage, cost) {
			return
		}
		st.serveSimple(resp, resp.Body, usage, cost)
	}
}

// handleResponsesCompact serves POST /v1/responses/compact: a compaction pass of the Responses API, available
// on deployments that serve the Responses API natively.
func (a *App) handleResponsesCompact(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointResponses, core.FormatOpenAI)
	if !st.authenticate() || !st.readJSON() || !st.expandPrompt() || !st.resolveModel() {
		return
	}
	pin := ""
	if prev, has := st.body["previous_response_id"]; has && prev != nil {
		pid, _ := prev.(string)
		var rec *respRecord
		if scope, scoped := respScope(st.id); scoped {
			if _, valid := resourceID(pid); valid {
				rec = a.loadResponse(r.Context(), scope, pid)
			}
		}
		if rec == nil || !rec.Native {
			e := core.NewError(http.StatusBadRequest, "previous_response_not_found",
				fmt.Sprintf("Previous response with id '%s' not found.", truncate(pid, 128)))
			e.Param = "previous_response_id"
			st.fail(e)
			return
		}
		pin = rec.DepID
	}
	if refPin, ok := st.responseRefs(pin); !ok {
		return
	} else if refPin != "" {
		pin = refPin
	}
	if !st.applyInputGuardrails(func(fn func(string) string) {
		if nb, n := convert.MapResponsesInputTexts(st.body, st.fromRole(fn)); n > 0 {
			st.body = nb
		}
	}) {
		return
	}
	stripGuardMetadata(st.body)
	st.stream = false
	st.est = convert.EstimateResponsesTokens(st.body)
	if !st.rateLimit() {
		return
	}
	native := false
	for _, d := range a.router.GroupDeployments(st.group) {
		native = native || d.ResponsesAPI
	}
	if !native {
		e := core.ErrBadRequest(fmt.Sprintf("模型 %s 没有原生支持 Responses API 的部署, 无法执行 compact (compact needs a deployment with responses_api: true)", truncate(st.model, 128)))
		e.Param = "model"
		st.fail(e)
		return
	}
	var resp *provider.Response
	filter := st.residencyFilter(func(d *core.Deployment) bool { return d.ResponsesAPI && (pin == "" || d.ID == pin) })
	rreq := st.routeRequest(filter)
	rreq.DisableFallbacks = pin != ""
	lease, err := a.router.Execute(r.Context(), rreq, func(ctx context.Context, dep *core.Deployment, upModel string) error {
		out := shallowCopy(st.body)
		out["model"] = upModel
		delete(out, "stream")
		raw, berr := upstreamBody(out, dep)
		if berr != nil {
			return berr
		}
		rs, derr := a.upstream.Do(ctx, dep, provider.Call{Endpoint: core.EndpointResponses, Model: upModel, Path: "/compact", Body: raw})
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
	usage, has := convert.UsageFromResponses(resp.Body)
	if !has {
		usage = core.Usage{PromptTokens: st.est, Estimated: true}
	}
	st.serveSimple(resp, resp.Body, usage, st.usageCost(lease.Dep, usage))
}

// responseRefs checks the upstream objects a Responses request references — the vector stores of a
// file_search tool, files (input_file / code_interpreter file_ids), a code_interpreter container: each must
// belong to the caller, and they must all live on one deployment, whose id is returned so the request is
// served there (pin is the deployment already required by previous_response_id, "" when none).
func (st *state) responseRefs(pin string) (string, bool) {
	scan := map[string]any{"tools": st.body["tools"], "input": st.body["input"]}
	if tools, _ := st.body["tools"].([]any); len(tools) > 0 {
		var containers []any
		for _, t := range tools {
			if tm, _ := t.(map[string]any); tm != nil && tm["type"] == "code_interpreter" {
				if c, isID := tm["container"].(string); isID {
					containers = append(containers, c)
				}
			}
		}
		if len(containers) > 0 {
			scan["container_ids"] = containers
		}
	}
	var dep *core.Deployment
	if pin != "" {
		dep = st.a.findDeployment(pin)
	}
	had := dep != nil
	refs, ok := st.checkRefs(scan, &dep)
	if !ok {
		return "", false
	}
	if len(refs) == 0 || dep == nil || had {
		return "", true
	}
	return dep.ID, true
}

// handleInputTokens serves POST /v1/responses/input_tokens with the gateway's estimator. A utility call: not
// billed, not logged.
func (a *App) handleInputTokens(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, "count_tokens", core.FormatOpenAI)
	if !st.authenticate() || !st.readJSON() || !st.resolveModel() {
		return
	}
	n := convert.EstimateResponsesTokens(st.body)
	st.done = true
	a.metrics.InFlight(-1)
	writeJSON(w, http.StatusOK, map[string]any{"object": "response.input_tokens", "input_tokens": n, "litellm_count_source": "local_estimate"})
}

// handleTokenCounter serves LiteLLM's POST /utils/token_counter: {"model", "messages" | "prompt" | "contents"}.
// The count is the gateway's estimate (the same estimator that feeds TPM limits), not a provider tokenizer.
func (a *App) handleTokenCounter(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, "count_tokens", core.FormatOpenAI)
	if !st.authenticate() || !st.readJSON() || !st.resolveModel() {
		return
	}
	var n int64
	switch {
	case st.body["messages"] != nil:
		n = convert.EstimateRequestTokens(st.body, core.FormatOpenAI)
	case st.body["prompt"] != nil:
		var sb strings.Builder
		mapStrings(st.body["prompt"], func(s string) string { sb.WriteString(s); sb.WriteByte('\n'); return s })
		n = convert.EstimateTokens(sb.String())
	case st.body["contents"] != nil: // Gemini shape: the text parts
		var sb strings.Builder
		var walk func(v any, depth int)
		walk = func(v any, depth int) {
			if depth > 16 {
				return
			}
			switch t := v.(type) {
			case map[string]any:
				if s, ok := t["text"].(string); ok {
					sb.WriteString(s)
					sb.WriteByte('\n')
				}
				for k, e := range t {
					if k != "text" {
						walk(e, depth+1)
					}
				}
			case []any:
				for _, e := range t {
					walk(e, depth+1)
				}
			}
		}
		walk(st.body["contents"], 0)
		walk(st.body["system_instruction"], 0)
		walk(st.body["systemInstruction"], 0)
		n = convert.EstimateTokens(sb.String())
	default:
		st.fail(core.ErrBadRequest("需要 messages、prompt 或 contents 之一 (prompt or messages or contents must be provided)"))
		return
	}
	st.done = true
	a.metrics.InFlight(-1)
	writeJSON(w, http.StatusOK, map[string]any{
		"total_tokens": n, "request_model": st.model, "model_used": st.group, "tokenizer_type": "stllm_estimator",
		"count_source": "local_estimate", "original_response": nil, "error": false, "error_message": nil, "status_code": nil,
	})
}

// transformCallTypes maps LiteLLM call types to the gateway endpoint they produce.
var transformCallTypes = map[string]string{
	"completion": core.EndpointChat, "acompletion": core.EndpointChat,
	"anthropic_messages": core.EndpointMessages,
	"embedding":          core.EndpointEmbeddings, "aembedding": core.EndpointEmbeddings,
	"text_completion": core.EndpointCompletions, "atext_completion": core.EndpointCompletions,
	"image_generation": core.EndpointImages, "aimage_generation": core.EndpointImages,
	"rerank": core.EndpointRerank, "arerank": core.EndpointRerank,
	"moderation": core.EndpointModerations, "amoderation": core.EndpointModerations,
}

// transformRequest serves LiteLLM's POST /utils/transform_request: the URL, headers and body the gateway
// would send upstream for a request, without sending it. It names upstream endpoints and model ids, so it is
// an administrator API here; credentials are always masked.
func (a *App) transformRequest(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	var req struct {
		CallType    string         `json:"call_type"`
		RequestBody map[string]any `json:"request_body"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20))
	dec.UseNumber()
	if err := dec.Decode(&req); err != nil || req.RequestBody == nil {
		return core.ErrBadRequest("请求体需要 call_type 与 request_body")
	}
	fail := func(msg string) error {
		writeJSON(w, http.StatusOK, map[string]any{"raw_request_api_base": nil, "raw_request_body": nil, "raw_request_headers": nil, "error": msg})
		return nil
	}
	endpoint, ok := transformCallTypes[req.CallType]
	if !ok {
		return core.ErrBadRequest("不支持的 call_type: " + truncate(req.CallType, 64))
	}
	model, _ := req.RequestBody["model"].(string)
	group, found := a.router.Resolve(model)
	if !found {
		return errUnknownModel(model)
	}
	var dep *core.Deployment
	for _, d := range a.router.GroupDeployments(group) {
		if !d.Blocked {
			dep = d
			break
		}
	}
	if dep == nil {
		return fail("no deployment available for model " + truncate(model, 128))
	}
	upModel, err := a.upstreamModelFor(r.Context(), dep, model)
	if err != nil {
		return fail(core.AsError(err).Message)
	}
	var raw []byte
	switch endpoint {
	case core.EndpointChat, core.EndpointMessages:
		format := core.FormatOpenAI
		if endpoint == core.EndpointMessages {
			format = core.FormatAnthropic
		}
		stream, _ := req.RequestBody["stream"].(bool)
		if raw, _, err = buildChatBody(req.RequestBody, format, dep, upModel, stream); err != nil {
			return fail(core.AsError(err).Message)
		}
		endpoint = core.EndpointChat
		if isAnthropic(dep) {
			endpoint = core.EndpointMessages
		}
	default:
		out := shallowCopy(req.RequestBody)
		out["model"] = upModel
		for k, v := range dep.ExtraBody {
			out[k] = v
		}
		var berr *core.Error
		if raw, berr = upstreamBody(out, dep); berr != nil {
			return berr
		}
	}
	target, uerr := provider.URL(dep, endpoint, upModel)
	if uerr != nil {
		return fail(core.AsError(uerr).Message + " (native cloud formats build their URL per request and are not previewed)")
	}
	if u, perr := url.Parse(target); perr == nil { // never echo credentials embedded in an api_base
		u.User = nil
		q := u.Query()
		for k := range q {
			if lk := strings.ToLower(k); strings.Contains(lk, "key") || strings.Contains(lk, "token") || strings.Contains(lk, "secret") {
				q.Set(k, "****")
			}
		}
		u.RawQuery = q.Encode()
		target = u.String()
	}
	headers := map[string]string{"Content-Type": "application/json"}
	switch dep.Format {
	case core.FormatAzure:
		headers["api-key"] = "****"
	case core.FormatAnthropic:
		headers["x-api-key"], headers["anthropic-version"] = "****", "2023-06-01"
	default:
		headers["Authorization"] = "Bearer ****"
	}
	for k := range dep.Headers {
		headers[k] = "****" // admin-configured headers may carry credentials
	}
	var body any
	_ = json.Unmarshal(raw, &body)
	writeJSON(w, http.StatusOK, map[string]any{"raw_request_api_base": target, "raw_request_body": body, "raw_request_headers": headers, "error": nil})
	return nil
}
