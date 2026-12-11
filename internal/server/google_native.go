package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"stllm/internal/convert"
	"stllm/internal/core"
	"stllm/internal/guardrail"
	"stllm/internal/observe"
	"stllm/internal/provider"
)

// Google-native client surface: the Gemini API at the gateway root, the way Google's SDKs call it
// (google-genai with base_url = the gateway; `api_key` = a gateway key).
//
//	POST /v1beta/models/{model}:generateContent
//	POST /v1beta/models/{model}:streamGenerateContent     ?alt=sse -> SSE, otherwise a streamed JSON array
//	POST /v1beta/models/{model}:countTokens
//	POST /v1beta/models/{model}:embedContent | :batchEmbedContents
//	GET  /v1beta/models, GET /v1beta/models/{model}
//
// and the same under /v1. {model} is a gateway model name (group, alias, auto-router) — it may contain "/".
//
// Unlike the /gemini pass-through mount (passthrough.go), which only reaches Gemini deployments, these routes
// are a full client format of the gateway: the request goes through the normal pipeline (auth, model access,
// budgets, input and output guardrails, rate limits, router with retries and fallbacks, usage, cost, spend log)
// and the model may be served by ANY deployment format:
//
//   - a Gemini upstream (Gemini API or Vertex AI) receives the request body as the client sent it (the model in
//     the path is replaced, guardrail masking applied) and its response is relayed unchanged;
//   - every other upstream is reached through the gateway's OpenAI pivot: Gemini request -> chat.completions
//     (convert.GeminiToOpenAIRequest) -> the deployment's format, and the answer back into a
//     GenerateContentResponse / chunk stream (convert.OpenAIToGeminiResponse, convert.OpenAIToGeminiStream).
//
// Credentials: x-goog-api-key, Authorization: Bearer, or ?key= (what Google's REST examples use). A key in the
// URL ends up in the access logs of every proxy in front of the gateway; the gateway itself never logs, traces
// or forwards the query string of these routes. Errors use Google's envelope ({"error": {code, message, status}}).
//
// Not translated (refused with a 400 unless a Gemini upstream serves the request): cachedContent, Gemini
// built-in tools (googleSearch, codeExecution, urlContext), fileData references to non-image files.
// safetySettings are dropped for non-Gemini upstreams. The response cache is not used on these routes.

func (a *App) registerGoogleNative(mux *routeMux) {
	for _, v := range []string{"/v1beta", "/v1"} {
		mux.HandleFunc("POST "+v+"/models/{rest...}", a.handleGoogleNative)
		mux.HandleFunc("GET "+v+"/models/{rest...}", a.handleGoogleModel)
	}
	mux.HandleFunc("GET /v1beta/models", a.handleGoogleModels) // GET /v1/models is shared with the OpenAI list (handleModels)
}

// isGoogleClient reports whether a request authenticates the way Google SDKs do (x-goog-api-key or ?key=).
func isGoogleClient(r *http.Request) bool {
	return r.Header.Get("X-Goog-Api-Key") != "" || r.URL.Query().Get("key") != ""
}

// googleAuthed presents the Google-style credential to the pipeline the way it reads keys (Authorization) on a
// private copy of the request. The copy is never forwarded.
func googleAuthed(r *http.Request) *http.Request {
	if key := passCredential(r); key != "" {
		rc := r.Clone(r.Context())
		rc.Header.Set("Authorization", "Bearer "+key)
		return rc
	}
	return r
}

func googleNotFound() *core.Error {
	return core.NewError(http.StatusNotFound, core.CodeNotFound, "不支持的方法或路径 (unsupported method; expected models/{model}:generateContent | streamGenerateContent | countTokens | embedContent | batchEmbedContents)")
}

func (a *App) handleGoogleNative(w http.ResponseWriter, r *http.Request) {
	rest := r.PathValue("rest")
	i := strings.LastIndexByte(rest, ':')
	if i <= 0 || len(rest) > 512 {
		writeErr(w, r, googleNotFound(), core.FormatGemini)
		return
	}
	model, action := rest[:i], rest[i+1:]
	switch action {
	case "generateContent":
		a.googleGenerate(w, r, model, action, false)
	case "streamGenerateContent":
		a.googleGenerate(w, r, model, action, true)
	case "countTokens":
		a.googleCountTokens(w, r, model)
	case "embedContent", "batchEmbedContents":
		a.googleEmbed(w, r, model)
	default:
		writeErr(w, r, googleNotFound(), core.FormatGemini)
	}
}

// googleWantsSSE decides the framing of a streamGenerateContent answer: ?alt=sse (what Google's SDKs send) or an
// SSE Accept header select SSE, ?alt=json the JSON array; otherwise general.google_native_stream_default.
func (st *state) googleWantsSSE() bool {
	switch strings.ToLower(st.r.URL.Query().Get("alt")) {
	case "sse":
		return true
	case "json":
		return false
	}
	if strings.Contains(strings.ToLower(st.r.Header.Get("Accept")), "text/event-stream") {
		return true
	}
	return st.cfg.General.GoogleNativeStreamDefault == "sse"
}

// googleUpstreamNative reports whether a deployment speaks the Gemini API itself (Gemini API or Gemini on
// Vertex AI), so a Google-native request can be forwarded to it as it is.
func googleUpstreamNative(d *core.Deployment) bool {
	if d.Format != core.FormatGemini {
		return false
	}
	v := provider.VendorOf(d)
	return v == provider.VendorGemini || v == provider.VendorVertex
}

// googleUpstreamPath is the vendor path of a generation method on a Gemini deployment.
func googleUpstreamPath(d *core.Deployment, upModel, action string) string {
	upModel = strings.TrimPrefix(upModel, "models/")
	if d.Cloud != nil && d.Cloud.VertexProject != "" {
		return "/v1/projects/" + url.PathEscape(d.Cloud.VertexProject) + "/locations/" + url.PathEscape(d.Cloud.VertexLocation) +
			"/publishers/google/models/" + url.PathEscape(upModel) + ":" + action
	}
	return "/v1beta/models/" + url.PathEscape(upModel) + ":" + action
}

// googleMaskInputs applies fn to the text parts of a Gemini request (contents, systemInstruction) and returns
// the rewritten copy, or the input when nothing was visited.
func googleMaskInputs(native map[string]any, fn func(string) string) map[string]any {
	n := 0
	masked := shallowCopy(native)
	for _, key := range []string{"contents", "systemInstruction", "system_instruction"} {
		if v, has := native[key]; has {
			masked[key] = mapTextFields(v, fn, &n, 0)
		}
	}
	if n == 0 {
		return native
	}
	return masked
}

func (a *App) googleGenerate(w http.ResponseWriter, r *http.Request, model, action string, stream bool) {
	st := a.newState(w, r, core.EndpointGenerateContent, core.FormatGemini)
	st.r = googleAuthed(r)
	if !st.authenticate() || !st.readJSON() || !st.expandPrompt() { // expandPrompt: prompt_id is refused here
		return
	}
	native := st.body
	delete(native, "model") // the path names the model; a body copy of it would not survive the model mapping
	st.body = shallowCopy(native)
	st.body["model"], st.body["stream"] = model, stream
	if !st.resolveModel() {
		return
	}
	st.stream, st.log.Stream = stream, stream
	// tool_permission: the native body is what gets forwarded or translated, and a Gemini upstream's answer is
	// relayed as it is, so a disallowed tool is refused on declaration (never stripped), by guardrails of either stage.
	st.gr.noRewrite = true
	if !st.applyInputGuardrails(func(fn func(string) string) { native = googleMaskInputs(native, fn) }) {
		return
	}
	st.body = shallowCopy(native) // what the spend log stores (masked), with the model the caller named
	st.body["model"] = st.model
	pivot, info, cerr := convert.GeminiToOpenAIRequest(native)
	if cerr != nil {
		st.fail(core.AsError(cerr))
		return
	}
	pivot["model"] = st.model
	st.est = convert.EstimateRequestTokens(pivot, core.FormatOpenAI)
	if !st.rateLimit() {
		return
	}
	rawNative, merr := json.Marshal(native)
	if merr != nil {
		st.fail(core.ErrBadRequest("请求体无法序列化"))
		return
	}
	sse := stream && st.googleWantsSSE()

	var (
		resp      *provider.Response
		nresp     *provider.PassResponse
		nativeDep *core.Deployment
		upErr     *passUpstreamError
	)
	lease, err := st.execute(st.routeRequest(st.residencyFilter(nil)), func(ctx context.Context, dep *core.Deployment, upModel string) error {
		resp, nresp = nil, nil
		if m := a.dbModel(dep.ID); m != nil && m.mock != "" {
			rs, merr := st.mockResponse(dep, upModel, m.mock)
			if merr != nil {
				return merr
			}
			resp = rs
			return nil
		}
		if googleUpstreamNative(dep) && !strings.Contains(upModel, "*") {
			query := ""
			if sse {
				query = "alt=sse"
			}
			rs, derr := a.upstream.Passthrough(ctx, dep, provider.PassRequest{
				Method: http.MethodPost, Path: googleUpstreamPath(dep, upModel, action), RawQuery: query,
				Header: passClientHeaders(st.r), Body: rawNative, Stream: stream,
			})
			if derr != nil {
				return derr
			}
			if rs.Status >= 400 {
				body, _ := io.ReadAll(io.LimitReader(rs.Body, passMaxErrorBody))
				_ = rs.Body.Close()
				ce := a.upstream.ClassifyVendorError(dep, rs.Status, rs.Header, body)
				upErr = &passUpstreamError{status: rs.Status, header: rs.Header, body: body, err: ce, dep: dep}
				return ce
			}
			nresp, nativeDep = rs, dep
			return nil
		}
		body := pivot
		if dep.Format != core.FormatGemini {
			// What only a Gemini upstream can honour is refused, not silently dropped: the answer would be
			// about a different request (a missing cached context, a tool that never runs).
			if info.CachedContent {
				return core.ErrBadRequest("cachedContent 仅在模型由 Gemini 上游提供服务时可用 (cachedContent is only available when a Gemini upstream serves the model)")
			}
			if len(info.NativeTools) > 0 {
				return core.ErrBadRequest("Gemini 内置工具 " + strings.Join(info.NativeTools, ", ") + " 仅在模型由 Gemini 上游提供服务时可用 (built-in Gemini tools are only available when a Gemini upstream serves the model)")
			}
			body = shallowCopy(pivot)
			for _, k := range convert.GeminiNativeOnlyKeys {
				delete(body, k)
			}
		}
		raw, _, berr := buildChatBody(body, core.FormatOpenAI, dep, upModel, stream)
		if berr != nil {
			return berr
		}
		ep := core.EndpointChat
		if isAnthropic(dep) {
			ep = core.EndpointMessages
		}
		rs, derr := a.upstream.Do(ctx, dep, provider.Call{Endpoint: ep, Model: upModel, Body: raw, Stream: stream})
		if derr != nil {
			return derr
		}
		resp = rs
		return nil
	})
	if err != nil {
		ce := core.AsError(err)
		if upErr != nil && upErr.err == ce { // a Gemini upstream's own error document is already in Google's shape
			st.relayVendorError(upErr)
			return
		}
		st.fail(ce)
		return
	}
	st.lease = lease
	st.setRouteHeaders("MISS")
	if nresp != nil {
		pc := &passCall{vendor: provider.VendorOf(nativeDep), model: model, action: action, stream: stream, billable: true}
		st.relayVendorResponse(pc, nresp, nativeDep)
		return
	}
	opt := convert.GeminiResponseOptions{ModelVersion: lease.UpstreamModel, IncludeThoughts: info.IncludeThoughts}
	if stream && resp.Stream != nil {
		st.serveGeminiStream(resp.Stream, opt, sse)
		return
	}
	st.serveGeminiJSON(resp, opt, stream, sse)
}

// googleFramer writes GenerateContentResponse chunks in one of the two framings of streamGenerateContent:
// SSE ("data: {...}\n\n" per chunk, no terminator event — Google sends none) or one JSON array streamed
// element by element.
type googleFramer struct {
	w   http.ResponseWriter
	rc  *http.ResponseController
	sw  *sseWriter
	n   int
	sse bool
}

func newGoogleFramer(w http.ResponseWriter, sse bool) *googleFramer {
	f := &googleFramer{w: w, rc: http.NewResponseController(w), sse: sse}
	if sse {
		f.sw = newSSEWriter(w)
	}
	return f
}

func (f *googleFramer) start() {
	if f.sse {
		f.sw.start()
		return
	}
	h := f.w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-cache, no-transform")
	h.Set("X-Accel-Buffering", "no")
	h.Del("Content-Length")
	f.w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(f.w, "[")
	_ = f.rc.Flush()
}

func (f *googleFramer) write(data []byte) error {
	if f.sse {
		return f.sw.write(core.StreamEvent{Data: data})
	}
	if f.n > 0 {
		if _, err := io.WriteString(f.w, "\n,\r\n"); err != nil {
			return err
		}
	}
	f.n++
	if _, err := f.w.Write(data); err != nil {
		return err
	}
	return f.rc.Flush()
}

func (f *googleFramer) end() {
	if !f.sse {
		_, _ = io.WriteString(f.w, "]")
		_ = f.rc.Flush()
	}
}

// googleErrorChunk is an error as a stream element ({"error": {code, message, status}}).
func googleErrorChunk(e *core.Error) []byte {
	status := e.Status
	if status < 400 || status > 599 {
		status = 500
	}
	name := googleStatusNames[status]
	if name == "" {
		name = "UNKNOWN"
	}
	b, _ := json.Marshal(map[string]any{"error": map[string]any{"code": status, "message": e.Message, "status": name}})
	return b
}

var googleBlockedChunk = []byte(`{"candidates":[{"content":{"role":"model","parts":[{"text":""}]},"finishReason":"SAFETY","index":0}]}`)

// errGuardStop ends a tapped stream when an output guardrail blocked it.
var errGuardStop = errors.New("output guardrail stopped the stream")

// tapStream shows every event of a stream to fn before passing it on; fn returning false ends the stream with
// errGuardStop.
type tapStream struct {
	src core.Stream
	fn  func(core.StreamEvent) bool
}

func (t *tapStream) Recv() (core.StreamEvent, error) {
	ev, err := t.src.Recv()
	if err == nil && !t.fn(ev) {
		return core.StreamEvent{}, errGuardStop
	}
	return ev, err
}
func (t *tapStream) Close() error { return t.src.Close() }

func googleResponseID(chunk []byte) string {
	var head struct {
		ResponseID string `json:"responseId"`
	}
	if json.Unmarshal(chunk, &head) != nil {
		return ""
	}
	return truncate(head.ResponseID, maxResponseID)
}

// serveGeminiJSON answers a translated (non-Gemini upstream) call whose upstream response is one document.
func (st *state) serveGeminiJSON(resp *provider.Response, opt convert.GeminiResponseOptions, stream, sse bool) {
	dep := st.lease.Dep
	up := wireFormat(dep)
	usage := st.usageOf(up, resp.Body)
	cost := observe.Cost(dep.Pricing, usage, st.cfg.General.USDToCNY)
	failUpstream := func(err error) {
		e := core.NewError(http.StatusBadGateway, core.CodeUpstreamError, "上游返回了无法解析的响应")
		e.Cause, e.Upstream = err, true
		writeErr(st.w, st.r, e, st.format)
		st.log.Status, st.log.HTTPStatus, st.log.ErrorCode, st.log.ErrorMessage = "failure", e.Status, e.Code, e.Message
		st.finish(usage, cost, e)
	}
	oa := resp.Body
	var err error
	if up == core.FormatAnthropic {
		if oa, err = convert.AnthropicToOpenAIResponse(resp.Body, st.model); err != nil {
			failUpstream(err)
			return
		}
	}
	if _, tv, okTools := st.checkResponseTools(oa); !okTools || tv != nil { // tool_permission on the model's tool calls
		if okTools {
			st.noteToolBlock(tv)
		}
		st.refuseResponse(tv)
		st.finish(usage, cost, nil) // billed, not returned
		return
	}
	if st.guards.HasOutput() {
		ctx := st.r.Context()
		t0 := st.tr.now()
		_, v := st.guards.CheckOutput(ctx, convert.ResponseText(core.FormatOpenAI, oa))
		st.tr.guard("output", t0, &v)
		st.noteVerdict(v)
		if v.Blocked {
			st.a.metrics.GuardrailEvent(v.Guardrail, "block")
			e := core.NewError(http.StatusBadRequest, core.CodeContentPolicy, "模型输出触发了内容安全策略, 已被拦截")
			writeErr(st.w, st.r, e, st.format)
			st.log.Status, st.log.HTTPStatus, st.log.ErrorCode, st.log.ErrorMessage = "blocked", e.Status, e.Code, e.Message
			st.finish(usage, cost, nil) // the upstream consumed the tokens: billed, not returned
			return
		}
		if v.Masked > 0 {
			if masked, _, merr := convert.MapResponseTexts(core.FormatOpenAI, oa, func(text string) string {
				m, _ := st.guards.CheckOutput(ctx, text)
				return m
			}); merr == nil {
				oa = masked
			}
		}
	}
	out, err := convert.OpenAIToGeminiResponse(oa, opt)
	if err != nil {
		failUpstream(err)
		return
	}
	st.ttft = time.Since(st.start)
	st.log.ResponseID = responseID(oa)
	if st.wantText() {
		st.respText = convert.ResponseText(core.FormatOpenAI, oa)
	}
	setCostHeader(st.w, cost)
	if stream { // the upstream answered a stream request with one document: one chunk in the requested framing
		f := newGoogleFramer(st.w, sse)
		f.start()
		_ = f.write(out)
		f.end()
	} else {
		writeRaw(st.w, http.StatusOK, "", out)
	}
	st.finish(usage, cost, nil)
}

// serveGeminiStream answers a translated streaming call: upstream events are metered in the upstream's own
// format, brought to the OpenAI pivot, checked by the output guardrails there, and re-emitted as Gemini chunks.
func (st *state) serveGeminiStream(src core.Stream, opt convert.GeminiResponseOptions, sse bool) {
	dep := st.lease.Dep
	up := wireFormat(dep)
	meter := convert.NewMeter(up, true, maxCapturedText)
	var out core.Stream = &meteredStream{src: src, meter: meter}
	if up == core.FormatAnthropic {
		out = convert.AnthropicToOpenAIStream(out, st.model, true)
	}
	out = st.gateToolStream(out) // tool_permission on streamed tool calls (a refusal ends the stream with an error)
	var checker *guardrail.StreamChecker
	if st.guards.HasOutput() && !st.gr.held { // held: already checked in full (guardrail_hold.go)
		checker = st.guards.NewStreamChecker(st.r.Context())
		out = &tapStream{src: out, fn: func(ev core.StreamEvent) bool {
			if delta := convert.DeltaText(core.FormatOpenAI, ev); delta != "" {
				if v := checker.Feed(delta); v.Blocked {
					st.noteVerdict(v)
					st.a.metrics.GuardrailEvent(v.Guardrail, "block")
					return false
				}
			}
			return true
		}}
	}
	g := convert.OpenAIToGeminiStream(out, opt)
	defer g.Close()

	// The first event is read before the status line is committed, so a stream that fails immediately is a
	// proper HTTP error instead of a broken 200.
	first, err := g.Recv()
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, errGuardStop) {
		st.fail(core.AsError(err))
		return
	}
	if err == nil {
		st.log.ResponseID = googleResponseID(first.Data)
	}
	f := newGoogleFramer(st.w, sse)
	f.start()
	var streamErr *core.Error
	ev, rerr := first, err
	for rerr == nil {
		if st.ttft == 0 {
			st.ttft = time.Since(st.start)
		}
		if werr := f.write(ev.Data); werr != nil {
			streamErr = &core.Error{Status: 499, Code: core.CodeInvalidRequest, Message: "客户端已断开连接", Cause: werr}
			break
		}
		ev, rerr = g.Recv()
	}
	blocked := errors.Is(rerr, errGuardStop)
	if rerr != nil && !errors.Is(rerr, io.EOF) && !blocked && streamErr == nil {
		streamErr = core.AsError(rerr)
	}
	if checker != nil && !blocked && streamErr == nil {
		if v := checker.Finish(); v.Blocked {
			blocked = true
		}
	}
	switch {
	case blocked:
		_ = f.write(googleBlockedChunk)
		st.log.Status, st.log.HTTPStatus, st.log.ErrorCode = "blocked", http.StatusOK, core.CodeContentPolicy
	case streamErr != nil && streamErr.Status != 499:
		_ = f.write(googleErrorChunk(st.clientError(streamErr)))
	}
	if streamErr == nil || streamErr.Status != 499 {
		f.end()
	}

	usage, ok := meter.Usage()
	if !ok {
		outTok := convert.EstimateTokens(meter.Text())
		if extra := int64(meter.OutputChars()-len(meter.Text())) / 3; extra > 0 {
			outTok += extra
		}
		usage = core.Usage{PromptTokens: st.est, CompletionTokens: outTok, Estimated: true}
	}
	cost := observe.Cost(dep.Pricing, usage, st.cfg.General.USDToCNY)
	if inband := meter.StreamError(); inband != nil && streamErr == nil {
		streamErr = inband
	}
	if st.wantText() {
		st.respText = meter.Text()
	}
	if streamErr != nil {
		st.log.Status = "failure"
		if streamErr.Status == 499 {
			st.log.Status = "cancelled"
		}
		st.log.HTTPStatus, st.log.ErrorCode, st.log.ErrorMessage = streamErr.Status, streamErr.Code, truncate(streamErr.Message, 500)
	}
	st.finish(usage, cost, streamErr)
}

// googleCountTokens serves :countTokens. A Gemini deployment of the model answers with the provider's own
// tokenizer; for every other model the gateway's estimator answers (an estimate, like /v1/messages/count_tokens).
// A utility call: rate limited when it reaches an upstream, never billed, not written to the spend log.
func (a *App) googleCountTokens(w http.ResponseWriter, r *http.Request, model string) {
	st := a.newState(w, r, "count_tokens", core.FormatGemini)
	st.r = googleAuthed(r)
	if !st.authenticate() || !st.readJSON() {
		return
	}
	native := st.body
	if g := asObject(native["generateContentRequest"]); g != nil {
		native = g
	} else if g := asObject(native["generate_content_request"]); g != nil {
		native = g
	}
	st.body = map[string]any{"model": model}
	if !st.resolveModel() {
		return
	}
	pivot, _, cerr := convert.GeminiToOpenAIRequest(native)
	if cerr != nil {
		st.fail(core.AsError(cerr))
		return
	}
	pivot["model"] = st.model
	n := convert.EstimateRequestTokens(pivot, core.FormatOpenAI)
	admit := st.residencyFilter(nil)
	for _, d := range a.router.GroupDeployments(st.group) {
		if d.Format != core.FormatGemini || d.Blocked || strings.Contains(d.UpstreamModel, "*") || !admit(d) {
			continue
		}
		if !st.rateLimit() { // answered on refusal
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
		exact, served, err := a.upstream.CountTokens(ctx, d, d.UpstreamModel, pivot)
		cancel()
		if st.ticket != nil {
			st.ticket.Release(0)
			st.ticket = nil
		}
		if served && err == nil {
			n = exact
		}
		break
	}
	st.done = true
	a.metrics.InFlight(-1)
	writeJSON(w, http.StatusOK, map[string]any{"totalTokens": n})
}

func asObject(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

// googleEmbed serves :embedContent and :batchEmbedContents through the embeddings pipeline: the request becomes
// an OpenAI embeddings call (whatever the upstream format, the provider layer adapts it), the answer is returned
// in Gemini's shape.
func (a *App) googleEmbed(w http.ResponseWriter, r *http.Request, model string) {
	st := a.newState(w, r, core.EndpointEmbeddings, core.FormatGemini)
	st.r = googleAuthed(r)
	if !st.authenticate() || !st.readJSON() {
		return
	}
	pivot, batch, cerr := convert.GeminiEmbedToOpenAIRequest(st.body)
	if cerr != nil {
		st.fail(core.AsError(cerr))
		return
	}
	pivot["model"] = model
	st.body = pivot
	if !st.resolveModel() {
		return
	}
	st.stream, st.log.Stream = false, false
	body := shallowCopy(st.body)
	if !st.applyInputGuardrails(func(fn func(string) string) { body["input"] = mapStrings(body["input"], fn) }) {
		return
	}
	st.body = body
	var text strings.Builder
	mapStrings(body["input"], func(s string) string { text.WriteString(s); text.WriteByte('\n'); return s })
	st.est = convert.EstimateTokens(text.String())
	if !st.rateLimit() {
		return
	}
	var resp *provider.Response
	lease, err := st.execute(st.routeRequest(st.residencyFilter(notAnthropic)), func(ctx context.Context, dep *core.Deployment, upModel string) error {
		out := shallowCopy(st.body)
		for _, f := range gatewayFields {
			delete(out, f)
		}
		if dep.Format != core.FormatGemini {
			for _, k := range convert.GeminiNativeOnlyKeys {
				delete(out, k)
			}
		}
		out["model"] = upModel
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
		rs, derr := a.upstream.Do(ctx, dep, provider.Call{Endpoint: core.EndpointEmbeddings, Model: upModel, Body: raw})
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
	usage, ok := convert.UsageFromOpenAI(resp.Body)
	if !ok {
		usage = core.Usage{PromptTokens: st.est, Estimated: true}
	}
	cost := observe.Cost(lease.Dep.Pricing, usage, st.cfg.General.USDToCNY)
	out, cerr2 := convert.OpenAIToGeminiEmbedResponse(resp.Body, batch)
	if cerr2 != nil {
		e := core.NewError(http.StatusBadGateway, core.CodeUpstreamError, "上游返回了无法解析的响应")
		e.Cause, e.Upstream = cerr2, true
		writeErr(w, r, e, st.format)
		st.log.Status, st.log.HTTPStatus, st.log.ErrorCode, st.log.ErrorMessage = "failure", e.Status, e.Code, e.Message
		st.finish(usage, cost, e)
		return
	}
	st.ttft = time.Since(st.start)
	setCostHeader(w, cost)
	writeRaw(w, http.StatusOK, "", out)
	st.finish(usage, cost, nil)
}

// googleModelView renders a gateway model the way the Gemini API lists models.
func (a *App) googleModelView(id string) map[string]any {
	out := map[string]any{"name": "models/" + id, "displayName": id}
	methods := []string{"generateContent", "streamGenerateContent", "countTokens"}
	if group, ok := a.router.Resolve(id); ok {
		for _, d := range a.router.GroupDeployments(group) {
			if endpointServes(d, core.EndpointEmbeddings) && !endpointServes(d, core.EndpointGenerateContent) {
				methods = []string{"embedContent", "batchEmbedContents"}
			}
			if d.MaxInputTok > 0 {
				out["inputTokenLimit"] = d.MaxInputTok
			}
			if d.MaxOutputTok > 0 {
				out["outputTokenLimit"] = d.MaxOutputTok
			}
			break
		}
	}
	out["supportedGenerationMethods"] = methods
	return out
}

// handleGoogleModels serves GET /v1beta/models (and GET /v1/models for Google-style credentials): the models the
// caller may see, in the Gemini API's list shape.
func (a *App) handleGoogleModels(w http.ResponseWriter, r *http.Request) {
	id, aerr := a.authenticate(googleAuthed(r))
	if aerr != nil {
		writeErr(w, r, aerr, core.FormatGemini)
		return
	}
	models := []any{}
	for _, m := range a.visibleModels(id) {
		models = append(models, a.googleModelView(m.(map[string]any)["id"].(string)))
	}
	writeJSON(w, http.StatusOK, map[string]any{"models": models})
}

// handleGoogleModel serves GET /v1beta/models/{model} and GET /v1/models/{model}: one model the caller may see.
// A caller with an OpenAI-style credential on /v1 gets the OpenAI model object.
func (a *App) handleGoogleModel(w http.ResponseWriter, r *http.Request) {
	google := strings.HasPrefix(r.URL.Path, "/v1beta/") || isGoogleClient(r)
	format := core.FormatOpenAI
	if google {
		format = core.FormatGemini
	}
	id, aerr := a.authenticate(googleAuthed(r))
	if aerr != nil {
		writeErr(w, r, aerr, format)
		return
	}
	name := r.PathValue("rest")
	for _, m := range a.visibleModels(id) {
		if mm := m.(map[string]any); mm["id"] == name {
			if google {
				writeJSON(w, http.StatusOK, a.googleModelView(name))
			} else {
				writeJSON(w, http.StatusOK, mm)
			}
			return
		}
	}
	// One answer for "does not exist" and "not visible to this key": the name space is not probeable.
	writeErr(w, r, core.NewError(http.StatusNotFound, core.CodeModelNotFound, "模型不存在或无权访问 (model not found): "+truncate(name, 128)), format)
}
