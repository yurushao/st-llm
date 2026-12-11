package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"stllm/internal/auth"
	"stllm/internal/convert"
	"stllm/internal/core"
	"stllm/internal/guardrail"
	"stllm/internal/observe"
	"stllm/internal/provider"
)

// OpenAI Responses API (/v1/responses).
//
// A request runs through the same pipeline as chat (auth, model access, budget, input guardrails, rate limits,
// router with retries and fallbacks, usage, cost, spend log). Per attempt the deployment decides the wire:
//   - deployments with ResponsesAPI (OpenAI, Azure, params.responses_api: true) get the request forwarded natively;
//   - every other deployment is bridged: the request is translated to Chat Completions (and from there to
//     Anthropic Messages when needed) and the answer is translated back into a Response object / event stream.
//
// State: unless the client sends store:false, the gateway remembers each response for general.responses_store_ttl,
// scoped to the calling key. For bridged responses that is the conversation itself (previous_response_id, GET,
// DELETE and input_items are served by the gateway); for native ones only the deployment that owns the upstream
// object, so follow-up calls are pinned to it. A previous_response_id the calling key did not create is refused:
// deployments share one upstream credential, so forwarding unknown ids would let tenants read each other's
// conversations.

const maxRespRecord = 2 << 20 // stored conversation cap; larger conversations are simply not resumable

// respRecord is what the gateway remembers about one response.
type respRecord struct {
	Native   bool            `json:"native,omitempty"`
	DepID    string          `json:"dep,omitempty"`
	Group    string          `json:"group,omitempty"`
	Response json.RawMessage `json:"response,omitempty"` // bridged: the Response object as returned
	Items    []any           `json:"items,omitempty"`    // bridged: whole conversation including this response's output
	InputN   int             `json:"input_n,omitempty"`  // bridged: how many leading Items were this response's input
}

// respScope is the tenant boundary of stored responses: the calling key (or the JWT user without a key).
func respScope(id *auth.Identity) (string, bool) {
	switch {
	case id.IsMaster:
		return "master", true
	case id.KeyHash != "":
		return "key:" + id.KeyHash, true
	case id.UserID != "":
		return "user:" + id.UserID, true
	}
	return "", false
}

func respKey(scope, id string) string {
	sum := sha256.Sum256([]byte(scope + "\x00" + id))
	return "r:" + hex.EncodeToString(sum[:])
}

func (a *App) loadResponse(ctx context.Context, scope, id string) *respRecord {
	raw, ok := a.ext.responses.Get(ctx, respKey(scope, id))
	if !ok {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	var rec respRecord
	if dec.Decode(&rec) != nil {
		return nil
	}
	return &rec
}

func (a *App) saveResponse(ctx context.Context, scope, id string, rec *respRecord) {
	if id == "" {
		return
	}
	raw, err := json.Marshal(rec)
	if err != nil || len(raw) > maxRespRecord {
		a.log.Debug("response not stored (too large or unencodable)", "id", id, "bytes", len(raw))
		return
	}
	a.ext.responses.Set(context.WithoutCancel(ctx), respKey(scope, id), raw, a.cfg.Load().General.ResponsesStoreTTL.D())
}

var itemIDPrefix = map[string]string{"message": "msg_", "function_call": "fc_", "function_call_output": "fco_", "reasoning": "rs_"}

// ensureItemIDs gives every stored item an id (input_items lists them by id). items must be owned by the caller.
func ensureItemIDs(items []any) {
	for _, ri := range items {
		it, ok := ri.(map[string]any)
		if !ok {
			continue
		}
		if s, _ := it["id"].(string); s != "" {
			continue
		}
		typ, _ := it["type"].(string)
		if typ == "" {
			typ = "message"
			it["type"] = typ
		}
		p := itemIDPrefix[typ]
		if p == "" {
			p = "item_"
		}
		it["id"] = newID(p)
	}
}

// applyAttributionHeaders reads the end user and tags from headers: Responses clients such as Codex CLI cannot
// add body fields, so they attach X-Litellm-Customer-Id / X-Litellm-End-User-Id / X-Litellm-Tags instead.
// A customer named this way is bound exactly like one named by the body's `user` field (block flag, region,
// budget), so the header is not a way around those. Returns false after writing the error.
func applyAttributionHeaders(st *state) bool {
	if st.log.EndUser == "" {
		for _, h := range []string{"X-Stllm-End-User", "X-Litellm-Customer-Id", "X-Litellm-End-User-Id"} {
			if v := strings.TrimSpace(st.r.Header.Get(h)); v != "" {
				st.log.EndUser = truncate(v, 128)
				break
			}
		}
		if st.log.EndUser != "" {
			if err := st.a.auth.AttachEndUser(st.r.Context(), st.id, st.log.EndUser); err != nil {
				st.fail(core.AsError(err))
				return false
			}
			if err := st.a.auth.CheckBudget(st.r.Context(), st.id); err != nil { // now including the customer's budget
				st.fail(budgetError(err))
				return false
			}
		}
	}
	if h := st.r.Header.Get("X-Litellm-Tags"); h != "" {
	next:
		for _, t := range strings.Split(h, ",") {
			if t = truncate(strings.TrimSpace(t), 64); t == "" || len(st.log.Tags) >= 16 {
				continue
			}
			for _, have := range st.log.Tags {
				if have == t {
					continue next
				}
			}
			st.log.Tags = append(st.log.Tags, t)
		}
	}
	return true
}

// respCall is one POST /v1/responses request.
type respCall struct {
	st      *state
	rc      *convert.ResponsesContext
	scope   string
	store   bool  // remember the response (store != false and the caller has a scope)
	history []any // bridged conversation resolved from previous_response_id
	native  bool  // the serving deployment spoke the Responses API itself
}

func (a *App) handleResponses(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointResponses, core.FormatOpenAI)
	// mcpToolsHook: gateway MCP servers attached as tools (type "mcp", server_url "litellm_proxy"); see mcp_chat.go
	if !st.authenticate() || !st.readJSON() || !st.expandPrompt() || a.mcpToolsHook(st, true) || !st.resolveModel() {
		return
	}
	if !applyAttributionHeaders(st) {
		return
	}
	if bg, _ := st.body["background"].(bool); bg {
		// A background response reports its usage only when polled later; the gateway cannot bill it at submit time.
		e := core.ErrBadRequest("网关暂不支持 background 模式的 Responses 请求 (background responses are not supported)")
		e.Param = "background"
		st.fail(e)
		return
	}
	rs := &respCall{st: st}
	var scoped bool
	rs.scope, scoped = respScope(st.id)
	rs.store = scoped
	if v, ok := st.body["store"].(bool); ok && !v {
		rs.store = false
	}

	pin := ""
	if prev, has := st.body["previous_response_id"]; has && prev != nil {
		pid, _ := prev.(string)
		var rec *respRecord
		if _, valid := resourceID(pid); valid && scoped {
			rec = a.loadResponse(r.Context(), rs.scope, pid)
		}
		if rec == nil {
			e := core.NewError(http.StatusBadRequest, "previous_response_not_found",
				fmt.Sprintf("Previous response with id '%s' not found.", truncate(pid, 128)))
			e.Param = "previous_response_id"
			st.fail(e)
			return
		}
		if rec.Native {
			pin = rec.DepID
		} else {
			rs.history = rec.Items
		}
	}

	// file_search tools on gateway-managed vector stores are served by the gateway itself (vs_rag.go); they are
	// removed here, before the references of provider-hosted objects are checked.
	if !st.ragResponsesPrepare() {
		return
	}
	// Upstream objects the request references (vector stores of a file_search tool, files, containers) must be
	// the caller's own and live on one deployment, which then serves the request; see endpoints_more.go.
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
	if !st.ragResponsesInject() { // search the gateway-managed stores and inject the context (vs_rag.go)
		return
	}
	// Translate once up front; whether the translation is needed (and whether its failure matters) is decided per
	// deployment, because a natively served request may use hosted tools the bridge has to refuse.
	chatBody, convErr := convert.ResponsesToChatRequest(st.body, rs.history)
	if convErr == nil {
		st.est = convert.EstimateRequestTokens(chatBody, core.FormatOpenAI)
	} else {
		st.est = convert.EstimateResponsesTokens(st.body)
	}
	if !st.rateLimit() {
		return
	}

	var resp *provider.Response
	filter := st.residencyFilter(func(d *core.Deployment) bool { return pin == "" || d.ID == pin })
	rreq := st.routeRequest(filter)
	rreq.DisableFallbacks = pin != ""
	lease, err := a.router.Execute(r.Context(), rreq, func(ctx context.Context, dep *core.Deployment, upModel string) error {
		if m := a.dbModel(dep.ID); m != nil && m.mock != "" {
			mr, merr := st.mockResponse(dep, upModel, m.mock)
			if merr != nil {
				return merr
			}
			resp, rs.native = mr, false
			return nil
		}
		if dep.ResponsesAPI {
			raw, berr := rs.nativeBody(dep, upModel)
			if berr != nil {
				return berr
			}
			up, derr := a.upstream.Do(ctx, dep, provider.Call{Endpoint: core.EndpointResponses, Model: upModel, Body: raw, Stream: st.stream})
			if derr != nil {
				return derr
			}
			resp, rs.native = up, true
			return nil
		}
		if pin != "" {
			return core.ErrBadRequest("previous_response_id 所属的部署已不再支持 Responses API")
		}
		if convErr != nil {
			return responsesBadRequest(convErr)
		}
		raw, _, berr := buildChatBody(chatBody, core.FormatOpenAI, dep, upModel, st.stream)
		if berr != nil {
			return berr
		}
		ep := core.EndpointChat
		if isAnthropic(dep) {
			ep = core.EndpointMessages
		}
		up, derr := a.upstream.Do(ctx, dep, provider.Call{Endpoint: ep, Model: upModel, Body: raw, Stream: st.stream})
		if derr != nil {
			return derr
		}
		resp, rs.native = up, false
		return nil
	})
	if err != nil {
		st.fail(core.AsError(err))
		return
	}
	st.lease = lease
	st.setRouteHeaders("MISS")
	st.w.Header().Set("X-Stllm-Responses-Mode", map[bool]string{true: "native", false: "bridge"}[rs.native])
	rs.rc = &convert.ResponsesContext{ID: convert.NewResponseID(), CreatedAt: st.start.Unix(), Model: st.model, Request: st.body, Store: rs.store}
	if st.stream && resp.Stream != nil {
		rs.serveStream(resp.Stream)
		return
	}
	rs.serveJSON(resp)
}

func responsesBadRequest(err error) *core.Error {
	e := core.ErrBadRequest(err.Error())
	var re *convert.ResponsesError
	if errors.As(err, &re) {
		e.Param = re.Param
	}
	return e
}

// nativeBody builds the upstream Responses request for a deployment that speaks the API itself.
func (rs *respCall) nativeBody(dep *core.Deployment, upModel string) ([]byte, error) {
	out := shallowCopy(rs.st.body)
	for _, f := range gatewayFields {
		delete(out, f)
	}
	out["model"] = upModel
	if rs.history != nil {
		// The conversation so far lives in the gateway (it was bridged): replay it instead of referencing it.
		items := append([]any{}, rs.history...)
		out["input"] = append(items, convert.ResponsesInputItems(rs.st.body["input"])...)
		delete(out, "previous_response_id")
	}
	if rs.st.stream {
		out["stream"] = true
	} else {
		delete(out, "stream")
		delete(out, "stream_options")
	}
	for _, p := range dep.DropParams {
		delete(out, p)
	}
	for k, v := range dep.ExtraBody {
		out[k] = v
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return nil, core.ErrBadRequest("请求体无法序列化")
	}
	return raw, nil
}

// remember stores the finished response. obj is the Response object for bridged calls; id the upstream id for native ones.
func (rs *respCall) remember(id string, obj map[string]any, raw []byte) {
	if !rs.store || id == "" {
		return
	}
	st := rs.st
	rec := &respRecord{Native: rs.native, DepID: st.lease.Dep.ID, Group: st.lease.Group}
	if !rs.native {
		reqInput := st.body["input"]
		if st.rag != nil && st.rag.injected { // the retrieved context is not part of the conversation
			reqInput = st.rag.origInput
		}
		input := convert.ResponsesInputItems(reqInput)
		items := make([]any, 0, len(rs.history)+len(input)+4)
		items = append(items, rs.history...)
		items = append(items, input...)
		rec.InputN = len(items)
		if out, ok := obj["output"].([]any); ok {
			for _, it := range out {
				// the gateway's own file_search_call item (vs_rag.go) is not a turn a chat upstream can replay
				if im, _ := it.(map[string]any); im != nil && im["type"] == "file_search_call" && st.rag != nil {
					continue
				}
				items = append(items, it)
			}
		}
		ensureItemIDs(items[len(rs.history):rec.InputN])
		rec.Items, rec.Response = items, raw
	}
	st.a.saveResponse(st.r.Context(), rs.scope, id, rec)
}

func (rs *respCall) failUpstream(usage core.Usage, cost float64, cause error) {
	st := rs.st
	e := core.NewError(http.StatusBadGateway, core.CodeUpstreamError, "上游返回了无法解析的响应")
	e.Cause, e.Upstream = cause, true
	writeErr(st.w, st.r, e, st.format)
	st.log.Status, st.log.HTTPStatus, st.log.ErrorCode, st.log.ErrorMessage = "failure", e.Status, e.Code, e.Message
	st.finish(usage, cost, e)
}

func (rs *respCall) serveJSON(resp *provider.Response) {
	st := rs.st
	dep := st.lease.Dep
	var (
		out   []byte
		obj   map[string]any
		usage core.Usage
		id    string
	)
	if rs.native {
		out = resp.Body
		var ok bool
		if usage, ok = convert.UsageFromResponses(out); !ok {
			usage = core.Usage{PromptTokens: st.est, CompletionTokens: convert.EstimateTokens(convert.ResponsesOutputText(out)), Estimated: true}
		}
		var head struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(out, &head) != nil {
			rs.failUpstream(usage, observe.Cost(dep.Pricing, usage, st.cfg.General.USDToCNY), errors.New("responses body is not a JSON object"))
			return
		}
		id = head.ID
	} else {
		up := wireFormat(dep)
		usage = st.usageOf(up, resp.Body)
		chat := resp.Body
		var err error
		if up == core.FormatAnthropic {
			chat, err = convert.AnthropicToOpenAIResponse(resp.Body, st.model)
		}
		if err == nil {
			obj, err = convert.ChatToResponses(chat, rs.rc, usage)
		}
		if err == nil {
			out, err = json.Marshal(obj)
		}
		if err != nil {
			rs.failUpstream(usage, observe.Cost(dep.Pricing, usage, st.cfg.General.USDToCNY), err)
			return
		}
		id = rs.rc.ID
	}
	cost := observe.Cost(dep.Pricing, usage, st.cfg.General.USDToCNY)

	if checked, tv, okTools := st.checkResponseTools(out); !okTools { // tool_permission on the model's tool calls
		st.refuseResponse(tv) // billed; neither returned nor remembered
		st.finish(usage, cost, nil)
		return
	} else if tv != nil {
		out = checked
		if !rs.native {
			var mobj map[string]any
			if json.Unmarshal(out, &mobj) == nil {
				obj = mobj
			}
		}
	}
	if st.guards.HasOutput() {
		ctx := st.r.Context()
		_, v := st.guards.CheckOutputRec(ctx, convert.ResponsesOutputText(out), st.gr.rec)
		st.noteVerdict(v)
		if v.Blocked {
			// The upstream already consumed tokens: bill them, but do not return (or remember) the content.
			st.a.metrics.GuardrailEvent(v.Guardrail, "block")
			e := core.NewError(http.StatusBadRequest, core.CodeContentPolicy, guardBlockMessage(v, "模型输出触发了内容安全策略, 已被拦截"))
			st.guardHeaders()
			writeErr(st.w, st.r, e, st.format)
			st.log.Status, st.log.HTTPStatus, st.log.ErrorCode, st.log.ErrorMessage = "blocked", e.Status, e.Code, e.Message
			st.finish(usage, cost, nil)
			return
		}
		if v.Masked > 0 {
			if masked, _, merr := convert.MapResponsesOutputTexts(out, func(text string) string {
				m, _ := st.guards.CheckOutput(ctx, text)
				return m
			}); merr == nil {
				out = masked
				if !rs.native {
					var mobj map[string]any
					if json.Unmarshal(out, &mobj) == nil {
						obj = mobj
					}
				}
			}
		}
	}
	st.ttft = time.Since(st.start)
	st.log.ResponseID = truncate(id, maxResponseID)
	if st.rag != nil { // file_search_call item and file_citation annotations (vs_rag.go)
		var mobj map[string]any
		if out, mobj = st.rag.annotateResponses(out); mobj != nil && !rs.native {
			obj = mobj
		}
	}
	setCostHeader(st.w, cost)
	st.guardHeaders()
	writeRaw(st.w, http.StatusOK, "", st.attachGuardInfo(out)) // the report is not part of the stored response
	rs.remember(id, obj, out)
	if st.wantText() {
		st.respText = convert.ResponsesOutputText(out)
	}
	st.finish(usage, cost, nil)
}

func (rs *respCall) serveStream(src core.Stream) {
	st := rs.st
	dep := st.lease.Dep
	up := wireFormat(dep)

	var (
		out    core.Stream
		meter  *convert.Meter          // bridge: observes the upstream chat/messages events
		rmeter *convert.ResponsesMeter // native: observes the Responses events themselves
		conv   *convert.ResponsesStream
	)
	// usageNow is the best usage known so far (the upstream's own numbers, else an estimate).
	var usageNow func() core.Usage
	if rs.native {
		rmeter = convert.NewResponsesMeter(true, maxCapturedText)
		out = src
		usageNow = func() core.Usage {
			if u, ok := rmeter.Usage(); ok {
				return u
			}
			outTok := convert.EstimateTokens(rmeter.Text())
			if extra := int64(rmeter.OutputChars()-len(rmeter.Text())) / 3; extra > 0 {
				outTok += extra
			}
			return core.Usage{PromptTokens: st.est, CompletionTokens: outTok, Estimated: true}
		}
	} else {
		meter = convert.NewMeter(up, true, maxCapturedText)
		var s core.Stream = &meteredStream{src: src, meter: meter}
		if up == core.FormatAnthropic {
			s = convert.AnthropicToOpenAIStream(s, st.model, true)
		}
		usageNow = func() core.Usage {
			if u, ok := meter.Usage(); ok {
				return u
			}
			outTok := convert.EstimateTokens(meter.Text())
			if extra := int64(meter.OutputChars()-len(meter.Text())) / 3; extra > 0 {
				outTok += extra
			}
			return core.Usage{PromptTokens: st.est, CompletionTokens: outTok, Estimated: true}
		}
		conv = convert.ChatToResponsesStream(s, rs.rc)
		conv.UsageFallback = usageNow
		out = conv
	}
	out = st.gateToolStream(out) // tool_permission on streamed tool calls; out itself without such a guardrail
	defer out.Close()

	// Read the first event before committing the status line, so an immediately failing stream
	// still yields a proper HTTP error instead of a broken 200.
	first, err := out.Recv()
	if err != nil && !errors.Is(err, io.EOF) {
		e := core.AsError(err)
		if st.log.Status == "blocked" { // refused by the tool-call gate: the upstream ran to its end and is billed
			usage := usageNow()
			st.guardHeaders()
			writeErr(st.w, st.r, e, st.format)
			st.log.HTTPStatus, st.log.ErrorCode, st.log.ErrorMessage = e.Status, e.Code, truncate(e.Message, 500)
			st.finish(usage, observe.Cost(dep.Pricing, usage, st.cfg.General.USDToCNY), nil)
			return
		}
		st.fail(e)
		return
	}

	var checker *guardrail.StreamChecker
	if st.guards.HasOutput() && !st.gr.held { // held: already checked in full (guardrail_hold.go)
		checker = st.guards.NewStreamChecker(st.r.Context()).Report(st.guards, st.gr.rec)
	}
	if st.outputGuarded() {
		st.gr.rec.ExpectOutput(st.guards)
		st.guardHeaders()
	}
	sw := newSSEWriter(st.w)
	sw.start()
	var streamErr *core.Error
	blocked := false
	written := int64(0)
	ev, rerr := first, err
	for rerr == nil {
		if st.ttft == 0 {
			st.ttft = time.Since(st.start)
		}
		if checker != nil {
			if delta := convert.ResponsesDeltaText(ev); delta != "" {
				if v := checker.Feed(delta); v.Blocked {
					st.noteVerdict(v)
					st.a.metrics.GuardrailEvent(v.Guardrail, "block")
					blocked = true
					break
				}
			}
		}
		if rmeter != nil {
			rmeter.Observe(ev) // only events the client receives: a withheld one must not advance the sequence
		}
		if werr := sw.write(ev); werr != nil {
			streamErr = &core.Error{Status: 499, Code: core.CodeInvalidRequest, Message: "客户端已断开连接", Cause: werr}
			break
		}
		written++
		ev, rerr = out.Recv()
	}
	if rerr != nil && !errors.Is(rerr, io.EOF) && streamErr == nil && !blocked {
		streamErr = core.AsError(rerr)
	}
	if checker != nil {
		if v := checker.Finish(); v.Blocked && streamErr == nil { // Finish also hands the report to the recorder
			blocked = true
		}
	}

	switch {
	case blocked:
		// End the response as incomplete (content_filter) without the withheld text.
		if conv != nil {
			conv.SetNextSequence(written)
			for _, tev := range conv.Abort(nil, "content_filter") {
				_ = sw.write(tev)
			}
		} else {
			r := rmeter.Response()
			if r == nil {
				r = map[string]any{"id": rmeter.ID(), "object": "response"}
			}
			r["status"], r["output"] = "incomplete", []any{}
			r["incomplete_details"] = map[string]any{"reason": "content_filter"}
			_ = sw.write(convert.ResponsesTerminalEvent("response.incomplete", r, rmeter.NextSequence()))
		}
		st.log.Status, st.log.HTTPStatus, st.log.ErrorCode = "blocked", 200, core.CodeContentPolicy
	case streamErr != nil && streamErr.Status != 499 && st.log.Status == "blocked":
		// Refused by the tool-call gate: a bare error event. The usual closing event would repeat the response
		// object, and with it the tool calls that were just refused.
		_ = sw.write(convert.ResponsesErrorEvent(streamErr, written))
	case streamErr != nil && streamErr.Status != 499:
		if conv != nil {
			for _, tev := range conv.Abort(streamErr, "") {
				_ = sw.write(tev)
			}
		} else {
			_ = sw.write(convert.ResponsesErrorEvent(streamErr, rmeter.NextSequence()))
		}
	}

	usage := usageNow()
	cost := observe.Cost(dep.Pricing, usage, st.cfg.General.USDToCNY)
	var text string
	if rs.native {
		text = rmeter.Text()
		if inband := rmeter.StreamError(); inband != nil && streamErr == nil {
			streamErr = inband
		}
	} else {
		text = meter.Text()
		if inband := meter.StreamError(); inband != nil && streamErr == nil {
			streamErr = inband
		}
	}
	if st.wantText() {
		st.respText = text
	}
	if streamErr != nil {
		if st.log.Status != "blocked" { // "blocked": the tool-call gate refused the stream
			st.log.Status = "failure"
		}
		if streamErr.Status == 499 {
			st.log.Status = "cancelled"
		}
		st.log.HTTPStatus, st.log.ErrorCode, st.log.ErrorMessage = streamErr.Status, streamErr.Code, truncate(streamErr.Message, 500)
	} else if !blocked {
		if rs.native {
			rs.remember(rmeter.ID(), nil, nil)
		} else if final := conv.Response(); final != nil {
			if raw, merr := json.Marshal(final); merr == nil {
				rs.remember(rs.rc.ID, final, raw)
			}
		}
	}
	if rs.native {
		st.log.ResponseID = truncate(rmeter.ID(), maxResponseID)
	} else {
		st.log.ResponseID = truncate(rs.rc.ID, maxResponseID)
	}
	st.finish(usage, cost, streamErr)
}

// ---------- sub-resources: GET / DELETE / cancel / input_items ----------

func responseNotFound(id string) *core.Error {
	e := core.ErrNotFound(fmt.Sprintf("Response with id '%s' not found.", truncate(id, 128)))
	e.Type = "invalid_request_error"
	return e
}

// handleResponseResource serves the stateful sub-resources. They are utility calls scoped to the calling key:
// not billed, but rate limited like any other call (key / team / gateway RPM) and written to the request log
// as a zero-token row, so they show up in audits and cannot be used to hammer an upstream unseen.
func (a *App) handleResponseResource(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		st := a.newState(w, r, core.EndpointResponses, core.FormatOpenAI)
		if !st.authenticate() {
			return
		}
		st.log.Tags = []string{"responses:" + action}
		rid, valid := resourceID(r.PathValue("id"))
		scope, scoped := respScope(st.id)
		var rec *respRecord
		if valid && scoped {
			rec = a.loadResponse(r.Context(), scope, rid)
		}
		if rec == nil {
			st.fail(responseNotFound(r.PathValue("id")))
			return
		}
		st.group, st.model = rec.Group, rec.Group
		st.log.ModelGroup = rec.Group
		if !st.rateLimit() {
			return
		}
		if r.URL.Query().Get("stream") == "true" {
			st.fail(core.ErrBadRequest("网关不支持以流式方式读取已存储的响应 (stream=true is not supported on this route)"))
			return
		}
		if rec.Native {
			a.forwardResponseResource(st, action, scope, rid, rec)
			return
		}
		switch action {
		case "get":
			writeRaw(w, http.StatusOK, "", rec.Response)
		case "delete":
			a.ext.responses.Delete(r.Context(), respKey(scope, rid))
			writeJSON(w, http.StatusOK, map[string]any{"id": rid, "object": "response", "deleted": true})
		case "cancel":
			st.fail(core.ErrBadRequest("Only responses created with background=true can be cancelled."))
			return
		case "input_items":
			writeJSON(w, http.StatusOK, pageItems(rec.Items[:min(rec.InputN, len(rec.Items))], r))
		}
		st.finish(core.Usage{}, 0, nil)
	}
}

// pageItems renders a Responses item list page (order desc by default, after cursor, limit 1..100, default 20).
func pageItems(items []any, r *http.Request) map[string]any {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 {
		limit = 20
	}
	limit = min(limit, 100)
	ordered := make([]any, len(items))
	copy(ordered, items)
	if q.Get("order") != "asc" {
		for i, j := 0, len(ordered)-1; i < j; i, j = i+1, j-1 {
			ordered[i], ordered[j] = ordered[j], ordered[i]
		}
	}
	idOf := func(v any) string {
		m, _ := v.(map[string]any)
		s, _ := m["id"].(string)
		return s
	}
	if after := q.Get("after"); after != "" {
		for i, it := range ordered {
			if idOf(it) == after {
				ordered = ordered[i+1:]
				break
			}
		}
	}
	hasMore := len(ordered) > limit
	if hasMore {
		ordered = ordered[:limit]
	}
	var first, last any
	if len(ordered) > 0 {
		first, last = idOf(ordered[0]), idOf(ordered[len(ordered)-1])
	}
	return map[string]any{"object": "list", "data": ordered, "first_id": first, "last_id": last, "has_more": hasMore}
}

// forwardResponseResource proxies a sub-resource call to the deployment that owns the upstream response.
func (a *App) forwardResponseResource(st *state, action, scope, rid string, rec *respRecord) {
	w, r := st.w, st.r
	dep := a.findDeployment(rec.DepID)
	if dep == nil || !dep.ResponsesAPI {
		st.fail(responseNotFound(rid))
		return
	}
	st.log.DeploymentID, st.log.Provider, st.log.UpstreamModel = dep.ID, dep.Provider, dep.UpstreamModel
	call := provider.Call{Endpoint: core.EndpointResponses, Method: r.Method, Path: "/" + rid}
	switch action {
	case "cancel":
		call.Path += "/cancel"
	case "input_items":
		call.Path += "/input_items"
		q := r.URL.Query()
		q.Del("stream")
		call.Query = q.Encode()
	case "get":
		q := r.URL.Query()
		q.Del("stream")
		call.Query = q.Encode()
	}
	resp, err := a.upstream.Do(r.Context(), dep, call)
	if err != nil {
		e := core.AsError(err)
		if action == "delete" && e.Status == http.StatusNotFound {
			a.ext.responses.Delete(r.Context(), respKey(scope, rid))
		}
		st.fail(e)
		return
	}
	if action == "delete" {
		a.ext.responses.Delete(r.Context(), respKey(scope, rid))
	}
	w.Header().Set("X-Stllm-Deployment-Id", dep.ID)
	writeRaw(w, http.StatusOK, resp.ContentType, resp.Body)
	st.finish(core.Usage{}, 0, nil)
}
