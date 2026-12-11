package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"stllm/internal/auth"
	"stllm/internal/convert"
	"stllm/internal/core"
	"stllm/internal/guardrail"
)

// Which guardrails apply to a request, and what the request may say about it.
//
// Sources, all additive:
//
//	configuration file / registry   every guardrail with default_on
//	key                             `guardrails` (stllm field) and metadata.guardrails (LiteLLM)
//	team                            metadata.guardrails (a list)
//	request                         `guardrails`, metadata.guardrails, litellm_metadata.guardrails
//
// Exemptions from the default_on guardrails are an administrator's decision, stored on the key or team:
// metadata.disable_global_guardrails (all of them) and, on a team, metadata.opted_out_global_guardrails (a
// list). A guardrail somebody attached by name still applies to an exempted caller.
//
// A request can only ever ADD guardrails. Asking to switch them off in the request
// (disable_global_guardrails, disable_global_guardrail, opted_out_global_guardrails — top level, metadata or
// litellm_metadata) is refused with 403; LiteLLM ignores such a field silently, here the caller is told. A
// team may forbid its callers to choose guardrails per request (metadata.guardrails: {"modify_guardrails":
// false}, LiteLLM's switch): their requests naming guardrails are refused with 403. A request naming a
// guardrail that does not exist is refused with 400 rather than served without it.
//
// include_guardrail_response: true (top level or in either metadata) asks for the guardrail report of the
// request; see guardState.

const (
	guardMetaList       = "guardrails"
	guardMetaDisable    = "disable_global_guardrails"
	guardMetaDisableOne = "disable_global_guardrail"
	guardMetaOptOut     = "opted_out_global_guardrails"
	guardMetaPolicies   = "policies" // policies bound to a key or team by name; see policy_request.go
	guardInfoFlag       = "include_guardrail_response"
	guardInfoField      = "guardrail_information"
	maxRequestGuards    = 32

	headerAppliedGuardrails = "X-Litellm-Applied-Guardrails"
	headerGuardrailInfo     = "X-Stllm-Guardrail-Information"
	maxGuardInfoHeader      = 4 << 10
)

// guardControlKeys are the metadata keys that decide which guardrails run. Only a global administrator may
// change them on a key or team (see guardControlsChanged).
var guardControlKeys = [...]string{guardMetaList, guardMetaDisable, guardMetaDisableOne, guardMetaOptOut, guardMetaPolicies, promptMetaList}

// guardState is the guardrail bookkeeping of one request. The zero value means "nothing to report".
type guardState struct {
	rec  *guardrail.Recorder // nil until a guardrail set with at least one guardrail was selected
	info bool                // the caller asked for the report (include_guardrail_response)
	// selected: selectGuards ran for this request.
	selected bool
	// passthrough: the body the upstream receives is not st.body, so a rewrite cannot be applied.
	noRewrite bool
	// held: the stream is held back and checked in full (guardrail_hold.go); no StreamChecker runs on it.
	held bool
}

func metaStrings(v any) []string {
	var out []string
	switch t := v.(type) {
	case []any:
		for _, e := range t {
			if s, ok := e.(string); ok && s != "" && len(out) < maxRequestGuards {
				out = append(out, s)
			}
		}
	case []string:
		for _, s := range t {
			if s != "" && len(out) < maxRequestGuards {
				out = append(out, s)
			}
		}
	case map[string]any: // LiteLLM's first request form: {"<guardrail>": true}
		for k, on := range t {
			if b, ok := on.(bool); ok && b && k != "modify_guardrails" && len(out) < maxRequestGuards {
				out = append(out, k)
			}
		}
		sort.Strings(out)
	case string: // a JSON list in a form field
		if s := strings.TrimSpace(t); strings.HasPrefix(s, "[") {
			var list []any
			if json.Unmarshal([]byte(s), &list) == nil {
				return metaStrings(list)
			}
		} else if s != "" {
			for _, n := range strings.Split(s, ",") {
				if n = strings.TrimSpace(n); n != "" && len(out) < maxRequestGuards {
					out = append(out, n)
				}
			}
		}
	}
	return out
}

func truthy(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		s := strings.ToLower(strings.TrimSpace(t))
		return s != "" && s != "false" && s != "0" && s != "null" && s != "[]" && s != "no"
	case nil:
		return false
	case []any:
		return len(t) > 0
	case json.Number:
		return t.String() != "0"
	case float64:
		return t != 0
	}
	return true
}

// metaObject returns v as an object: a map as it is, a JSON string decoded (multipart form fields).
func metaObject(v any) map[string]any {
	switch t := v.(type) {
	case map[string]any:
		return t
	case string:
		if s := strings.TrimSpace(t); strings.HasPrefix(s, "{") {
			var m map[string]any
			if json.Unmarshal([]byte(s), &m) == nil {
				return m
			}
		}
	}
	return nil
}

// identitySelection is the part of the selection that comes from the key and its team.
func identitySelection(id *auth.Identity) guardrail.Selection {
	sel := guardrail.Selection{Extra: id.Guardrails}
	if id.Metadata == nil && id.TeamMetadata == nil {
		return sel
	}
	add := func(names []string) {
		if len(names) > 0 {
			sel.Extra = append(append([]string(nil), sel.Extra...), names...)
		}
	}
	if v, ok := id.Metadata[guardMetaList]; ok {
		add(metaStrings(v))
	}
	if b, ok := id.Metadata[guardMetaDisable].(bool); ok && b {
		sel.DisableDefault = true
	}
	if v, ok := id.TeamMetadata[guardMetaList]; ok {
		if _, isSwitches := v.(map[string]any); !isSwitches { // a map on a team is LiteLLM's {"modify_guardrails": ...}
			add(metaStrings(v))
		}
	}
	if b, ok := id.TeamMetadata[guardMetaDisable].(bool); ok && b {
		sel.DisableDefault = true
	}
	if v, ok := id.TeamMetadata[guardMetaOptOut]; ok {
		sel.OptOut = metaStrings(v)
	}
	return sel
}

// teamForbidsRequestGuardrails reports LiteLLM's team switch metadata.guardrails.modify_guardrails == false.
func teamForbidsRequestGuardrails(id *auth.Identity) bool {
	sw, _ := id.TeamMetadata[guardMetaList].(map[string]any)
	b, isBool := sw["modify_guardrails"].(bool)
	return isBool && !b
}

// requestGuardrails reads what the request says about guardrails. It returns the names it asks for,
// whether it asks for the report, and an error for a request that tries to switch guardrails off.
func requestGuardrails(body map[string]any) (names []string, info bool, err *core.Error) {
	if body == nil {
		return nil, false, nil
	}
	layer := func(m map[string]any) {
		if m == nil {
			return
		}
		if v, ok := m[guardMetaList]; ok && v != nil {
			names = append(names, metaStrings(v)...)
		}
		if b, ok := m[guardInfoFlag].(bool); ok && b {
			info = true
		} else if s, ok := m[guardInfoFlag].(string); ok && strings.EqualFold(strings.TrimSpace(s), "true") {
			info = true
		}
		for _, k := range [...]string{guardMetaDisable, guardMetaDisableOne, guardMetaOptOut} {
			if v, ok := m[k]; ok && truthy(v) && err == nil {
				err = core.ErrForbidden(core.CodePermissionDenied,
					"请求不能关闭默认开启的护栏; 该豁免只能由管理员在团队或密钥上设置 (a request cannot disable default-on guardrails: "+k+")")
				err.Param = k
			}
		}
	}
	layer(body)
	if v, ok := body["metadata"]; ok {
		layer(metaObject(v))
	}
	if v, ok := body["litellm_metadata"]; ok {
		layer(metaObject(v))
	}
	return names, info, err
}

// stripGuardMetadata removes the gateway's guardrail fields from the metadata object that is forwarded
// upstream (OpenAI accepts only string values there).
func stripGuardMetadata(body map[string]any) {
	md, ok := body["metadata"].(map[string]any)
	if !ok {
		return
	}
	drop := false
	for _, k := range [...]string{guardMetaList, guardInfoFlag, guardMetaDisable, guardMetaDisableOne, guardMetaOptOut} {
		if _, has := md[k]; has {
			drop = true
		}
	}
	if !drop {
		return
	}
	nm := shallowCopy(md)
	for _, k := range [...]string{guardMetaList, guardInfoFlag, guardMetaDisable, guardMetaDisableOne, guardMetaOptOut} {
		delete(nm, k)
	}
	if len(nm) == 0 {
		delete(body, "metadata")
	} else {
		body["metadata"] = nm
	}
}

// selectGuards decides the guardrail set of the request (st.guards). Returns false after writing the error.
func (st *state) selectGuards() bool {
	st.gr.selected = true
	eng := st.a.guard.Load()
	sel := identitySelection(st.id)
	names, info, rerr := requestGuardrails(st.body)
	if rerr != nil {
		st.fail(rerr)
		return false
	}
	st.gr.info = info
	if len(names) > 0 {
		if teamForbidsRequestGuardrails(st.id) {
			st.fail(core.ErrForbidden(core.CodePermissionDenied,
				"所在团队不允许在请求中选择护栏 (Your team does not have permission to modify guardrails.)"))
			return false
		}
		for _, n := range names {
			if !eng.Has(n) {
				e := core.NewError(http.StatusBadRequest, core.CodeInvalidRequest,
					"请求指定的护栏不存在: "+truncate(n, 128)+" (Guardrail not found)")
				e.Param = guardMetaList
				st.fail(e)
				return false
			}
		}
		sel.Extra = append(append([]string(nil), sel.Extra...), names...)
	}
	if st.body != nil {
		stripGuardMetadata(st.body)
	}
	// Guardrail policies (policy_request.go): nil unless a policy or attachment exists.
	if pe := st.a.pol.eng.Load(); pe != nil || st.body[policyBodyField] != nil {
		if !st.applyPolicies(pe, eng, &sel) {
			return false
		}
	}
	st.guards = eng.SelectWith(sel)
	if !st.guards.Empty() {
		st.gr.rec = &guardrail.Recorder{}
		if st.guards.NeedsRequestInfo() { // custom_code rules read facts of the request; see guardrail_customcode.go
			st.r = st.r.WithContext(guardrail.WithRequestInfo(st.r.Context(), st.requestInfo()))
		}
	}
	return true
}

// formGatewayFields are the multipart form fields the gateway consumes itself (never forwarded).
var formGatewayFields = append([]string{"metadata"}, gatewayFields...)

// guardFormText runs the guardrail pipeline for a multipart request (audio transcription, image edit): the
// form's text fields are what the request "says" (so guardrails / metadata / include_guardrail_response work
// as form fields: a JSON list or object, or a comma separated list), the named fields are checked — and
// rewritten in the form when a guardrail masks them — and the gateway's own fields are removed from the form
// that is forwarded. Uploaded files are not inspected. Returns false after writing the error.
func (st *state) guardFormText(fields ...string) bool {
	form := st.r.MultipartForm
	if form == nil {
		return st.selectGuards()
	}
	for k, vs := range form.Value {
		if len(vs) > 0 && k != "model" && k != "stream" {
			st.body[k] = vs[0]
		}
	}
	ok := st.applyInputGuardrails(func(fn func(string) string) {
		for _, f := range fields {
			for i, v := range form.Value[f] {
				form.Value[f][i] = fn(v)
			}
		}
	})
	if !ok {
		return false
	}
	for _, f := range fields {
		if vs := form.Value[f]; len(vs) > 0 {
			st.body[f] = vs[0]
		}
	}
	for _, f := range formGatewayFields {
		delete(form.Value, f)
	}
	return true
}

// guardBlockMessage is the client message of a block: the Chinese explanation plus the English marker
// LiteLLM clients look for ("Content blocked"), naming the guardrail and the category — never the matched
// text.
func guardBlockMessage(v guardrail.Verdict, fallback string) string {
	msg := v.Message
	if msg == "" {
		msg = fallback
	}
	if strings.Contains(strings.ToLower(msg), "content blocked") {
		return msg
	}
	en := " (Content blocked by guardrail"
	if v.Guardrail != "" {
		en += " '" + truncate(v.Guardrail, 128) + "'"
	}
	if v.Category != "" {
		en += ": " + truncate(v.Category, 64)
	}
	return msg + en + ")"
}

// checkDeclaredTools applies the input-stage tool_permission guardrails to the tools the request declares
// or forces. Returns false after writing the error.
func (st *state) checkDeclaredTools() bool {
	t0 := time.Now()
	decl := guardrail.ExtractDeclaredTools(st.body)
	if len(decl.Refs) == 0 {
		return true
	}
	var v guardrail.ToolVerdict
	if st.gr.noRewrite {
		// The model's calls cannot be inspected on this route, so a guardrail of either stage must hold on
		// what the request declares; one that decides on call arguments cannot be honoured at all.
		if name, yes := st.guards.ToolArgRulesUnverifiable(); yes {
			st.gr.rec.Tools(st.guards, guardrail.ModePreCall, t0, &guardrail.ToolVerdict{Applied: []string{name}})
			e := core.NewError(http.StatusBadRequest, core.CodeContentPolicy,
				"Violated guardrail policy: tool calls on this route cannot be verified against the argument rules of guardrail "+
					truncate(name, 128)+" — 该路由无法按参数规则校验工具调用, 请改用网关自有接口 (/v1/chat/completions, /v1/messages, /v1/responses)")
			st.a.metrics.GuardrailEvent(name, "block")
			st.log.Status = "blocked"
			st.fail(e)
			return false
		}
		v = st.guards.CheckToolsAnyStage(decl.Refs)
	} else {
		v = st.guards.CheckDeclaredTools(decl.Refs)
	}
	st.gr.rec.Tools(st.guards, guardrail.ModePreCall, t0, &v)
	if v.Allowed() {
		return true
	}
	if v.Block || st.gr.noRewrite {
		st.toolBlocked(&v)
		return false
	}
	body, removed := decl.Strip(st.body, &v)
	st.body = body
	for _, d := range v.Denied {
		st.a.metrics.GuardrailEvent(d.Guardrail, "rewrite")
	}
	st.w.Header().Set("X-Stllm-Tools-Removed", headerList(removed))
	return true
}

// headerList renders names as a header value: only printable ASCII, comma separated, bounded.
func headerList(names []string) string {
	var b strings.Builder
	for _, n := range names {
		clean := strings.Map(func(r rune) rune {
			if r < 0x21 || r > 0x7e || r == ',' {
				return '_'
			}
			return r
		}, truncate(n, 64))
		if b.Len()+len(clean)+1 > 512 {
			break
		}
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		b.WriteString(clean)
	}
	return b.String()
}

func toolDeniedError(v *guardrail.ToolVerdict) *core.Error {
	return core.NewError(http.StatusBadRequest, core.CodeContentPolicy, truncate(v.Error(), 1500))
}

// toolBlocked answers a request whose declared tools were refused.
func (st *state) toolBlocked(v *guardrail.ToolVerdict) {
	st.noteToolBlock(v)
	st.log.Status = "blocked"
	st.fail(toolDeniedError(v))
}

func (st *state) noteToolBlock(v *guardrail.ToolVerdict) {
	if len(v.Denied) == 0 {
		return
	}
	d := v.Denied[0]
	st.a.metrics.GuardrailEvent(d.Guardrail, "block")
	st.a.alerter.Notify(core.Alert{
		Type: "guardrail", Level: "warn", Title: "工具权限护栏拦截了一次请求",
		Body:      fmt.Sprintf("护栏: %s\n工具: %s\n规则: %s\n密钥: %s\n模型: %s", d.Guardrail, d.Tool, d.RuleID, st.log.KeyAlias, st.group),
		DedupeKey: "guardrail:" + d.Guardrail + ":" + st.log.KeyHash,
	})
}

// replyBlocked answers a request that a guardrail intercepted with a normal completion whose text is the
// verdict (block_code_execution on a request, as LiteLLM does): status 200, finish reason content_filter,
// zero usage, the model never called.
func (st *state) replyBlocked(v guardrail.Verdict) {
	if !replyCapable(st.endpoint) { // no completion to put the message in: an ordinary block
		st.blocked(v)
		return
	}
	st.a.metrics.GuardrailEvent(v.Guardrail, "block")
	st.a.alerter.Notify(core.Alert{
		Type: "guardrail", Level: "warn", Title: "内容护栏拦截了一次请求",
		Body:      fmt.Sprintf("护栏: %s\n类别: %s\n密钥: %s\n模型: %s", v.Guardrail, v.Category, st.log.KeyAlias, st.group),
		DedupeKey: "guardrail:" + v.Guardrail + ":" + st.log.KeyHash,
	})
	text := v.Message
	// Nothing reached a provider: the usage is zero and nothing is billed (as LiteLLM reports such a block).
	var prompt int64
	usage := core.Usage{}
	st.log.Status, st.log.HTTPStatus, st.log.ErrorCode = "blocked", http.StatusOK, core.CodeContentPolicy
	st.log.ErrorMessage = truncate(text, 500)
	st.guardHeaders()
	setCostHeader(st.w, 0)
	st.w.Header().Set("X-Stllm-Guardrail-Blocked", headerList([]string{v.Guardrail}))
	now := time.Now().Unix()
	var body map[string]any
	switch {
	case st.endpoint == core.EndpointResponses:
		id := newID("resp_")
		st.log.ResponseID = id
		body = map[string]any{
			"id": id, "object": "response", "created_at": now, "status": "completed", "model": st.model,
			"output": []any{map[string]any{"type": "message", "id": newID("msg_"), "role": "assistant", "status": "completed",
				"content": []any{map[string]any{"type": "output_text", "text": text, "annotations": []any{}}}}},
			"usage": map[string]any{"input_tokens": prompt, "output_tokens": 0, "total_tokens": prompt},
		}
	case st.format == core.FormatAnthropic:
		id := newID("msg_")
		st.log.ResponseID = id
		body = map[string]any{
			"id": id, "type": "message", "role": "assistant", "model": st.model,
			"content":     []any{map[string]any{"type": "text", "text": text}},
			"stop_reason": "end_turn", "stop_sequence": nil,
			"usage": map[string]any{"input_tokens": prompt, "output_tokens": 0},
		}
	default:
		id := newID("chatcmpl-")
		st.log.ResponseID = id
		body = map[string]any{
			"id": id, "object": "chat.completion", "created": now, "model": st.model,
			"choices": []any{map[string]any{"index": 0, "finish_reason": "content_filter",
				"message": map[string]any{"role": "assistant", "content": text}}},
			"usage": map[string]any{"prompt_tokens": prompt, "completion_tokens": 0, "total_tokens": prompt},
		}
	}
	if st.gr.info {
		body[guardInfoField] = st.gr.rec.Information()
	}
	raw, _ := json.Marshal(body)
	if st.stream && st.endpoint != core.EndpointResponses {
		if s, err := convert.SynthesizeStream(st.format, raw, clientWantsUsage(st.body)); err == nil {
			sw := newSSEWriter(st.w)
			sw.start()
			for {
				ev, rerr := s.Recv()
				if rerr != nil || sw.write(ev) != nil {
					break
				}
			}
			_ = s.Close()
			if st.format == core.FormatOpenAI {
				sw.done()
			}
			st.finish(usage, 0, nil)
			return
		}
	}
	if st.stream && st.endpoint == core.EndpointResponses {
		writeResponsesEvents(st.w, body)
		st.finish(usage, 0, nil)
		return
	}
	writeRaw(st.w, http.StatusOK, "", raw)
	st.finish(usage, 0, nil)
}

// outputGuarded reports whether anything inspects the model's output for this caller: such a caller is
// never served another caller's cached response unchecked.
func (st *state) outputGuarded() bool {
	return st.guards.HasOutput() || st.guards.HasToolOutput()
}

// checkResponseTools applies the output-stage tool_permission guardrails to a non-streamed response body in
// the client's format. It returns the body to deliver; ok is false when the response was refused (the
// caller must then write nothing more and finish the request as blocked).
func (st *state) checkResponseTools(out []byte) (body []byte, verdict *guardrail.ToolVerdict, ok bool) {
	if !st.guards.HasToolOutput() {
		return out, nil, true
	}
	t0 := time.Now()
	body, v := st.guards.CheckResponseBody(out)
	st.gr.rec.Tools(st.guards, guardrail.ModePostCall, t0, &v)
	if v.Allowed() {
		return body, nil, true
	}
	if v.Block {
		st.noteToolBlock(&v)
		return nil, &v, false
	}
	for _, d := range v.Denied {
		st.a.metrics.GuardrailEvent(d.Guardrail, "rewrite")
	}
	return body, &v, true
}

// refuseResponse writes the 400 of a refused response (the upstream was called and is billed) and marks
// the log row; the caller finishes the request.
func (st *state) refuseResponse(v *guardrail.ToolVerdict) *core.Error {
	e := toolDeniedError(v)
	st.guardHeaders()
	writeErr(st.w, st.r, e, st.format)
	st.log.Status, st.log.HTTPStatus, st.log.ErrorCode, st.log.ErrorMessage = "blocked", e.Status, e.Code, truncate(e.Message, 500)
	return e
}

// toolGatedStream adapts guardrail.ToolGate to the pipeline: a refusal becomes a 400 gateway error (an
// HTTP error when nothing was sent yet, an error event otherwise).
type toolGatedStream struct {
	gate *guardrail.ToolGate
	st   *state
}

func (g *toolGatedStream) Recv() (core.StreamEvent, error) {
	ev, err := g.gate.Recv()
	if err != nil {
		var denied *guardrail.ToolDeniedError
		if errors.As(err, &denied) {
			g.st.noteToolBlock(&denied.Verdict)
			g.st.log.Status = "blocked"
			return ev, toolDeniedError(&denied.Verdict)
		}
	}
	return ev, err
}

func (g *toolGatedStream) Close() error { return g.gate.Close() }

// gateToolStream wraps a client-format stream with the tool-call gate when an output-stage tool_permission
// guardrail applies; otherwise it returns s itself.
func (st *state) gateToolStream(s core.Stream) core.Stream {
	gate := guardrail.Gate(s, st.guards)
	if gate == nil {
		return st.holdStream(s) // s itself unless an output guardrail needs the complete output
	}
	gate.OnVerdict = func(v *guardrail.ToolVerdict, started time.Time) {
		st.gr.rec.Tools(st.guards, guardrail.ModePostCall, started, v)
		if !v.Allowed() && !v.Block {
			for _, d := range v.Denied {
				st.a.metrics.GuardrailEvent(d.Guardrail, "rewrite")
			}
		}
	}
	return st.holdStream(&toolGatedStream{gate: gate, st: st})
}

// guardHeaders sets the response headers that report the guardrails of the request: the names of those that
// ran (LiteLLM's x-litellm-applied-guardrails; for a stream also the output guardrails that will scan it)
// and, when the caller asked for the report, the report of what ran so far.
func (st *state) guardHeaders() {
	if st.gr.rec == nil {
		return
	}
	applied := st.gr.rec.Applied()
	if len(applied) == 0 {
		return
	}
	h := st.w.Header()
	h.Set(headerAppliedGuardrails, headerList(applied))
	if st.gr.info {
		if b, err := json.Marshal(st.gr.rec.Information()); err == nil && len(b) <= maxGuardInfoHeader && isHeaderSafe(b) {
			h.Set(headerGuardrailInfo, string(b))
		}
	}
}

func isHeaderSafe(b []byte) bool {
	for _, c := range b {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	return true
}

// attachGuardInfo adds guardrail_information to a JSON response body when the caller asked for it
// (include_guardrail_response). The report lists the guardrails that ran with mode, status, duration and
// counts by category — never matched text. Only the caller's own request is described, so every
// authenticated caller may ask (LiteLLM's rule: the flag alone).
func (st *state) attachGuardInfo(out []byte) []byte {
	if !st.gr.info || st.gr.rec == nil {
		return out
	}
	info := st.gr.rec.Information()
	trimmed := bytes.TrimRight(out, " \t\r\n")
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return out
	}
	b, err := json.Marshal(info)
	if err != nil {
		return out
	}
	var probe map[string]json.RawMessage
	if json.Unmarshal(trimmed, &probe) != nil {
		return out
	}
	if _, clash := probe[guardInfoField]; clash { // never two keys of the same name in one object
		delete(probe, guardInfoField)
		if trimmed, err = json.Marshal(probe); err != nil {
			return out
		}
	}
	res := make([]byte, 0, len(trimmed)+len(b)+32)
	res = append(res, trimmed[:len(trimmed)-1]...)
	if len(probe) > 0 {
		res = append(res, ',')
	}
	res = append(res, `"`+guardInfoField+`":`...)
	res = append(res, b...)
	return append(res, '}')
}

// guardInfoChunk is the trailing chat-completion chunk that carries the report of a stream (only when the
// caller asked for it): no choices, like the usage chunk.
func (st *state) guardInfoChunk() (core.StreamEvent, bool) {
	if !st.gr.info || st.gr.rec == nil || st.format != core.FormatOpenAI || st.endpoint != core.EndpointChat {
		return core.StreamEvent{}, false
	}
	b, err := json.Marshal(map[string]any{
		"id": st.log.ResponseID, "object": "chat.completion.chunk", "created": time.Now().Unix(), "model": st.model,
		"choices": []any{}, guardInfoField: st.gr.rec.Information(),
	})
	if err != nil {
		return core.StreamEvent{}, false
	}
	return core.StreamEvent{Data: b}, true
}

// guardLogInfo renders the report for the spend log row ("" when no guardrail ran).
func (st *state) guardLogInfo() json.RawMessage {
	if st.gr.rec == nil || len(st.gr.rec.Runs()) == 0 {
		return nil
	}
	b := st.gr.rec.AppendJSON(make([]byte, 0, 256))
	if len(b) > 16<<10 {
		return nil
	}
	return b
}

// guardInfoNames lists the guardrail names of a stored report, each once.
func guardInfoNames(raw json.RawMessage) []string {
	var entries []struct {
		Name string `json:"guardrail_name"`
	}
	out := []string{}
	if json.Unmarshal(raw, &entries) != nil {
		return out
	}
next:
	for _, e := range entries {
		for _, n := range out {
			if n == e.Name {
				continue next
			}
		}
		out = append(out, e.Name)
	}
	return out
}

// ---------- who may change the guardrail controls of a key or team ----------

// guardControlsChanged lists the guardrail control keys whose value differs between two metadata objects.
func guardControlsChanged(old, next map[string]any) []string {
	var changed []string
	for _, k := range guardControlKeys {
		ov, oh := old[k]
		nv, nh := next[k]
		if !oh && !nh {
			continue
		}
		ob, _ := json.Marshal(ov)
		nb, _ := json.Marshal(nv)
		if oh != nh || !bytes.Equal(ob, nb) {
			changed = append(changed, k)
		}
	}
	return changed
}

// authorizeGuardControls is called after a key / team patch was applied to the record: only a global
// administrator may change which guardrails apply (metadata.guardrails, metadata.disable_global_guardrails,
// metadata.opted_out_global_guardrails). LiteLLM restricts the two exemptions to proxy admins; here the
// attached list is restricted as well, because removing an entry from it switches a guardrail off just the
// same. Re-sending the stored values is not a change. It returns the changed keys for the audit log.
func authorizeGuardControls(id *auth.Identity, entity string, old, next map[string]any) ([]string, error) {
	changed := guardControlsChanged(old, next)
	if len(changed) == 0 {
		return nil, nil
	}
	for _, k := range [...]string{guardMetaDisable, guardMetaDisableOne} {
		if v, has := next[k]; has {
			if _, isBool := v.(bool); !isBool {
				return nil, paramErr("metadata."+k, "metadata."+k+" 必须是布尔值")
			}
		}
	}
	if v, has := next[guardMetaOptOut]; has {
		if _, isList := v.([]any); !isList {
			return nil, paramErr("metadata."+guardMetaOptOut, "metadata."+guardMetaOptOut+" 必须是字符串数组")
		}
	}
	if id == nil || !isGlobal(id, true) {
		e := core.ErrForbidden(core.CodePermissionDenied, fmt.Sprintf(
			"只有全局管理员可以修改%s的护栏设置 metadata.%s (Only proxy admins can set `%s` on a %s.)",
			map[string]string{"key": "密钥", "team": "团队"}[entity], changed[0], changed[0], entity))
		e.Param = "metadata." + changed[0]
		return nil, e
	}
	return changed, nil
}

// guardControlAudit is the audit detail of a change to the guardrail controls: the new value of each
// changed key (names and flags only — there is nothing secret in them).
func guardControlAudit(changed []string, next map[string]any) map[string]any {
	out := map[string]any{}
	for _, k := range changed {
		if v, has := next[k]; has {
			out[k] = v
		} else {
			out[k] = nil
		}
	}
	return out
}

// applyGuardControls finishes a key / team create or update with respect to the guardrail controls, after
// the patch was applied to the record: LiteLLM's top-level disable_global_guardrails field is folded into
// the metadata, and a change to any control is authorized (authorizeGuardControls). old is the record's
// metadata before the patch (nil for a new record). It returns the changed control keys.
//
// LiteLLM lets only proxy admins set disable_global_guardrails on a key or team; a team admin cannot exempt
// its own team. The same holds here, and extends to metadata.guardrails and opted_out_global_guardrails.
func applyGuardControls(id *auth.Identity, entity string, p patch, old map[string]any, meta *map[string]any) ([]string, error) {
	if err := foldPromptList(p, old, meta); err != nil { // LiteLLM's top-level `prompts` of a key / team; see prompt_request.go
		return nil, err
	}
	if p.has(guardMetaDisable) && !p.isNull(guardMetaDisable) {
		var on bool
		if err := pget(p, guardMetaDisable, &on); err != nil {
			return nil, err
		}
		next := shallowCopy(*meta)
		if on {
			next[guardMetaDisable] = true
		} else {
			delete(next, guardMetaDisable)
		}
		*meta = next
	}
	if id == nil || !isGlobal(id, true) {
		// A caller who may not change the controls does not remove them by leaving them out of a metadata
		// object it replaces: what is stored is kept. Sending a different value is refused below.
		var carried map[string]any
		for _, k := range guardControlKeys {
			if ov, had := old[k]; had {
				if _, sent := (*meta)[k]; !sent {
					if carried == nil {
						carried = shallowCopy(*meta)
					}
					carried[k] = ov
				}
			}
		}
		if carried != nil {
			*meta = carried
		}
	}
	return authorizeGuardControls(id, entity, old, *meta)
}

// auditGuardControls writes the audit record of a change to the guardrail controls of a key or team: who
// switched which guardrails on or off for whom is a security event of its own, not a detail of an update.
func (a *App) auditGuardControls(r *http.Request, id *auth.Identity, entity, target string, changed []string, meta map[string]any) {
	if len(changed) == 0 {
		return
	}
	a.audit(r, id, entity+".guardrail_controls", entity, target, guardControlAudit(changed, meta))
}
