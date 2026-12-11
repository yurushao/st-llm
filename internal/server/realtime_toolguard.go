package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"stllm/internal/core"
	"stllm/internal/guardrail"
	"stllm/internal/ws"
)

// tool_permission guardrails on realtime traffic.
//
// # What is enforced where
//
// WebSocket sessions (GET /v1/realtime) pass through the gateway event by event, so the rules are enforced on
// them (rtToolGuard, hooked into rtSession.pump):
//
//   - client -> provider, BEFORE the event is forwarded: the tools an event declares or forces (session.update
//     session.tools / tool_choice, response.create response.tools / tool_choice, and the same keys of any other
//     event that is not on the short list of known tool-free types) are judged by the input-stage rules, exactly
//     as the HTTP pipeline judges a request body (guardrail.ExtractDeclaredTools: function tools by name, MCP
//     tools by server label, hosted tools by type). on_disallowed_action block: the event is dropped and the
//     client receives an "error" event (code content_policy_violation, "Violated guardrail policy: ..."); the
//     session stays open. rewrite: the refused tools are removed, the rest of the event is forwarded and the
//     client receives an "error" event with code guardrail_tool_removed. A tool-call item a client puts into the
//     conversation itself (conversation.item.create / response.create input with a function_call, mcp_call, ...
//     item) is judged as a tool call by the rules of both stages and dropped when refused.
//
//   - provider -> client, BEFORE the client can act on it: every tool-call item (function_call,
//     custom_tool_call, mcp_call, mcp_approval_request, hosted "<kind>_call") is judged by the output-stage
//     rules. When no output-stage guardrail of the caller decides on arguments, the call is judged as soon as
//     its name is known (response.output_item.added) and its events are never delayed. When one does
//     (allowed_param_patterns), or when the name is not known yet, the events of that item — and only those —
//     are held back until the arguments are complete (response.function_call_arguments.done, or an item event
//     carrying the finished item), then judged: released in their original order, or discarded. What is judged
//     is what is delivered: every later event that carries the item again (…arguments.done, output_item.done,
//     conversation.item.done, response.done) is judged again.
//
//     A refused call is withheld (its events, and later events that reference its item or call id), the client
//     receives an "error" event naming the tool and the rule, and the item is deleted from the provider's
//     conversation (conversation.item.delete, once the response it belongs to is done) so it cannot be answered;
//     a function_call_output / mcp_approval_response a client sends for a refused call is dropped as well.
//     response.done is forwarded without the refused items and with its usage untouched: the provider charged
//     for the response, so it is billed. The two actions differ in one thing: block also cancels the response
//     at the provider (response.cancel) and counts as a block (metric, alert, error code
//     content_policy_violation); rewrite lets the rest of the response (audio, text, other calls) finish and
//     counts as a rewrite (error code guardrail_tool_removed, no alert).
//
//   - Fail closed: a client frame that is binary, is not one JSON object, has no single top-level "type" (none,
//     duplicated, spelled in another case, not a plain event name), repeats a key anywhere in an inspected
//     event, or carries tools in a shape that cannot be judged, is dropped with an "error" event. A provider
//     frame of that kind is not delivered either (it is still metered). Held events are bounded (see the
//     constants below); beyond the bound the call is refused.
//
// Tools executed by the provider (MCP servers and other hosted tools) have already run when their call item
// arrives: for those the input-stage check of the declaration is the control, the output stage only withholds
// the result — as on the HTTP Responses route.
//
// WebRTC calls (POST /v1/realtime/calls): the events of a call travel on a data channel between the client and
// the provider. The gateway's metering observer sees a copy, too late to withhold anything, so a caller
// governed by a tool_permission guardrail is refused a call (refuseRealtimeUnderToolGuard).
//
// Session tokens (POST /v1/realtime/client_secrets, /sessions): the token handed out is the gateway's own
// (the provider's secret is sealed inside it) and is only good at this gateway's WebSocket route — enforced as
// above — and at /v1/realtime/calls — refused as above. Minting is therefore allowed; the session
// configuration posted with it is judged like a session.update (checkRealtimeSessionTools).

const (
	rtCodeToolRemoved = "guardrail_tool_removed"

	// Bounds on what one session holds back while tool calls wait for their arguments.
	rtToolHoldBytes     = 2 << 20 // bytes of held events, all pending calls of the session together
	rtToolHoldEvents    = 2048    // held events, all pending calls together
	rtToolHoldCallBytes = 1<<20 + 64<<10
	rtToolMaxCalls      = 128  // tool calls tracked at a time
	rtToolMaxDenied     = 1024 // refused item / call ids remembered (oldest forgotten first)
	rtToolMaxDepth      = 64
)

// refuseRealtimeUnderToolGuard fails closed for callers governed by a tool_permission guardrail on the realtime
// transport the gateway cannot inspect: WebRTC calls. Returns true after writing the error.
func (st *state) refuseRealtimeUnderToolGuard() bool {
	if !st.gr.selected && !st.selectGuards() {
		return true
	}
	if st.guards.HasToolAny() {
		st.fail(core.ErrForbidden(core.CodePermissionDenied,
			"当前密钥受工具权限护栏约束, 而 WebRTC 通话中的工具声明与调用不经过网关、无法被该护栏检查, 因此拒绝建立通话; 请改用 WebSocket (GET /v1/realtime) "+
				"(realtime sessions are not available to callers governed by a tool_permission guardrail over WebRTC: "+
				"the gateway cannot inspect a call's events; use the WebSocket transport, where the guardrail is enforced)"))
		return true
	}
	return false
}

// selectRealtimeGuards selects the guardrail set of a WebSocket session (the same selection as any request).
// Returns false after writing the error.
func (st *state) selectRealtimeGuards() bool {
	return st.gr.selected || st.selectGuards()
}

// checkRealtimeSessionTools judges the tools of a session configuration posted over HTTP (client_secrets,
// sessions) like the tools of any request body: refused (false, error written) or rewritten in *session.
func (st *state) checkRealtimeSessionTools(session *map[string]any) bool {
	if !st.gr.selected && !st.selectGuards() {
		return false
	}
	if !st.guards.HasToolAny() || *session == nil {
		return true
	}
	t0 := time.Now()
	out, v, removed := rtCheckDeclared(st.guards, *session)
	st.gr.rec.Tools(st.guards, guardrail.ModePreCall, t0, &v)
	if v.Allowed() {
		return true
	}
	if v.Block {
		st.toolBlocked(&v)
		return false
	}
	*session = out
	for _, d := range v.Denied {
		st.a.metrics.GuardrailEvent(d.Guardrail, "rewrite")
	}
	st.w.Header().Set("X-Stllm-Tools-Removed", headerList(removed))
	return true
}

// rtCheckDeclared judges what obj declares or forces as tools. With a blocking verdict obj is returned as it
// is; with a rewriting one, a copy without the refused tools and their display names.
func rtCheckDeclared(set *guardrail.Set, obj map[string]any) (map[string]any, guardrail.ToolVerdict, []string) {
	decl := guardrail.ExtractDeclaredTools(obj)
	if len(decl.Refs) == 0 {
		return obj, guardrail.ToolVerdict{}, nil
	}
	v := set.CheckDeclaredTools(decl.Refs)
	if v.Allowed() {
		// Tools in a shape nobody can judge are refused under a guardrail of either stage: what the provider
		// makes of them is unknown, and so is what it would then call.
		for i := range decl.Refs {
			if decl.Refs[i].Unknown {
				v = set.CheckToolsAnyStage([]guardrail.ToolRef{decl.Refs[i]})
				v.Block = true
				return obj, v, nil
			}
		}
		return obj, v, nil
	}
	if v.Block {
		return obj, v, nil
	}
	out, removed := decl.Strip(obj, &v)
	return out, v, removed
}

// ---------- JSON helpers ----------

func rtSkipWS(data []byte, i int) int {
	for i < len(data) && (data[i] == ' ' || data[i] == '\n' || data[i] == '\t' || data[i] == '\r') {
		i++
	}
	return i
}

// rtStringEnd returns the index of the quote that closes the JSON string whose content starts at i, and
// whether the content has escapes. data is valid JSON.
func rtStringEnd(data []byte, i int) (end int, escaped bool) {
	for {
		q := bytes.IndexByte(data[i:], '"')
		if q < 0 {
			return len(data), escaped
		}
		b := bytes.IndexByte(data[i:i+q], '\\')
		if b < 0 {
			return i + q, escaped
		}
		escaped = true
		i += b + 2
		if i > len(data) {
			return len(data), true
		}
	}
}

// rtSkipValue returns the index after the JSON value that starts at i. data is valid JSON.
func rtSkipValue(data []byte, i int) int {
	if i >= len(data) {
		return i
	}
	switch data[i] {
	case '"':
		end, _ := rtStringEnd(data, i+1)
		return end + 1
	case '{', '[':
		depth := 0
		for i < len(data) {
			switch data[i] {
			case '"':
				i, _ = rtStringEnd(data, i+1)
			case '{', '[':
				depth++
			case '}', ']':
				if depth--; depth == 0 {
					return i + 1
				}
			}
			i++
		}
		return i
	}
	for i < len(data) {
		switch data[i] {
		case ',', '}', ']', ' ', '\n', '\t', '\r':
			return i
		}
		i++
	}
	return i
}

func rtUnquote(quoted []byte) (string, bool) {
	var s string
	if json.Unmarshal(quoted, &s) != nil {
		return "", false
	}
	return s, true
}

// rtSniffType reads the event type of a realtime event without decoding its payload: data must be one valid
// JSON object whose top level has exactly one "type" member, a string that is a plain event name. Only
// top-level keys are looked at (a "type" inside a nested object or string is not one), keys and the value are
// compared after JSON unescaping, and anything a parser on the other side might read differently — no type, a
// repeated one, a key that differs from "type" in case only, a value that is not a plain name — reports false.
// The type is returned as a slice of data when it has no escapes (no allocation).
func rtSniffType(data []byte) (typ []byte, ok bool) {
	if !json.Valid(data) {
		return nil, false
	}
	i := rtSkipWS(data, 0)
	if i >= len(data) || data[i] != '{' {
		return nil, false
	}
	i = rtSkipWS(data, i+1)
	seen := false
	for i < len(data) && data[i] == '"' {
		ks := i + 1
		ke, esc := rtStringEnd(data, ks)
		isType := false
		if !esc {
			key := data[ks:ke]
			isType = string(key) == "type"
			if !isType && len(key) == 4 && bytes.EqualFold(key, []byte("type")) {
				return nil, false
			}
		} else {
			key, kok := rtUnquote(data[ks-1 : ke+1])
			if !kok {
				return nil, false
			}
			isType = key == "type"
			if !isType && strings.EqualFold(key, "type") {
				return nil, false
			}
		}
		i = rtSkipWS(data, ke+1) // at ':'
		i = rtSkipWS(data, i+1)
		if isType {
			if seen || i >= len(data) || data[i] != '"' {
				return nil, false
			}
			seen = true
			ve, vesc := rtStringEnd(data, i+1)
			if vesc {
				v, vok := rtUnquote(data[i : ve+1])
				if !vok {
					return nil, false
				}
				typ = []byte(v)
			} else {
				typ = data[i+1 : ve]
			}
			i = ve + 1
		} else {
			i = rtSkipValue(data, i)
		}
		i = rtSkipWS(data, i)
		if i < len(data) && data[i] == ',' {
			i = rtSkipWS(data, i+1)
			continue
		}
		break
	}
	if !seen || len(typ) == 0 || len(typ) > 128 {
		return nil, false
	}
	for _, c := range typ {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return nil, false
		}
	}
	return typ, true
}

var errRTEvent = errors.New("realtime event cannot be verified")

// rtDecodeStrict decodes one JSON object, refusing what two parsers may read differently: a key repeated in
// any object (Go keeps the last value, others the first), nesting beyond rtToolMaxDepth, trailing data.
func rtDecodeStrict(data []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errRTEvent
	}
	m, err := rtDecodeObject(dec, 1)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errRTEvent
	}
	return m, nil
}

func rtDecodeObject(dec *json.Decoder, depth int) (map[string]any, error) {
	if depth > rtToolMaxDepth {
		return nil, errRTEvent
	}
	m := map[string]any{}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := kt.(string)
		if !ok {
			return nil, errRTEvent
		}
		if _, dup := m[key]; dup {
			return nil, errRTEvent
		}
		v, err := rtDecodeValue(dec, depth)
		if err != nil {
			return nil, err
		}
		m[key] = v
	}
	_, err := dec.Token() // '}'
	return m, err
}

func rtDecodeValue(dec *json.Decoder, depth int) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	switch d {
	case '{':
		return rtDecodeObject(dec, depth+1)
	case '[':
		if depth+1 > rtToolMaxDepth {
			return nil, errRTEvent
		}
		list := []any{}
		for dec.More() {
			v, err := rtDecodeValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			list = append(list, v)
		}
		_, err := dec.Token() // ']'
		return list, err
	}
	return nil, errRTEvent
}

func rtMarshal(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// rtSensitiveKeys are the keys the guard reads. A key that differs from one of them in case only would be the
// same key to a case-insensitive parser and no key at all to this one.
var rtSensitiveKeys = [...]string{"type", "session", "response", "item", "tools", "tool_choice", "functions", "function_call",
	"mcp_servers", "extra_body", "name", "arguments", "input", "call_id", "id", "server_label", "namespace", "approval_request_id"}

func rtAmbiguousKeys(objs ...map[string]any) bool {
	for _, m := range objs {
		for k := range m {
			for _, want := range rtSensitiveKeys {
				if len(k) == len(want) && k != want && strings.EqualFold(k, want) {
					return true
				}
			}
		}
	}
	return false
}

// rtObject returns m[key] as an object. bad is true when the key holds something else than an object or null.
func rtObject(m map[string]any, key string) (obj map[string]any, bad bool) {
	v, present := m[key]
	if !present || v == nil {
		return nil, false
	}
	obj, ok := v.(map[string]any)
	return obj, !ok
}

func rtStr(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

// rtIsCallItem reports whether a conversation item type is a tool call (the model's side of a tool use).
func rtIsCallItem(typ string) bool {
	return strings.HasSuffix(typ, "_call") || typ == "mcp_approval_request"
}

// rtClientToolFree reports the client event types that cannot carry a tool declaration or a conversation
// item: they are forwarded after the type check alone (audio is the bulk of a session).
func rtClientToolFree(typ []byte) bool {
	switch string(typ) {
	case "input_audio_buffer.append", "input_audio_buffer.commit", "input_audio_buffer.clear", "output_audio_buffer.clear",
		"response.cancel", "conversation.item.truncate", "conversation.item.delete", "conversation.item.retrieve":
		return true
	}
	return false
}

// rtUpstreamToolFree is the same for provider events: content of message items, audio buffers, session echoes.
func rtUpstreamToolFree(typ []byte) bool {
	switch string(typ) {
	case "response.output_audio.delta", "response.audio.delta", "response.output_audio_transcript.delta", "response.audio_transcript.delta",
		"response.output_text.delta", "response.text.delta", "response.output_audio.done", "response.audio.done",
		"response.output_audio_transcript.done", "response.audio_transcript.done", "response.output_text.done", "response.text.done",
		"response.content_part.added", "response.content_part.done",
		"input_audio_buffer.speech_started", "input_audio_buffer.speech_stopped", "input_audio_buffer.committed",
		"input_audio_buffer.cleared", "input_audio_buffer.timeout_triggered",
		"conversation.item.input_audio_transcription.delta", "conversation.item.input_audio_transcription.completed",
		"conversation.item.input_audio_transcription.failed", "conversation.item.input_audio_transcription.segment",
		"output_audio_buffer.started", "output_audio_buffer.stopped", "output_audio_buffer.cleared",
		"rate_limits.updated", "session.created", "session.updated", "transcription_session.created", "transcription_session.updated", "error":
		return true
	}
	return false
}

// ---------- the guard of one session ----------

const (
	rtCallPending = iota
	rtCallAllowed
	rtCallDenied
)

// rtCall is one tool call of the provider the guard is tracking.
type rtCall struct {
	id, callID string
	resp       string         // response it belongs to ("" unknown)
	state      int            // rtCallPending | rtCallAllowed | rtCallDenied
	item       map[string]any // the item as first seen (type, name, server_label, ...); never modified
	held       [][]byte       // events withheld while pending, in arrival order
	heldBytes  int
}

// rtToolGuard enforces the caller's tool_permission guardrails on one WebSocket session. A session without
// such a guardrail has none (rtSession.tg == nil).
//
// client is called by the client pump only, upstream by the provider pump only; what both touch (the refused
// ids) is guarded by mu.
type rtToolGuard struct {
	s        *rtSession
	set      *guardrail.Set
	name     string // a tool_permission guardrail of the set (for events that cannot be verified at all)
	out      bool   // an output-stage guardrail applies: provider events are inspected
	argRules bool   // an output-stage guardrail decides on arguments: calls are held until those are complete

	// provider pump only
	calls      map[string]*rtCall // "i:<item id>" and "c:<call id>" -> call
	heldBytes  int
	heldEvents int
	active     map[string]struct{} // responses created and not done
	cancelled  map[string]struct{} // responses the guard cancelled
	deletes    []rtDelete          // refused items to delete at the provider when their response is done

	mu          sync.Mutex
	denied      map[string]struct{} // "i:<item id>" / "c:<call id>" of refused calls
	deniedOrder []string
}

type rtDelete struct{ id, resp string }

// newRTToolGuard returns the tool guard of a proxied session, or nil when the caller's guardrail set (the full
// selection of the request: key, team, defaults, policies) has no tool_permission guardrail.
func newRTToolGuard(s *rtSession, set *guardrail.Set) *rtToolGuard {
	if s.client == nil || !set.HasToolAny() {
		return nil
	}
	g := &rtToolGuard{s: s, set: set, out: set.HasToolOutput(), calls: map[string]*rtCall{},
		active: map[string]struct{}{}, cancelled: map[string]struct{}{}, denied: map[string]struct{}{}}
	_, g.argRules = set.ToolArgRulesUnverifiable()
	if v := set.CheckToolsAnyStage([]guardrail.ToolRef{{Unknown: true}}); len(v.Denied) > 0 {
		g.name = v.Denied[0].Guardrail
	}
	return g
}

// note reports a refusal like the HTTP pipeline does: a block is counted and alerted, a rewrite counted.
func (g *rtToolGuard) note(v *guardrail.ToolVerdict) {
	if len(v.Denied) == 0 {
		return
	}
	s := g.s
	if !v.Block {
		for _, d := range v.Denied {
			s.a.metrics.GuardrailEvent(d.Guardrail, "rewrite")
		}
		return
	}
	d := v.Denied[0]
	s.a.metrics.GuardrailEvent(d.Guardrail, "block")
	s.a.alerter.Notify(core.Alert{
		Type: "guardrail", Level: "warn", Title: "工具权限护栏拦截了一次 Realtime 事件",
		Body:      fmt.Sprintf("护栏: %s\n工具: %s\n规则: %s\n密钥: %s\n模型: %s", d.Guardrail, d.Tool, d.RuleID, s.row.KeyAlias, s.group),
		DedupeKey: "guardrail:" + d.Guardrail + ":" + s.row.KeyHash,
	})
}

// tell sends the client the "error" event of a refusal: the HTTP path's "Violated guardrail policy" text for
// a block, the "Permission denied" notice for a rewrite.
func (g *rtToolGuard) tell(v *guardrail.ToolVerdict, eventID string) {
	if len(v.Denied) == 0 {
		return
	}
	if v.Block {
		g.s.sendError(toolDeniedError(v), eventID)
		return
	}
	notes := make([]string, 0, len(v.Denied))
	for _, d := range v.Denied {
		notes = append(notes, guardrail.DenialNotice(d))
	}
	msg := strings.Join(notes, "; ") + " (guardrail " + truncate(v.Denied[0].Guardrail, 128) + ") — 工具权限护栏移除了该工具, 其余内容照常处理"
	g.s.sendError(core.NewError(http.StatusBadRequest, rtCodeToolRemoved, truncate(msg, 1500)), eventID)
}

// unverifiable reports an event that could not be inspected at all and was therefore not passed on.
func (g *rtToolGuard) unverifiable(what, eventID string) {
	g.s.a.metrics.GuardrailEvent(g.name, "block")
	g.s.sendError(core.NewError(http.StatusBadRequest, core.CodeContentPolicy,
		"Violated guardrail policy: "+what+" could not be verified for tool permissions and was dropped (guardrail "+
			truncate(g.name, 128)+") — 该事件无法按工具权限护栏校验, 已丢弃"), eventID)
}

func (g *rtToolGuard) isDenied(id, callID string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.denied) == 0 {
		return false
	}
	if id != "" {
		if _, ok := g.denied["i:"+id]; ok {
			return true
		}
	}
	if callID != "" {
		if _, ok := g.denied["c:"+callID]; ok {
			return true
		}
	}
	return false
}

func (g *rtToolGuard) remember(id, callID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, k := range [...]string{"i:" + id, "c:" + callID} {
		if len(k) == 2 {
			continue
		}
		if _, ok := g.denied[k]; ok {
			continue
		}
		if len(g.deniedOrder) >= rtToolMaxDenied {
			delete(g.denied, g.deniedOrder[0])
			g.deniedOrder = g.deniedOrder[1:]
		}
		g.denied[k] = struct{}{}
		g.deniedOrder = append(g.deniedOrder, k)
	}
}

// ---------- client -> provider ----------

// client inspects one client frame before it is forwarded. drop is true when it must not reach the provider
// (the client has been told); otherwise out is the frame to forward (rewritten when tools were removed).
func (g *rtToolGuard) client(op int, data []byte) (out []byte, drop bool) {
	if op != ws.OpText {
		// The protocol has no binary client frames; what a provider makes of one cannot be known.
		g.unverifiable("A binary frame", "")
		return nil, true
	}
	typ, ok := rtSniffType(data)
	if !ok {
		g.unverifiable("An event that is not a JSON object with exactly one plain \"type\"", "")
		return nil, true
	}
	if rtClientToolFree(typ) {
		return data, false
	}
	ev, err := rtDecodeStrict(data)
	if err != nil {
		g.unverifiable("An event with repeated keys or excessive nesting", "")
		return nil, true
	}
	eventID := truncate(rtStr(ev, "event_id"), 128)
	session, bad1 := rtObject(ev, "session")
	response, bad2 := rtObject(ev, "response")
	item, bad3 := rtObject(ev, "item")
	if bad1 || bad2 || bad3 || rtAmbiguousKeys(ev, session, response, item) {
		g.unverifiable("An event with a malformed session, response or item", eventID)
		return nil, true
	}

	// Conversation items the client supplies: a tool call of its own making, or an answer to a refused call.
	items := []map[string]any{}
	if item != nil {
		items = append(items, item)
	}
	if in, present := response["input"]; present && in != nil {
		list, isList := in.([]any)
		if !isList {
			g.unverifiable("An event with a malformed response.input", eventID)
			return nil, true
		}
		for _, e := range list {
			m, isMap := e.(map[string]any)
			if !isMap {
				g.unverifiable("An event with a malformed response.input", eventID)
				return nil, true
			}
			items = append(items, m)
		}
	}
	for _, it := range items {
		if rtAmbiguousKeys(it) {
			g.unverifiable("An event with a malformed item", eventID)
			return nil, true
		}
		ityp, typed := it["type"].(string)
		if _, has := it["type"]; has && !typed {
			g.unverifiable("An event with a malformed item", eventID)
			return nil, true
		}
		if rtIsCallItem(ityp) {
			refs := guardrail.ExtractToolCalls(map[string]any{"output": []any{it}}).Refs
			if v := g.set.CheckToolsAnyStage(refs); !v.Allowed() {
				g.note(&v)
				g.tell(&v, eventID)
				return nil, true
			}
			continue
		}
		if g.isDenied(rtStr(it, "approval_request_id"), rtStr(it, "call_id")) {
			g.s.sendError(core.NewError(http.StatusBadRequest, core.CodeContentPolicy,
				"Violated guardrail policy: this item answers a tool call that was denied (guardrail "+truncate(g.name, 128)+") — 该条目应答的工具调用已被工具权限护栏拒绝"), eventID)
			return nil, true
		}
	}

	// Tools declared or forced: in the session, in the response, or (an event type this gateway does not know)
	// at the top of the event.
	changed := false
	var all guardrail.ToolVerdict
	for _, key := range [...]string{"", "session", "response"} {
		obj := ev
		if key != "" {
			if obj, _ = ev[key].(map[string]any); obj == nil {
				continue
			}
		}
		stripped, v, _ := rtCheckDeclared(g.set, obj)
		if v.Allowed() {
			continue
		}
		if v.Block {
			g.note(&v)
			g.tell(&v, eventID)
			return nil, true
		}
		all.Denied = append(all.Denied, v.Denied...)
		changed = true
		if key == "" {
			ev = stripped
		} else {
			ev[key] = stripped
		}
	}
	if !changed {
		return data, false
	}
	b, merr := rtMarshal(ev)
	if merr != nil {
		g.unverifiable("An event that cannot be rewritten", eventID)
		return nil, true
	}
	g.note(&all)
	g.tell(&all, eventID)
	return b, false
}

// ---------- provider -> client ----------

func (g *rtToolGuard) lookup(id, callID string) *rtCall {
	var a, b *rtCall
	if id != "" {
		a = g.calls["i:"+id]
	}
	if callID != "" {
		b = g.calls["c:"+callID]
	}
	switch {
	case a == nil:
		return b
	case b == nil || a == b:
		return a
	case b.state == rtCallDenied || (b.state == rtCallPending && a.state == rtCallAllowed):
		return b // two calls claim this event: the stricter state decides
	}
	return a
}

// track starts following a call. It returns nil when the session already tracks as many as it may.
func (g *rtToolGuard) track(id, callID, resp string, item map[string]any) *rtCall {
	if len(g.calls) >= 2*rtToolMaxCalls {
		// Forget calls that are settled (the refused ones stay in g.denied); pending ones are kept.
		for k, c := range g.calls {
			if c.state != rtCallPending {
				delete(g.calls, k)
			}
		}
		if len(g.calls) >= 2*rtToolMaxCalls {
			return nil
		}
	}
	c := &rtCall{id: id, callID: callID, resp: resp, item: item}
	if id != "" {
		g.calls["i:"+id] = c
	}
	if callID != "" {
		g.calls["c:"+callID] = c
	}
	return c
}

func (g *rtToolGuard) judge(item map[string]any) guardrail.ToolVerdict {
	return g.set.CheckToolCalls(guardrail.ExtractToolCalls(map[string]any{"output": []any{item}}).Refs)
}

// cannotVerify is the verdict for a call the guard could not follow (overflow, no id to follow it by).
func (g *rtToolGuard) cannotVerify() guardrail.ToolVerdict {
	return g.set.CheckToolCalls([]guardrail.ToolRef{{IsCall: true, Unknown: true}})
}

// hold withholds an event of a pending call. False: the bound was hit and the call was refused.
func (g *rtToolGuard) hold(c *rtCall, data []byte) bool {
	if g.heldBytes+len(data) > rtToolHoldBytes || g.heldEvents >= rtToolHoldEvents || c.heldBytes+len(data) > rtToolHoldCallBytes {
		v := g.cannotVerify()
		g.refuse(c, &v, false)
		return false
	}
	c.held = append(c.held, data)
	c.heldBytes += len(data)
	g.heldBytes += len(data)
	g.heldEvents++
	return true
}

func (g *rtToolGuard) unhold(c *rtCall) [][]byte {
	held := c.held
	g.heldBytes -= c.heldBytes
	g.heldEvents -= len(held)
	c.held, c.heldBytes = nil, 0
	return held
}

// release delivers the held events of a call that was allowed, in their original order.
func (g *rtToolGuard) release(c *rtCall) {
	c.state = rtCallAllowed
	for _, f := range g.unhold(c) {
		_ = g.s.client.WriteMessage(ws.OpText, f)
	}
}

// toUpstream sends the guard's own events to the provider. Not on the provider pump's goroutine: that one must
// keep reading, or a provider that is itself blocked writing would never take the event.
func (g *rtToolGuard) toUpstream(events ...map[string]any) {
	if len(events) == 0 {
		return
	}
	frames := make([][]byte, 0, len(events))
	for _, ev := range events {
		ev["event_id"] = newID("event_")
		if b, err := json.Marshal(ev); err == nil {
			frames = append(frames, b)
		}
	}
	up := g.s.up
	go func() {
		for _, f := range frames {
			if up.WriteMessage(ws.OpText, f) != nil {
				return
			}
		}
	}()
}

// refuse settles a call as denied: its held events are discarded, the client is told, the refusal is reported,
// and the provider is asked to stop (block) and — once the response is done — to forget the item.
func (g *rtToolGuard) refuse(c *rtCall, v *guardrail.ToolVerdict, atDone bool) {
	if c.state == rtCallDenied {
		return
	}
	c.state = rtCallDenied
	g.unhold(c)
	g.remember(c.id, c.callID)
	g.note(v)
	g.tell(v, "")
	if v.Block && !atDone && (c.resp != "" || len(g.active) > 0) {
		if _, done := g.cancelled[c.resp]; !done {
			if len(g.cancelled) >= rtToolMaxCalls {
				clear(g.cancelled)
			}
			g.cancelled[c.resp] = struct{}{}
			cancel := map[string]any{"type": "response.cancel"}
			if c.resp != "" {
				cancel["response_id"] = c.resp
			}
			g.toUpstream(cancel)
		}
	}
	if c.id != "" && len(g.deletes) < rtToolMaxCalls {
		g.deletes = append(g.deletes, rtDelete{id: c.id, resp: c.resp})
	}
	if !atDone && c.resp == "" && len(g.active) == 0 {
		g.flushDeletes("")
	}
}

// flushDeletes asks the provider to delete the refused items of a finished response (and those of no response).
func (g *rtToolGuard) flushDeletes(resp string) {
	var events []map[string]any
	kept := g.deletes[:0]
	for _, d := range g.deletes {
		if d.resp == resp || d.resp == "" {
			events = append(events, map[string]any{"type": "conversation.item.delete", "item_id": d.id})
		} else {
			kept = append(kept, d)
		}
	}
	g.deletes = kept
	g.toUpstream(events...)
}

// failUpstream handles a provider frame that cannot be inspected: not delivered, but metered as it would have
// been (the pump does not meter what the guard drops).
func (g *rtToolGuard) failUpstream(data []byte, what string) ([]byte, bool) {
	g.unverifiable(what, "")
	g.s.observeUpstream(data)
	return nil, true
}

// upstream inspects one provider frame before it is delivered. drop is true when the client must not see it
// (now, or ever); otherwise out is the frame to deliver.
func (g *rtToolGuard) upstream(op int, data []byte) (out []byte, drop bool) {
	if !g.out {
		return data, false
	}
	if op != ws.OpText {
		// Binary frames are not events (audio, where a provider sends it that way) — unless one is a JSON
		// object, which a client may well read as an event.
		if i := rtSkipWS(data, 0); i >= len(data) || data[i] != '{' || !json.Valid(data) {
			return data, false
		}
	}
	typ, ok := rtSniffType(data)
	if !ok {
		return g.failUpstream(data, "A provider event that is not a JSON object with exactly one plain \"type\"")
	}
	if rtUpstreamToolFree(typ) {
		return data, false
	}
	ev, err := rtDecodeStrict(data)
	if err != nil {
		return g.failUpstream(data, "A provider event with repeated keys or excessive nesting")
	}
	t := string(typ)
	item, badItem := rtObject(ev, "item")
	response, badResp := rtObject(ev, "response")
	if badItem || badResp || rtAmbiguousKeys(ev, item, response) {
		return g.failUpstream(data, "A provider event with a malformed item or response")
	}
	switch {
	case response != nil:
		return g.responseEvent(t, ev, response, data)
	case item != nil:
		return g.itemEvent(t, ev, item, data)
	}
	return g.refEvent(t, ev, data)
}

// responseEvent handles an event that carries a response object (response.created, response.done): tool-call
// items in response.output are judged as finished calls and removed when refused.
func (g *rtToolGuard) responseEvent(t string, ev, response map[string]any, data []byte) ([]byte, bool) {
	respID := rtStr(response, "id")
	done := t == "response.done"
	changed := false
	if raw, present := response["output"]; present && raw != nil {
		list, isList := raw.([]any)
		kept := make([]any, 0, len(list))
		if !isList {
			changed = true // nothing a client could read as calls the gateway understands
		}
		for _, e := range list {
			im, isMap := e.(map[string]any)
			if !isMap || rtAmbiguousKeys(im) {
				changed = true
				continue
			}
			ityp := rtStr(im, "type")
			id, callID := rtStr(im, "id"), rtStr(im, "call_id")
			if !rtIsCallItem(ityp) {
				if _, has := im["type"]; has && ityp == "" || g.isDenied(rtStr(im, "approval_request_id"), callID) {
					changed = true
					continue
				}
				kept = append(kept, e)
				continue
			}
			c := g.lookup(id, callID)
			if (c != nil && c.state == rtCallDenied) || g.isDenied(id, callID) {
				changed = true
				continue
			}
			if v := g.judge(im); !v.Allowed() {
				if c == nil {
					c = &rtCall{id: id, callID: callID, resp: respID, item: im}
				}
				g.refuse(c, &v, done)
				changed = true
				continue
			}
			if c != nil && c.state == rtCallPending {
				g.release(c)
			}
			kept = append(kept, e)
		}
		if changed {
			response["output"] = kept
		}
	}
	switch {
	case done:
		// Calls of this response that never completed are settled as refused; then the bookkeeping of the
		// response goes away and its refused items are deleted at the provider.
		delete(g.active, respID)
		for k, c := range g.calls {
			// Calls of no known response are settled with the last response that was running.
			if c.resp != respID && (c.resp != "" || len(g.active) > 0) {
				continue
			}
			if c.state == rtCallPending {
				v := g.cannotVerify()
				g.refuse(c, &v, true)
			}
			delete(g.calls, k)
		}
		delete(g.cancelled, respID)
		g.flushDeletes(respID)
	case t == "response.created" && respID != "":
		if len(g.active) >= rtToolMaxCalls {
			clear(g.active)
		}
		g.active[respID] = struct{}{}
	}
	if !changed {
		return data, false
	}
	b, err := rtMarshal(ev)
	if err != nil {
		return g.failUpstream(data, "A provider event that cannot be rewritten")
	}
	return b, false
}

// rtEarlyItemEvent reports the events that announce an item before it is complete.
func rtEarlyItemEvent(t string, item map[string]any) bool {
	switch t {
	case "response.output_item.added", "conversation.item.added", "conversation.item.created":
		return rtStr(item, "status") != "completed"
	}
	return false
}

// itemEvent handles an event that carries a conversation item.
func (g *rtToolGuard) itemEvent(t string, ev, item map[string]any, data []byte) ([]byte, bool) {
	ityp, typed := item["type"].(string)
	if _, has := item["type"]; has && !typed {
		return g.failUpstream(data, "A provider event with a malformed item")
	}
	id, callID := rtStr(item, "id"), rtStr(item, "call_id")
	if !rtIsCallItem(ityp) {
		// Not a call; but the echo of an answer to a refused call is not delivered either.
		if g.isDenied(rtStr(item, "approval_request_id"), callID) || g.isDenied(id, "") {
			return nil, true
		}
		return data, false
	}
	c := g.lookup(id, callID)
	if (c != nil && c.state == rtCallDenied) || g.isDenied(id, callID) {
		return nil, true
	}
	resp := rtStr(ev, "response_id")
	if c != nil && c.resp == "" {
		c.resp = resp
	}
	if !rtEarlyItemEvent(t, item) {
		// The finished call: judged as it is delivered here, whatever was decided on earlier fragments.
		if v := g.judge(item); !v.Allowed() {
			if c == nil {
				c = &rtCall{id: id, callID: callID, resp: resp, item: item}
			}
			g.refuse(c, &v, false)
			return nil, true
		}
		if c != nil && c.state == rtCallPending {
			g.release(c)
		}
		return data, false
	}
	if c != nil {
		if c.state == rtCallAllowed {
			return data, false
		}
		g.hold(c, data) // pending: after the events already held
		return nil, true
	}
	named := rtStr(item, "name") != "" || (ityp != "function_call" && ityp != "custom_tool_call")
	if !g.argRules && named {
		// The name decides: judged now, and the call's events are never delayed.
		if v := g.judge(item); !v.Allowed() {
			c = g.track(id, callID, resp, item)
			if c == nil {
				c = &rtCall{id: id, callID: callID, resp: resp, item: item}
			}
			g.refuse(c, &v, false)
			return nil, true
		}
		if c = g.track(id, callID, resp, item); c != nil {
			c.state = rtCallAllowed
		}
		// Not tracked (the session follows too many calls): the call's later events are held and judged again.
		return data, false
	}
	// The decision needs the arguments (or the name): hold the call's events until they are complete.
	if id == "" && callID == "" {
		v := g.cannotVerify() // nothing to recognise its later events by
		g.refuse(&rtCall{resp: resp, item: item}, &v, false)
		return nil, true
	}
	if c = g.track(id, callID, resp, item); c == nil {
		v := g.cannotVerify()
		g.refuse(&rtCall{id: id, callID: callID, resp: resp, item: item}, &v, false)
		return nil, true
	}
	g.hold(c, data)
	return nil, true
}

// refEvent handles an event that refers to an item by id (argument deltas, …arguments.done, mcp_call progress).
func (g *rtToolGuard) refEvent(t string, ev map[string]any, data []byte) ([]byte, bool) {
	id, callID := rtStr(ev, "item_id"), rtStr(ev, "call_id")
	if id == "" && callID == "" {
		return data, false
	}
	kind := ""
	switch {
	case strings.HasPrefix(t, "response.function_call_arguments."):
		kind = "function_call"
	case strings.HasPrefix(t, "response.mcp_call"):
		kind = "mcp_call"
	case strings.HasPrefix(t, "response.custom_tool_call_input."):
		kind = "custom_tool_call"
	}
	c := g.lookup(id, callID)
	if (c != nil && c.state == rtCallDenied) || g.isDenied(id, callID) {
		return nil, true
	}
	if c == nil {
		if kind == "" {
			return data, false // about an item that is not a tool call
		}
		// A call the guard never saw announced: followed from here, judged when it is complete.
		if c = g.track(id, callID, rtStr(ev, "response_id"), map[string]any{"type": kind}); c == nil {
			v := g.cannotVerify()
			g.refuse(&rtCall{id: id, callID: callID, resp: rtStr(ev, "response_id")}, &v, false)
			return nil, true
		}
	}
	if c.resp == "" {
		c.resp = rtStr(ev, "response_id")
	}
	argsDone := kind != "" && (strings.HasSuffix(t, "_arguments.done") || strings.HasSuffix(t, "_input.done"))
	if !argsDone {
		if c.state == rtCallAllowed {
			return data, false
		}
		g.hold(c, data)
		return nil, true
	}
	// The complete arguments (and, on some API versions, the name): the call as the client will run it.
	call := make(map[string]any, len(c.item)+2)
	for k, v := range c.item {
		call[k] = v
	}
	if n := rtStr(ev, "name"); n != "" {
		call["name"] = n
	}
	for _, k := range [...]string{"arguments", "input"} {
		if a, present := ev[k]; present {
			call[k] = a
		}
	}
	if rtStr(call, "name") == "" && kind != "mcp_call" {
		// Still no name: only the finished item can settle it.
		if c.state == rtCallAllowed { // cannot happen for a call allowed by name; be strict anyway
			c.state = rtCallPending
		}
		g.hold(c, data)
		return nil, true
	}
	if v := g.judge(call); !v.Allowed() {
		g.refuse(c, &v, false)
		return nil, true
	}
	if c.state == rtCallPending {
		g.release(c)
	}
	return data, false
}
