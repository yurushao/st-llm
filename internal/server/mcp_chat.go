package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"stllm/internal/convert"
	"stllm/internal/core"
	"stllm/internal/mcp"
)

// MCP tools inside /chat/completions and /v1/responses.
//
// A request may attach gateway MCP servers as tools, the way LiteLLM accepts it:
//
//	"tools": [{"type": "mcp", "server_url": "litellm_proxy", "require_approval": "never"}]
//	          server_url: "litellm_proxy" (every server the caller reaches) or "litellm_proxy/mcp/<server>[,<server>]"
//	          allowed_tools: ["<tool>" or "<server>-<tool>", ...]   optional narrowing
//	          headers: {"x-mcp-<alias>-authorization": "..."}       optional per-server upstream credentials
//
// The gateway replaces each such entry by the function tools of the MCP tools the caller may use (the same
// allow-lists as on /mcp). With require_approval "never" on every entry it also runs the tool loop itself:
// the model is called, its MCP tool calls are executed through the governed tools/call pipeline (rate limit,
// budget, guardrails, spend log), the results are fed back, until the model answers or a bound is hit
// (mcp_settings.max_tool_iterations, tool_loop_timeout). Without "never" the tools are only injected and the
// model's tool calls are returned to the client.
//
// Every model round of the loop is a complete request of its own through the normal pipeline (authentication,
// model access, budgets, guardrails, rate limits, one spend-log row each), issued in-process with the
// caller's credential, so the loop can do nothing the caller could not do by hand.

const (
	mcpProxyURL       = "litellm_proxy"
	mcpProxyURLAlt    = "stllm_proxy"
	mcpMaxToolText    = 256 << 10 // bytes of one tool result fed back to the model
	mcpLoopStopHeader = "X-Stllm-Mcp-Loop"
)

// functionNamePattern is what model APIs accept as a function name.
var functionNamePattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

// mcpToolRef is one gateway MCP entry of a request's tools array.
type mcpToolRef struct {
	servers []string // nil = the whole gateway
	allowed map[string]bool
	auto    bool
	label   string
	headers map[string]string
}

// parseMCPToolRef recognises a tools entry that names the gateway as an MCP server.
func parseMCPToolRef(entry any) (*mcpToolRef, bool) {
	m, ok := entry.(map[string]any)
	if !ok || m["type"] != "mcp" {
		return nil, false
	}
	u, _ := m["server_url"].(string)
	rest, found := strings.CutPrefix(u, mcpProxyURL)
	if !found {
		if rest, found = strings.CutPrefix(u, mcpProxyURLAlt); !found {
			return nil, false
		}
	}
	ref := &mcpToolRef{}
	switch {
	case rest == "" || rest == "/" || rest == "/mcp" || rest == "/mcp/":
	case strings.HasPrefix(rest, "/mcp/"):
		for _, n := range strings.Split(strings.Trim(strings.TrimPrefix(rest, "/mcp/"), "/"), ",") {
			if n = strings.TrimSpace(n); n != "" {
				ref.servers = append(ref.servers, n)
			}
		}
		if ref.servers == nil {
			ref.servers = []string{}
		}
	default:
		return nil, false
	}
	ref.auto = m["require_approval"] == "never"
	ref.label, _ = m["server_label"].(string)
	names, _ := m["allowed_tools"].([]any)
	if obj, isObj := m["allowed_tools"].(map[string]any); isObj { // OpenAI's {"tool_names": [...]} form
		names, _ = obj["tool_names"].([]any)
	}
	if _, has := m["allowed_tools"]; has && m["allowed_tools"] != nil {
		ref.allowed = map[string]bool{}
		for _, n := range names {
			if s, ok := n.(string); ok {
				ref.allowed[s] = true
			}
		}
	}
	if hs, ok := m["headers"].(map[string]any); ok {
		ref.headers = map[string]string{}
		for k, v := range hs {
			if s, ok := v.(string); ok && strings.HasPrefix(strings.ToLower(k), "x-mcp-") {
				ref.headers[k] = s
			}
		}
	}
	return ref, true
}

// mcpInjected is the outcome of replacing gateway MCP entries by function tools.
type mcpInjected struct {
	caller   *mcpCaller
	tools    map[string]*mcpToolView // injected function name -> tool
	order    []string
	auto     bool
	label    string
	original []any // the request's tools as sent
}

// mcpToolsHook runs between body parsing and model resolution of /chat/completions (OpenAI format) and
// /v1/responses. It returns true when it answered the request itself (tool loop, or an error).
func (a *App) mcpToolsHook(st *state, responses bool) bool {
	g := a.mcp()
	if g == nil || st.format != core.FormatOpenAI {
		return false
	}
	tools, _ := st.body["tools"].([]any)
	var refs []*mcpToolRef
	var rest []any
	taken := map[string]bool{} // function names the client defined itself
	for _, t := range tools {
		if ref, ok := parseMCPToolRef(t); ok {
			refs = append(refs, ref)
			continue
		}
		rest = append(rest, t)
		if m, ok := t.(map[string]any); ok {
			if fn, ok := m["function"].(map[string]any); ok {
				if n, _ := fn["name"].(string); n != "" {
					taken[n] = true
				}
			}
			if n, _ := m["name"].(string); n != "" {
				taken[n] = true
			}
		}
	}
	if len(refs) == 0 {
		return false
	}
	inj := &mcpInjected{tools: map[string]*mcpToolView{}, auto: true, original: tools}
	for _, ref := range refs {
		inj.auto = inj.auto && ref.auto
		if inj.label == "" {
			inj.label = ref.label
		}
		// Per-server upstream credentials may come in the tool's headers as well as in the request's.
		r := st.r
		if len(ref.headers) > 0 {
			r = st.r.Clone(st.r.Context())
			for k, v := range ref.headers {
				r.Header.Set(k, v)
			}
		}
		c, err := g.caller(r, st.id, ref.servers)
		if err != nil {
			st.fail(core.NewError(http.StatusServiceUnavailable, core.CodeInternal, "权限信息暂时不可用"))
			return true
		}
		if ref.servers != nil && c.scope == nil {
			c.scope = map[string]bool{} // named servers that resolved to nothing select nothing
		}
		if inj.caller == nil {
			inj.caller = c
		} else {
			inj.caller = mergeMCPCallers(inj.caller, c)
		}
		views := g.listTools(st.r.Context(), c)
		for i := range views {
			v := &views[i]
			if ref.allowed != nil && !ref.allowed[v.name] && !ref.allowed[v.tool.Name] {
				continue
			}
			// Names a model API would reject, and names the client already uses for its own functions, are left out.
			if !functionNamePattern.MatchString(v.name) || taken[v.name] || inj.tools[v.name] != nil {
				continue
			}
			inj.tools[v.name] = v
			inj.order = append(inj.order, v.name)
		}
	}
	if inj.label == "" {
		inj.label = mcpProxyURL
	}
	for _, name := range inj.order {
		v := inj.tools[name]
		if responses {
			rest = append(rest, map[string]any{"type": "function", "name": name, "description": v.desc, "parameters": v.tool.InputSchema, "strict": false})
		} else {
			rest = append(rest, map[string]any{"type": "function", "function": map[string]any{"name": name, "description": v.desc, "parameters": v.tool.InputSchema}})
		}
	}
	body := shallowCopy(st.body)
	if len(rest) == 0 {
		delete(body, "tools")
		delete(body, "tool_choice")
	} else {
		body["tools"] = rest
	}
	st.body = body
	st.w.Header().Set("X-Stllm-Mcp-Tools", strconv.Itoa(len(inj.order)))
	if !inj.auto || len(inj.order) == 0 {
		return false // injection only: the normal pipeline serves the request, tool calls go back to the client
	}
	// The loop's model rounds are requests of their own; this outer request is not recorded as one.
	st.done = true
	a.metrics.InFlight(-1)
	if responses {
		g.responsesLoop(st, inj)
	} else {
		g.chatLoop(st, inj)
	}
	return true
}

// mergeMCPCallers unions the scope and credentials of two views of the same identity.
func mergeMCPCallers(a, b *mcpCaller) *mcpCaller {
	out := *a
	if a.scope == nil || b.scope == nil {
		out.scope = nil
	} else {
		out.scope = map[string]bool{}
		for k := range a.scope {
			out.scope[k] = true
		}
		for k := range b.scope {
			out.scope[k] = true
		}
	}
	if len(b.creds) > 0 {
		out.creds = map[string]http.Header{}
		for k, v := range a.creds {
			out.creds[k] = v
		}
		for k, v := range b.creds {
			out.creds[k] = v
		}
	}
	return &out
}

// bufferedResponse captures an in-process sub-request's response.
type bufferedResponse struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (b *bufferedResponse) Header() http.Header { return b.header }
func (b *bufferedResponse) WriteHeader(s int) {
	if b.status == 0 {
		b.status = s
	}
}
func (b *bufferedResponse) Write(p []byte) (int, error) {
	if b.status == 0 {
		b.status = http.StatusOK
	}
	return b.body.Write(p)
}
func (b *bufferedResponse) Flush() {}

// subRequest issues one model round through the full pipeline, in-process, with the caller's own credential.
func (a *App) subRequest(ctx context.Context, parent *http.Request, round int, handler http.HandlerFunc, body map[string]any) *bufferedResponse {
	raw, _ := json.Marshal(body)
	ctx = context.WithValue(ctx, ctxReqID, reqID(parent)+"-r"+strconv.Itoa(round))
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, parent.URL.Path, bytes.NewReader(raw))
	req.Header = parent.Header.Clone()
	req.Header.Del("Content-Length")
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = parent.RemoteAddr
	out := &bufferedResponse{header: http.Header{}}
	handler(out, req)
	if out.status == 0 {
		out.status = http.StatusOK
	}
	return out
}

// relay writes a sub-request's response (an upstream or gateway error, or the final answer) to the client.
func relaySub(w http.ResponseWriter, sub *bufferedResponse, body []byte) {
	for k, vs := range sub.header {
		if k == "Content-Length" || k == "X-Request-Id" {
			continue
		}
		w.Header()[k] = vs
	}
	writeRaw(w, sub.status, sub.header.Get("Content-Type"), body)
}

// toolText renders a tool outcome as the text handed back to the model.
func mcpToolText(res *mcp.CallResult, ce *mcpCallErr) (text string, isErr bool) {
	if ce != nil {
		var rerr *mcp.RPCError
		if res, rerr = ce.rpcOutcome(); rerr != nil {
			return "Error: " + rerr.Message, true
		}
	}
	var b strings.Builder
	for _, item := range res.Content {
		switch item["type"] {
		case "text":
			if t, ok := item["text"].(string); ok {
				if b.Len() > 0 {
					b.WriteByte('\n')
				}
				b.WriteString(t)
			}
		case "resource":
			if rsrc, ok := item["resource"].(map[string]any); ok {
				if t, ok := rsrc["text"].(string); ok {
					if b.Len() > 0 {
						b.WriteByte('\n')
					}
					b.WriteString(t)
				}
			}
		default:
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			fmt.Fprintf(&b, "[%v content omitted]", item["type"])
		}
	}
	if b.Len() == 0 && res.HasStruct {
		if j, err := json.Marshal(res.Structured); err == nil {
			b.Write(j)
		}
	}
	text = b.String()
	if len(text) > mcpMaxToolText {
		text = truncate(text, mcpMaxToolText) + "\n[truncated by the gateway]"
	}
	if res.IsError {
		return "Error: " + text, true
	}
	return text, false
}

func addUsage(total map[string]float64, usage any, keys ...string) {
	u, _ := usage.(map[string]any)
	for _, k := range keys {
		switch v := u[k].(type) {
		case float64:
			total[k] += v
		case json.Number:
			f, _ := v.Float64()
			total[k] += f
		}
	}
}

func decodeJSON(b []byte) (map[string]any, bool) {
	var m map[string]any
	return m, json.Unmarshal(b, &m) == nil && m != nil
}

// ---------------------------------------------------------------- /chat/completions

func (g *mcpGateway) chatLoop(st *state, inj *mcpInjected) {
	a := g.a
	cfg := st.cfg
	ctx, cancel := context.WithTimeout(st.r.Context(), cfg.MCP.ToolLoopTimeout.D())
	defer cancel()
	wantStream, _ := st.body["stream"].(bool)
	wantUsage := clientWantsUsage(st.body)
	body := shallowCopy(st.body)
	body["stream"] = false
	delete(body, "stream_options")
	messages, _ := body["messages"].([]any)
	messages = append([]any(nil), messages...)

	listed := make([]any, 0, len(inj.order))
	for _, name := range inj.order {
		v := inj.tools[name]
		listed = append(listed, map[string]any{"type": "function", "function": map[string]any{"name": name, "description": v.desc, "parameters": v.tool.InputSchema}})
	}
	var calls, results []any
	usage := map[string]float64{}
	handler := a.handleChat(core.FormatOpenAI)
	stop := ""
	for round := 1; ; round++ {
		body["messages"] = messages
		sub := a.subRequest(ctx, st.r, round, handler, body)
		raw := sub.body.Bytes()
		resp, ok := decodeJSON(raw)
		if sub.status != http.StatusOK || !ok {
			relaySub(st.w, sub, raw) // the model round failed: its error is the answer
			return
		}
		addUsage(usage, resp["usage"], "prompt_tokens", "completion_tokens", "total_tokens")
		choices, _ := resp["choices"].([]any)
		var msg map[string]any
		if len(choices) > 0 {
			choice, _ := choices[0].(map[string]any)
			msg, _ = choice["message"].(map[string]any)
		}
		toolCalls, _ := msg["tool_calls"].([]any)
		run := len(toolCalls) > 0
		for _, tc := range toolCalls {
			fn, _ := tc.(map[string]any)["function"].(map[string]any)
			name, _ := fn["name"].(string)
			run = run && inj.tools[name] != nil // a call to one of the client's own functions ends the loop
		}
		switch {
		case run && round > cfg.MCP.MaxToolIterations:
			stop = "max_iterations"
		case run && ctx.Err() != nil:
			stop = "timeout"
		}
		if !run || stop != "" {
			if msg != nil && (len(calls) > 0 || len(listed) > 0) {
				psf, _ := msg["provider_specific_fields"].(map[string]any)
				psf = shallowCopy(psf)
				psf["mcp_list_tools"], psf["mcp_tool_calls"], psf["mcp_call_results"] = listed, calls, results
				msg["provider_specific_fields"] = psf
			}
			if u, ok := resp["usage"].(map[string]any); ok && round > 1 {
				for k, v := range usage {
					u[k] = int64(v)
				}
			}
			final, _ := json.Marshal(resp)
			if stop != "" {
				st.w.Header().Set(mcpLoopStopHeader, stop)
			}
			st.w.Header().Set("X-Stllm-Mcp-Rounds", strconv.Itoa(round))
			if !wantStream {
				relaySub(st.w, sub, final)
				return
			}
			stream, err := convert.SynthesizeStream(core.FormatOpenAI, final, wantUsage)
			if err != nil {
				relaySub(st.w, sub, final)
				return
			}
			defer stream.Close()
			for k, vs := range sub.header {
				if strings.HasPrefix(k, "X-") && k != "X-Request-Id" {
					st.w.Header()[k] = vs
				}
			}
			sw := newSSEWriter(st.w)
			sw.start()
			for {
				ev, rerr := stream.Recv()
				if rerr != nil || sw.write(ev) != nil {
					break
				}
			}
			sw.done()
			return
		}
		messages = append(messages, msg)
		for _, tc := range toolCalls {
			call, _ := tc.(map[string]any)
			fn, _ := call["function"].(map[string]any)
			name, _ := fn["name"].(string)
			args, _ := fn["arguments"].(string)
			id, _ := call["id"].(string)
			res, ce := g.callTool(ctx, inj.caller, name, json.RawMessage(args))
			text, _ := mcpToolText(res, ce)
			calls = append(calls, call)
			results = append(results, map[string]any{"tool_call_id": id, "name": name, "result": text})
			messages = append(messages, map[string]any{"role": "tool", "tool_call_id": id, "content": text})
		}
	}
}

// ---------------------------------------------------------------- /v1/responses

func (g *mcpGateway) responsesLoop(st *state, inj *mcpInjected) {
	a := g.a
	cfg := st.cfg
	ctx, cancel := context.WithTimeout(st.r.Context(), cfg.MCP.ToolLoopTimeout.D())
	defer cancel()
	wantStream, _ := st.body["stream"].(bool)
	body := shallowCopy(st.body)
	body["stream"] = false
	var input []any
	switch in := body["input"].(type) {
	case string:
		input = []any{map[string]any{"type": "message", "role": "user", "content": in}}
	case []any:
		input = append([]any(nil), in...)
	}

	listTools := make([]any, 0, len(inj.order))
	for _, name := range inj.order {
		v := inj.tools[name]
		listTools = append(listTools, map[string]any{"name": name, "description": v.desc, "input_schema": v.tool.InputSchema, "annotations": nil})
	}
	extra := []any{map[string]any{"id": newID("mcpl_"), "type": "mcp_list_tools", "server_label": inj.label, "tools": listTools}}
	usage := map[string]float64{}
	stop := ""
	for round := 1; ; round++ {
		body["input"] = input
		sub := a.subRequest(ctx, st.r, round, a.handleResponses, body)
		raw := sub.body.Bytes()
		resp, ok := decodeJSON(raw)
		if sub.status != http.StatusOK || !ok {
			relaySub(st.w, sub, raw)
			return
		}
		addUsage(usage, resp["usage"], "input_tokens", "output_tokens", "total_tokens")
		output, _ := resp["output"].([]any)
		var fcalls []map[string]any
		run := false
		for _, item := range output {
			if m, _ := item.(map[string]any); m["type"] == "function_call" {
				fcalls = append(fcalls, m)
			}
		}
		run = len(fcalls) > 0
		for _, fc := range fcalls {
			name, _ := fc["name"].(string)
			run = run && inj.tools[name] != nil
		}
		switch {
		case run && round > cfg.MCP.MaxToolIterations:
			stop = "max_iterations"
		case run && ctx.Err() != nil:
			stop = "timeout"
		}
		if !run || stop != "" {
			resp["output"] = append(extra, output...)
			resp["tools"] = inj.original
			if u, ok := resp["usage"].(map[string]any); ok && round > 1 {
				for k, v := range usage {
					u[k] = int64(v)
				}
			}
			final, _ := json.Marshal(resp)
			if stop != "" {
				st.w.Header().Set(mcpLoopStopHeader, stop)
			}
			st.w.Header().Set("X-Stllm-Mcp-Rounds", strconv.Itoa(round))
			if !wantStream {
				relaySub(st.w, sub, final)
				return
			}
			for k, vs := range sub.header {
				if strings.HasPrefix(k, "X-") && k != "X-Request-Id" {
					st.w.Header()[k] = vs
				}
			}
			writeResponsesEvents(st.w, resp)
			return
		}
		input = append(input, output...)
		for _, fc := range fcalls {
			name, _ := fc["name"].(string)
			args, _ := fc["arguments"].(string)
			callID, _ := fc["call_id"].(string)
			res, ce := g.callTool(ctx, inj.caller, name, json.RawMessage(args))
			text, isErr := mcpToolText(res, ce)
			item := map[string]any{"id": newID("mcp_"), "type": "mcp_call", "server_label": inj.label, "name": name, "arguments": args, "output": text, "error": nil}
			if isErr {
				item["output"], item["error"] = nil, text
			}
			extra = append(extra, item)
			input = append(input, map[string]any{"type": "function_call_output", "call_id": callID, "output": text})
		}
	}
}

// writeResponsesEvents streams a finished Responses object as the event sequence a streaming client expects:
// created / in_progress, each output item (with its text as one delta), completed.
func writeResponsesEvents(w http.ResponseWriter, resp map[string]any) {
	sw := newSSEWriter(w)
	sw.start()
	seq := 0
	emit := func(typ string, fields map[string]any) bool {
		fields["type"], fields["sequence_number"] = typ, seq
		seq++
		b, err := json.Marshal(fields)
		return err == nil && sw.write(core.StreamEvent{Event: typ, Data: b}) == nil
	}
	output, _ := resp["output"].([]any)
	opening := shallowCopy(resp)
	opening["status"], opening["output"] = "in_progress", []any{}
	delete(opening, "usage")
	if !emit("response.created", map[string]any{"response": opening}) || !emit("response.in_progress", map[string]any{"response": opening}) {
		return
	}
	for i, it := range output {
		item, _ := it.(map[string]any)
		if !emit("response.output_item.added", map[string]any{"output_index": i, "item": item}) {
			return
		}
		if item["type"] == "message" {
			parts, _ := item["content"].([]any)
			for j, p := range parts {
				part, _ := p.(map[string]any)
				text, isText := part["text"].(string)
				if part["type"] != "output_text" || !isText {
					continue
				}
				base := map[string]any{"item_id": item["id"], "output_index": i, "content_index": j}
				with := func(k string, v any) map[string]any {
					m := shallowCopy(base)
					m[k] = v
					return m
				}
				empty := shallowCopy(part)
				empty["text"] = ""
				if !emit("response.content_part.added", with("part", empty)) || !emit("response.output_text.delta", with("delta", text)) ||
					!emit("response.output_text.done", with("text", text)) || !emit("response.content_part.done", with("part", part)) {
					return
				}
			}
		}
		if !emit("response.output_item.done", map[string]any{"output_index": i, "item": item}) {
			return
		}
	}
	emit("response.completed", map[string]any{"response": resp})
}
