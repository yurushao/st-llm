package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"stllm/internal/auth"
	"stllm/internal/core"
	"stllm/internal/guardrail"
	"stllm/internal/mcp"
	"stllm/internal/ratelimit"
)

// mcpCaller is one authenticated MCP caller for the duration of a request.
type mcpCaller struct {
	id     *auth.Identity
	access *mcpAccess
	// scope narrows the request to some servers (a /mcp/<servers> path or the x-mcp-servers header); nil means
	// every server the caller reaches. A name the caller may not use (or that does not exist) selects nothing.
	scope map[string]bool
	// creds are the upstream request headers the caller supplied per server (x-mcp-<alias>-<header>).
	creds map[string]http.Header

	ip, ua string
	reqID  string
	calls  int // tools/call counter of this request (log ids)
}

// mcpToken extracts the gateway credential of an MCP request. LiteLLM clients send it as x-litellm-api-key
// so that Authorization stays free for the upstream; the data plane's usual headers work too.
func mcpToken(r *http.Request) string {
	for _, h := range []string{"X-Litellm-Api-Key", "X-Stllm-Api-Key"} {
		if v := strings.TrimSpace(r.Header.Get(h)); v != "" {
			if len(v) > 7 && strings.EqualFold(v[:7], "Bearer ") {
				return strings.TrimSpace(v[7:])
			}
			return v
		}
	}
	return bearer(r)
}

// mcpAuthenticate authenticates an MCP request with the data plane's authenticator (same throttle for
// repeated invalid credentials).
func (a *App) mcpAuthenticate(r *http.Request) (*auth.Identity, *core.Error) {
	if tok := mcpToken(r); tok != bearer(r) {
		r2 := r.Clone(r.Context())
		r2.Header.Set("Authorization", "Bearer "+tok)
		return a.authenticate(r2)
	}
	return a.authenticate(r)
}

// caller builds the request-scoped view of an authenticated MCP caller. pathServers are server names taken
// from the URL path.
func (g *mcpGateway) caller(r *http.Request, id *auth.Identity, pathServers []string) (*mcpCaller, error) {
	ac, err := g.access(r.Context(), id)
	if err != nil {
		return nil, err
	}
	c := &mcpCaller{id: id, access: ac, ip: clientIP(r), ua: truncate(r.UserAgent(), 200), reqID: reqID(r)}
	names := append([]string(nil), pathServers...)
	for _, h := range []string{"X-Mcp-Servers", "X-Mcp-Access-Groups"} {
		for _, v := range r.Header.Values(h) {
			names = append(names, strings.Split(v, ",")...)
		}
	}
	if len(names) > 64 {
		names = names[:64]
	}
	for _, n := range names {
		if n = strings.TrimSpace(n); n == "" {
			continue
		}
		if c.scope == nil {
			c.scope = map[string]bool{}
		}
		if s := ac.sn.resolve(n); s != nil {
			c.scope[s.rec.ID] = true
		}
		for _, s := range ac.sn.byGroup[n] {
			c.scope[s.rec.ID] = true
		}
	}
	c.creds = g.callerCreds(r, ac.sn)
	return c, nil
}

// callerCreds collects the per-server upstream headers a caller sent as x-mcp-<alias>-<header>. Only
// "authorization" and the headers the server's operator listed in extra_headers are accepted; the gateway
// credential itself is never forwarded, even when a client put it there by mistake.
func (g *mcpGateway) callerCreds(r *http.Request, sn *mcpSnapshot) map[string]http.Header {
	var out map[string]http.Header
	own := mcpToken(r)
	for name, vals := range r.Header {
		lower := strings.ToLower(name)
		rest, ok := strings.CutPrefix(lower, "x-mcp-")
		if !ok || len(vals) == 0 {
			continue
		}
		alias, hname, ok := strings.Cut(rest, mcpToolSeparator)
		if !ok || hname == "" {
			continue
		}
		s := sn.byAlias[alias]
		if s == nil || mcpReservedHeader(hname) || (hname != "authorization" && !s.extraHeaders[hname]) {
			continue
		}
		v := vals[0]
		if !validHeader(hname, v) || (own != "" && strings.Contains(v, own)) {
			continue
		}
		if out == nil {
			out = map[string]http.Header{}
		}
		if out[s.rec.ID] == nil {
			out[s.rec.ID] = http.Header{}
		}
		out[s.rec.ID].Set(hname, v)
	}
	return out
}

func (c *mcpCaller) inScope(s *mcpServer) bool { return c.scope == nil || c.scope[s.rec.ID] }

// servers lists the servers this request may use.
func (c *mcpCaller) servers() []*mcpServer {
	var out []*mcpServer
	for _, s := range c.access.servers() {
		if c.inScope(s) {
			out = append(out, s)
		}
	}
	return out
}

// listLimit charges a tools/list against the caller's request limits when the caller supplied upstream
// credentials: every new credential makes the gateway open an upstream session and fetch the list, so such
// requests must not be free. (Without caller credentials the list comes from the shared, cached session.)
func (g *mcpGateway) listLimit(ctx context.Context, c *mcpCaller) *core.Error {
	if len(c.creds) == 0 {
		return nil
	}
	limits := g.a.mcpLimits(c.id)
	if len(limits) == 0 {
		return nil
	}
	t, err := g.a.limiter.Acquire(ctx, limits, 0)
	if err != nil {
		return core.AsError(err)
	}
	t.Release(0)
	return nil
}

// mcpToolView is one tool as a caller sees it.
type mcpToolView struct {
	srv  *mcpServer
	tool mcp.Tool
	name string // namespaced public name
	desc string
}

func (v *mcpToolView) wire() map[string]any { return v.tool.Wire(v.name, v.desc) }

// listTools aggregates the tools of every server the caller may use, namespaced and filtered: what the
// caller may not call is simply absent. Servers that fail to answer are left out (they do not fail the list).
func (g *mcpGateway) listTools(ctx context.Context, c *mcpCaller) []mcpToolView {
	servers := c.servers()
	if len(servers) == 0 {
		return nil
	}
	lists := make([][]mcp.Tool, len(servers))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for i, s := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			tools, err := g.pool.ListTools(ctx, s.rec.ID, c.creds[s.rec.ID])
			if err != nil {
				if k := mcp.ErrorKind(err); k != "cooldown" && k != "cancelled" {
					g.a.log.Warn("获取 MCP 工具列表失败", "server", s.rec.Alias, "kind", k, "err", mcp.SafeError(err))
				}
				return
			}
			lists[i] = tools
		}()
	}
	wg.Wait()
	var out []mcpToolView
	for i, s := range servers {
		_, allowed := c.access.serverTools(s)
		for _, t := range lists[i] {
			if !s.toolAllowed(t.Name) || (allowed != nil && !allowed[t.Name]) {
				continue
			}
			desc := t.Description
			if d := s.rec.ToolDescriptions[t.Name]; d != "" {
				desc = d
			}
			out = append(out, mcpToolView{srv: s, tool: t, name: s.publicName(t.Name), desc: desc})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// mcpCallErr is a refused or failed tools/call.
type mcpCallErr struct {
	// kind: unknown_tool (also every refusal for lack of permission), invalid_arguments, rate_limited, budget,
	// blocked (guardrail), upstream_rpc (the upstream's own JSON-RPC error), upstream, internal.
	kind string
	err  *core.Error   // HTTP rendering for the REST bridge and the spend log
	rpc  *mcp.RPCError // set for upstream_rpc
}

func mcpUnknownTool(name string) *mcpCallErr {
	// One answer for "no such tool", "no such server" and "not allowed": a caller cannot probe what exists.
	return &mcpCallErr{kind: "unknown_tool", err: core.NewError(http.StatusNotFound, core.CodeNotFound, "Unknown tool: "+truncate(name, 200))}
}

// resolveTool maps a namespaced tool name to its server. Every way of failing is the same unknown-tool error.
func (g *mcpGateway) resolveTool(ctx context.Context, c *mcpCaller, public string) (*mcpServer, string, *mcpCallErr) {
	alias, tool, ok := strings.Cut(public, mcpToolSeparator)
	if !ok || alias == "" || tool == "" {
		return nil, "", mcpUnknownTool(public)
	}
	s := c.access.sn.byAlias[strings.ToLower(alias)]
	if s == nil || !c.inScope(s) || !c.access.toolAllowed(s, tool) {
		return nil, "", mcpUnknownTool(public)
	}
	// The tool must exist upstream. Checking the (cached) list here keeps "unknown" and "not allowed"
	// indistinguishable whatever wording the upstream uses for its own unknown-tool error, and spares it calls
	// for names it never offered.
	tools, err := g.pool.ListTools(ctx, s.rec.ID, c.creds[s.rec.ID])
	if err != nil {
		return s, tool, g.upstreamErr(s, err)
	}
	for i := range tools {
		if tools[i].Name == tool {
			return s, tool, nil
		}
	}
	return nil, "", mcpUnknownTool(public)
}

func (g *mcpGateway) upstreamErr(s *mcpServer, err error) *mcpCallErr {
	var re *mcp.RPCError
	if errors.As(err, &re) {
		return &mcpCallErr{kind: "upstream_rpc", rpc: &mcp.RPCError{Code: re.Code, Message: truncate(re.Message, 500)},
			err: &core.Error{Status: http.StatusBadGateway, Code: core.CodeUpstreamError, Message: "MCP 服务返回错误: " + truncate(re.Message, 300), Upstream: true}}
	}
	kind := mcp.ErrorKind(err)
	e := &core.Error{Status: http.StatusBadGateway, Code: core.CodeUpstreamError, Upstream: true, Cause: errors.New(mcp.SafeError(err))}
	switch kind {
	case "cooldown":
		e.Status, e.Code, e.Message = http.StatusServiceUnavailable, core.CodeNoDeployment, "MCP 服务 "+s.rec.Alias+" 暂时不可用 (连续失败后冷却中), 请稍后重试"
		var cd *mcp.CooldownError
		if errors.As(err, &cd) {
			e.RetryAfter = time.Until(cd.Until)
		}
	case "timeout":
		e.Status, e.Code, e.Message = http.StatusGatewayTimeout, core.CodeUpstreamTimeout, "MCP 服务 "+s.rec.Alias+" 响应超时"
	case "cancelled":
		e.Status, e.Code, e.Message, e.Upstream = 499, core.CodeInvalidRequest, "客户端已取消请求", false
	case "auth":
		e.Message = "MCP 服务 " + s.rec.Alias + " 拒绝了凭证 (upstream rejected the credentials)"
	case "too_large":
		e.Message = "MCP 服务 " + s.rec.Alias + " 的响应超过大小上限"
	default:
		e.Message = "MCP 服务 " + s.rec.Alias + " 调用失败 (" + kind + ")"
	}
	return &mcpCallErr{kind: "upstream", err: e}
}

// mcpLimits are the rate-limit scopes of a tools/call: the same key / team / organization / gateway buckets
// LLM requests draw on, so tool calls count against a key's RPM.
func (a *App) mcpLimits(id *auth.Identity) []ratelimit.Limit {
	rl := a.cfg.Load().RateLimit
	var limits []ratelimit.Limit
	if !id.IsMaster {
		rpm := id.RPM
		if rpm == 0 {
			rpm = rl.DefaultRPM
		}
		if rpm > 0 || id.MaxParallel > 0 {
			limits = append(limits, ratelimit.Limit{Scope: "key:" + id.KeyHash, RPM: rpm, MaxParallel: id.MaxParallel})
		}
		if id.TeamID != "" && id.TeamRPM > 0 {
			limits = append(limits, ratelimit.Limit{Scope: "team:" + id.TeamID, RPM: id.TeamRPM})
		}
		if id.OrgID != "" && id.OrgRPM > 0 {
			limits = append(limits, ratelimit.Limit{Scope: "org:" + id.OrgID, RPM: id.OrgRPM})
		}
	}
	if rl.GlobalRPM > 0 {
		limits = append(limits, ratelimit.Limit{Scope: "global", RPM: rl.GlobalRPM})
	}
	return limits
}

// mapJSONStrings applies fn to every string value of a decoded JSON document (object keys are left alone).
func mapJSONStrings(v any, fn func(string) string) any {
	switch t := v.(type) {
	case string:
		return fn(t)
	case map[string]any:
		for k, e := range t {
			t[k] = mapJSONStrings(e, fn)
		}
	case []any:
		for i, e := range t {
			t[i] = mapJSONStrings(e, fn)
		}
	}
	return v
}

// callTool runs one tools/call through the whole pipeline and records it. The returned result is what the
// caller may see (guardrails applied); a non-nil *mcpCallErr means the call was refused or failed.
func (g *mcpGateway) callTool(ctx context.Context, c *mcpCaller, public string, rawArgs json.RawMessage) (*mcp.CallResult, *mcpCallErr) {
	a := g.a
	cfg := a.cfg.Load()
	start := time.Now()
	c.calls++
	// Each call gets its own log id: the HTTP request id may be chosen by the client (X-Request-Id), and rows
	// are deduplicated on the id, so reusing it must not be a way to make calls disappear from the log and the
	// bill. The request id stays searchable through the row's response id.
	log := core.SpendLog{
		RequestID: newID("mcp-"), ResponseID: c.reqID, StartTime: start, Endpoint: endpointMCPToolCall, Provider: mcpProvider,
		KeyHash: c.id.KeyHash, KeyAlias: c.id.KeyAlias, TeamID: c.id.TeamID, UserID: c.id.UserID,
		ClientIP: c.ip, UserAgent: c.ua, ModelGroup: "mcp/" + truncate(public, 120),
	}
	var cost float64
	var ticket ratelimit.Ticket
	finish := func(res *mcp.CallResult, ce *mcpCallErr) (*mcp.CallResult, *mcpCallErr) {
		if ticket != nil {
			ticket.Release(0)
		}
		log.EndTime = time.Now()
		log.Day = start.In(a.loc).Format("2006-01-02")
		log.LatencyMs = log.EndTime.Sub(start).Milliseconds()
		switch {
		case ce != nil:
			if log.Status == "" {
				log.Status = "failure"
				if ce.err.Status == 499 {
					log.Status = "cancelled"
				}
			}
			log.HTTPStatus, log.ErrorCode, log.ErrorMessage = ce.err.Status, ce.err.Code, truncate(ce.err.Message, 500)
			cost = 0
		case log.Status == "":
			log.Status, log.HTTPStatus = "success", http.StatusOK
			if res != nil && res.IsError && log.ErrorCode == "" {
				// The tool ran and reported its own failure: the call is billed, the row says what happened.
				log.ErrorCode = "mcp_tool_error"
			}
		}
		log.Cost = cost
		if cost > 0 && !c.id.IsMaster {
			a.auth.AddSpend(c.id, cost)
		}
		log.SkipUserSpend = c.id.SkipUserSpend()
		log.Charges = c.id.Charges()
		a.metrics.ObserveRequest(&log)
		a.recorder.Record(&log)
		return res, ce
	}

	// Rate limits come first, so that probing for tool names is limited like any other use of the key.
	if limits := a.mcpLimits(c.id); len(limits) > 0 {
		t, err := a.limiter.Acquire(ctx, limits, 0)
		if err != nil {
			e := core.AsError(err)
			if e.Status == http.StatusTooManyRequests {
				a.metrics.RateLimited("key")
			}
			return finish(nil, &mcpCallErr{kind: "rate_limited", err: e})
		}
		ticket = t
	}
	s, tool, ce := g.resolveTool(ctx, c, public)
	if s != nil {
		log.ModelGroup, log.DeploymentID, log.UpstreamModel = "mcp/"+s.rec.Alias, s.rec.ID, tool
	}
	if ce != nil {
		if ce.kind == "upstream" {
			g.alertFailure(s, ce)
		}
		return finish(nil, ce)
	}

	// arguments: a JSON object (or absent)
	args := map[string]any{}
	if trimmed := bytes.TrimSpace(rawArgs); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&args); err != nil || args == nil {
			return finish(nil, &mcpCallErr{kind: "invalid_arguments", err: core.ErrBadRequest("tools/call 的 arguments 必须是 JSON 对象")})
		}
	}

	if s.rec.CostPerCall > 0 {
		if err := a.auth.CheckBudget(ctx, c.id); err != nil {
			return finish(nil, &mcpCallErr{kind: "budget", err: budgetError(err)})
		}
	}

	guards, gerr := a.guardsFor(c.id)
	if gerr != nil { // a guardrail policy cannot be honoured: fail closed
		return finish(nil, &mcpCallErr{kind: "blocked", err: gerr})
	}
	note := func(v guardrail.Verdict) {
		if v.Masked > 0 {
			a.metrics.GuardrailEvent("mask", "mask")
		}
		for _, h := range v.Hits {
			a.metrics.GuardrailEvent(h.Guardrail, "hit")
		}
	}
	blocked := func(v guardrail.Verdict, stage string) *mcpCallErr {
		a.metrics.GuardrailEvent(v.Guardrail, "block")
		a.alerter.Notify(core.Alert{
			Type: "guardrail", Level: "warn", Title: "内容护栏拦截了一次 MCP 工具调用",
			Body:      fmt.Sprintf("护栏: %s\n类别: %s\n阶段: %s\n密钥: %s\n工具: %s", v.Guardrail, v.Category, stage, c.id.KeyAlias, public),
			DedupeKey: "guardrail:" + v.Guardrail + ":" + c.id.KeyHash,
		})
		msg := "工具参数触发了内容安全策略, 调用已被拦截 (Content blocked by guardrail, mode pre_mcp_call)"
		if stage == "result" {
			msg = "工具返回内容触发了内容安全策略, 已被拦截 (tool result blocked by guardrail)"
		}
		log.Status = "blocked"
		return &mcpCallErr{kind: "blocked", err: core.NewError(http.StatusBadRequest, core.CodeContentPolicy, msg)}
	}
	// tool_permission: an MCP tools/call is a tool call. The tool is judged under its public name
	// ("<server>-<tool>") with the arguments as the caller sent them; a deny rule for its bare name or for its
	// server refuses it too. A guardrail of either stage applies, and "rewrite" has nothing to rewrite here —
	// the call is refused.
	if guards.HasToolAny() {
		ref := guardrail.ToolRef{Name: public, Type: "mcp", IsCall: true, Args: string(bytes.TrimSpace(rawArgs)),
			Alt: []string{s.rec.Alias + mcpToolSeparator + tool}, DenyAlt: []string{tool, s.rec.Alias}}
		if ref.Args == "" || ref.Args == "null" {
			ref.Args = "{}"
		}
		if tv := guards.CheckToolsAnyStage([]guardrail.ToolRef{ref}); !tv.Allowed() {
			d := tv.Denied[0]
			a.metrics.GuardrailEvent(d.Guardrail, "block")
			a.alerter.Notify(core.Alert{
				Type: "guardrail", Level: "warn", Title: "工具权限护栏拦截了一次 MCP 工具调用",
				Body:      fmt.Sprintf("护栏: %s\n规则: %s\n密钥: %s\n工具: %s", d.Guardrail, d.RuleID, c.id.KeyAlias, public),
				DedupeKey: "guardrail:" + d.Guardrail + ":" + c.id.KeyHash,
			})
			log.Status = "blocked"
			return finish(nil, &mcpCallErr{kind: "blocked", err: toolDeniedError(&tv)})
		}
	}
	if guards.HasInput() && !cfg.MCP.SkipArgumentGuardrails {
		var verdicts []guardrail.Verdict
		mapJSONStrings(args, func(text string) string {
			if text == "" {
				return text
			}
			out, v := guards.CheckInput(ctx, text)
			verdicts = append(verdicts, v)
			return out
		})
		v := guardrail.MergeVerdicts(verdicts...)
		note(v)
		if v.Blocked {
			return finish(nil, blocked(v, "arguments"))
		}
	}
	sent, err := json.Marshal(args)
	if err != nil {
		return finish(nil, &mcpCallErr{kind: "internal", err: core.ErrInternal("网关内部错误", err)})
	}
	if cfg.General.StorePrompts {
		log.RequestBody = truncate(string(sent), cfg.General.MaxPromptLogKB<<10)
	}

	res, err := g.pool.CallTool(ctx, s.rec.ID, tool, sent, c.creds[s.rec.ID])
	if err != nil {
		ce := g.upstreamErr(s, err)
		if ce.kind == "upstream" {
			g.alertFailure(s, ce)
		}
		if ce.kind == "upstream_rpc" && guards.HasOutput() && !cfg.MCP.SkipResultGuardrails {
			// The upstream's error text is untrusted content too.
			masked, v := guards.CheckOutput(ctx, ce.rpc.Message)
			note(v)
			if ce.rpc.Message = masked; v.Blocked {
				ce.rpc.Message = "upstream error (message withheld by a content guardrail)"
			}
		}
		return finish(nil, ce)
	}
	cost = s.rec.CostPerCall // the upstream ran the tool

	// The result is untrusted content on its way into a model's context: cap it, then run the output guardrails.
	wire, _ := json.Marshal(res.Wire(false))
	if s.maxResult > 0 && len(wire) > s.maxResult {
		log.Status, log.HTTPStatus, log.ErrorCode = "failure", http.StatusBadGateway, "mcp_result_too_large"
		log.ErrorMessage = "tool result exceeds the configured size limit"
		res = mcp.ErrorResult(fmt.Sprintf("工具返回内容超过网关允许的大小上限 (%d KB), 已被丢弃 (tool result exceeds the configured size limit)", s.maxResult>>10))
		return finish(res, nil)
	}
	if guards.HasToolResultChecks() && !cfg.MCP.SkipResultGuardrails {
		var verdicts []guardrail.Verdict
		check := func(text string) string {
			if text == "" {
				return text
			}
			out, v := guards.CheckToolResult(ctx, guardrail.OriginTool, text)
			verdicts = append(verdicts, v)
			return out
		}
		for _, item := range res.Content {
			switch item["type"] {
			case "text":
				if t, ok := item["text"].(string); ok {
					item["text"] = check(t)
				}
			case "resource":
				if rsrc, ok := item["resource"].(map[string]any); ok {
					if t, ok := rsrc["text"].(string); ok {
						rsrc["text"] = check(t)
					}
				}
			}
		}
		if res.HasStruct {
			res.Structured = mapJSONStrings(res.Structured, check)
		}
		v := guardrail.MergeVerdicts(verdicts...)
		note(v)
		if v.Blocked {
			ce := blocked(v, "result")
			log.ErrorCode, log.ErrorMessage, log.HTTPStatus = ce.err.Code, ce.err.Message, http.StatusOK
			// The upstream ran the tool (billed); the content is withheld.
			return finish(mcp.ErrorResult(ce.err.Message), nil)
		}
	}
	if cfg.General.StorePrompts {
		if b, merr := json.Marshal(res.Wire(false)); merr == nil {
			log.ResponseBody = truncate(string(b), cfg.General.MaxPromptLogKB<<10)
		}
	}
	return finish(res, nil)
}

func (g *mcpGateway) alertFailure(s *mcpServer, ce *mcpCallErr) {
	if s == nil || ce.err.Status == 499 || ce.err.Code == core.CodeNoDeployment {
		return // caller went away / already alerted when the cooldown started
	}
	g.a.alerter.Notify(core.Alert{
		Type: "failure", Level: "error", Title: fmt.Sprintf("MCP 服务 %s 调用失败", s.rec.Alias),
		Body: fmt.Sprintf("状态码: %d\n错误: %s", ce.err.Status, truncate(ce.err.Message, 300)), DedupeKey: "mcp-failure:" + s.rec.ID,
	})
}

// rpcOutcome renders a failed call for a JSON-RPC client: protocol-level problems are JSON-RPC errors;
// everything a model could act on (rate limit, budget, guardrail, upstream outage) is a tool result with
// isError, as the specification asks for execution errors.
func (ce *mcpCallErr) rpcOutcome() (*mcp.CallResult, *mcp.RPCError) {
	switch ce.kind {
	case "unknown_tool":
		return nil, mcp.NewRPCError(mcp.CodeInvalidParams, ce.err.Message, nil)
	case "invalid_arguments":
		return nil, mcp.NewRPCError(mcp.CodeInvalidParams, "Invalid arguments: arguments must be an object", nil)
	case "upstream_rpc":
		return nil, ce.rpc
	case "internal":
		return nil, mcp.NewRPCError(mcp.CodeInternalError, "Internal error", nil)
	}
	msg := ce.err.Message
	if ce.err.RetryAfter > 0 {
		msg += " (retry after " + strconv.Itoa(int((ce.err.RetryAfter+time.Second-1)/time.Second)) + "s)"
	}
	return mcp.ErrorResult(msg), nil
}
