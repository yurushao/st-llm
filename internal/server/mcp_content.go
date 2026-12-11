package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"stllm/internal/core"
	"stllm/internal/guardrail"
	"stllm/internal/mcp"
	"stllm/internal/ratelimit"
)

// Prompts and resources through the gateway.
//
// Aggregation and namespacing mirror the tools:
//
//   - a prompt "<name>" of server <alias> is exposed as "<alias>-<name>";
//   - a resource "<uri>" of server <alias> is exposed as "mcpgw://<alias>/<uri>" (the upstream URI follows the
//     prefix verbatim), and so is every resource template — the prefix is literal text, so a client expanding
//     the template produces a URI the gateway can route. URIs inside results (resource contents, embedded
//     resources and resource links of prompt messages) are rewritten the same way, so a client can read them
//     back through the gateway.
//
// Access control is mcp_perms.go's content rule; what a caller may not use is absent from the lists, and
// asking for it is answered exactly like asking for something that does not exist.
//
// prompts/get and resources/read are governed like tools/call, minus billing: they count against the
// caller's request limits, prompt arguments pass the input guardrails, returned text passes the output
// guardrails (resources are untrusted content on their way into a model's context; text delivered as a
// base64 blob of a textual media type is decoded and checked too), results are size-capped, and every
// request writes a spend-log row (endpoint mcp_prompt_get / mcp_resource_read, cost 0).
//
// Not proxied: resources/subscribe (the capability is not declared), completion/complete, and
// input_required results of the stateless revision (they need client capabilities the gateway lacks).

const (
	endpointMCPPromptGet    = "mcp_prompt_get"
	endpointMCPResourceRead = "mcp_resource_read"

	// mcpResourceScheme is the URI scheme of resources as the gateway exposes them.
	mcpResourceScheme = "mcpgw"

	// mcpCapsWait bounds how long initialize / server/discover waits for upstreams that were never contacted
	// to declare their capabilities.
	mcpCapsWait = 5 * time.Second
)

func (s *mcpServer) publicURI(uri string) string {
	return mcpResourceScheme + "://" + s.rec.Alias + "/" + uri
}

// splitPublicURI splits "mcpgw://<alias>/<upstream uri>".
func splitPublicURI(public string) (alias, uri string, ok bool) {
	rest, ok := strings.CutPrefix(public, mcpResourceScheme+"://")
	if !ok && len(public) > len(mcpResourceScheme)+3 && strings.EqualFold(public[:len(mcpResourceScheme)+3], mcpResourceScheme+"://") {
		rest, ok = public[len(mcpResourceScheme)+3:], true // schemes are case-insensitive
	}
	if !ok {
		return "", "", false
	}
	alias, uri, ok = strings.Cut(rest, "/")
	if !ok || alias == "" || !mcp.ValidURI(uri) {
		return "", "", false
	}
	return alias, uri, true
}

// forEachServer runs fn for every server concurrently (bounded) and returns the results in server order.
func forEachServer[T any](servers []*mcpServer, fn func(*mcpServer) T) []T {
	out := make([]T, len(servers))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for i, s := range servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			out[i] = fn(s)
		}()
	}
	wg.Wait()
	return out
}

// advertised reports which capabilities the gateway declares to this caller: tools always, prompts /
// resources only when at least one server the caller may use them on declares them.
func (g *mcpGateway) advertised(ctx context.Context, c *mcpCaller) mcp.Caps {
	out := mcp.Caps{Tools: true}
	type want struct {
		s                  *mcpServer
		prompts, resources bool
	}
	var servers []*mcpServer
	wants := map[string]want{}
	for _, s := range c.servers() {
		w := want{s: s, prompts: c.access.content(s, mcpKindPrompt) != nil, resources: c.access.content(s, mcpKindResource) != nil}
		if w.prompts || w.resources {
			servers = append(servers, s)
			wants[s.rec.ID] = w
		}
	}
	if len(servers) == 0 {
		return out
	}
	cctx, cancel := context.WithTimeout(ctx, mcpCapsWait)
	defer cancel()
	caps := forEachServer(servers, func(s *mcpServer) mcp.Caps {
		cp, err := g.pool.Capabilities(cctx, s.rec.ID, c.creds[s.rec.ID])
		if err != nil {
			if k := mcp.ErrorKind(err); k != "cooldown" && k != "cancelled" {
				g.a.log.Warn("获取 MCP 服务能力失败", "server", s.rec.Alias, "kind", k, "err", mcp.SafeError(err))
			}
		}
		return cp
	})
	for i, s := range servers {
		w := wants[s.rec.ID]
		out.Prompts = out.Prompts || (w.prompts && caps[i].Prompts)
		out.Resources = out.Resources || (w.resources && caps[i].Resources)
	}
	return out
}

// capabilitiesWire renders the capability object of initialize (legacy) or server/discover.
func capabilitiesWire(caps mcp.Caps, legacy bool) map[string]any {
	listChanged := map[string]any{}
	if legacy {
		listChanged = map[string]any{"listChanged": false}
	}
	out := map[string]any{"tools": listChanged}
	if caps.Prompts {
		out["prompts"] = listChanged
	}
	if caps.Resources {
		res := map[string]any{}
		if legacy {
			res = map[string]any{"listChanged": false, "subscribe": false}
		}
		out["resources"] = res
	}
	return out
}

// contentServers lists the servers whose prompts / resources the caller may use, with their rules.
func (c *mcpCaller) contentServers(kind string) ([]*mcpServer, []*mcpContentRule) {
	var servers []*mcpServer
	var rules []*mcpContentRule
	for _, s := range c.servers() {
		if r := c.access.content(s, kind); r != nil {
			servers, rules = append(servers, s), append(rules, r)
		}
	}
	return servers, rules
}

func (g *mcpGateway) listWarn(what string, s *mcpServer, err error) {
	if k := mcp.ErrorKind(err); k != "cooldown" && k != "cancelled" {
		g.a.log.Warn("获取 MCP "+what+"失败", "server", s.rec.Alias, "kind", k, "err", mcp.SafeError(err))
	}
}

// listPrompts aggregates the prompts the caller may use, namespaced and sorted. Servers that fail to answer
// are left out.
func (g *mcpGateway) listPrompts(ctx context.Context, c *mcpCaller) []map[string]any {
	servers, rules := c.contentServers(mcpKindPrompt)
	lists := forEachServer(servers, func(s *mcpServer) []mcp.Prompt {
		l, err := g.pool.ListPrompts(ctx, s.rec.ID, c.creds[s.rec.ID])
		if err != nil {
			g.listWarn("提示词列表", s, err)
		}
		return l
	})
	out := []map[string]any{}
	for i, s := range servers {
		for _, p := range lists[i] {
			if rules[i].allows(p.Name) {
				out = append(out, p.Wire(s.publicName(p.Name)))
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i]["name"].(string) < out[j]["name"].(string) })
	return out
}

func (g *mcpGateway) listResources(ctx context.Context, c *mcpCaller) []map[string]any {
	servers, rules := c.contentServers(mcpKindResource)
	lists := forEachServer(servers, func(s *mcpServer) []mcp.Resource {
		l, err := g.pool.ListResources(ctx, s.rec.ID, c.creds[s.rec.ID])
		if err != nil {
			g.listWarn("资源列表", s, err)
		}
		return l
	})
	out := []map[string]any{}
	for i, s := range servers {
		for _, r := range lists[i] {
			if rules[i].allows(r.URI) {
				out = append(out, r.Wire(s.publicURI(r.URI)))
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i]["uri"].(string) < out[j]["uri"].(string) })
	return out
}

func (g *mcpGateway) listResourceTemplates(ctx context.Context, c *mcpCaller) []map[string]any {
	servers, rules := c.contentServers(mcpKindResource)
	lists := forEachServer(servers, func(s *mcpServer) []mcp.ResourceTemplate {
		l, err := g.pool.ListResourceTemplates(ctx, s.rec.ID, c.creds[s.rec.ID])
		if err != nil {
			g.listWarn("资源模板列表", s, err)
		}
		return l
	})
	out := []map[string]any{}
	for i, s := range servers {
		for _, t := range lists[i] {
			if rules[i].allowsTemplate(t.URITemplate) {
				out = append(out, t.Wire(s.publicURI(t.URITemplate)))
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i]["uriTemplate"].(string) < out[j]["uriTemplate"].(string) })
	return out
}

// contentPage serves one of the aggregate lists with the same cursor pagination as tools/list.
func (g *mcpGateway) contentPage(ctx context.Context, c *mcpCaller, params json.RawMessage, field string,
	list func(context.Context, *mcpCaller) []map[string]any) (map[string]any, *mcp.RPCError) {
	var p struct {
		Cursor *string `json:"cursor"`
	}
	if len(params) > 0 {
		if err := json.Unmarshal(params, &p); err != nil {
			return nil, mcp.NewRPCError(mcp.CodeInvalidParams, "Invalid params", nil)
		}
	}
	offset := 0
	if p.Cursor != nil {
		b, err := base64.RawURLEncoding.DecodeString(*p.Cursor)
		n, perr := strconv.Atoi(strings.TrimPrefix(string(b), "o:"))
		if err != nil || perr != nil || !strings.HasPrefix(string(b), "o:") || n <= 0 {
			return nil, mcp.NewRPCError(mcp.CodeInvalidParams, "Invalid cursor", nil)
		}
		offset = n
	}
	if rerr := g.listLimit(ctx, c); rerr != nil {
		return nil, mcp.NewRPCError(mcp.CodeInvalidRequest, rerr.Message, nil)
	}
	items := list(ctx, c)
	if offset > len(items) {
		return nil, mcp.NewRPCError(mcp.CodeInvalidParams, "Invalid cursor", nil)
	}
	end := len(items)
	if size := g.a.cfg.Load().MCP.ToolsPageSize; offset+size < end {
		end = offset + size
	}
	res := map[string]any{field: items[offset:end]}
	if end < len(items) {
		res["nextCursor"] = base64.RawURLEncoding.EncodeToString([]byte("o:" + strconv.Itoa(end)))
	}
	return res, nil
}

// ---------------------------------------------------------------- prompts/get and resources/read

// mcpReadOp is the governed pipeline shared by prompts/get and resources/read: request limits, the spend
// log, guardrail bookkeeping and the mapping of upstream failures.
type mcpReadOp struct {
	g      *mcpGateway
	c      *mcpCaller
	log    core.SpendLog
	start  time.Time
	ticket ratelimit.Ticket
	guards *guardrail.Set
	what   string // for alerts: "提示词 <name>" / "资源 <uri>"
}

func (g *mcpGateway) newReadOp(c *mcpCaller, endpoint, public string) *mcpReadOp {
	start := time.Now()
	c.calls++
	return &mcpReadOp{g: g, c: c, start: start, what: truncate(public, 200), log: core.SpendLog{
		RequestID: newID("mcp-"), ResponseID: c.reqID, StartTime: start, Endpoint: endpoint, Provider: mcpProvider,
		KeyHash: c.id.KeyHash, KeyAlias: c.id.KeyAlias, TeamID: c.id.TeamID, UserID: c.id.UserID,
		ClientIP: c.ip, UserAgent: c.ua, ModelGroup: "mcp/" + truncate(public, 120),
	}}
}

// admit applies the caller's request limits (the same buckets as tools/call and LLM requests).
func (op *mcpReadOp) admit(ctx context.Context) *mcpCallErr {
	a := op.g.a
	if limits := a.mcpLimits(op.c.id); len(limits) > 0 {
		t, err := a.limiter.Acquire(ctx, limits, 0)
		if err != nil {
			e := core.AsError(err)
			if e.Status == http.StatusTooManyRequests {
				a.metrics.RateLimited("key")
			}
			return &mcpCallErr{kind: "rate_limited", err: e}
		}
		op.ticket = t
	}
	guards, gerr := a.guardsFor(op.c.id)
	if gerr != nil { // a guardrail policy cannot be honoured: fail closed
		return &mcpCallErr{kind: "blocked", err: gerr}
	}
	op.guards = guards
	return nil
}

func (op *mcpReadOp) target(s *mcpServer, item string) {
	op.log.ModelGroup, op.log.DeploymentID, op.log.UpstreamModel = "mcp/"+s.rec.Alias, s.rec.ID, truncate(item, 200)
}

func (op *mcpReadOp) note(v guardrail.Verdict) {
	a := op.g.a
	if v.Masked > 0 {
		a.metrics.GuardrailEvent("mask", "mask")
	}
	for _, h := range v.Hits {
		a.metrics.GuardrailEvent(h.Guardrail, "hit")
	}
}

func (op *mcpReadOp) blocked(v guardrail.Verdict, stage string) *mcpCallErr {
	a := op.g.a
	a.metrics.GuardrailEvent(v.Guardrail, "block")
	a.alerter.Notify(core.Alert{
		Type: "guardrail", Level: "warn", Title: "内容护栏拦截了一次 MCP 请求",
		Body:      fmt.Sprintf("护栏: %s\n类别: %s\n阶段: %s\n密钥: %s\n对象: %s", v.Guardrail, v.Category, stage, op.c.id.KeyAlias, op.what),
		DedupeKey: "guardrail:" + v.Guardrail + ":" + op.c.id.KeyHash,
	})
	msg := "提示词参数触发了内容安全策略, 请求已被拦截 (prompt arguments blocked by guardrail)"
	if stage == "result" {
		msg = "返回内容触发了内容安全策略, 已被拦截 (content blocked by guardrail)"
	}
	op.log.Status = "blocked"
	return &mcpCallErr{kind: "blocked", err: core.NewError(http.StatusBadRequest, core.CodeContentPolicy, msg)}
}

// upstream maps a failed upstream request; the upstream's own error text is untrusted and passes the output
// guardrails like any other content.
func (op *mcpReadOp) upstream(ctx context.Context, s *mcpServer, err error) *mcpCallErr {
	ce := op.g.upstreamErr(s, err)
	if ce.kind == "upstream" {
		op.g.alertFailure(s, ce)
	}
	if ce.kind == "upstream_rpc" && op.guards.HasOutput() && !op.g.a.cfg.Load().MCP.SkipResultGuardrails {
		masked, v := op.guards.CheckOutput(ctx, ce.rpc.Message)
		op.note(v)
		if ce.rpc.Message = masked; v.Blocked {
			ce.rpc.Message = "upstream error (message withheld by a content guardrail)"
		}
	}
	return ce
}

// finish writes the spend-log row.
func (op *mcpReadOp) finish(ce *mcpCallErr, body any) {
	a := op.g.a
	if op.ticket != nil {
		op.ticket.Release(0)
	}
	log := &op.log
	log.EndTime = time.Now()
	log.Day = op.start.In(a.loc).Format("2006-01-02")
	log.LatencyMs = log.EndTime.Sub(op.start).Milliseconds()
	if ce != nil {
		if log.Status == "" {
			log.Status = "failure"
			if ce.err.Status == 499 {
				log.Status = "cancelled"
			}
		}
		log.HTTPStatus, log.ErrorCode, log.ErrorMessage = ce.err.Status, ce.err.Code, truncate(ce.err.Message, 500)
	} else {
		log.Status, log.HTTPStatus = "success", http.StatusOK
		if cfg := a.cfg.Load(); cfg.General.StorePrompts && body != nil {
			if b, err := json.Marshal(body); err == nil {
				log.ResponseBody = truncate(string(b), cfg.General.MaxPromptLogKB<<10)
			}
		}
	}
	log.SkipUserSpend = op.c.id.SkipUserSpend()
	log.Charges = op.c.id.Charges()
	a.metrics.ObserveRequest(log)
	a.recorder.Record(log)
}

func mcpNotFound(kind, name string) *mcpCallErr {
	msg := "Unknown prompt: " + truncate(name, 200)
	if kind == mcpKindResource {
		msg = "Resource not found"
	}
	// One answer for "does not exist", "no such server" and "not allowed".
	return &mcpCallErr{kind: "not_found", err: core.NewError(http.StatusNotFound, core.CodeNotFound, msg)}
}

func mcpTooLarge(s *mcpServer) *mcpCallErr {
	e := core.NewError(http.StatusBadGateway, "mcp_result_too_large",
		fmt.Sprintf("返回内容超过网关允许的大小上限 (%d KB), 已被丢弃 (result exceeds the configured size limit)", s.maxResult>>10))
	return &mcpCallErr{kind: "too_large", err: e}
}

// textualMime reports whether a media type is text a model would read (so a blob of it is worth decoding
// for the guardrails).
func textualMime(m string) bool {
	m = strings.ToLower(strings.TrimSpace(strings.SplitN(m, ";", 2)[0]))
	switch {
	case m == "", strings.HasPrefix(m, "text/"), strings.HasSuffix(m, "+json"), strings.HasSuffix(m, "+xml"):
		return true
	}
	switch m {
	case "application/json", "application/xml", "application/yaml", "application/x-yaml", "application/javascript",
		"application/sql", "application/x-ndjson", "application/toml", "application/x-sh":
		return true
	}
	return false
}

// guardContents runs the output guardrails over one resource-contents object in place: its text, or its
// blob when that is text in disguise.
func guardContents(item map[string]any, check func(string) string) {
	if t, ok := item["text"].(string); ok {
		item["text"] = check(t)
		return
	}
	b, ok := item["blob"].(string)
	mime, _ := item["mimeType"].(string)
	if !ok || !textualMime(mime) {
		return
	}
	raw, err := base64.StdEncoding.DecodeString(b)
	if err != nil {
		if raw, err = base64.RawStdEncoding.DecodeString(b); err != nil {
			return
		}
	}
	if !utf8.Valid(raw) || bytes.IndexByte(raw, 0) >= 0 {
		return
	}
	if out := check(string(raw)); out != string(raw) {
		item["blob"] = base64.StdEncoding.EncodeToString([]byte(out))
	}
}

// getPrompt serves prompts/get for a namespaced prompt name.
func (g *mcpGateway) getPrompt(ctx context.Context, c *mcpCaller, public string, rawArgs json.RawMessage) (*mcp.PromptResult, *mcpCallErr) {
	op := g.newReadOp(c, endpointMCPPromptGet, public)
	res, ce := g.doGetPrompt(ctx, op, public, rawArgs)
	var body any
	if res != nil {
		body = res.Wire(false)
	}
	op.finish(ce, body)
	return res, ce
}

func (g *mcpGateway) doGetPrompt(ctx context.Context, op *mcpReadOp, public string, rawArgs json.RawMessage) (*mcp.PromptResult, *mcpCallErr) {
	c, cfg := op.c, g.a.cfg.Load()
	if ce := op.admit(ctx); ce != nil {
		return nil, ce
	}
	alias, name, ok := strings.Cut(public, mcpToolSeparator)
	if !ok || alias == "" || !mcp.ValidPromptName(name) {
		return nil, mcpNotFound(mcpKindPrompt, public)
	}
	s := c.access.sn.byAlias[strings.ToLower(alias)]
	if s == nil || !c.inScope(s) {
		return nil, mcpNotFound(mcpKindPrompt, public)
	}
	op.target(s, name) // the log row names the server also when the request is refused below
	rule := c.access.content(s, mcpKindPrompt)
	if rule == nil || !rule.allows(name) {
		return nil, mcpNotFound(mcpKindPrompt, public)
	}
	// The prompt must exist upstream: checking the (cached) list keeps "unknown" and "not allowed" the same
	// answer whatever the upstream says about names it never offered.
	prompts, err := g.pool.ListPrompts(ctx, s.rec.ID, c.creds[s.rec.ID])
	if err != nil {
		return nil, op.upstream(ctx, s, err)
	}
	found := false
	for i := range prompts {
		found = found || prompts[i].Name == name
	}
	if !found {
		return nil, mcpNotFound(mcpKindPrompt, public)
	}

	// arguments: an object of strings (or absent)
	args := map[string]string{}
	if trimmed := bytes.TrimSpace(rawArgs); len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		if err := json.Unmarshal(trimmed, &args); err != nil || args == nil {
			return nil, &mcpCallErr{kind: "invalid_arguments", err: core.ErrBadRequest("prompts/get 的 arguments 必须是字符串到字符串的 JSON 对象")}
		}
	}
	if op.guards.HasInput() && !cfg.MCP.SkipArgumentGuardrails {
		var verdicts []guardrail.Verdict
		for k, v := range args {
			if v == "" {
				continue
			}
			out, verdict := op.guards.CheckInput(ctx, v)
			verdicts = append(verdicts, verdict)
			args[k] = out
		}
		v := guardrail.MergeVerdicts(verdicts...)
		op.note(v)
		if v.Blocked {
			return nil, op.blocked(v, "arguments")
		}
	}
	sent, _ := json.Marshal(args)
	if cfg.General.StorePrompts {
		op.log.RequestBody = truncate(string(sent), cfg.General.MaxPromptLogKB<<10)
	}
	res, err := g.pool.GetPrompt(ctx, s.rec.ID, name, sent, c.creds[s.rec.ID])
	if err != nil {
		return nil, op.upstream(ctx, s, err)
	}
	if wire, _ := json.Marshal(res.Wire(false)); s.maxResult > 0 && len(wire) > s.maxResult {
		return nil, mcpTooLarge(s)
	}
	guard := op.guards.HasToolResultChecks() && !cfg.MCP.SkipResultGuardrails
	var verdicts []guardrail.Verdict
	check := func(text string) string {
		if text == "" || !guard {
			return text
		}
		out, v := op.guards.CheckToolResult(ctx, guardrail.OriginTool, text)
		verdicts = append(verdicts, v)
		return out
	}
	res.Description = check(res.Description)
	for _, msg := range res.Messages {
		content, _ := msg["content"].(map[string]any)
		switch content["type"] {
		case "text":
			if t, ok := content["text"].(string); ok {
				content["text"] = check(t)
			}
		case "resource":
			if inner, ok := content["resource"].(map[string]any); ok {
				guardContents(inner, check)
				if u, ok := inner["uri"].(string); ok {
					inner["uri"] = s.publicURI(u)
				}
			}
		case "resource_link":
			if u, ok := content["uri"].(string); ok {
				content["uri"] = s.publicURI(u)
			}
			for _, k := range []string{"name", "title", "description"} {
				if t, ok := content[k].(string); ok {
					content[k] = check(t)
				}
			}
		}
	}
	if v := guardrail.MergeVerdicts(verdicts...); guard {
		op.note(v)
		if v.Blocked {
			return nil, op.blocked(v, "result")
		}
	}
	return res, nil
}

// readResource serves resources/read for a namespaced URI.
func (g *mcpGateway) readResource(ctx context.Context, c *mcpCaller, public string) (*mcp.ReadResult, *mcpCallErr) {
	op := g.newReadOp(c, endpointMCPResourceRead, public)
	res, ce := g.doReadResource(ctx, op, public)
	var body any
	if res != nil {
		body = res.Wire(false)
	}
	op.finish(ce, body)
	return res, ce
}

func (g *mcpGateway) doReadResource(ctx context.Context, op *mcpReadOp, public string) (*mcp.ReadResult, *mcpCallErr) {
	c, cfg := op.c, g.a.cfg.Load()
	if ce := op.admit(ctx); ce != nil {
		return nil, ce
	}
	alias, uri, ok := splitPublicURI(public)
	if !ok {
		return nil, mcpNotFound(mcpKindResource, public)
	}
	s := c.access.sn.byAlias[strings.ToLower(alias)]
	if s == nil || !c.inScope(s) {
		return nil, mcpNotFound(mcpKindResource, public)
	}
	op.target(s, uri)
	rule := c.access.content(s, mcpKindResource)
	if rule == nil || !rule.allows(uri) {
		return nil, mcpNotFound(mcpKindResource, public)
	}
	// Unlike tools and prompts a resource need not be listed (templates), so existence is the upstream's call.
	// A server without the capability is never asked.
	caps, err := g.pool.Capabilities(ctx, s.rec.ID, c.creds[s.rec.ID])
	if err != nil {
		return nil, op.upstream(ctx, s, err)
	}
	if !caps.Resources {
		return nil, mcpNotFound(mcpKindResource, public)
	}
	res, err := g.pool.ReadResource(ctx, s.rec.ID, uri, c.creds[s.rec.ID])
	if err != nil {
		var re *mcp.RPCError
		if errors.As(err, &re) && (re.Code == mcpCodeResourceNotFound || re.Code == mcp.CodeInvalidParams) {
			// The upstream's "no such resource" (-32002 in the handshake era, -32602 in the stateless revision;
			// uri is the only parameter there is to be invalid) becomes the gateway's own answer, so it reads
			// the same as a refusal and carries no upstream text.
			return nil, mcpNotFound(mcpKindResource, public)
		}
		return nil, op.upstream(ctx, s, err)
	}
	if wire, _ := json.Marshal(res.Wire(false)); s.maxResult > 0 && len(wire) > s.maxResult {
		return nil, mcpTooLarge(s)
	}
	guard := op.guards.HasToolResultChecks() && !cfg.MCP.SkipResultGuardrails
	var verdicts []guardrail.Verdict
	check := func(text string) string {
		if text == "" || !guard {
			return text
		}
		out, v := op.guards.CheckToolResult(ctx, guardrail.OriginTool, text)
		verdicts = append(verdicts, v)
		return out
	}
	for _, item := range res.Contents {
		guardContents(item, check)
		if u, ok := item["uri"].(string); ok {
			item["uri"] = s.publicURI(u)
		}
	}
	if v := guardrail.MergeVerdicts(verdicts...); guard {
		op.note(v)
		if v.Blocked {
			return nil, op.blocked(v, "result")
		}
	}
	return res, nil
}

// JSON-RPC codes of the read operations.
const (
	mcpCodeResourceNotFound = -32002 // handshake-era revisions; the stateless revision uses -32602
	mcpCodeGateway          = -32000 // a refusal of the gateway itself (rate limit, guardrail, size cap, upstream outage)
)

// contentRPC renders a failed prompts/get or resources/read as a JSON-RPC error. There is no "isError
// result" for these methods, so everything is an error object; data.code names the gateway's reason.
func (ce *mcpCallErr) contentRPC(kind, requested string, modern bool) *mcp.RPCError {
	switch ce.kind {
	case "not_found":
		if kind == mcpKindResource {
			code := mcpCodeResourceNotFound
			if modern {
				code = mcp.CodeInvalidParams
			}
			return mcp.NewRPCError(code, "Resource not found", map[string]any{"uri": truncate(requested, 2048)})
		}
		return mcp.NewRPCError(mcp.CodeInvalidParams, ce.err.Message, nil)
	case "invalid_arguments":
		return mcp.NewRPCError(mcp.CodeInvalidParams, "Invalid arguments: arguments must be an object of strings", nil)
	case "upstream_rpc":
		e := *ce.rpc
		if modern && e.Code == mcpCodeResourceNotFound {
			e.Code = mcp.CodeInvalidParams // -32002 must not be emitted in the stateless revision
		}
		return &e
	case "internal":
		return mcp.NewRPCError(mcp.CodeInternalError, "Internal error", nil)
	}
	data := map[string]any{"code": ce.err.Code, "status": ce.err.Status}
	if ce.err.RetryAfter > 0 {
		data["retry_after"] = int((ce.err.RetryAfter + time.Second - 1) / time.Second)
	}
	return mcp.NewRPCError(mcpCodeGateway, ce.err.Message, data)
}

// rpcContent serves the five prompt / resource methods for either protocol era. ok is false when the method
// does not exist for this caller: it is not one of the five, or the capability it belongs to is not declared
// to the caller (no server in its reach offers it) — a server answers "Method not found" for capabilities it
// does not have.
func (g *mcpGateway) rpcContent(ctx context.Context, c *mcpCaller, m *mcp.Message, modern bool) (res map[string]any, rerr *mcp.RPCError, ok bool) {
	switch caps := g.advertised(ctx, c); {
	case strings.HasPrefix(m.Method, "prompts/") && !caps.Prompts, strings.HasPrefix(m.Method, "resources/") && !caps.Resources:
		return nil, nil, false
	}
	ttl := g.a.cfg.Load().MCP.ToolsCacheTTL.D().Milliseconds()
	cacheable := func(res map[string]any, rerr *mcp.RPCError) (map[string]any, *mcp.RPCError, bool) {
		if rerr == nil && modern {
			// What a caller sees depends on its permissions: never shareable between callers.
			res["resultType"], res["ttlMs"], res["cacheScope"] = "complete", ttl, "private"
		}
		return res, rerr, true
	}
	switch m.Method {
	case "prompts/list":
		return cacheable(g.contentPage(ctx, c, m.Params, "prompts", g.listPrompts))
	case "resources/list":
		return cacheable(g.contentPage(ctx, c, m.Params, "resources", g.listResources))
	case "resources/templates/list":
		return cacheable(g.contentPage(ctx, c, m.Params, "resourceTemplates", g.listResourceTemplates))
	case "prompts/get":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(m.Params, &p); err != nil || p.Name == "" {
			return nil, mcp.NewRPCError(mcp.CodeInvalidParams, "Invalid params: name is required", nil), true
		}
		out, ce := g.getPrompt(ctx, c, p.Name, p.Arguments)
		if ce != nil {
			return nil, ce.contentRPC(mcpKindPrompt, p.Name, modern), true
		}
		return out.Wire(modern), nil, true
	case "resources/read":
		var p struct {
			URI string `json:"uri"`
		}
		if err := json.Unmarshal(m.Params, &p); err != nil || p.URI == "" {
			return nil, mcp.NewRPCError(mcp.CodeInvalidParams, "Invalid params: uri is required", nil), true
		}
		out, ce := g.readResource(ctx, c, p.URI)
		if ce != nil {
			return nil, ce.contentRPC(mcpKindResource, p.URI, modern), true
		}
		// A resource's content is per caller and may change at any time: not cacheable beyond the request.
		w := out.Wire(modern)
		if modern {
			w["ttlMs"], w["cacheScope"] = 0, "private"
		}
		return w, nil, true
	}
	return nil, nil, false
}
