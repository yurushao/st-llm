package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"stllm/internal/auth"
	"stllm/internal/core"
	"stllm/internal/mcp"
)

// The gateway's own MCP server endpoint: Streamable HTTP at /mcp, /mcp/<servers> and /<server>/mcp.
//
// Protocol revisions served (see internal/mcp): the handshake era 2024-11-05 … 2025-11-25 (initialize,
// optional Mcp-Session-Id, MCP-Protocol-Version) and the stateless 2026-07-28 revision (per-request _meta,
// Mcp-Method / Mcp-Name headers, server/discover). The era is chosen per request by how the client opens: a
// request carrying the stateless _meta is served statelessly, anything else by the handshake rules.
//
// Capabilities: tools always; prompts and resources when at least one upstream the caller may use them on
// declares them (see mcp_content.go). Every response is a single application/json body (the transport allows a server
// to answer a POST with JSON instead of an SSE stream); GET (server-initiated stream) answers 405; DELETE ends
// a session. JSON-RPC batches (legal only in 2025-03-26) are refused.

const (
	mcpServerName    = "stllm-mcp-gateway"
	mcpMaxBody       = 4 << 20
	mcpInstructions  = "Tools, prompts and resources from several MCP servers are exposed through this gateway. Tool and prompt names are namespaced as <server>-<name>; resource URIs as mcpgw://<server>/<original uri>."
	mcpSessionErrMsg = "Session not found or expired: send a new initialize request without Mcp-Session-Id"
)

// registerMCP adds the MCP gateway routes. Called once while the route table is built.
func (a *App) registerMCP(mux *routeMux) {
	if a.cfg.Load().MCP.Disabled {
		return
	}
	g := a.mcpInit()
	if g == nil {
		return
	}
	for _, m := range []string{"POST", "GET", "DELETE"} {
		mux.HandleFunc(m+" /mcp", g.handleMCP)
		mux.HandleFunc(m+" /mcp/{servers...}", g.handleMCP)
	}
	mux.HandleFunc("GET /mcp-rest/tools/list", g.restToolsList)
	mux.HandleFunc("POST /mcp-rest/tools/call", g.restToolsCall)
	g.registerAdmin(mux)
}

// mcpPathAlias serves LiteLLM's /<server>/mcp spelling by rewriting it to /mcp/<server>. It only acts on
// paths no registered route owns, so it can never shadow (or be shadowed into) another endpoint.
func (a *App) mcpPathAlias(mux *routeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p := strings.TrimSuffix(r.URL.Path, "/"); a.mcpgw != nil && strings.HasSuffix(p, "/mcp") {
			seg := strings.TrimPrefix(strings.TrimSuffix(p, "/mcp"), "/")
			if seg != "" && !strings.Contains(seg, "/") {
				if _, pattern := mux.Handler(r); pattern == "" {
					r2 := r.Clone(r.Context())
					r2.URL.Path, r2.URL.RawPath = "/mcp/"+seg, ""
					mux.ServeHTTP(w, r2)
					return
				}
			}
		}
		mux.ServeHTTP(w, r)
	})
}

// originAllowed implements the transport's DNS-rebinding protection: a request that carries an Origin header
// is served only when that origin is explicitly allowed (mcp_settings.allowed_origins or server.cors_origins).
//
// The gateway's "own" origin gets no free pass: under DNS rebinding the attacker's page reaches the gateway
// with Origin and Host both naming the attacker's domain, so "Origin matches Host" proves nothing, and the
// gateway cannot know its public names. A browser cannot forge Origin, so the allow-list is what holds.
// Requests without Origin (every non-browser MCP client) are not affected. Independently of this check no
// request is served without an explicit credential: the endpoint honours no cookie or other ambient authority.
func (g *mcpGateway) originAllowed(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	cfg := g.a.cfg.Load()
	for _, list := range [][]string{cfg.MCP.AllowedOrigins, cfg.Server.CORSOrigins} {
		for _, o := range list {
			if o == "*" || strings.EqualFold(o, origin) {
				return true
			}
		}
	}
	return false
}

func writeMCP(w http.ResponseWriter, status int, m *mcp.Message) {
	m.JSONRPC = "2.0"
	b, err := json.Marshal(m)
	if err != nil {
		status, b = http.StatusInternalServerError, []byte(`{"jsonrpc":"2.0","error":{"code":-32603,"message":"Internal error"}}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func writeMCPErr(w http.ResponseWriter, status int, id json.RawMessage, code int, msg string, data any) {
	writeMCP(w, status, &mcp.Message{ID: id, Error: mcp.NewRPCError(code, msg, data)})
}

func mcpResult(id json.RawMessage, v any) *mcp.Message {
	raw, _ := json.Marshal(v)
	return &mcp.Message{ID: id, Result: raw}
}

// mcpOwner is the stable identifier a session is bound to.
func mcpOwner(id *auth.Identity) string {
	switch {
	case id.IsMaster:
		return "master"
	case id.KeyHash != "":
		return "key:" + id.KeyHash
	}
	return "user:" + id.UserID + "|team:" + id.TeamID
}

func pathServers(r *http.Request) []string {
	v := strings.Trim(r.PathValue("servers"), "/")
	if v == "" {
		return nil
	}
	// "/mcp/a,b" selects several servers; anything after a further slash is not a server name.
	if i := strings.IndexByte(v, '/'); i >= 0 {
		v = v[:i]
	}
	return strings.Split(v, ",")
}

func (g *mcpGateway) handleMCP(w http.ResponseWriter, r *http.Request) {
	if !g.originAllowed(r) {
		writeMCPErr(w, http.StatusForbidden, nil, mcp.CodeInvalidRequest, "Origin not allowed", nil)
		return
	}
	switch r.Method {
	case http.MethodPost:
		g.mcpPost(w, r)
	case http.MethodDelete:
		id, ok := g.mcpAuth(w, r)
		if !ok {
			return
		}
		sid := r.Header.Get(mcp.HeaderSessionID)
		switch {
		case sid == "":
			writeMCPErr(w, http.StatusBadRequest, nil, mcp.CodeInvalidRequest, "Missing Mcp-Session-Id", nil)
		case !g.signer.Revoke(sid, mcpOwner(id), time.Now()):
			writeMCPErr(w, http.StatusNotFound, nil, mcp.CodeInvalidRequest, mcpSessionErrMsg, nil)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	default:
		// The gateway offers no server-initiated stream.
		w.Header().Set("Allow", "POST, DELETE")
		writeMCPErr(w, http.StatusMethodNotAllowed, nil, mcp.CodeInvalidRequest, "Method not allowed: this endpoint offers no SSE stream", nil)
	}
}

// mcpAuth authenticates; on failure the error is written in a form both MCP clients and plain HTTP clients read.
func (g *mcpGateway) mcpAuth(w http.ResponseWriter, r *http.Request) (*auth.Identity, bool) {
	id, aerr := g.a.mcpAuthenticate(r)
	if aerr == nil {
		return id, true
	}
	if aerr.Status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="stllm"`)
	}
	if aerr.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int((aerr.RetryAfter+time.Second-1)/time.Second)))
	}
	status := aerr.Status
	if status < 400 || status > 599 {
		status = http.StatusInternalServerError
	}
	writeMCPErr(w, status, nil, mcp.CodeInvalidRequest, aerr.Message, map[string]any{"code": aerr.Code})
	return nil, false
}

func acceptsJSON(r *http.Request) bool {
	vals := r.Header.Values("Accept")
	if len(vals) == 0 {
		return true
	}
	for _, v := range vals {
		for _, part := range strings.Split(v, ",") {
			mt, _, _ := mime.ParseMediaType(strings.TrimSpace(part))
			if mt == "application/json" || mt == "*/*" || mt == "application/*" {
				return true
			}
		}
	}
	return false
}

func (g *mcpGateway) mcpPost(w http.ResponseWriter, r *http.Request) {
	if ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); ct != "application/json" {
		writeMCPErr(w, http.StatusUnsupportedMediaType, nil, mcp.CodeInvalidRequest, "Content-Type must be application/json", nil)
		return
	}
	if !acceptsJSON(r) {
		writeMCPErr(w, http.StatusNotAcceptable, nil, mcp.CodeInvalidRequest, "Accept must include application/json", nil)
		return
	}
	id, ok := g.mcpAuth(w, r)
	if !ok {
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, mcpMaxBody))
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeMCPErr(w, http.StatusRequestEntityTooLarge, nil, mcp.CodeInvalidRequest, "Request body too large", nil)
		} else {
			writeMCPErr(w, http.StatusBadRequest, nil, mcp.CodeParseError, "Parse error", nil)
		}
		return
	}
	raw = bytes.TrimSpace(raw)
	if len(raw) > 0 && raw[0] == '[' {
		writeMCPErr(w, http.StatusBadRequest, nil, mcp.CodeInvalidRequest, "JSON-RPC batches are not supported", nil)
		return
	}
	var m mcp.Message
	if err := json.Unmarshal(raw, &m); err != nil {
		writeMCPErr(w, http.StatusBadRequest, nil, mcp.CodeParseError, "Parse error", nil)
		return
	}
	if m.JSONRPC != "2.0" {
		writeMCPErr(w, http.StatusBadRequest, nil, mcp.CodeInvalidRequest, `Invalid Request: "jsonrpc" must be "2.0"`, nil)
		return
	}
	owner := mcpOwner(id)
	sid := r.Header.Get(mcp.HeaderSessionID)

	// Responses and notifications are acknowledged with 202 and no body.
	if m.Method == "" || !m.HasID() {
		if m.Method == "" && !m.IsResponse() {
			writeMCPErr(w, http.StatusBadRequest, nil, mcp.CodeInvalidRequest, "Invalid Request", nil)
			return
		}
		if m.Method == "notifications/cancelled" {
			var p struct {
				RequestID json.RawMessage `json:"requestId"`
			}
			if json.Unmarshal(m.Params, &p) == nil && len(p.RequestID) > 0 {
				if cancel, found := g.inflight.Load(inflightKey(owner, sid, p.RequestID)); found {
					cancel.(context.CancelFunc)()
				}
			}
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if !mcp.ValidID(m.ID) {
		writeMCPErr(w, http.StatusBadRequest, nil, mcp.CodeInvalidRequest, "Invalid Request: id must be a string or an integer", nil)
		return
	}

	var meta struct {
		Meta map[string]json.RawMessage `json:"_meta"`
	}
	if len(m.Params) > 0 {
		_ = json.Unmarshal(m.Params, &meta)
	}
	if v, modern := meta.Meta[mcp.MetaProtocolVersion]; modern {
		g.serveModern(w, r, id, &m, v, meta.Meta)
		return
	}
	g.serveLegacy(w, r, id, &m, owner, sid)
}

func inflightKey(owner, sid string, reqID json.RawMessage) string {
	return owner + "\x00" + sid + "\x00" + string(bytes.TrimSpace(reqID))
}

// ---------------------------------------------------------------- handshake era

func (g *mcpGateway) serveLegacy(w http.ResponseWriter, r *http.Request, id *auth.Identity, m *mcp.Message, owner, sid string) {
	now := time.Now()
	if m.Method == "initialize" {
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if err := json.Unmarshal(m.Params, &p); err != nil || p.ProtocolVersion == "" {
			writeMCPErr(w, http.StatusOK, m.ID, mcp.CodeInvalidParams, "Invalid params: protocolVersion is required", nil)
			return
		}
		// Version negotiation: the requested revision when the gateway speaks it, otherwise the newest
		// handshake-era revision (the client disconnects if it cannot speak that one).
		version := p.ProtocolVersion
		if !mcp.IsLegacyVersion(version) {
			version = mcp.VersionLatestLegacy
		}
		// What is declared depends on the caller: prompts / resources only when a server it may use has them.
		caps := mcp.Caps{Tools: true}
		if c, cerr := g.caller(r, id, pathServers(r)); cerr == nil {
			caps = g.advertised(r.Context(), c)
		} else {
			g.a.log.Error("MCP 权限解析失败", "request_id", reqID(r), "err", cerr.Error())
		}
		w.Header().Set(mcp.HeaderSessionID, g.signer.Issue(owner, version, now))
		writeMCP(w, http.StatusOK, mcpResult(m.ID, map[string]any{
			"protocolVersion": version,
			"capabilities":    capabilitiesWire(caps, true),
			"serverInfo":      map[string]any{"name": mcpServerName, "title": "stllm MCP Gateway", "version": Version},
			"instructions":    mcpInstructions,
		}))
		return
	}
	// A session id is optional (the gateway keeps no per-session state), but one that is presented must be a
	// live session of this very caller: 404 tells the client to initialise again.
	version := mcp.VersionAssumed
	if sid != "" {
		v, ok := g.signer.Verify(sid, owner, now)
		if !ok {
			writeMCPErr(w, http.StatusNotFound, m.ID, mcp.CodeInvalidRequest, mcpSessionErrMsg, nil)
			return
		}
		version = v
	}
	if pv := r.Header.Get(mcp.HeaderProtocolVersion); pv != "" {
		if !mcp.IsLegacyVersion(pv) {
			writeMCPErr(w, http.StatusBadRequest, m.ID, mcp.CodeInvalidRequest, "Unsupported MCP-Protocol-Version",
				map[string]any{"supported": mcp.SupportedVersions(), "requested": truncate(pv, 32)})
			return
		}
		version = pv
	}
	_ = version // every handshake-era revision is served identically for the tools capability
	switch m.Method {
	case "ping":
		writeMCP(w, http.StatusOK, mcpResult(m.ID, map[string]any{}))
	case "tools/list":
		c, ok := g.mcpCaller(w, r, id, m.ID)
		if !ok {
			return
		}
		res, rerr := g.toolsPage(r.Context(), c, m.Params)
		if rerr != nil {
			writeMCP(w, http.StatusOK, &mcp.Message{ID: m.ID, Error: rerr})
			return
		}
		writeMCP(w, http.StatusOK, mcpResult(m.ID, res))
	case "tools/call":
		c, ok := g.mcpCaller(w, r, id, m.ID)
		if !ok {
			return
		}
		res, rerr := g.rpcCall(r.Context(), c, m, inflightKey(owner, sid, m.ID))
		if rerr != nil {
			writeMCP(w, http.StatusOK, &mcp.Message{ID: m.ID, Error: rerr})
			return
		}
		writeMCP(w, http.StatusOK, mcpResult(m.ID, res.Wire(false)))
	case "prompts/list", "prompts/get", "resources/list", "resources/templates/list", "resources/read":
		c, ok := g.mcpCaller(w, r, id, m.ID)
		if !ok {
			return
		}
		res, rerr, known := g.rpcContent(r.Context(), c, m, false)
		switch {
		case !known:
			writeMCPErr(w, http.StatusOK, m.ID, mcp.CodeMethodNotFound, "Method not found", nil)
		case rerr != nil:
			writeMCP(w, http.StatusOK, &mcp.Message{ID: m.ID, Error: rerr})
		default:
			writeMCP(w, http.StatusOK, mcpResult(m.ID, res))
		}
	default:
		// Includes resources/subscribe and completion/complete: capabilities the gateway does not declare.
		writeMCPErr(w, http.StatusOK, m.ID, mcp.CodeMethodNotFound, "Method not found", nil)
	}
}

func (g *mcpGateway) mcpCaller(w http.ResponseWriter, r *http.Request, id *auth.Identity, rpcID json.RawMessage) (*mcpCaller, bool) {
	c, err := g.caller(r, id, pathServers(r))
	if err != nil {
		g.a.log.Error("MCP 权限解析失败", "request_id", reqID(r), "err", err.Error())
		writeMCPErr(w, http.StatusServiceUnavailable, rpcID, mcp.CodeInternalError, "Internal error", nil)
		return nil, false
	}
	return c, true
}

// toolsPage serves tools/list with cursor pagination over the caller's (sorted) aggregate list.
func (g *mcpGateway) toolsPage(ctx context.Context, c *mcpCaller, params json.RawMessage) (map[string]any, *mcp.RPCError) {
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
	tools := g.listTools(ctx, c)
	if offset > len(tools) {
		return nil, mcp.NewRPCError(mcp.CodeInvalidParams, "Invalid cursor", nil)
	}
	end := len(tools)
	if size := g.a.cfg.Load().MCP.ToolsPageSize; offset+size < end {
		end = offset + size
	}
	out := make([]map[string]any, 0, end-offset)
	for i := offset; i < end; i++ {
		out = append(out, tools[i].wire())
	}
	res := map[string]any{"tools": out}
	if end < len(tools) {
		res["nextCursor"] = base64.RawURLEncoding.EncodeToString([]byte("o:" + strconv.Itoa(end)))
	}
	return res, nil
}

// rpcCall serves tools/call. The call is registered so a notifications/cancelled from the same caller (and
// session) can stop it.
func (g *mcpGateway) rpcCall(ctx context.Context, c *mcpCaller, m *mcp.Message, key string) (*mcp.CallResult, *mcp.RPCError) {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(m.Params, &p); err != nil || p.Name == "" {
		return nil, mcp.NewRPCError(mcp.CodeInvalidParams, "Invalid params: name is required", nil)
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if _, dup := g.inflight.LoadOrStore(key, cancel); !dup {
		defer g.inflight.Delete(key)
	}
	res, ce := g.callTool(cctx, c, p.Name, p.Arguments)
	if ce != nil {
		return ce.rpcOutcome()
	}
	return res, nil
}

// ---------------------------------------------------------------- stateless revision (2026-07-28)

func (g *mcpGateway) serveModern(w http.ResponseWriter, r *http.Request, id *auth.Identity, m *mcp.Message, rawVersion json.RawMessage, meta map[string]json.RawMessage) {
	var version string
	_ = json.Unmarshal(rawVersion, &version)
	if version != mcp.VersionModern {
		writeMCPErr(w, http.StatusBadRequest, m.ID, mcp.CodeUnsupportedVersion, "Unsupported protocol version",
			map[string]any{"supported": []string{mcp.VersionModern}, "requested": truncate(version, 32)})
		return
	}
	// The request metadata is mirrored in headers; a mismatch (or a missing header) is rejected.
	// Mcp-Name mirrors params.name of tools/call and prompts/get, and params.uri of resources/read.
	name, named := "", false
	switch m.Method {
	case "tools/call", "prompts/get", "resources/read":
		var p struct {
			Name string `json:"name"`
			URI  string `json:"uri"`
		}
		_ = json.Unmarshal(m.Params, &p)
		if name, named = p.Name, true; m.Method == "resources/read" {
			name = p.URI
		}
	}
	hdrName, okName := mcp.DecodeHeaderValue(r.Header.Get(mcp.HeaderName))
	if r.Header.Get(mcp.HeaderProtocolVersion) != version || r.Header.Get(mcp.HeaderMethod) != m.Method ||
		(named && (!okName || hdrName != name)) {
		writeMCPErr(w, http.StatusBadRequest, m.ID, mcp.CodeHeaderMismatch,
			"Header mismatch: MCP-Protocol-Version, Mcp-Method and Mcp-Name must match the request body", nil)
		return
	}
	if _, ok := meta[mcp.MetaClientCapabilities]; !ok {
		writeMCPErr(w, http.StatusBadRequest, m.ID, mcp.CodeInvalidParams, "Invalid params: _meta is missing "+mcp.MetaClientCapabilities, nil)
		return
	}
	ttl := g.a.cfg.Load().MCP.ToolsCacheTTL.D().Milliseconds()
	switch m.Method {
	case "server/discover":
		caps := mcp.Caps{Tools: true}
		if c, cerr := g.caller(r, id, pathServers(r)); cerr == nil {
			caps = g.advertised(r.Context(), c)
		} else {
			g.a.log.Error("MCP 权限解析失败", "request_id", reqID(r), "err", cerr.Error())
		}
		writeMCP(w, http.StatusOK, mcpResult(m.ID, map[string]any{
			"resultType": "complete", "supportedVersions": mcp.SupportedVersions(),
			"capabilities": capabilitiesWire(caps, false),
			"_meta":        map[string]any{mcp.MetaServerInfo: map[string]any{"name": mcpServerName, "version": Version}},
			"instructions": mcpInstructions, "ttlMs": ttl, "cacheScope": "private",
		}))
	case "tools/list":
		c, ok := g.mcpCaller(w, r, id, m.ID)
		if !ok {
			return
		}
		res, rerr := g.toolsPage(r.Context(), c, m.Params)
		if rerr != nil {
			writeMCP(w, http.StatusBadRequest, &mcp.Message{ID: m.ID, Error: rerr})
			return
		}
		// The list depends on the caller's permissions: it must not be shared between callers.
		res["resultType"], res["ttlMs"], res["cacheScope"] = "complete", ttl, "private"
		writeMCP(w, http.StatusOK, mcpResult(m.ID, res))
	case "tools/call":
		c, ok := g.mcpCaller(w, r, id, m.ID)
		if !ok {
			return
		}
		// Closing the response stream is the cancellation signal of this revision: the request context covers it.
		res, rerr := g.rpcCall(r.Context(), c, m, inflightKey(mcpOwner(id), "", m.ID))
		if rerr != nil {
			writeMCP(w, http.StatusOK, &mcp.Message{ID: m.ID, Error: rerr})
			return
		}
		writeMCP(w, http.StatusOK, mcpResult(m.ID, res.Wire(true)))
	case "prompts/list", "prompts/get", "resources/list", "resources/templates/list", "resources/read":
		c, ok := g.mcpCaller(w, r, id, m.ID)
		if !ok {
			return
		}
		res, rerr, known := g.rpcContent(r.Context(), c, m, true)
		if !known {
			writeMCPErr(w, http.StatusNotFound, m.ID, mcp.CodeMethodNotFound, "Method not found", nil)
			return
		}
		if rerr != nil {
			status := http.StatusOK
			if strings.HasSuffix(m.Method, "/list") {
				status = http.StatusBadRequest // like tools/list: a list can only fail on its params
			}
			writeMCP(w, status, &mcp.Message{ID: m.ID, Error: rerr})
			return
		}
		writeMCP(w, http.StatusOK, mcpResult(m.ID, res))
	default:
		// initialize, ping and the other handshake-era methods do not exist in this revision.
		writeMCPErr(w, http.StatusNotFound, m.ID, mcp.CodeMethodNotFound, "Method not found", nil)
	}
}

// ---------------------------------------------------------------- REST bridge (/mcp-rest)

// writeRESTErr renders an error of the REST bridge. The body carries both the gateway's usual error object
// and LiteLLM's {"detail": {"error", "message"}} shape.
func writeRESTErr(w http.ResponseWriter, status int, code, msg string, retryAfter time.Duration) {
	if retryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int((retryAfter+time.Second-1)/time.Second)))
	}
	writeJSON(w, status, map[string]any{
		"error":  map[string]any{"message": msg, "type": code, "code": code, "param": nil},
		"detail": map[string]any{"error": code, "message": msg},
	})
}

func (g *mcpGateway) restAuth(w http.ResponseWriter, r *http.Request) (*auth.Identity, bool) {
	id, aerr := g.a.mcpAuthenticate(r)
	if aerr != nil {
		writeErr(w, r, aerr, core.FormatOpenAI)
		return nil, false
	}
	return id, true
}

func (g *mcpGateway) restCaller(w http.ResponseWriter, r *http.Request, id *auth.Identity, serverRef string) (*mcpCaller, bool) {
	var scope []string
	if serverRef != "" {
		scope = []string{serverRef}
	}
	c, err := g.caller(r, id, scope)
	if err != nil {
		g.a.log.Error("MCP 权限解析失败", "request_id", reqID(r), "err", err.Error())
		writeErr(w, r, core.NewError(http.StatusServiceUnavailable, core.CodeInternal, "权限信息暂时不可用"), core.FormatOpenAI)
		return nil, false
	}
	return c, true
}

// restToolsList is GET /mcp-rest/tools/list[?server_id=]: the caller's tools, each with the server it comes from.
func (g *mcpGateway) restToolsList(w http.ResponseWriter, r *http.Request) {
	id, ok := g.restAuth(w, r)
	if !ok {
		return
	}
	c, ok := g.restCaller(w, r, id, r.URL.Query().Get("server_id"))
	if !ok {
		return
	}
	if lerr := g.listLimit(r.Context(), c); lerr != nil {
		writeRESTErr(w, lerr.Status, lerr.Code, lerr.Message, lerr.RetryAfter)
		return
	}
	tools := g.listTools(r.Context(), c)
	out := make([]map[string]any, 0, len(tools))
	for i := range tools {
		t := tools[i].wire()
		info := map[string]any{}
		for k, v := range tools[i].srv.rec.MCPInfo {
			info[k] = v
		}
		info["server_id"], info["alias"] = tools[i].srv.rec.ID, tools[i].srv.rec.Alias
		if _, has := info["server_name"]; !has {
			info["server_name"] = tools[i].srv.rec.Name
		}
		t["mcp_info"] = info
		out = append(out, t)
	}
	writeJSON(w, http.StatusOK, map[string]any{"tools": out, "error": nil, "message": "Successfully retrieved tools"})
}

// restToolsCall is POST /mcp-rest/tools/call {name, arguments, server_id?}.
func (g *mcpGateway) restToolsCall(w http.ResponseWriter, r *http.Request) {
	id, ok := g.restAuth(w, r)
	if !ok {
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, mcpMaxBody))
	var body struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
		ServerID  string          `json:"server_id"`
	}
	if err != nil || json.Unmarshal(raw, &body) != nil || body.Name == "" {
		writeRESTErr(w, http.StatusBadRequest, core.CodeInvalidRequest, "请求体必须是 {name, arguments, server_id?}", 0)
		return
	}
	c, ok := g.restCaller(w, r, id, body.ServerID)
	if !ok {
		return
	}
	name := body.Name
	if body.ServerID != "" {
		// With server_id the tool may be named without its prefix.
		if s := c.access.sn.resolve(body.ServerID); s != nil && !strings.HasPrefix(strings.ToLower(name), strings.ToLower(s.rec.Alias)+mcpToolSeparator) {
			name = s.publicName(name)
		}
	}
	res, ce := g.callTool(r.Context(), c, name, body.Arguments)
	if ce == nil {
		writeJSON(w, http.StatusOK, res.Wire(false))
		return
	}
	switch ce.kind {
	case "unknown_tool":
		// LiteLLM's refusal shape. Unknown and not-allowed are deliberately the same answer.
		writeRESTErr(w, http.StatusForbidden, "access_denied", "The key is not allowed to call this tool, or the tool does not exist: "+truncate(body.Name, 200), 0)
	default:
		writeRESTErr(w, ce.err.Status, ce.err.Code, ce.err.Message, ce.err.RetryAfter)
	}
}
