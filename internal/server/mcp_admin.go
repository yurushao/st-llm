package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"stllm/internal/auth"
	"stllm/internal/config"
	"stllm/internal/core"
	"stllm/internal/mcp"
)

// MCP management API (LiteLLM-compatible paths under /v1/mcp):
//
//	GET    /v1/mcp/server                 list servers (administrators: all; other keys: the ones they reach)
//	GET    /v1/mcp/server/{server_id}     one server
//	GET    /v1/mcp/server/health          health of the servers the caller reaches [?server_ids=a&server_ids=b]
//	POST   /v1/mcp/server                 create            (administrator)
//	PUT    /v1/mcp/server                 partial update    (administrator; absent = keep, null = clear)
//	DELETE /v1/mcp/server/{server_id}     delete            (administrator)
//	POST   /v1/mcp/server/{server_id}/probe  connect now and report the tool count (administrator)
//	GET    /v1/mcp/access_groups          access groups in use (administrator / viewer)
//	GET    /v1/mcp/tools                  every tool of every server, unfiltered (administrator / viewer)
//	POST|GET|PUT|DELETE /v1/mcp/toolset[/{toolset_id}]   named tool selections (administrator)
//
// No read route ever returns a credential: auth_value is reduced to has_credential, static header values and
// URL query values are masked.

func (g *mcpGateway) registerAdmin(mux *routeMux) {
	a := g.a
	rd := func(pattern string, h adminHandler) { mux.HandleFunc(pattern, a.admin(false, h)) }
	wr := func(pattern string, h adminHandler) { mux.HandleFunc(pattern, a.admin(true, h)) }
	mux.HandleFunc("GET /v1/mcp/server", g.serverList)
	mux.HandleFunc("GET /v1/mcp/server/health", g.serverHealth)
	mux.HandleFunc("GET /v1/mcp/server/{server_id}", g.serverGet)
	wr("POST /v1/mcp/server", g.serverCreate)
	wr("PUT /v1/mcp/server", g.serverUpdate)
	wr("DELETE /v1/mcp/server/{server_id}", g.serverDelete)
	wr("POST /v1/mcp/server/{server_id}/probe", g.serverProbe)
	rd("GET /v1/mcp/access_groups", g.accessGroups)
	rd("GET /v1/mcp/tools", g.allTools)
	wr("POST /v1/mcp/toolset", g.toolsetCreate)
	rd("GET /v1/mcp/toolset", g.toolsetList)
	rd("GET /v1/mcp/toolset/{toolset_id}", g.toolsetGet)
	wr("PUT /v1/mcp/toolset", g.toolsetUpdate)
	wr("DELETE /v1/mcp/toolset/{toolset_id}", g.toolsetDelete)
}

// ---------------------------------------------------------------- views

func (g *mcpGateway) serverView(r *mcpServerRec, full bool) map[string]any {
	out := map[string]any{
		"server_id": r.ID, "server_name": r.Name, "alias": r.Alias, "description": r.Description,
		"transport": r.Transport, "mcp_info": r.MCPInfo, "allow_all_keys": r.AllowAllKeys,
		"mcp_access_groups": nonNilStrings(r.AccessGroups), "status": g.pool.Health(r.ID).Status,
	}
	if !full {
		return out // what a non-administrator needs to pick a server: no address, no auth details
	}
	out["url"] = maskURL(r.URL)
	out["auth_type"] = r.AuthType
	out["oauth2_flow"], out["oauth2"], out["token_url"] = nil, nil, nil
	out["auth_header_name"] = nilIfBlank(r.AuthHeader)
	out["has_credential"] = r.AuthValue != ""
	if o := r.OAuth; o != nil && r.AuthType == "oauth2" {
		// Never the client secret; the token endpoint's query string is masked like the server URL's.
		out["oauth2_flow"], out["token_url"] = "client_credentials", maskURL(o.TokenURL)
		method := o.AuthMethod
		if method == "" {
			method = mcp.OAuthAuthPost
		}
		out["oauth2"] = map[string]any{"token_url": maskURL(o.TokenURL), "client_id": o.ClientID, "scopes": nonNilStrings(o.Scopes),
			"audience": o.Audience, "resource": o.Resource, "omit_resource": o.OmitResource, "token_auth_method": method,
			"has_client_secret": o.ClientSecret != ""}
		out["has_credential"] = o.ClientSecret != ""
	}
	out["expose_prompts"], out["expose_resources"] = !r.NoPrompts, !r.NoResources
	headers := map[string]string{}
	for k := range r.StaticHeaders {
		headers[k] = mcpSecretMask
	}
	out["static_headers"] = headers
	out["extra_headers"] = nonNilStrings(r.ExtraHeaders)
	out["allowed_tools"] = nonNilStrings(r.AllowedTools)
	out["disallowed_tools"] = nonNilStrings(r.DisallowedTools)
	out["tool_name_to_description"] = r.ToolDescriptions
	out["cost_per_call"] = r.CostPerCall
	out["enabled"] = !r.Disabled
	out["timeout"] = float64(r.TimeoutMs) / 1000
	out["max_result_kb"] = r.MaxResultKB
	out["source"] = "db"
	if r.fromConfig {
		out["source"] = "config"
	}
	out["created_at"], out["updated_at"], out["created_by"] = r.CreatedAt, r.UpdatedAt, r.CreatedBy
	out["health"] = g.pool.Health(r.ID)
	return out
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// allRecs returns every server record: config-file ones first, then the database's (read fresh, so a write
// on another replica is visible to management reads at once).
func (g *mcpGateway) allRecs(ctx context.Context) ([]*mcpServerRec, error) {
	cfg := g.a.cfg.Load()
	var out []*mcpServerRec
	for i := range cfg.MCPServers {
		out = append(out, configServerRec(&cfg.MCPServers[i]))
	}
	recs, err := g.loadServerRecs(ctx)
	if err != nil {
		return nil, err
	}
	return append(out, recs...), nil
}

func (g *mcpGateway) findRec(ctx context.Context, id string) (*mcpServerRec, error) {
	cfg := g.a.cfg.Load()
	for i := range cfg.MCPServers {
		if r := configServerRec(&cfg.MCPServers[i]); r.ID == id {
			return r, nil
		}
	}
	return g.getServerRec(ctx, id)
}

// mgmtIdentity authenticates a mixed read route: full reports whether the caller holds a global read
// authority (and comes from an allowed admin address); every other authenticated caller gets the reduced,
// permission-filtered view.
func (g *mcpGateway) mgmtIdentity(w http.ResponseWriter, r *http.Request) (id *auth.Identity, full, ok bool) {
	id, aerr := g.a.mcpAuthenticate(r)
	if aerr != nil {
		writeErr(w, r, aerr, core.FormatOpenAI)
		return nil, false, false
	}
	full = isGlobal(id, false) && (g.a.adminIPs.Empty() || g.a.adminIPs.Contains(clientIP(r)))
	return id, full, true
}

func (g *mcpGateway) fail(w http.ResponseWriter, r *http.Request, err error) {
	e := core.AsError(translateStoreErr(err))
	if e.Status >= 500 {
		g.a.log.Error("mcp management request failed", "path", r.URL.Path, "request_id", reqID(r), "err", err.Error())
	}
	writeErr(w, r, e, core.FormatOpenAI)
}

func (g *mcpGateway) serverList(w http.ResponseWriter, r *http.Request) {
	id, full, ok := g.mgmtIdentity(w, r)
	if !ok {
		return
	}
	out := []any{}
	if full {
		recs, err := g.allRecs(r.Context())
		if err != nil {
			g.fail(w, r, err)
			return
		}
		for _, rec := range recs {
			out = append(out, g.serverView(rec, true))
		}
	} else {
		ac, err := g.access(r.Context(), id)
		if err != nil {
			g.fail(w, r, err)
			return
		}
		for _, s := range ac.servers() {
			out = append(out, g.serverView(s.rec, false))
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (g *mcpGateway) serverGet(w http.ResponseWriter, r *http.Request) {
	id, full, ok := g.mgmtIdentity(w, r)
	if !ok {
		return
	}
	sid := r.PathValue("server_id")
	notFound := core.ErrNotFound("MCP 服务不存在 (MCP server not found)")
	if !full {
		ac, err := g.access(r.Context(), id)
		if err != nil {
			g.fail(w, r, err)
			return
		}
		if s := ac.sn.byID[sid]; s != nil {
			if reach, _ := ac.serverTools(s); reach {
				writeJSON(w, http.StatusOK, g.serverView(s.rec, false))
				return
			}
		}
		writeErr(w, r, notFound, core.FormatOpenAI) // unknown and not reachable look the same
		return
	}
	rec, err := g.findRec(r.Context(), sid)
	if err != nil {
		if errors.Is(err, core.ErrStoreNotFound) {
			err = notFound
		}
		g.fail(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, g.serverView(rec, true))
}

func (g *mcpGateway) serverHealth(w http.ResponseWriter, r *http.Request) {
	id, full, ok := g.mgmtIdentity(w, r)
	if !ok {
		return
	}
	ac, err := g.access(r.Context(), id)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	want := map[string]bool{}
	for _, v := range r.URL.Query()["server_ids"] {
		for _, s := range strings.Split(v, ",") {
			if s = strings.TrimSpace(s); s != "" {
				want[s] = true
			}
		}
	}
	servers := ac.servers()
	rows := make([]map[string]any, len(servers))
	var wg sync.WaitGroup
	for i, s := range servers {
		if len(want) > 0 && !want[s.rec.ID] {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			h := g.pool.Health(s.rec.ID)
			if h.Status == "unknown" { // never contacted: find out now
				ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
				_, _ = g.pool.Probe(ctx, s.rec.ID)
				cancel()
				h = g.pool.Health(s.rec.ID)
			}
			row := map[string]any{"server_id": s.rec.ID, "server_name": s.rec.Name, "alias": s.rec.Alias, "status": h.Status}
			if full {
				row["health"] = h
			}
			rows[i] = row
		}()
	}
	wg.Wait()
	out := []any{}
	for _, row := range rows {
		if row != nil {
			out = append(out, row)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// ---------------------------------------------------------------- create / update / delete

// applyServerPatch applies a create or update payload to rec. Absent fields keep their value; null clears.
func (g *mcpGateway) applyServerPatch(p patch, rec *mcpServerRec, create bool) error {
	if p.has("command") || p.has("args") || p.has("env") {
		return core.ErrBadRequest("不支持 stdio 传输: 网关不会代管理接口启动本地进程 (stdio MCP servers are not supported)")
	}
	oldURL := rec.URL
	var enabled *bool
	var timeout *float64
	var creds struct {
		AuthValue *string `json:"auth_value"`
	}

	var token *string
	var headers map[string]string
	var exposePrompts, exposeResources *bool
	for _, e := range []error{
		pget(p, "expose_prompts", &exposePrompts), pget(p, "expose_resources", &exposeResources),
		pget(p, "server_name", &rec.Name), pget(p, "alias", &rec.Alias), pget(p, "description", &rec.Description),
		pget(p, "url", &rec.URL), pget(p, "transport", &rec.Transport), pget(p, "auth_type", &rec.AuthType),
		pget(p, "auth_header_name", &rec.AuthHeader), pget(p, "extra_headers", &rec.ExtraHeaders),
		pget(p, "allowed_tools", &rec.AllowedTools), pget(p, "disallowed_tools", &rec.DisallowedTools),
		pget(p, "mcp_access_groups", &rec.AccessGroups), pget(p, "allow_all_keys", &rec.AllowAllKeys),
		pget(p, "mcp_info", &rec.MCPInfo), pget(p, "tool_name_to_description", &rec.ToolDescriptions),
		pget(p, "cost_per_call", &rec.CostPerCall), pget(p, "max_result_kb", &rec.MaxResultKB),
		pget(p, "enabled", &enabled), pget(p, "timeout", &timeout), pget(p, "credentials", &creds),
		pget(p, "auth_value", &token), pget(p, "static_headers", &headers),
	} {
		if e != nil {
			return e
		}
	}
	if enabled != nil {
		rec.Disabled = !*enabled
	}
	if exposePrompts != nil {
		rec.NoPrompts = !*exposePrompts
	}
	if exposeResources != nil {
		rec.NoResources = !*exposeResources
	}
	if err := g.applyOAuthPatch(p, rec); err != nil {
		return err
	}
	if timeout != nil {
		if *timeout < 0 || *timeout > 3600 || math.IsNaN(*timeout) {
			return paramErr("timeout", "timeout 必须在 0~3600 秒之间")
		}
		rec.TimeoutMs = int64(*timeout * 1000)
	} else if p.isNull("timeout") {
		rec.TimeoutMs = 0
	}
	// A URL sent back in its masked form (as read APIs show it) means "unchanged".
	if !create && rec.URL != oldURL && rec.URL == maskURL(oldURL) {
		rec.URL = oldURL
	}

	// secrets
	if token == nil {
		token = creds.AuthValue
	}
	switch {
	case p.isNull("auth_value") || p.isNull("credentials"):
		rec.AuthValue = ""
	case token != nil && *token != mcpSecretMask:
		enc, err := g.encryptSecret("auth_value", *token)
		if err != nil {
			return err
		}
		rec.AuthValue = enc
	}
	if p.has("static_headers") {
		next := map[string]string{}
		for k, v := range headers {
			if v == mcpSecretMask { // the masked value of a read API: keep what is stored under that name
				if old, ok := rec.StaticHeaders[k]; ok {
					next[k] = old
					continue
				}
				return paramErr("static_headers", "static_headers."+truncate(k, 64)+" 没有已保存的值")
			}
			if !validHeader(k, v) || mcpReservedHeader(strings.ToLower(k)) {
				return paramErr("static_headers", "static_headers 中的 "+truncate(k, 64)+" 不是可用的请求头")
			}
			enc, err := g.encryptSecret("static_headers", v)
			if err != nil {
				return err
			}
			next[k] = enc
		}
		rec.StaticHeaders = next
		if len(next) == 0 {
			rec.StaticHeaders = nil
		}
	}
	return nil
}

// encryptSecret validates and encrypts one credential value. "os.environ/NAME" references are stored as
// references (encrypted like any value) and resolved when the server is loaded.
func (g *mcpGateway) encryptSecret(field, plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	if len(plain) > 8192 {
		return "", paramErr(field, field+" 过长")
	}
	if name, isRef := strings.CutPrefix(plain, "os.environ/"); isRef {
		if !envRefAllowed(name) {
			return "", paramErr(field, "不允许引用环境变量 "+truncate(name, 64))
		}
		if _, set := os.LookupEnv(name); !set {
			return "", paramErr(field, "环境变量未设置: "+truncate(name, 64)+" (environment variable is not set)")
		}
	}
	return g.a.suite.Encrypt(plain)
}

// validateServer normalises and checks a record before it is stored.
func (g *mcpGateway) validateServer(ctx context.Context, cfg *config.Config, rec *mcpServerRec) error {
	rec.Name, rec.Alias = strings.TrimSpace(rec.Name), strings.TrimSpace(rec.Alias)
	if rec.Alias == "" {
		rec.Alias = strings.ReplaceAll(rec.Name, " ", "_")
	}
	if rec.Name == "" {
		rec.Name = rec.Alias
	}
	if rec.Alias == "" {
		return paramErr("alias", "缺少 alias 或 server_name")
	}
	if !config.MCPAliasPattern.MatchString(rec.Alias) {
		return paramErr("alias", "alias 只能包含字母、数字和下划线 (1~64 个字符); 不能包含 '-' (Server name cannot contain '-')")
	}
	if len(rec.Name) > 128 || strings.ContainsAny(rec.Name, "\r\n\x00") {
		return paramErr("server_name", "server_name 长度不能超过 128")
	}
	if rec.Description != nil && len(*rec.Description) > 4000 {
		return paramErr("description", "description 长度不能超过 4000")
	}
	switch rec.Transport {
	case "":
		rec.Transport = mcp.TransportHTTP
	case mcp.TransportHTTP, mcp.TransportSSE:
	case "stdio":
		return paramErr("transport", "不支持 stdio 传输: 网关不会代管理接口启动本地进程 (stdio MCP servers are not supported)")
	default:
		return paramErr("transport", "transport 仅支持 http (Streamable HTTP) 或 sse")
	}
	if rec.AuthType != "oauth2" {
		rec.OAuth = nil
	}
	switch rec.AuthType {
	case "", "none":
		rec.AuthType, rec.AuthValue, rec.AuthHeader = "none", "", ""
	case "oauth2":
		rec.AuthValue, rec.AuthHeader = "", ""
		if err := validMCPOAuth(cfg, rec.OAuth); err != nil {
			return err
		}
	case "bearer_token", "api_key", "basic", "authorization":
		if rec.AuthValue == "" {
			return paramErr("credentials", "auth_type="+rec.AuthType+" 需要 credentials.auth_value")
		}
		if rec.AuthType != "api_key" {
			rec.AuthHeader = ""
		} else if rec.AuthHeader != "" && (!validHeader(rec.AuthHeader, "") || mcpReservedHeader(strings.ToLower(rec.AuthHeader))) {
			return paramErr("auth_header_name", "auth_header_name 不是可用的请求头")
		}
	default:
		return paramErr("auth_type", "auth_type 仅支持 none / bearer_token / api_key / basic / authorization / oauth2")
	}
	// The URL is an SSRF vector exactly like a model api_base.
	if err := mcpPolicy(cfg).CheckURL(rec.URL); err != nil {
		return paramErr("url", "url 不被允许: "+err.Error())
	}
	if len(rec.URL) > 2048 {
		return paramErr("url", "url 过长")
	}
	for field, list := range map[string][]string{"allowed_tools": rec.AllowedTools, "disallowed_tools": rec.DisallowedTools} {
		if len(list) > 1000 {
			return paramErr(field, field+" 过多")
		}
		for _, t := range list {
			if !mcp.ValidToolName(t) {
				return paramErr(field, field+" 包含非法的工具名: "+truncate(t, 64))
			}
		}
	}
	if len(rec.AccessGroups) > 64 || len(rec.ExtraHeaders) > 32 || len(rec.StaticHeaders) > 32 || len(rec.ToolDescriptions) > 1000 {
		return core.ErrBadRequest("mcp_access_groups / extra_headers / static_headers / tool_name_to_description 过多")
	}
	for _, grp := range rec.AccessGroups {
		if grp == "" || len(grp) > 128 {
			return paramErr("mcp_access_groups", "mcp_access_groups 的每一项为 1~128 个字符")
		}
	}
	for i, h := range rec.ExtraHeaders {
		h = strings.ToLower(strings.TrimSpace(h))
		if !validHeader(h, "") || mcpReservedHeader(h) {
			return paramErr("extra_headers", "extra_headers 中的 "+truncate(h, 64)+" 不能由调用方提供")
		}
		rec.ExtraHeaders[i] = h
	}
	for k, v := range rec.ToolDescriptions {
		if !mcp.ValidToolName(k) || len(v) > 8192 {
			return paramErr("tool_name_to_description", "tool_name_to_description 的键必须是工具名, 描述不超过 8192 字节")
		}
	}
	if b, _ := json.Marshal(rec.MCPInfo); len(b) > 16<<10 {
		return paramErr("mcp_info", "mcp_info 过大")
	}
	if rec.CostPerCall < 0 || math.IsNaN(rec.CostPerCall) || math.IsInf(rec.CostPerCall, 0) {
		return paramErr("cost_per_call", "cost_per_call 不能为负数")
	}
	if rec.MaxResultKB < 0 {
		return paramErr("max_result_kb", "max_result_kb 不能为负数")
	}
	// The alias is the tool-name prefix: it must be unique among all servers.
	all, err := g.allRecs(ctx)
	if err != nil {
		return err
	}
	for _, o := range all {
		if o.ID != rec.ID && strings.EqualFold(o.Alias, rec.Alias) {
			e := core.NewError(http.StatusConflict, core.CodeConflict, fmt.Sprintf("alias %q 已被另一个 MCP 服务使用", rec.Alias))
			e.Param = "alias"
			return e
		}
	}
	// Credentials must be usable as headers; this also proves they decrypt.
	if _, err := g.upstreamOf(cfg, rec); err != nil {
		return core.ErrBadRequest("MCP 服务配置无效: " + err.Error())
	}
	return nil
}

func serverAudit(r *mcpServerRec) map[string]any {
	names := make([]string, 0, len(r.StaticHeaders))
	for k := range r.StaticHeaders {
		names = append(names, k)
	}
	sort.Strings(names)
	// Never the credential, never header values, never URL query values.
	out := map[string]any{"alias": r.Alias, "url": maskURL(r.URL), "transport": r.Transport, "auth_type": r.AuthType,
		"static_header_names": names, "allow_all_keys": r.AllowAllKeys, "mcp_access_groups": r.AccessGroups, "enabled": !r.Disabled,
		"expose_prompts": !r.NoPrompts, "expose_resources": !r.NoResources}
	if o := r.OAuth; o != nil && r.AuthType == "oauth2" {
		out["oauth2_token_url"], out["oauth2_client_id"], out["oauth2_scopes"] = maskURL(o.TokenURL), o.ClientID, o.Scopes
	}
	return out
}

func (g *mcpGateway) serverCreate(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	rec := &mcpServerRec{CreatedAt: time.Now().UTC(), CreatedBy: actor(id)}
	if err := pget(p, "server_id", &rec.ID); err != nil {
		return err
	}
	if rec.ID == "" {
		rec.ID = newID("mcp-")
	} else if sanitizeID(rec.ID) == "" || strings.HasPrefix(rec.ID, "cfg-") {
		return paramErr("server_id", "server_id 只能包含字母、数字、'-' 和 '_' (最多 64 个字符), 且不能以 cfg- 开头")
	}
	if err := g.applyServerPatch(p, rec, true); err != nil {
		return err
	}
	if err := g.validateServer(r.Context(), g.a.cfg.Load(), rec); err != nil {
		return err
	}
	if err := g.putServerRec(r.Context(), rec, true); err != nil {
		return err
	}
	g.resync(r.Context())
	g.a.audit(r, id, "mcp_server.create", "mcp_server", rec.ID, serverAudit(rec))
	writeJSON(w, http.StatusCreated, g.serverView(rec, true))
	return nil
}

var errMCPConfigServer = core.ErrBadRequest("该 MCP 服务定义在配置文件中, 不能通过接口修改 (server is defined in the config file)")

func (g *mcpGateway) serverUpdate(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	var sid string
	if err := pget(p, "server_id", &sid); err != nil {
		return err
	}
	if sid == "" {
		return paramErr("server_id", "缺少参数 server_id")
	}
	if strings.HasPrefix(sid, "cfg-") {
		return errMCPConfigServer
	}
	rec, err := g.getServerRec(r.Context(), sid)
	if err != nil {
		if errors.Is(err, core.ErrStoreNotFound) {
			return core.ErrNotFound("MCP 服务不存在 (MCP server not found)")
		}
		return err
	}
	if p.isNull("alias") {
		rec.Alias = "" // cleared: falls back to the server name
		delete(p, "alias")
	}
	if err := g.applyServerPatch(p, rec, false); err != nil {
		return err
	}
	if err := g.validateServer(r.Context(), g.a.cfg.Load(), rec); err != nil {
		return err
	}
	if err := g.putServerRec(r.Context(), rec, false); err != nil {
		return err
	}
	g.resync(r.Context())
	detail := serverAudit(rec)
	detail["fields"] = patchKeys(p)
	g.a.audit(r, id, "mcp_server.update", "mcp_server", rec.ID, detail)
	writeJSON(w, http.StatusOK, g.serverView(rec, true))
	return nil
}

func (g *mcpGateway) serverDelete(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	sid := r.PathValue("server_id")
	if strings.HasPrefix(sid, "cfg-") {
		return errMCPConfigServer
	}
	bs, err := g.docs()
	if err != nil {
		return err
	}
	if err := bs.DeleteDoc(r.Context(), docMCPServer, sid); err != nil {
		if errors.Is(err, core.ErrStoreNotFound) {
			return core.ErrNotFound("MCP 服务不存在 (MCP server not found)")
		}
		return err
	}
	g.resync(r.Context())
	g.a.audit(r, id, "mcp_server.delete", "mcp_server", sid, nil)
	writeJSON(w, http.StatusOK, map[string]any{"server_id": sid, "deleted": true})
	return nil
}

// serverProbe connects to the server now (bypassing cache and cooldown) and reports what it found.
func (g *mcpGateway) serverProbe(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	sid := r.PathValue("server_id")
	if g.snap.Load().byID[sid] == nil {
		return core.ErrNotFound("MCP 服务不存在或未启用 (MCP server not found or disabled)")
	}
	ctx, cancel := context.WithTimeout(r.Context(), g.a.cfg.Load().MCP.ConnectTimeout.D()+5*time.Second)
	defer cancel()
	n, err := g.pool.Probe(ctx, sid)
	out := map[string]any{"server_id": sid, "ok": err == nil, "tools": n, "health": g.pool.Health(sid)}
	if err != nil {
		out["error"] = mcp.ErrorKind(err) + ": " + mcp.SafeError(err)
	}
	g.a.audit(r, id, "mcp_server.probe", "mcp_server", sid, map[string]any{"ok": err == nil})
	writeJSON(w, http.StatusOK, out)
	return nil
}

func (g *mcpGateway) accessGroups(w http.ResponseWriter, _ *http.Request, _ *auth.Identity) error {
	writeJSON(w, http.StatusOK, map[string]any{"access_groups": g.snap.Load().accessGroupNames()})
	return nil
}

// allTools lists every tool of every enabled server as the operator sees it (the server's own allowed /
// disallowed lists are reported, not applied): the data a console needs to build allow-lists and toolsets.
func (g *mcpGateway) allTools(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	sn := g.snap.Load()
	type row struct {
		ServerID string           `json:"server_id"`
		Alias    string           `json:"alias"`
		Status   string           `json:"status"`
		Error    string           `json:"error,omitempty"`
		Tools    []map[string]any `json:"tools"`
		// Capabilities / Prompts / Resources / ResourceTemplates: what else the server offers, as the upstream
		// names it (prompt names and URIs without the gateway's prefix), with the names clients see.
		Capabilities      mcp.Caps         `json:"capabilities"`
		Prompts           []map[string]any `json:"prompts"`
		Resources         []map[string]any `json:"resources"`
		ResourceTemplates []map[string]any `json:"resource_templates"`
	}
	rows := make([]row, len(sn.servers))
	var wg sync.WaitGroup
	for i, s := range sn.servers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rows[i] = row{ServerID: s.rec.ID, Alias: s.rec.Alias, Tools: []map[string]any{}, Prompts: []map[string]any{},
				Resources: []map[string]any{}, ResourceTemplates: []map[string]any{}}
			tools, err := g.pool.ListTools(r.Context(), s.rec.ID, nil)
			if err != nil {
				rows[i].Error = mcp.ErrorKind(err) + ": " + mcp.SafeError(err)
			} else {
				rows[i].Capabilities, _ = g.pool.Capabilities(r.Context(), s.rec.ID, nil)
				if prompts, perr := g.pool.ListPrompts(r.Context(), s.rec.ID, nil); perr == nil {
					for _, p := range prompts {
						v := p.Wire(s.publicName(p.Name))
						v["prompt_name"], v["exposed"] = p.Name, !s.rec.NoPrompts
						rows[i].Prompts = append(rows[i].Prompts, v)
					}
				}
				if res, rerr := g.pool.ListResources(r.Context(), s.rec.ID, nil); rerr == nil {
					for _, rs := range res {
						v := rs.Wire(s.publicURI(rs.URI))
						v["upstream_uri"], v["exposed"] = rs.URI, !s.rec.NoResources
						rows[i].Resources = append(rows[i].Resources, v)
					}
				}
				if tpl, terr := g.pool.ListResourceTemplates(r.Context(), s.rec.ID, nil); terr == nil {
					for _, t := range tpl {
						v := t.Wire(s.publicURI(t.URITemplate))
						v["upstream_uri_template"], v["exposed"] = t.URITemplate, !s.rec.NoResources
						rows[i].ResourceTemplates = append(rows[i].ResourceTemplates, v)
					}
				}
			}
			for _, t := range tools {
				// The description is the one clients see: the operator's override when there is one.
				desc := t.Description
				if d := s.rec.ToolDescriptions[t.Name]; d != "" {
					desc = d
				}
				v := t.Wire(s.publicName(t.Name), desc)
				if desc != t.Description {
					v["upstream_description"] = t.Description
				}
				v["tool_name"], v["exposed"] = t.Name, s.toolAllowed(t.Name)
				rows[i].Tools = append(rows[i].Tools, v)
			}
			rows[i].Status = g.pool.Health(s.rec.ID).Status
		}()
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, map[string]any{"servers": rows})
	return nil
}

// ---------------------------------------------------------------- toolsets

func toolsetView(t *mcpToolsetRec) map[string]any {
	tools := t.Tools
	if tools == nil {
		tools = []mcpToolsetTool{}
	}
	return map[string]any{"toolset_id": t.ID, "toolset_name": t.Name, "description": t.Description, "tools": tools,
		"created_at": t.CreatedAt, "updated_at": t.UpdatedAt, "created_by": t.CreatedBy}
}

func (g *mcpGateway) getToolset(ctx context.Context, id string) (*mcpToolsetRec, error) {
	bs, err := g.docs()
	if err != nil {
		return nil, err
	}
	doc, err := bs.GetDoc(ctx, docMCPToolset, id)
	if err != nil {
		if errors.Is(err, core.ErrStoreNotFound) {
			return nil, core.ErrNotFound("工具集不存在 (toolset not found)")
		}
		return nil, err
	}
	var t mcpToolsetRec
	if err := json.Unmarshal(doc, &t); err != nil {
		return nil, err
	}
	return &t, nil
}

func (g *mcpGateway) saveToolset(ctx context.Context, t *mcpToolsetRec, create bool) error {
	t.Name = strings.TrimSpace(t.Name)
	if t.Name == "" || len(t.Name) > 128 {
		return paramErr("toolset_name", "toolset_name 为 1~128 个字符")
	}
	if t.Description != nil && len(*t.Description) > 4000 {
		return paramErr("description", "description 长度不能超过 4000")
	}
	if len(t.Tools) > 2000 {
		return paramErr("tools", "tools 过多")
	}
	for _, tool := range t.Tools {
		if tool.ServerID == "" || len(tool.ServerID) > 128 || !mcp.ValidToolName(tool.ToolName) {
			return paramErr("tools", "tools 的每一项为 {server_id, tool_name}, tool_name 是上游工具名 (不含服务前缀)")
		}
	}
	all, err := g.loadToolsets(ctx)
	if err != nil {
		return err
	}
	for _, o := range all {
		if o.ID != t.ID && o.Name == t.Name {
			return core.NewError(http.StatusConflict, core.CodeConflict, fmt.Sprintf("工具集 %q 已存在", t.Name))
		}
	}
	bs, err := g.docs()
	if err != nil {
		return err
	}
	t.UpdatedAt = time.Now().UTC()
	doc, err := json.Marshal(t)
	if err != nil {
		return err
	}
	return bs.PutDoc(ctx, docMCPToolset, t.ID, doc, create)
}

func (g *mcpGateway) toolsetCreate(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	t := &mcpToolsetRec{ID: newID("ts-"), CreatedAt: time.Now().UTC(), CreatedBy: actor(id)}
	for _, e := range []error{pget(p, "toolset_name", &t.Name), pget(p, "description", &t.Description), pget(p, "tools", &t.Tools)} {
		if e != nil {
			return e
		}
	}
	if err := g.saveToolset(r.Context(), t, true); err != nil {
		return err
	}
	g.resync(r.Context())
	g.a.audit(r, id, "mcp_toolset.create", "mcp_toolset", t.ID, map[string]any{"name": t.Name, "tools": len(t.Tools)})
	writeJSON(w, http.StatusCreated, toolsetView(t))
	return nil
}

func (g *mcpGateway) toolsetUpdate(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	var tid string
	if err := pget(p, "toolset_id", &tid); err != nil {
		return err
	}
	t, err := g.getToolset(r.Context(), tid)
	if err != nil {
		return err
	}
	for _, e := range []error{pget(p, "toolset_name", &t.Name), pget(p, "description", &t.Description), pget(p, "tools", &t.Tools)} {
		if e != nil {
			return e
		}
	}
	if err := g.saveToolset(r.Context(), t, false); err != nil {
		return err
	}
	g.resync(r.Context())
	g.a.audit(r, id, "mcp_toolset.update", "mcp_toolset", t.ID, map[string]any{"name": t.Name, "tools": len(t.Tools), "fields": patchKeys(p)})
	writeJSON(w, http.StatusOK, toolsetView(t))
	return nil
}

func (g *mcpGateway) toolsetGet(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	t, err := g.getToolset(r.Context(), r.PathValue("toolset_id"))
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, toolsetView(t))
	return nil
}

func (g *mcpGateway) toolsetList(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	all, err := g.loadToolsets(r.Context())
	if err != nil {
		return err
	}
	out := make([]any, 0, len(all))
	for _, t := range all {
		out = append(out, toolsetView(t))
	}
	writeJSON(w, http.StatusOK, out)
	return nil
}

func (g *mcpGateway) toolsetDelete(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	tid := r.PathValue("toolset_id")
	bs, err := g.docs()
	if err != nil {
		return err
	}
	if err := bs.DeleteDoc(r.Context(), docMCPToolset, tid); err != nil {
		if errors.Is(err, core.ErrStoreNotFound) {
			return core.ErrNotFound("工具集不存在 (toolset not found)")
		}
		return err
	}
	g.resync(r.Context())
	g.a.audit(r, id, "mcp_toolset.delete", "mcp_toolset", tid, nil)
	writeJSON(w, http.StatusOK, map[string]any{"toolset_id": tid, "deleted": true})
	return nil
}

// ---------------------------------------------------------------- OAuth 2.0 (client credentials)

// applyOAuthPatch applies the OAuth fields of a create / update payload. Two spellings are accepted:
// stllm's nested object
//
//	"oauth2": {"token_url", "client_id", "client_secret", "scopes", "audience", "resource", "omit_resource", "token_auth_method"}
//
// and LiteLLM's ("token_url" at the top level, "credentials": {"client_id", "client_secret", "scopes"}).
// Absent fields keep their value; the masked secret of a read API means "unchanged"; "oauth2": null clears.
func (g *mcpGateway) applyOAuthPatch(p patch, rec *mcpServerRec) error {
	var flow *string
	if err := pget(p, "oauth2_flow", &flow); err != nil {
		return err
	}
	if flow != nil && *flow != "" && *flow != "client_credentials" {
		return paramErr("oauth2_flow", "oauth2_flow 仅支持 client_credentials (未实现交互式的 authorization_code / PKCE 授权)")
	}
	if p.has("authorization_url") && !p.isNull("authorization_url") || p.has("registration_url") && !p.isNull("registration_url") {
		return paramErr("oauth2_flow", "未实现交互式 OAuth 授权 (authorization_url / registration_url); 仅支持 client_credentials")
	}
	if p.isNull("oauth2") {
		rec.OAuth = nil
		return nil
	}
	type oauthIn struct {
		TokenURL     *string   `json:"token_url"`
		ClientID     *string   `json:"client_id"`
		ClientSecret *string   `json:"client_secret"`
		Scopes       *[]string `json:"scopes"`
		Audience     *string   `json:"audience"`
		Resource     *string   `json:"resource"`
		OmitResource *bool     `json:"omit_resource"`
		AuthMethod   *string   `json:"token_auth_method"`
	}
	var in, lite oauthIn
	for _, e := range []error{pget(p, "oauth2", &in), pget(p, "credentials", &lite), pget(p, "token_url", &lite.TokenURL)} {
		if e != nil {
			return e
		}
	}
	lite.Audience, lite.Resource, lite.OmitResource, lite.AuthMethod = nil, nil, nil, nil // not LiteLLM fields
	any := false
	o := mcpOAuthRec{}
	if rec.OAuth != nil {
		o = *rec.OAuth
	}
	for _, src := range []oauthIn{lite, in} { // the nested object wins
		if src.TokenURL != nil {
			// A token URL sent back in its masked form means "unchanged".
			if o.TokenURL == "" || *src.TokenURL != maskURL(o.TokenURL) {
				o.TokenURL = strings.TrimSpace(*src.TokenURL)
			}
			any = true
		}
		if src.ClientID != nil {
			o.ClientID, any = *src.ClientID, true
		}
		if src.Scopes != nil {
			o.Scopes, any = *src.Scopes, true
		}
		if src.Audience != nil {
			o.Audience, any = *src.Audience, true
		}
		if src.Resource != nil {
			o.Resource, any = *src.Resource, true
		}
		if src.OmitResource != nil {
			o.OmitResource, any = *src.OmitResource, true
		}
		if src.AuthMethod != nil {
			o.AuthMethod, any = *src.AuthMethod, true
		}
		if src.ClientSecret != nil && *src.ClientSecret != mcpSecretMask {
			enc, err := g.encryptSecret("client_secret", *src.ClientSecret)
			if err != nil {
				return err
			}
			o.ClientSecret, any = enc, true
		}
	}
	if any {
		rec.OAuth = &o
	}
	return nil
}

// validMCPOAuth checks a client-credentials configuration before it is stored.
func validMCPOAuth(cfg *config.Config, o *mcpOAuthRec) error {
	if o == nil || o.TokenURL == "" {
		return paramErr("token_url", "auth_type=oauth2 需要 oauth2.token_url (令牌端点; 仅支持 client_credentials 授权)")
	}
	// The token endpoint receives the client secret: it is an SSRF target exactly like the server URL.
	if err := mcpPolicy(cfg).CheckURL(o.TokenURL); err != nil {
		return paramErr("token_url", "token_url 不被允许: "+err.Error())
	}
	clean := func(s string, max int) bool {
		if len(s) > max {
			return false
		}
		for i := 0; i < len(s); i++ {
			if s[i] < 0x20 || s[i] == 0x7f {
				return false
			}
		}
		return true
	}
	if len(o.TokenURL) > 2048 || o.ClientID == "" || !clean(o.ClientID, 512) {
		return paramErr("client_id", "auth_type=oauth2 需要 client_id (不超过 512 个字符), token_url 不超过 2048 个字符")
	}
	if o.ClientSecret == "" {
		return paramErr("client_secret", "auth_type=oauth2 需要 client_secret")
	}
	if len(o.Scopes) > 64 {
		return paramErr("scopes", "scopes 过多")
	}
	for _, sc := range o.Scopes {
		// RFC 6749 scope-token: printable ASCII without space, double quote and backslash.
		ok := sc != "" && len(sc) <= 256
		for i := 0; ok && i < len(sc); i++ {
			ok = sc[i] > 0x20 && sc[i] < 0x7f && sc[i] != '"' && sc[i] != '\\'
		}
		if !ok {
			return paramErr("scopes", "scopes 的每一项为 1~256 个可见 ASCII 字符, 不含空格、引号和反斜杠")
		}
	}
	if !clean(o.Audience, 2048) || !clean(o.Resource, 2048) {
		return paramErr("oauth2", "audience / resource 过长或包含控制字符")
	}
	switch o.AuthMethod {
	case "":
		o.AuthMethod = mcp.OAuthAuthPost
	case mcp.OAuthAuthPost, mcp.OAuthAuthBasic:
	default:
		return paramErr("token_auth_method", "token_auth_method 仅支持 client_secret_post / client_secret_basic")
	}
	return nil
}
