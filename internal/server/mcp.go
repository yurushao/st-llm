package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"stllm/internal/config"
	"stllm/internal/core"
	"stllm/internal/mcp"
	"stllm/internal/secure"
)

// MCP gateway.
//
// The gateway sits between MCP clients (agents, IDEs, the gateway's own /chat/completions and /v1/responses
// tool loop) and upstream MCP servers:
//
//	client ── /mcp (Streamable HTTP, JSON-RPC) ──▶ authenticate ▶ allow-lists ▶ rate limit ▶ budget
//	          /mcp-rest/tools/* (REST bridge)      ▶ guardrails on arguments ▶ upstream call
//	                                               ▶ result size cap + guardrails ▶ spend log
//
// Files: mcp.go (registry + state), mcp_perms.go (who may use what), mcp_call.go (the governed tools/list and
// tools/call), mcp_endpoint.go (the MCP server transport and the REST bridge), mcp_admin.go (management API),
// mcp_chat.go (MCP tools inside /chat/completions and /v1/responses). The protocol client lives in
// internal/mcp.
//
// Security model in one paragraph: the same credentials as the data plane authenticate here. A server is
// visible to a caller only when it is marked allow_all_keys or the caller's key / team / organization grants
// it (object_permission); what a caller may not use is absent from tools/list and a call to it is answered
// exactly like a call to a tool that does not exist. Upstream URLs supplied through the API pass the SSRF
// policy when saved and again at dial time. Upstream credentials are encrypted at rest, never returned by a
// read API and never logged; the caller's gateway credential is never forwarded upstream. Tool results are
// untrusted content: they are size-capped and pass the output-stage guardrails before a caller sees them.

const (
	docMCPServer  = "mcpserver"
	docMCPToolset = "mcptoolset"

	// endpointMCPToolCall is the spend-log endpoint of a tools/call.
	endpointMCPToolCall = "mcp_tool_call"
	mcpProvider         = "mcp"

	// mcpToolSeparator joins the server alias and the upstream tool name ("<alias>-<tool>", LiteLLM's
	// convention). Aliases cannot contain it, so the first separator always ends the alias.
	mcpToolSeparator = "-"

	mcpSecretMask = "********"
)

// mcpServerRec is one upstream MCP server as stored (document kind "mcpserver"). AuthValue and the values
// of StaticHeaders are encrypted with the gateway's suite.
type mcpServerRec struct {
	ID               string            `json:"server_id"`
	Name             string            `json:"server_name"`
	Alias            string            `json:"alias"`
	Description      *string           `json:"description"`
	URL              string            `json:"url"`
	Transport        string            `json:"transport"`
	AuthType         string            `json:"auth_type"`
	AuthHeader       string            `json:"auth_header_name,omitempty"`
	AuthValue        string            `json:"auth_value,omitempty"`
	OAuth            *mcpOAuthRec      `json:"oauth2,omitempty"` // auth_type "oauth2" (client-credentials grant)
	StaticHeaders    map[string]string `json:"static_headers,omitempty"`
	ExtraHeaders     []string          `json:"extra_headers,omitempty"`
	AllowedTools     []string          `json:"allowed_tools,omitempty"`
	DisallowedTools  []string          `json:"disallowed_tools,omitempty"`
	AccessGroups     []string          `json:"mcp_access_groups,omitempty"`
	AllowAllKeys     bool              `json:"allow_all_keys"`
	MCPInfo          map[string]any    `json:"mcp_info,omitempty"`
	ToolDescriptions map[string]string `json:"tool_name_to_description,omitempty"`
	CostPerCall      float64           `json:"cost_per_call,omitempty"` // CNY
	Disabled         bool              `json:"disabled,omitempty"`
	TimeoutMs        int64             `json:"timeout_ms,omitempty"`
	MaxResultKB      int               `json:"max_result_kb,omitempty"`
	NoPrompts        bool              `json:"disable_prompts,omitempty"`   // do not proxy the server's prompts
	NoResources      bool              `json:"disable_resources,omitempty"` // do not proxy the server's resources
	CreatedAt        time.Time         `json:"created_at"`
	UpdatedAt        time.Time         `json:"updated_at"`
	CreatedBy        string            `json:"created_by,omitempty"`

	fromConfig bool
}

// mcpOAuthRec is the stored OAuth 2.0 client-credentials configuration of a server. ClientSecret is
// encrypted with the gateway's suite, like AuthValue.
type mcpOAuthRec struct {
	TokenURL     string   `json:"token_url"`
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret,omitempty"`
	Scopes       []string `json:"scopes,omitempty"`
	Audience     string   `json:"audience,omitempty"`
	Resource     string   `json:"resource,omitempty"` // RFC 8707 resource indicator; empty = the server URL
	OmitResource bool     `json:"omit_resource,omitempty"`
	AuthMethod   string   `json:"token_auth_method,omitempty"` // client_secret_post (default) | client_secret_basic
}

// mcpToolsetRec is a named selection of tools across servers (document kind "mcptoolset"). A key or team
// granted a toolset sees exactly the toolset's tools.
type mcpToolsetRec struct {
	ID          string           `json:"toolset_id"`
	Name        string           `json:"toolset_name"`
	Description *string          `json:"description"`
	Tools       []mcpToolsetTool `json:"tools"`
	CreatedAt   time.Time        `json:"created_at"`
	UpdatedAt   time.Time        `json:"updated_at"`
	CreatedBy   string           `json:"created_by,omitempty"`
}

type mcpToolsetTool struct {
	ServerID string `json:"server_id"`
	ToolName string `json:"tool_name"`
}

// mcpServer is a usable (enabled, decryptable) server of the current snapshot.
type mcpServer struct {
	rec          *mcpServerRec
	allowed      map[string]bool // nil = every tool
	disallowed   map[string]bool
	extraHeaders map[string]bool // lower-cased header names a caller may supply (authorization is implicit)
	groups       map[string]bool
	maxResult    int // bytes, 0 = no cap beyond the transport limit
}

// toolAllowed applies the server's own allowed / disallowed lists (the operator's, independent of the caller).
func (s *mcpServer) toolAllowed(tool string) bool {
	if s.disallowed[tool] {
		return false
	}
	return s.allowed == nil || s.allowed[tool]
}

func (s *mcpServer) publicName(tool string) string { return s.rec.Alias + mcpToolSeparator + tool }

// mcpSnapshot is the immutable registry view the data plane reads.
type mcpSnapshot struct {
	servers  []*mcpServer // sorted by alias
	byID     map[string]*mcpServer
	byAlias  map[string]*mcpServer   // lower-cased alias
	byName   map[string]*mcpServer   // lower-cased server_name (when unambiguous) and id
	byGroup  map[string][]*mcpServer // access group -> servers
	toolsets map[string]*mcpToolsetRec
}

// resolve finds a server by id, alias or server name (case-insensitive for the latter two).
func (sn *mcpSnapshot) resolve(ref string) *mcpServer {
	if s := sn.byID[ref]; s != nil {
		return s
	}
	l := strings.ToLower(ref)
	if s := sn.byAlias[l]; s != nil {
		return s
	}
	return sn.byName[l]
}

// mcpGateway is the App's MCP state.
type mcpGateway struct {
	a      *App
	pool   *mcp.Pool
	signer *mcp.SessionSigner

	syncMu sync.Mutex
	sig    string
	snap   atomic.Pointer[mcpSnapshot]

	permMu    sync.Mutex
	permCache map[string]mcpPermEntry // "team:<id>" / "org:<id>" -> object permission

	inflight sync.Map // cancellation registry of running tools/call: owner|session|request id -> context.CancelFunc
}

// mcp returns the gateway state, or nil when the MCP surface is disabled.
func (a *App) mcp() *mcpGateway { return a.mcpgw }

// mcpInit builds the gateway state once and starts its background sync. It is called while the route table
// is built, before the listener serves anything.
func (a *App) mcpInit() *mcpGateway {
	if a.mcpgw != nil {
		return a.mcpgw
	}
	cfg := a.cfg.Load()
	mac, err := secure.PurposeMAC(cfg.General.Crypto, cfg.General.SecretKey, "mcp-session")
	if err != nil {
		a.log.Error("MCP 网关初始化失败 (会话签名密钥)", "err", err)
		return nil
	}
	g := &mcpGateway{a: a, signer: mcp.NewSessionSigner(mac, cfg.MCP.SessionTTL.D()), permCache: map[string]mcpPermEntry{}}
	g.pool = mcp.NewPool(mcp.Options{UserAgent: "stllm/" + Version, ClientName: "stllm-mcp-gateway", ClientVersion: Version, OnEvent: g.onPoolEvent})
	g.snap.Store(&mcpSnapshot{byID: map[string]*mcpServer{}, byAlias: map[string]*mcpServer{}, byName: map[string]*mcpServer{},
		byGroup: map[string][]*mcpServer{}, toolsets: map[string]*mcpToolsetRec{}})
	a.mcpgw = g
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	if err := g.sync(ctx); err != nil {
		a.log.Warn("加载 MCP 服务失败", "err", err)
	}
	cancel()
	a.bg.Add(1)
	go g.background()
	return g
}

// background keeps the registry in step with the database (other replicas' writes) and with config reloads.
func (g *mcpGateway) background() {
	defer g.a.bg.Done()
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-g.a.stop:
			g.pool.Close()
			return
		case <-t.C:
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := g.sync(ctx); err != nil {
				g.a.log.Warn("同步 MCP 服务失败", "err", err)
			}
			cancel()
		}
	}
}

func (g *mcpGateway) onPoolEvent(ev mcp.Event) {
	switch ev.Kind {
	case "cooldown_start":
		g.a.log.Warn("MCP 服务进入冷却", "server", ev.Alias, "err", ev.Err)
		g.a.alerter.Notify(core.Alert{
			Type: "cooldown", Level: "warn", Title: fmt.Sprintf("MCP 服务 %s 连续失败, 已进入冷却", ev.Alias),
			Body: "最近错误: " + truncate(ev.Err, 300), DedupeKey: "mcp-cooldown:" + ev.ServerID,
		})
	case "cooldown_end":
		g.a.log.Info("MCP 服务冷却结束, 恢复探测", "server", ev.Alias)
	}
}

// ---------------------------------------------------------------- storage

func (g *mcpGateway) docs() (core.BudgetStore, error) {
	bs, err := g.a.budgets()
	if err != nil {
		return nil, core.NewError(http.StatusNotImplemented, core.CodeInternal, "当前存储后端不支持 MCP 服务管理")
	}
	return bs, nil
}

func (g *mcpGateway) loadServerRecs(ctx context.Context) ([]*mcpServerRec, error) {
	bs, err := g.docs()
	if err != nil {
		return nil, nil // no document store: config-file servers only
	}
	docs, err := bs.ListDocs(ctx, docMCPServer)
	if err != nil {
		return nil, err
	}
	out := make([]*mcpServerRec, 0, len(docs))
	for _, d := range docs {
		var r mcpServerRec
		if json.Unmarshal(d, &r) == nil && r.ID != "" {
			out = append(out, &r)
		}
	}
	return out, nil
}

func (g *mcpGateway) getServerRec(ctx context.Context, id string) (*mcpServerRec, error) {
	bs, err := g.docs()
	if err != nil {
		return nil, err
	}
	doc, err := bs.GetDoc(ctx, docMCPServer, id)
	if err != nil {
		return nil, err
	}
	var r mcpServerRec
	if err := json.Unmarshal(doc, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

func (g *mcpGateway) putServerRec(ctx context.Context, r *mcpServerRec, create bool) error {
	bs, err := g.docs()
	if err != nil {
		return err
	}
	r.UpdatedAt = time.Now().UTC()
	doc, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return bs.PutDoc(ctx, docMCPServer, r.ID, doc, create)
}

func (g *mcpGateway) loadToolsets(ctx context.Context) ([]*mcpToolsetRec, error) {
	bs, err := g.docs()
	if err != nil {
		return nil, nil
	}
	docs, err := bs.ListDocs(ctx, docMCPToolset)
	if err != nil {
		return nil, err
	}
	out := make([]*mcpToolsetRec, 0, len(docs))
	for _, d := range docs {
		var r mcpToolsetRec
		if json.Unmarshal(d, &r) == nil && r.ID != "" {
			out = append(out, &r)
		}
	}
	return out, nil
}

// configServerID derives the stable id of a config-file server from its alias, so every replica sharing the
// config (and a database) agrees on it.
func configServerID(alias string) string {
	sum := sha256.Sum256([]byte("stllm-mcp-config\x00" + strings.ToLower(alias)))
	return "cfg-" + hex.EncodeToString(sum[:8])
}

func configServerRec(c *config.MCPServer) *mcpServerRec {
	r := &mcpServerRec{
		ID: configServerID(c.Alias), Name: c.Name, Alias: c.Alias, URL: c.URL, Transport: c.Transport,
		AuthType: c.AuthType, AuthHeader: c.AuthHeader, AuthValue: c.AuthValue, StaticHeaders: c.Headers,
		ExtraHeaders: c.ExtraHeaders, AllowedTools: c.AllowedTools, DisallowedTools: c.DisallowedTools,
		AccessGroups: c.AccessGroups, AllowAllKeys: c.AllowAllKeys, CostPerCall: c.CostPerCall,
		Disabled: c.Enabled != nil && !*c.Enabled, TimeoutMs: c.Timeout.D().Milliseconds(), MaxResultKB: c.MaxResultKB,
		NoPrompts: c.Prompts != nil && !*c.Prompts, NoResources: c.Resources != nil && !*c.Resources,
		fromConfig: true,
	}
	if o := c.OAuth2; o != nil {
		r.OAuth = &mcpOAuthRec{TokenURL: o.TokenURL, ClientID: o.ClientID, ClientSecret: o.ClientSecret, Scopes: o.Scopes,
			Audience: o.Audience, Resource: o.Resource, OmitResource: o.OmitResource, AuthMethod: o.TokenAuthMethod}
	}
	if c.Description != "" {
		d := c.Description
		r.Description = &d
	}
	return r
}

// ---------------------------------------------------------------- sync

// sync rebuilds the snapshot from the config file and the database when either changed.
func (g *mcpGateway) sync(ctx context.Context) error {
	g.syncMu.Lock()
	defer g.syncMu.Unlock()
	cfg := g.a.cfg.Load()
	recs, err := g.loadServerRecs(ctx)
	if err != nil {
		return err
	}
	toolsets, err := g.loadToolsets(ctx)
	if err != nil {
		return err
	}
	var sig strings.Builder
	fmt.Fprintf(&sig, "%p|", cfg)
	for _, r := range recs {
		fmt.Fprintf(&sig, "%s@%d|", r.ID, r.UpdatedAt.UnixNano())
	}
	for _, t := range toolsets {
		fmt.Fprintf(&sig, "ts:%s@%d|", t.ID, t.UpdatedAt.UnixNano())
	}
	if sig.String() == g.sig {
		return nil
	}
	sn := &mcpSnapshot{byID: map[string]*mcpServer{}, byAlias: map[string]*mcpServer{}, byName: map[string]*mcpServer{},
		byGroup: map[string][]*mcpServer{}, toolsets: map[string]*mcpToolsetRec{}}
	var ups []*mcp.Upstream
	add := func(r *mcpServerRec) {
		if r.Disabled {
			return
		}
		lower := strings.ToLower(r.Alias)
		if sn.byAlias[lower] != nil || sn.byID[r.ID] != nil {
			g.a.log.Warn("忽略别名或 ID 重复的 MCP 服务", "id", r.ID, "alias", r.Alias)
			return
		}
		up, uerr := g.upstreamOf(cfg, r)
		if uerr != nil {
			g.a.log.Warn("忽略无效的 MCP 服务", "id", r.ID, "alias", r.Alias, "err", uerr)
			return
		}
		s := newMCPServer(cfg, r)
		sn.servers = append(sn.servers, s)
		sn.byID[r.ID], sn.byAlias[lower] = s, s
		ups = append(ups, up)
	}
	if !cfg.MCP.Disabled {
		for i := range cfg.MCPServers {
			add(configServerRec(&cfg.MCPServers[i]))
		}
		for _, r := range recs {
			add(r)
		}
	}
	sort.Slice(sn.servers, func(i, j int) bool { return sn.servers[i].rec.Alias < sn.servers[j].rec.Alias })
	nameCount := map[string]int{}
	for _, s := range sn.servers {
		nameCount[strings.ToLower(s.rec.Name)]++
	}
	for _, s := range sn.servers {
		if n := strings.ToLower(s.rec.Name); n != "" && nameCount[n] == 1 && sn.byAlias[n] == nil {
			sn.byName[n] = s
		}
		for grp := range s.groups {
			sn.byGroup[grp] = append(sn.byGroup[grp], s)
		}
	}
	for _, t := range toolsets {
		sn.toolsets[t.ID] = t
	}
	g.pool.Set(ups)
	g.snap.Store(sn)
	g.sig = sig.String()
	return nil
}

// resync forces the next sync to rebuild (after a local write) and runs it.
func (g *mcpGateway) resync(ctx context.Context) {
	g.syncMu.Lock()
	g.sig = ""
	g.syncMu.Unlock()
	if err := g.sync(context.WithoutCancel(ctx)); err != nil {
		g.a.log.Warn("同步 MCP 服务失败", "err", err)
	}
}

func newMCPServer(cfg *config.Config, r *mcpServerRec) *mcpServer {
	s := &mcpServer{rec: r, disallowed: map[string]bool{}, extraHeaders: map[string]bool{}, groups: map[string]bool{}}
	if len(r.AllowedTools) > 0 {
		s.allowed = map[string]bool{}
		for _, t := range r.AllowedTools {
			s.allowed[t] = true
		}
	}
	for _, t := range r.DisallowedTools {
		s.disallowed[t] = true
	}
	for _, h := range r.ExtraHeaders {
		s.extraHeaders[strings.ToLower(strings.TrimSpace(h))] = true
	}
	for _, grp := range r.AccessGroups {
		s.groups[grp] = true
	}
	kb := r.MaxResultKB
	if kb <= 0 {
		kb = cfg.MCP.MaxResultKB
	}
	s.maxResult = kb << 10
	return s
}

// mcpPolicy is the SSRF policy of servers added through the API.
func mcpPolicy(cfg *config.Config) mcp.GuardPolicy {
	return mcp.GuardPolicy{AllowPrivate: *cfg.MCP.AllowPrivateServers, AllowLoopback: cfg.MCP.AllowLoopbackServers}
}

// upstreamOf materialises the client-side definition of a server: decrypted credentials become headers.
func (g *mcpGateway) upstreamOf(cfg *config.Config, r *mcpServerRec) (*mcp.Upstream, error) {
	up := &mcp.Upstream{
		ID: r.ID, Alias: r.Alias, URL: r.URL, Transport: r.Transport, Headers: http.Header{},
		Policy: mcpPolicy(cfg), CallTimeout: cfg.MCP.CallTimeout.D(), ConnectTimeout: cfg.MCP.ConnectTimeout.D(),
		MaxResponseBytes: int64(cfg.MCP.MaxResponseMB) << 20, ToolsTTL: cfg.MCP.ToolsCacheTTL.D(),
		AllowedFails: cfg.MCP.AllowedFails, Cooldown: cfg.MCP.CooldownTime.D(),
	}
	if r.fromConfig {
		up.Policy, up.Trusted = mcp.TrustedPolicy, true
	}
	if r.TimeoutMs > 0 {
		up.CallTimeout = time.Duration(r.TimeoutMs) * time.Millisecond
	}
	secret := func(v string) (string, error) {
		plain, err := g.a.suite.Decrypt(v)
		if err != nil {
			return "", errors.New("解密凭证失败 (secret_key 是否变更?)")
		}
		if name, isRef := strings.CutPrefix(plain, "os.environ/"); isRef {
			val := envRefValue(plain)
			if val == "" {
				return "", fmt.Errorf("凭证引用的环境变量 %s 未设置或不允许引用", name)
			}
			return val, nil
		}
		return plain, nil
	}
	for k, v := range r.StaticHeaders {
		val, err := secret(v)
		if err != nil {
			return nil, err
		}
		if !validHeader(k, val) || mcpReservedHeader(strings.ToLower(k)) {
			return nil, fmt.Errorf("static_headers 中的 %q 不是可用的请求头", truncate(k, 64))
		}
		up.Headers.Set(k, val)
	}
	if r.AuthType == "oauth2" {
		o := r.OAuth
		if o == nil || o.TokenURL == "" || o.ClientID == "" || o.ClientSecret == "" {
			return nil, errors.New("auth_type=oauth2 需要 token_url / client_id / client_secret")
		}
		sec, err := secret(o.ClientSecret)
		if err != nil {
			return nil, err
		}
		if sec == "" {
			return nil, errors.New("auth_type=oauth2 需要 client_secret")
		}
		// The token endpoint is dialled through the server's own guarded transport (same SSRF policy).
		oc := &mcp.OAuthClientCredentials{TokenURL: o.TokenURL, ClientID: o.ClientID, ClientSecret: sec,
			Scopes: o.Scopes, Audience: o.Audience, Resource: o.Resource, AuthMethod: o.AuthMethod}
		switch {
		case o.OmitResource:
			oc.Resource = ""
		case oc.Resource == "":
			oc.Resource = r.URL // the MCP authorization specification: the server's canonical URI
		}
		up.OAuth = oc
	} else if r.AuthType != "" && r.AuthType != "none" {
		val, err := secret(r.AuthValue)
		if err != nil {
			return nil, err
		}
		name, value := "Authorization", val
		switch r.AuthType {
		case "bearer_token":
			value = "Bearer " + val
		case "basic":
			value = "Basic " + base64.StdEncoding.EncodeToString([]byte(val))
		case "api_key":
			if name = r.AuthHeader; name == "" {
				name = "X-API-Key"
			}
		case "authorization":
		default:
			return nil, fmt.Errorf("不支持的 auth_type %q", r.AuthType)
		}
		if !validHeader(name, value) {
			return nil, errors.New("凭证不能作为请求头发送")
		}
		up.Headers.Set(name, value)
	}
	return up, nil
}

// validHeader reports whether name/value can be sent as an HTTP header (no control characters: a stored
// value must not be able to smuggle a second header).
func validHeader(name, value string) bool {
	if name == "" || len(name) > 128 || len(value) > 8192 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	for i := 0; i < len(value); i++ {
		if c := value[i]; c < 0x20 && c != '\t' || c == 0x7f {
			return false
		}
	}
	return true
}

// mcpReservedHeader lists the request headers neither an operator's static headers nor a caller may set on
// an upstream MCP request: framing, routing and the protocol's own headers.
func mcpReservedHeader(lower string) bool {
	switch lower {
	case "host", "content-length", "content-type", "transfer-encoding", "connection", "upgrade", "te", "trailer",
		"keep-alive", "proxy-authorization", "proxy-connection", "accept", "accept-encoding", "expect",
		"mcp-session-id", "mcp-protocol-version", "mcp-method", "mcp-name", "last-event-id", "user-agent",
		"x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-real-ip", "forwarded":
		return true
	}
	return strings.HasPrefix(lower, "mcp-param-")
}

// maskURL hides query-string values of a server URL in read APIs (some MCP vendors put a token there).
func maskURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.RawQuery == "" {
		return raw
	}
	q := u.Query()
	for k := range q {
		q[k] = []string{mcpSecretMask}
	}
	u.RawQuery = q.Encode()
	return u.String()
}
