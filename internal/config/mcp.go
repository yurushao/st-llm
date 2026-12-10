package config

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// MCPSettings tunes the MCP gateway (see internal/mcp and internal/server/mcp*.go).
type MCPSettings struct {
	// Disabled turns the whole MCP surface off (/mcp, /mcp-rest, /v1/mcp/*).
	Disabled bool `yaml:"disabled"`
	// AllowLoopbackServers lets MCP servers added through the management API point at loopback addresses.
	// Off by default: an MCP server URL is an SSRF vector exactly like a model api_base. Link-local and cloud
	// metadata addresses are refused regardless. Servers declared in this file are not restricted.
	AllowLoopbackServers bool `yaml:"allow_loopback_servers"`
	// AllowPrivateServers lets API-added servers point at RFC 1918 / CGNAT / unique-local addresses (default
	// true: internal MCP servers are the common enterprise case). Set false on gateways that must only reach
	// public MCP servers.
	AllowPrivateServers *bool `yaml:"allow_private_servers"`
	// AllowedOrigins lists the browser origins that may call /mcp (server.cors_origins count too). A request
	// carrying any other Origin header is refused with 403 (DNS-rebinding protection); requests without an
	// Origin header (non-browser clients) are not affected.
	AllowedOrigins []string `yaml:"allowed_origins"`

	ToolsCacheTTL  Duration `yaml:"tools_cache_ttl"` // upstream tools/list cache, default 60s
	CallTimeout    Duration `yaml:"call_timeout"`    // one upstream tools/call, default 60s
	ConnectTimeout Duration `yaml:"connect_timeout"` // upstream initialize / tools/list, default 15s
	MaxResponseMB  int      `yaml:"max_response_mb"` // hard cap on one upstream response, default 8
	// MaxResultKB caps the text a tool may return to the caller (0 = only the hard cap applies). An oversized
	// result is replaced by an error result: tool output is untrusted content headed for a model's context.
	MaxResultKB  int      `yaml:"max_result_kb"`
	AllowedFails int      `yaml:"allowed_fails"` // consecutive upstream failures before cooldown, default 3
	CooldownTime Duration `yaml:"cooldown_time"` // default 30s
	SessionTTL   Duration `yaml:"session_ttl"`   // lifetime of an Mcp-Session-Id issued by the gateway, default 24h
	// ToolsPageSize is the page size of the gateway's own tools/list (default 200).
	ToolsPageSize int `yaml:"tools_page_size"`
	// MaxToolIterations / ToolLoopTimeout bound the server-side tool loop of /chat/completions and
	// /v1/responses requests that attach gateway MCP servers with require_approval "never" (default 8 / 120s).
	MaxToolIterations int      `yaml:"max_tool_iterations"`
	ToolLoopTimeout   Duration `yaml:"tool_loop_timeout"`
	// SkipArgumentGuardrails / SkipResultGuardrails switch the guardrail pass over tool arguments (input
	// stage) or tool results (output stage) off.
	SkipArgumentGuardrails bool `yaml:"skip_argument_guardrails"`
	SkipResultGuardrails   bool `yaml:"skip_result_guardrails"`
}

// MCPServer is one upstream MCP server declared in the config file (mcp_servers:).
type MCPServer struct {
	Name        string `yaml:"name"`
	Alias       string `yaml:"alias"` // tool-name prefix; defaults to name
	Description string `yaml:"description"`
	URL         string `yaml:"url"`
	Transport   string `yaml:"transport"` // http (Streamable HTTP, default) | sse (legacy HTTP+SSE)
	// AuthType: none (default) | bearer_token | api_key | authorization. AuthValue is the secret
	// (os.environ/NAME or ${NAME} are resolved); AuthHeader names the header for api_key (default X-API-Key).
	AuthType   string            `yaml:"auth_type"`
	AuthValue  string            `yaml:"auth_value"`
	AuthHeader string            `yaml:"auth_header_name"`
	Headers    map[string]string `yaml:"headers"` // static headers sent upstream
	// ExtraHeaders names the request headers a caller may supply for this server as x-mcp-{alias}-{header}
	// (authorization is always accepted).
	ExtraHeaders    []string `yaml:"extra_headers"`
	AllowedTools    []string `yaml:"allowed_tools"`
	DisallowedTools []string `yaml:"disallowed_tools"`
	AccessGroups    []string `yaml:"access_groups"`
	AllowAllKeys    bool     `yaml:"allow_all_keys"`
	CostPerCall     float64  `yaml:"cost_per_call"` // CNY charged per successful tools/call
	Enabled         *bool    `yaml:"enabled"`
	Timeout         Duration `yaml:"timeout"`       // overrides mcp_settings.call_timeout
	MaxResultKB     int      `yaml:"max_result_kb"` // overrides mcp_settings.max_result_kb
}

// MCPAliasPattern is the shape of an MCP server alias: it prefixes tool names ("<alias>-<tool>") and appears
// in header names (x-mcp-<alias>-authorization), so it must not contain the separator.
var MCPAliasPattern = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)

func (c *Config) applyMCPDefaults() {
	m := &c.MCP
	if m.AllowPrivateServers == nil {
		t := true
		m.AllowPrivateServers = &t
	}
	def := func(d *Duration, v time.Duration) {
		if *d <= 0 {
			*d = Duration(v)
		}
	}
	def(&m.ToolsCacheTTL, 60*time.Second)
	def(&m.CallTimeout, 60*time.Second)
	def(&m.ConnectTimeout, 15*time.Second)
	def(&m.CooldownTime, 30*time.Second)
	def(&m.SessionTTL, 24*time.Hour)
	def(&m.ToolLoopTimeout, 120*time.Second)
	if m.MaxResponseMB <= 0 {
		m.MaxResponseMB = 8
	}
	if m.AllowedFails <= 0 {
		m.AllowedFails = 3
	}
	if m.ToolsPageSize <= 0 {
		m.ToolsPageSize = 200
	}
	if m.MaxToolIterations <= 0 {
		m.MaxToolIterations = 8
	}
	if m.MaxToolIterations > 32 {
		m.MaxToolIterations = 32
	}
}

func (c *Config) validateMCP() error {
	seen := map[string]bool{}
	for i := range c.MCPServers {
		s := &c.MCPServers[i]
		s.Name, s.Alias = strings.TrimSpace(s.Name), strings.TrimSpace(s.Alias)
		if s.Alias == "" {
			s.Alias = strings.ReplaceAll(s.Name, " ", "_")
		}
		if s.Name == "" {
			s.Name = s.Alias
		}
		where := fmt.Sprintf("mcp_servers[%d] (%s)", i, s.Name)
		if !MCPAliasPattern.MatchString(s.Alias) {
			return fmt.Errorf("%s: alias 只能包含字母、数字和下划线 (1~64 个字符), 不能包含 '-'", where)
		}
		if k := strings.ToLower(s.Alias); seen[k] {
			return fmt.Errorf("%s: alias %q 重复", where, s.Alias)
		} else {
			seen[k] = true
		}
		u, err := url.Parse(s.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
			return fmt.Errorf("%s: url 必须是不含用户名密码的 http(s) 地址", where)
		}
		switch s.Transport {
		case "":
			s.Transport = "http"
		case "http", "sse":
		case "stdio":
			return fmt.Errorf("%s: 不支持 stdio 传输 (网关不会启动本地进程)", where)
		default:
			return fmt.Errorf("%s: transport 仅支持 http 或 sse", where)
		}
		switch s.AuthType {
		case "", "none":
			s.AuthType = "none"
		case "bearer_token", "api_key", "authorization":
			if s.AuthValue == "" {
				return fmt.Errorf("%s: auth_type=%s 需要 auth_value", where, s.AuthType)
			}
		default:
			return fmt.Errorf("%s: auth_type 仅支持 none / bearer_token / api_key / authorization", where)
		}
		if s.CostPerCall < 0 {
			return fmt.Errorf("%s: cost_per_call 不能为负数", where)
		}
	}
	return nil
}
