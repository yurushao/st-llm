package config

import (
	"os"
	"strings"
	"testing"
	"time"
)

const mcpBase = "general: { master_key: sk-master-test-key-0123456789 }\n"

func TestMCPConfigDefaultsAndServers(t *testing.T) {
	cfg, err := Parse([]byte(mcpBase + `
mcp_settings: { tools_cache_ttl: 5s, max_tool_iterations: 99 }
mcp_servers:
  - { name: "Docs Search", url: "https://mcp.example.com/mcp", auth_type: bearer_token, auth_value: tok }
  - { alias: legacy, url: "http://10.0.0.5:8080/sse", transport: sse, enabled: false }
`))
	if err != nil {
		t.Fatal(err)
	}
	m := cfg.MCP
	if m.ToolsCacheTTL.D() != 5*time.Second || m.CallTimeout.D() != 60*time.Second || m.AllowedFails != 3 || m.MaxResponseMB != 8 ||
		m.MaxToolIterations != 32 || !*m.AllowPrivateServers || m.AllowLoopbackServers || m.SessionTTL.D() != 24*time.Hour {
		t.Fatalf("defaults: %+v", m)
	}
	s := cfg.MCPServers
	if s[0].Alias != "Docs_Search" || s[0].Transport != "http" || s[1].Name != "legacy" || s[1].AuthType != "none" {
		t.Fatalf("servers: %+v", s)
	}
}

func TestMCPConfigRejectsUnsafeServers(t *testing.T) {
	for name, yaml := range map[string]string{
		"stdio":           `- { alias: a, url: "https://x.example/mcp", transport: stdio }`,
		"dash in alias":   `- { alias: my-server, url: "https://x.example/mcp" }`,
		"duplicate alias": "- { alias: a, url: \"https://x.example/mcp\" }\n  - { alias: A, url: \"https://y.example/mcp\" }",
		"userinfo":        `- { alias: a, url: "https://u:p@x.example/mcp" }`,
		"not http":        `- { alias: a, url: "file:///etc/passwd" }`,
		"missing secret":  `- { alias: a, url: "https://x.example/mcp", auth_type: api_key }`,
		"unknown auth":    `- { alias: a, url: "https://x.example/mcp", auth_type: oauth2, auth_value: x }`,
		"negative cost":   `- { alias: a, url: "https://x.example/mcp", cost_per_call: -1 }`,
	} {
		if _, err := Parse([]byte(mcpBase + "mcp_servers:\n  " + yaml + "\n")); err == nil || !strings.Contains(err.Error(), "mcp_servers") {
			t.Errorf("%s: expected an mcp_servers error, got %v", name, err)
		}
	}
}

// The commented MCP block of config.example.yaml must be a working configuration once uncommented.
func TestExampleMCPBlockIsValid(t *testing.T) {
	raw, err := os.ReadFile("../../config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	_, block, found := strings.Cut(string(raw), "\n# mcp_servers:\n")
	if !found {
		t.Fatal("config.example.yaml has no commented mcp_servers block")
	}
	block, _, _ = strings.Cut(block, "\n\n")
	var b strings.Builder
	b.WriteString(mcpBase + "mcp_servers:\n")
	for _, line := range strings.Split(block, "\n") {
		line = strings.TrimPrefix(line, "#")
		b.WriteString(strings.TrimPrefix(line, " ") + "\n")
	}
	t.Setenv("KB_MCP_TOKEN", "example-token")
	cfg, err := Parse([]byte(b.String()))
	if err != nil {
		t.Fatalf("uncommented example does not load: %v\n%s", err, b.String())
	}
	if len(cfg.MCPServers) != 1 || cfg.MCPServers[0].Alias != "kb" || cfg.MCPServers[0].AuthValue != "example-token" ||
		cfg.MCP.MaxToolIterations != 8 || cfg.MCP.SessionTTL.D() != 24*time.Hour || cfg.MCPServers[0].CostPerCall != 0.01 {
		t.Fatalf("example: %+v %+v", cfg.MCPServers, cfg.MCP)
	}
}
