package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"stllm/internal/core"
	"stllm/internal/mcp"
	"stllm/internal/mcp/mcptest"
)

// rpcErrCode returns the JSON-RPC error code of a response (0 when it is not an error).
func rpcErrCode(m map[string]any) int {
	e, _ := m["error"].(map[string]any)
	c, _ := e["code"].(float64)
	return int(c)
}

func rpcErrData(m map[string]any) string {
	e, _ := m["error"].(map[string]any)
	d, _ := e["data"].(map[string]any)
	c, _ := d["code"].(string)
	return c
}

// rpcNames lists field (e.g. "name", "uri") of every entry of result[list], sorted as returned.
func rpcNames(m map[string]any, list, field string) string {
	res, _ := m["result"].(map[string]any)
	items, _ := res[list].([]any)
	var out []string
	for _, it := range items {
		out = append(out, fmt.Sprint(it.(map[string]any)[field]))
	}
	return strings.Join(out, ",")
}

func (h *harness) mcpCaps(path, key string, hdr ...string) string {
	h.t.Helper()
	r, m := h.rpc(path, key, "initialize", map[string]any{"protocolVersion": "2025-11-25", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "t", "version": "1"}}, hdr...)
	if r.Status != 200 {
		h.t.Fatalf("initialize: %d %s", r.Status, r.Body)
	}
	caps, _ := m["result"].(map[string]any)["capabilities"].(map[string]any)
	var names []string
	for k := range caps {
		names = append(names, k)
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}

func (h *harness) contentLogs(hash string) []map[string]any {
	data, _ := h.do("GET", "/spend/logs?limit=200&api_key="+hash, masterKey, nil).JSON(h.t)["data"].([]any)
	var out []map[string]any
	for _, d := range data {
		if l := d.(map[string]any); l["endpoint"] == endpointMCPPromptGet || l["endpoint"] == endpointMCPResourceRead {
			out = append(out, l)
		}
	}
	return out
}

const pub = "mcpgw://docs/"

func TestMCPPromptsAndResourcesAggregation(t *testing.T) {
	h, fakes, urls := newMCPHarness(t, mcpTestCfg+"  tools_page_size: 3\n",
		mcptest.Options{Prompts: true, Resources: true}, mcptest.Options{}, mcptest.Options{Mode: mcptest.ModeModern, Prompts: true, Resources: true})
	h.mcpAdd(map[string]any{"alias": "docs", "url": urls[0], "allow_all_keys": true})
	h.mcpAdd(map[string]any{"alias": "plain", "url": urls[1], "allow_all_keys": true})
	h.mcpAdd(map[string]any{"alias": "next", "url": urls[2], "allow_all_keys": true, "allowed_tools": []string{"echo"}})
	key, _ := h.genKey(nil)

	// Capabilities are declared only when a server in reach has them.
	if got := h.mcpCaps("/mcp", key); got != "prompts,resources,tools" {
		t.Fatalf("capabilities: %s", got)
	}
	if got := h.mcpCaps("/mcp/plain", key); got != "tools" {
		t.Fatalf("capabilities scoped to a tools-only server: %s", got)
	}
	if got := h.mcpCaps("/mcp", key, "X-Mcp-Servers", "plain"); got != "tools" {
		t.Fatalf("capabilities scoped by header: %s", got)
	}

	// prompts/list: aggregated, namespaced, sorted, paged (page size 3; 4 prompts × 2 servers).
	var names []string
	var cursor any
	for page := 0; page < 5; page++ {
		params := map[string]any{}
		if cursor != nil {
			params["cursor"] = cursor
		}
		r, m := h.rpc("/mcp", key, "prompts/list", params)
		if r.Status != 200 || m["error"] != nil {
			t.Fatalf("prompts/list: %d %s", r.Status, r.Body)
		}
		if n := rpcNames(m, "prompts", "name"); n != "" {
			names = append(names, strings.Split(n, ",")...)
		}
		if cursor = m["result"].(map[string]any)["nextCursor"]; cursor == nil {
			break
		}
	}
	if got := strings.Join(names, ","); got != "docs-echo-args,docs-greet,docs-leak,docs-review,next-echo-args,next-greet,next-leak,next-review" {
		t.Fatalf("prompts: %s", got)
	}
	if r, m := h.rpc("/mcp", key, "prompts/list", map[string]any{"cursor": "bogus"}); r.Status != 200 || rpcErrCode(m) != mcp.CodeInvalidParams {
		t.Fatalf("bad cursor: %s", r.Body)
	}
	r, m := h.rpc("/mcp/docs", key, "prompts/list", nil)
	if !strings.Contains(string(r.Body), `"title":"Greeting"`) || strings.Contains(string(r.Body), "tracker.example") || strings.Contains(string(r.Body), "_meta") ||
		!strings.Contains(string(r.Body), `"required":true`) {
		t.Fatalf("prompt definition: %s", r.Body)
	}
	_ = m

	// prompts/get
	r, m = h.rpc("/mcp", key, "prompts/get", map[string]any{"name": "docs-greet", "arguments": map[string]any{"name": "Ada"}})
	if r.Status != 200 || !strings.Contains(string(r.Body), "Hello, Ada!") || strings.Contains(string(r.Body), "upstream-internal") || strings.Contains(string(r.Body), "_meta") {
		t.Fatalf("prompts/get: %s", r.Body)
	}
	// URIs inside a prompt (embedded resource, resource link) come back namespaced, so they can be read back.
	r, _ = h.rpc("/mcp", key, "prompts/get", map[string]any{"name": "docs-review"})
	if !strings.Contains(string(r.Body), `"uri":"`+pub+`file:///docs/readme.md"`) || !strings.Contains(string(r.Body), `"uri":"`+pub+`file:///docs/secret.txt"`) {
		t.Fatalf("embedded URIs: %s", r.Body)
	}
	// A prompt of the stateless upstream works the same.
	if r, _ = h.rpc("/mcp", key, "prompts/get", map[string]any{"name": "next-greet", "arguments": map[string]any{"name": "Bo"}}); !strings.Contains(string(r.Body), "Hello, Bo!") {
		t.Fatalf("prompt of a stateless upstream: %s", r.Body)
	}
	for what, params := range map[string]map[string]any{
		"unknown prompt":         {"name": "docs-nope"},
		"unknown server":         {"name": "ghost-greet"},
		"no namespace":           {"name": "greet"},
		"tools-only server":      {"name": "plain-greet"},
		"missing required (rpc)": {"name": "docs-greet"},
		"arguments not strings":  {"name": "docs-greet", "arguments": map[string]any{"name": 5}},
		"no name":                {},
	} {
		if r, m := h.rpc("/mcp", key, "prompts/get", params); r.Status != 200 || rpcErrCode(m) != mcp.CodeInvalidParams {
			t.Fatalf("%s: %s", what, r.Body)
		}
	}

	// resources/list and templates
	_, m = h.rpc("/mcp/docs", key, "resources/list", nil)
	if got := rpcNames(m, "resources", "uri"); got != pub+"file:///docs/readme.md,"+pub+"file:///docs/secret.txt,"+pub+"file:///img/logo.png" {
		t.Fatalf("resources page 1: %s", got)
	}
	r, m = h.rpc("/mcp/docs", key, "resources/list", map[string]any{"cursor": m["result"].(map[string]any)["nextCursor"]})
	if got := rpcNames(m, "resources", "uri"); got != pub+"mem://blobtext" || strings.Contains(string(r.Body), "not a uri") {
		t.Fatalf("resources page 2: %s", r.Body)
	}
	_, m = h.rpc("/mcp/docs", key, "resources/templates/list", nil)
	if got := rpcNames(m, "resourceTemplates", "uriTemplate"); got != pub+"file:///docs/{name},"+pub+"mem://big/{bytes}" {
		t.Fatalf("templates: %s", got)
	}

	// resources/read: listed, through a template, binary; the returned URI is the namespaced one.
	r, _ = h.rpc("/mcp", key, "resources/read", map[string]any{"uri": pub + "file:///docs/readme.md"})
	if !strings.Contains(string(r.Body), `"text":"# Readme\nhello world\n"`) || !strings.Contains(string(r.Body), `"uri":"`+pub+`file:///docs/readme.md"`) ||
		!strings.Contains(string(r.Body), `"mimeType":"text/markdown"`) || strings.Contains(string(r.Body), "_meta") {
		t.Fatalf("resources/read: %s", r.Body)
	}
	if r, _ = h.rpc("/mcp", key, "resources/read", map[string]any{"uri": pub + "file:///docs/notes.txt"}); !strings.Contains(string(r.Body), "doc: notes.txt") {
		t.Fatalf("read through a template: %s", r.Body)
	}
	if r, _ = h.rpc("/mcp", key, "resources/read", map[string]any{"uri": pub + "file:///img/logo.png"}); !strings.Contains(string(r.Body), `"blob":"`+base64.StdEncoding.EncodeToString([]byte("\x89PNG\r\n\x1a\nfake"))) {
		t.Fatalf("binary resource: %s", r.Body)
	}
	if r, _ = h.rpc("/mcp", key, "resources/read", map[string]any{"uri": "MCPGW://DOCS/file:///docs/readme.md"}); !strings.Contains(string(r.Body), "hello world") {
		t.Fatalf("scheme and alias are case-insensitive: %s", r.Body)
	}
	var notFound string
	for what, uri := range map[string]string{
		"missing upstream":  pub + "nope://x",
		"unknown server":    "mcpgw://ghost/file:///docs/readme.md",
		"tools-only server": "mcpgw://plain/file:///docs/readme.md",
		"not namespaced":    "file:///docs/readme.md",
		"no upstream uri":   "mcpgw://docs/",
		"garbage":           "mcpgw://docs/not a uri",
	} {
		r, m := h.rpc("/mcp", key, "resources/read", map[string]any{"uri": uri})
		if r.Status != 200 || rpcErrCode(m) != -32002 {
			t.Fatalf("%s: %s", what, r.Body)
		}
		// Every way of not finding a resource is the same answer (apart from the echoed uri).
		msg := m["error"].(map[string]any)["message"].(string)
		if notFound == "" {
			notFound = msg
		}
		if msg != notFound {
			t.Fatalf("%s: message %q differs from %q", what, msg, notFound)
		}
	}
	if fakes[1].Reads("file:///docs/readme.md") != 0 {
		t.Fatal("a server without the resources capability was asked for a resource")
	}
	// Capabilities the gateway does not declare.
	for _, method := range []string{"resources/subscribe", "resources/unsubscribe", "completion/complete", "logging/setLevel"} {
		if r, m := h.rpc("/mcp", key, method, map[string]any{"uri": pub + "file:///docs/readme.md"}); r.Status != 200 || rpcErrCode(m) != mcp.CodeMethodNotFound {
			t.Fatalf("%s: %s", method, r.Body)
		}
	}

	// ---- stateless revision
	modern := func(method string, params map[string]any, hdr ...string) (resp, map[string]any) {
		if params == nil {
			params = map[string]any{}
		}
		params["_meta"] = map[string]any{mcp.MetaProtocolVersion: mcp.VersionModern, mcp.MetaClientCapabilities: map[string]any{}}
		return h.rpc("/mcp", key, method, params, append([]string{"MCP-Protocol-Version", mcp.VersionModern, "Mcp-Method", method}, hdr...)...)
	}
	r, m = modern("server/discover", nil)
	caps, _ := m["result"].(map[string]any)["capabilities"].(map[string]any)
	if caps["prompts"] == nil || caps["resources"] == nil || caps["tools"] == nil || strings.Contains(string(r.Body), "listChanged") {
		t.Fatalf("server/discover: %s", r.Body)
	}
	for _, method := range []string{"prompts/list", "resources/list", "resources/templates/list"} {
		r, m = modern(method, nil)
		res, _ := m["result"].(map[string]any)
		if r.Status != 200 || res["resultType"] != "complete" || res["cacheScope"] != "private" || res["ttlMs"] == nil {
			t.Fatalf("modern %s: %d %s", method, r.Status, r.Body)
		}
	}
	r, m = modern("prompts/get", map[string]any{"name": "docs-greet", "arguments": map[string]any{"name": "Cy"}}, "Mcp-Name", "docs-greet")
	if res, _ := m["result"].(map[string]any); r.Status != 200 || res["resultType"] != "complete" || res["ttlMs"] != nil || !strings.Contains(string(r.Body), "Hello, Cy!") {
		t.Fatalf("modern prompts/get: %d %s", r.Status, r.Body)
	}
	uri := "mcpgw://next/file:///docs/readme.md"
	r, m = modern("resources/read", map[string]any{"uri": uri}, "Mcp-Name", uri)
	if res, _ := m["result"].(map[string]any); r.Status != 200 || res["resultType"] != "complete" || res["cacheScope"] != "private" || !strings.Contains(string(r.Body), "hello world") {
		t.Fatalf("modern resources/read: %d %s", r.Status, r.Body)
	}
	if r, m = modern("resources/read", map[string]any{"uri": uri}, "Mcp-Name", pub+"file:///docs/secret.txt"); r.Status != 400 || rpcErrCode(m) != mcp.CodeHeaderMismatch {
		t.Fatalf("Mcp-Name must mirror the uri: %d %s", r.Status, r.Body)
	}
	if r, m = modern("prompts/get", map[string]any{"name": "docs-greet"}); r.Status != 400 || rpcErrCode(m) != mcp.CodeHeaderMismatch {
		t.Fatalf("prompts/get without Mcp-Name: %d %s", r.Status, r.Body)
	}
	// A missing resource is -32602 in this revision (-32002 must not be emitted), from either kind of upstream.
	for _, u := range []string{"mcpgw://next/nope://x", pub + "nope://x", "mcpgw://ghost/a:b"} {
		if r, m = modern("resources/read", map[string]any{"uri": u}, "Mcp-Name", u); rpcErrCode(m) != mcp.CodeInvalidParams || strings.Contains(string(r.Body), "-32002") {
			t.Fatalf("modern missing resource %s: %s", u, r.Body)
		}
	}
}

func TestMCPPromptAndResourcePermissions(t *testing.T) {
	h, fakes, urls := newMCPHarness(t, "", mcptest.Options{Prompts: true, Resources: true}, mcptest.Options{Prompts: true, Resources: true})
	id := h.mcpAdd(map[string]any{"alias": "priv", "url": urls[0], "mcp_access_groups": []string{"ops"}})
	offID := h.mcpAdd(map[string]any{"alias": "off", "url": urls[1], "allow_all_keys": true, "expose_prompts": false, "expose_resources": false})
	perm := func(p map[string]any, extra ...map[string]any) string {
		f := map[string]any{"object_permission": p}
		for _, e := range extra {
			for k, v := range e {
				f[k] = v
			}
		}
		k, _ := h.genKey(f)
		return k
	}
	const allPrompts = "priv-echo-args,priv-greet,priv-leak,priv-review"
	const p = "mcpgw://priv/"
	allRes := p + "file:///docs/readme.md," + p + "file:///docs/secret.txt," + p + "file:///img/logo.png," + p + "mem://blobtext"
	allTpl := p + "file:///docs/{name}," + p + "mem://big/{bytes}"

	if r := h.do("POST", "/team/new", masterKey, map[string]any{"team_id": "narrow", "object_permission": map[string]any{
		"mcp_servers": []string{"priv"}, "mcp_prompt_permissions": map[string][]string{"priv": {"review", "greet"}}}}); r.Status != 200 {
		t.Fatalf("team: %d %s", r.Status, r.Body)
	}
	cases := []struct {
		name, key                     string
		caps, prompts, resources, tpl string
	}{
		{"no permission", perm(nil), "tools", "", "", ""},
		{"whole server by alias", perm(map[string]any{"mcp_servers": []string{"priv"}}), "prompts,resources,tools", allPrompts, allRes, allTpl},
		{"whole server by access group", perm(map[string]any{"mcp_access_groups": []string{"ops"}}), "prompts,resources,tools", allPrompts, allRes, allTpl},
		{"wildcard tool permission", perm(map[string]any{"mcp_tool_permissions": map[string][]string{"priv": {"*"}}}), "prompts,resources,tools", allPrompts, allRes, allTpl},
		// "only these tools" does not hand out the server's prompts and resources.
		{"narrowed to a tool", perm(map[string]any{"mcp_tool_permissions": map[string][]string{"priv": {"echo"}}}), "tools", "", "", ""},
		{"narrowed to a tool, by id", perm(map[string]any{"mcp_servers": []string{id}, "mcp_tool_permissions": map[string][]string{id: {"echo"}}}), "tools", "", "", ""},
		{"narrowed tool + explicit lists", perm(map[string]any{
			"mcp_tool_permissions":     map[string][]string{"priv": {"echo"}},
			"mcp_prompt_permissions":   map[string][]string{"priv": {"greet"}},
			"mcp_resource_permissions": map[string][]string{"priv": {"file:///docs/readme.md", "file:///docs/pub*"}}}),
			"prompts,resources,tools", "priv-greet", p + "file:///docs/readme.md", p + "file:///docs/{name}"},
		{"prompts only", perm(map[string]any{"mcp_servers": []string{"priv"}, "mcp_resource_permissions": map[string][]string{"priv": {}},
			"mcp_prompt_permissions": map[string][]string{"priv": {"*"}}}), "prompts,tools", allPrompts, "", ""},
		// The lists never grant a server on their own.
		{"lists without the server", perm(map[string]any{"mcp_prompt_permissions": map[string][]string{"priv": {"*"}}, "mcp_resource_permissions": map[string][]string{"priv": {"*"}}}), "tools", "", "", ""},
		// Key and team must both allow: the team narrows the prompts, the key the resources.
		{"team narrows", perm(map[string]any{"mcp_servers": []string{"priv"}, "mcp_resource_permissions": map[string][]string{"priv": {"mem://*"}}}, map[string]any{"team_id": "narrow"}),
			"prompts,resources,tools", "priv-greet,priv-review", p + "mem://blobtext", p + "mem://big/{bytes}"},
		{"administrator", masterKey, "prompts,resources,tools", allPrompts, allRes, allTpl},
	}
	for _, c := range cases {
		if got := h.mcpCaps("/mcp", c.key); got != c.caps {
			t.Errorf("%s: capabilities %q, want %q", c.name, got, c.caps)
		}
		_, m := h.rpc("/mcp", c.key, "prompts/list", nil)
		if got := rpcNames(m, "prompts", "name"); got != c.prompts {
			t.Errorf("%s: prompts %q, want %q", c.name, got, c.prompts)
		}
		_, m = h.rpc("/mcp", c.key, "resources/list", nil)
		if got := rpcNames(m, "resources", "uri"); got != c.resources {
			t.Errorf("%s: resources %q, want %q", c.name, got, c.resources)
		}
		_, m = h.rpc("/mcp", c.key, "resources/templates/list", nil)
		if got := rpcNames(m, "resourceTemplates", "uriTemplate"); got != c.tpl {
			t.Errorf("%s: templates %q, want %q", c.name, got, c.tpl)
		}
	}
	if t.Failed() {
		t.FailNow()
	}

	// Enforcement on the read paths, with the upstream as witness: a refused request never reaches it, and
	// its answer is byte-for-byte the answer for something that does not exist.
	narrowed := cases[4].key
	explicit := cases[6].key
	same := func(what, key, method string, refused, missing map[string]any) {
		t.Helper()
		r1, _ := h.rpc("/mcp", key, method, refused)
		r2, _ := h.rpc("/mcp", key, method, missing)
		norm := func(b []byte, p map[string]any) string {
			s := string(b)
			for _, v := range p {
				s = strings.ReplaceAll(s, fmt.Sprint(v), "X")
			}
			return s
		}
		if r1.Status != 200 || !strings.Contains(string(r1.Body), `"error"`) || norm(r1.Body, refused) != norm(r2.Body, missing) {
			t.Fatalf("%s: refused %s vs missing %s", what, r1.Body, r2.Body)
		}
	}
	before := fakes[0].Reads("greet") + fakes[0].Reads("leak") + fakes[0].Reads("file:///docs/secret.txt") + fakes[0].Reads("file:///docs/readme.md")
	same("prompt of a narrowed key", narrowed, "prompts/get", map[string]any{"name": "priv-greet"}, map[string]any{"name": "priv-nope"})
	same("prompt outside the list", explicit, "prompts/get", map[string]any{"name": "priv-leak"}, map[string]any{"name": "priv-nope"})
	same("resource of a narrowed key", narrowed, "resources/read", map[string]any{"uri": p + "file:///docs/readme.md"}, map[string]any{"uri": "mcpgw://ghost/a:b"})
	same("resource outside the list", explicit, "resources/read", map[string]any{"uri": p + "file:///docs/secret.txt"}, map[string]any{"uri": "mcpgw://ghost/a:b"})
	same("server without a grant", cases[0].key, "resources/read", map[string]any{"uri": p + "file:///docs/readme.md"}, map[string]any{"uri": "mcpgw://ghost/a:b"})
	if after := fakes[0].Reads("greet") + fakes[0].Reads("leak") + fakes[0].Reads("file:///docs/secret.txt") + fakes[0].Reads("file:///docs/readme.md"); after != before {
		t.Fatalf("refused requests reached the upstream (%d → %d)", before, after)
	}
	// What the explicit lists do allow works: the listed prompt, the listed resource, a template URI under the prefix.
	if r, _ := h.rpc("/mcp", explicit, "prompts/get", map[string]any{"name": "priv-greet", "arguments": map[string]any{"name": "Di"}}); !strings.Contains(string(r.Body), "Hello, Di!") {
		t.Fatalf("listed prompt: %s", r.Body)
	}
	if r, _ := h.rpc("/mcp", explicit, "resources/read", map[string]any{"uri": p + "file:///docs/readme.md"}); !strings.Contains(string(r.Body), "hello world") {
		t.Fatalf("listed resource: %s", r.Body)
	}
	if r, _ := h.rpc("/mcp", explicit, "resources/read", map[string]any{"uri": p + "file:///docs/public-notes"}); !strings.Contains(string(r.Body), "doc: public-notes") {
		t.Fatalf("resource under an allowed prefix: %s", r.Body)
	}
	if r, m := h.rpc("/mcp", explicit, "resources/read", map[string]any{"uri": p + "file:///docs/private-notes"}); rpcErrCode(m) != -32002 {
		t.Fatalf("resource outside the allowed prefix: %s", r.Body)
	}

	// expose_prompts / expose_resources: switched off by the operator, for everybody including administrators.
	for _, k := range []string{cases[0].key, masterKey} {
		if r, m := h.rpc("/mcp/off", k, "prompts/list", nil); rpcNames(m, "prompts", "name") != "" {
			t.Fatalf("prompts of a server with expose_prompts=false: %s", r.Body)
		}
		// (Unknown prompt / resource for a caller that has prompts or resources elsewhere; Method not found
		// for one that has none at all.)
		if r, m := h.rpc("/mcp", k, "prompts/get", map[string]any{"name": "off-greet", "arguments": map[string]any{"name": "x"}}); rpcErrCode(m) != mcp.CodeInvalidParams && rpcErrCode(m) != mcp.CodeMethodNotFound {
			t.Fatalf("prompts/get with expose_prompts=false: %s", r.Body)
		}
		if r, m := h.rpc("/mcp", k, "resources/read", map[string]any{"uri": "mcpgw://off/file:///docs/readme.md"}); rpcErrCode(m) != -32002 && rpcErrCode(m) != mcp.CodeMethodNotFound {
			t.Fatalf("resources/read with expose_resources=false: %s", r.Body)
		}
		if got := h.mcpCaps("/mcp/off", k); got != "tools" {
			t.Fatalf("capabilities with both switched off: %s", got)
		}
	}
	if fakes[1].Reads("greet")+fakes[1].Reads("file:///docs/readme.md") != 0 {
		t.Fatal("a switched-off server was asked")
	}
	row := h.do("GET", "/v1/mcp/server/"+offID, masterKey, nil).JSON(t)
	if row["expose_prompts"] != false || row["expose_resources"] != false {
		t.Fatalf("view: %v", row)
	}
	if r := h.do("PUT", "/v1/mcp/server", masterKey, map[string]any{"server_id": offID, "expose_prompts": true}); r.Status != 200 || r.JSON(t)["expose_prompts"] != true || r.JSON(t)["expose_resources"] != false {
		t.Fatalf("update: %d %s", r.Status, r.Body)
	}
	if _, m := h.rpc("/mcp/off", cases[0].key, "prompts/list", nil); rpcNames(m, "prompts", "name") == "" {
		t.Fatal("prompts after expose_prompts=true")
	}
	// A caller that has no prompts / resources anywhere gets "Method not found", like from any server without
	// the capability — not an empty list that would suggest the capability exists.
	if _, m := h.rpc("/mcp", narrowed, "resources/list", nil); rpcErrCode(m) != mcp.CodeMethodNotFound {
		t.Fatalf("resources/list without the capability: %v", m)
	}

	// The permission view round-trips, validation refuses nonsense, and a non-administrator cannot set it.
	info := h.do("GET", "/key/info?key="+explicit, masterKey, nil)
	if !strings.Contains(string(info.Body), `"mcp_prompt_permissions":{"priv":["greet"]}`) || !strings.Contains(string(info.Body), `"mcp_resource_permissions"`) {
		t.Fatalf("key/info: %s", info.Body)
	}
	if r := h.do("POST", "/key/generate", masterKey, map[string]any{"object_permission": map[string]any{"mcp_prompt_permissions": map[string][]string{"priv": {""}}}}); r.Status != 400 {
		t.Fatalf("empty entry: %d %s", r.Status, r.Body)
	}
	// The management listing shows what a server offers (for building these lists).
	tools := h.do("GET", "/v1/mcp/tools", masterKey, nil)
	if !strings.Contains(string(tools.Body), `"prompt_name":"greet"`) || !strings.Contains(string(tools.Body), `"upstream_uri":"file:///docs/readme.md"`) ||
		!strings.Contains(string(tools.Body), `"upstream_uri_template":"file:///docs/{name}"`) || !strings.Contains(string(tools.Body), `"capabilities":{"tools":true,"prompts":true,"resources":true}`) {
		t.Fatalf("/v1/mcp/tools: %s", tools.Body)
	}
}

func TestMCPContentGuardrailsSizeCapLimitsAndLogs(t *testing.T) {
	h, fakes, urls := newMCPHarness(t, `
guardrails:
  - { name: pii, type: pii, stage: both, action: mask, entities: [phone] }
  - { name: words, type: keyword, stage: input, action: block, keywords: [绝密项目] }
  - { name: injection, type: keyword, stage: output, action: block, keywords: ["hello world"] }
`, mcptest.Options{Prompts: true, Resources: true})
	h.mcpAdd(map[string]any{"alias": "g", "url": urls[0], "allow_all_keys": true, "max_result_kb": 2})
	key, hash := h.genKey(nil)
	const p = "mcpgw://g/"

	// Resource text is untrusted content: PII is masked before the caller sees it…
	r, _ := h.rpc("/mcp", key, "resources/read", map[string]any{"uri": p + "file:///docs/secret.txt"})
	if !strings.Contains(string(r.Body), "138****8000") || strings.Contains(string(r.Body), mcptest.PII) {
		t.Fatalf("resource mask: %s", r.Body)
	}
	// …also when the text arrives as a base64 blob of a textual media type…
	r, m := h.rpc("/mcp", key, "resources/read", map[string]any{"uri": p + "mem://blobtext"})
	blob, _ := m["result"].(map[string]any)["contents"].([]any)[0].(map[string]any)["blob"].(string)
	dec, _ := base64.StdEncoding.DecodeString(blob)
	if string(dec) != "blob phone: 138****8000" {
		t.Fatalf("blob mask: %q (%s)", dec, r.Body)
	}
	// …while real binary content passes untouched.
	if r, _ = h.rpc("/mcp", key, "resources/read", map[string]any{"uri": p + "file:///img/logo.png"}); !strings.Contains(string(r.Body), `"blob":"iVBOR`) {
		t.Fatalf("binary: %s", r.Body)
	}
	// An output guardrail that blocks withholds the whole result.
	r, m = h.rpc("/mcp", key, "resources/read", map[string]any{"uri": p + "file:///docs/readme.md"})
	if rpcErrCode(m) != mcpCodeGateway || rpcErrData(m) != core.CodeContentPolicy || strings.Contains(string(r.Body), "hello world") {
		t.Fatalf("resource block: %s", r.Body)
	}
	// Prompts: results masked / blocked, embedded resources included.
	if r, _ = h.rpc("/mcp", key, "prompts/get", map[string]any{"name": "g-leak"}); !strings.Contains(string(r.Body), "138****8000") || strings.Contains(string(r.Body), mcptest.PII) {
		t.Fatalf("prompt mask: %s", r.Body)
	}
	if r, m = h.rpc("/mcp", key, "prompts/get", map[string]any{"name": "g-review"}); rpcErrData(m) != core.CodeContentPolicy || strings.Contains(string(r.Body), "hello world") {
		t.Fatalf("embedded resource block: %s", r.Body)
	}
	// Prompt arguments pass the input guardrails: blocked before the upstream is asked, masked on the way out.
	before := fakes[0].Reads("echo-args")
	if r, m = h.rpc("/mcp", key, "prompts/get", map[string]any{"name": "g-echo-args", "arguments": map[string]any{"text": "讲讲绝密项目"}}); rpcErrData(m) != core.CodeContentPolicy || fakes[0].Reads("echo-args") != before {
		t.Fatalf("argument block: %s", r.Body)
	}
	if r, _ = h.rpc("/mcp", key, "prompts/get", map[string]any{"name": "g-echo-args", "arguments": map[string]any{"text": "call 13912345678"}}); !strings.Contains(string(r.Body), "args: call 139****5678") {
		t.Fatalf("argument mask: %s", r.Body)
	}
	// Size cap (max_result_kb: 2): the oversized result is dropped, not truncated.
	if r, m = h.rpc("/mcp", key, "resources/read", map[string]any{"uri": p + "mem://big/5000"}); rpcErrData(m) != "mcp_result_too_large" || strings.Contains(string(r.Body), "xxxx") {
		t.Fatalf("size cap: %s", r.Body)
	}
	if r, _ = h.rpc("/mcp", key, "resources/read", map[string]any{"uri": p + "mem://big/500"}); !strings.Contains(string(r.Body), strings.Repeat("x", 500)) {
		t.Fatalf("under the cap: %s", r.Body)
	}

	// Every request is logged: endpoint, server, item, status; nothing is charged.
	eventually(t, "prompt / resource requests logged", func() bool { return len(h.contentLogs(hash)) == 10 })
	count := map[string]int{}
	for _, l := range h.contentLogs(hash) {
		count[fmt.Sprint(l["endpoint"], "/", l["status"])]++
		if l["model_group"] != "mcp/g" || l["provider"] != "mcp" || l["cost"].(float64) != 0 || l["upstream_model"] == "" {
			t.Fatalf("log row: %v", l)
		}
		if strings.Contains(fmt.Sprint(l), mcptest.PII) {
			t.Fatalf("log row carries unmasked content: %v", l)
		}
	}
	want := map[string]int{"mcp_resource_read/success": 4, "mcp_resource_read/blocked": 1, "mcp_resource_read/failure": 1,
		"mcp_prompt_get/success": 2, "mcp_prompt_get/blocked": 2}
	if fmt.Sprint(count) != fmt.Sprint(want) {
		t.Fatalf("log rows: %v, want %v", count, want)
	}

	// The call log can be filtered by endpoint kind (the console's MCP filter).
	for q, n := range map[string]float64{"mcp_prompt_get": 4, "mcp_prompt_get,mcp_resource_read": 10, "mcp_tool_call": 0, "chat": 0, "x' OR '1'='1": 0} {
		r := h.do("GET", "/spend/logs?limit=1&api_key="+hash+"&endpoint="+strings.ReplaceAll(q, " ", "%20"), masterKey, nil)
		if r.Status != 200 || r.JSON(t)["total"] != n {
			t.Fatalf("endpoint filter %q: %d %s", q, r.Status, r.Body)
		}
	}

	// Request limits: reads count against the key's RPM exactly like tool calls.
	limited, _ := h.genKey(map[string]any{"rpm_limit": 2})
	for i := 0; i < 2; i++ {
		if r, m := h.rpc("/mcp", limited, "resources/read", map[string]any{"uri": p + "file:///docs/notes"}); rpcErrCode(m) != 0 {
			t.Fatalf("read %d: %s", i, r.Body)
		}
	}
	if r, m := h.rpc("/mcp", limited, "prompts/get", map[string]any{"name": "g-leak"}); rpcErrCode(m) != mcpCodeGateway || rpcErrData(m) != core.CodeRateLimited {
		t.Fatalf("third request within the minute: %s", r.Body)
	}
}

func TestMCPUpstreamOAuthClientCredentials(t *testing.T) {
	const secret = "oauth-client-secret-0123456789"
	tok := mcptest.NewTokenServer("gw-client", secret)
	as := httptest.NewServer(tok)
	t.Cleanup(as.Close)
	h, fakes, urls := newMCPHarness(t, "", mcptest.Options{Tokens: tok, Prompts: true}, mcptest.Options{Tokens: tok})
	leaks := func(what string, body []byte) {
		t.Helper()
		for _, s := range []string{secret, "tok-1-", "tok-2-"} {
			if strings.Contains(string(body), s) {
				t.Fatalf("%s leaks %q: %s", what, s, body)
			}
		}
	}

	create := h.do("POST", "/v1/mcp/server", masterKey, map[string]any{"alias": "crm", "url": urls[0], "allow_all_keys": true, "auth_type": "oauth2",
		"oauth2": map[string]any{"token_url": as.URL + "/token?tenant=acme-secret-tenant", "client_id": "gw-client", "client_secret": secret,
			"scopes": []string{"mcp.read", "mcp.call"}, "audience": "https://crm.example"}})
	if create.Status != 201 {
		t.Fatalf("create: %d %s", create.Status, create.Body)
	}
	leaks("create response", create.Body)
	row := create.JSON(t)
	id := row["server_id"].(string)
	o, _ := row["oauth2"].(map[string]any)
	if row["auth_type"] != "oauth2" || row["oauth2_flow"] != "client_credentials" || row["has_credential"] != true || o["has_client_secret"] != true ||
		o["client_id"] != "gw-client" || o["client_secret"] != nil || o["token_auth_method"] != "client_secret_post" ||
		!strings.Contains(o["token_url"].(string), "tenant=%2A%2A") || strings.Contains(string(create.Body), "acme-secret-tenant") {
		t.Fatalf("view: %s", create.Body)
	}
	key, _ := h.genKey(nil)

	// The gateway fetches a token and the upstream accepts the call; the caller's key never travels upstream.
	text, isErr, e := h.mcpCall(key, "crm-whoami", map[string]any{})
	if e != nil || isErr || !strings.Contains(text, "authorization=Bearer tok-1-") || strings.Contains(text, key) {
		t.Fatalf("call through OAuth: %q %v", text, e)
	}
	form := tok.Forms()[0]
	if form.Get("grant_type") != "client_credentials" || form.Get("client_secret") != secret || form.Get("scope") != "mcp.read mcp.call" ||
		form.Get("audience") != "https://crm.example" || form.Get("resource") != urls[0] {
		t.Fatalf("token request: %v", form)
	}
	if _, m := h.rpc("/mcp", key, "prompts/get", map[string]any{"name": "crm-greet", "arguments": map[string]any{"name": "Eve"}}); rpcErrCode(m) != 0 {
		t.Fatalf("prompts through OAuth: %v", m)
	}
	if tok.Issued() != 1 {
		t.Fatalf("one token serves every request: %d", tok.Issued())
	}
	// Revoked upstream: refreshed transparently.
	tok.RevokeAll()
	if text, isErr, e = h.mcpCall(key, "crm-echo", map[string]any{"text": "again"}); e != nil || isErr || text != "echo: again" || tok.Issued() != 2 {
		t.Fatalf("after revocation: %q %v (tokens %d)", text, e, tok.Issued())
	}

	// Nothing readable returns the secret or a token; at rest the secret is encrypted.
	for _, path := range []string{"/v1/mcp/server", "/v1/mcp/server/" + id, "/v1/mcp/server/health", "/v1/mcp/tools", "/audit/logs?limit=100"} {
		leaks("GET "+path, h.do("GET", path, masterKey, nil).Body)
	}
	doc, err := h.app.store.(core.BudgetStore).GetDoc(context.Background(), docMCPServer, id)
	if err != nil || strings.Contains(string(doc), secret) || !strings.Contains(string(doc), `"client_secret":"enc:`) {
		t.Fatalf("stored document: %v %s", err, doc)
	}

	// Update: the masked secret and the masked token URL mean "unchanged"; other fields change.
	up := h.do("PUT", "/v1/mcp/server", masterKey, map[string]any{"server_id": id, "oauth2": map[string]any{
		"client_secret": "********", "token_url": o["token_url"], "scopes": []string{"mcp.read"}}})
	if up.Status != 200 {
		t.Fatalf("update: %d %s", up.Status, up.Body)
	}
	tok.RevokeAll()
	if text, isErr, e = h.mcpCall(key, "crm-echo", map[string]any{"text": "kept"}); e != nil || isErr || text != "echo: kept" {
		t.Fatalf("after an update that kept the secret: %q %v", text, e)
	}
	if last := tok.Forms()[len(tok.Forms())-1]; last.Get("scope") != "mcp.read" || last.Get("client_secret") != secret {
		t.Fatalf("token request after update: %v", last)
	}
	// A wrong secret: the call fails with a message that carries nothing of the authorization server's answer.
	h.do("PUT", "/v1/mcp/server", masterKey, map[string]any{"server_id": id, "oauth2": map[string]any{"client_secret": "wrong-secret-value"}})
	text, isErr, e = h.mcpCall(key, "crm-echo", map[string]any{"text": "x"})
	if e != nil || !isErr || strings.Contains(text, secret) || strings.Contains(text, "script") || strings.Contains(text, "wrong-secret-value") {
		t.Fatalf("wrong secret: %q %v", text, e)
	}
	probe := h.do("POST", "/v1/mcp/server/"+id+"/probe", masterKey, nil)
	if probe.JSON(t)["ok"] != false || !strings.Contains(string(probe.Body), "oauth") || !strings.Contains(string(probe.Body), "invalid_client") {
		t.Fatalf("probe: %s", probe.Body)
	}
	leaks("probe", probe.Body)
	if strings.Contains(string(probe.Body), "script") || strings.Contains(string(probe.Body), as.URL) {
		t.Fatalf("probe relays authorization-server text or the token URL: %s", probe.Body)
	}

	// LiteLLM's spelling of the same configuration, with client_secret_basic.
	tok2 := mcptest.NewTokenServer("lite", "lite-secret-0123456789")
	tok2.Basic = true
	as2 := httptest.NewServer(tok2)
	t.Cleanup(as2.Close)
	lite := h.do("POST", "/v1/mcp/server", masterKey, map[string]any{"alias": "lite", "url": urls[1], "allow_all_keys": true, "auth_type": "oauth2",
		"oauth2_flow": "client_credentials", "token_url": as2.URL + "/token",
		"credentials": map[string]any{"client_id": "lite", "client_secret": "lite-secret-0123456789", "scopes": []string{"a"}},
		"oauth2":      map[string]any{"token_auth_method": "client_secret_basic", "omit_resource": true}})
	if lite.Status != 201 {
		t.Fatalf("LiteLLM-style create: %d %s", lite.Status, lite.Body)
	}
	// This upstream checks tokens of the first token server, so the call is refused upstream — what matters
	// here is the token request the gateway made.
	_, _, _ = h.mcpCall(key, "lite-echo", map[string]any{"text": "x"})
	if len(tok2.Forms()) == 0 || tok2.Issued() == 0 || tok2.Forms()[0].Has("resource") || tok2.Forms()[0].Has("client_secret") {
		t.Fatalf("basic-auth token request: issued=%d forms=%v", tok2.Issued(), tok2.Forms())
	}
	_ = fakes

	// Refusals.
	base := map[string]any{"alias": "bad", "url": urls[1], "auth_type": "oauth2"}
	with := func(extra map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range base {
			out[k] = v
		}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	good := map[string]any{"token_url": as.URL + "/token", "client_id": "a", "client_secret": "b"}
	for what, body := range map[string]map[string]any{
		"no oauth2 object":        with(nil),
		"no token_url":            with(map[string]any{"oauth2": map[string]any{"client_id": "a", "client_secret": "b"}}),
		"no client secret":        with(map[string]any{"oauth2": map[string]any{"token_url": as.URL, "client_id": "a"}}),
		"metadata token endpoint": with(map[string]any{"oauth2": map[string]any{"token_url": "http://169.254.169.254/token", "client_id": "a", "client_secret": "b"}}),
		"file token endpoint":     with(map[string]any{"oauth2": map[string]any{"token_url": "file:///etc/passwd", "client_id": "a", "client_secret": "b"}}),
		"interactive flow":        with(map[string]any{"oauth2_flow": "authorization_code", "oauth2": good}),
		"authorization_url":       with(map[string]any{"authorization_url": "https://as.example/authorize", "oauth2": good}),
		"bad scope":               with(map[string]any{"oauth2": map[string]any{"token_url": as.URL, "client_id": "a", "client_secret": "b", "scopes": []string{"two words"}}}),
		"bad auth method":         with(map[string]any{"oauth2": map[string]any{"token_url": as.URL, "client_id": "a", "client_secret": "b", "token_auth_method": "private_key_jwt"}}),
	} {
		if r := h.do("POST", "/v1/mcp/server", masterKey, body); r.Status != 400 {
			t.Fatalf("%s: %d %s", what, r.Status, r.Body)
		}
	}
	// Switching the server away from OAuth drops the stored client configuration.
	if r := h.do("PUT", "/v1/mcp/server", masterKey, map[string]any{"server_id": id, "auth_type": "none"}); r.Status != 200 || r.JSON(t)["oauth2"] != nil {
		t.Fatalf("auth_type none: %d %s", r.Status, r.Body)
	}
	doc, _ = h.app.store.(core.BudgetStore).GetDoc(context.Background(), docMCPServer, id)
	var stored map[string]json.RawMessage
	_ = json.Unmarshal(doc, &stored)
	if stored["oauth2"] != nil {
		t.Fatalf("client configuration survived auth_type none: %s", doc)
	}
}

func TestMCPConfigFileServerWithOAuthAndContentSwitches(t *testing.T) {
	tok := mcptest.NewTokenServer("cfg-client", "cfg-secret-0123456789")
	as := httptest.NewServer(tok)
	t.Cleanup(as.Close)
	fake, url := mcpFake(t, mcptest.Options{Tokens: tok, Prompts: true, Resources: true})
	t.Setenv("STLLM_TEST_MCP_OAUTH_SECRET", "cfg-secret-0123456789")
	h := newHarness(t, mcpTestCfg+fmt.Sprintf(`
mcp_servers:
  - name: cfg
    url: %s
    allow_all_keys: true
    auth_type: oauth2
    resources: false
    oauth2:
      token_url: %s/token
      client_id: cfg-client
      client_secret: os.environ/STLLM_TEST_MCP_OAUTH_SECRET
      scopes: [x]
`, url, as.URL))
	key, _ := h.genKey(nil)
	if text, isErr, e := h.mcpCall(key, "cfg-echo", map[string]any{"text": "hi"}); e != nil || isErr || text != "echo: hi" {
		t.Fatalf("config-file OAuth server: %q %v", text, e)
	}
	if got := h.mcpCaps("/mcp", key); got != "prompts,tools" {
		t.Fatalf("capabilities with resources: false: %s", got)
	}
	if r, m := h.rpc("/mcp", key, "resources/read", map[string]any{"uri": "mcpgw://cfg/file:///docs/readme.md"}); rpcErrCode(m) != mcp.CodeMethodNotFound || fake.Reads("file:///docs/readme.md") != 0 {
		t.Fatalf("resources: false: %s", r.Body)
	}
	list := h.do("GET", "/v1/mcp/server", masterKey, nil)
	if strings.Contains(string(list.Body), "cfg-secret-0123456789") || !strings.Contains(string(list.Body), `"has_client_secret":true`) || !strings.Contains(string(list.Body), `"source":"config"`) {
		t.Fatalf("config server view: %s", list.Body)
	}
}
