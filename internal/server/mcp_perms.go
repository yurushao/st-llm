package server

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"stllm/internal/auth"
	"stllm/internal/config"
	"stllm/internal/core"
	"stllm/internal/mcp"
)

// MCP access control.
//
// A caller reaches an MCP server when
//
//   - it is a global administrator (master key, admin-role key), or
//   - the server is marked allow_all_keys, or
//   - every level that defines MCP permissions for the caller — its key, its team, its organization — grants
//     the server. Levels that define nothing do not take part; when no level defines anything only
//     allow_all_keys servers are reachable (default deny).
//
// A level grants a server by listing it in mcp_servers (id, alias or name), by sharing an access group with
// it (mcp_access_groups), by naming tools of it in mcp_tool_permissions, or through a toolset (mcp_toolsets).
// mcp_tool_permissions and toolsets also narrow the tools: with toolsets present, only the toolsets' tools
// are usable at that level.
//
// The permissions are LiteLLM's object_permission. They are stored in the gateway-owned metadata slot of the
// key / team / organization record (auth.ReservedMetadataKey), which no client-supplied metadata can write:
// mcpKeepPerm / mcpApplyPerm wrap every create/update patch, and only a global administrator's
// object_permission field changes them (team administrators are refused the field by name).

const mcpPermSlot = "object_permission"

// mcpWildcard in mcp_tool_permissions grants every tool of the server.
const mcpWildcard = "*"

type mcpPerm struct {
	Servers      []string            `json:"mcp_servers,omitempty"`
	AccessGroups []string            `json:"mcp_access_groups,omitempty"`
	ToolPerms    map[string][]string `json:"mcp_tool_permissions,omitempty"`
	Toolsets     []string            `json:"mcp_toolsets,omitempty"`
}

func (p *mcpPerm) defined() bool {
	return p != nil && (len(p.Servers) > 0 || len(p.AccessGroups) > 0 || len(p.ToolPerms) > 0 || len(p.Toolsets) > 0)
}

// mcpPermOf reads the object permission from a record's metadata (nil when none is stored).
func mcpPermOf(meta map[string]any) *mcpPerm {
	sys, _ := meta[auth.ReservedMetadataKey].(map[string]any)
	raw, ok := sys[mcpPermSlot]
	if !ok || raw == nil {
		return nil
	}
	var p mcpPerm
	if remarshal(raw, &p) != nil {
		return &mcpPerm{} // unreadable: an empty permission grants nothing
	}
	return &p
}

// mcpKeepPerm captures the gateway-owned metadata slot before a patch is applied to the record.
func mcpKeepPerm(meta map[string]any) any { return meta[auth.ReservedMetadataKey] }

// mcpApplyPerm finishes a key / team / organization patch: it restores the gateway-owned metadata slot
// (whatever the client sent under that name is dropped) and applies the object_permission field.
func (a *App) mcpApplyPerm(p patch, meta *map[string]any, kept any) error {
	delete(*meta, auth.ReservedMetadataKey)
	if kept != nil {
		if *meta == nil {
			*meta = map[string]any{}
		}
		(*meta)[auth.ReservedMetadataKey] = kept
	}
	if !p.has(mcpPermSlot) {
		return nil
	}
	sys, _ := (*meta)[auth.ReservedMetadataKey].(map[string]any)
	if p.isNull(mcpPermSlot) {
		if sys != nil {
			sys = shallowCopy(sys)
			delete(sys, mcpPermSlot)
			if len(sys) == 0 {
				delete(*meta, auth.ReservedMetadataKey)
			} else {
				(*meta)[auth.ReservedMetadataKey] = sys
			}
		}
		return nil
	}
	var in struct {
		Servers      []string            `json:"mcp_servers"`
		AccessGroups []string            `json:"mcp_access_groups"`
		ToolPerms    map[string][]string `json:"mcp_tool_permissions"`
		Toolsets     []string            `json:"mcp_toolsets"`
	}
	if err := json.Unmarshal(p[mcpPermSlot], &in); err != nil {
		return paramErr(mcpPermSlot, "object_permission 必须是 {mcp_servers, mcp_access_groups, mcp_tool_permissions, mcp_toolsets}")
	}
	perm := mcpPerm{Servers: in.Servers, AccessGroups: in.AccessGroups, ToolPerms: in.ToolPerms, Toolsets: in.Toolsets}
	if err := validMCPPerm(&perm); err != nil {
		return err
	}
	var stored map[string]any
	if err := remarshal(perm, &stored); err != nil {
		return err
	}
	if sys == nil {
		sys = map[string]any{}
	} else {
		sys = shallowCopy(sys)
	}
	sys[mcpPermSlot] = stored
	if *meta == nil {
		*meta = map[string]any{}
	}
	(*meta)[auth.ReservedMetadataKey] = sys
	return nil
}

func validMCPPerm(p *mcpPerm) error {
	bad := func(list []string) bool {
		if len(list) > 256 {
			return true
		}
		for _, s := range list {
			if s == "" || len(s) > 256 {
				return true
			}
		}
		return false
	}
	if bad(p.Servers) || bad(p.AccessGroups) || bad(p.Toolsets) || len(p.ToolPerms) > 256 {
		return paramErr(mcpPermSlot, "object_permission 中的列表最多 256 项, 每项为 1~256 个字符的字符串")
	}
	for k, v := range p.ToolPerms {
		if k == "" || len(k) > 256 || bad(v) {
			return paramErr(mcpPermSlot, "object_permission.mcp_tool_permissions 必须是 {服务: [工具名, ...]}")
		}
	}
	return nil
}

// mcpPermView moves the stored permission out of the metadata slot into LiteLLM's object_permission field of
// a key / team / organization view. The reserved slot itself is never shown.
func mcpPermView(m map[string]any) {
	meta, _ := m["metadata"].(map[string]any)
	sys, ok := meta[auth.ReservedMetadataKey].(map[string]any)
	if !ok {
		return
	}
	if perm, has := sys[mcpPermSlot]; has {
		m[mcpPermSlot] = perm
	}
	if len(sys) == 1 && sys[mcpPermSlot] != nil {
		out := shallowCopy(meta)
		delete(out, auth.ReservedMetadataKey)
		m["metadata"] = out
	} else if _, has := sys[mcpPermSlot]; has {
		out, inner := shallowCopy(meta), shallowCopy(sys)
		delete(inner, mcpPermSlot)
		out[auth.ReservedMetadataKey] = inner
		m["metadata"] = out
	}
}

// ---------------------------------------------------------------- evaluation

type mcpPermEntry struct {
	perm *mcpPerm
	exp  time.Time
}

// levelPerm loads the object permission of a team or organization, cached for general.auth_cache_ttl (the
// same staleness every other key / team attribute has across replicas).
func (g *mcpGateway) levelPerm(ctx context.Context, cfg *config.Config, kind, id string) (*mcpPerm, error) {
	key := kind + ":" + id
	now := time.Now()
	g.permMu.Lock()
	if e, ok := g.permCache[key]; ok && now.Before(e.exp) {
		g.permMu.Unlock()
		return e.perm, nil
	}
	g.permMu.Unlock()
	var meta map[string]any
	switch kind {
	case "team":
		t, err := g.a.store.GetTeam(ctx, id)
		if err != nil {
			if errors.Is(err, core.ErrStoreNotFound) {
				return nil, nil
			}
			return nil, err
		}
		meta = t.Metadata
	case "org":
		o, err := g.a.getOrg(ctx, id)
		if err != nil {
			if errors.Is(err, core.ErrStoreNotFound) {
				return nil, nil
			}
			return nil, err
		}
		meta = o.Metadata
	}
	perm := mcpPermOf(meta)
	g.permMu.Lock()
	if len(g.permCache) > 10_000 {
		for k, e := range g.permCache {
			if now.After(e.exp) {
				delete(g.permCache, k)
			}
		}
		if len(g.permCache) > 10_000 {
			clear(g.permCache)
		}
	}
	g.permCache[key] = mcpPermEntry{perm: perm, exp: now.Add(cfg.General.AuthCacheTTL.D())}
	g.permMu.Unlock()
	return perm, nil
}

// mcpAccess is what one caller may use, evaluated against one registry snapshot.
type mcpAccess struct {
	sn     *mcpSnapshot
	all    bool       // global administrator
	levels []*mcpPerm // the levels that define MCP permissions (key, team, organization)
}

// access resolves the caller's MCP permissions. An unreadable team or organization fails closed.
func (g *mcpGateway) access(ctx context.Context, id *auth.Identity) (*mcpAccess, error) {
	ac := &mcpAccess{sn: g.snap.Load()}
	if id.IsMaster || id.Role == core.RoleAdmin {
		ac.all = true
		return ac, nil
	}
	cfg := g.a.cfg.Load()
	if p := mcpPermOf(id.Metadata); p.defined() {
		ac.levels = append(ac.levels, p)
	}
	if id.TeamID != "" {
		p, err := g.levelPerm(ctx, cfg, "team", id.TeamID)
		if err != nil {
			return nil, err
		}
		if p.defined() {
			ac.levels = append(ac.levels, p)
		}
	}
	if id.OrgID != "" {
		p, err := g.levelPerm(ctx, cfg, "org", id.OrgID)
		if err != nil {
			return nil, err
		}
		if p.defined() {
			ac.levels = append(ac.levels, p)
		}
	}
	return ac, nil
}

func refMatches(s *mcpServer, ref string) bool {
	return ref == s.rec.ID || strings.EqualFold(ref, s.rec.Alias) || strings.EqualFold(ref, s.rec.Name)
}

// levelTools evaluates one level for one server: granted reports whether the level reaches the server at
// all; tools is the set of tools it may use there (nil = every tool).
func (ac *mcpAccess) levelTools(p *mcpPerm, s *mcpServer) (granted bool, tools map[string]bool) {
	for _, ref := range p.Servers {
		if refMatches(s, ref) {
			granted = true
			break
		}
	}
	if !granted {
		for _, grp := range p.AccessGroups {
			if s.groups[grp] {
				granted = true
				break
			}
		}
	}
	restrict := func(names []string) {
		set := map[string]bool{}
		for _, n := range names {
			set[n] = true
		}
		if tools == nil {
			tools = set
			return
		}
		for n := range tools { // intersect
			if !set[n] {
				delete(tools, n)
			}
		}
	}
	for ref, names := range p.ToolPerms {
		if !refMatches(s, ref) {
			continue
		}
		granted = true
		wild := false
		for _, n := range names {
			wild = wild || n == mcpWildcard
		}
		if !wild {
			restrict(names)
		}
	}
	if len(p.Toolsets) > 0 {
		var names []string
		for _, tid := range p.Toolsets {
			ts := ac.sn.toolsets[tid]
			if ts == nil {
				continue
			}
			for _, t := range ts.Tools {
				if t.ServerID == s.rec.ID || refMatches(s, t.ServerID) {
					names = append(names, t.ToolName)
				}
			}
		}
		if len(names) > 0 {
			granted = true
		}
		restrict(names) // with toolsets present only their tools are usable; none for this server = nothing
	}
	return granted, tools
}

// serverTools reports whether the caller reaches the server and, if so, which tools it may use there
// (nil = every tool the server itself allows).
func (ac *mcpAccess) serverTools(s *mcpServer) (ok bool, tools map[string]bool) {
	if ac.all || s.rec.AllowAllKeys {
		return true, nil
	}
	if len(ac.levels) == 0 {
		return false, nil
	}
	for _, p := range ac.levels {
		granted, lt := ac.levelTools(p, s)
		if !granted {
			return false, nil
		}
		if lt == nil {
			continue
		}
		if tools == nil {
			tools = lt
			continue
		}
		for n := range tools {
			if !lt[n] {
				delete(tools, n)
			}
		}
	}
	return true, tools
}

// servers lists the servers the caller reaches, in alias order.
func (ac *mcpAccess) servers() []*mcpServer {
	var out []*mcpServer
	for _, s := range ac.sn.servers {
		if ok, _ := ac.serverTools(s); ok {
			out = append(out, s)
		}
	}
	return out
}

// toolAllowed combines the operator's per-server lists with the caller's permissions.
func (ac *mcpAccess) toolAllowed(s *mcpServer, tool string) bool {
	if !mcp.ValidToolName(tool) || !s.toolAllowed(tool) {
		return false
	}
	ok, tools := ac.serverTools(s)
	return ok && (tools == nil || tools[tool])
}

// mcpAccessGroupNames lists every access group that a registered server belongs to.
func (sn *mcpSnapshot) accessGroupNames() []string {
	out := make([]string, 0, len(sn.byGroup))
	for g := range sn.byGroup {
		out = append(out, g)
	}
	sort.Strings(out)
	return out
}
