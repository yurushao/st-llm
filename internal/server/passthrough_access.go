package server

import (
	"strings"

	"stllm/internal/core"
)

// passAccountResourcesAllowed decides whether the caller may send a pass-through request that names no model
// (general.passthrough_account_resources; see config.DataPlaneExt for what each value means and why "admin"
// is the default).
func (st *state) passAccountResourcesAllowed() bool {
	if st.id.IsMaster || st.id.Role == core.RoleAdmin {
		return true
	}
	switch st.cfg.General.PassthroughAccountResources {
	case "any":
		return true
	case "granted":
		routes, listed := passthroughGrants(st.id.Metadata)
		if !listed && st.id.TeamID != "" {
			// The key lists nothing: the team's list applies (LiteLLM: the key's list when it has one, else the team's).
			if t, err := st.a.auth.LookupTeam(st.r.Context(), st.id.TeamID); err == nil && t != nil {
				routes, _ = passthroughGrants(t.Metadata)
			}
		}
		return passthroughRouteGranted(routes, st.r.URL.Path)
	}
	return false
}

// passthroughGrants reads metadata.allowed_passthrough_routes: listed is true when the field holds at least one
// usable entry.
func passthroughGrants(md map[string]any) (routes []string, listed bool) {
	arr, _ := md["allowed_passthrough_routes"].([]any)
	for _, v := range arr {
		if s, ok := v.(string); ok && strings.HasPrefix(s, "/") && len(routes) < 64 {
			routes = append(routes, s)
		}
	}
	return routes, len(routes) > 0
}

// passthroughRouteGranted reports whether path falls under one of the granted prefixes. A prefix matches whole
// path segments: "/openai/v1/files" grants "/openai/v1/files" and "/openai/v1/files/file-1", not
// "/openai/v1/files_other". "/" alone grants nothing (it would be "any" in disguise).
func passthroughRouteGranted(routes []string, path string) bool {
	for _, r := range routes {
		r = strings.TrimRight(r, "/")
		if r == "" {
			continue
		}
		if path == r || strings.HasPrefix(path, r+"/") {
			return true
		}
	}
	return false
}
