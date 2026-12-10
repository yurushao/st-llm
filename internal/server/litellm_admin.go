package server

import (
	"context"
	"net/http"
	"strings"
	"time"

	"stllm/internal/auth"
	"stllm/internal/core"
)

// LiteLLM-compatible views of keys, teams and users.
//
// LiteLLM reports "unset" as JSON null where our records use zero values ("" / 0); clients written against it
// (and its typed SDK models) distinguish the two, so the management API answers in LiteLLM's convention.

func nullEmpty(m map[string]any, fields ...string) {
	for _, f := range fields {
		switch v := m[f].(type) {
		case string:
			if v == "" {
				m[f] = nil
			}
		case float64:
			if v == 0 {
				m[f] = nil
			}
		}
	}
}

func keyView(k *core.KeyRecord) map[string]any {
	var m map[string]any
	_ = remarshal(k, &m)
	m["key_name"] = k.Prefix
	if m["models"] == nil {
		m["models"] = []any{}
	}
	if m["metadata"] == nil {
		m["metadata"] = map[string]any{}
	}
	nullEmpty(m, "key_alias", "team_id", "user_id", "budget_duration", "rpm_limit", "tpm_limit", "max_parallel_requests", "budget_id", "project_id")
	mcpPermView(m)
	windowConfigView(m, k.BudgetLimits)
	keyRouterSettingsView(m, k)
	return m
}

func teamView(t *core.TeamRecord) map[string]any {
	var m map[string]any
	_ = remarshal(t, &m)
	if m["models"] == nil {
		m["models"] = []any{}
	}
	if m["metadata"] == nil {
		m["metadata"] = map[string]any{}
	}
	nullEmpty(m, "team_alias", "budget_duration", "rpm_limit", "tpm_limit", "organization_id")
	mcpPermView(m)
	windowConfigView(m, t.BudgetLimits)
	return m
}

// userView surfaces the LiteLLM user_role (kept in the record's reserved metadata slot, see auth.UserRoleOf).
func userView(u *core.UserRecord) map[string]any {
	var m map[string]any
	_ = remarshal(u, &m)
	meta := map[string]any{}
	for k, v := range u.Metadata {
		if k != auth.ReservedMetadataKey {
			meta[k] = v
		}
	}
	m["metadata"] = meta
	m["user_role"] = auth.UserRoleOf(u)
	nullEmpty(m, "user_alias", "user_email", "team_id", "budget_duration")
	windowConfigView(m, u.BudgetLimits)
	return m
}

func keyViews(keys []core.KeyRecord) []any {
	out := make([]any, len(keys))
	for i := range keys {
		out[i] = keyView(&keys[i])
	}
	return out
}

// pageMeta returns LiteLLM's pagination fields for a native limit/offset page.
func pageMeta(p core.Page, total int) (page, totalPages int) {
	if p.Limit <= 0 {
		return 1, 1
	}
	return p.Offset/p.Limit + 1, (total + p.Limit - 1) / p.Limit
}

// keyHealth serves POST /key/health: any valid key may ask whether it is usable.
func (a *App) keyHealth(w http.ResponseWriter, r *http.Request) {
	if _, err := a.authenticate(r); err != nil {
		writeErr(w, r, err, core.FormatOpenAI)
		return
	}
	writeJSON(w, 200, map[string]any{"key": "healthy", "logging_callbacks": nil})
}

// keyBulkUpdate serves POST /key/bulk_update: {"keys":[{"key": "...", <update fields>}]}. Each entry is applied
// like /key/update; failures are reported per key and do not abort the rest.
func (a *App) keyBulkUpdate(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	var items []patch
	if err := pget(p, "keys", &items); err != nil {
		return err
	}
	if len(items) == 0 || len(items) > 500 {
		return core.ErrBadRequest("keys 必须包含 1~500 个条目")
	}
	ok, failed := []any{}, []any{}
	for _, item := range items {
		var ref string
		_ = pget(item, "key", &ref)
		k, uerr := a.updateKey(r, id, item)
		if uerr != nil {
			failed = append(failed, map[string]any{"key": ref, "failed_reason": core.AsError(translateStoreErr(uerr)).Message})
			continue
		}
		ok = append(ok, map[string]any{"key": ref, "key_info": keyView(k)})
	}
	writeJSON(w, 200, map[string]any{"total_requested": len(items), "successful_updates": ok, "failed_updates": failed})
	return nil
}

// teamBlock serves POST /team/block and /team/unblock.
func (a *App) teamBlock(block bool) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
		p, err := readPatch(w, r)
		if err != nil {
			return err
		}
		var tid string
		if err := pget(p, "team_id", &tid); err != nil || tid == "" {
			return core.ErrBadRequest("缺少参数 team_id")
		}
		t, err := a.store.GetTeam(r.Context(), tid)
		if err != nil {
			return err
		}
		t.Blocked = block
		if err := a.store.UpdateTeam(r.Context(), t); err != nil {
			return err
		}
		a.auth.Invalidate("team", tid)
		a.audit(r, id, map[bool]string{true: "team.block", false: "team.unblock"}[block], "team", tid, nil)
		writeJSON(w, 200, teamView(t))
		return nil
	}
}

// applyUserRole validates and stores a LiteLLM user_role. Granting a management role is reserved to the master
// key, exactly like creating an admin key.
func applyUserRole(p patch, u *core.UserRecord, id *auth.Identity) error {
	if !p.has("user_role") {
		return nil
	}
	var role string
	if err := pget(p, "user_role", &role); err != nil {
		return err
	}
	switch role {
	case "", auth.UserRoleInternal, auth.UserRoleInternalViewer:
	case auth.UserRoleProxyAdmin, auth.UserRoleProxyAdminViewer:
		if !id.IsMaster {
			return core.ErrForbidden(core.CodePermissionDenied, "只有主密钥可以授予用户管理角色")
		}
	default:
		return core.ErrBadRequest("user_role 仅支持 " + strings.Join([]string{
			auth.UserRoleProxyAdmin, auth.UserRoleProxyAdminViewer, auth.UserRoleInternal, auth.UserRoleInternalViewer}, " / "))
	}
	auth.SetUserRole(u, role)
	return nil
}

// rollBudget applies an elapsed budget window when an entity is read. The data plane resets budgets lazily on
// the next request; without this an idle key/team/user would keep reporting last window's spend and a
// budget_reset_at in the past. Returns true when the stored row changed (the caller re-reads it).
func (a *App) rollBudget(ctx context.Context, kind, id, duration string, resetAt *time.Time) bool {
	now := time.Now()
	if duration == "" || resetAt == nil || now.Before(*resetAt) {
		return false
	}
	next, err := auth.NextReset(now, duration, a.loc)
	if err != nil {
		return false
	}
	if err := a.store.ResetBudget(ctx, kind, id, now, next); err != nil {
		a.log.Warn("读取时重置预算失败", "kind", kind, "err", err)
		return false
	}
	a.auth.Invalidate(kind, id)
	return true
}
