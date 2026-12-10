package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"sort"

	"stllm/internal/auth"
	"stllm/internal/core"
)

// Handlers a TEAM ADMINISTRATOR reaches (see authz.go for the model). Each one first confines the request to
// the caller's teams and to what a team administrator may set, and only then hands over to the shared logic.
//
// What a team administrator can never do, whatever it sends:
//   - act on a team it does not administer, or on a key outside those teams;
//   - create or touch a key with a management role, or a key owned by a user with more authority than itself;
//   - move a key to another team, or give a key models / budget / rate limits beyond the team's own;
//   - change key guardrails or data-residency flags, reset spend, or reach any global route.

// teamAdminKeyFields are the /key/generate and /key/update fields a team administrator may send.
// Anything else is refused by name (fail closed) rather than ignored.
var teamAdminKeyFields = map[string]bool{
	"key": true, "key_alias": true, "team_id": true, "user_id": true, "models": true, "max_budget": true,
	"budget_duration": true, "rpm_limit": true, "tpm_limit": true, "max_parallel_requests": true,
	"duration": true, "expires": true, "metadata": true, "allowed_ips": true, "blocked": true, "role": true,
}

func errTeamAdminField(field string) *core.Error {
	e := core.ErrForbidden(core.CodePermissionDenied, fmt.Sprintf("团队管理员不允许设置 '%s' (Call not allowed for team admin)", field))
	e.Param = field
	return e
}

// guardKeyPatch checks a key create/update patch against the team's limits. existing is nil for a new key.
func (a *App) guardKeyPatch(ctx context.Context, ta *teamAdmin, p patch, t *core.TeamRecord, existing *core.KeyRecord) error {
	for f := range p {
		if !teamAdminKeyFields[f] {
			return errTeamAdminField(f)
		}
	}
	if p.has("role") {
		var role string
		if err := pget(p, "role", &role); err != nil {
			return err
		}
		if role != "" && role != core.RoleUser {
			return core.ErrForbidden(core.CodePermissionDenied, "团队管理员不能创建或授予管理角色的密钥")
		}
	}
	if p.has("team_id") {
		var tid string
		if err := pget(p, "team_id", &tid); err != nil {
			return err
		}
		if tid != t.ID {
			return core.ErrForbidden(core.CodePermissionDenied, "团队管理员不能把密钥移动到其他团队")
		}
	}
	if p.has("user_id") {
		var uid string
		if err := pget(p, "user_id", &uid); err != nil {
			return err
		}
		if uid != "" && (existing == nil || uid != existing.UserID) {
			ids, err := a.ids()
			if err != nil {
				return err
			}
			if _, err := ids.GetTeamMember(ctx, t.ID, uid); err != nil {
				if errors.Is(err, core.ErrStoreNotFound) {
					return core.ErrForbidden(core.CodePermissionDenied, "user_id 必须是该团队的成员")
				}
				return err
			}
			ok, err := a.ownerWithinAuthority(ctx, ta, uid)
			if err != nil {
				return err
			}
			if !ok {
				return core.ErrForbidden(core.CodePermissionDenied, "不能为权限高于当前调用方的用户创建或分配密钥")
			}
		}
	}
	if p.has("models") {
		var models []string
		if err := pget(p, "models", &models); err != nil {
			return err
		}
		if len(t.Models) > 0 {
			for _, m := range models {
				if m != "all-team-models" && !a.auth.ListAllows(t.Models, m) {
					return core.ErrForbidden(core.CodePermissionDenied, "密钥的模型不能超出团队的模型范围: "+truncate(m, 128))
				}
			}
		}
	}
	var maxBudget *float64
	if err := p.optFloat("max_budget", &maxBudget); err != nil {
		return err
	}
	if maxBudget != nil && t.MaxBudget != nil && *maxBudget > *t.MaxBudget {
		return core.ErrForbidden(core.CodePermissionDenied, "密钥预算不能超过团队预算")
	}
	var rpm, tpm int64
	if err := errors.Join(pget(p, "rpm_limit", &rpm), pget(p, "tpm_limit", &tpm)); err != nil {
		return err
	}
	if (t.RPM > 0 && rpm > t.RPM) || (t.TPM > 0 && tpm > t.TPM) {
		return core.ErrForbidden(core.CodePermissionDenied, "密钥限流不能超过团队限流")
	}
	return nil
}

// manageableKey loads a key and verifies the caller may act on it: it belongs to one of the caller's teams,
// has no management role, and its owner holds no authority beyond the caller's.
func (a *App) manageableKey(ctx context.Context, ta *teamAdmin, ref string) (*core.KeyRecord, error) {
	if ref == "" {
		return nil, core.ErrBadRequest("缺少参数 key")
	}
	k, err := a.store.GetKey(ctx, a.keyHashOf(ref))
	if errors.Is(err, core.ErrStoreNotFound) {
		return nil, errTeamScope("key") // same answer as for a key of another team
	}
	if err != nil {
		return nil, err
	}
	if k.TeamID == "" || !ta.teams[k.TeamID] {
		return nil, errTeamScope("key")
	}
	if k.Role != "" && k.Role != core.RoleUser {
		return nil, errTeamScope("key")
	}
	ok, err := a.ownerWithinAuthority(ctx, ta, k.UserID)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errTeamScope("key")
	}
	return k, nil
}

func (a *App) taKeyGenerate(w http.ResponseWriter, r *http.Request, ta *teamAdmin) error {
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	var tid string
	if err := pget(p, "team_id", &tid); err != nil {
		return err
	}
	if tid == "" {
		if tid = ta.soleTeam(); tid == "" {
			return core.ErrForbidden(core.CodePermissionDenied, "团队管理员创建密钥必须指定 team_id")
		}
		p["team_id"], _ = json.Marshal(tid)
	}
	if err := ta.requireTeam(tid); err != nil {
		return err
	}
	t, err := a.store.GetTeam(r.Context(), tid)
	if err != nil {
		return err
	}
	if err := a.guardKeyPatch(r.Context(), ta, p, t, nil); err != nil {
		return err
	}
	if err := replayPatch(r, p); err != nil {
		return err
	}
	return a.keyGenerate(w, r, ta.id)
}

func (a *App) taKeyUpdate(w http.ResponseWriter, r *http.Request, ta *teamAdmin) error {
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	var ref string
	_ = pget(p, "key", &ref)
	k, err := a.manageableKey(r.Context(), ta, ref)
	if err != nil {
		return err
	}
	t, err := a.store.GetTeam(r.Context(), k.TeamID)
	if err != nil {
		return err
	}
	if err := a.guardKeyPatch(r.Context(), ta, p, t, k); err != nil {
		return err
	}
	nk, err := a.updateKey(r, ta.id, p)
	if err != nil {
		return err
	}
	writeJSON(w, 200, keyView(nk))
	return nil
}

func (a *App) taKeyDelete(w http.ResponseWriter, r *http.Request, ta *teamAdmin) error {
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	for f := range p {
		if f != "keys" && f != "key" {
			return errTeamAdminField(f) // notably key_aliases: aliases are not unique across teams
		}
	}
	var refs []string
	if err := pget(p, "keys", &refs); err != nil {
		return err
	}
	var single string
	_ = pget(p, "key", &single)
	if single != "" {
		refs = append(refs, single)
	}
	if len(refs) == 0 || len(refs) > 500 {
		return core.ErrBadRequest("keys 必须包含 1~500 个密钥")
	}
	hashes := make([]string, 0, len(refs))
	for _, ref := range refs { // all or nothing: one foreign key refuses the whole request
		k, err := a.manageableKey(r.Context(), ta, ref)
		if err != nil {
			return err
		}
		hashes = append(hashes, k.Hash)
	}
	body := patch{}
	body["keys"], _ = json.Marshal(hashes)
	if err := replayPatch(r, body); err != nil {
		return err
	}
	return a.keyDelete(w, r, ta.id)
}

// taKeyAction guards the single-key routes (/key/block, /key/unblock, /key/regenerate).
func (a *App) taKeyAction(h adminHandler, allowed ...string) teamAdminHandler {
	return func(w http.ResponseWriter, r *http.Request, ta *teamAdmin) error {
		p, err := readPatch(w, r)
		if err != nil {
			return err
		}
	fields:
		for f := range p {
			for _, ok := range allowed {
				if f == ok {
					continue fields
				}
			}
			return errTeamAdminField(f)
		}
		var ref string
		_ = pget(p, "key", &ref)
		k, err := a.manageableKey(r.Context(), ta, ref)
		if err != nil {
			return err
		}
		p["key"], _ = json.Marshal(k.Hash)
		if err := replayPatch(r, p); err != nil {
			return err
		}
		return h(w, r, ta.id)
	}
}

// taScopedRead pins a read-only route to one of the caller's teams by forcing its team_id filter.
func (a *App) taScopedRead(h adminHandler) teamAdminHandler {
	return func(w http.ResponseWriter, r *http.Request, ta *teamAdmin) error {
		tid, err := ta.scopedTeam(r)
		if err != nil {
			return err
		}
		forceQuery(r, "team_id", tid)
		return h(w, r, ta.id)
	}
}

func (a *App) taMembers(h func(http.ResponseWriter, *http.Request, *auth.Identity, *teamAdmin) error) teamAdminHandler {
	return func(w http.ResponseWriter, r *http.Request, ta *teamAdmin) error { return h(w, r, ta.id, ta) }
}

func globalMembers(h func(http.ResponseWriter, *http.Request, *auth.Identity, *teamAdmin) error) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, id *auth.Identity) error { return h(w, r, id, nil) }
}

// ---------- team settings a team administrator may edit ----------

// settingTeamAdminFields is the runtime setting (LiteLLM: team_admin_editable_team_fields) listing the team
// settings a team administrator may change through /team/update. Empty (the default) means none.
const settingTeamAdminFields = "team_admin_editable_team_fields"

// teamAdminFieldVocabulary is what a global administrator may delegate. Models, the block flag and the
// data-residency flag are deliberately absent: they are never delegable.
var teamAdminFieldVocabulary = map[string]bool{
	"team_alias": true, "tpm_limit": true, "rpm_limit": true, "max_budget": true, "raise_max_budget": true,
	"budget_duration": true, "metadata": true,
}

func (a *App) teamAdminFields(ctx context.Context) (map[string]bool, error) {
	ids, err := a.ids()
	if err != nil {
		return nil, nil
	}
	raw, err := ids.GetSetting(ctx, settingTeamAdminFields)
	if err != nil {
		return nil, err
	}
	var list []string
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &list); err != nil {
			return nil, nil // unreadable setting: nothing is delegated
		}
	}
	out := map[string]bool{}
	for _, f := range list {
		if teamAdminFieldVocabulary[f] {
			out[f] = true
		}
	}
	return out, nil
}

// callerEditAccess tells the caller of /team/info what it may edit (LiteLLM: caller_edit_access).
func (a *App) callerEditAccess(ctx context.Context, id *auth.Identity) map[string]any {
	out := map[string]any{"kind": "none", "editable_fields": []string{}, "may_raise_max_budget": false}
	switch {
	case id == nil:
	case isGlobal(id, true):
		out["kind"] = "unrestricted"
	case id.Role == core.RoleViewer:
	default: // reached only through the team-admin branch of delegated()
		fields, err := a.teamAdminFields(ctx)
		out["kind"] = "team_admin_disabled"
		if err != nil || len(fields) == 0 {
			break
		}
		out["kind"] = "team_admin"
		list := []string{}
		for f := range fields {
			if f != "raise_max_budget" {
				list = append(list, f)
			}
		}
		sort.Strings(list)
		out["editable_fields"] = list
		out["may_raise_max_budget"] = fields["max_budget"] && fields["raise_max_budget"]
	}
	return out
}

// taTeamUpdate lets a team administrator change the team settings a global administrator delegated. Fields
// resent with their current value are not edits. One refused field refuses the whole request.
func (a *App) taTeamUpdate(w http.ResponseWriter, r *http.Request, ta *teamAdmin) error {
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	var tid string
	if err := pget(p, "team_id", &tid); err != nil || tid == "" {
		return core.ErrBadRequest("缺少参数 team_id")
	}
	if err := ta.requireTeam(tid); err != nil {
		return err
	}
	allowed, err := a.teamAdminFields(r.Context())
	if err != nil {
		return err
	}
	if len(allowed) == 0 {
		return core.ErrForbidden(core.CodePermissionDenied,
			"团队管理员不能修改团队设置 (Team admins on this proxy cannot edit team settings. Ask a proxy admin to enable fields under team_admin_editable_team_fields)")
	}
	t, err := a.store.GetTeam(r.Context(), tid)
	if err != nil {
		return err
	}
	deny := func(field string) error {
		e := core.ErrForbidden(core.CodePermissionDenied,
			fmt.Sprintf("团队管理员无权修改 '%s' (Team admins on this proxy do not have permission to update '%s')", field, field))
		e.Param = field
		return e
	}
	edits := patch{"team_id": p["team_id"]}
	for f, raw := range p {
		if f == "team_id" {
			continue
		}
		var cur, next any
		switch f {
		case "team_alias":
			var v string
			if err := pget(p, f, &v); err != nil {
				return err
			}
			cur, next = t.Alias, v
		case "models":
			var v []string
			if err := pget(p, f, &v); err != nil {
				return err
			}
			cur, next = append([]string{}, t.Models...), append([]string{}, v...)
		case "tpm_limit", "rpm_limit":
			var v int64
			if err := pget(p, f, &v); err != nil {
				return err
			}
			cur, next = t.TPM, v
			if f == "rpm_limit" {
				cur = t.RPM
			}
		case "budget_duration":
			var v string
			if err := pget(p, f, &v); err != nil {
				return err
			}
			cur, next = t.BudgetDuration, v
		case "metadata":
			var v map[string]any
			if err := pget(p, f, &v); err != nil {
				return err
			}
			cur, next = t.Metadata, v
			if len(t.Metadata) == 0 && len(v) == 0 {
				continue
			}
		case "budget_limits":
			// Resending the windows unchanged is not an edit; changing them is never delegated.
			var v []core.BudgetWindow
			if _, err := parseBudgetLimits(p, &v); err != nil {
				return err
			}
			same := len(v) == len(t.BudgetLimits)
			for i := 0; same && i < len(v); i++ {
				same = v[i].Duration == t.BudgetLimits[i].Duration && v[i].MaxBudget == t.BudgetLimits[i].MaxBudget
			}
			if !same {
				return deny(f)
			}
			continue
		case "max_budget":
			var v *float64
			if err := p.optFloat(f, &v); err != nil {
				return err
			}
			switch {
			case v == nil && t.MaxBudget == nil, v != nil && t.MaxBudget != nil && *v == *t.MaxBudget:
				continue
			case !allowed[f]:
				return deny(f)
			case v == nil:
				return core.ErrForbidden(core.CodePermissionDenied, "只有全局管理员可以移除团队预算 (Only a proxy admin can remove a team's max_budget)")
			case t.MaxBudget != nil && *v > *t.MaxBudget && !allowed["raise_max_budget"]:
				return core.ErrForbidden(core.CodePermissionDenied, fmt.Sprintf(
					"只有全局管理员可以提高团队预算 (Only a proxy admin can raise a team's max_budget. Team's current max_budget=%v, requested=%v.)", *t.MaxBudget, *v))
			}
			edits[f] = raw
			continue
		default:
			return deny(f) // unknown or never-delegable field
		}
		if reflect.DeepEqual(cur, next) {
			continue
		}
		if !allowed[f] {
			return deny(f)
		}
		edits[f] = raw
	}
	if err := replayPatch(r, edits); err != nil {
		return err
	}
	return a.teamUpdate(w, r, ta.id)
}

// uiSettingsGet / uiSettingsUpdate expose the delegation setting under LiteLLM's routes.
func (a *App) uiSettingsGet(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	fields, err := a.teamAdminFields(r.Context())
	if err != nil {
		return err
	}
	list := []string{}
	for f := range fields {
		list = append(list, f)
	}
	sort.Strings(list)
	writeJSON(w, 200, map[string]any{"values": map[string]any{settingTeamAdminFields: list}})
	return nil
}

func (a *App) uiSettingsUpdate(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	ids, err := a.ids()
	if err != nil {
		return err
	}
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	for f := range p {
		if f != settingTeamAdminFields {
			return core.ErrBadRequest("不支持的设置项: " + truncate(f, 64))
		}
	}
	var list []string
	if err := pget(p, settingTeamAdminFields, &list); err != nil {
		return err
	}
	set := map[string]bool{}
	for _, f := range list {
		if !teamAdminFieldVocabulary[f] {
			return core.ErrBadRequest("不能委托给团队管理员的字段: " + truncate(f, 64))
		}
		set[f] = true
	}
	if set["raise_max_budget"] && !set["max_budget"] {
		return core.ErrBadRequest("raise_max_budget 需要同时启用 max_budget")
	}
	clean := make([]string, 0, len(set))
	for f := range set {
		clean = append(clean, f)
	}
	sort.Strings(clean)
	raw, _ := json.Marshal(clean)
	if err := ids.SetSetting(r.Context(), settingTeamAdminFields, string(raw)); err != nil {
		return err
	}
	a.audit(r, id, "settings.update", "settings", settingTeamAdminFields, map[string]any{"value": clean})
	writeJSON(w, 200, map[string]any{"status": "ok", "values": map[string]any{settingTeamAdminFields: clean}})
	return nil
}
