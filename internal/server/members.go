package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"stllm/internal/auth"
	"stllm/internal/core"
)

// Team membership (LiteLLM: /team/member_add, /team/member_update, /team/member_delete, members_with_roles and
// team_memberships in /team/info). Every handler takes the caller's team-admin authority as ta: nil for a
// global administrator, otherwise the caller is confined to ta.teams and to the team's own limits.

const maxMembersPerCall = 1000

type memberRef struct {
	UserID string `json:"user_id"`
	Email  string `json:"user_email"`
	Role   string `json:"role"`
}

// parseMembers decodes a "member" value that is either one object or a list of them.
func parseMembers(raw json.RawMessage) ([]memberRef, error) {
	bad := core.ErrBadRequest("member 必须是 {user_id|user_email, role} 对象或其数组")
	raw = json.RawMessage(strings.TrimSpace(string(raw)))
	if len(raw) == 0 || string(raw) == "null" {
		return nil, core.ErrBadRequest("缺少参数 member")
	}
	var out []memberRef
	if raw[0] == '[' {
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, bad
		}
	} else {
		var one memberRef
		if err := json.Unmarshal(raw, &one); err != nil {
			return nil, bad
		}
		out = []memberRef{one}
	}
	if len(out) == 0 || len(out) > maxMembersPerCall {
		return nil, core.ErrBadRequest("member 必须包含 1~1000 个成员")
	}
	for i := range out {
		m := &out[i]
		m.UserID, m.Email = strings.TrimSpace(m.UserID), strings.TrimSpace(m.Email)
		switch m.Role {
		case "":
			m.Role = core.TeamRoleUser
		case core.TeamRoleAdmin, core.TeamRoleUser:
		default:
			return nil, core.ErrBadRequest("member.role 仅支持 admin / user")
		}
		if m.UserID == "" && m.Email == "" {
			return nil, core.ErrBadRequest("member 需要 user_id 或 user_email")
		}
		if m.UserID != "" {
			if err := validID("user_id", m.UserID); err != nil {
				return nil, err
			}
		}
		if len(m.Email) > 254 {
			return nil, core.ErrBadRequest("user_email 过长")
		}
	}
	return out, nil
}

// resolveMemberUser finds the user a member reference names. With create it makes a plain (internal_user)
// user record for a reference that matches nobody, like LiteLLM does when a member is added.
func (a *App) resolveMemberUser(ctx context.Context, ids core.IdentityStore, ref memberRef, create bool) (*core.UserRecord, error) {
	var (
		u   *core.UserRecord
		err error
	)
	if ref.UserID != "" {
		u, err = a.store.GetUser(ctx, ref.UserID)
	} else {
		u, err = ids.GetUserByEmail(ctx, ref.Email)
	}
	if err == nil {
		return u, nil
	}
	if !errors.Is(err, core.ErrStoreNotFound) {
		return nil, err
	}
	if !create {
		return nil, core.ErrNotFound("用户不存在")
	}
	u = &core.UserRecord{ID: ref.UserID, Email: ref.Email, CreatedAt: time.Now()}
	if u.ID == "" {
		u.ID = newID("user-")
	}
	if err := a.store.CreateUser(ctx, u); err != nil {
		var ce *core.Error
		if errors.As(err, &ce) && ce.Status == http.StatusConflict { // created concurrently
			return a.store.GetUser(ctx, u.ID)
		}
		return nil, err
	}
	return u, nil
}

// memberBudget reads max_budget_in_team from a request. For a team administrator the member budget may not
// exceed the team's own budget.
func memberBudget(p patch, t *core.TeamRecord, ta *teamAdmin, dst **float64) error {
	if err := p.optFloat("max_budget_in_team", dst); err != nil {
		return err
	}
	if ta != nil && p.has("max_budget_in_team") && *dst != nil && t.MaxBudget != nil && **dst > *t.MaxBudget {
		return core.ErrForbidden(core.CodePermissionDenied, "max_budget_in_team 不能超过团队预算")
	}
	return nil
}

func (a *App) teamForMembers(ctx context.Context, p patch, ta *teamAdmin) (*core.TeamRecord, error) {
	var tid string
	if err := pget(p, "team_id", &tid); err != nil || tid == "" {
		return nil, core.ErrBadRequest("缺少参数 team_id")
	}
	if ta != nil { // before the lookup: a team administrator learns nothing about other teams
		if err := ta.requireTeam(tid); err != nil {
			return nil, err
		}
	}
	t, err := a.store.GetTeam(ctx, tid)
	if errors.Is(err, core.ErrStoreNotFound) {
		return nil, core.ErrNotFound("团队不存在 (team doesn't exist): " + tid)
	}
	return t, err
}

func (a *App) memberAdd(w http.ResponseWriter, r *http.Request, id *auth.Identity, ta *teamAdmin) error {
	ids, err := a.ids()
	if err != nil {
		return err
	}
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	t, err := a.teamForMembers(r.Context(), p, ta)
	if err != nil {
		return err
	}
	refs, err := parseMembers(p["member"])
	if err != nil {
		return err
	}
	var budget *float64
	if err := memberBudget(p, t, ta, &budget); err != nil {
		return err
	}
	added := make([]any, 0, len(refs))
	names := make([]string, 0, min(len(refs), 100))
	for _, ref := range refs {
		u, err := a.resolveMemberUser(r.Context(), ids, ref, true)
		if err != nil {
			return err
		}
		m := &core.TeamMember{TeamID: t.ID, UserID: u.ID, Role: ref.Role, CreatedAt: time.Now()}
		if old, gerr := ids.GetTeamMember(r.Context(), t.ID, u.ID); gerr == nil {
			m.MaxBudget, m.BudgetDuration, m.BudgetResetAt = old.MaxBudget, old.BudgetDuration, old.BudgetResetAt
			m.BudgetID, m.BudgetLimits = old.BudgetID, old.BudgetLimits
		} else if !errors.Is(gerr, core.ErrStoreNotFound) {
			return gerr
		}
		if p.has("max_budget_in_team") {
			m.MaxBudget = budget
		}
		if err := ids.UpsertTeamMember(r.Context(), m); err != nil {
			return err
		}
		a.auth.InvalidateMember(t.ID, u.ID)
		added = append(added, map[string]any{"user_id": u.ID, "user_email": nilIfBlank(u.Email), "role": m.Role, "max_budget_in_team": m.MaxBudget})
		if len(names) < 100 {
			names = append(names, u.ID+":"+m.Role)
		}
	}
	a.audit(r, id, "team.member_add", "team", t.ID, map[string]any{"members": names, "count": len(refs), "max_budget_in_team": budget})
	out, err := a.teamWithMembers(r.Context(), ids, t)
	if err != nil {
		return err
	}
	out["updated_team_memberships"] = added
	writeJSON(w, 200, out)
	return nil
}

func (a *App) memberUpdate(w http.ResponseWriter, r *http.Request, id *auth.Identity, ta *teamAdmin) error {
	ids, err := a.ids()
	if err != nil {
		return err
	}
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	t, err := a.teamForMembers(r.Context(), p, ta)
	if err != nil {
		return err
	}
	var ref memberRef
	if err := errors.Join(pget(p, "user_id", &ref.UserID), pget(p, "user_email", &ref.Email)); err != nil {
		return err
	}
	if ref.UserID == "" && ref.Email == "" {
		return core.ErrBadRequest("缺少参数 user_id (或 user_email)")
	}
	u, err := a.resolveMemberUser(r.Context(), ids, ref, false)
	if err != nil {
		return err
	}
	m, err := ids.GetTeamMember(r.Context(), t.ID, u.ID)
	if errors.Is(err, core.ErrStoreNotFound) {
		return core.ErrNotFound("该用户不是团队成员")
	}
	if err != nil {
		return err
	}
	if p.has("role") {
		var role string
		if err := pget(p, "role", &role); err != nil {
			return err
		}
		if role != core.TeamRoleAdmin && role != core.TeamRoleUser {
			return core.ErrBadRequest("role 仅支持 admin / user")
		}
		m.Role = role
	}
	if err := memberBudget(p, t, ta, &m.MaxBudget); err != nil {
		return err
	}
	if err := a.budgetWindow(p, &m.BudgetDuration, &m.BudgetResetAt); err != nil {
		return err
	}
	// Budget windows and a linked reusable budget of a member: global administrators only.
	if p.has("budget_limits") || p.has("budget_id") {
		if ta != nil {
			if p.has("budget_limits") {
				return errTeamAdminField("budget_limits")
			}
			return errTeamAdminField("budget_id")
		}
		if _, err := parseBudgetLimits(p, &m.BudgetLimits); err != nil {
			return err
		}
		if p.has("budget_id") {
			var bid string
			if !p.isNull("budget_id") {
				if err := pget(p, "budget_id", &bid); err != nil {
					return err
				}
			}
			b, berr := a.linkBudget(r.Context(), bid)
			if berr != nil {
				return berr
			}
			m.BudgetID = bid
			if b != nil && b.BudgetDuration != "" && m.BudgetDuration == "" {
				m.BudgetDuration = b.BudgetDuration
				if next, nerr := auth.NextReset(time.Now(), b.BudgetDuration, a.loc); nerr == nil {
					m.BudgetResetAt = &next
				}
			}
		}
		if p.has("budget_limits") {
			if err := a.saveWindows(r.Context(), core.ScopeMember, core.MemberScopeID(t.ID, u.ID), m.BudgetLimits, false); err != nil {
				return err
			}
		}
	}
	if err := ids.UpsertTeamMember(r.Context(), m); err != nil {
		return err
	}
	a.auth.InvalidateMember(t.ID, u.ID)
	a.audit(r, id, "team.member_update", "team", t.ID, map[string]any{"user_id": u.ID, "role": m.Role, "fields": patchKeys(p)})
	out := map[string]any{
		"team_id": t.ID, "user_id": u.ID, "user_email": nilIfBlank(u.Email), "role": m.Role,
		"max_budget_in_team": m.MaxBudget, "budget_duration": nilIfBlank(m.BudgetDuration), "budget_reset_at": m.BudgetResetAt,
		"budget_id": nilIfBlank(m.BudgetID),
	}
	if len(m.BudgetLimits) > 0 {
		out["budget_limits"] = a.windowState(r.Context(), core.ScopeMember, core.MemberScopeID(t.ID, u.ID), m.BudgetLimits)
	}
	writeJSON(w, 200, out)
	return nil
}

// memberDelete removes a membership and, like LiteLLM, deletes the keys that user holds in the team: a
// removed member must not keep spending the team's budget.
func (a *App) memberDelete(w http.ResponseWriter, r *http.Request, id *auth.Identity, ta *teamAdmin) error {
	ids, err := a.ids()
	if err != nil {
		return err
	}
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	t, err := a.teamForMembers(r.Context(), p, ta)
	if err != nil {
		return err
	}
	var ref memberRef
	if err := errors.Join(pget(p, "user_id", &ref.UserID), pget(p, "user_email", &ref.Email)); err != nil {
		return err
	}
	if ref.UserID == "" && ref.Email == "" {
		return core.ErrBadRequest("缺少参数 user_id (或 user_email)")
	}
	uid := ref.UserID
	if uid == "" {
		u, err := a.resolveMemberUser(r.Context(), ids, ref, false)
		if err != nil {
			return err
		}
		uid = u.ID
	}
	if err := ids.DeleteTeamMember(r.Context(), t.ID, uid); err != nil {
		if errors.Is(err, core.ErrStoreNotFound) {
			return core.ErrNotFound("该用户不是团队成员")
		}
		return err
	}
	a.auth.InvalidateMember(t.ID, uid)
	revoked := 0
	for {
		keys, _, err := a.store.ListKeys(r.Context(), core.KeyFilter{TeamID: t.ID, UserID: uid, Page: core.Page{Limit: 500}})
		if err != nil {
			return err
		}
		if len(keys) == 0 {
			break
		}
		for i := range keys {
			if err := a.deleteKey(r.Context(), keys[i].Hash, actor(id)); err != nil && !errors.Is(err, core.ErrStoreNotFound) {
				return err
			}
			a.auth.Invalidate("key", keys[i].Hash)
			a.audit(r, id, "key.delete", "key", keys[i].Hash, map[string]any{"alias": keys[i].Alias, "reason": "team.member_delete", "team_id": t.ID, "user_id": uid})
			revoked++
		}
	}
	a.audit(r, id, "team.member_delete", "team", t.ID, map[string]any{"user_id": uid, "revoked_keys": revoked})
	out, err := a.teamWithMembers(r.Context(), ids, t)
	if err != nil {
		return err
	}
	out["deleted_keys"] = revoked
	writeJSON(w, 200, out)
	return nil
}

// deleteKey deletes a key, leaving a tombstone when the store supports it.
func (a *App) deleteKey(ctx context.Context, hash, by string) error {
	if ids, err := a.ids(); err == nil {
		return ids.DeleteKeyTombstone(ctx, hash, by)
	}
	return a.store.DeleteKey(ctx, hash)
}

// deletedKeyInfo answers /key/info for a deleted key in LiteLLM's shape (the last state plus status "deleted").
func (a *App) deletedKeyInfo(ctx context.Context, hash string) (map[string]any, bool) {
	ids, err := a.ids()
	if err != nil {
		return nil, false
	}
	d, err := ids.GetDeletedKey(ctx, hash)
	if err != nil {
		return nil, false
	}
	info := keyView(&d.Key)
	info["status"], info["deleted_at"], info["deleted_by"] = "deleted", d.DeletedAt, d.DeletedBy
	return map[string]any{"key": hash, "info": info}, true
}

func membersWithRoles(ms []core.TeamMember) []any {
	out := make([]any, len(ms))
	for i, m := range ms {
		out[i] = map[string]any{"user_id": m.UserID, "user_email": nilIfBlank(m.Email), "role": m.Role}
	}
	return out
}

func membershipViews(ms []core.TeamMember) []any {
	out := make([]any, len(ms))
	for i, m := range ms {
		out[i] = map[string]any{
			"user_id": m.UserID, "team_id": m.TeamID, "role": m.Role, "spend": m.Spend, "total_spend": m.TotalSpend,
			"budget_id": nilIfBlank(m.BudgetID), "max_budget_in_team": m.MaxBudget,
			"litellm_budget_table": map[string]any{
				"max_budget": m.MaxBudget, "budget_duration": nilIfBlank(m.BudgetDuration), "budget_reset_at": m.BudgetResetAt,
			},
		}
		windowConfigView(out[i].(map[string]any), m.BudgetLimits) // configuration; live counters via /team/member_update's answer
	}
	return out
}

// listMembersRolled lists a team's members after applying elapsed member budget windows (an idle member would
// otherwise keep reporting last window's spend and a reset time in the past).
func (a *App) listMembersRolled(ctx context.Context, ids core.IdentityStore, teamID string) ([]core.TeamMember, error) {
	ms, err := ids.ListTeamMembers(ctx, teamID)
	if err != nil {
		return nil, err
	}
	now, rolled := time.Now(), false
	for _, m := range ms {
		if m.BudgetDuration == "" || m.BudgetResetAt == nil || now.Before(*m.BudgetResetAt) {
			continue
		}
		next, nerr := auth.NextReset(now, m.BudgetDuration, a.loc)
		if nerr != nil {
			continue
		}
		if rerr := ids.ResetMemberBudget(ctx, m.TeamID, m.UserID, now, next); rerr != nil {
			a.log.Warn("读取时重置成员预算失败", "team", m.TeamID, "err", rerr)
			continue
		}
		a.auth.InvalidateMember(m.TeamID, m.UserID)
		rolled = true
	}
	if rolled {
		return ids.ListTeamMembers(ctx, teamID)
	}
	return ms, nil
}

// teamWithMembers is the team view plus members_with_roles (the response of the member routes).
func (a *App) teamWithMembers(ctx context.Context, ids core.IdentityStore, t *core.TeamRecord) (map[string]any, error) {
	ms, err := a.listMembersRolled(ctx, ids, t.ID)
	if err != nil {
		return nil, err
	}
	out := teamView(t)
	out["members_with_roles"] = membersWithRoles(ms)
	out["team_memberships"] = membershipViews(ms)
	return out, nil
}

// teamInfoBody is the response of GET /team/info.
func (a *App) teamInfoBody(ctx context.Context, id *auth.Identity, t *core.TeamRecord, keys []core.KeyRecord) (map[string]any, error) {
	info := teamView(t)
	if len(t.BudgetLimits) > 0 {
		info["budget_limits"] = a.windowState(ctx, core.ScopeTeam, t.ID, t.BudgetLimits)
	}
	info["soft_budget_exceeded"] = t.SoftBudget != nil && t.Spend >= *t.SoftBudget
	info["members_with_roles"] = []any{}
	out := map[string]any{"team_id": t.ID, "team_info": info, "keys": keyViews(keys), "team_memberships": []any{}}
	if ids, err := a.ids(); err == nil {
		ms, err := a.listMembersRolled(ctx, ids, t.ID)
		if err != nil {
			return nil, err
		}
		info["members_with_roles"] = membersWithRoles(ms)
		out["team_memberships"] = membershipViews(ms)
	}
	info["caller_edit_access"] = a.callerEditAccess(ctx, id)
	return out, nil
}

// initialMembers validates the members_with_roles of a /team/new request (before the team is created).
func initialMembers(p patch) ([]memberRef, error) {
	if !p.has("members_with_roles") || p.isNull("members_with_roles") {
		return nil, nil
	}
	var probe []json.RawMessage
	if err := json.Unmarshal(p["members_with_roles"], &probe); err != nil {
		return nil, core.ErrBadRequest("members_with_roles 必须是数组")
	}
	if len(probe) == 0 {
		return nil, nil
	}
	return parseMembers(p["members_with_roles"])
}

// saveInitialMembers stores the members given to /team/new.
func (a *App) saveInitialMembers(ctx context.Context, teamID string, refs []memberRef) error {
	if len(refs) == 0 {
		return nil
	}
	ids, err := a.ids()
	if err != nil {
		return err
	}
	for _, ref := range refs {
		u, err := a.resolveMemberUser(ctx, ids, ref, true)
		if err != nil {
			return err
		}
		if err := ids.UpsertTeamMember(ctx, &core.TeamMember{TeamID: teamID, UserID: u.ID, Role: ref.Role, CreatedAt: time.Now()}); err != nil {
			return err
		}
		a.auth.InvalidateMember(teamID, u.ID)
	}
	return nil
}

// userTeams lists the teams of a user for /user/info: ids in "teams", details in "team_memberships".
func (a *App) userTeams(ctx context.Context, u *core.UserRecord) (teams []any, memberships []any) {
	teams, memberships = []any{}, []any{}
	seen := map[string]bool{}
	if ids, err := a.ids(); err == nil {
		if ms, err := ids.ListUserMemberships(ctx, u.ID); err == nil {
			for _, m := range ms {
				seen[m.TeamID] = true
				teams = append(teams, m.TeamID)
			}
			memberships = membershipViews(ms)
		}
	}
	if u.TeamID != "" && !seen[u.TeamID] {
		teams = append(teams, u.TeamID)
	}
	return teams, memberships
}

// applyKeyModelBudgets reads model_max_budget from a key create/update request:
// {"<model>": {"budget_limit": 1.5, "time_period": "1d"}} (LiteLLM's aliases max_budget / budget_duration are
// accepted). null or {} removes the limits.
func applyKeyModelBudgets(p patch, k *core.KeyRecord) error {
	if !p.has("model_max_budget") {
		return nil
	}
	bad := func(msg string) error {
		e := core.ErrBadRequest("model_max_budget " + msg)
		e.Param = "model_max_budget"
		return e
	}
	var in map[string]struct {
		BudgetLimit *float64 `json:"budget_limit"`
		MaxBudget   *float64 `json:"max_budget"`
		TimePeriod  string   `json:"time_period"`
		Duration    string   `json:"budget_duration"`
	}
	if err := pget(p, "model_max_budget", &in); err != nil {
		return err
	}
	if len(in) > 200 {
		return bad("条目过多")
	}
	k.ModelMaxBudget = nil
	for model, e := range in {
		limit := e.BudgetLimit
		if limit == nil {
			limit = e.MaxBudget
		}
		period := e.TimePeriod
		if period == "" {
			period = e.Duration
		}
		if model == "" || len(model) > 128 || limit == nil || *limit < 0 {
			return bad("的每个条目需要模型名与非负的 budget_limit")
		}
		if period != "" {
			if _, _, err := auth.ParseSpan(period); err != nil {
				return bad("的 time_period 无效: " + err.Error())
			}
		}
		if k.ModelMaxBudget == nil {
			k.ModelMaxBudget = map[string]core.ModelBudget{}
		}
		k.ModelMaxBudget[model] = core.ModelBudget{BudgetLimit: *limit, TimePeriod: period}
	}
	return nil
}
