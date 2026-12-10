package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"time"

	"stllm/internal/auth"
	"stllm/internal/core"
)

// Organizations (事业部 / 子公司): a level above teams.
//
//   - A team may belong to one organization. The organization's budget (and budget windows), model
//     allow-list, block flag and rate limits apply to every request of every key of every such team, on top
//     of the team's own.
//   - A team inside an organization can never be configured beyond it: its models must be within the
//     organization's, its budget and rate limits at most the organization's.
//   - Organization administrators (members with role org_admin) are a delegated authority between the global
//     administrator and the team administrator: they may create and delete teams inside their organization
//     and are team administrators of each of its teams. They cannot change the organization itself.
//
// Organization records are JSON documents; the budget and its spend live in the pool scope (ScopeOrg, id).

func (a *App) getOrg(ctx context.Context, id string) (*core.OrgRecord, error) {
	bs, err := a.budgets()
	if err != nil {
		return nil, err
	}
	doc, err := bs.GetDoc(ctx, core.DocOrg, id)
	if err != nil {
		return nil, err
	}
	var o core.OrgRecord
	if err := json.Unmarshal(doc, &o); err != nil {
		return nil, err
	}
	return &o, nil
}

func (a *App) listOrgs(ctx context.Context) ([]core.OrgRecord, error) {
	bs, err := a.budgets()
	if err != nil {
		return nil, err
	}
	docs, err := bs.ListDocs(ctx, core.DocOrg)
	if err != nil {
		return nil, err
	}
	out := make([]core.OrgRecord, 0, len(docs))
	for _, d := range docs {
		var o core.OrgRecord
		if json.Unmarshal(d, &o) == nil && o.ID != "" {
			out = append(out, o)
		}
	}
	return out, nil
}

func (a *App) putOrg(ctx context.Context, o *core.OrgRecord, create bool) error {
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	o.UpdatedAt = time.Now().UTC()
	doc, err := json.Marshal(o)
	if err != nil {
		return err
	}
	return bs.PutDoc(ctx, core.DocOrg, o.ID, doc, create)
}

// adminOrgsOf lists the organizations the user administers. Read from the database on every call (never
// cached), like team-admin rights, so removing an administrator takes effect immediately.
func (a *App) adminOrgsOf(ctx context.Context, userID string) (map[string]bool, error) {
	if userID == "" {
		return nil, nil
	}
	if _, err := a.budgets(); err != nil {
		return nil, nil // no organization support: nobody is an organization administrator
	}
	orgs, err := a.listOrgs(ctx)
	if err != nil {
		return nil, err
	}
	var out map[string]bool
	for _, o := range orgs {
		for _, m := range o.Members {
			if m.UserID == userID && m.Role == core.OrgRoleAdmin {
				if out == nil {
					out = map[string]bool{}
				}
				out[o.ID] = true
			}
		}
	}
	return out, nil
}

// orgView renders an organization with its budget, spend, teams and members (LiteLLM's /organization/info shape).
func (a *App) orgView(ctx context.Context, o *core.OrgRecord, withTeams bool) map[string]any {
	out := map[string]any{
		"organization_id": o.ID, "organization_alias": o.Alias, "models": o.Models, "blocked": o.Blocked,
		"rpm_limit": nil, "tpm_limit": nil, "metadata": o.Metadata, "created_at": o.CreatedAt, "updated_at": o.UpdatedAt,
		"created_by": o.CreatedBy, "budget_id": core.ScopeOrg + ":" + o.ID, "spend": 0.0, "total_spend": 0.0, "litellm_budget_table": nil,
		"max_budget": nil, "soft_budget": nil, "budget_duration": nil, "budget_reset_at": nil, "budget_limits": nil,
	}
	if o.Models == nil {
		out["models"] = []string{}
	}
	if o.Metadata == nil {
		out["metadata"] = map[string]any{}
	}
	mcpPermView(out)
	if o.RPM > 0 {
		out["rpm_limit"] = o.RPM
	}
	if o.TPM > 0 {
		out["tpm_limit"] = o.TPM
	}
	members := make([]any, 0, len(o.Members))
	for _, m := range o.Members {
		members = append(members, map[string]any{"user_id": m.UserID, "organization_id": o.ID, "user_role": m.Role})
	}
	out["members"] = members
	if bs, err := a.budgets(); err == nil {
		if p, perr := a.rolledPool(ctx, bs, core.ScopeOrg, o.ID); perr == nil {
			out["spend"], out["total_spend"] = p.Spend, p.TotalSpend
			out["max_budget"], out["soft_budget"] = p.MaxBudget, p.SoftBudget
			out["budget_duration"], out["budget_reset_at"] = nilIfBlank(p.BudgetDuration), p.BudgetResetAt
			out["litellm_budget_table"] = poolBudgetView(p)
			if len(p.Windows) > 0 {
				out["budget_limits"] = a.windowState(ctx, core.ScopeOrg, o.ID, p.Windows)
			}
		}
		if withTeams {
			teams := []any{}
			if ts, terr := bs.ListTeamsByOrg(ctx, o.ID); terr == nil {
				for i := range ts {
					teams = append(teams, teamView(&ts[i]))
				}
			}
			out["teams"] = teams
		}
	}
	return out
}

func poolBudgetView(p *core.PoolBudget) map[string]any {
	return map[string]any{
		"budget_id": p.Kind + ":" + p.ID, "max_budget": p.MaxBudget, "soft_budget": p.SoftBudget,
		"budget_duration": nilIfBlank(p.BudgetDuration), "budget_reset_at": p.BudgetResetAt,
	}
}

// rolledPool reads a pool budget, applying an elapsed main window first (see rollBudget).
func (a *App) rolledPool(ctx context.Context, bs core.BudgetStore, kind, id string) (*core.PoolBudget, error) {
	p, err := bs.GetPool(ctx, kind, id)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	if p.BudgetDuration != "" && p.BudgetResetAt != nil && !now.Before(*p.BudgetResetAt) {
		if next, nerr := auth.NextReset(now, p.BudgetDuration, a.loc); nerr == nil {
			if bs.ResetBudgetWindow(ctx, kind, id, "", now, next) == nil {
				a.auth.Invalidate(kind, id)
				return bs.GetPool(ctx, kind, id)
			}
		}
	}
	return p, nil
}

// applyPoolPatch applies max_budget / soft_budget / budget_duration / budget_limits of a patch to a pool
// budget and stores it (creating it when missing). existing may be nil.
func (a *App) applyPoolPatch(ctx context.Context, kind, id string, p patch, existing *core.PoolBudget, create bool) (*core.PoolBudget, error) {
	bs, err := a.budgets()
	if err != nil {
		return nil, err
	}
	pb := &core.PoolBudget{Kind: kind, ID: id}
	if existing != nil {
		*pb = *existing
		pb.Kind, pb.ID = kind, id
	}
	if err := errors.Join(p.optFloat("max_budget", &pb.MaxBudget), softBudget(p, &pb.SoftBudget)); err != nil {
		return nil, err
	}
	if pb.MaxBudget != nil && *pb.MaxBudget < 0 {
		return nil, paramErr("max_budget", "max_budget 不能为负数")
	}
	if p.has("budget_duration") && p.isNull("budget_duration") {
		pb.BudgetDuration, pb.BudgetResetAt = "", nil
	} else if err := a.budgetWindow(p, &pb.BudgetDuration, &pb.BudgetResetAt); err != nil {
		return nil, err
	}
	wins := pb.Windows
	changed, err := parseBudgetLimits(p, &wins)
	if err != nil {
		return nil, err
	}
	if changed {
		if err := a.saveWindows(ctx, kind, id, wins, false); err != nil {
			return nil, err
		}
	} else if create {
		// A reused id must not inherit the windows of a deleted pool.
		if err := bs.SetBudgetWindows(ctx, kind, id, nil, true); err != nil {
			return nil, err
		}
	}
	if err := bs.PutPool(ctx, pb); err != nil {
		return nil, err
	}
	a.auth.Invalidate(kind, id)
	pb.Windows = wins
	return pb, nil
}

var orgFields = map[string]bool{
	"organization_id": true, "organization_alias": true, "models": true, "max_budget": true, "soft_budget": true,
	"budget_duration": true, "budget_limits": true, "rpm_limit": true, "tpm_limit": true, "metadata": true,
	"blocked": true, "budget_id": true, "max_parallel_requests": true, "model_max_budget": true,
	mcpPermSlot: true, // object_permission (MCP servers / tools); see mcp_perms.go
}

func (a *App) applyOrgPatch(p patch, o *core.OrgRecord) error {
	for f := range p {
		if !orgFields[f] {
			return paramErr(f, "不支持的组织字段: "+truncate(f, 64))
		}
	}
	mcpKept := mcpKeepPerm(o.Metadata)
	for _, e := range []error{
		pget(p, "organization_alias", &o.Alias), pget(p, "models", &o.Models), pget(p, "rpm_limit", &o.RPM),
		pget(p, "tpm_limit", &o.TPM), pget(p, "metadata", &o.Metadata), pget(p, "blocked", &o.Blocked),
	} {
		if e != nil {
			return e
		}
	}
	if err := a.mcpApplyPerm(p, &o.Metadata, mcpKept); err != nil {
		return err
	}
	if len(o.Alias) > 128 {
		return core.ErrBadRequest("organization_alias 长度不能超过 128")
	}
	if len(o.Models) > 500 {
		return core.ErrBadRequest("models 过多")
	}
	return nonNeg("限流参数", o.RPM, o.TPM)
}

func (a *App) orgNew(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	o := &core.OrgRecord{CreatedAt: time.Now().UTC(), CreatedBy: actor(id)}
	if err := pget(p, "organization_id", &o.ID); err != nil {
		return err
	}
	if o.ID == "" {
		o.ID = newID("org-")
	}
	if err := validID("organization_id", o.ID); err != nil {
		return err
	}
	if err := a.applyOrgPatch(p, o); err != nil {
		return err
	}
	if _, err := a.getOrg(r.Context(), o.ID); err == nil {
		return core.NewError(http.StatusConflict, core.CodeConflict, "组织已存在: "+o.ID)
	} else if !errors.Is(err, core.ErrStoreNotFound) {
		return err
	}
	// The pool row first: the organization's spend is counted from its first request, budget or not.
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	if err := bs.DeleteBudgetScope(r.Context(), core.ScopeOrg, o.ID); err != nil {
		return err
	}
	if _, err := a.applyPoolPatch(r.Context(), core.ScopeOrg, o.ID, p, nil, true); err != nil {
		return err
	}
	if err := a.putOrg(r.Context(), o, true); err != nil {
		return err
	}
	a.auth.Invalidate(core.ScopeOrg, o.ID)
	a.audit(r, id, "organization.new", "organization", o.ID, map[string]any{"alias": o.Alias})
	writeJSON(w, 200, a.orgView(r.Context(), o, false))
	return nil
}

func (a *App) orgUpdate(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	var oid string
	if err := pget(p, "organization_id", &oid); err != nil || oid == "" {
		return core.ErrBadRequest("缺少参数 organization_id")
	}
	o, err := a.getOrg(r.Context(), oid)
	if err != nil {
		return orgNotFound(err, oid)
	}
	if err := a.applyOrgPatch(p, o); err != nil {
		return err
	}
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	existing, err := bs.GetPool(r.Context(), core.ScopeOrg, oid)
	if err != nil && !errors.Is(err, core.ErrStoreNotFound) {
		return err
	}
	if _, err := a.applyPoolPatch(r.Context(), core.ScopeOrg, oid, p, existing, false); err != nil {
		return err
	}
	if err := a.putOrg(r.Context(), o, false); err != nil {
		return err
	}
	a.auth.Invalidate(core.ScopeOrg, oid)
	a.audit(r, id, "organization.update", "organization", oid, map[string]any{"fields": patchKeys(p)})
	writeJSON(w, 200, a.orgView(r.Context(), o, false))
	return nil
}

func orgNotFound(err error, id string) error {
	if errors.Is(err, core.ErrStoreNotFound) {
		return core.ErrNotFound("组织不存在 (Organization not found): " + truncate(id, 128))
	}
	return err
}

// orgDelete refuses to delete an organization that still has teams: silently detaching them would lift the
// organization's budget and model restrictions from their keys.
func (a *App) orgDelete(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	var oids []string
	if err := pget(p, "organization_ids", &oids); err != nil {
		return err
	}
	var single string
	_ = pget(p, "organization_id", &single)
	if single != "" {
		oids = append(oids, single)
	}
	if len(oids) == 0 {
		return core.ErrBadRequest("缺少参数 organization_ids")
	}
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	deleted := []any{}
	for _, oid := range oids {
		o, gerr := a.getOrg(r.Context(), oid)
		if gerr != nil {
			if errors.Is(gerr, core.ErrStoreNotFound) {
				continue
			}
			return gerr
		}
		teams, terr := bs.ListTeamsByOrg(r.Context(), oid)
		if terr != nil {
			return terr
		}
		if len(teams) > 0 {
			return core.ErrBadRequest(fmt.Sprintf("组织 %s 下仍有 %d 个团队, 请先删除或移出这些团队 (organization still has teams)", oid, len(teams)))
		}
		view := a.orgView(r.Context(), o, false)
		if derr := bs.DeleteDoc(r.Context(), core.DocOrg, oid); derr != nil && !errors.Is(derr, core.ErrStoreNotFound) {
			return derr
		}
		if derr := bs.DeleteBudgetScope(r.Context(), core.ScopeOrg, oid); derr != nil {
			return derr
		}
		a.auth.Invalidate(core.ScopeOrg, oid)
		a.audit(r, id, "organization.delete", "organization", oid, nil)
		deleted = append(deleted, view)
	}
	writeJSON(w, 200, deleted)
	return nil
}

func (a *App) orgInfo(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	oid := r.URL.Query().Get("organization_id")
	if oid == "" {
		return core.ErrBadRequest("缺少参数 organization_id")
	}
	o, err := a.getOrg(r.Context(), oid)
	if err != nil {
		return orgNotFound(err, oid)
	}
	writeJSON(w, 200, a.orgView(r.Context(), o, true))
	return nil
}

func (a *App) orgList(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	orgs, err := a.listOrgs(r.Context())
	if err != nil {
		return err
	}
	out := make([]any, 0, len(orgs))
	for i := range orgs {
		out = append(out, a.orgView(r.Context(), &orgs[i], false))
	}
	writeJSON(w, 200, out)
	return nil
}

// taOrgRead serves /organization/info and /organization/list to an organization administrator, confined to
// the organizations it administers.
func (a *App) taOrgRead(list bool) teamAdminHandler {
	return func(w http.ResponseWriter, r *http.Request, ta *teamAdmin) error {
		if list {
			orgs, err := a.listOrgs(r.Context())
			if err != nil {
				return err
			}
			out := []any{}
			for i := range orgs {
				if ta.orgs[orgs[i].ID] {
					out = append(out, a.orgView(r.Context(), &orgs[i], false))
				}
			}
			writeJSON(w, 200, out)
			return nil
		}
		oid := r.URL.Query().Get("organization_id")
		if oid == "" || !ta.orgs[oid] {
			return errTeamScope("organization_id")
		}
		return a.orgInfo(w, r, ta.id)
	}
}

// orgMembers serves member_add / member_update / member_delete. Members are {user_id | user_email, role};
// role is org_admin or internal_user.
func (a *App) orgMembers(op string) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
		p, err := readPatch(w, r)
		if err != nil {
			return err
		}
		var oid string
		if err := pget(p, "organization_id", &oid); err != nil || oid == "" {
			return core.ErrBadRequest("缺少参数 organization_id")
		}
		o, err := a.getOrg(r.Context(), oid)
		if err != nil {
			return orgNotFound(err, oid)
		}
		ids, err := a.ids()
		if err != nil {
			return err
		}
		var refs []memberRef
		switch {
		case p.has("member"):
			raw := p["member"]
			if len(raw) > 0 && raw[0] == '[' {
				err = json.Unmarshal(raw, &refs)
			} else {
				var one memberRef
				err = json.Unmarshal(raw, &one)
				refs = []memberRef{one}
			}
			if err != nil || len(refs) > maxMembersPerCall {
				return core.ErrBadRequest("member 必须是 {user_id|user_email, role} 对象或其数组")
			}
			for _, ref := range refs {
				if ref.UserID != "" {
					if verr := validID("user_id", ref.UserID); verr != nil {
						return verr
					}
				}
			}
		default:
			var ref memberRef
			if err := errors.Join(pget(p, "user_id", &ref.UserID), pget(p, "user_email", &ref.Email), pget(p, "role", &ref.Role)); err != nil {
				return err
			}
			refs = []memberRef{ref}
		}
		if len(refs) == 0 {
			return core.ErrBadRequest("缺少参数 member")
		}
		changed := []any{}
		for _, ref := range refs {
			if ref.UserID == "" && ref.Email == "" {
				return core.ErrBadRequest("成员需要 user_id 或 user_email")
			}
			role := ref.Role
			switch role {
			case core.OrgRoleAdmin, core.OrgRoleUser:
			case "", "user", "internal_user_viewer":
				role = core.OrgRoleUser
			case "admin":
				role = core.OrgRoleAdmin
			default:
				return paramErr("role", "组织成员角色仅支持 org_admin / internal_user")
			}
			u, uerr := a.resolveMemberUser(r.Context(), ids, ref, op == "add")
			if uerr != nil {
				return uerr
			}
			idx := -1
			for i, m := range o.Members {
				if m.UserID == u.ID {
					idx = i
				}
			}
			switch op {
			case "add":
				if idx >= 0 {
					return core.ErrBadRequest("用户已是该组织的成员 (User is already a member of this organization): " + u.ID)
				}
				if len(o.Members) >= 2000 {
					return core.ErrBadRequest("组织成员过多")
				}
				o.Members = append(o.Members, core.OrgMember{UserID: u.ID, Role: role})
			case "update":
				if idx < 0 {
					return core.ErrNotFound("用户不是该组织的成员: " + u.ID)
				}
				o.Members[idx].Role = role
			case "delete":
				if idx < 0 {
					return core.ErrNotFound("用户不是该组织的成员: " + u.ID)
				}
				o.Members = append(o.Members[:idx], o.Members[idx+1:]...)
			}
			changed = append(changed, map[string]any{"user_id": u.ID, "organization_id": oid, "user_role": role})
		}
		sort.Slice(o.Members, func(i, j int) bool { return o.Members[i].UserID < o.Members[j].UserID })
		if err := a.putOrg(r.Context(), o, false); err != nil {
			return err
		}
		a.audit(r, id, "organization.member_"+op, "organization", oid, map[string]any{"members": changed})
		writeJSON(w, 200, map[string]any{"organization_id": oid, "updated_organization_memberships": changed,
			"updated_users": changed, "organization": a.orgView(r.Context(), o, false)})
		return nil
	}
}

// applyTeamOrg applies organization_id of a team patch and enforces the organization's caps on the team as
// it will be stored. Only a global administrator may move a team between organizations; an organization
// administrator (ta != nil in the callers that pass one) is confined before this is reached.
func (a *App) applyTeamOrg(ctx context.Context, p patch, t *core.TeamRecord, id *auth.Identity) error {
	if p.has("organization_id") {
		var oid string
		if !p.isNull("organization_id") {
			if err := pget(p, "organization_id", &oid); err != nil {
				return err
			}
		}
		if oid != t.OrgID && id != nil && !isGlobal(id, true) && t.OrgID != "" {
			return core.ErrForbidden(core.CodePermissionDenied, "只有全局管理员可以调整团队所属组织")
		}
		t.OrgID = oid
	}
	if t.OrgID == "" {
		return nil
	}
	o, err := a.getOrg(ctx, t.OrgID)
	if err != nil {
		if errors.Is(err, core.ErrStoreNotFound) {
			return paramErr("organization_id", "organization_id 不存在: "+truncate(t.OrgID, 128))
		}
		return err
	}
	if len(o.Models) > 0 {
		for _, m := range t.Models {
			if m != "all-team-models" && !a.auth.ListAllows(o.Models, m) {
				return core.ErrBadRequest("团队的模型不能超出所属组织的模型范围 (model not in organization's allowed models): " + truncate(m, 128))
			}
		}
	}
	if (o.RPM > 0 && t.RPM > o.RPM) || (o.TPM > 0 && t.TPM > o.TPM) {
		return core.ErrBadRequest("团队限流不能超过所属组织的限流 (team rpm/tpm limit exceeds the organization's)")
	}
	if bs, berr := a.budgets(); berr == nil {
		pool, perr := bs.GetPool(ctx, core.ScopeOrg, t.OrgID)
		if perr != nil && !errors.Is(perr, core.ErrStoreNotFound) {
			return perr
		}
		if pool != nil && pool.MaxBudget != nil && t.MaxBudget != nil && *t.MaxBudget > *pool.MaxBudget {
			return core.ErrBadRequest(fmt.Sprintf(
				"团队预算不能超过所属组织的预算 (Team max_budget=%v exceeds organization's max_budget=%v)", *t.MaxBudget, *pool.MaxBudget))
		}
	}
	return nil
}

// orgAdminTeamFields are the /team/new fields an organization administrator may send.
var orgAdminTeamFields = map[string]bool{
	"team_id": true, "team_alias": true, "organization_id": true, "models": true, "max_budget": true,
	"budget_duration": true, "rpm_limit": true, "tpm_limit": true, "metadata": true, "members_with_roles": true,
}

// taTeamNew lets an organization administrator create a team inside one of its organizations. The team is
// capped by the organization through applyTeamOrg like any other.
func (a *App) taTeamNew(w http.ResponseWriter, r *http.Request, ta *teamAdmin) error {
	if len(ta.orgs) == 0 {
		return errNotAllowed(r)
	}
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	for f := range p {
		if !orgAdminTeamFields[f] {
			return errTeamAdminField(f)
		}
	}
	var oid string
	if err := pget(p, "organization_id", &oid); err != nil {
		return err
	}
	if oid == "" && len(ta.orgs) == 1 {
		for o := range ta.orgs {
			oid = o
		}
		raw, _ := json.Marshal(oid)
		p["organization_id"] = raw
	}
	if oid == "" || !ta.orgs[oid] {
		return errTeamScope("organization_id")
	}
	if err := replayPatch(r, p); err != nil {
		return err
	}
	return a.teamNew(w, r, ta.id)
}

// taTeamDelete lets an organization administrator delete teams of its organizations.
func (a *App) taTeamDelete(w http.ResponseWriter, r *http.Request, ta *teamAdmin) error {
	if len(ta.orgs) == 0 {
		return errNotAllowed(r)
	}
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	var tids []string
	var single string
	if err := errors.Join(pget(p, "team_ids", &tids), pget(p, "team_id", &single)); err != nil {
		return err
	}
	if single != "" {
		tids = append(tids, single)
	}
	for _, tid := range tids {
		t, gerr := a.store.GetTeam(r.Context(), tid)
		if gerr != nil || t.OrgID == "" || !ta.orgs[t.OrgID] {
			return errTeamScope("team_ids") // same answer for unknown teams and teams elsewhere
		}
	}
	if err := replayPatch(r, p); err != nil {
		return err
	}
	return a.teamDelete(w, r, ta.id)
}
