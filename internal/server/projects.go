package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strings"
	"time"

	"stllm/internal/auth"
	"stllm/internal/core"
	"stllm/internal/ratelimit"
)

// Projects (项目): the level between a team and its keys — organization → team → project → key.
//
//   - A project belongs to exactly one team. A key may be attached to one project of ITS OWN team; the
//     project's block flag, model allow-list, rate limits and pooled budget (with budget windows) then apply to
//     every request of the key, on top of the key's, the team's and the organization's own.
//   - A project can never be configured beyond its team: its models must be within the team's, its budget and
//     rate limits at most the team's. A key inside a project can in turn not be given models or a budget
//     beyond the project's. These rules hold for every caller, the global administrator included.
//   - Who may manage: the global administrator, and the administrators of the project's team (team admins and
//     the organization admins of the team's organization). They may create, update and delete projects of
//     that team and attach keys of that team to them. Members of the team may read. Nobody else sees a
//     project, and no key can attach itself.
//   - Deleting a project is refused while keys are attached (LiteLLM's rule). Deleting a team deletes its
//     projects with it, in the transaction that deletes the team and its keys. Authentication refuses a key
//     that names a project which does not exist (or belongs to another team than the key).
//
// The record is a row of stllm_projects; budget and spend live in the pool scope (ScopeProject, id), so the
// spend of a project is written in the transaction of the request log row (exactly once, also on replay).

var errNoProjectStore = core.NewError(http.StatusNotImplemented, core.CodeInternal, "当前存储后端不支持项目")

func init() {
	// A team administrator may name a project of its team when creating or updating a key; applyKeyProject
	// holds the project to the key's team for every caller.
	teamAdminKeyFields["project_id"] = true
	openAPITags = append(openAPITags, struct{ prefix, tag string }{"/project/", "Project management"})
}

func (a *App) projects() (core.ProjectStore, error) {
	if s, ok := a.store.(core.ProjectStore); ok {
		return s, nil
	}
	return nil, errNoProjectStore
}

func (a *App) registerProjects(mux *routeMux) {
	mux.HandleFunc("POST /project/new", a.projectRoute(true, a.projectNew))
	mux.HandleFunc("POST /project/update", a.projectRoute(true, a.projectUpdate))
	mux.HandleFunc("PATCH /project/update", a.projectRoute(true, a.projectUpdate))
	mux.HandleFunc("POST /project/delete", a.projectRoute(true, a.projectDelete))
	mux.HandleFunc("DELETE /project/delete", a.projectRoute(true, a.projectDelete)) // LiteLLM's method
	mux.HandleFunc("GET /project/info", a.projectRoute(false, a.projectInfo))
	mux.HandleFunc("GET /project/list", a.projectRoute(false, a.projectList))

	// Daily activity per project, in the shape of /team/daily/activity ("entities" are projects). A team
	// administrator reads the projects of the teams it administers.
	spec := dailySpec{kind: core.DailyProject, entity: "project"}
	mux.HandleFunc("GET /project/daily/activity", a.delegated(false, a.dailyActivity(spec, true),
		func(w http.ResponseWriter, r *http.Request, ta *teamAdmin) error {
			if len(ta.teams) == 0 {
				return errNotAllowed(r)
			}
			teams := ta.teamIDs()
			if asked := csvParam(r, "team_ids", "team_id"); len(asked) > 0 {
				teams = teams[:0]
				for _, t := range asked {
					if !ta.teams[t] {
						return errTeamScope("team_ids")
					}
					teams = append(teams, t)
				}
			}
			q := r.URL.Query()
			q.Del("team_id")
			q.Set("team_ids", strings.Join(teams, ","))
			r.URL.RawQuery = q.Encode()
			return a.dailyActivity(spec, true)(w, r, ta.id)
		}))
}

// ---------- authority ----------

// projScope is what the caller of a project route may do. Rights are read from the database on every
// request (never cached), like every other delegated authority.
type projScope struct {
	id     *auth.Identity
	global bool            // global administrator (writes) / global viewer (reads)
	admin  map[string]bool // teams the caller administers (team admin, or admin of the team's organization)
	read   map[string]bool // teams whose projects the caller may read: admin plus plain memberships
}

func (sc *projScope) canManage(teamID string) bool {
	return sc.global || (teamID != "" && sc.admin[teamID])
}

func (sc *projScope) canRead(teamID string) bool {
	return sc.global || (teamID != "" && (sc.admin[teamID] || sc.read[teamID]))
}

// errProjectScope is the refusal for a caller reaching outside its teams. It deliberately does not say
// whether the project exists.
func errProjectScope() *core.Error {
	return core.ErrForbidden(core.CodePermissionDenied,
		"只能访问自己所在团队的项目, 且只有团队管理员可以管理项目 (You don't have access to this project)")
}

type projectHandler func(w http.ResponseWriter, r *http.Request, sc *projScope) error

// projectRoute authenticates a project route behind the management-plane controls and resolves the
// caller's scope. A caller with no scope at all is refused before the handler runs.
func (a *App) projectRoute(write bool, h projectHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := a.adminIdentity(w, r)
		if !ok {
			return
		}
		sc := &projScope{id: id, global: isGlobal(id, write)}
		var err error
		if !sc.global {
			err = a.loadProjectScope(r.Context(), sc, !write)
			if err == nil && len(sc.admin) == 0 && (write || len(sc.read) == 0) {
				err = errNotAllowed(r)
			}
		}
		if err == nil {
			err = h(w, r, sc)
		}
		if err != nil {
			e := core.AsError(translateStoreErr(err))
			if e.Status >= 500 {
				a.log.Error("admin request failed", "path", r.URL.Path, "request_id", reqID(r), "err", err.Error())
			}
			writeErr(w, r, e, core.FormatOpenAI)
		}
	}
}

// loadProjectScope fills the teams a non-global caller administers and, for reads, is a member of. Any
// failure to read them is returned (fail closed).
func (a *App) loadProjectScope(ctx context.Context, sc *projScope, withMemberships bool) error {
	uid := sc.id.UserID
	if uid == "" {
		return nil
	}
	admin, err := a.adminTeamsOf(ctx, uid)
	if err != nil {
		return err
	}
	sc.admin = admin
	if !withMemberships {
		return nil
	}
	ids, err := a.ids()
	if err != nil {
		return nil // no membership support: nobody is a member
	}
	ms, err := ids.ListUserMemberships(ctx, uid)
	if err != nil {
		return err
	}
	for _, m := range ms {
		if sc.read == nil {
			sc.read = map[string]bool{}
		}
		sc.read[m.TeamID] = true
	}
	return nil
}

// ---------- record, budget and caps ----------

// projectFields are the fields /project/new and /project/update accept. Anything else is refused by name:
// a limit the gateway would silently not enforce is worse than an error.
var projectFields = map[string]bool{
	"project_id": true, "project_alias": true, "description": true, "team_id": true, "models": true, "blocked": true,
	"metadata": true, "tags": true, "max_budget": true, "soft_budget": true, "budget_duration": true, "budget_limits": true,
	"rpm_limit": true, "tpm_limit": true, "max_parallel_requests": true, "model_rpm_limit": true, "model_tpm_limit": true,
}

// projectUnsupported are LiteLLM project fields stllm does not implement. They are accepted only when they
// carry nothing (null, {}, []), so a client that always sends them keeps working.
var projectUnsupported = map[string]bool{
	"budget_id": true, "model_max_budget": true, "object_permission": true, "guardrails": true, "policies": true,
	"model_itpm_limit": true, "model_otpm_limit": true,
}

func emptyJSON(raw json.RawMessage) bool {
	switch strings.TrimSpace(string(raw)) {
	case "null", "{}", "[]", `""`:
		return true
	}
	return false
}

func parseModelLimits(p patch, field string, dst *map[string]int64) error {
	if !p.has(field) {
		return nil
	}
	var m map[string]int64
	if !p.isNull(field) {
		if err := json.Unmarshal(p[field], &m); err != nil {
			return paramErr(field, field+" 必须是 {\"模型\": 整数} 形式的对象")
		}
	}
	if len(m) > 500 {
		return paramErr(field, field+" 条目过多")
	}
	for name, v := range m {
		if name == "" || len(name) > 128 || v < 0 {
			return paramErr(field, field+": 模型名不能为空, 限额不能为负数")
		}
		if v == 0 {
			delete(m, name)
		}
	}
	if len(m) == 0 {
		m = nil
	}
	*dst = m
	return nil
}

func (a *App) applyProjectPatch(p patch, pr *core.ProjectRecord) error {
	for f, raw := range p {
		if projectFields[f] {
			continue
		}
		if projectUnsupported[f] {
			if emptyJSON(raw) {
				continue
			}
			return paramErr(f, "项目暂不支持该字段 (not supported on projects): "+f)
		}
		return paramErr(f, "不支持的项目字段: "+truncate(f, 64))
	}
	for _, e := range []error{
		pget(p, "project_alias", &pr.Alias), pget(p, "description", &pr.Description), pget(p, "models", &pr.Models),
		pget(p, "blocked", &pr.Blocked), pget(p, "metadata", &pr.Metadata), pget(p, "rpm_limit", &pr.RPM),
		pget(p, "tpm_limit", &pr.TPM), pget(p, "max_parallel_requests", &pr.MaxParallel),
		parseModelLimits(p, "model_rpm_limit", &pr.ModelRPM), parseModelLimits(p, "model_tpm_limit", &pr.ModelTPM),
	} {
		if e != nil {
			return e
		}
	}
	if p.has("tags") { // LiteLLM keeps a project's tags in its metadata; they label the project only
		var tags []string
		if err := pget(p, "tags", &tags); err != nil {
			return err
		}
		if len(tags) > 64 {
			return paramErr("tags", "tags 过多")
		}
		if pr.Metadata == nil {
			pr.Metadata = map[string]any{}
		}
		if len(tags) == 0 {
			delete(pr.Metadata, "tags")
		} else {
			pr.Metadata["tags"] = tags
		}
	}
	for _, reserved := range []string{"model_rpm_limit", "model_tpm_limit"} {
		if _, ok := pr.Metadata[reserved]; ok {
			return paramErr("metadata", "请用顶层字段 "+reserved+" 设置按模型限流, metadata 中的同名字段不会生效")
		}
	}
	if len(pr.Alias) > 128 {
		return core.ErrBadRequest("project_alias 长度不能超过 128")
	}
	if len(pr.Description) > 2000 {
		return core.ErrBadRequest("description 长度不能超过 2000")
	}
	if len(pr.Models) > 500 {
		return core.ErrBadRequest("models 过多")
	}
	for _, m := range pr.Models {
		if m == "" || len(m) > 128 {
			return paramErr("models", "models 中的模型名不能为空, 长度不超过 128")
		}
	}
	if b, err := json.Marshal(pr.Metadata); err != nil || len(b) > 64<<10 {
		return paramErr("metadata", "metadata 过大")
	}
	return nonNeg("限流参数", pr.RPM, pr.TPM, int64(pr.MaxParallel))
}

// projectPool applies max_budget / soft_budget / budget_duration / budget_limits of a patch to the project's
// pool budget WITHOUT storing anything: the caller validates the result against the team first.
func (a *App) projectPool(p patch, id string, existing *core.PoolBudget) (pb *core.PoolBudget, wins []core.BudgetWindow, winsChanged bool, err error) {
	pb = &core.PoolBudget{}
	if existing != nil {
		*pb = *existing
	}
	pb.Kind, pb.ID = core.ScopeProject, id
	if err := errors.Join(p.optFloat("max_budget", &pb.MaxBudget), softBudget(p, &pb.SoftBudget)); err != nil {
		return nil, nil, false, err
	}
	for _, v := range []*float64{pb.MaxBudget, pb.SoftBudget} {
		if v != nil && (math.IsNaN(*v) || math.IsInf(*v, 0)) {
			return nil, nil, false, core.ErrBadRequest("预算必须是有限的数字")
		}
	}
	if p.has("budget_duration") && p.isNull("budget_duration") {
		pb.BudgetDuration, pb.BudgetResetAt = "", nil
	} else if err := a.budgetWindow(p, &pb.BudgetDuration, &pb.BudgetResetAt); err != nil {
		return nil, nil, false, err
	}
	wins = pb.Windows
	if winsChanged, err = parseBudgetLimits(p, &wins); err != nil {
		return nil, nil, false, err
	}
	return pb, wins, winsChanged, nil
}

// checkProjectCaps holds a project (as it will be stored) to its team: models within the team's, rate
// limits and budget at most the team's. It applies to every caller, so no authority can use a project to
// hand out more than the team has.
func (a *App) checkProjectCaps(pr *core.ProjectRecord, pool *core.PoolBudget, t *core.TeamRecord) error {
	if len(t.Models) > 0 {
		for _, m := range pr.Models {
			if m != "all-team-models" && !a.auth.ListAllows(t.Models, m) {
				return paramErr("models", fmt.Sprintf(
					"项目的模型不能超出所属团队的模型范围 (Model '%s' not in team's allowed models. Team: %s)", truncate(m, 128), t.ID))
			}
		}
	}
	if t.RPM > 0 && pr.RPM > t.RPM {
		return paramErr("rpm_limit", fmt.Sprintf("项目限流不能超过所属团队的限流 (Project rpm_limit (%d) exceeds team's rpm_limit (%d))", pr.RPM, t.RPM))
	}
	if t.TPM > 0 && pr.TPM > t.TPM {
		return paramErr("tpm_limit", fmt.Sprintf("项目限流不能超过所属团队的限流 (Project tpm_limit (%d) exceeds team's tpm_limit (%d))", pr.TPM, t.TPM))
	}
	for m, v := range pr.ModelRPM {
		if t.RPM > 0 && v > t.RPM {
			return paramErr("model_rpm_limit", "项目的按模型限流不能超过所属团队的限流: "+truncate(m, 128))
		}
	}
	for m, v := range pr.ModelTPM {
		if t.TPM > 0 && v > t.TPM {
			return paramErr("model_tpm_limit", "项目的按模型限流不能超过所属团队的限流: "+truncate(m, 128))
		}
	}
	if pool.MaxBudget != nil && t.MaxBudget != nil && *pool.MaxBudget > *t.MaxBudget {
		return paramErr("max_budget", fmt.Sprintf(
			"项目预算不能超过所属团队的预算 (Project max_budget (%v) exceeds team's max_budget (%v). Team: %s)", *pool.MaxBudget, *t.MaxBudget, t.ID))
	}
	if pool.SoftBudget != nil && pool.MaxBudget != nil && *pool.SoftBudget >= *pool.MaxBudget {
		return paramErr("soft_budget", fmt.Sprintf(
			"soft_budget 必须小于 max_budget (soft_budget (%v) must be strictly lower than max_budget (%v))", *pool.SoftBudget, *pool.MaxBudget))
	}
	return nil
}

// capsTouched reports whether a patch changes anything checkProjectCaps covers.
func capsTouched(p patch) bool {
	for _, f := range []string{"models", "rpm_limit", "tpm_limit", "model_rpm_limit", "model_tpm_limit", "max_budget", "soft_budget"} {
		if p.has(f) {
			return true
		}
	}
	return false
}

// projectView renders a project in LiteLLM's /project/info shape plus the native budget fields. The budget
// is read (and an elapsed window rolled) here unless the caller already holds it in p; live adds the window
// counters.
func (a *App) projectView(ctx context.Context, pr *core.ProjectRecord, p *core.PoolBudget, live bool) map[string]any {
	out := map[string]any{
		"project_id": pr.ID, "project_alias": nilIfBlank(pr.Alias), "description": nilIfBlank(pr.Description), "team_id": pr.TeamID,
		"models": pr.Models, "blocked": pr.Blocked, "metadata": pr.Metadata, "rpm_limit": nil, "tpm_limit": nil,
		"max_parallel_requests": nil, "model_rpm_limit": pr.ModelRPM, "model_tpm_limit": pr.ModelTPM,
		"created_at": pr.CreatedAt, "updated_at": pr.UpdatedAt, "created_by": pr.CreatedBy, "updated_by": pr.UpdatedBy,
		"budget_id": core.ScopeProject + ":" + pr.ID, "spend": 0.0, "total_spend": 0.0, "litellm_budget_table": nil,
		"max_budget": nil, "soft_budget": nil, "budget_duration": nil, "budget_reset_at": nil, "budget_limits": nil,
		"soft_budget_exceeded": false,
	}
	if pr.Models == nil {
		out["models"] = []string{}
	}
	if pr.Metadata == nil {
		out["metadata"] = map[string]any{}
	}
	if pr.ModelRPM == nil {
		out["model_rpm_limit"] = map[string]int64{}
	}
	if pr.ModelTPM == nil {
		out["model_tpm_limit"] = map[string]int64{}
	}
	if pr.RPM > 0 {
		out["rpm_limit"] = pr.RPM
	}
	if pr.TPM > 0 {
		out["tpm_limit"] = pr.TPM
	}
	if pr.MaxParallel > 0 {
		out["max_parallel_requests"] = pr.MaxParallel
	}
	if now := time.Now(); p == nil || (p.BudgetDuration != "" && p.BudgetResetAt != nil && !now.Before(*p.BudgetResetAt)) {
		bs, err := a.budgets()
		if err != nil {
			return out
		}
		if p, err = a.rolledPool(ctx, bs, core.ScopeProject, pr.ID); err != nil {
			return out
		}
	}
	out["spend"], out["total_spend"] = p.Spend, p.TotalSpend
	out["max_budget"], out["soft_budget"] = p.MaxBudget, p.SoftBudget
	out["budget_duration"], out["budget_reset_at"] = nilIfBlank(p.BudgetDuration), p.BudgetResetAt
	out["soft_budget_exceeded"] = p.SoftBudget != nil && p.Spend >= *p.SoftBudget
	bt := poolBudgetView(p)
	bt["rpm_limit"], bt["tpm_limit"], bt["max_parallel_requests"] = out["rpm_limit"], out["tpm_limit"], out["max_parallel_requests"]
	out["litellm_budget_table"] = bt
	if len(p.Windows) > 0 {
		if live {
			out["budget_limits"] = a.windowState(ctx, core.ScopeProject, pr.ID, p.Windows)
		} else {
			m := map[string]any{}
			windowConfigView(m, p.Windows)
			out["budget_limits"] = m["budget_limits"]
		}
	}
	return out
}

func projectNotFound(id string) *core.Error {
	e := core.ErrNotFound("项目不存在 (Project not found, project_id=" + truncate(id, 128) + ")")
	e.Param = "project_id"
	return e
}

// loadProject reads a project for a caller. A caller without global rights gets the same refusal for a
// project that does not exist and for one outside its teams.
func (a *App) loadProjectFor(ctx context.Context, sc *projScope, id string, manage bool) (*core.ProjectRecord, error) {
	ps, err := a.projects()
	if err != nil {
		return nil, err
	}
	if id == "" {
		return nil, paramErr("project_id", "缺少参数 project_id (project_id is required)")
	}
	pr, err := ps.GetProject(ctx, id)
	if errors.Is(err, core.ErrStoreNotFound) {
		if sc.global {
			return nil, projectNotFound(id)
		}
		return nil, errProjectScope()
	}
	if err != nil {
		return nil, err
	}
	if (manage && !sc.canManage(pr.TeamID)) || (!manage && !sc.canRead(pr.TeamID)) {
		return nil, errProjectScope()
	}
	return pr, nil
}

// teamForProject loads the team a project is (or is to be) under. To a caller without global rights a team
// it does not administer is indistinguishable from one that does not exist.
func (a *App) teamForProject(ctx context.Context, sc *projScope, teamID string) (*core.TeamRecord, error) {
	if !sc.canManage(teamID) {
		return nil, errTeamScope("team_id")
	}
	t, err := a.store.GetTeam(ctx, teamID)
	if errors.Is(err, core.ErrStoreNotFound) {
		if !sc.global {
			return nil, errTeamScope("team_id")
		}
		e := core.ErrNotFound("团队不存在 (Team not found, team_id=" + truncate(teamID, 128) + ")")
		e.Param = "team_id"
		return nil, e
	}
	return t, err
}

// ---------- handlers ----------

func (a *App) projectNew(w http.ResponseWriter, r *http.Request, sc *projScope) error {
	ps, err := a.projects()
	if err != nil {
		return err
	}
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	who := actor(sc.id)
	pr := &core.ProjectRecord{CreatedAt: time.Now().UTC(), CreatedBy: who, UpdatedBy: who}
	if err := errors.Join(pget(p, "project_id", &pr.ID), pget(p, "team_id", &pr.TeamID)); err != nil {
		return err
	}
	if pr.TeamID == "" && !sc.global && len(sc.admin) == 1 {
		for t := range sc.admin { // a team administrator of exactly one team need not name it
			pr.TeamID = t
		}
	}
	if pr.TeamID == "" {
		return paramErr("team_id", "缺少参数 team_id: 项目必须属于一个团队")
	}
	if pr.ID == "" {
		pr.ID = newID("proj-")
	}
	if err := validID("project_id", pr.ID); err != nil {
		return err
	}
	t, err := a.teamForProject(r.Context(), sc, pr.TeamID)
	if err != nil {
		return err
	}
	if err := a.applyProjectPatch(p, pr); err != nil {
		return err
	}
	pool, wins, _, err := a.projectPool(p, pr.ID, nil)
	if err != nil {
		return err
	}
	if err := a.checkProjectCaps(pr, pool, t); err != nil {
		return err
	}
	now := time.Now()
	for i := range wins {
		if next, nerr := auth.NextReset(now, wins[i].Duration, a.loc); nerr == nil {
			wins[i].ResetAt = &next
		}
	}
	if err := ps.CreateProject(r.Context(), pr, pool, wins); err != nil {
		var ce *core.Error
		if errors.As(err, &ce) && ce.Status == http.StatusConflict {
			e := core.NewError(http.StatusConflict, core.CodeConflict, "项目已存在 (Project id = "+pr.ID+" already exists. Please use a different project id.)")
			e.Param = "project_id"
			return e
		}
		return err
	}
	a.auth.Invalidate(core.ScopeProject, pr.ID)
	a.audit(r, sc.id, "project.new", "project", pr.ID, map[string]any{"alias": pr.Alias, "team_id": pr.TeamID})
	writeJSON(w, 200, a.projectView(r.Context(), pr, nil, false))
	return nil
}

func (a *App) projectUpdate(w http.ResponseWriter, r *http.Request, sc *projScope) error {
	ps, err := a.projects()
	if err != nil {
		return err
	}
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	var pid string
	if err := pget(p, "project_id", &pid); err != nil {
		return err
	}
	// The right to edit is judged on the project's CURRENT team; a team_id in the request never grants it.
	pr, err := a.loadProjectFor(r.Context(), sc, pid, true)
	if err != nil {
		return err
	}
	target := pr.TeamID
	if p.has("team_id") {
		var tid string
		if err := pget(p, "team_id", &tid); err != nil {
			return err
		}
		if tid == "" {
			return paramErr("team_id", "项目必须属于一个团队, team_id 不能为空")
		}
		target = tid
	}
	moved := target != pr.TeamID
	// Moving a project needs rights on the destination team as well.
	t, err := a.teamForProject(r.Context(), sc, target)
	if err != nil {
		return err
	}
	if err := a.applyProjectPatch(p, pr); err != nil {
		return err
	}
	existing, err := bs.GetPool(r.Context(), core.ScopeProject, pid)
	if err != nil && !errors.Is(err, core.ErrStoreNotFound) {
		return err
	}
	pool, wins, winsChanged, err := a.projectPool(p, pid, existing)
	if err != nil {
		return err
	}
	// The caps are re-checked whenever the request touches anything they cover (or moves the project). A
	// request that only blocks, renames or annotates a project always goes through — in particular a block
	// must not be refused because the team was tightened after the project was configured.
	if moved || capsTouched(p) {
		if err := a.checkProjectCaps(pr, pool, t); err != nil {
			return err
		}
	}
	pr.UpdatedBy = actor(sc.id)
	from := pr.TeamID
	if moved {
		pr.TeamID = target
		keys, merr := ps.MoveProject(r.Context(), pr)
		if merr != nil {
			return merr
		}
		if keys > 0 {
			return paramErr("team_id", fmt.Sprintf(
				"项目下仍有 %d 个密钥, 请先解除关联或删除这些密钥再调整所属团队 (Project %s has %d key(s) that do not belong to team %s. Detach or delete them before moving the project.)",
				keys, pid, keys, target))
		}
	} else if err := ps.UpdateProject(r.Context(), pr); err != nil {
		return err
	}
	if winsChanged {
		if err := a.saveWindows(r.Context(), core.ScopeProject, pid, wins, false); err != nil {
			return err
		}
	}
	if err := bs.PutPool(r.Context(), pool); err != nil {
		return err
	}
	a.auth.Invalidate(core.ScopeProject, pid)
	detail := map[string]any{"fields": patchKeys(p)}
	if moved {
		detail["from_team"], detail["to_team"] = from, target
	}
	a.audit(r, sc.id, "project.update", "project", pid, detail)
	writeJSON(w, 200, a.projectView(r.Context(), pr, nil, false))
	return nil
}

// projectDelete deletes projects that have no keys. A project with keys is refused: silently detaching
// them would lift the project's budget and model restrictions from keys that were issued under them, and
// deleting them is the caller's decision to make key by key.
func (a *App) projectDelete(w http.ResponseWriter, r *http.Request, sc *projScope) error {
	ps, err := a.projects()
	if err != nil {
		return err
	}
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	for f := range p {
		if f != "project_ids" && f != "project_id" {
			return paramErr(f, "不支持的字段: "+truncate(f, 64))
		}
	}
	var pids []string
	var single string
	if err := errors.Join(pget(p, "project_ids", &pids), pget(p, "project_id", &single)); err != nil {
		return err
	}
	if single != "" {
		pids = append(pids, single)
	}
	if len(pids) == 0 || len(pids) > 500 {
		return paramErr("project_ids", "project_ids 必须包含 1~500 个项目")
	}
	// All or nothing on authority and existence: one project the caller may not delete refuses the request.
	recs := make([]*core.ProjectRecord, 0, len(pids))
	seen := map[string]bool{}
	for _, pid := range pids {
		if seen[pid] {
			continue
		}
		seen[pid] = true
		pr, lerr := a.loadProjectFor(r.Context(), sc, pid, true)
		if lerr != nil {
			return lerr
		}
		recs = append(recs, pr)
	}
	deleted := []any{}
	for _, pr := range recs {
		view := a.projectView(r.Context(), pr, nil, false)
		keys, derr := ps.DeleteProject(r.Context(), pr.ID)
		if errors.Is(derr, core.ErrStoreNotFound) {
			continue // deleted meanwhile
		}
		if derr != nil {
			return derr
		}
		if keys > 0 {
			return paramErr("project_ids", fmt.Sprintf(
				"项目 %s 下仍有 %d 个密钥, 请先删除这些密钥或解除其项目关联 (Cannot delete project %s. %d key(s) are associated with it. Please delete or reassign the keys first.)",
				pr.ID, keys, pr.ID, keys))
		}
		a.auth.Invalidate(core.ScopeProject, pr.ID)
		a.audit(r, sc.id, "project.delete", "project", pr.ID, map[string]any{"team_id": pr.TeamID})
		deleted = append(deleted, view)
	}
	writeJSON(w, 200, deleted)
	return nil
}

func (a *App) projectInfo(w http.ResponseWriter, r *http.Request, sc *projScope) error {
	pr, err := a.loadProjectFor(r.Context(), sc, r.URL.Query().Get("project_id"), false)
	if err != nil {
		return err
	}
	view := a.projectView(r.Context(), pr, nil, true)
	_, n, err := a.store.ListKeys(r.Context(), core.KeyFilter{ProjectID: pr.ID, Page: core.Page{Limit: 1}})
	if err != nil {
		return err
	}
	view["key_count"] = n
	view["organization_id"] = nil
	if t, terr := a.store.GetTeam(r.Context(), pr.TeamID); terr == nil {
		view["organization_id"], view["team_alias"] = nilIfBlank(t.OrgID), nilIfBlank(t.Alias)
	}
	writeJSON(w, 200, view)
	return nil
}

// projectList answers a bare JSON array (LiteLLM's /project/list shape), or {"data", "total"} when paged
// with limit/offset (the console). team_id narrows the list; a caller without global rights only ever sees
// the projects of its own teams.
func (a *App) projectList(w http.ResponseWriter, r *http.Request, sc *projScope) error {
	ps, err := a.projects()
	if err != nil {
		return err
	}
	q := r.URL.Query()
	f := core.ProjectFilter{Page: core.Page{Limit: 1000}}
	paged := q.Has("limit") || q.Has("offset")
	if paged {
		f.Page = page(r)
	}
	tid := q.Get("team_id")
	switch {
	case sc.global:
		if tid != "" {
			f.TeamIDs = []string{tid}
		}
	case tid != "":
		if !sc.canRead(tid) {
			return errTeamScope("team_id")
		}
		f.TeamIDs = []string{tid}
	default:
		f.TeamIDs = []string{}
		for t := range sc.admin {
			f.TeamIDs = append(f.TeamIDs, t)
		}
		for t := range sc.read {
			if !sc.admin[t] {
				f.TeamIDs = append(f.TeamIDs, t)
			}
		}
		sort.Strings(f.TeamIDs)
	}
	list, total, err := ps.ListProjects(r.Context(), f)
	if err != nil {
		return err
	}
	ids := make([]string, len(list))
	for i := range list {
		ids[i] = list[i].ID
	}
	pools, err := ps.ProjectBudgets(r.Context(), ids)
	if err != nil {
		return err
	}
	data := make([]any, len(list))
	for i := range list {
		pool := pools[list[i].ID]
		if pool == nil { // no budget rows (never the case for a project created through the API): report zeros
			pool = &core.PoolBudget{Kind: core.ScopeProject, ID: list[i].ID}
		}
		data[i] = a.projectView(r.Context(), &list[i], pool, false)
	}
	if paged {
		writeJSON(w, 200, map[string]any{"data": data, "total": total})
		return nil
	}
	writeJSON(w, 200, data)
	return nil
}

// ---------- keys in projects ----------

// applyKeyProject applies project_id of a key create/update patch and holds the key (as it will be stored)
// to its project. Called for every caller at the end of applyKeyPatch, so k already carries the patch's
// team, models and budget.
//
//   - project_id omitted keeps the project; null (or "") detaches the key, which keeps everything else it
//     has; an id attaches a key that has no project. Moving a key from one project to another is refused
//     (LiteLLM's rule: detach first), so a key's spend history never silently changes projects.
//   - The project must exist and belong to the key's own team.
//   - The key's models must be within the project's and its budget at most the project's.
func (a *App) applyKeyProject(ctx context.Context, p patch, k *core.KeyRecord) error {
	if p.has("project_id") {
		var pid string
		if err := pget(p, "project_id", &pid); err != nil {
			return err
		}
		if pid != k.ProjectID {
			if pid != "" && k.ProjectID != "" {
				return paramErr("project_id", "不支持直接更换密钥所属项目, 请先传 null 解除关联 (Project reassignment is not supported. Use null to detach the key.)")
			}
			k.ProjectID = pid
		}
	}
	if k.ProjectID == "" || !(p.has("project_id") || p.has("team_id") || p.has("models") || p.has("max_budget")) {
		return nil
	}
	ps, err := a.projects()
	if err != nil {
		return err
	}
	pr, err := ps.GetProject(ctx, k.ProjectID)
	if errors.Is(err, core.ErrStoreNotFound) {
		return projectNotFound(k.ProjectID)
	}
	if err != nil {
		return err
	}
	if k.TeamID == "" || k.TeamID != pr.TeamID {
		return paramErr("project_id", fmt.Sprintf(
			"密钥只能关联到自己所属团队的项目 (Project %s belongs to team %s. A key can only be attached to a project owned by its own team.)", pr.ID, pr.TeamID))
	}
	if len(pr.Models) > 0 {
		for _, m := range k.Models {
			// The inheriting sentinels are narrowed by the project on every request.
			if m != "all-team-models" && m != "all-proxy-models" && !a.auth.ListAllows(pr.Models, m) {
				return paramErr("models", fmt.Sprintf(
					"密钥的模型不能超出所属项目的模型范围 (Model '%s' not in project's allowed models. Project: %s)", truncate(m, 128), pr.ID))
			}
		}
	}
	if k.MaxBudget != nil {
		bs, berr := a.budgets()
		if berr != nil {
			return berr
		}
		pool, perr := bs.GetPool(ctx, core.ScopeProject, pr.ID)
		if perr != nil && !errors.Is(perr, core.ErrStoreNotFound) {
			return perr
		}
		if pool != nil && pool.MaxBudget != nil && *k.MaxBudget > *pool.MaxBudget {
			return paramErr("max_budget", fmt.Sprintf(
				"密钥预算不能超过所属项目的预算 (Key max_budget (%v) exceeds project's max_budget (%v). Project: %s)", *k.MaxBudget, *pool.MaxBudget, pr.ID))
		}
	}
	return nil
}

// keyHierarchyView adds what /key/info reports about the key's place in the hierarchy: the organization of
// its team (a key has no organization of its own) and the alias of its project.
func (a *App) keyHierarchyView(ctx context.Context, k *core.KeyRecord, m map[string]any) {
	m["organization_id"] = nil
	if k.TeamID != "" {
		if t, err := a.auth.LookupTeam(ctx, k.TeamID); err == nil {
			m["organization_id"] = nilIfBlank(t.OrgID)
		}
	}
	if k.ProjectID != "" {
		if pr, err := a.auth.LookupProject(ctx, k.ProjectID); err == nil {
			m["project_alias"] = nilIfBlank(pr.Alias)
		}
	}
}

// ---------- request path ----------

// projectRateLimits adds the limits of the caller's project: one bucket per project, shared by all its keys,
// and one per (project, model group) where the project limits that model.
func projectRateLimits(limits []ratelimit.Limit, id *auth.Identity, requested, group string) []ratelimit.Limit {
	pl := id.Project
	if pl == nil || id.ProjectID == "" {
		return limits
	}
	if pl.RPM > 0 || pl.TPM > 0 || pl.MaxParallel > 0 {
		limits = append(limits, ratelimit.Limit{Scope: "project:" + id.ProjectID, RPM: pl.RPM, TPM: pl.TPM, MaxParallel: pl.MaxParallel})
	}
	if group != "" {
		if rpm, tpm := pl.ModelLimits(requested, group); rpm > 0 || tpm > 0 {
			limits = append(limits, ratelimit.Limit{Scope: "project:" + id.ProjectID + "|model:" + group, RPM: rpm, TPM: tpm})
		}
	}
	return limits
}

// attributeKeyProject stamps a log row that is written outside a live request (batch reconciliation) with
// the project of the key it is charged to, and charges the project's budget.
func (a *App) attributeKeyProject(ctx context.Context, l *core.SpendLog) {
	if l.KeyHash == "" || strings.HasPrefix(l.KeyHash, "jwt:") {
		return
	}
	k, err := a.store.GetKey(ctx, l.KeyHash)
	if err != nil || k.ProjectID == "" {
		return
	}
	l.ProjectID = k.ProjectID
	l.Charges = append(l.Charges, core.Charge{Kind: core.ScopeProject, ID: k.ProjectID})
}
