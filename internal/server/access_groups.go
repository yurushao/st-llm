package server

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"time"

	"stllm/internal/auth"
	"stllm/internal/core"
)

// Model access groups. A group is a name that keys and teams may list in `models`; it grants every model group
// (public model name) that belongs to it. Membership comes from two sources that are merged:
//
//   - deployments tagged with model_info.access_groups (config file or /model/new), indexed by the router;
//   - groups defined at runtime through /access_group/* (LiteLLM-compatible), which name model groups.
//
// Granting is by model group: when only some deployments of a model group carry a tag, the whole group is
// granted, because the router may pick any deployment of a group.

// syncAccessGroups loads the runtime access groups into memory (startup, after a change, and periodically so
// that other replicas' changes are picked up).
func (a *App) syncAccessGroups(ctx context.Context) error {
	ids, err := a.ids()
	if err != nil {
		return nil
	}
	recs, err := ids.ListAccessGroups(ctx)
	if err != nil {
		return err
	}
	m := make(map[string]map[string]bool, len(recs))
	for _, g := range recs {
		set := make(map[string]bool, len(g.Models))
		for _, name := range g.Models {
			set[name] = true
		}
		m[g.Name] = set
	}
	a.identity.dbGroups.Store(&m)
	return nil
}

// accessGroupGrants is the resolver handed to the auth service.
func (a *App) accessGroupGrants(name, group string) bool {
	if a.router.AccessGroupGrants(name, group) {
		return true
	}
	if m := a.identity.dbGroups.Load(); m != nil {
		return (*m)[name][group]
	}
	return false
}

// accessGroupView merges both sources; ok is false when the group exists in neither.
func (a *App) accessGroupView(name string) (map[string]any, bool) {
	tagged, count := a.router.AccessGroup(name)
	set := map[string]bool{}
	for _, g := range tagged {
		set[g] = true
	}
	var db map[string]bool
	if m := a.identity.dbGroups.Load(); m != nil {
		db = (*m)[name]
	}
	if len(tagged) == 0 && db == nil {
		return nil, false
	}
	for g := range db {
		if !set[g] {
			set[g] = true
			count += len(a.router.GroupDeployments(g))
		}
	}
	names := make([]string, 0, len(set))
	for g := range set {
		names = append(names, g)
	}
	sort.Strings(names)
	// source: "managed" (created through /access_group/*, editable), "tag" (declared on deployments through
	// model_info.access_groups; changed by editing those deployments) or "both".
	source := "managed"
	switch {
	case db == nil:
		source = "tag"
	case len(tagged) > 0:
		source = "both"
	}
	return map[string]any{"access_group": name, "model_names": names, "deployment_count": count, "source": source, "editable": db != nil}, true
}

func (a *App) accessGroupNames() []string {
	set := map[string]bool{}
	for _, n := range a.router.AccessGroupNames() {
		set[n] = true
	}
	if m := a.identity.dbGroups.Load(); m != nil {
		for n := range *m {
			set[n] = true
		}
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// checkGroupModels verifies that every name is an existing model group and returns the number of deployments.
func (a *App) checkGroupModels(names []string) (int, error) {
	if len(names) == 0 || len(names) > 1000 {
		return 0, core.ErrBadRequest("model_names 必须包含 1~1000 个模型")
	}
	known := map[string]bool{}
	for _, g := range a.router.Groups() {
		known[g] = true
	}
	n := 0
	for _, name := range names {
		if !known[name] {
			return 0, core.ErrBadRequest("模型不存在 (Model(s) not found): " + truncate(name, 128))
		}
		n += len(a.router.GroupDeployments(name))
	}
	return n, nil
}

func (a *App) accessGroupSave(w http.ResponseWriter, r *http.Request, id *auth.Identity, name string, create bool) error {
	ids, err := a.ids()
	if err != nil {
		return err
	}
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	if create {
		if err := pget(p, "access_group", &name); err != nil {
			return err
		}
	}
	if err := validID("access_group", name); err != nil {
		return err
	}
	// A group must not shadow a model name or a wildcard keyword: a key listing that name would silently gain
	// the whole group.
	if name == "all" || name == "all-team-models" || name == "all-proxy-models" {
		return core.ErrBadRequest("access_group 不能使用保留名称")
	}
	if _, isModel := a.router.Resolve(name); isModel {
		return core.NewError(http.StatusConflict, core.CodeConflict, "access_group 与已有模型同名: "+name)
	}
	var models []string
	if err := pget(p, "model_names", &models); err != nil {
		return err
	}
	updated, err := a.checkGroupModels(models)
	if err != nil {
		return err
	}
	_, exists := a.accessGroupView(name)
	if create && exists {
		return core.NewError(http.StatusConflict, core.CodeConflict, "访问组已存在 (already exists): "+name)
	}
	rec := &core.AccessGroupRecord{Name: name, Models: models, CreatedBy: actor(id), UpdatedAt: time.Now()}
	if !create {
		if _, err := ids.GetAccessGroup(r.Context(), name); err != nil {
			if errors.Is(err, core.ErrStoreNotFound) {
				if e := a.tagOnlyGroup(name); e != nil {
					return e // groups that exist only as deployment tags are edited on the deployments
				}
			}
			return err
		}
	}
	if err := ids.UpsertAccessGroup(r.Context(), rec); err != nil {
		return err
	}
	if err := a.syncAccessGroups(r.Context()); err != nil {
		return err
	}
	a.audit(r, id, map[bool]string{true: "access_group.new", false: "access_group.update"}[create], "access_group", name, map[string]any{"model_names": models})
	writeJSON(w, 200, map[string]any{"access_group": name, "model_names": models, "models_updated": updated})
	return nil
}

func (a *App) accessGroupNew(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	return a.accessGroupSave(w, r, id, "", true)
}

func (a *App) accessGroupUpdate(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	return a.accessGroupSave(w, r, id, r.PathValue("name"), false)
}

func (a *App) accessGroupInfo(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	v, ok := a.accessGroupView(r.PathValue("name"))
	if !ok {
		return core.ErrNotFound("访问组不存在")
	}
	writeJSON(w, 200, v)
	return nil
}

func (a *App) accessGroupList(w http.ResponseWriter, _ *http.Request, _ *auth.Identity) error {
	out := []any{}
	for _, n := range a.accessGroupNames() {
		if v, ok := a.accessGroupView(n); ok {
			out = append(out, v)
		}
	}
	writeJSON(w, 200, map[string]any{"access_groups": out})
	return nil
}

func (a *App) accessGroupDelete(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	ids, err := a.ids()
	if err != nil {
		return err
	}
	name := r.PathValue("name")
	if err := ids.DeleteAccessGroup(r.Context(), name); err != nil {
		if errors.Is(err, core.ErrStoreNotFound) {
			if e := a.tagOnlyGroup(name); e != nil {
				return e
			}
		}
		return err
	}
	if err := a.syncAccessGroups(r.Context()); err != nil {
		return err
	}
	a.audit(r, id, "access_group.delete", "access_group", name, nil)
	writeJSON(w, 200, map[string]any{"access_group": name, "models_updated": 0, "message": "Access group " + name + " deleted"})
	return nil
}

// tagOnlyGroup returns the 400 for an attempt to change a group that exists only as a deployment tag
// (model_info.access_groups), nil when the name is not such a group.
func (a *App) tagOnlyGroup(name string) *core.Error {
	if v, ok := a.accessGroupView(name); ok && v["source"] == "tag" {
		return core.ErrBadRequest("访问组 " + name + " 由模型部署的 model_info.access_groups 定义, 不能在此修改或删除; 请修改对应模型的配置 (tag-defined access group)")
	}
	return nil
}
