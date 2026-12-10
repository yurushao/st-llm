package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"stllm/internal/auth"
	"stllm/internal/core"
)

// Tag management (LiteLLM: /tag/*) and the pooled budgets of tags and model access groups.
//
// A tag is free text a caller attaches to a request (`tags`, `metadata.tags`, X-Stllm-Tags). Declaring a tag
// gives it a description and, optionally, a budget shared by every request that carries it, whichever key
// sends it. Requests carrying undeclared tags are unaffected.
//
// A tag budget is a cost-attribution control, not an access control: a caller chooses its own tags, so it
// can avoid a tag's budget by not sending the tag. Use key / team / organization budgets to cap a caller.

var tagFields = map[string]bool{
	"name": true, "description": true, "models": true, "max_budget": true, "soft_budget": true,
	"budget_duration": true, "budget_limits": true, "budget_id": true, "model_info": true,
}

func (a *App) getTag(r *http.Request, name string) (*core.TagRecord, error) {
	bs, err := a.budgets()
	if err != nil {
		return nil, err
	}
	doc, err := bs.GetDoc(r.Context(), core.DocTag, name)
	if err != nil {
		return nil, err
	}
	var t core.TagRecord
	if err := json.Unmarshal(doc, &t); err != nil {
		return nil, err
	}
	return &t, nil
}

func (a *App) tagView(r *http.Request, t *core.TagRecord) map[string]any {
	out := map[string]any{
		"name": t.Name, "description": nilIfBlank(t.Description), "models": t.Models, "created_at": t.CreatedAt,
		"updated_at": t.UpdatedAt, "created_by": t.CreatedBy, "spend": 0.0, "budget_id": nil, "litellm_budget_table": nil,
		"max_budget": nil, "soft_budget": nil, "budget_duration": nil, "budget_reset_at": nil,
	}
	if t.Models == nil {
		out["models"] = []string{}
	}
	if bs, err := a.budgets(); err == nil {
		if p, perr := a.rolledPool(r.Context(), bs, core.ScopeTag, t.Name); perr == nil {
			out["spend"], out["budget_id"] = p.Spend, core.ScopeTag+":"+t.Name
			out["max_budget"], out["soft_budget"] = p.MaxBudget, p.SoftBudget
			out["budget_duration"], out["budget_reset_at"] = nilIfBlank(p.BudgetDuration), p.BudgetResetAt
			out["litellm_budget_table"] = poolBudgetView(p)
			if len(p.Windows) > 0 {
				out["budget_limits"] = a.windowState(r.Context(), core.ScopeTag, t.Name, p.Windows)
			}
		}
	}
	return out
}

func (a *App) tagSave(create bool) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
		p, err := readPatch(w, r)
		if err != nil {
			return err
		}
		for f := range p {
			if !tagFields[f] {
				return paramErr(f, "不支持的标签字段: "+truncate(f, 64))
			}
		}
		var name string
		if err := pget(p, "name", &name); err != nil || name == "" {
			return paramErr("name", "缺少参数 name")
		}
		if len(name) > 64 { // request tags are truncated to 64 bytes: a longer name could never match
			return paramErr("name", "标签名长度不能超过 64")
		}
		bs, err := a.budgets()
		if err != nil {
			return err
		}
		t, gerr := a.getTag(r, name)
		switch {
		case gerr == nil && create:
			return core.NewError(http.StatusConflict, core.CodeConflict, "标签已存在 (Tag already exists): "+name)
		case errors.Is(gerr, core.ErrStoreNotFound) && !create:
			return core.ErrNotFound("标签不存在 (Tag not found): " + name)
		case gerr != nil && !errors.Is(gerr, core.ErrStoreNotFound):
			return gerr
		}
		if t == nil {
			t = &core.TagRecord{Name: name, CreatedAt: time.Now().UTC(), CreatedBy: actor(id)}
		}
		if err := errors.Join(pget(p, "description", &t.Description), pget(p, "models", &t.Models)); err != nil {
			return err
		}
		if len(t.Description) > 1024 || len(t.Models) > 500 {
			return core.ErrBadRequest("description / models 过长")
		}
		t.UpdatedAt = time.Now().UTC()
		existing, perr := bs.GetPool(r.Context(), core.ScopeTag, name)
		if perr != nil && !errors.Is(perr, core.ErrStoreNotFound) {
			return perr
		}
		if create && existing != nil { // counters of a tag deleted earlier under the same name
			if err := bs.DeleteBudgetScope(r.Context(), core.ScopeTag, name); err != nil {
				return err
			}
			existing = nil
		}
		// The pool row exists for every declared tag (budget or not), so its spend is always counted.
		if _, err := a.applyPoolPatch(r.Context(), core.ScopeTag, name, p, existing, create); err != nil {
			return err
		}
		doc, err := json.Marshal(t)
		if err != nil {
			return err
		}
		if err := bs.PutDoc(r.Context(), core.DocTag, name, doc, false); err != nil {
			return err
		}
		a.auth.Invalidate(core.ScopeTag, name)
		action := "tag.update"
		if create {
			action = "tag.new"
		}
		a.audit(r, id, action, "tag", name, map[string]any{"fields": patchKeys(p)})
		out := a.tagView(r, t)
		out["message"] = "Tag " + name + " saved"
		writeJSON(w, 200, out)
		return nil
	}
}

func (a *App) tagList(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	docs, err := bs.ListDocs(r.Context(), core.DocTag)
	if err != nil {
		return err
	}
	out := []any{}
	for _, d := range docs {
		var t core.TagRecord
		if json.Unmarshal(d, &t) == nil && t.Name != "" {
			out = append(out, a.tagView(r, &t))
		}
	}
	writeJSON(w, 200, out)
	return nil
}

func (a *App) tagInfo(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	var names []string
	if err := pget(p, "names", &names); err != nil {
		return err
	}
	out := map[string]any{}
	for _, n := range names {
		if t, gerr := a.getTag(r, n); gerr == nil {
			out[n] = a.tagView(r, t)
		} else if !errors.Is(gerr, core.ErrStoreNotFound) {
			return gerr
		}
	}
	writeJSON(w, 200, out)
	return nil
}

func (a *App) tagDelete(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	var name string
	if err := pget(p, "name", &name); err != nil || name == "" {
		return paramErr("name", "缺少参数 name")
	}
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	if derr := bs.DeleteDoc(r.Context(), core.DocTag, name); derr != nil {
		if errors.Is(derr, core.ErrStoreNotFound) {
			return core.ErrNotFound("标签不存在 (Tag not found): " + truncate(name, 64))
		}
		return derr
	}
	if err := bs.DeleteBudgetScope(r.Context(), core.ScopeTag, name); err != nil {
		return err
	}
	a.auth.Invalidate(core.ScopeTag, name)
	a.audit(r, id, "tag.delete", "tag", name, nil)
	writeJSON(w, 200, map[string]any{"message": "Tag " + name + " deleted successfully"})
	return nil
}

// ---------- pooled budget of a model access group ----------

// accessGroupBudget serves GET / PUT / DELETE /access_group/{name}/budget: one budget shared by every key
// that reaches a model through the group. A request is charged to the groups its caller was granted (through
// the key's or the team's `models`) that also serve the model being called.
func (a *App) accessGroupBudget(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	name := r.PathValue("name")
	if name == "" || len(name) > 128 {
		return core.ErrBadRequest("访问组名称无效")
	}
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	view := func(p *core.PoolBudget) map[string]any {
		out := map[string]any{"access_group": name, "spend": 0.0, "budget": nil}
		if p != nil {
			out["spend"] = p.Spend
			b := poolBudgetView(p)
			if len(p.Windows) > 0 {
				b["budget_limits"] = a.windowState(r.Context(), core.ScopeAccessGroup, name, p.Windows)
			}
			out["budget"] = b
		}
		return out
	}
	switch r.Method {
	case http.MethodGet:
		p, perr := a.rolledPool(r.Context(), bs, core.ScopeAccessGroup, name)
		if perr != nil && !errors.Is(perr, core.ErrStoreNotFound) {
			return perr
		}
		writeJSON(w, 200, view(p))
	case http.MethodDelete:
		if err := bs.DeleteBudgetScope(r.Context(), core.ScopeAccessGroup, name); err != nil {
			return err
		}
		a.auth.Invalidate(core.ScopeAccessGroup, name)
		a.audit(r, id, "access_group.budget_delete", "access_group", name, nil)
		writeJSON(w, 200, view(nil))
	default:
		p, perr := readPatch(w, r)
		if perr != nil {
			return perr
		}
		for f := range p {
			switch f {
			case "max_budget", "soft_budget", "budget_duration", "budget_limits":
			default:
				return paramErr(f, "不支持的字段: "+truncate(f, 64))
			}
		}
		// The group must exist (as a deployment tag or a runtime group): a budget on a name nobody can be
		// granted would never be charged.
		if _, ok := a.accessGroupView(name); !ok {
			return core.ErrNotFound("访问组不存在 (access group not found): " + name)
		}
		existing, gerr := bs.GetPool(r.Context(), core.ScopeAccessGroup, name)
		if gerr != nil && !errors.Is(gerr, core.ErrStoreNotFound) {
			return gerr
		}
		pb, serr := a.applyPoolPatch(r.Context(), core.ScopeAccessGroup, name, p, existing, existing == nil)
		if serr != nil {
			return serr
		}
		a.audit(r, id, "access_group.budget_set", "access_group", name, map[string]any{"fields": patchKeys(p)})
		writeJSON(w, 200, view(pb))
	}
	return nil
}
