package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"stllm/internal/auth"
	"stllm/internal/core"
)

// Customers ("end users", LiteLLM: /customer/* and /end_user/*): budgets, a block flag and a region restriction
// keyed by the request's `user` field. Global administrators only.

func customerView(u *core.EndUserRecord, b *core.BudgetRecord) map[string]any {
	out := map[string]any{
		"user_id": u.ID, "alias": nilIfBlank(u.Alias), "blocked": u.Blocked, "spend": u.Spend, "total_spend": u.TotalSpend,
		"max_budget": u.MaxBudget, "budget_duration": nilIfBlank(u.BudgetDuration), "budget_reset_at": u.BudgetResetAt,
		"allowed_model_region": nilIfBlank(u.AllowedRegion), "default_model": nilIfBlank(u.DefaultModel),
		"budget_id": nilIfBlank(u.BudgetID), "metadata": u.Metadata, "created_at": u.CreatedAt, "litellm_budget_table": nil,
	}
	windowConfigView(out, u.BudgetLimits)
	if u.Metadata == nil {
		out["metadata"] = map[string]any{}
	}
	switch {
	case b != nil:
		out["litellm_budget_table"] = budgetView(b, nil)
	case u.MaxBudget != nil || u.BudgetDuration != "":
		out["litellm_budget_table"] = map[string]any{"budget_id": nil, "max_budget": u.MaxBudget, "budget_duration": nilIfBlank(u.BudgetDuration), "budget_reset_at": u.BudgetResetAt}
	}
	return out
}

func (a *App) customerBudget(ctx context.Context, ids core.IdentityStore, u *core.EndUserRecord) *core.BudgetRecord {
	if u.BudgetID == "" {
		return nil
	}
	b, err := ids.GetBudget(ctx, u.BudgetID)
	if err != nil {
		return nil
	}
	return b
}

var customerFields = map[string]bool{
	"user_id": true, "alias": true, "blocked": true, "max_budget": true, "budget_id": true, "budget_duration": true,
	"allowed_model_region": true, "default_model": true, "metadata": true, "budget_limits": true,
}

func (a *App) applyCustomerPatch(ctx context.Context, ids core.IdentityStore, p patch, u *core.EndUserRecord) error {
	for f := range p {
		if !customerFields[f] {
			e := core.ErrBadRequest("不支持的客户字段: " + truncate(f, 64))
			e.Param = f
			return e
		}
	}
	for _, e := range []error{
		pget(p, "alias", &u.Alias), pget(p, "blocked", &u.Blocked), pget(p, "budget_id", &u.BudgetID),
		pget(p, "allowed_model_region", &u.AllowedRegion), pget(p, "default_model", &u.DefaultModel),
		pget(p, "metadata", &u.Metadata), p.optFloat("max_budget", &u.MaxBudget),
		a.budgetWindow(p, &u.BudgetDuration, &u.BudgetResetAt),
	} {
		if e != nil {
			return e
		}
	}
	if len(u.Alias) > 128 || len(u.DefaultModel) > 128 {
		return core.ErrBadRequest("alias / default_model 长度不能超过 128")
	}
	if _, err := parseBudgetLimits(p, &u.BudgetLimits); err != nil {
		return err
	}
	if p.has("default_model") && u.DefaultModel != "" {
		// LiteLLM refuses a default model the proxy does not serve (422).
		if _, ok := a.router.Resolve(u.DefaultModel); !ok {
			e := core.NewError(422, core.CodeInvalidRequest, "default_model 不是网关中已配置的模型 (Default Model not on proxy. Configure via `/model/new` or config.yaml): "+truncate(u.DefaultModel, 128))
			e.Param = "default_model"
			return e
		}
	}
	switch u.AllowedRegion {
	case "", core.RegionCN, core.RegionPrivate:
	default:
		return core.ErrBadRequest("allowed_model_region 仅支持 cn (境内与私有部署) / private (仅私有部署)")
	}
	if u.BudgetID != "" && u.MaxBudget != nil && (p.has("budget_id") || p.has("max_budget")) {
		return core.ErrBadRequest("max_budget 与 budget_id 只能设置其一 (Set either 'max_budget' or 'budget_id', not both)")
	}
	if p.has("budget_id") && u.BudgetID != "" {
		b, err := ids.GetBudget(ctx, u.BudgetID)
		if errors.Is(err, core.ErrStoreNotFound) {
			return core.ErrBadRequest("budget_id 不存在: " + truncate(u.BudgetID, 128))
		}
		if err != nil {
			return err
		}
		// the customer's spend window follows the linked budget's duration
		u.BudgetDuration, u.BudgetResetAt = b.BudgetDuration, nil
		if b.BudgetDuration != "" {
			if next, nerr := auth.NextReset(time.Now(), b.BudgetDuration, a.loc); nerr == nil {
				u.BudgetResetAt = &next
			}
		}
	}
	return nil
}

func (a *App) customerNew(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	ids, err := a.ids()
	if err != nil {
		return err
	}
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	u := &core.EndUserRecord{CreatedAt: time.Now()}
	if err := pget(p, "user_id", &u.ID); err != nil || u.ID == "" {
		return core.ErrBadRequest("缺少参数 user_id")
	}
	if len(u.ID) > 128 { // the `user` field of a request is free-form, so no character restriction
		return core.ErrBadRequest("user_id 长度不能超过 128")
	}
	if err := a.applyCustomerPatch(r.Context(), ids, p, u); err != nil {
		return err
	}
	if err := a.saveWindows(r.Context(), core.ScopeEndUser, u.ID, u.BudgetLimits, true); err != nil {
		return err
	}
	if err := ids.CreateEndUser(r.Context(), u); err != nil {
		return err
	}
	a.auth.InvalidateEndUser(u.ID)
	a.audit(r, id, "customer.new", "customer", u.ID, map[string]any{"max_budget": u.MaxBudget, "budget_id": u.BudgetID, "blocked": u.Blocked})
	writeJSON(w, 200, customerView(u, a.customerBudget(r.Context(), ids, u)))
	return nil
}

func (a *App) customerUpdate(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	ids, err := a.ids()
	if err != nil {
		return err
	}
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	var uid string
	if err := pget(p, "user_id", &uid); err != nil || uid == "" {
		return core.ErrBadRequest("缺少参数 user_id")
	}
	u, err := ids.GetEndUser(r.Context(), uid)
	if err != nil {
		return err
	}
	if err := a.applyCustomerPatch(r.Context(), ids, p, u); err != nil {
		return err
	}
	if p.has("budget_limits") {
		if err := a.saveWindows(r.Context(), core.ScopeEndUser, u.ID, u.BudgetLimits, false); err != nil {
			return err
		}
	}
	if err := ids.UpdateEndUser(r.Context(), u); err != nil {
		return err
	}
	a.auth.InvalidateEndUser(uid)
	a.audit(r, id, "customer.update", "customer", uid, map[string]any{"fields": patchKeys(p)})
	writeJSON(w, 200, customerView(u, a.customerBudget(r.Context(), ids, u)))
	return nil
}

func (a *App) customerInfo(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	ids, err := a.ids()
	if err != nil {
		return err
	}
	uid := r.URL.Query().Get("end_user_id")
	if uid == "" {
		return core.ErrBadRequest("缺少参数 end_user_id")
	}
	u, err := ids.GetEndUser(r.Context(), uid)
	if err != nil {
		return err
	}
	now := time.Now()
	if u.BudgetDuration != "" && u.BudgetResetAt != nil && !now.Before(*u.BudgetResetAt) {
		if next, nerr := auth.NextReset(now, u.BudgetDuration, a.loc); nerr == nil && ids.ResetEndUserBudget(r.Context(), uid, now, next) == nil {
			a.auth.InvalidateEndUser(uid)
			if u, err = ids.GetEndUser(r.Context(), uid); err != nil {
				return err
			}
		}
	}
	cv := customerView(u, a.customerBudget(r.Context(), ids, u))
	if len(u.BudgetLimits) > 0 {
		cv["budget_limits"] = a.windowState(r.Context(), core.ScopeEndUser, u.ID, u.BudgetLimits)
	}
	writeJSON(w, 200, cv)
	return nil
}

func (a *App) customerList(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	ids, err := a.ids()
	if err != nil {
		return err
	}
	q := r.URL.Query()
	paged := q.Has("limit") || q.Has("offset") || q.Has("search")
	pg := core.Page{Limit: 1000}
	if paged || q.Has("page") {
		pg = page(r)
	}
	search := truncate(strings.TrimSpace(q.Get("search")), 128)
	var (
		users []core.EndUserRecord
		total int
	)
	if s, ok := ids.(interface {
		SearchEndUsers(ctx context.Context, search string, p core.Page) ([]core.EndUserRecord, int, error)
	}); ok {
		users, total, err = s.SearchEndUsers(r.Context(), search, pg)
	} else if search != "" {
		return core.ErrBadRequest("当前存储后端不支持按关键字搜索客户")
	} else {
		users, total, err = ids.ListEndUsers(r.Context(), pg)
	}
	if err != nil {
		return err
	}
	out := make([]any, len(users))
	for i := range users {
		out[i] = customerView(&users[i], nil)
	}
	if paged { // the console's paging; without it LiteLLM's bare array
		writeJSON(w, 200, map[string]any{"data": out, "total": total})
		return nil
	}
	writeJSON(w, 200, out)
	return nil
}

func (a *App) customerDelete(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	ids, err := a.ids()
	if err != nil {
		return err
	}
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	var uids []string
	if err := pget(p, "user_ids", &uids); err != nil {
		return err
	}
	if len(uids) == 0 || len(uids) > 1000 {
		return core.ErrBadRequest("user_ids 必须包含 1~1000 个客户")
	}
	deleted := 0
	for _, uid := range uids {
		if derr := ids.DeleteEndUser(r.Context(), uid); derr != nil {
			if errors.Is(derr, core.ErrStoreNotFound) {
				continue
			}
			return derr
		}
		a.auth.InvalidateEndUser(uid)
		a.audit(r, id, "customer.delete", "customer", uid, nil)
		deleted++
	}
	writeJSON(w, 200, map[string]any{"deleted_customers": deleted})
	return nil
}

// customerBlock serves /customer/block and /customer/unblock: {"user_ids": [...]}. Blocking an id that has no
// record yet creates one, so a customer can be shut out before any budget is set up for it.
func (a *App) customerBlock(block bool) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
		ids, err := a.ids()
		if err != nil {
			return err
		}
		p, err := readPatch(w, r)
		if err != nil {
			return err
		}
		var uids []string
		if err := pget(p, "user_ids", &uids); err != nil {
			return err
		}
		if len(uids) == 0 || len(uids) > 1000 {
			return core.ErrBadRequest("user_ids 必须包含 1~1000 个客户")
		}
		out := []any{}
		for _, uid := range uids {
			if uid == "" || len(uid) > 128 {
				return core.ErrBadRequest("user_ids 含有无效的客户 ID")
			}
			u, gerr := ids.GetEndUser(r.Context(), uid)
			switch {
			case gerr == nil:
				u.Blocked = block
				if err := ids.UpdateEndUser(r.Context(), u); err != nil {
					return err
				}
			case errors.Is(gerr, core.ErrStoreNotFound):
				if !block {
					continue
				}
				u = &core.EndUserRecord{ID: uid, Blocked: true, CreatedAt: time.Now()}
				if err := ids.CreateEndUser(r.Context(), u); err != nil {
					return err
				}
			default:
				return gerr
			}
			a.auth.InvalidateEndUser(uid)
			a.audit(r, id, map[bool]string{true: "customer.block", false: "customer.unblock"}[block], "customer", uid, nil)
			out = append(out, customerView(u, nil))
		}
		writeJSON(w, 200, map[string]any{"blocked_users": out})
		return nil
	}
}
