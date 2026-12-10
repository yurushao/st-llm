package server

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"stllm/internal/auth"
	"stllm/internal/core"
)

// Reusable budgets (LiteLLM: /budget/* and /management/v1/budgets). A budget is referenced by budget_id from
// customers, which then take their limit and window from it. Global administrators only.

// budgetView renders a budget. now is used to show when a budget with a duration next resets.
func budgetView(b *core.BudgetRecord, loc *time.Location) map[string]any {
	out := map[string]any{
		"budget_id": b.ID, "max_budget": b.MaxBudget, "soft_budget": b.SoftBudget, "budget_duration": nilIfBlank(b.BudgetDuration),
		"rpm_limit": nil, "tpm_limit": nil, "max_parallel_requests": nil, "model_max_budget": nil, "budget_reset_at": nil,
		"created_at": b.CreatedAt, "updated_at": b.UpdatedAt, "created_by": b.CreatedBy,
	}
	if b.RPM > 0 {
		out["rpm_limit"] = b.RPM
	}
	if b.TPM > 0 {
		out["tpm_limit"] = b.TPM
	}
	if b.MaxParallel > 0 {
		out["max_parallel_requests"] = b.MaxParallel
	}
	if b.ModelMaxBudget != nil {
		out["model_max_budget"] = b.ModelMaxBudget
	}
	if b.BudgetDuration != "" && loc != nil {
		if next, err := auth.NextReset(time.Now(), b.BudgetDuration, loc); err == nil {
			out["budget_reset_at"] = next.UTC().Format(time.RFC3339)
		}
	}
	return out
}

var budgetFields = map[string]bool{
	"budget_id": true, "max_budget": true, "soft_budget": true, "budget_duration": true, "rpm_limit": true,
	"tpm_limit": true, "max_parallel_requests": true, "model_max_budget": true,
}

func (a *App) applyBudgetPatch(p patch, b *core.BudgetRecord) error {
	for f := range p {
		if !budgetFields[f] {
			e := core.ErrBadRequest("不支持的预算字段: " + truncate(f, 64))
			e.Param = f
			return e
		}
	}
	for _, e := range []error{
		p.optFloat("max_budget", &b.MaxBudget), p.optFloat("soft_budget", &b.SoftBudget),
		pget(p, "budget_duration", &b.BudgetDuration), pget(p, "rpm_limit", &b.RPM), pget(p, "tpm_limit", &b.TPM),
		pget(p, "max_parallel_requests", &b.MaxParallel),
	} {
		if e != nil {
			return e
		}
	}
	if err := nonNeg("限流参数", b.RPM, b.TPM, int64(b.MaxParallel)); err != nil {
		return err
	}
	if b.BudgetDuration != "" {
		if _, _, err := auth.ParseSpan(b.BudgetDuration); err != nil {
			return core.ErrBadRequest(err.Error())
		}
	}
	if p.has("model_max_budget") {
		var mm map[string]map[string]any
		if err := pget(p, "model_max_budget", &mm); err != nil {
			return err
		}
		if len(mm) > 500 {
			return core.ErrBadRequest("model_max_budget 条目过多")
		}
		b.ModelMaxBudget = nil
		for model, entry := range mm {
			if b.ModelMaxBudget == nil {
				b.ModelMaxBudget = map[string]any{}
			}
			clean := map[string]any{}
			for k, v := range entry {
				if v != nil {
					clean[k] = v
				}
			}
			b.ModelMaxBudget[model] = clean
		}
	}
	return nil
}

func (a *App) budgetNew(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	ids, err := a.ids()
	if err != nil {
		return err
	}
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	b := &core.BudgetRecord{CreatedBy: actor(id)}
	if err := pget(p, "budget_id", &b.ID); err != nil {
		return err
	}
	if b.ID == "" {
		b.ID = newID("budget-")
	}
	if err := validID("budget_id", b.ID); err != nil {
		return err
	}
	if err := a.applyBudgetPatch(p, b); err != nil {
		return err
	}
	if err := ids.CreateBudget(r.Context(), b); err != nil {
		return err
	}
	a.audit(r, id, "budget.new", "budget", b.ID, map[string]any{"max_budget": b.MaxBudget, "budget_duration": b.BudgetDuration})
	writeJSON(w, 200, budgetView(b, a.loc))
	return nil
}

func (a *App) budgetUpdate(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	ids, err := a.ids()
	if err != nil {
		return err
	}
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	var bid string
	if err := pget(p, "budget_id", &bid); err != nil || bid == "" {
		return core.ErrBadRequest("缺少参数 budget_id")
	}
	b, err := ids.GetBudget(r.Context(), bid)
	if err != nil {
		return err
	}
	if err := a.applyBudgetPatch(p, b); err != nil {
		return err
	}
	if err := ids.UpdateBudget(r.Context(), b); err != nil {
		return err
	}
	a.audit(r, id, "budget.update", "budget", bid, map[string]any{"fields": patchKeys(p)})
	writeJSON(w, 200, budgetView(b, a.loc))
	return nil
}

// budgetInfo serves POST /budget/info {"budgets": [ids]}: a bare array of the budgets that exist.
func (a *App) budgetInfo(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	ids, err := a.ids()
	if err != nil {
		return err
	}
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	var bids []string
	if err := pget(p, "budgets", &bids); err != nil {
		return err
	}
	if len(bids) == 0 || len(bids) > 1000 {
		return core.ErrBadRequest("budgets 必须包含 1~1000 个预算 ID")
	}
	out := []any{}
	for _, bid := range bids {
		// The budget of an organization, tag or access group is addressed as "org:<id>", "tag:<name>",
		// "access_group:<name>" (the budget_id those objects report).
		if kind, pid, ok := strings.Cut(bid, ":"); ok && (kind == core.ScopeOrg || kind == core.ScopeTag || kind == core.ScopeAccessGroup) {
			if bs, berr := a.budgets(); berr == nil {
				if pool, perr := a.rolledPool(r.Context(), bs, kind, pid); perr == nil {
					v := poolBudgetView(pool)
					v["budget_id"], v["spend"] = bid, pool.Spend
					out = append(out, v)
				} else if !errors.Is(perr, core.ErrStoreNotFound) {
					return perr
				}
			}
			continue
		}
		b, gerr := ids.GetBudget(r.Context(), bid)
		if errors.Is(gerr, core.ErrStoreNotFound) {
			continue
		}
		if gerr != nil {
			return gerr
		}
		out = append(out, budgetView(b, a.loc))
	}
	writeJSON(w, 200, out)
	return nil
}

func (a *App) budgetDelete(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	ids, err := a.ids()
	if err != nil {
		return err
	}
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	var bid string
	_ = pget(p, "id", &bid)
	if bid == "" {
		_ = pget(p, "budget_id", &bid)
	}
	if bid == "" {
		return core.ErrBadRequest("缺少参数 id")
	}
	// A budget customers still reference is not deleted: they would silently become unlimited. Unlink or
	// re-link those customers first.
	if guarded, ok := a.store.(interface {
		DeleteBudgetUnreferenced(ctx context.Context, id string) (int, error)
	}); ok {
		refs, derr := guarded.DeleteBudgetUnreferenced(r.Context(), bid)
		if derr != nil {
			return derr
		}
		if refs > 0 {
			e := core.NewError(http.StatusConflict, core.CodeConflict,
				fmt.Sprintf("预算 %s 仍被 %d 个客户 / 密钥 / 团队成员引用, 不能删除; 请先为它们更换或解除预算 (budget is still referenced by %d customers, keys or team members)", bid, refs, refs))
			return e
		}
	} else if err := ids.DeleteBudget(r.Context(), bid); err != nil {
		return err
	}
	a.audit(r, id, "budget.delete", "budget", bid, nil)
	writeJSON(w, 200, map[string]any{"budget_id": bid, "deleted": true})
	return nil
}

func (a *App) budgetList(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	ids, err := a.ids()
	if err != nil {
		return err
	}
	list, err := ids.ListBudgets(r.Context())
	if err != nil {
		return err
	}
	q := r.URL.Query()
	search := strings.ToLower(strings.TrimSpace(q.Get("search")))
	out := make([]any, 0, len(list))
	for i := range list {
		if search == "" || strings.Contains(strings.ToLower(list[i].ID), search) {
			out = append(out, budgetView(&list[i], a.loc))
		}
	}
	if q.Has("limit") || q.Has("offset") || q.Has("search") { // console paging; without it LiteLLM's bare array
		total := len(out)
		pg := page(r)
		lo := min(max(pg.Offset, 0), total)
		hi := total
		if pg.Limit > 0 {
			hi = min(lo+pg.Limit, total)
		}
		writeJSON(w, 200, map[string]any{"data": out[lo:hi], "total": total})
		return nil
	}
	writeJSON(w, 200, out)
	return nil
}

// budgetListV1 serves GET /management/v1/budgets: q (substring of budget_id), sort (a field, "-" prefix for
// descending), filter[budget_duration][in]=a,b, filter[max_budget][is_null]=true|false, page, page_size.
// Unknown sort fields, filters and parameters are refused with 400.
func (a *App) budgetListV1(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	ids, err := a.ids()
	if err != nil {
		return err
	}
	q := r.URL.Query()
	var (
		search, sortBy string
		durations      map[string]bool
		isNull         *bool
		pg, size       = 1, 50
	)
	for name, vals := range q {
		v := vals[len(vals)-1]
		switch name {
		case "q":
			search = v
		case "sort":
			sortBy = v
		case "page", "page_size":
			n, cerr := strconv.Atoi(v)
			if cerr != nil || n < 1 || n > 1_000_000 {
				return core.ErrBadRequest(name + " 必须是正整数")
			}
			if name == "page" {
				pg = n
			} else {
				size = min(n, 500)
			}
		case "filter[budget_duration][in]":
			durations = map[string]bool{}
			for _, d := range strings.Split(v, ",") {
				durations[strings.TrimSpace(d)] = true
			}
		case "filter[max_budget][is_null]":
			b, perr := strconv.ParseBool(strings.ToLower(v))
			if perr != nil {
				return core.ErrBadRequest("filter[max_budget][is_null] 必须是 true 或 false")
			}
			isNull = &b
		default:
			e := core.ErrBadRequest("不支持的查询参数: " + truncate(name, 64))
			e.Param = name
			return e
		}
	}
	desc := strings.HasPrefix(sortBy, "-")
	field := strings.TrimPrefix(sortBy, "-")
	if field == "" {
		field = "created_at"
	}
	num := func(f *float64) float64 {
		if f == nil {
			return math.Inf(1) // "no limit" sorts as the largest value
		}
		return *f
	}
	var less func(x, y *core.BudgetRecord) bool
	switch field {
	case "budget_id":
		less = func(x, y *core.BudgetRecord) bool { return x.ID < y.ID }
	case "max_budget":
		less = func(x, y *core.BudgetRecord) bool { return num(x.MaxBudget) < num(y.MaxBudget) }
	case "soft_budget":
		less = func(x, y *core.BudgetRecord) bool { return num(x.SoftBudget) < num(y.SoftBudget) }
	case "tpm_limit":
		less = func(x, y *core.BudgetRecord) bool { return x.TPM < y.TPM }
	case "rpm_limit":
		less = func(x, y *core.BudgetRecord) bool { return x.RPM < y.RPM }
	case "budget_duration":
		less = func(x, y *core.BudgetRecord) bool { return x.BudgetDuration < y.BudgetDuration }
	case "created_at":
		less = func(x, y *core.BudgetRecord) bool { return x.CreatedAt.Before(y.CreatedAt) }
	case "updated_at":
		less = func(x, y *core.BudgetRecord) bool { return x.UpdatedAt.Before(y.UpdatedAt) }
	default:
		return core.ErrBadRequest("不支持的排序字段: " + truncate(field, 64))
	}
	all, err := ids.ListBudgets(r.Context())
	if err != nil {
		return err
	}
	rows := all[:0:0]
	for i := range all {
		b := &all[i]
		if (search != "" && !strings.Contains(b.ID, search)) || (durations != nil && !durations[b.BudgetDuration]) ||
			(isNull != nil && (b.MaxBudget == nil) != *isNull) {
			continue
		}
		rows = append(rows, *b)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if desc {
			return less(&rows[j], &rows[i])
		}
		return less(&rows[i], &rows[j])
	})
	total := len(rows)
	pages := max((total+size-1)/size, 1)
	start := min((pg-1)*size, total)
	end := min(start+size, total)
	data := make([]any, 0, end-start)
	for i := start; i < end; i++ {
		data = append(data, budgetView(&rows[i], a.loc))
	}
	link := func(n int) string {
		lq := url.Values{}
		for k, v := range q {
			lq[k] = v
		}
		lq.Set("page", strconv.Itoa(n))
		lq.Set("page_size", strconv.Itoa(size))
		return r.URL.Path + "?" + lq.Encode()
	}
	links := map[string]any{"first": link(1), "last": link(pages), "prev": nil, "next": nil}
	if pg > 1 {
		links["prev"] = link(pg - 1)
	}
	if pg < pages {
		links["next"] = link(pg + 1)
	}
	writeJSON(w, 200, map[string]any{
		"data": data, "links": links,
		"meta": map[string]any{"page": pg, "page_size": size, "total_count": total, "total_pages": pages},
	})
	return nil
}
