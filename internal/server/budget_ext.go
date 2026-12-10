package server

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"sort"
	"time"

	"stllm/internal/auth"
	"stllm/internal/core"
)

// Budget extensions shared by keys, teams, users, team members and customers: several concurrent budget
// windows (budget_limits), the alert-only soft budget, and reusable budgets linked by budget_id.

const (
	maxBudgetWindows = 8
	maxAliases       = 64
)

// budgets returns the budget store, or an error (fail closed) when the store does not provide one.
func (a *App) budgets() (core.BudgetStore, error) {
	if s, ok := a.store.(core.BudgetStore); ok {
		return s, nil
	}
	return nil, core.NewError(501, core.CodeInternal, "当前存储后端不支持多窗口预算与共享预算")
}

// parseBudgetLimits reads budget_limits ([{budget_duration, max_budget}], null or [] to clear) from a patch.
// changed reports whether the field was present. Counters sent back by a client (spend, reset_at) are ignored.
func parseBudgetLimits(p patch, dst *[]core.BudgetWindow) (changed bool, err error) {
	if !p.has("budget_limits") {
		return false, nil
	}
	if p.isNull("budget_limits") {
		*dst = nil
		return true, nil
	}
	var in []struct {
		Duration  string   `json:"budget_duration"`
		MaxBudget *float64 `json:"max_budget"`
	}
	if err := json.Unmarshal(p["budget_limits"], &in); err != nil {
		return false, paramErr("budget_limits", "budget_limits 必须是 [{\"budget_duration\": \"1d\", \"max_budget\": 10}, ...]")
	}
	if len(in) > maxBudgetWindows {
		return false, paramErr("budget_limits", "budget_limits 最多 8 个窗口")
	}
	out := make([]core.BudgetWindow, 0, len(in))
	seen := map[string]bool{}
	for _, w := range in {
		if _, _, perr := auth.ParseSpan(w.Duration); perr != nil {
			return false, paramErr("budget_limits", "budget_limits: "+perr.Error())
		}
		if w.MaxBudget == nil || *w.MaxBudget < 0 || math.IsNaN(*w.MaxBudget) || math.IsInf(*w.MaxBudget, 0) {
			return false, paramErr("budget_limits", "budget_limits: 每个窗口都需要非负的 max_budget")
		}
		if seen[w.Duration] {
			return false, paramErr("budget_limits", "budget_limits: budget_duration 不能重复: "+w.Duration)
		}
		seen[w.Duration] = true
		out = append(out, core.BudgetWindow{Duration: w.Duration, MaxBudget: *w.MaxBudget})
	}
	if len(out) == 0 {
		out = nil
	}
	*dst = out
	return true, nil
}

func paramErr(param, msg string) *core.Error {
	e := core.ErrBadRequest(msg)
	e.Param = param
	return e
}

// softBudget reads soft_budget (null clears it).
func softBudget(p patch, dst **float64) error {
	if err := p.optFloat("soft_budget", dst); err != nil {
		return err
	}
	if *dst != nil && **dst < 0 {
		return paramErr("soft_budget", "soft_budget 不能为负数")
	}
	return nil
}

// saveWindows writes the window counters of a scope to match its configuration. It runs BEFORE the entity
// row is written: a configured window must never lack its counter row. fresh is for entities being created.
func (a *App) saveWindows(ctx context.Context, kind, scopeID string, ws []core.BudgetWindow, fresh bool) error {
	if fresh && len(ws) == 0 {
		return nil
	}
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	now := time.Now()
	rows := make([]core.BudgetWindow, len(ws))
	for i, w := range ws {
		rows[i] = core.BudgetWindow{Duration: w.Duration, MaxBudget: w.MaxBudget}
		if next, nerr := auth.NextReset(now, w.Duration, a.loc); nerr == nil {
			rows[i].ResetAt = &next
		}
	}
	return bs.SetBudgetWindows(ctx, kind, scopeID, rows, fresh)
}

// windowState returns the live state of a scope's windows in configuration order, rolling any window whose
// reset time has passed (the data plane resets lazily on the next request; an idle entity would otherwise
// keep reporting last window's spend).
func (a *App) windowState(ctx context.Context, kind, scopeID string, cfg []core.BudgetWindow) []any {
	out := []any{}
	if len(cfg) == 0 {
		return out
	}
	bs, err := a.budgets()
	if err != nil {
		return out
	}
	rows, err := bs.ListBudgetWindows(ctx, kind, scopeID)
	if err != nil {
		a.log.Warn("读取预算窗口失败", "kind", kind, "err", err)
	}
	now := time.Now()
	rolled := false
	for _, w := range rows {
		if w.ResetAt != nil && !now.Before(*w.ResetAt) {
			if next, nerr := auth.NextReset(now, w.Duration, a.loc); nerr == nil {
				if bs.ResetBudgetWindow(ctx, kind, scopeID, w.Duration, now, next) == nil {
					rolled = true
				}
			}
		}
	}
	if rolled {
		rows, _ = bs.ListBudgetWindows(ctx, kind, scopeID)
	}
	for _, c := range cfg {
		v := map[string]any{"budget_duration": c.Duration, "max_budget": c.MaxBudget, "spend": 0.0, "reset_at": nil}
		for _, w := range rows {
			if w.Duration == c.Duration {
				v["spend"], v["reset_at"] = w.Spend, w.ResetAt
				break
			}
		}
		out = append(out, v)
	}
	return out
}

// windowConfigView renders budget_limits without counters (list responses, create/update echoes).
func windowConfigView(m map[string]any, ws []core.BudgetWindow) {
	if len(ws) == 0 {
		m["budget_limits"] = nil
		return
	}
	out := make([]any, len(ws))
	for i, w := range ws {
		out[i] = map[string]any{"budget_duration": w.Duration, "max_budget": w.MaxBudget}
	}
	m["budget_limits"] = out
}

// linkBudget validates a budget_id and returns the budget ("" clears the link: nil, nil).
func (a *App) linkBudget(ctx context.Context, budgetID string) (*core.BudgetRecord, error) {
	if budgetID == "" {
		return nil, nil
	}
	ids, err := a.ids()
	if err != nil {
		return nil, err
	}
	b, err := ids.GetBudget(ctx, budgetID)
	if errors.Is(err, core.ErrStoreNotFound) {
		return nil, paramErr("budget_id", "budget_id 不存在: "+truncate(budgetID, 128))
	}
	return b, err
}

// applyKeyExt applies the key fields beyond the classic ones: soft_budget, budget_id, budget_limits,
// aliases and budget_fallbacks. It reports whether budget_limits was part of the patch.
func (a *App) applyKeyExt(ctx context.Context, p patch, k *core.KeyRecord) (limitsChanged bool, err error) {
	if err := softBudget(p, &k.SoftBudget); err != nil {
		return false, err
	}
	if limitsChanged, err = parseBudgetLimits(p, &k.BudgetLimits); err != nil {
		return false, err
	}
	if p.has("budget_id") {
		var bid string
		if !p.isNull("budget_id") {
			if err := pget(p, "budget_id", &bid); err != nil {
				return false, err
			}
		}
		b, err := a.linkBudget(ctx, bid)
		if err != nil {
			return false, err
		}
		k.BudgetID = bid
		// The key's spend window follows the linked budget's duration unless the key sets its own.
		if b != nil && b.BudgetDuration != "" && k.BudgetDuration == "" {
			if next, nerr := auth.NextReset(time.Now(), b.BudgetDuration, a.loc); nerr == nil {
				k.BudgetResetAt = &next
			}
		}
	}
	if p.has("aliases") {
		al, err := parseAliases(p, "aliases")
		if err != nil {
			return false, err
		}
		k.Aliases = al
	}
	if p.has("budget_fallbacks") {
		var fb map[string][]string
		if !p.isNull("budget_fallbacks") {
			if err := json.Unmarshal(p["budget_fallbacks"], &fb); err != nil {
				return false, paramErr("budget_fallbacks", "budget_fallbacks 必须是 {\"模型\": [\"回退模型\", ...]}")
			}
		}
		if len(fb) > maxAliases {
			return false, paramErr("budget_fallbacks", "budget_fallbacks 条目过多")
		}
		for m, list := range fb {
			if m == "" || len(m) > 128 || len(list) == 0 || len(list) > 8 {
				return false, paramErr("budget_fallbacks", "budget_fallbacks: 每个模型需要 1~8 个回退模型")
			}
			for _, t := range list {
				if t == "" || len(t) > 128 {
					return false, paramErr("budget_fallbacks", "budget_fallbacks: 回退模型名无效")
				}
			}
		}
		if len(fb) == 0 {
			fb = nil
		}
		k.BudgetFallbacks = fb
	}
	return limitsChanged, nil
}

// parseAliases reads a {client-facing name: model group} object (null or {} clears it). An alias only
// renames: access is checked on the target, so it can never widen what the caller may reach.
func parseAliases(p patch, field string) (map[string]string, error) {
	if p.isNull(field) {
		return nil, nil
	}
	var al map[string]string
	if err := json.Unmarshal(p[field], &al); err != nil {
		return nil, paramErr(field, field+" 必须是 {\"别名\": \"模型名\"} 形式的对象")
	}
	if len(al) > maxAliases {
		return nil, paramErr(field, field+" 最多 64 个别名")
	}
	for name, target := range al {
		if name == "" || len(name) > 128 || target == "" || len(target) > 128 {
			return nil, paramErr(field, field+": 别名与目标模型名不能为空, 长度不超过 128")
		}
		if name == "*" || name == "all" || name == "all-team-models" || name == "all-proxy-models" {
			return nil, paramErr(field, field+": 别名不能是通配符")
		}
	}
	if len(al) == 0 {
		return nil, nil
	}
	return al, nil
}

// keyInfoView is keyView plus the live state an operator reads on /key/info: window counters, the linked
// budget and whether the soft budget has been crossed.
func (a *App) keyInfoView(ctx context.Context, k *core.KeyRecord) map[string]any {
	m := keyView(k)
	if len(k.BudgetLimits) > 0 {
		m["budget_limits"] = a.windowState(ctx, core.ScopeKey, k.Hash, k.BudgetLimits)
	}
	soft := k.SoftBudget
	m["litellm_budget_table"] = nil
	if k.BudgetID != "" {
		if ids, err := a.ids(); err == nil {
			if b, berr := ids.GetBudget(ctx, k.BudgetID); berr == nil {
				m["litellm_budget_table"] = budgetView(b, nil)
				if soft == nil {
					soft = b.SoftBudget
				}
			}
		}
	}
	m["soft_budget_exceeded"] = soft != nil && k.Spend >= *soft
	a.keyHierarchyView(ctx, k, m)
	return m
}

// sortedAliasNames lists alias names in a stable order.
func sortedAliasNames(al map[string]string) []string {
	out := make([]string, 0, len(al))
	for n := range al {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
