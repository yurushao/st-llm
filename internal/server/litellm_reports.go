package server

import (
	"net/http"

	"stllm/internal/auth"
	"stllm/internal/core"
)

// LiteLLM spend-reporting routes, served from the same aggregation as /spend/summary.
// Amounts are in the gateway's accounting currency (CNY unless usd_to_cny is 1).

func (a *App) registerLiteLLMReports(rd func(string, adminHandler)) {
	rd("GET /spend/keys", a.spendKeys)
	rd("GET /spend/users", a.spendUsers)
	rd("GET /global/spend", a.globalSpend)
	rd("GET /global/spend/keys", a.globalSpendBy("key", func(r core.SummaryRow) map[string]any {
		return map[string]any{"api_key": r.Group, "total_spend": r.Cost}
	}))
	rd("GET /global/spend/teams", a.globalSpendBy("team", func(r core.SummaryRow) map[string]any {
		return map[string]any{"team_id": r.Group, "total_spend": r.Cost}
	}))
	rd("GET /global/spend/models", a.globalSpendBy("model", func(r core.SummaryRow) map[string]any {
		return map[string]any{"model": r.Group, "total_spend": r.Cost}
	}))
	rd("GET /global/spend/provider", a.globalSpendBy("provider", func(r core.SummaryRow) map[string]any {
		return map[string]any{"provider": r.Group, "spend": r.Cost}
	}))
	rd("GET /global/spend/logs", a.globalSpendBy("day", func(r core.SummaryRow) map[string]any {
		return map[string]any{"date": r.Group, "spend": r.Cost}
	}))
	rd("GET /global/activity", a.globalActivity)
}

func (a *App) summary(r *http.Request, groupBy string) ([]core.SummaryRow, error) {
	f, err := a.logFilter(r)
	if err != nil {
		return nil, err
	}
	return a.store.Summary(r.Context(), f, groupBy)
}

// rowExtras adds the native counters next to the LiteLLM fields of an aggregated row.
func rowExtras(m map[string]any, r core.SummaryRow) map[string]any {
	m["requests"], m["failures"], m["total_tokens"] = r.Requests, r.Failures, r.TotalTokens
	m["prompt_tokens"], m["completion_tokens"] = r.PromptTokens, r.CompletionTokens
	return m
}

func (a *App) globalSpendBy(groupBy string, view func(core.SummaryRow) map[string]any) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
		rows, err := a.summary(r, groupBy)
		if err != nil {
			return err
		}
		out := make([]any, len(rows))
		for i, row := range rows {
			out[i] = rowExtras(view(row), row)
		}
		writeJSON(w, 200, out)
		return nil
	}
}

// globalSpend: {"spend": total, "max_budget": 0} (the gateway has no global budget).
func (a *App) globalSpend(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	rows, err := a.summary(r, "")
	if err != nil {
		return err
	}
	var total float64
	for _, row := range rows {
		total += row.Cost
	}
	writeJSON(w, 200, map[string]any{"spend": total, "max_budget": 0})
	return nil
}

// globalActivity: daily request and token counts.
func (a *App) globalActivity(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	rows, err := a.summary(r, "day")
	if err != nil {
		return err
	}
	daily := make([]any, len(rows))
	var reqs, toks int64
	for i, row := range rows {
		daily[i] = map[string]any{"date": row.Group, "api_requests": row.Requests, "total_tokens": row.TotalTokens}
		reqs, toks = reqs+row.Requests, toks+row.TotalTokens
	}
	writeJSON(w, 200, map[string]any{"daily_data": daily, "sum_api_requests": reqs, "sum_total_tokens": toks})
	return nil
}

// spendKeys / spendUsers: the entities with their recorded spend (first page of up to 1000), never a secret.
func (a *App) spendKeys(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	keys, _, err := a.store.ListKeys(r.Context(), core.KeyFilter{Page: core.Page{Limit: 1000}})
	if err != nil {
		return err
	}
	writeJSON(w, 200, keyViews(keys))
	return nil
}

func (a *App) spendUsers(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	users, _, err := a.store.ListUsers(r.Context(), core.Page{Limit: 1000})
	if err != nil {
		return err
	}
	out := make([]any, len(users))
	for i := range users {
		out[i] = userView(&users[i])
	}
	writeJSON(w, 200, out)
	return nil
}
