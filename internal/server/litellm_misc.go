package server

import (
	"net/http"

	"stllm/internal/auth"
	"stllm/internal/core"
	"stllm/internal/observe"
)

// Small LiteLLM management routes with plain semantics.

// callbacksList serves GET /callbacks/list: the logging callbacks that are active. The spend log (the
// database writer) is always on; configured callbacks follow by type (file, webhook, langfuse, s3, aliyun_sls,
// datadog, elasticsearch, opensearch, langfuse_otel, ...) and "otel" when the otel: section is enabled. Only the type names are returned, never endpoints or credentials.
func (a *App) callbacksList(w http.ResponseWriter, _ *http.Request, _ *auth.Identity) error {
	both := []string{"spend_log"}
	for _, c := range a.cfg.Load().Logging.Callbacks {
		if c.Type != "" {
			both = append(both, c.Type)
		}
	}
	if a.otelSink != nil { // the `otel:` section (OTLP traces / metrics / logs)
		both = append(both, "otel")
	}
	writeJSON(w, 200, map[string]any{"success": []string{}, "failure": []string{}, "success_and_failure": both})
	return nil
}

// costEstimate serves POST /cost/estimate: what a request of the given size costs on a configured model, at
// the gateway's own prices (CNY; USD prices converted at general.usd_to_cny), and per day / month for a
// given request volume. There is no margin in stllm, so margin_cost_per_request is always 0.
func (a *App) costEstimate(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	var (
		model           string
		in, out         int64
		perDay, perMon  *int64
		currencyDefault = "CNY"
	)
	for _, e := range []error{pget(p, "model", &model), pget(p, "input_tokens", &in), pget(p, "output_tokens", &out),
		pget(p, "num_requests_per_day", &perDay), pget(p, "num_requests_per_month", &perMon)} {
		if e != nil {
			return e
		}
	}
	if model == "" {
		return paramErr("model", "缺少参数 model")
	}
	if in < 0 || out < 0 || in > 1e12 || out > 1e12 {
		return core.ErrBadRequest("input_tokens / output_tokens 无效")
	}
	group, ok := a.router.Resolve(model)
	if !ok {
		e := core.NewError(http.StatusNotFound, core.CodeModelNotFound, "模型不存在或未配置 (Model not found): "+truncate(model, 128))
		e.Param = "model"
		return e
	}
	deps := a.router.GroupDeployments(group)
	if len(deps) == 0 {
		return core.ErrNotFound("模型没有可用部署: " + group)
	}
	d := deps[0]
	usd := a.cfg.Load().General.USDToCNY
	total := observe.Cost(d.Pricing, core.Usage{PromptTokens: in, CompletionTokens: out}, usd)
	// The output share is what the completion tokens add; a per-request fee is reported with the input
	// side, so the parts always add up to the total.
	outCost := total - observe.Cost(d.Pricing, core.Usage{PromptTokens: in}, usd)
	inCost := total - outCost
	resp := map[string]any{
		"model": model, "model_group": group, "provider": d.Provider, "input_tokens": in, "output_tokens": out,
		"cost_per_request": total, "input_cost_per_request": inCost, "output_cost_per_request": outCost,
		"margin_cost_per_request": 0.0, "daily_cost": nil, "monthly_cost": nil, "currency": currencyDefault,
		"num_requests_per_day": perDay, "num_requests_per_month": perMon,
	}
	if perDay != nil && *perDay >= 0 {
		resp["daily_cost"] = total * float64(*perDay)
	}
	if perMon != nil && *perMon >= 0 {
		resp["monthly_cost"] = total * float64(*perMon)
	}
	writeJSON(w, 200, resp)
	return nil
}
