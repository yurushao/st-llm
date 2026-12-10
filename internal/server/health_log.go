package server

import (
	"net/http"
	"time"

	"stllm/internal/convert"
	"stllm/internal/core"
	"stllm/internal/observe"
	"stllm/internal/provider"
)

// HealthCheckAccount is the service account health probes are logged under: it is the spend-log key (api_key),
// the key alias and a request tag of every probe row. The name is LiteLLM's, so reports and exports built for
// it recognise the rows. It is not a virtual key: nothing can authenticate with it, it belongs to no team, user
// or customer, and no budget is charged — the rows exist so the provider-side cost of probing is visible and
// can be told apart from (and filtered out of) what customers are billed for.
const HealthCheckAccount = "litellm-internal-health-check"

// EndpointHealthCheck is the SpendLog.Endpoint of a probe row.
const EndpointHealthCheck = "health_check"

// logHealthProbe writes one probe to the spend log (router.health_check_spend_logs, default on). Probes whose
// request never left the gateway (rs == nil and no upstream error) are not logged.
func (a *App) logHealthProbe(d *core.Deployment, endpoint string, start time.Time, rs *provider.Response, err error) {
	cfg := a.cfg.Load()
	if cfg.Router.HealthCheckSpendLogs != nil && !*cfg.Router.HealthCheckSpendLogs {
		return
	}
	end := time.Now()
	l := core.SpendLog{
		RequestID: newID("req-hc-"), StartTime: start, EndTime: end, Day: start.In(a.loc).Format("2006-01-02"),
		KeyHash: HealthCheckAccount, KeyAlias: HealthCheckAccount, Endpoint: EndpointHealthCheck,
		ModelGroup: d.ModelName, DeploymentID: d.ID, Provider: d.Provider, UpstreamModel: d.UpstreamModel,
		Status: "success", HTTPStatus: http.StatusOK, LatencyMs: end.Sub(start).Milliseconds(), Attempts: 1,
		Tags: []string{HealthCheckAccount},
	}
	if err != nil {
		e := core.AsError(err)
		l.Status, l.HTTPStatus, l.ErrorCode, l.ErrorMessage = "failure", e.Status, e.Code, truncate(e.Message, 500)
	} else if rs != nil {
		var u core.Usage
		var ok bool
		if endpoint == core.EndpointMessages {
			u, ok = convert.UsageFromAnthropic(rs.Body)
		} else {
			u, ok = convert.UsageFromOpenAI(rs.Body)
		}
		if ok {
			l.PromptTokens, l.CompletionTokens, l.CacheReadTokens, l.TotalTokens = u.PromptTokens, u.CompletionTokens, u.CacheReadTokens, u.Total()
			l.Cost = observe.Cost(d.Pricing, u, cfg.General.USDToCNY)
		}
	}
	a.recorder.Record(&l)
}
