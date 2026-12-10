package observe

import "github.com/prometheus/client_golang/prometheus"

func (m *Metrics) initAutoRoute() {
	m.autoRoute = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "stllm_auto_router_decisions_total",
		Help: "Auto-router decisions by router, by how the target was chosen (rule, semantic, complexity, default, sticky) and by result (ok, or the failure that made the router use its default model).",
	}, []string{"router", "via", "result"})
	m.autoRouters = newLabelLimiter(200)
	m.reg.MustRegister(m.autoRoute)
}

// AutoRoute counts one auto-router decision. failure is "" for a clean decision, otherwise the class of the
// routing failure (a closed set; anything else is reported as "other").
func (m *Metrics) AutoRoute(router, via, failure string) {
	if m == nil {
		return
	}
	result := "ok"
	if failure != "" {
		result = oneOf(failure, labelOther, "timeout", "embedding_error", "bad_vectors", "classifier_error",
			"circuit_open", "rate_limited", "blocked", "no_default", "target_unavailable")
	}
	m.autoRoute.WithLabelValues(m.autoRouters.get(router, labelUnknown),
		oneOf(via, labelOther, "rule", "semantic", "complexity", "default", "sticky"), result).Inc()
}
