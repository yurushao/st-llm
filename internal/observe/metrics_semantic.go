package observe

import (
	"sync"

	"github.com/prometheus/client_golang/prometheus"
)

// semanticCounters holds the lazily registered semantic-cache counter of each Metrics instance (the series
// exists only on gateways that use the semantic cache).
var semanticCounters sync.Map // *Metrics -> *prometheus.CounterVec

// SemanticCacheEvent counts one semantic-cache lookup: result is "hit", "miss" or "error" (the embedding call
// failed or timed out; the request went on as a plain miss).
func (m *Metrics) SemanticCacheEvent(result string) {
	if m == nil {
		return
	}
	c, ok := semanticCounters.Load(m)
	if !ok {
		vec := prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "stllm_semantic_cache_lookups_total", Help: "Semantic response cache lookups by result (hit, miss, error).",
		}, []string{"result"})
		if actual, loaded := semanticCounters.LoadOrStore(m, vec); loaded {
			c = actual
		} else {
			m.reg.MustRegister(vec)
			c = vec
		}
	}
	c.(*prometheus.CounterVec).WithLabelValues(oneOf(result, labelOther, "hit", "miss", "error")).Inc()
}
