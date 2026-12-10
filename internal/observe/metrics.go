package observe

import (
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"stllm/internal/core"
)

const (
	labelUnknown = "unknown"
	labelOther   = "other"
	labelNone    = "none"
	maxLabelLen  = 96
)

// Latency buckets for LLM calls: 50ms … 300s.
var latencyBuckets = []float64{0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 20, 30, 60, 120, 180, 300}

// Time-to-first-token buckets: 50ms … 60s.
var ttftBuckets = []float64{0.05, 0.1, 0.2, 0.35, 0.5, 0.75, 1, 1.5, 2, 3, 5, 10, 20, 30, 60}

// labelLimiter caps the number of distinct values a label may take. Values beyond the cap collapse into
// "other", so a misbehaving caller can never blow up the series count.
type labelLimiter struct {
	max  int64
	n    atomic.Int64
	seen sync.Map
}

func newLabelLimiter(max int) *labelLimiter { return &labelLimiter{max: int64(max)} }

func (l *labelLimiter) get(v, empty string) string {
	if v == "" {
		return empty
	}
	if len(v) > maxLabelLen {
		v = v[:maxLabelLen]
	}
	if _, ok := l.seen.Load(v); ok {
		return v
	}
	if l.n.Load() >= l.max {
		return labelOther
	}
	if _, loaded := l.seen.LoadOrStore(v, struct{}{}); !loaded {
		l.n.Add(1)
	}
	return v
}

// Metrics owns a private Prometheus registry with the gateway series plus Go/process collectors.
// All methods are safe for concurrent use and safe to call on a nil receiver.
type Metrics struct {
	reg *prometheus.Registry

	requests      *prometheus.CounterVec
	tokens        *prometheus.CounterVec
	spend         *prometheus.CounterVec
	latency       *prometheus.HistogramVec
	ttft          *prometheus.HistogramVec
	cacheHitReqs  *prometheus.CounterVec
	inFlight      prometheus.Gauge
	rateLimited   *prometheus.CounterVec
	guardrail     *prometheus.CounterVec
	cacheLookups  *prometheus.CounterVec
	upstream      *prometheus.CounterVec
	upstreamLat   *prometheus.HistogramVec
	deployHealthy *prometheus.GaugeVec
	recorder      *prometheus.CounterVec
	alerts        *prometheus.CounterVec

	models, providers, teams, guardrails, deployments, channels *labelLimiter
}

// NewMetrics builds the registry and registers every series.
func NewMetrics() *Metrics {
	m := &Metrics{
		reg: prometheus.NewRegistry(),
		requests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "stllm_requests_total", Help: "Finished gateway requests.",
		}, []string{"endpoint", "model", "provider", "status"}),
		tokens: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "stllm_tokens_total",
			Help: "Tokens processed. type=prompt counts all input tokens including cached ones; cache_read is the cached subset.",
		}, []string{"model", "provider", "type"}),
		spend: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "stllm_spend_cny_total", Help: "Accumulated spend in CNY.",
		}, []string{"model", "provider", "team"}),
		latency: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name: "stllm_request_duration_seconds", Help: "End-to-end request latency.", Buckets: latencyBuckets,
		}, []string{"model", "provider"}),
		ttft: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name: "stllm_ttft_seconds", Help: "Time to first token of streaming requests.", Buckets: ttftBuckets,
		}, []string{"model", "provider"}),
		cacheHitReqs: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "stllm_cache_hit_requests_total", Help: "Finished requests served from the response cache.",
		}, []string{"model"}),
		inFlight: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "stllm_in_flight_requests", Help: "Requests currently being processed.",
		}),
		rateLimited: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "stllm_rate_limited_total", Help: "Requests rejected by a rate limit, by scope.",
		}, []string{"scope"}),
		guardrail: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "stllm_guardrail_events_total", Help: "Guardrail hits by guardrail and action.",
		}, []string{"guardrail", "action"}),
		cacheLookups: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "stllm_cache_lookups_total", Help: "Response cache lookups by result.",
		}, []string{"result"}),
		upstream: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "stllm_upstream_attempts_total", Help: "Upstream call attempts (including retries and fallbacks).",
		}, []string{"provider", "model", "result"}),
		upstreamLat: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name: "stllm_upstream_attempt_duration_seconds", Help: "Duration of single upstream attempts.", Buckets: latencyBuckets,
		}, []string{"provider", "model"}),
		deployHealthy: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "stllm_deployment_healthy", Help: "1 when the deployment is healthy, 0 when cooling down or failing health checks.",
		}, []string{"deployment", "model", "provider"}),
		recorder: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "stllm_recorder_records_total", Help: "Spend records by outcome (written, spooled, dropped, replayed ...).",
		}, []string{"kind"}),
		alerts: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "stllm_alerts_total", Help: "Alert deliveries by channel and result.",
		}, []string{"channel", "result"}),

		models:      newLabelLimiter(1000),
		providers:   newLabelLimiter(200),
		teams:       newLabelLimiter(2000),
		guardrails:  newLabelLimiter(200),
		deployments: newLabelLimiter(5000),
		channels:    newLabelLimiter(50),
	}
	m.reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		m.requests, m.tokens, m.spend, m.latency, m.ttft, m.cacheHitReqs, m.inFlight, m.rateLimited, m.guardrail,
		m.cacheLookups, m.upstream, m.upstreamLat, m.deployHealthy, m.recorder, m.alerts,
	)
	return m
}

// Registry exposes the underlying registry (for tests and extra collectors).
func (m *Metrics) Registry() *prometheus.Registry { return m.reg }

// Handler serves the registry in the Prometheus text exposition format.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{})
}

var knownEndpoints = map[string]struct{}{
	core.EndpointChat: {}, core.EndpointCompletions: {}, core.EndpointEmbeddings: {}, core.EndpointImages: {},
	core.EndpointRerank: {}, core.EndpointSpeech: {}, core.EndpointTranscription: {}, core.EndpointMessages: {},
}

func oneOf(v, fallback string, allowed ...string) string {
	for _, a := range allowed {
		if v == a {
			return v
		}
	}
	return fallback
}

// requestLabels derives the bounded model/provider labels of a log. A request that never resolved to a
// deployment (model not found, auth failure ...) may carry the raw client-supplied model string in ModelGroup,
// so it is reported as "unknown" instead.
func (m *Metrics) requestLabels(l *core.SpendLog) (model, provider string) {
	if l.Provider == "" && l.DeploymentID == "" && !l.CacheHit {
		return labelUnknown, labelUnknown
	}
	return m.models.get(l.ModelGroup, labelUnknown), m.providers.get(l.Provider, labelUnknown)
}

// ObserveRequest records one finished request.
func (m *Metrics) ObserveRequest(l *core.SpendLog) {
	if m == nil || l == nil {
		return
	}
	model, provider := m.requestLabels(l)
	endpoint := l.Endpoint
	if _, ok := knownEndpoints[endpoint]; !ok {
		endpoint = labelOther
	}
	status := oneOf(l.Status, labelOther, "success", "failure", "blocked")
	m.requests.WithLabelValues(endpoint, model, provider, status).Inc()

	if l.PromptTokens > 0 {
		m.tokens.WithLabelValues(model, provider, "prompt").Add(float64(l.PromptTokens))
	}
	if l.CompletionTokens > 0 {
		m.tokens.WithLabelValues(model, provider, "completion").Add(float64(l.CompletionTokens))
	}
	if l.CacheReadTokens > 0 {
		m.tokens.WithLabelValues(model, provider, "cache_read").Add(float64(l.CacheReadTokens))
	}
	if l.Cost > 0 {
		m.spend.WithLabelValues(model, provider, m.teams.get(l.TeamID, labelNone)).Add(l.Cost)
	}
	if l.LatencyMs >= 0 {
		m.latency.WithLabelValues(model, provider).Observe(float64(l.LatencyMs) / 1000)
	}
	if l.Stream && l.TTFTMs > 0 {
		m.ttft.WithLabelValues(model, provider).Observe(float64(l.TTFTMs) / 1000)
	}
	if l.CacheHit {
		m.cacheHitReqs.WithLabelValues(model).Inc()
	}
}

// InFlight adjusts the in-flight request gauge.
func (m *Metrics) InFlight(delta int) {
	if m == nil {
		return
	}
	m.inFlight.Add(float64(delta))
}

// RateLimited counts a rejection; scopeKind is key|team|user|global|deployment.
func (m *Metrics) RateLimited(scopeKind string) {
	if m == nil {
		return
	}
	m.rateLimited.WithLabelValues(oneOf(scopeKind, labelOther, "key", "team", "user", "global", "deployment")).Inc()
}

// GuardrailEvent counts a guardrail hit; action is block|mask|log.
func (m *Metrics) GuardrailEvent(name, action string) {
	if m == nil {
		return
	}
	m.guardrail.WithLabelValues(m.guardrails.get(name, labelUnknown), oneOf(action, labelOther, "block", "mask", "log")).Inc()
}

// CacheEvent counts a response-cache lookup.
func (m *Metrics) CacheEvent(hit bool) {
	if m == nil {
		return
	}
	if hit {
		m.cacheLookups.WithLabelValues("hit").Inc()
	} else {
		m.cacheLookups.WithLabelValues("miss").Inc()
	}
}

// UpstreamAttempt records one upstream call attempt. model must be the resolved model group.
func (m *Metrics) UpstreamAttempt(provider, model string, ok bool, d time.Duration) {
	if m == nil {
		return
	}
	p, mo := m.providers.get(provider, labelUnknown), m.models.get(model, labelUnknown)
	result := "error"
	if ok {
		result = "ok"
	}
	m.upstream.WithLabelValues(p, mo, result).Inc()
	m.upstreamLat.WithLabelValues(p, mo).Observe(d.Seconds())
}

// SetDeploymentHealthy publishes the health of one deployment.
func (m *Metrics) SetDeploymentHealthy(id, group, provider string, healthy bool) {
	if m == nil {
		return
	}
	v := 0.0
	if healthy {
		v = 1
	}
	m.deployHealthy.WithLabelValues(m.deployments.get(id, labelUnknown), m.models.get(group, labelUnknown),
		m.providers.get(provider, labelUnknown)).Set(v)
}

// ResetDeploymentHealth drops all deployment health series; call it before re-publishing after a config reload
// so removed deployments do not linger.
func (m *Metrics) ResetDeploymentHealth() {
	if m == nil {
		return
	}
	m.deployHealthy.Reset()
}

// RecorderEvent counts n spend records by outcome: written|spooled|dropped|replayed (plus sink_dropped, sink_error).
func (m *Metrics) RecorderEvent(kind string, n int) {
	if m == nil || n <= 0 {
		return
	}
	m.recorder.WithLabelValues(oneOf(kind, labelOther, "written", "spooled", "dropped", "replayed",
		"spool_evicted", "sink_dropped", "sink_error")).Add(float64(n))
}

// AlertEvent counts one alert delivery attempt outcome per channel ("dropped" deliveries are reported with ok=false).
func (m *Metrics) AlertEvent(channel string, ok bool) {
	if m == nil {
		return
	}
	result := "error"
	if ok {
		result = "ok"
	}
	m.alerts.WithLabelValues(m.channels.get(channel, labelUnknown), result).Inc()
}
