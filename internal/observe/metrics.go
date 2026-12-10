package observe

import (
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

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

// Queue-time buckets: 1ms … 300s (most requests wait well under a millisecond; a rate-limit or /queue wait
// can last minutes).
var queueBuckets = []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300}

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
	v = safeLabel(v)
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

// safeLabel makes a caller- or admin-controlled string usable as a label value: valid UTF-8 (the Prometheus
// client panics on anything else), no control characters or Unicode line separators, at most maxLabelLen
// bytes, cut on a rune boundary. Clean values are returned as they are, without allocating.
func safeLabel(v string) string {
	clean := len(v) <= maxLabelLen
	if clean {
		for i := 0; i < len(v); i++ {
			if c := v[i]; c < 0x20 || c >= 0x7f {
				clean = false
				break
			}
		}
	}
	if clean {
		return v
	}
	dirty := false
	for i, r := range v {
		_, size := utf8.DecodeRuneInString(v[i:])
		if (r == utf8.RuneError && size <= 1) || unsafeLabelRune(r) {
			dirty = true
			break
		}
	}
	if !dirty && len(v) <= maxLabelLen {
		return v
	}
	var b strings.Builder
	b.Grow(maxLabelLen)
	for i, r := range v {
		_, size := utf8.DecodeRuneInString(v[i:])
		switch {
		case r == utf8.RuneError && size <= 1:
			r = utf8.RuneError
		case unsafeLabelRune(r):
			r = ' '
		}
		if b.Len()+utf8.RuneLen(r) > maxLabelLen {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

func unsafeLabelRune(r rune) bool {
	return r < 0x20 || r == 0x7f || r == 0x2028 || r == 0x2029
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
	queueTime     *prometheus.HistogramVec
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
	autoRoute     *prometheus.CounterVec // see metrics_autoroute.go
	autoRouters   *labelLimiter

	models, providers, teams, guardrails, deployments, channels *labelLimiter

	// lite holds the opt-in LiteLLM-compatible per-key families; nil when logging.metrics_per_key is off.
	lite *liteMetrics
}

// DefaultMetricsMaxSeries is the default cap on distinct label sets per LiteLLM-compatible family.
const DefaultMetricsMaxSeries = 2000

// MetricsOptions are the startup settings of the registry (logging.metrics_per_key / metrics_max_series).
type MetricsOptions struct {
	// PerKey additionally exports the LiteLLM-compatible litellm_* families, which carry one series per
	// virtual key / team / user / model. Off by default: per-key series are unbounded by nature.
	PerKey bool
	// MaxSeries caps the distinct label sets of each litellm_* family; <= 0 means DefaultMetricsMaxSeries.
	MaxSeries int
}

// NewMetrics builds the registry with the default options (bounded stllm_* families only).
func NewMetrics() *Metrics { return NewMetricsWith(MetricsOptions{}) }

// NewMetricsWith builds the registry and registers every series. The options are fixed for the lifetime of
// the registry: changing them needs a restart.
func NewMetricsWith(opts MetricsOptions) *Metrics {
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
		queueTime: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "stllm_request_queue_time_seconds",
			Help:    "Time from request arrival to the start of its first upstream attempt: authentication, guardrails, rate-limit, capacity and /queue waits. Observed for requests that reached an upstream.",
			Buckets: queueBuckets,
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
		m.requests, m.tokens, m.spend, m.latency, m.ttft, m.queueTime, m.cacheHitReqs, m.inFlight, m.rateLimited, m.guardrail,
		m.cacheLookups, m.upstream, m.upstreamLat, m.deployHealthy, m.recorder, m.alerts,
	)
	m.initAutoRoute()
	if opts.PerKey {
		m.lite = newLiteMetrics(m.reg, opts.MaxSeries)
	}
	return m
}

// PerKeyEnabled reports whether the LiteLLM-compatible per-key families are exported. Callers can use it to
// skip gathering the arguments of SetBudget.
func (m *Metrics) PerKeyEnabled() bool { return m != nil && m.lite != nil }

// Registry exposes the underlying registry (for tests and extra collectors).
func (m *Metrics) Registry() *prometheus.Registry { return m.reg }

// Handler serves the registry in the Prometheus text exposition format.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.reg, promhttp.HandlerOpts{})
}

var knownEndpoints = map[string]struct{}{
	core.EndpointChat: {}, core.EndpointCompletions: {}, core.EndpointEmbeddings: {}, core.EndpointImages: {},
	core.EndpointRerank: {}, core.EndpointSpeech: {}, core.EndpointTranscription: {}, core.EndpointMessages: {},
	core.EndpointImageEdits: {},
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
	if l.QueueTime > 0 {
		m.queueTime.WithLabelValues(model, provider).Observe(l.QueueTime.Seconds())
	}
	if l.CacheHit {
		m.cacheHitReqs.WithLabelValues(model).Inc()
	}
	if m.lite != nil {
		m.lite.observe(l)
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
	m.guardrail.WithLabelValues(m.guardrails.get(name, labelUnknown), oneOf(action, labelOther, "block", "mask", "log", "rewrite")).Inc()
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

// ---- LiteLLM-compatible per-key families (opt-in: logging.metrics_per_key) ----
//
// Family names, types and label sets mirror LiteLLM's Prometheus integration with its default settings
// (litellm/types/integrations/prometheus.py: PrometheusMetricLabels + the org_id/org_alias labels that
// get_labels appends), so dashboards built on LiteLLM keep working. Values:
//
//   - an absent value is "None" on the request families (LiteLLM hands Python None to the client, which
//     renders it as the string "None") and "" for the alias labels of the budget gauges (LiteLLM: `alias or ""`);
//   - hashed_api_key = SpendLog.KeyHash, api_key_alias = KeyAlias, team = TeamID, user = UserID,
//     model = UpstreamModel, requested_model = ModelGroup, model_id = DeploymentID, api_provider = Provider;
//   - end_user, client_ip and user_agent are always "None": LiteLLM keeps end_user off Prometheus by default
//     for cardinality, and one series per client address or agent string would exhaust the series cap;
//   - team_alias, user_email, route, service_tier, org_id, org_alias are "None": the spend log does not
//     carry them;
//   - spend is SpendLog.Cost (CNY), the number the spend log row carries.
//
// Every family holds at most MaxSeries label sets. Counter increments beyond the cap go to one series per
// family whose caller/model labels are all "other", so totals stay correct; budget gauges beyond the cap are not exported
// (a shared gauge would be meaningless). stllm_metrics_per_key_overflow_total counts both.

const (
	liteNone  = "None"  // what LiteLLM emits for a missing label value
	liteOther = "other" // LiteLLM's own bucket for unrecognized requested_model values, reused for overflow
)

// Budget scopes accepted by SetBudget and ForgetBudget.
const (
	BudgetKey  = "key"
	BudgetTeam = "team"
	BudgetUser = "user"
)

var (
	liteTokenLabels = []string{"end_user", "hashed_api_key", "api_key_alias", "model", "team", "team_alias", "user",
		"user_email", "requested_model", "model_id", "api_provider", "org_id", "org_alias"}
	liteRequestLabels = []string{"end_user", "hashed_api_key", "api_key_alias", "model", "team", "team_alias", "user",
		"user_email", "client_ip", "user_agent", "requested_model", "model_id", "api_provider", "org_id", "org_alias"}
	liteSpendLabels = []string{"end_user", "hashed_api_key", "api_key_alias", "model", "team", "team_alias", "user",
		"user_email", "client_ip", "user_agent", "requested_model", "model_id", "api_provider", "service_tier",
		"org_id", "org_alias"}
	liteProxyTotalLabels = []string{"end_user", "hashed_api_key", "api_key_alias", "requested_model", "team",
		"team_alias", "user", "status_code", "user_email", "route", "client_ip", "user_agent", "model_id",
		"api_provider", "org_id", "org_alias"}
	// LiteLLM's label set of litellm_request_queue_time_seconds.
	liteQueueLabels = []string{"end_user", "hashed_api_key", "api_key_alias", "requested_model", "team",
		"team_alias", "user", "model", "model_id", "api_provider"}
	liteProxyFailedLabels = []string{"end_user", "hashed_api_key", "api_key_alias", "requested_model", "team",
		"team_alias", "user", "user_email", "exception_status", "exception_class", "route", "client_ip", "user_agent",
		"model_id", "api_provider", "service_tier", "org_id", "org_alias"}
)

// usageSeries are the resolved counters of one caller/model label set.
type usageSeries struct {
	requests, spend, total, input, output prometheus.Counter
}

// proxySeries are the resolved client-facing request counters of one label set; failed is nil for 2xx.
type proxySeries struct {
	total, failed prometheus.Counter
}

// seriesTable resolves a label-set key to its counters and caps the number of label sets at max.
type seriesTable[T any] struct {
	mu        sync.RWMutex
	m         map[string]T
	max       int
	full      atomic.Bool // set once len(m) == max; label sets are never removed
	otherOnce sync.Once
	other     T
}

func (t *seriesTable[T]) lookup(key []byte) (T, bool) {
	t.mu.RLock()
	v, ok := t.m[string(key)] // no allocation: the compiler elides the conversion for map reads
	t.mu.RUnlock()
	return v, ok
}

// insert adds the label set unless the table is full; ok=false means the caller must use the overflow series.
func (t *seriesTable[T]) insert(key []byte, mk func() T) (v T, ok bool) {
	if t.full.Load() { // the caller's lookup already missed: stay off the write lock once the table is full
		return v, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if v, ok = t.m[string(key)]; ok {
		return v, true
	}
	if len(t.m) >= t.max {
		t.full.Store(true)
		return v, false
	}
	v = mk()
	t.m[string(key)] = v
	return v, true
}

func (t *seriesTable[T]) overflow(mk func() T) T {
	t.otherOnce.Do(func() { t.other = mk() })
	return t.other
}

type budgetSeries struct {
	alias                 string
	remaining, max, hours prometheus.Gauge // max and hours are nil while the entity has no budget / no reset time
}

type budgetTable struct {
	mu                    sync.Mutex
	m                     map[string]*budgetSeries
	withAlias             bool
	remaining, max, hours *prometheus.GaugeVec
	overflow              prometheus.Counter
}

type liteMetrics struct {
	requests, spend, totalTokens, inputTokens, outputTokens *prometheus.CounterVec
	proxyTotal, proxyFailed                                 *prometheus.CounterVec
	overflow                                                *prometheus.CounterVec
	usageOverflow, proxyOverflow                            prometheus.Counter

	// queueTime is litellm_request_queue_time_seconds; one series per caller / model label set, capped like
	// the counters.
	queueTime     *prometheus.HistogramVec
	queue         seriesTable[prometheus.Observer]
	queueOverflow prometheus.Counter

	usage   seriesTable[*usageSeries]
	proxy   seriesTable[*proxySeries]
	budgets map[string]*budgetTable
	max     int

	errClasses *labelLimiter
}

func newLiteMetrics(reg *prometheus.Registry, max int) *liteMetrics {
	if max <= 0 {
		max = DefaultMetricsMaxSeries
	}
	counter := func(name, help string, labels []string) *prometheus.CounterVec {
		c := prometheus.NewCounterVec(prometheus.CounterOpts{Name: name, Help: help}, labels)
		reg.MustRegister(c)
		return c
	}
	gauge := func(name, help string, labels ...string) *prometheus.GaugeVec {
		g := prometheus.NewGaugeVec(prometheus.GaugeOpts{Name: name, Help: help}, labels)
		reg.MustRegister(g)
		return g
	}
	lm := &liteMetrics{
		requests: counter("litellm_requests_metric_total",
			"deprecated - use litellm_proxy_total_requests_metric. Total number of LLM calls to litellm - track total per API Key, team, user",
			liteRequestLabels),
		spend:        counter("litellm_spend_metric_total", "Total spend on LLM requests", liteSpendLabels),
		totalTokens:  counter("litellm_total_tokens_metric_total", "Total number of input + output tokens from LLM requests", liteTokenLabels),
		inputTokens:  counter("litellm_input_tokens_metric_total", "Total number of input tokens from LLM requests", liteTokenLabels),
		outputTokens: counter("litellm_output_tokens_metric_total", "Total number of output tokens from LLM requests", liteTokenLabels),
		proxyTotal: counter("litellm_proxy_total_requests_metric_total",
			"Total number of requests made to the proxy server - track number of client side requests", liteProxyTotalLabels),
		proxyFailed: counter("litellm_proxy_failed_requests_metric_total",
			"Total number of failed responses from proxy - the client did not get a success response from litellm proxy",
			liteProxyFailedLabels),
		overflow: counter("stllm_metrics_per_key_overflow_total",
			"Updates of LiteLLM-compatible series beyond logging.metrics_max_series: counters are folded into the \"other\" series, budget gauges are not exported.",
			[]string{"series"}),
		queue:      seriesTable[prometheus.Observer]{m: map[string]prometheus.Observer{}, max: max},
		usage:      seriesTable[*usageSeries]{m: map[string]*usageSeries{}, max: max},
		proxy:      seriesTable[*proxySeries]{m: map[string]*proxySeries{}, max: max},
		max:        max,
		errClasses: newLabelLimiter(200),
	}
	lm.usageOverflow, lm.proxyOverflow = lm.overflow.WithLabelValues("usage"), lm.overflow.WithLabelValues("proxy")
	lm.queueOverflow = lm.overflow.WithLabelValues("queue_time")
	lm.queueTime = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "litellm_request_queue_time_seconds",
		Help:    "Time (seconds) a request spent in the gateway before its first upstream attempt started: authentication, guardrails, rate-limit, capacity and queue waits",
		Buckets: queueBuckets,
	}, liteQueueLabels)
	reg.MustRegister(lm.queueTime)
	lm.budgets = map[string]*budgetTable{
		BudgetKey: {
			m: map[string]*budgetSeries{}, withAlias: true,
			remaining: gauge("litellm_remaining_api_key_budget_metric", "Remaining budget for api key", "hashed_api_key", "api_key_alias"),
			max:       gauge("litellm_api_key_max_budget_metric", "Maximum budget set for api key", "hashed_api_key", "api_key_alias"),
			hours: gauge("litellm_api_key_budget_remaining_hours_metric", "Remaining hours for api key budget to be reset",
				"hashed_api_key", "api_key_alias"),
			overflow: lm.overflow.WithLabelValues("budget_key"),
		},
		BudgetTeam: {
			m: map[string]*budgetSeries{}, withAlias: true,
			remaining: gauge("litellm_remaining_team_budget_metric", "Remaining budget for team", "team", "team_alias"),
			max:       gauge("litellm_team_max_budget_metric", "Maximum budget set for team", "team", "team_alias"),
			hours:     gauge("litellm_team_budget_remaining_hours_metric", "Remaining days for team budget to be reset", "team", "team_alias"),
			overflow:  lm.overflow.WithLabelValues("budget_team"),
		},
		BudgetUser: {
			m:         map[string]*budgetSeries{},
			remaining: gauge("litellm_remaining_user_budget_metric", "Remaining budget for user", "user"),
			max:       gauge("litellm_user_max_budget_metric", "Maximum budget set for user", "user"),
			hours:     gauge("litellm_user_budget_remaining_hours_metric", "Remaining hours for user budget to be reset", "user"),
			overflow:  lm.overflow.WithLabelValues("budget_user"),
		},
	}
	return lm
}

// liteLabel is the LiteLLM rendering of an optional label value.
func liteLabel(v string) string {
	if v == "" {
		return liteNone
	}
	return safeLabel(v)
}

func appendKey(k []byte, vs ...string) []byte {
	for _, v := range vs {
		k = append(k, v...)
		k = append(k, 0xff) // never part of a safeLabel value (those are valid UTF-8)
	}
	return k
}

func (lm *liteMetrics) observe(l *core.SpendLog) {
	key, alias, team, user := liteLabel(l.KeyHash), liteLabel(l.KeyAlias), liteLabel(l.TeamID), liteLabel(l.UserID)
	model, modelID, provider := liteLabel(l.UpstreamModel), liteLabel(l.DeploymentID), liteLabel(l.Provider)
	// A request that never resolved to a deployment may carry the raw client-supplied model string; like
	// LiteLLM (_bounded_requested_model_label) it is reported as "other" so callers cannot mint series.
	resolved := l.Provider != "" || l.DeploymentID != "" || l.CacheHit
	group := liteLabel(l.ModelGroup)
	if !resolved && l.ModelGroup != "" {
		group, model = liteOther, liteNone
	}
	success := l.Status == "success"
	var buf [512]byte

	// litellm_request_queue_time_seconds: requests that reached an upstream attempt.
	if l.QueueTime > 0 {
		k := appendKey(buf[:0], key, alias, team, user, model, group, modelID, provider)
		o, ok := lm.queue.lookup(k)
		if !ok {
			if o, ok = lm.queue.insert(k, func() prometheus.Observer {
				return lm.queueSeries(key, alias, team, user, model, group, modelID, provider)
			}); !ok {
				o = lm.queue.overflow(func() prometheus.Observer {
					return lm.queueSeries(liteOther, liteOther, liteOther, liteOther, liteOther, liteOther, liteOther, liteOther)
				})
				lm.queueOverflow.Inc()
			}
		}
		o.Observe(l.QueueTime.Seconds())
	}

	// litellm_requests_metric / spend / tokens: LiteLLM's success path, plus any failed request that was billed.
	if success || l.Cost > 0 || l.TotalTokens > 0 {
		k := appendKey(buf[:0], key, alias, team, user, model, group, modelID, provider)
		s, ok := lm.usage.lookup(k)
		if !ok {
			if s, ok = lm.usage.insert(k, func() *usageSeries {
				return lm.usageSeries(key, alias, team, user, model, group, modelID, provider)
			}); !ok {
				s = lm.usage.overflow(func() *usageSeries {
					return lm.usageSeries(liteOther, liteOther, liteOther, liteOther, liteOther, liteOther, liteOther, liteOther)
				})
				lm.usageOverflow.Inc()
			}
		}
		if success {
			s.requests.Inc()
		}
		if l.Cost > 0 {
			s.spend.Add(l.Cost)
		}
		if l.TotalTokens > 0 {
			s.total.Add(float64(l.TotalTokens))
		}
		if l.PromptTokens > 0 {
			s.input.Add(float64(l.PromptTokens))
		}
		if l.CompletionTokens > 0 {
			s.output.Add(float64(l.CompletionTokens))
		}
	}

	// litellm_proxy_total_requests_metric (+ litellm_proxy_failed_requests_metric): one per client request.
	// LiteLLM labels a fallback-served request with the group the client asked for.
	if l.FallbackFrom != "" {
		group = liteLabel(l.FallbackFrom)
	}
	status := 200
	class := ""
	if !success {
		status = l.HTTPStatus
		class = lm.errClasses.get(l.ErrorCode, liteNone)
	}
	k := appendKey(buf[:0], key, alias, team, user, group, modelID, provider, class)
	k = strconv.AppendInt(k, int64(status), 10)
	p, ok := lm.proxy.lookup(k)
	if !ok {
		if p, ok = lm.proxy.insert(k, func() *proxySeries {
			code := liteNone
			if status != 0 {
				code = strconv.Itoa(status)
			}
			return lm.proxySeries(key, alias, team, user, group, modelID, provider, code, class, !success)
		}); !ok {
			p = lm.proxy.overflow(func() *proxySeries {
				return lm.proxySeries(liteOther, liteOther, liteOther, liteOther, liteOther, liteOther, liteOther, liteOther, liteOther, true)
			})
			lm.proxyOverflow.Inc()
		}
	}
	p.total.Inc()
	if !success {
		p.failed.Inc()
	}
}

func (lm *liteMetrics) queueSeries(key, alias, team, user, model, group, modelID, provider string) prometheus.Observer {
	n := liteNone
	// label order: liteQueueLabels
	return lm.queueTime.WithLabelValues(n, key, alias, group, team, n, user, model, modelID, provider)
}

func (lm *liteMetrics) usageSeries(key, alias, team, user, model, group, modelID, provider string) *usageSeries {
	n := liteNone
	// label order: liteRequestLabels / liteSpendLabels / liteTokenLabels
	return &usageSeries{
		requests: lm.requests.WithLabelValues(n, key, alias, model, team, n, user, n, n, n, group, modelID, provider, n, n),
		spend:    lm.spend.WithLabelValues(n, key, alias, model, team, n, user, n, n, n, group, modelID, provider, n, n, n),
		total:    lm.totalTokens.WithLabelValues(n, key, alias, model, team, n, user, n, group, modelID, provider, n, n),
		input:    lm.inputTokens.WithLabelValues(n, key, alias, model, team, n, user, n, group, modelID, provider, n, n),
		output:   lm.outputTokens.WithLabelValues(n, key, alias, model, team, n, user, n, group, modelID, provider, n, n),
	}
}

func (lm *liteMetrics) proxySeries(key, alias, team, user, group, modelID, provider, status, class string, failed bool) *proxySeries {
	n := liteNone
	// label order: liteProxyTotalLabels / liteProxyFailedLabels
	p := &proxySeries{
		total: lm.proxyTotal.WithLabelValues(n, key, alias, group, team, n, user, status, n, n, n, n, modelID, provider, n, n),
	}
	if failed {
		p.failed = lm.proxyFailed.WithLabelValues(n, key, alias, group, team, n, user, n, status, class, n, n, n, modelID, provider, n, n, n)
	}
	return p
}

// SetBudget publishes the LiteLLM-compatible budget gauges of one key, team or user. It is a no-op unless
// logging.metrics_per_key is on (and on a nil receiver), so it is safe to call unconditionally.
//
//   - scope: BudgetKey, BudgetTeam or BudgetUser; anything else is ignored.
//   - id: the key hash (the value of SpendLog.KeyHash), team id or user id; "" is ignored.
//   - alias: the key or team alias, "" when there is none; unused for users.
//   - maxBudget, spend: the entity's budget and its spend in the current budget window, both CNY, as on
//     core.Key / core.Team / core.User. The remaining-budget gauge is maxBudget-spend (it may go negative), or
//     +Inf when maxBudget is nil, exactly like LiteLLM; the max-budget gauge exists only while maxBudget != nil.
//   - resetAt: the next budget reset; the remaining-hours gauge exists only while it is non-nil. It is a
//     snapshot taken at call time, not a live countdown.
//
// Gauges are last-write-wins: call it whenever the spend or the budget changes (after a request is billed,
// after an admin update), and ForgetBudget when the entity is deleted. Entities beyond
// logging.metrics_max_series per scope are not exported.
func (m *Metrics) SetBudget(scope, id, alias string, maxBudget *float64, spend float64, resetAt *time.Time) {
	if m == nil || m.lite == nil || id == "" {
		return
	}
	t := m.lite.budgets[scope]
	if t == nil {
		return
	}
	id = safeLabel(id)
	if alias != "" {
		alias = safeLabel(alias)
	}
	remaining := math.Inf(1)
	if maxBudget != nil {
		remaining = *maxBudget - spend
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.m[id]
	if s != nil && s.alias != alias { // renamed: drop the series carrying the old alias
		t.drop(id, s)
		s = nil
	}
	if s == nil {
		if len(t.m) >= m.lite.max {
			t.overflow.Inc()
			return
		}
		s = &budgetSeries{alias: alias, remaining: t.remaining.WithLabelValues(t.labels(id, alias)...)}
		t.m[id] = s
	}
	s.remaining.Set(remaining)
	switch {
	case maxBudget == nil && s.max != nil:
		t.max.DeleteLabelValues(t.labels(id, alias)...)
		s.max = nil
	case maxBudget != nil:
		if s.max == nil {
			s.max = t.max.WithLabelValues(t.labels(id, alias)...)
		}
		s.max.Set(*maxBudget)
	}
	switch {
	case resetAt == nil && s.hours != nil:
		t.hours.DeleteLabelValues(t.labels(id, alias)...)
		s.hours = nil
	case resetAt != nil:
		if s.hours == nil {
			s.hours = t.hours.WithLabelValues(t.labels(id, alias)...)
		}
		s.hours.Set(time.Until(*resetAt).Hours())
	}
}

// ForgetBudget removes the budget gauges of a deleted key, team or user (same scope and id as SetBudget) and
// frees its slot under the series cap. No-op when logging.metrics_per_key is off.
func (m *Metrics) ForgetBudget(scope, id string) {
	if m == nil || m.lite == nil || id == "" {
		return
	}
	t := m.lite.budgets[scope]
	if t == nil {
		return
	}
	id = safeLabel(id)
	t.mu.Lock()
	defer t.mu.Unlock()
	if s := t.m[id]; s != nil {
		t.drop(id, s)
	}
}

func (t *budgetTable) labels(id, alias string) []string {
	if t.withAlias {
		return []string{id, alias}
	}
	return []string{id}
}

func (t *budgetTable) drop(id string, s *budgetSeries) {
	lv := t.labels(id, s.alias)
	t.remaining.DeleteLabelValues(lv...)
	t.max.DeleteLabelValues(lv...)
	t.hours.DeleteLabelValues(lv...)
	delete(t.m, id)
}
