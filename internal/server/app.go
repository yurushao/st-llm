// Package server wires every component into the HTTP gateway: the OpenAI/Anthropic-compatible data plane,
// the management API and the embedded admin console.
package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"stllm/internal/auth"
	"stllm/internal/cache"
	"stllm/internal/config"
	"stllm/internal/core"
	"stllm/internal/guardrail"
	"stllm/internal/jwtauth"
	"stllm/internal/observe"
	"stllm/internal/provider"
	"stllm/internal/ratelimit"
	"stllm/internal/redisx"
	"stllm/internal/router"
	"stllm/internal/secure"
	"stllm/internal/store"
)

// Version is stamped at build time with -ldflags "-X stllm/internal/server.Version=...".
var Version = "dev"

// App owns every long-lived component.
type App struct {
	cfgPath string
	cfg     atomic.Pointer[config.Config]
	guard   atomic.Pointer[guardrail.Engine]

	log      *slog.Logger
	store    core.Store
	suite    secure.Suite
	auth     *auth.Service
	router   *router.Router
	upstream *provider.Client
	limiter  ratelimit.Limiter
	cache    cache.Cache // nil when disabled
	recorder *observe.Recorder
	alerter  *observe.Alerter
	metrics  *observe.Metrics
	throttle *secure.Throttle
	autoCust *autoCustomers // creation caps for auto-created customers; see customers_auto.go
	queue    *requestQueue  // in-process scheduler behind /queue/chat/completions; see queue.go
	runtime  runtimeState   // runtime router settings and credential store as last loaded; see runtime.go
	gate     *authGate      // data-plane throttle for repeated invalid credentials; see authgate.go (nil = off)
	ext      extensions
	jwt      atomic.Pointer[jwtauth.Authenticator] // nil unless jwt_auth is configured; see sso.go
	console  *consoleAuth                          // username/password console login; see console_users.go

	adminIPs *secure.IPSet
	trusted  *secure.IPSet
	loc      *time.Location

	dbModelsMu sync.Mutex
	dbModelSig string // signature of the last applied DB model set
	// dbModels indexes the admin-defined models currently loaded into the router by deployment id
	// (LiteLLM-compatible /model/info view and mock_response support).
	dbModels atomic.Pointer[map[string]*dbModel]

	auto     autoRouting              // auto-router models (virtual model groups); see autoroute.go
	identity identityState            // runtime access groups; see authz.go / access_groups.go
	routes   atomic.Pointer[[]string] // every registered "METHOD /path" pattern; see openapi.go
	mcpgw    *mcpGateway              // MCP gateway (nil when disabled); built by registerMCP, see mcp.go
	otel     *otelState               // request-path trace collection (nil = off); see otel.go
	otelSink *observe.OTelSink        // the `otel:` exporter (nil = off)
	sem      cache.SemanticIndex      // semantic cache index (nil = off); see semantic.go
	guardReg guardrailRegistry        // guardrails registered at runtime (/guardrails); see guardrails_admin.go
	prompts  promptState              // stored prompts (/prompts, prompt_id on a request); see prompts_admin.go
	pol      policyState              // guardrail policies and attachments (/policies); see policies.go
	rt       realtimeState            // live Realtime API sessions; see realtime.go
	vs       vsRegistry               // vector database connections of gateway-managed vector stores; see vs_backends.go

	httpSrv  *http.Server
	bg       sync.WaitGroup
	stop     chan struct{}
	stopOnce sync.Once
	started  time.Time
	draining atomic.Bool
}

// New builds the application from a config file.
func New(ctx context.Context, cfgPath string) (*App, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return nil, err
	}
	a := &App{cfgPath: cfgPath, stop: make(chan struct{}), started: time.Now()}
	a.cfg.Store(cfg)
	a.log = observe.NewLogger(cfg.Logging, os.Stdout)
	slog.SetDefault(a.log)

	if a.loc, err = time.LoadLocation(cfg.Server.Timezone); err != nil {
		return nil, err
	}
	if a.adminIPs, err = secure.ParseCIDRs(cfg.Server.AdminAllowedIPs); err != nil {
		return nil, fmt.Errorf("server.admin_allowed_ips: %w", err)
	}
	if a.trusted, err = secure.ParseCIDRs(cfg.Server.TrustedProxies); err != nil {
		return nil, fmt.Errorf("server.trusted_proxies: %w", err)
	}
	if a.suite, err = secure.New(cfg.General.Crypto, cfg.General.SecretKey); err != nil {
		return nil, fmt.Errorf("初始化加密套件失败: %w", err)
	}
	if a.store, err = store.Open(ctx, cfg.General.DatabaseURL); err != nil {
		return nil, fmt.Errorf("连接数据库失败: %w", err)
	}
	a.metrics = observe.NewMetricsWith(observe.MetricsOptions{PerKey: cfg.Logging.MetricsPerKey, MaxSeries: cfg.Logging.MetricsMaxSeries})
	a.alerter = observe.NewAlerter(cfg.Alerting, nil, a.log)
	a.alerter.SetMetrics(a.metrics)

	sinks, err := observe.NewSinks(cfg.Logging.Callbacks, a.log)
	if err != nil {
		return nil, fmt.Errorf("初始化日志回调失败: %w", err)
	}
	if sinks, err = a.initOTel(cfg, sinks); err != nil { // `otel:` section → one more callback; see otel.go
		return nil, err
	}
	a.recorder = observe.NewRecorder(a.store, observe.RecorderOptions{
		SpoolDir: spoolDir(cfg), Sinks: sinks, Logger: a.log, Metrics: a.metrics,
	})

	rlAlg, err := ratelimit.ParseAlgorithm(cfg.RateLimit.Algorithm)
	if err != nil {
		return nil, fmt.Errorf("rate_limit.algorithm: %w", err)
	}
	needRedis := cfg.General.RedisURL != "" && (cfg.RateLimit.Backend == "redis" || (cfg.Cache.Enabled && cfg.Cache.Backend == "redis"))
	if needRedis {
		client, rerr := redisx.New(ctx, cfg.General.RedisURL)
		if rerr != nil {
			return nil, fmt.Errorf("连接 Redis 失败: %w", rerr)
		}
		a.ext.redis = client
		if cfg.RateLimit.Backend == "redis" {
			a.limiter = ratelimit.NewRedisWith(client, "stllm:rl:", *cfg.RateLimit.FailOpen, a.log, rlAlg)
		}
		if cfg.Cache.Enabled && cfg.Cache.Backend == "redis" {
			a.cache = cache.NewRedis(client, "stllm:cache:", a.log)
		}
	}
	if a.limiter == nil {
		a.limiter = ratelimit.NewMemoryWith(rlAlg)
	}
	if cfg.Cache.Enabled && a.cache == nil {
		a.cache = cache.NewMemory(cfg.Cache.MaxEntries, int64(cfg.Cache.MaxMemoryMB)<<20)
	}

	eng, err := guardrail.New(cfg.Guardrails, nil)
	if err != nil {
		return nil, fmt.Errorf("初始化内容护栏失败: %w", err)
	}
	a.setFileGuardrails(eng) // file guardrails + the runtime ones (loaded below by syncGuardrails)

	a.upstream = provider.New(provider.Options{UserAgent: "stllm/" + Version, GuardControl: modelGuard.Control, Propagate: propagateTrace})
	a.initSemanticCache(cfg)
	a.router = router.New(cfg.Router, cfg.Deployments, router.Options{Alerter: a.alerter, OnEvent: a.onRouterEvent})
	a.setAutoRouters(cfg, nil)
	a.auth = auth.New(a.store, a.suite, auth.Options{
		MasterKey: cfg.General.MasterKey, CacheTTL: cfg.General.AuthCacheTTL.D(),
		AllowStaleOnErr:  *cfg.General.AllowOnDBUnavailable,
		BudgetThresholds: cfg.Alerting.BudgetThresholds, Location: a.loc, Alerter: a.alerter, Logger: a.log,
		OnBudget: a.budgetGauge(),
	})
	a.applyPolicy(cfg)
	a.autoCust = newAutoCustomers(a.store)
	a.queue = newRequestQueue()
	a.gate = newAuthGate(cfg)
	a.throttle = secure.NewThrottle(10, 5*time.Minute, 15*time.Minute)
	if err := a.initExtensions(cfg); err != nil {
		return nil, err
	}
	a.auth.SetAccessGroups(a.accessGroupGrants)
	if err := a.syncAccessGroups(ctx); err != nil {
		return nil, fmt.Errorf("加载模型访问组失败: %w", err)
	}
	if err := a.setupJWT(cfg); err != nil {
		return nil, err
	}
	if err := a.setupConsoleUsers(cfg.General.Crypto, cfg.General.SecretKey); err != nil {
		return nil, fmt.Errorf("初始化控制台用户登录失败: %w", err)
	}

	if err := a.syncDBModels(ctx); err != nil {
		a.log.Warn("加载数据库中的模型失败, 仅使用配置文件中的模型", "err", err)
	}
	if err := a.syncGuardrails(ctx); err != nil {
		a.log.Warn("加载数据库中的护栏失败, 仅使用配置文件中的护栏", "err", err)
	}
	if err := a.syncPrompts(ctx); err != nil {
		a.log.Warn("加载数据库中的提示词失败", "err", err)
	}
	if err := a.syncPolicies(ctx); err != nil {
		return nil, fmt.Errorf("加载护栏策略失败: %w", err) // fail closed: never serve without the policies in force
	}
	a.bg.Add(1)
	go a.background()
	a.bg.Add(1)
	go a.watchSecrets() // reloads when a secret manager reports a rotated secret; see secretrefs.go
	return a, nil
}

// budgetGauge feeds the remaining-budget gauges of the opt-in per-key metrics (nil when they are off, so the
// request path pays nothing).
func (a *App) budgetGauge() func(kind, id, alias string, max *float64, spend float64, resetAt *time.Time) {
	if !a.metrics.PerKeyEnabled() {
		return nil
	}
	return func(kind, id, alias string, max *float64, spend float64, resetAt *time.Time) {
		switch kind {
		case "key":
			a.metrics.SetBudget(observe.BudgetKey, id, alias, max, spend, resetAt)
		case "team":
			a.metrics.SetBudget(observe.BudgetTeam, id, alias, max, spend, resetAt)
		case "user":
			a.metrics.SetBudget(observe.BudgetUser, id, alias, max, spend, resetAt)
		}
	}
}

// applyPolicy pushes the reloadable policy switches into the components that enforce them.
func (a *App) applyPolicy(cfg *config.Config) {
	a.auth.SetUserBudgetOnTeamKeys(cfg.General.UserBudgetAppliesToTeamKeys)
}

func spoolDir(cfg *config.Config) string {
	u := cfg.General.DatabaseURL
	if p, ok := strings.CutPrefix(u, "sqlite://"); ok && p != ":memory:" && p != "" {
		return filepath.Join(filepath.Dir(p), "spool")
	}
	return filepath.Join("data", "spool")
}

func (a *App) onRouterEvent(ev router.Event) {
	if ev.Dep == nil {
		return
	}
	switch ev.Kind {
	case "attempt_ok":
		a.metrics.UpstreamAttempt(ev.Dep.Provider, ev.Group, true, ev.Latency)
	case "attempt_fail":
		a.metrics.UpstreamAttempt(ev.Dep.Provider, ev.Group, false, ev.Latency)
	case "cooldown_start":
		a.metrics.SetDeploymentHealthy(ev.Dep.ID, ev.Group, ev.Dep.Provider, false)
	case "cooldown_end":
		a.metrics.SetDeploymentHealthy(ev.Dep.ID, ev.Group, ev.Dep.Provider, true)
	}
}

// background runs periodic maintenance: DB model sync across replicas, retention purge, health checks.
func (a *App) background() {
	defer a.bg.Done()
	modelTick := time.NewTicker(10 * time.Second)
	purgeTick := time.NewTicker(time.Hour)
	defer modelTick.Stop()
	defer purgeTick.Stop()
	var healthC <-chan time.Time
	if iv := a.cfg.Load().Router.HealthCheckInterval.D(); iv > 0 {
		ht := time.NewTicker(iv)
		defer ht.Stop()
		healthC = ht.C
	}
	for {
		select {
		case <-a.stop:
			return
		case <-modelTick.C:
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := a.syncDBModels(ctx); err != nil {
				a.log.Warn("同步数据库模型失败", "err", err)
			}
			if err := a.syncAccessGroups(ctx); err != nil {
				a.log.Warn("同步模型访问组失败", "err", err)
			}
			if err := a.syncGuardrails(ctx); err != nil {
				a.log.Warn("同步数据库护栏失败", "err", err)
			}
			if err := a.syncPrompts(ctx); err != nil {
				a.log.Warn("同步数据库提示词失败", "err", err)
			}
			if err := a.syncPolicies(ctx); err != nil {
				a.log.Warn("同步护栏策略失败", "err", err)
			}
			cancel()
		case <-purgeTick.C:
			a.purge()
		case <-healthC:
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			a.runHealthChecks(ctx, true)
			cancel()
		}
	}
}

func (a *App) purge() {
	cfg := a.cfg.Load()
	var logsBefore, auditBefore time.Time
	if d := cfg.General.LogRetentionDays; d > 0 {
		logsBefore = time.Now().AddDate(0, 0, -d)
	}
	if d := cfg.General.AuditRetentionDays; d > 0 {
		auditBefore = time.Now().AddDate(0, 0, -d)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	if n, err := a.store.Purge(ctx, logsBefore, auditBefore); err != nil {
		a.log.Warn("清理过期日志失败", "err", err)
	} else if n > 0 {
		a.log.Info("已清理过期日志", "rows", n)
	}
	if d := cfg.General.RollupRetentionDays; d > 0 {
		if rs, ok := a.store.(core.ReportStore); ok {
			before := time.Now().In(a.loc).AddDate(0, 0, -d).Format("2006-01-02")
			if n, err := rs.PurgeRollups(ctx, before); err != nil {
				a.log.Warn("清理过期用量汇总失败", "err", err)
			} else if n > 0 {
				a.log.Info("已清理过期用量汇总", "rows", n, "before", before)
			}
		}
	}
}

// syncDBModels merges admin-defined models (stored encrypted in the DB) with config-file models into the router.
func (a *App) syncDBModels(ctx context.Context) error {
	recs, err := a.store.ListModels(ctx)
	if err != nil {
		return err
	}
	a.dbModelsMu.Lock()
	defer a.dbModelsMu.Unlock()
	cfg := a.cfg.Load()
	rt := a.loadRuntime(ctx) // runtime router settings and the credential store; see runtime.go
	var sig strings.Builder
	fmt.Fprintf(&sig, "%p|%s|", cfg, rt.sig)
	for _, r := range recs {
		fmt.Fprintf(&sig, "%s@%d|", r.ID, r.UpdatedAt.UnixMilli())
	}
	if sig.String() == a.dbModelSig {
		return nil
	}
	deps := append([]*core.Deployment(nil), cfg.Deployments...)
	index := map[string]*dbModel{}
	var autoRecs []*core.ModelRecord
	for i := range recs {
		r := &recs[i]
		if isAutoRouterRecord(r) { // a virtual model: never a deployment
			autoRecs = append(autoRecs, r)
			continue
		}
		d, mock, derr := a.deploymentFromRecord(cfg, r)
		if derr != nil {
			a.log.Warn("忽略无效的数据库模型", "id", r.ID, "model", r.ModelName, "err", derr)
			continue
		}
		deps = append(deps, d)
		index[d.ID] = &dbModel{rec: r, mock: mock}
	}
	a.dbModels.Store(&index)
	a.router.Update(a.effectiveRouter(cfg, rt), a.resolveCredentials(deps, rt))
	a.setAutoRouters(cfg, autoRecs)
	a.dbModelSig = sig.String()
	return nil
}

// dbModel is one admin-defined model as loaded into the router.
type dbModel struct {
	rec  *core.ModelRecord
	mock string // LiteLLM mock_response: answer locally instead of calling the upstream
}

func (a *App) dbModel(depID string) *dbModel {
	if m := a.dbModels.Load(); m != nil {
		return (*m)[depID]
	}
	return nil
}

func (a *App) deploymentFromRecord(cfg *config.Config, r *core.ModelRecord) (*core.Deployment, string, error) {
	p, info, mock, err := modelSpec(r.Params, r.Info)
	if err != nil {
		return nil, "", err
	}
	key, err := a.suite.Decrypt(p.APIKey)
	if err != nil {
		return nil, "", fmt.Errorf("解密 api_key 失败 (secret_key 是否变更?): %w", err)
	}
	if name, isRef := strings.CutPrefix(key, "os.environ/"); isRef {
		// The variable existed when the model was saved; if it is gone now (a replica started without it),
		// skip the model instead of calling the provider with an empty credential.
		if _, set := os.LookupEnv(name); !set {
			return nil, "", fmt.Errorf("api_key 引用的环境变量 %s 未设置", name)
		}
	}
	p.APIKey = envRefValue(key)
	if a.isSecretRef(key) { // secret manager reference: resolved now, the model is skipped when it cannot be (see secretrefs.go)
		if p.APIKey, err = a.resolveSecretRef(context.Background(), key); err != nil {
			return nil, "", fmt.Errorf("api_key 引用的密钥无法解析: %w", err)
		}
	}
	if _, cerr := a.openCloudParams(&p, nil); cerr != nil { // vertex_credentials / aws_*: stored encrypted (cloud_params.go)
		return nil, "", cerr
	}
	d, err := config.BuildDeployment(r.ModelName, p, info, &cfg.Router, cfg.General.USDToCNY)
	if err != nil {
		return nil, "", err
	}
	d.ID, d.Source = r.ID, "db"
	d.Blocked, _ = r.Info["blocked"].(bool)
	d.Guarded = !cfg.General.AllowLoopbackModelEndpoints
	return d, mock, nil
}

func remarshal(in any, out any) error {
	if in == nil {
		return nil
	}
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

// Reload re-reads the config file and applies what can change at runtime:
// model_list, router settings, guardrails and general policy flags. Listener, database, redis, cache and
// alerting channels need a restart.
func (a *App) Reload(ctx context.Context) error {
	cfg, err := config.Load(a.cfgPath)
	if err != nil {
		return err
	}
	eng, err := guardrail.New(cfg.Guardrails, nil)
	if err != nil {
		return fmt.Errorf("初始化内容护栏失败: %w", err)
	}
	old := a.cfg.Load()
	if cfg.General.MasterKey != old.General.MasterKey || cfg.General.SecretKey != old.General.SecretKey ||
		cfg.General.DatabaseURL != old.General.DatabaseURL || cfg.General.Crypto != old.General.Crypto {
		return errors.New("master_key / secret_key / database_url / crypto 的变更需要重启服务")
	}
	if err := a.setupJWT(cfg); err != nil {
		return err
	}
	a.cfg.Store(cfg)
	a.setFileGuardrails(eng) // keeps the guardrails registered at runtime
	if err := a.syncPolicies(ctx); err != nil {
		a.log.Warn("重载时同步护栏策略失败", "err", err)
	}
	a.applyPolicy(cfg)
	a.dbModelsMu.Lock()
	a.dbModelSig = ""
	a.dbModelsMu.Unlock()
	if err := a.syncDBModels(ctx); err != nil {
		rt := a.runtimeSnap()
		a.router.Update(a.effectiveRouter(cfg, rt), a.resolveCredentials(cfg.Deployments, rt))
		a.setAutoRouters(cfg, nil)
		a.log.Warn("重载时读取数据库模型失败", "err", err)
	}
	a.log.Info("配置已重载", "models", len(cfg.Deployments))
	return nil
}

// Serve starts the HTTP(S) listener and blocks until it stops.
func (a *App) Serve() error {
	cfg := a.cfg.Load()
	a.httpSrv = &http.Server{
		Addr:              net.JoinHostPort(cfg.Server.Host, strconv.Itoa(cfg.Server.Port)),
		Handler:           a.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       5 * time.Minute, // bounds slow request uploads; does not limit streaming responses
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
		ErrorLog:          slog.NewLogLogger(a.log.Handler(), slog.LevelWarn),
	}
	a.log.Info("stllm 网关已启动", "addr", a.httpSrv.Addr, "version", Version, "models", len(a.router.Groups()),
		"tls", cfg.Server.TLSCertFile != "")
	var err error
	if cfg.Server.TLSCertFile != "" {
		err = a.httpSrv.ListenAndServeTLS(cfg.Server.TLSCertFile, cfg.Server.TLSKeyFile)
	} else {
		err = a.httpSrv.ListenAndServe()
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Shutdown drains in-flight requests (including streams) then flushes billing records.
func (a *App) Shutdown(ctx context.Context) error {
	a.draining.Store(true)
	a.shutdownRealtime(ctx) // hijacked WebSocket sessions are not http.Server's to drain; see realtime.go
	var first error
	if a.httpSrv != nil {
		if err := a.httpSrv.Shutdown(ctx); err != nil {
			first = err
			_ = a.httpSrv.Close()
		}
	}
	a.stopOnce.Do(func() { close(a.stop) })
	a.bg.Wait()
	flushCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := a.recorder.Close(flushCtx); err != nil && first == nil {
		first = err
	}
	_ = a.alerter.Close(flushCtx)
	a.closeJWT()
	a.auth.Close()
	a.upstream.Close()
	a.closeExtensions()
	_ = a.limiter.Close()
	if a.cache != nil {
		_ = a.cache.Close()
	}
	if err := a.store.Close(); err != nil && first == nil {
		first = err
	}
	return first
}

// ---------- HTTP plumbing ----------

type ctxKey int

const (
	ctxReqID ctxKey = iota
	ctxClientIP
)

func newID(prefix string) string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return prefix + hex.EncodeToString(b[:])
}

func reqID(r *http.Request) string {
	if v, ok := r.Context().Value(ctxReqID).(string); ok {
		return v
	}
	return ""
}

func clientIP(r *http.Request) string {
	if v, ok := r.Context().Value(ctxClientIP).(string); ok {
		return v
	}
	return ""
}

func sanitizeID(s string) string {
	if len(s) == 0 || len(s) > 64 {
		return ""
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return ""
		}
	}
	return s
}

// Handler builds the full route table.
func (a *App) Handler() http.Handler {
	mux := newRouteMux()

	// data plane: every route is available with and without the /v1 prefix
	llm := func(path string, h http.HandlerFunc) {
		mux.HandleFunc("POST /v1"+path, h)
		mux.HandleFunc("POST "+path, h)
	}
	llm("/chat/completions", a.handleChat(core.FormatOpenAI))
	llm("/messages", a.handleChat(core.FormatAnthropic))
	llm("/messages/count_tokens", a.handleCountTokens)
	llm("/completions", a.handleGeneric(core.EndpointCompletions))
	llm("/embeddings", a.handleGeneric(core.EndpointEmbeddings))
	llm("/images/generations", a.handleGeneric(core.EndpointImages))
	llm("/images/edits", a.handleImageEdit) // multipart; see images_edit.go
	llm("/rerank", a.handleGeneric(core.EndpointRerank))
	mux.HandleFunc("POST /v2/rerank", a.handleGeneric(core.EndpointRerank)) // Cohere's v2 path (LiteLLM serves it too)
	llm("/audio/speech", a.handleGeneric(core.EndpointSpeech))
	llm("/audio/transcriptions", a.handleGeneric(core.EndpointTranscription))
	mux.HandleFunc("GET /v1/models", a.handleModels)
	mux.HandleFunc("GET /models", a.handleModels)
	// Azure OpenAI SDK shape: /openai/deployments/{model}/chat/completions
	mux.HandleFunc("POST /openai/deployments/{deployment}/chat/completions", a.handleChat(core.FormatOpenAI))
	mux.HandleFunc("POST /openai/deployments/{deployment}/embeddings", a.handleGeneric(core.EndpointEmbeddings))
	a.registerExtensions(mux)   // /responses, /files, /batches
	a.registerObjectAPIs(mux)   // /videos, /vector_stores, /fine_tuning, /assistants, /threads, /containers, /moderations ... (objects_routes.go)
	a.registerPassthrough(mux)  // vendor pass-through: /gemini, /vertex_ai, /bedrock, /anthropic, /openai, /azure (passthrough.go)
	a.registerGoogleNative(mux) // Gemini API shape at the root: /v1beta/models/{model}:generateContent ... (google_native.go)
	a.registerRealtime(mux)     // OpenAI Realtime API: /v1/realtime (WebSocket), client_secrets, calls (realtime.go)
	a.registerMCP(mux)          // /mcp, /mcp-rest, /v1/mcp/* (MCP gateway)

	// health
	mux.HandleFunc("GET /health/liveliness", a.handleLive)
	mux.HandleFunc("GET /health/liveness", a.handleLive)
	mux.HandleFunc("GET /health/readiness", a.handleReady)
	mux.HandleFunc("GET /health/readiness/details", a.handleReadyDetails)

	a.registerAdmin(mux)
	a.registerConsoleUsers(mux)
	if !a.cfg.Load().Server.DisableUI {
		a.registerSSO(mux)
		a.registerUI(mux)
	}
	a.routes.Store(&mux.routes)
	return a.middleware(a.mcpPathAlias(mux)) // mcpPathAlias: LiteLLM's /<server>/mcp spelling, only for paths no route owns
}

func (a *App) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfg := a.cfg.Load()
		// The request id keys billing rows (exactly-once), so it is always generated here: a client-chosen id
		// would let a caller collapse many requests into one charge. The client's own id is only echoed back.
		id := newID("req-")
		if cid := sanitizeID(r.Header.Get("X-Request-Id")); cid != "" {
			w.Header().Set("X-Client-Request-Id", cid)
		}
		ip := secure.ClientIP(r, a.trusted)
		ctx := context.WithValue(r.Context(), ctxReqID, id)
		ctx = context.WithValue(ctx, ctxClientIP, ip)
		ctx = a.withTeamHint(ctx, r)
		r = r.WithContext(ctx)
		h := w.Header()
		h.Set("X-Request-Id", id)
		h.Set("X-Content-Type-Options", "nosniff")
		if cfg.Server.RequireHTTPS && a.enforceHTTPS(w, r) { // plain-http client behind a trusted proxy: see https.go
			return
		}

		if origin := r.Header.Get("Origin"); origin != "" && corsAllowed(cfg.Server.CORSOrigins, origin) {
			h.Set("Access-Control-Allow-Origin", origin)
			h.Add("Vary", "Origin")
			h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Api-Key, Api-Key, Anthropic-Version, Anthropic-Beta, X-Request-Id")
			h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			h.Set("Access-Control-Expose-Headers", "X-Request-Id, X-Stllm-Cache, X-Stllm-Model-Group, X-Stllm-Response-Cost")
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		defer func() {
			if rec := recover(); rec != nil {
				if rec == http.ErrAbortHandler {
					panic(rec)
				}
				a.log.Error("panic in handler", "request_id", id, "path", r.URL.Path, "panic", fmt.Sprint(rec), "stack", string(debug.Stack()))
				writeErr(w, r, core.ErrInternal("网关内部错误", nil), core.FormatOpenAI)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func corsAllowed(list []string, origin string) bool {
	for _, o := range list {
		if o == "*" || strings.EqualFold(o, origin) {
			return true
		}
	}
	return false
}

// bearer extracts the API key from the common header shapes (OpenAI, Anthropic, Azure SDKs).
func bearer(r *http.Request) string {
	if v := r.Header.Get("Authorization"); v != "" {
		if len(v) > 7 && strings.EqualFold(v[:7], "Bearer ") {
			return strings.TrimSpace(v[7:])
		}
		return strings.TrimSpace(v)
	}
	if v := r.Header.Get("X-Api-Key"); v != "" {
		return v
	}
	return r.Header.Get("Api-Key")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(w, `{"error":{"message":"encode error"}}`, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func writeRaw(w http.ResponseWriter, status int, contentType string, body []byte) {
	if contentType == "" {
		contentType = "application/json; charset=utf-8"
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// writeErr renders an error in the client's wire format. Internal causes are logged, never returned.
func writeErr(w http.ResponseWriter, r *http.Request, e *core.Error, format string) {
	status := e.Status
	if status < 400 || status > 599 {
		status = 500
	}
	if e.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(int((e.RetryAfter+time.Second-1)/time.Second)))
	}
	body := e.OpenAIBody()
	switch format {
	case core.FormatAnthropic:
		body = e.AnthropicBody()
	case core.FormatGemini, core.FormatBedrock: // vendor pass-through routes answer in the vendor's error shape
		body = vendorErrorBody(w, e, format)
	}
	writeRaw(w, status, "", body)
}

// handleLive answers the liveness probe with LiteLLM's body ("I'm alive!") so existing probes that match on it keep working.
func (a *App) handleLive(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, 200, "I'm alive!")
}

// readiness reports the gateway status in LiteLLM's vocabulary: status "healthy", db "connected" | "Not connected".
func (a *App) readiness(r *http.Request) (int, map[string]any) {
	if a.draining.Load() {
		return 503, map[string]any{"status": "draining"}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	db, status, code := "connected", "healthy", 200
	if a.store.Ping(ctx) != nil {
		db = "Not connected"
		if !*a.cfg.Load().General.AllowOnDBUnavailable {
			status, code = "unhealthy", 503
		}
	}
	return code, map[string]any{"status": status, "db": db}
}

// handleReady is the unauthenticated readiness probe: status only, no version or topology details.
func (a *App) handleReady(w http.ResponseWriter, r *http.Request) {
	code, body := a.readiness(r)
	writeJSON(w, code, body)
}

// handleReadyDetails adds diagnostics for authenticated callers (LiteLLM: /health/readiness/details).
// litellm_version carries the stllm version; the field name is kept for dashboards built against LiteLLM.
func (a *App) handleReadyDetails(w http.ResponseWriter, r *http.Request) {
	if _, err := a.authenticate(r); err != nil {
		writeErr(w, r, err, core.FormatOpenAI)
		return
	}
	code, body := a.readiness(r)
	cfg := a.cfg.Load()
	body["version"], body["litellm_version"] = Version, Version
	body["uptime_seconds"] = int(time.Since(a.started).Seconds())
	body["cache"] = nil
	if cfg.Cache.Enabled {
		body["cache"] = cfg.Cache.Backend
	}
	writeJSON(w, code, body)
}

// ShutdownTimeout is the configured graceful drain period.
func (a *App) ShutdownTimeout() time.Duration { return a.cfg.Load().Server.ShutdownTimeout.D() }
