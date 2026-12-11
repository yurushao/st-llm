// Package config defines the YAML schema, loads it, resolves secrets from the environment and validates it.
package config

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"stllm/internal/autoroute"
	"stllm/internal/core"
	"stllm/internal/preset"
	"stllm/internal/secretmgr"
)

// Duration accepts "30s"/"5m"/"1h" strings or a bare number of seconds.
type Duration time.Duration

func (d Duration) D() time.Duration { return time.Duration(d) }

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	s := strings.TrimSpace(n.Value)
	if s == "" {
		*d = 0
		return nil
	}
	if v, err := time.ParseDuration(s); err == nil {
		*d = Duration(v)
		return nil
	}
	var secs float64
	if _, err := fmt.Sscanf(s, "%g", &secs); err == nil {
		*d = Duration(time.Duration(secs * float64(time.Second)))
		return nil
	}
	return fmt.Errorf("line %d: 无法解析时长 %q (示例: 30s, 5m, 1h)", n.Line, s)
}

func (d Duration) MarshalYAML() (any, error) { return time.Duration(d).String(), nil }

// UnmarshalJSON accepts the same forms as YAML (used for models added through the admin API).
func (d *Duration) UnmarshalJSON(b []byte) error {
	return d.UnmarshalYAML(&yaml.Node{Kind: yaml.ScalarNode, Value: strings.Trim(string(b), `"`)})
}

func (d Duration) MarshalJSON() ([]byte, error) {
	return []byte(`"` + time.Duration(d).String() + `"`), nil
}

type Config struct {
	Server      Server             `yaml:"server"`
	General     General            `yaml:"general"`
	ModelList   []ModelEntry       `yaml:"model_list"`
	Router      Router             `yaml:"router"`
	Cache       Cache              `yaml:"cache"`
	RateLimit   RateLimit          `yaml:"rate_limit"`
	Guardrails  []Guardrail        `yaml:"guardrails"`
	Policies    map[string]Policy  `yaml:"policies"`           // guardrail policies (see policies.go)
	PolicyBinds []PolicyAttachment `yaml:"policy_attachments"` // where the policies apply
	Alerting    Alerting           `yaml:"alerting"`
	Logging     Logging            `yaml:"logging"`
	JWTAuth     JWTAuth            `yaml:"jwt_auth"`     // enterprise SSO: JWT bearer auth + OIDC console login (see jwt.go)
	Queue       Queue              `yaml:"queue"`        // request queue behind /queue/chat/completions
	Deployments []*core.Deployment `yaml:"-"`            // built from ModelList by Load
	MCPServers  []MCPServer        `yaml:"mcp_servers"`  // upstream MCP servers behind the MCP gateway (see mcp.go)
	MCP         MCPSettings        `yaml:"mcp_settings"` // MCP gateway tuning (see mcp.go)
	AutoRouters []*autoroute.Spec  `yaml:"-"`            // model_list entries whose model is "auto_router/..." (see autoroute.go)
	OTel        OTel               `yaml:"otel"`         // OpenTelemetry OTLP/HTTP export (see otel.go)
	Realtime    Realtime           `yaml:"realtime"`     // OpenAI Realtime API surface (see dataplane.go)
	// VectorStores: gateway-managed vector stores on self-hosted vector databases (see vectorstores.go).
	VectorStores VectorStores `yaml:"vector_stores"`
	// Secrets resolves secret manager references (secret_managers:, see secrets.go); nil when none is declared.
	// SecretsVersion is its version when this config was resolved (a later change triggers a reload).
	Secrets        *secretmgr.Registry `yaml:"-"`
	SecretsVersion uint64              `yaml:"-"`
}

type Server struct {
	Host            string   `yaml:"host"`
	Port            int      `yaml:"port"`
	TLSCertFile     string   `yaml:"tls_cert_file"`
	TLSKeyFile      string   `yaml:"tls_key_file"`
	MaxBodyMB       int      `yaml:"max_body_mb"`       // request body cap, default 32
	MaxUploadMB     int      `yaml:"max_upload_mb"`     // POST /v1/files body cap (streamed, never buffered), default 512
	ShutdownTimeout Duration `yaml:"shutdown_timeout"`  // graceful drain, default 30s
	AdminAllowedIPs []string `yaml:"admin_allowed_ips"` // CIDRs/IPs allowed to call management API + UI; empty = all
	TrustedProxies  []string `yaml:"trusted_proxies"`   // CIDRs whose X-Forwarded-For is trusted
	// RequireHTTPS refuses requests a trusted proxy reports as having reached it over plain http
	// (X-Forwarded-Proto / Cf-Visitor / Forwarded) and adds HSTS to https responses; see internal/server/https.go.
	RequireHTTPS bool     `yaml:"require_https"`
	CORSOrigins  []string `yaml:"cors_origins"`
	Timezone     string   `yaml:"timezone"` // default Asia/Shanghai
	DisableUI    bool     `yaml:"disable_ui"`
	// AuthFailLimit throttles repeated invalid credentials on the data plane: after this many failed
	// authentications from one client IP within 5 minutes the IP gets 429 + Retry-After for AuthFailLockout.
	// Default 100 (high enough that a whole office behind one NAT address is not locked out by a few
	// misconfigured clients); negative disables the throttle.
	AuthFailLimit   int      `yaml:"auth_fail_limit"`
	AuthFailLockout Duration `yaml:"auth_fail_lockout"` // default 60s
}

type General struct {
	MasterKey          string  `yaml:"master_key"`
	SecretKey          string  `yaml:"secret_key"`   // encrypts provider keys at rest + peppers key hashes; defaults to master_key
	Crypto             string  `yaml:"crypto"`       // "standard" (SHA-256 + AES-256-GCM) | "gm" (SM3 + SM4-GCM)
	DatabaseURL        string  `yaml:"database_url"` // sqlite://./data/stllm.db | postgres://... | mysql://...
	RedisURL           string  `yaml:"redis_url"`
	StorePrompts       bool    `yaml:"store_prompts"`        // persist request/response bodies in spend logs
	MaxPromptLogKB     int     `yaml:"max_prompt_log_kb"`    // truncate stored bodies, default 64
	LogRetentionDays   int     `yaml:"log_retention_days"`   // default 90, 0 = keep forever
	AuditRetentionDays int     `yaml:"audit_retention_days"` // default 180
	USDToCNY           float64 `yaml:"usd_to_cny"`           // default 7.2
	DataResidency      string  `yaml:"data_residency"`       // "" | "cn_only": never route to RegionGlobal deployments
	// AllowOnDBUnavailable keeps serving already-cached keys when the database is down.
	AllowOnDBUnavailable *bool    `yaml:"allow_requests_on_db_unavailable"`
	AuthCacheTTL         Duration `yaml:"auth_cache_ttl"` // default 5s
	// AllowLoopbackModelEndpoints lets models added through the admin API point at loopback/link-local addresses.
	// Off by default (SSRF protection); config-file models are never restricted.
	AllowLoopbackModelEndpoints bool `yaml:"allow_loopback_model_endpoints"`
	// Switches of the vendor-shaped client surfaces (pass-through, Google-native); see dataplane.go.
	DataPlaneExt `yaml:",inline"`
	// DefaultBatchModel is the model group used by /v1/files and /v1/batches when the request names no target
	// (model / target_model_names / custom_llm_provider).
	DefaultBatchModel string `yaml:"default_batch_model"`
	// DefaultObjectModel is the model group whose deployment receives the model-less calls of the object APIs
	// (vector stores, threads, containers) when the request names no target; default: default_batch_model,
	// then the first model group the caller may use that is served by an `openai` deployment (LiteLLM's default
	// provider for these APIs).
	DefaultObjectModel string `yaml:"default_object_model"`
	// ObjectPollInterval is how often the gateway itself polls unfinished video jobs, fine-tuning jobs and
	// assistant runs so they are billed even when the client never polls. Default 30s.
	ObjectPollInterval Duration `yaml:"object_poll_interval"`
	// ModerationModel is the model group used by /v1/moderations when the request names no model (LiteLLM:
	// general_settings.moderation_model).
	ModerationModel string `yaml:"moderation_model"`
	// DataDir holds gateway-owned local files (upload spool).
	// Default: the directory of the SQLite database, else ./data.
	DataDir string `yaml:"data_dir"`
	// ResponsesStoreTTL is how long bridged /v1/responses conversations stay addressable through
	// previous_response_id and GET /v1/responses/{id}. Default 24h.
	ResponsesStoreTTL Duration `yaml:"responses_store_ttl"`
	// UserBudgetAppliesToTeamKeys decides what a user's personal max_budget covers. false (default, LiteLLM's
	// behaviour): only the user's personal keys; a key that belongs to a team is governed by the team budget
	// and the member's budget inside that team, and its spend is not counted against the user's personal
	// spend. true: every key the user owns counts against, and is limited by, the personal budget as well.
	UserBudgetAppliesToTeamKeys bool `yaml:"user_budget_applies_to_team_keys"`
	// AutoCreateCustomers creates a customer record the first time a request that cost something names an
	// undeclared end user (`user` field / customer headers), so /customer/info reports its spend (LiteLLM's
	// behaviour). Default true. The `user` value is chosen by the caller, so creation is capped:
	// AutoCreateCustomersMax bounds the total number of customer records beyond which nothing is
	// auto-created (default 100000), AutoCreateCustomersPerKeyHourly the new customers one key may cause
	// per hour (default 1000). Requests beyond a cap are served and logged as usual; only the record is skipped.
	AutoCreateCustomers             *bool `yaml:"auto_create_customers"`
	AutoCreateCustomersMax          int   `yaml:"auto_create_customers_max"`
	AutoCreateCustomersPerKeyHourly int   `yaml:"auto_create_customers_per_key_hourly"`
	// RollupRetentionDays is how long the daily spend rollup (daily activity / tag / customer reports) is
	// kept. Default 400; negative keeps it forever. It is independent of log_retention_days.
	RollupRetentionDays int `yaml:"rollup_retention_days"`
}

type ModelEntry struct {
	ModelName     string       `yaml:"model_name"`
	Params        ModelParams  `yaml:"params"`
	LitellmParams *ModelParams `yaml:"litellm_params"` // accepted for LiteLLM config compatibility
	ModelInfo     ModelInfo    `yaml:"model_info"`
}

type ModelParams struct {
	Model      string `yaml:"model" json:"model"` // "provider/upstream-model"
	APIKey     string `yaml:"api_key" json:"api_key"`
	APIBase    string `yaml:"api_base" json:"api_base"`
	APIVersion string `yaml:"api_version" json:"api_version"`
	Format     string `yaml:"format" json:"format"` // override wire format
	Region     string `yaml:"region" json:"region"`
	// Weight is the simple-shuffle weight (default 1). An explicit 0 makes the deployment backup-only: it is
	// never picked while a deployment with a positive weight is available (LiteLLM semantics).
	Weight *int `yaml:"weight" json:"weight"`
	// CooldownTime overrides router.cooldown_time for this deployment; an explicit 0 means it is never
	// cooled down for failures (LiteLLM: litellm_params.cooldown_time).
	CooldownTime *Duration `yaml:"cooldown_time" json:"cooldown_time"`
	// DefaultKeyRPM / DefaultKeyTPM limit what each key may send to this model group per minute, on top of
	// the key's own limits. Requests through a model alias count against the same per-key bucket.
	DefaultKeyRPM int64             `yaml:"default_api_key_rpm_limit" json:"default_api_key_rpm_limit"`
	DefaultKeyTPM int64             `yaml:"default_api_key_tpm_limit" json:"default_api_key_tpm_limit"`
	Order         int               `yaml:"order" json:"order"`
	RPM           int64             `yaml:"rpm" json:"rpm"`
	TPM           int64             `yaml:"tpm" json:"tpm"`
	MaxParallel   int               `yaml:"max_parallel_requests" json:"max_parallel_requests"`
	Timeout       Duration          `yaml:"timeout" json:"timeout"`
	StreamIdle    Duration          `yaml:"stream_idle_timeout" json:"stream_idle_timeout"`
	Proxy         string            `yaml:"proxy" json:"proxy"`
	Headers       map[string]string `yaml:"headers" json:"headers"`
	ExtraBody     map[string]any    `yaml:"extra_body" json:"extra_body"`
	DropParams    []string          `yaml:"drop_params" json:"drop_params"`
	StreamUsage   *bool             `yaml:"stream_usage" json:"stream_usage"`
	SkipTLSVerify bool              `yaml:"skip_tls_verify" json:"skip_tls_verify"`
	// ResponsesAPI overrides the provider preset: true = forward /v1/responses natively, false = bridge to chat.
	ResponsesAPI *bool `yaml:"responses_api" json:"responses_api"`
	// CredentialName names an entry of the credential store (POST /credentials) that supplies api_key and,
	// when set there, api_base / api_version. LitellmCredentialName is LiteLLM's name for the same field.
	CredentialName        string `yaml:"credential_name" json:"credential_name"`
	LitellmCredentialName string `yaml:"litellm_credential_name" json:"litellm_credential_name"`
	// Settings of an auto-router entry (model: auto_router/...); see autoroute.go.
	AutoRouterParams `yaml:",inline"`
	// Settings of the native cloud adapters (vertex_ai/..., bedrock/...); see cloud.go.
	CloudModelParams `yaml:",inline"`
}

type ModelInfo struct {
	Mode         string `yaml:"mode" json:"mode"`
	core.Pricing `yaml:",inline"`
	// LiteLLM-style per-token USD prices, converted when the per-mtok fields are empty.
	InputCostPerToken  float64  `yaml:"input_cost_per_token" json:"input_cost_per_token"`
	OutputCostPerToken float64  `yaml:"output_cost_per_token" json:"output_cost_per_token"`
	MaxInputTokens     int      `yaml:"max_input_tokens" json:"max_input_tokens"`
	MaxOutputTokens    int      `yaml:"max_output_tokens" json:"max_output_tokens"`
	Tags               []string `yaml:"tags" json:"tags"`
	// AccessGroups names the model access groups this deployment belongs to (LiteLLM: model_info.access_groups).
	// A key or team whose `models` lists a group name may call every model group that has a deployment in it.
	AccessGroups []string `yaml:"access_groups" json:"access_groups"`
	// AllowedFails overrides router.allowed_fails for this deployment (0 = cool down on the first failure).
	AllowedFails *int `yaml:"allowed_fails" json:"allowed_fails"`
	// AllowedFailsPolicy sets it per error class (LiteLLM names): TimeoutErrorAllowedFails,
	// InternalServerErrorAllowedFails, RateLimitErrorAllowedFails, AuthenticationErrorAllowedFails,
	// BadRequestErrorAllowedFails, ContentPolicyViolationErrorAllowedFails.
	AllowedFailsPolicy map[string]int `yaml:"allowed_fails_policy" json:"allowed_fails_policy"`
	// Endpoint gating and Realtime audio prices; see endpoints.go.
	EndpointInfo `yaml:",inline"`
	// LiteLLM's price names of the object-style endpoints (videos); see objects.go.
	ObjectInfo `yaml:",inline"`
}

type Router struct {
	// simple-shuffle | least-busy | latency-based-routing | usage-based-routing | cost-based-routing
	Strategy               string              `yaml:"routing_strategy"`
	NumRetries             int                 `yaml:"num_retries"`         // retries within one model group, default 2
	RetryBackoff           Duration            `yaml:"retry_backoff"`       // base backoff (exponential + jitter), default 200ms
	MaxRetryBackoff        Duration            `yaml:"max_retry_backoff"`   // default 3s
	Timeout                Duration            `yaml:"timeout"`             // default per-deployment timeout, default 600s
	StreamIdle             Duration            `yaml:"stream_idle_timeout"` // default 120s
	AllowedFails           int                 `yaml:"allowed_fails"`       // failures per minute before cooldown, default 3
	CooldownTime           Duration            `yaml:"cooldown_time"`       // default 30s
	Fallbacks              map[string][]string `yaml:"fallbacks"`
	ContextWindowFallbacks map[string][]string `yaml:"context_window_fallbacks"`
	ContentPolicyFallbacks map[string][]string `yaml:"content_policy_fallbacks"`
	DefaultFallbacks       []string            `yaml:"default_fallbacks"`
	ModelAliases           map[string]string   `yaml:"model_aliases"`
	HealthCheckInterval    Duration            `yaml:"health_check_interval"` // 0 = disabled
	// TimeoutStatus is the HTTP status clients get when the upstream timed out: 504 (default, the accurate
	// gateway status) or 408 (what LiteLLM answers). OpenAI/Anthropic SDKs retry both.
	TimeoutStatus int `yaml:"timeout_status"`
	// ConnectErrorStatus is the HTTP status clients get when the upstream could not be reached at all (DNS,
	// refused / reset connection, TLS failure: no HTTP response was received): 502 (default, Bad Gateway) or
	// 500 (what LiteLLM answers for its APIConnectionError). An upstream's own 5xx answer is never rewritten.
	ConnectErrorStatus int `yaml:"connect_error_status"`
	// EnableTagFiltering turns on tag-based routing for every request: a request carrying tags is only
	// served by deployments (model_info.tags) with a matching tag or tagged "default"; see README.
	// A key can switch it on for itself through its router_settings.
	EnableTagFiltering bool `yaml:"enable_tag_filtering"`
	// TagFilteringMatchAny: true (default) = any common tag matches; false = the deployment must carry
	// every tag of the request.
	TagFilteringMatchAny *bool `yaml:"tag_filtering_match_any"`
	// RetryAfter is the minimum number of seconds to wait before retrying a deployment that was already tried
	// in the same request (LiteLLM: router_settings.retry_after). 0 = no minimum (exponential backoff only).
	RetryAfter int `yaml:"retry_after"`
	// HealthCheckSpendLogs controls whether health probes (GET /health and the background checker) are written
	// to the spend log under the service account "litellm-internal-health-check". Default true.
	HealthCheckSpendLogs *bool `yaml:"health_check_spend_logs"`

	// Keys lists the settings the configuration file sets explicitly (YAML key names under `router:`); those
	// are owned by the file and cannot be changed through the runtime settings API. Filled by Parse.
	Keys map[string]bool `yaml:"-"`
}

// Queue bounds the in-process request queue behind POST /queue/chat/completions: requests that find no
// deployment capacity (every deployment of the model group cooling down, at its rpm/tpm/parallel limit, or
// answering 429) wait there instead of failing, most urgent priority first.
type Queue struct {
	MaxSize   int      `yaml:"max_size"`    // waiting requests across all model groups, default 1000
	MaxPerKey int      `yaml:"max_per_key"` // waiting requests of one key, default 100
	MaxWait   Duration `yaml:"max_wait"`    // longest time one request may wait, default 60s
}

type Cache struct {
	Enabled     bool     `yaml:"enabled"`
	Backend     string   `yaml:"backend"`       // memory | redis
	TTL         Duration `yaml:"ttl"`           // default 1h
	MaxEntries  int      `yaml:"max_entries"`   // memory backend, default 10000
	MaxEntryKB  int      `yaml:"max_entry_kb"`  // skip caching larger responses, default 512
	MaxMemoryMB int      `yaml:"max_memory_mb"` // memory backend byte cap, default 256
	Scope       string   `yaml:"scope"`         // global | team | key (default key: no cross-tenant leakage)
	// Semantic is the opt-in semantic (embedding similarity) cache; see cache_semantic.go.
	Semantic CacheSemantic `yaml:"semantic"`
}

type RateLimit struct {
	Backend string `yaml:"backend"` // memory | redis
	// Algorithm selects the RPM / TPM window: "sliding" (default; sliding-window counter, no burst across a
	// window boundary) or "fixed" (LiteLLM-compatible: a 60s window per scope that opens at its first request;
	// allows up to 2x the limit across a boundary). Not reloadable; all replicas must use the same value.
	Algorithm  string `yaml:"algorithm"`
	DefaultRPM int64  `yaml:"default_key_rpm"`
	DefaultTPM int64  `yaml:"default_key_tpm"`
	GlobalRPM  int64  `yaml:"global_rpm"` // whole-gateway protection
	// FailOpen controls behaviour when the redis backend errors: true falls back to per-instance memory limits.
	FailOpen *bool `yaml:"fail_open"`
}

type Guardrail struct {
	Name         string             `yaml:"name"`
	Type         string             `yaml:"type"`       // pii | keyword | regex | webhook
	Stage        string             `yaml:"stage"`      // input | output | both (default input)
	Action       string             `yaml:"action"`     // block | mask | log (default block; pii default mask)
	DefaultOn    *bool              `yaml:"default_on"` // default true; false = only for keys that list it
	Entities     []string           `yaml:"entities"`   // pii: phone, id_card, bank_card, email, ipv4, passport, credit_code, license_plate, api_key
	Keywords     []string           `yaml:"keywords"`
	KeywordFiles []string           `yaml:"keyword_files"` // one keyword per line, '#' comments
	Patterns     []GuardrailPattern `yaml:"patterns"`
	Webhook      GuardrailWebhook   `yaml:"webhook"`
	// Third-party providers (type: aliyun_text_moderation | tencent_text_moderation | presidio |
	// openai_moderation); see guardrail_providers.go.
	Aliyun           GuardrailAliyun           `yaml:"aliyun"`
	Tencent          GuardrailTencent          `yaml:"tencent"`
	Presidio         GuardrailPresidio         `yaml:"presidio"`
	OpenAIModeration GuardrailOpenAIModeration `yaml:"openai_moderation"`
	Bedrock          GuardrailBedrock          `yaml:"bedrock"` // type: bedrock (Amazon Bedrock Guardrails)
	// Built-in agent controls (type: tool_permission | block_code_execution); see guardrail_builtin.go.
	GuardrailToolPermission `yaml:",inline"`
	GuardrailCodeExecution  `yaml:",inline"`
	GuardrailCustomCode     `yaml:",inline"` // type: custom_code
	// Prompt-injection detection (type: prompt_injection) and decode-before-inspect; see guardrail_injection.go.
	GuardrailInjection `yaml:",inline"`
}

type GuardrailPattern struct {
	Name  string `yaml:"name"`
	Regex string `yaml:"regex"`
}

type GuardrailWebhook struct {
	URL      string            `yaml:"url"`
	Headers  map[string]string `yaml:"headers"`
	Timeout  Duration          `yaml:"timeout"`   // default 3s
	FailOpen bool              `yaml:"fail_open"` // allow the request when the webhook errors
}

type Alerting struct {
	Channels         []AlertChannel `yaml:"channels"`
	BudgetThresholds []float64      `yaml:"budget_thresholds"` // default [0.8, 1.0]
	DedupeInterval   Duration       `yaml:"dedupe_interval"`   // default 10m
	Events           []string       `yaml:"events"`            // empty = all: budget, cooldown, failure, guardrail, system
}

type AlertChannel struct {
	Type    string            `yaml:"type"` // feishu | dingtalk | wecom | webhook
	URL     string            `yaml:"url"`
	Secret  string            `yaml:"secret"` // 飞书/钉钉 加签密钥
	Headers map[string]string `yaml:"headers"`
}

type Logging struct {
	Level     string     `yaml:"level"`  // debug | info | warn | error
	Format    string     `yaml:"format"` // json | text
	Callbacks []Callback `yaml:"callbacks"`
	// MetricsPerKey additionally exports LiteLLM-compatible litellm_* Prometheus families with one series per
	// key / team / user / model (hashed_api_key, api_key_alias, team ...). Read at startup only.
	MetricsPerKey bool `yaml:"metrics_per_key"`
	// MetricsMaxSeries caps the distinct label sets of each litellm_* family; label sets beyond it are folded
	// into one "other" series. 0 = default (2000). Read at startup only.
	MetricsMaxSeries int `yaml:"metrics_max_series"`
}

// Bounds of logging.metrics_max_series.
const (
	DefaultMetricsMaxSeries = 2000
	MaxMetricsMaxSeries     = 1_000_000
)

type Callback struct {
	Type          string            `yaml:"type"` // webhook | file | langfuse | s3 | aliyun_sls | datadog | elasticsearch | opensearch | kafka
	URL           string            `yaml:"url"`  // webhook
	Headers       map[string]string `yaml:"headers"`
	Path          string            `yaml:"path"` // file (JSONL, rotated by size)
	MaxSizeMB     int               `yaml:"max_size_mb"`
	Host          string            `yaml:"host"` // langfuse
	PublicKey     string            `yaml:"public_key"`
	SecretKey     string            `yaml:"secret_key"`
	BatchSize     int               `yaml:"batch_size"`
	FlushInterval Duration          `yaml:"flush_interval"`
	// langfuse_otel (Langfuse through its OTLP endpoint): host + public_key / secret_key (HTTP Basic), or
	// secret_key + project_id (Bearer). CaptureContent sends prompts and completions (already masked).
	ProjectID      string `yaml:"project_id"`
	CaptureContent bool   `yaml:"capture_content"`

	// Object storage / log service / search sinks (s3 | aliyun_sls | datadog | elasticsearch | opensearch).
	// SecretKey above doubles as the S3 / SLS secret access key. See internal/observe/sink_*.go.
	Endpoint      string   `yaml:"endpoint"`       // s3: custom endpoint (OSS / COS / MinIO); aliyun_sls: region endpoint; elasticsearch: base URL
	Region        string   `yaml:"region"`         // s3 signing region (default us-east-1)
	Bucket        string   `yaml:"bucket"`         // s3
	Prefix        string   `yaml:"prefix"`         // s3 object key prefix
	AccessKey     string   `yaml:"access_key"`     // s3 / aliyun_sls access key id
	SessionToken  string   `yaml:"session_token"`  // s3 / aliyun_sls STS token (optional)
	PathStyle     *bool    `yaml:"path_style"`     // s3: true = endpoint/bucket/key, false = bucket.endpoint/key
	SSE           string   `yaml:"sse"`            // s3: x-amz-server-side-encryption value (AES256 | aws:kms)
	SSEKMSKeyID   string   `yaml:"sse_kms_key_id"` // s3: KMS key for sse: aws:kms
	MaxBufferMB   int      `yaml:"max_buffer_mb"`  // s3: cap on not-yet-uploaded compressed data, default 64
	Project       string   `yaml:"project"`        // aliyun_sls
	Logstore      string   `yaml:"logstore"`       // aliyun_sls
	Topic         string   `yaml:"topic"`          // aliyun_sls
	Source        string   `yaml:"source"`         // aliyun_sls / datadog (ddsource)
	APIKey        string   `yaml:"api_key"`        // datadog DD-API-KEY; elasticsearch API key ("Authorization: ApiKey ...")
	Site          string   `yaml:"site"`           // datadog site, e.g. datadoghq.com, datadoghq.eu, us5.datadoghq.com
	Service       string   `yaml:"service"`        // datadog service
	Tags          []string `yaml:"tags"`           // datadog ddtags
	Index         string   `yaml:"index"`          // elasticsearch index pattern, strftime %Y %m %d %H (default stllm-logs-%Y.%m.%d)
	Username      string   `yaml:"username"`       // elasticsearch basic auth
	Password      string   `yaml:"password"`       // elasticsearch basic auth
	SkipTLSVerify bool     `yaml:"skip_tls_verify"`
	CAFile        string   `yaml:"ca_file"`  // PEM bundle trusted in addition to the system roots
	Compress      *bool    `yaml:"compress"` // gzip request bodies where optional (default true)

	// kafka (internal/observe/sink_kafka.go). Topic, Username / Password (SASL), CAFile, SkipTLSVerify, Compress
	// (gzip), MaxBufferMB, FlushInterval (linger) and BatchSize (KiB per partition batch) above are reused.
	Brokers       []string `yaml:"brokers"`        // bootstrap host:port list
	Acks          string   `yaml:"acks"`           // "all" (default) | "1"
	SASLMechanism string   `yaml:"sasl_mechanism"` // PLAIN | SCRAM-SHA-256 | SCRAM-SHA-512 (default PLAIN when username is set)
	TLS           bool     `yaml:"tls"`            // connect with TLS (implied by ca_file / tls_cert_file)
	TLSCertFile   string   `yaml:"tls_cert_file"`  // client certificate (mTLS), PEM
	TLSKeyFile    string   `yaml:"tls_key_file"`
	ClientID      string   `yaml:"client_id"`   // default "stllm"
	Partitioner   string   `yaml:"partitioner"` // hash (by request id, default) | round_robin
	Timeout       Duration `yaml:"timeout"`     // connect / request timeout, default 10s
}

var envRef = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// resolveEnv replaces "os.environ/NAME" (whole value) and "${NAME}" (inline) in every scalar.
func resolveEnv(n *yaml.Node, missing *[]string) {
	if n.Kind == yaml.ScalarNode {
		v := n.Value
		if name, ok := strings.CutPrefix(v, "os.environ/"); ok {
			val, found := os.LookupEnv(name)
			if !found {
				*missing = append(*missing, name)
			}
			n.Value = val
			n.Tag, n.Style = "", 0 // let YAML infer the type so numeric fields (e.g. server.port) work
			return
		}
		if strings.Contains(v, "${") {
			n.Value = envRef.ReplaceAllStringFunc(v, func(m string) string {
				name := envRef.FindStringSubmatch(m)[1]
				val, found := os.LookupEnv(name)
				if !found {
					*missing = append(*missing, name)
				}
				return val
			})
		}
		return
	}
	for _, c := range n.Content {
		resolveEnv(c, missing)
	}
}

// Load reads, resolves, defaults and validates a config file.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取配置文件失败: %w", err)
	}
	return Parse(raw)
}

// Parse is Load on bytes.
func Parse(raw []byte) (*Config, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(raw, &root); err != nil {
		return nil, fmt.Errorf("配置文件 YAML 语法错误: %w", err)
	}
	var missing []string
	resolveEnv(&root, &missing)
	if len(missing) > 0 {
		return nil, fmt.Errorf("配置引用了未设置的环境变量: %s", strings.Join(missing, ", "))
	}
	secrets, secretsVersion, err := resolveSecretRefs(&root) // vault/... , aliyun_kms/... references; see secrets.go
	if err != nil {
		return nil, err
	}
	cfg := &Config{Secrets: secrets, SecretsVersion: secretsVersion}
	if len(root.Content) > 0 {
		dec := root.Content[0]
		if err := dec.Decode(cfg); err != nil {
			return nil, fmt.Errorf("配置文件解析失败: %w", err)
		}
	}
	cfg.Router.Keys = sectionKeys(&root, "router")
	cfg.applyDefaults()
	cfg.applyMCPDefaults()
	cfg.applyVectorStoreDefaults()
	if err := cfg.build(); err != nil {
		return nil, err
	}
	if cfg.Server.RequireHTTPS && len(cfg.Server.TrustedProxies) == 0 && cfg.Server.TLSCertFile == "" {
		return nil, fmt.Errorf("server.require_https 需要 server.trusted_proxies (其 X-Forwarded-Proto 可信的反向代理 / 隧道地址) 或 server.tls_cert_file: 否则网关无从得知客户端使用的协议")
	}
	if err := cfg.validateMCP(); err != nil {
		return nil, err
	}
	if err := cfg.validateVectorStores(); err != nil {
		return nil, err
	}
	return cfg, cfg.validate()
}

// sectionKeys returns the key names present in a top-level mapping section of the document.
func sectionKeys(root *yaml.Node, section string) map[string]bool {
	out := map[string]bool{}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return out
	}
	top := root.Content[0]
	for i := 0; i+1 < len(top.Content); i += 2 {
		if top.Content[i].Value != section || top.Content[i+1].Kind != yaml.MappingNode {
			continue
		}
		sec := top.Content[i+1]
		for j := 0; j+1 < len(sec.Content); j += 2 {
			out[sec.Content[j].Value] = true
		}
	}
	return out
}

func (c *Config) applyDefaults() {
	s := &c.Server
	if s.Host == "" {
		s.Host = "0.0.0.0"
	}
	if s.Port == 0 {
		s.Port = 4000
	}
	if s.MaxBodyMB == 0 {
		s.MaxBodyMB = 32
	}
	if s.MaxUploadMB == 0 {
		s.MaxUploadMB = 512
	}
	if s.ShutdownTimeout == 0 {
		s.ShutdownTimeout = Duration(30 * time.Second)
	}
	if s.Timezone == "" {
		s.Timezone = "Asia/Shanghai"
	}
	g := &c.General
	if g.SecretKey == "" {
		g.SecretKey = g.MasterKey
	}
	if g.Crypto == "" {
		g.Crypto = "standard"
	}
	if g.DatabaseURL == "" {
		g.DatabaseURL = "sqlite://./data/stllm.db"
	}
	if g.USDToCNY == 0 {
		g.USDToCNY = 7.2
	}
	if g.MaxPromptLogKB == 0 {
		g.MaxPromptLogKB = 64
	}
	if g.LogRetentionDays == 0 {
		g.LogRetentionDays = 90
	}
	if g.AuditRetentionDays == 0 {
		g.AuditRetentionDays = 180
	}
	if g.AllowOnDBUnavailable == nil {
		t := true
		g.AllowOnDBUnavailable = &t
	}
	if g.ResponsesStoreTTL == 0 {
		g.ResponsesStoreTTL = Duration(24 * time.Hour)
	}
	if g.AuthCacheTTL == 0 {
		g.AuthCacheTTL = Duration(5 * time.Second)
	}
	if g.AutoCreateCustomers == nil {
		t := true
		g.AutoCreateCustomers = &t
	}
	if g.AutoCreateCustomersMax == 0 {
		g.AutoCreateCustomersMax = 100000
	}
	if g.AutoCreateCustomersPerKeyHourly == 0 {
		g.AutoCreateCustomersPerKeyHourly = 1000
	}
	if g.RollupRetentionDays == 0 {
		g.RollupRetentionDays = 400
	}
	if s.AuthFailLimit == 0 {
		s.AuthFailLimit = 100
	}
	if s.AuthFailLockout <= 0 {
		s.AuthFailLockout = Duration(60 * time.Second)
	}
	r := &c.Router
	if r.Strategy == "" {
		r.Strategy = "simple-shuffle"
	}
	if r.NumRetries == 0 {
		r.NumRetries = 2
	}
	if r.RetryBackoff == 0 {
		r.RetryBackoff = Duration(200 * time.Millisecond)
	}
	if r.MaxRetryBackoff == 0 {
		r.MaxRetryBackoff = Duration(3 * time.Second)
	}
	if r.Timeout == 0 {
		r.Timeout = Duration(600 * time.Second)
	}
	if r.StreamIdle == 0 {
		r.StreamIdle = Duration(120 * time.Second)
	}
	if r.AllowedFails == 0 {
		r.AllowedFails = 3
	}
	if r.CooldownTime == 0 {
		r.CooldownTime = Duration(30 * time.Second)
	}
	if r.TimeoutStatus == 0 {
		r.TimeoutStatus = 504
	}
	if r.ConnectErrorStatus == 0 {
		r.ConnectErrorStatus = 502
	}
	if c.Queue.MaxSize == 0 {
		c.Queue.MaxSize = 1000
	}
	if c.Queue.MaxPerKey == 0 {
		c.Queue.MaxPerKey = 100
	}
	if c.Queue.MaxWait == 0 {
		c.Queue.MaxWait = Duration(60 * time.Second)
	}
	if r.HealthCheckSpendLogs == nil {
		t := true
		r.HealthCheckSpendLogs = &t
	}
	ca := &c.Cache
	if ca.Backend == "" {
		ca.Backend = "memory"
	}
	if ca.TTL == 0 {
		ca.TTL = Duration(time.Hour)
	}
	if ca.MaxEntries == 0 {
		ca.MaxEntries = 10000
	}
	if ca.MaxEntryKB == 0 {
		ca.MaxEntryKB = 512
	}
	if ca.MaxMemoryMB == 0 {
		ca.MaxMemoryMB = 256
	}
	if ca.Scope == "" {
		ca.Scope = "key"
	}
	rl := &c.RateLimit
	if rl.Backend == "" {
		rl.Backend = "memory"
	}
	if rl.Algorithm == "" {
		rl.Algorithm = "sliding"
	}
	if rl.FailOpen == nil {
		t := true
		rl.FailOpen = &t
	}
	for i := range c.Guardrails {
		gr := &c.Guardrails[i]
		if gr.Stage == "" {
			gr.Stage = "input"
		}
		if gr.Action == "" {
			if gr.Type == "pii" {
				gr.Action = "mask"
			} else {
				gr.Action = "block"
			}
		}
		if gr.DefaultOn == nil {
			t := true
			gr.DefaultOn = &t
		}
		if gr.Name == "" {
			gr.Name = fmt.Sprintf("%s-%d", gr.Type, i)
		}
		if gr.Webhook.Timeout == 0 {
			gr.Webhook.Timeout = Duration(3 * time.Second)
		}
	}
	a := &c.Alerting
	if len(a.BudgetThresholds) == 0 {
		a.BudgetThresholds = []float64{0.8, 1.0}
	}
	if a.DedupeInterval == 0 {
		a.DedupeInterval = Duration(10 * time.Minute)
	}
	if c.Logging.Level == "" {
		c.Logging.Level = "info"
	}
	if c.Logging.Format == "" {
		c.Logging.Format = "json"
	}
	if c.Logging.MetricsMaxSeries == 0 {
		c.Logging.MetricsMaxSeries = DefaultMetricsMaxSeries
	}
	c.JWTAuth.applyDefaults()
	c.applyExtDefaults()       // otel, cache.semantic
	c.applyDataPlaneDefaults() // realtime, pass-through / Google-native switches
}

func (c *Config) build() error {
	c.Deployments = c.Deployments[:0]
	c.AutoRouters = c.AutoRouters[:0]
	seen := map[string]int{}
	for i := range c.ModelList {
		e := &c.ModelList[i]
		if e.LitellmParams != nil && e.Params.Model == "" {
			e.Params = *e.LitellmParams
		}
		if autoroute.IsMarkerModel(e.Params.Model) { // a virtual model: it has no deployment
			spec, err := buildAutoRouter(e)
			if err != nil {
				return fmt.Errorf("model_list[%d] (%s): %w", i, e.ModelName, err)
			}
			c.AutoRouters = append(c.AutoRouters, spec)
			continue
		}
		if err := loadCredentialFile(&e.Params); err != nil { // vertex_credentials may name a key file here
			return fmt.Errorf("model_list[%d] (%s): %w", i, e.ModelName, err)
		}
		d, err := BuildDeployment(e.ModelName, e.Params, e.ModelInfo, &c.Router, c.General.USDToCNY)
		if err != nil {
			return fmt.Errorf("model_list[%d] (%s): %w", i, e.ModelName, err)
		}
		d.Source = "config"
		if d.Cloud != nil {
			d.Cloud.Ambient = true // only config-file deployments may use the gateway process's own cloud identity
		}
		if n := seen[d.ID]; n > 0 { // identical duplicates still need distinct ids
			d.ID = fmt.Sprintf("%s-%d", d.ID, n)
		}
		seen[d.ID]++
		c.Deployments = append(c.Deployments, d)
	}
	return nil
}

// BuildDeployment turns one model entry into a Deployment, applying provider presets and router defaults.
// It is also used for models added at runtime through the admin API.
func BuildDeployment(modelName string, p ModelParams, info ModelInfo, r *Router, usdToCNY float64) (*core.Deployment, error) {
	if modelName == "" {
		return nil, fmt.Errorf("model_name 不能为空")
	}
	if p.Model == "" {
		return nil, fmt.Errorf("params.model 不能为空 (格式: provider/model)")
	}
	provider, upstream, ok := strings.Cut(p.Model, "/")
	ps, known := preset.Lookup(provider)
	if !ok || !known {
		if p.APIBase == "" {
			return nil, fmt.Errorf("无法识别的厂商前缀 %q: 请使用 provider/model 格式, 或设置 api_base 作为 OpenAI 兼容服务", provider)
		}
		// Unknown prefix with an explicit api_base: treat the whole string as the upstream model on a custom endpoint.
		ps, _ = preset.Lookup("custom")
		upstream = p.Model
		if ok && known {
			upstream = p.Model
		}
	}
	d := &core.Deployment{
		ModelName: modelName, Provider: ps.Name, UpstreamModel: upstream,
		APIBase: strings.TrimRight(firstNonEmpty(p.APIBase, ps.APIBase), "/"),
		APIKey:  p.APIKey, APIVersion: p.APIVersion,
		Format: firstNonEmpty(p.Format, ps.Format), Region: firstNonEmpty(p.Region, ps.Region),
		Mode:   firstNonEmpty(info.Mode, core.ModeChat),
		Weight: 1, Order: p.Order, RPM: p.RPM, TPM: p.TPM, MaxParallel: p.MaxParallel,
		Timeout: p.Timeout.D(), StreamIdle: p.StreamIdle.D(), Proxy: p.Proxy,
		Headers: p.Headers, ExtraBody: p.ExtraBody, DropParams: p.DropParams,
		StreamUsage: !ps.NoStreamUsage, SkipTLSVerify: p.SkipTLSVerify,
		Pricing: info.Pricing, MaxInputTok: info.MaxInputTokens, MaxOutputTok: info.MaxOutputTokens, Tags: info.Tags,
		AccessGroups: info.AccessGroups,
	}
	if p.StreamUsage != nil {
		d.StreamUsage = *p.StreamUsage
	}
	if err := applyCloud(d, p, d.Mode); err != nil { // vertex_ai / bedrock: format, endpoint, credentials (cloud.go)
		return nil, err
	}
	d.ResponsesAPI = ps.ResponsesAPI && d.Format != core.FormatAnthropic
	if p.ResponsesAPI != nil {
		d.ResponsesAPI = *p.ResponsesAPI && d.Format != core.FormatAnthropic
	}
	// A deployment that names a stored credential takes api_key (and api_base / api_version when the
	// credential carries them) from the credential store when it is loaded into the router.
	d.CredentialName = firstNonEmpty(p.CredentialName, p.LitellmCredentialName)
	if d.CredentialName != "" && p.APIKey != "" {
		return nil, fmt.Errorf("credential_name 与 api_key 不能同时设置")
	}
	if d.APIBase == "" && d.CredentialName == "" {
		return nil, fmt.Errorf("厂商 %s 需要显式配置 api_base", ps.Name)
	}
	if d.APIBase != "" && !strings.HasPrefix(d.APIBase, "http://") && !strings.HasPrefix(d.APIBase, "https://") {
		return nil, fmt.Errorf("api_base 必须以 http:// 或 https:// 开头: %s", d.APIBase)
	}
	switch d.Format {
	case core.FormatOpenAI, core.FormatAzure, core.FormatAnthropic, core.FormatGemini, core.FormatBedrock:
	default:
		return nil, fmt.Errorf("不支持的 format %q", d.Format)
	}
	switch d.Region {
	case core.RegionCN, core.RegionGlobal, core.RegionPrivate:
	default:
		return nil, fmt.Errorf("不支持的 region %q (可选: cn, global, private)", d.Region)
	}
	if d.Format == core.FormatAzure && d.APIVersion == "" {
		d.APIVersion = "2024-10-21"
	}
	if p.Weight != nil {
		if *p.Weight < 0 {
			return nil, fmt.Errorf("weight 不能为负数")
		}
		d.Weight = *p.Weight // 0 = backup-only
	}
	if p.DefaultKeyRPM < 0 || p.DefaultKeyTPM < 0 {
		return nil, fmt.Errorf("default_api_key_rpm_limit / default_api_key_tpm_limit 不能为负数")
	}
	d.KeyRPM, d.KeyTPM = p.DefaultKeyRPM, p.DefaultKeyTPM
	if p.CooldownTime != nil {
		if *p.CooldownTime < 0 {
			return nil, fmt.Errorf("cooldown_time 不能为负数")
		}
		d.CooldownTime, d.HasCooldownTime = p.CooldownTime.D(), true
	}
	if info.AllowedFails != nil {
		if *info.AllowedFails < 0 {
			return nil, fmt.Errorf("allowed_fails 不能为负数")
		}
		d.AllowedFails = map[string]int{"": *info.AllowedFails}
	}
	for name, n := range info.AllowedFailsPolicy {
		class, ok := allowedFailsClasses[name]
		if !ok || n < 0 {
			return nil, fmt.Errorf("allowed_fails_policy: 不支持的条目 %s=%d", name, n)
		}
		if d.AllowedFails == nil {
			d.AllowedFails = map[string]int{}
		}
		d.AllowedFails[class] = n
	}
	if r != nil {
		if d.Timeout == 0 {
			d.Timeout = r.Timeout.D()
		}
		if d.StreamIdle == 0 {
			d.StreamIdle = r.StreamIdle.D()
		}
	}
	if err := applyEndpointInfo(d, info); err != nil { // supported_endpoints / mode gating, audio prices (endpoints.go)
		return nil, err
	}
	if err := applyObjectInfo(d, info); err != nil { // video / OCR / fine-tuning prices (objects.go)
		return nil, err
	}
	pr := &d.Pricing
	if pr.Currency == "" {
		pr.Currency = "CNY"
	}
	pr.Currency = strings.ToUpper(pr.Currency)
	if pr.InputPerMTok == 0 && info.InputCostPerToken > 0 { // LiteLLM style: USD per token
		pr.InputPerMTok, pr.Currency = info.InputCostPerToken*1e6, "USD"
	}
	if pr.OutputPerMTok == 0 && info.OutputCostPerToken > 0 {
		pr.OutputPerMTok, pr.Currency = info.OutputCostPerToken*1e6, "USD"
	}
	if pr.Currency != "CNY" && pr.Currency != "USD" {
		return nil, fmt.Errorf("不支持的计价货币 %q (可选: CNY, USD)", pr.Currency)
	}
	idParts := []string{modelName, d.Provider, upstream, d.APIBase, d.APIVersion, d.APIKey}
	idParts = append(idParts, cloudIDParts(d)...) // nil unless a cloud adapter is configured
	if d.CredentialName != "" {                   // only then, so ids of deployments without a credential are unchanged
		idParts = append(idParts, "credential:"+d.CredentialName)
	}
	sum := sha256.Sum256([]byte(strings.Join(idParts, "\x00")))
	d.ID = hex.EncodeToString(sum[:6])
	return d, nil
}

// allowedFailsClasses maps LiteLLM's AllowedFailsPolicy names to the router's failure classes
// (see core.Deployment.AllowedFails).
var allowedFailsClasses = map[string]string{
	"TimeoutErrorAllowedFails":                "timeout",
	"InternalServerErrorAllowedFails":         "server",
	"RateLimitErrorAllowedFails":              "rate_limit",
	"AuthenticationErrorAllowedFails":         "auth",
	"BadRequestErrorAllowedFails":             "bad_request",
	"ContentPolicyViolationErrorAllowedFails": "content_policy",
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (c *Config) validate() error {
	if len(c.General.MasterKey) < 16 {
		return fmt.Errorf("general.master_key 必须设置且长度不少于 16 个字符 (建议通过 os.environ/STLLM_MASTER_KEY 注入)")
	}
	switch c.General.Crypto {
	case "standard", "gm":
	default:
		return fmt.Errorf("general.crypto 仅支持 standard 或 gm")
	}
	switch c.General.DataResidency {
	case "", "none", "cn_only":
	default:
		return fmt.Errorf("general.data_residency 仅支持 cn_only 或留空")
	}
	switch c.Router.Strategy {
	case "simple-shuffle", "least-busy", "latency-based-routing", "usage-based-routing", "cost-based-routing":
	default:
		return fmt.Errorf("router.routing_strategy 不支持 %q", c.Router.Strategy)
	}
	if c.Queue.MaxSize < 0 || c.Queue.MaxSize > 100000 {
		return fmt.Errorf("queue.max_size 必须在 1 到 100000 之间")
	}
	if c.Queue.MaxPerKey < 0 || c.Queue.MaxWait < 0 || c.Queue.MaxWait.D() > time.Hour {
		return fmt.Errorf("queue.max_per_key 不能为负数, queue.max_wait 必须在 0 到 1h 之间")
	}
	if c.Router.RetryAfter < 0 || c.Router.RetryAfter > 300 {
		return fmt.Errorf("router.retry_after 必须在 0 到 300 秒之间")
	}
	switch c.Router.TimeoutStatus {
	case 504, 408:
	default:
		return fmt.Errorf("router.timeout_status 仅支持 504 或 408")
	}
	switch c.Router.ConnectErrorStatus {
	case 502, 500:
	default:
		return fmt.Errorf("router.connect_error_status 仅支持 502 或 500")
	}
	switch c.RateLimit.Algorithm {
	case "sliding", "fixed":
	default:
		return fmt.Errorf("rate_limit.algorithm 仅支持 sliding 或 fixed")
	}
	if (c.Cache.Enabled && c.Cache.Backend == "redis" || c.RateLimit.Backend == "redis") && c.General.RedisURL == "" {
		return fmt.Errorf("使用 redis 后端时必须设置 general.redis_url")
	}
	if _, err := time.LoadLocation(c.Server.Timezone); err != nil {
		return fmt.Errorf("server.timezone 无效: %w", err)
	}
	for _, g := range c.Guardrails {
		switch g.Type {
		case "pii", "keyword", "regex", "webhook":
		case "aliyun_text_moderation", "tencent_text_moderation", "presidio", "openai_moderation", "bedrock":
		case "tool_permission", "block_code_execution", "custom_code":
		case "prompt_injection":
		default:
			return fmt.Errorf("guardrail %s: 不支持的 type %q", g.Name, g.Type)
		}
		for _, p := range g.Patterns {
			if _, err := regexp.Compile(p.Regex); err != nil {
				return fmt.Errorf("guardrail %s: 正则 %q 无效: %w", g.Name, p.Name, err)
			}
		}
	}
	if n := c.Logging.MetricsMaxSeries; n < 0 || n > MaxMetricsMaxSeries {
		return fmt.Errorf("logging.metrics_max_series 必须在 1 到 %d 之间 (0 或留空 = 默认 %d)", MaxMetricsMaxSeries, DefaultMetricsMaxSeries)
	}
	if err := c.validateAutoRouters(); err != nil {
		return err
	}
	if err := c.validateDataPlane(); err != nil { // realtime, pass-through / Google-native switches
		return err
	}
	if err := c.validateExt(); err != nil { // otel, cache.semantic
		return err
	}
	return c.JWTAuth.validate()
}
