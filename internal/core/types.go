package core

import (
	"context"
	"encoding/json"
	"time"
)

// Wire formats spoken by clients and upstream deployments.
const (
	FormatOpenAI    = "openai"    // OpenAI-compatible (/chat/completions ...), Bearer auth
	FormatAzure     = "azure"     // Azure OpenAI (deployment path + api-version + api-key header)
	FormatAnthropic = "anthropic" // Anthropic Messages API (/v1/messages, x-api-key)
	FormatGemini    = "gemini"    // Google Gemini generateContent (Gemini API key, or Vertex AI OAuth); see provider/gemini.go
	FormatBedrock   = "bedrock"   // AWS Bedrock Converse / ConverseStream (SigV4 or Bedrock API key); see provider/bedrock.go
)

// Deployment modes.
const (
	ModeChat       = "chat"
	ModeCompletion = "completion"
	ModeEmbedding  = "embedding"
	ModeImage      = "image"
	ModeRerank     = "rerank"
	ModeAudio      = "audio"
)

// Regions for data-residency policy.
const (
	RegionCN      = "cn"      // 境内公有云
	RegionGlobal  = "global"  // 境外
	RegionPrivate = "private" // 私有化/本地部署
)

// Endpoints identify which upstream API a call targets (provider package maps them to URLs).
const (
	EndpointChat          = "chat"           // POST /chat/completions
	EndpointCompletions   = "completions"    // POST /completions
	EndpointEmbeddings    = "embeddings"     // POST /embeddings
	EndpointImages        = "images"         // POST /images/generations
	EndpointRerank        = "rerank"         // POST /rerank
	EndpointSpeech        = "speech"         // POST /audio/speech (binary response)
	EndpointTranscription = "transcriptions" // POST /audio/transcriptions (multipart request)
	EndpointMessages      = "messages"       // POST /v1/messages (Anthropic)
	EndpointResponses     = "responses"      // /responses (OpenAI Responses API; sub-resources via provider.Call.Path)
	EndpointFiles         = "files"          // /files (multipart upload, list, retrieve, delete, content)
	EndpointBatches       = "batches"        // /batches (create, list, retrieve, cancel)
)

// Pricing is expressed per one million tokens, in Currency ("CNY" default, or "USD").
type Pricing struct {
	InputPerMTok      float64 `json:"input_cost_per_mtok" yaml:"input_cost_per_mtok"`
	OutputPerMTok     float64 `json:"output_cost_per_mtok" yaml:"output_cost_per_mtok"`
	CacheReadPerMTok  float64 `json:"cache_read_cost_per_mtok" yaml:"cache_read_cost_per_mtok"`   // 0 => same as input
	CacheWritePerMTok float64 `json:"cache_write_cost_per_mtok" yaml:"cache_write_cost_per_mtok"` // 0 => same as input
	PerRequest        float64 `json:"cost_per_request" yaml:"cost_per_request"`
	PerImage          float64 `json:"cost_per_image" yaml:"cost_per_image"`
	// Audio token prices (Realtime API). 0 => the text price of the same direction applies.
	AudioInputPerMTok     float64 `json:"audio_input_cost_per_mtok,omitempty" yaml:"audio_input_cost_per_mtok"`
	AudioOutputPerMTok    float64 `json:"audio_output_cost_per_mtok,omitempty" yaml:"audio_output_cost_per_mtok"`
	AudioCacheReadPerMTok float64 `json:"audio_cache_read_cost_per_mtok,omitempty" yaml:"audio_cache_read_cost_per_mtok"` // 0 => audio input price
	// Prices of usage that is not counted in tokens (all additive, 0 = not priced): audio duration (Realtime
	// translation sessions) per second of input / output audio, and rerank search units per 1000 units.
	AudioInputPerSecond  float64 `json:"audio_input_cost_per_second,omitempty" yaml:"audio_input_cost_per_second"`
	AudioOutputPerSecond float64 `json:"audio_output_cost_per_second,omitempty" yaml:"audio_output_cost_per_second"`
	Per1KSearchUnits     float64 `json:"cost_per_1k_search_units,omitempty" yaml:"cost_per_1k_search_units"`
	// Prices of asynchronous / page-counted work (all additive, 0 = not priced): video generation per second of
	// generated video (VideoPerSecondBySize overrides the rate for a size such as "1280x720" or a resolution
	// class such as "720p"; VideoPerVideo is a flat price per completed video), OCR per processed page, and
	// fine-tuning per one million trained tokens.
	VideoPerSecond       float64            `json:"video_cost_per_second,omitempty" yaml:"video_cost_per_second"`
	VideoPerSecondBySize map[string]float64 `json:"video_cost_per_second_by_size,omitempty" yaml:"video_cost_per_second_by_size"`
	VideoPerVideo        float64            `json:"video_cost_per_video,omitempty" yaml:"video_cost_per_video"`
	OCRPerPage           float64            `json:"ocr_cost_per_page,omitempty" yaml:"ocr_cost_per_page"`
	TrainingPerMTok      float64            `json:"training_cost_per_mtok,omitempty" yaml:"training_cost_per_mtok"`
	Currency             string             `json:"currency" yaml:"currency"`
}

// Deployment is one concrete upstream endpoint+credential serving a public model group.
// Immutable after construction; the router swaps whole slices on reload.
type Deployment struct {
	ID            string // stable unique id
	ModelName     string // public model group name clients request (may be a wildcard pattern like "deepseek/*")
	Provider      string // preset name: deepseek, dashscope, zhipu, openai, anthropic, azure, custom ...
	UpstreamModel string // model id sent to the upstream ("*" suffix for wildcard deployments is resolved per request)
	APIBase       string // base URL without trailing slash
	APIKey        string
	APIVersion    string // azure
	Format        string // FormatOpenAI | FormatAzure | FormatAnthropic
	Region        string // RegionCN | RegionGlobal | RegionPrivate
	Mode          string // Mode*

	Weight        int           // weighted shuffle weight; 0 = backup-only (never picked while a weighted deployment is available)
	Order         int           // lower is tried first; 0 = unset
	RPM           int64         // deployment-level requests/minute cap, 0 = unlimited
	TPM           int64         // deployment-level tokens/minute cap, 0 = unlimited
	MaxParallel   int           // deployment-level concurrency cap, 0 = unlimited
	Timeout       time.Duration // total timeout for non-stream calls; time-to-headers for stream calls
	StreamIdle    time.Duration // max gap between stream chunks before aborting
	Proxy         string        // optional outbound HTTP(S)/SOCKS5 proxy URL
	Headers       map[string]string
	ExtraBody     map[string]any // merged into the upstream request body
	DropParams    []string       // request params removed before forwarding
	StreamUsage   bool           // inject stream_options.include_usage for OpenAI-format streams
	Pricing       Pricing
	MaxInputTok   int
	MaxOutputTok  int
	Tags          []string
	AccessGroups  []string // model access groups this deployment belongs to
	Source        string   // "config" | "db"
	SkipTLSVerify bool     // private deployments with self-signed certs
	// Guarded marks deployments whose address came from the admin API: every outbound connection is re-checked
	// against the SSRF address policy at dial time (defeats DNS rebinding).
	Guarded bool
	// ResponsesAPI marks deployments whose upstream natively serves the OpenAI Responses API (/responses).
	// When false, /v1/responses requests are bridged to Chat Completions / Anthropic Messages.
	ResponsesAPI bool
	// KeyRPM / KeyTPM are default per-key limits for this model group: every key (or JWT subject) may send at
	// most this much per minute to the group, whatever its own limits (LiteLLM: default_api_key_rpm_limit).
	// The group's limit is the smallest non-zero value among its deployments. 0 = none.
	KeyRPM, KeyTPM int64
	// CooldownTime overrides the router-wide cooldown when HasCooldownTime is set; 0 then means "never
	// cooled down for failures".
	CooldownTime    time.Duration
	HasCooldownTime bool
	// AllowedFails overrides the router-wide allowed_fails: key "" for every failure class, or per class
	// ("timeout", "server", "rate_limit", "auth", ...). A class present here cools the deployment down
	// once its failures in the window exceed the value (0 = on the first failure). nil = router defaults.
	AllowedFails map[string]int
	// Blocked deployments stay listed but are never selected (admin /model/block).
	Blocked bool
	// CredentialName names the credential-store entry that supplies APIKey (and APIBase / APIVersion when it
	// carries them). The gateway resolves it when the deployment is loaded into the router; a deployment
	// whose credential is missing is not loaded.
	CredentialName string
	// Endpoints is the allow-list of gateway endpoints this deployment serves, in normalized form
	// ("/chat/completions", "/embeddings", "/realtime", ...; see config.NormalizeEndpoint). nil = no restriction.
	// It comes from model_info.supported_endpoints (with enforce_supported_endpoints) or from a non-chat
	// model_info.mode. EndpointsShown is the same list as the operator wrote it, for error messages.
	Endpoints      []string
	EndpointsShown []string
	// Cloud holds what the native cloud adapters need besides APIKey / APIBase (Vertex AI project, location and
	// service-account credential; AWS region and SigV4 credential). nil for every other deployment.
	Cloud *CloudParams
}

// CloudParams configures a Vertex AI or AWS Bedrock deployment (see provider/vertex.go and provider/bedrock.go).
// The credential fields are secrets: never log or return them.
type CloudParams struct {
	VertexProject     string
	VertexLocation    string // e.g. "us-central1", or "global"
	VertexCredentials string // service-account key JSON (secret); "" = ambient credentials where allowed
	AWSRegion         string
	AWSAccessKeyID    string
	AWSSecretKey      string // secret
	AWSSessionToken   string // secret
	// Invoke selects Bedrock InvokeModel instead of Converse (Anthropic models with Format "anthropic", embeddings).
	Invoke bool
	// Ambient lets the adapter fall back to credentials of the gateway process itself (AWS_* environment
	// variables, GOOGLE_APPLICATION_CREDENTIALS, the GCE/GKE metadata server). Only set for deployments from
	// the configuration file: a model added through the admin API must carry its own credential.
	Ambient bool
}

// Usage is the normalized token usage of one request.
type Usage struct {
	PromptTokens     int64 `json:"prompt_tokens"`     // total input tokens INCLUDING cached ones
	CompletionTokens int64 `json:"completion_tokens"` // output tokens including reasoning
	CacheReadTokens  int64 `json:"cache_read_tokens"`
	CacheWriteTokens int64 `json:"cache_write_tokens"`
	ReasoningTokens  int64 `json:"reasoning_tokens"`
	Images           int64 `json:"images"`
	// Audio tokens (Realtime API): subsets of PromptTokens / CompletionTokens / CacheReadTokens, priced with the
	// audio rates of the deployment when it has any.
	AudioInputTokens     int64 `json:"audio_input_tokens,omitempty"`
	AudioOutputTokens    int64 `json:"audio_output_tokens,omitempty"`
	AudioCacheReadTokens int64 `json:"audio_cache_read_tokens,omitempty"`
	// Usage that is not counted in tokens: seconds of audio (Realtime translation sessions) and rerank search
	// units as billed by the provider (Cohere: one unit per query with up to 100 documents).
	InputSeconds  float64 `json:"input_seconds,omitempty"`
	OutputSeconds float64 `json:"output_seconds,omitempty"`
	SearchUnits   int64   `json:"search_units,omitempty"`
	Estimated     bool    `json:"estimated"` // true when the upstream reported nothing and we estimated
}

func (u Usage) Total() int64 { return u.PromptTokens + u.CompletionTokens }

// Roles for principals.
const (
	RoleAdmin  = "admin"  // full management API access
	RoleViewer = "viewer" // read-only management API access
	RoleUser   = "user"   // LLM API only
)

// Principal is the authenticated caller of a request.
type Principal struct {
	IsMaster    bool
	Role        string
	KeyHash     string
	KeyAlias    string
	TeamID      string
	UserID      string
	Models      []string // effective allow-list (empty = all)
	RPM, TPM    int64
	MaxParallel int
	TeamRPM     int64
	TeamTPM     int64
	CNOnly      bool // data residency: only RegionCN / RegionPrivate deployments allowed
	Guardrails  []string
	Metadata    map[string]any
	AllowedIPs  []string
}

// KeyRecord is a virtual API key row. The plaintext key is never stored.
type KeyRecord struct {
	Hash           string         `json:"token"`      // hex digest of the key
	Prefix         string         `json:"key_prefix"` // display only, e.g. "sk-ab12...9f3c"
	Alias          string         `json:"key_alias"`
	TeamID         string         `json:"team_id"`
	UserID         string         `json:"user_id"`
	Role           string         `json:"role"`
	Models         []string       `json:"models"`
	MaxBudget      *float64       `json:"max_budget"`      // CNY, nil = unlimited
	BudgetDuration string         `json:"budget_duration"` // "", "1d", "7d", "30d", "1mo", "1h"...
	BudgetResetAt  *time.Time     `json:"budget_reset_at"`
	Spend          float64        `json:"spend"` // CNY within the current budget window
	TotalSpend     float64        `json:"total_spend"`
	RPM            int64          `json:"rpm_limit"`
	TPM            int64          `json:"tpm_limit"`
	MaxParallel    int            `json:"max_parallel_requests"`
	ExpiresAt      *time.Time     `json:"expires"`
	Blocked        bool           `json:"blocked"`
	CNOnly         bool           `json:"cn_only"`
	AllowedIPs     []string       `json:"allowed_ips"`
	Guardrails     []string       `json:"guardrails"`
	Metadata       map[string]any `json:"metadata"`
	CreatedAt      time.Time      `json:"created_at"`
	CreatedBy      string         `json:"created_by"`
	LastUsedAt     *time.Time     `json:"last_used_at"`
	// ModelMaxBudget limits what the key may spend per model group (LiteLLM: model_max_budget), in addition
	// to every other budget. nil = no per-model limits.
	ModelMaxBudget map[string]ModelBudget `json:"model_max_budget"`
	// SoftBudget raises an alert when the window spend crosses it; it never blocks.
	SoftBudget *float64 `json:"soft_budget"`
	// BudgetID links a reusable budget (BudgetRecord): while it exists it supplies max_budget, soft_budget,
	// budget_duration and the rate limits the key does not set itself.
	BudgetID string `json:"budget_id"`
	// BudgetLimits are additional concurrent budget windows (configuration only: Duration, MaxBudget).
	BudgetLimits []BudgetWindow `json:"budget_limits"`
	// Aliases map client-facing model names to model groups for this key only (access is checked on the target).
	Aliases map[string]string `json:"aliases"`
	// BudgetFallbacks names, per model, the models to use instead once the key's budget for that model
	// (ModelMaxBudget) is spent.
	BudgetFallbacks map[string][]string `json:"budget_fallbacks"`
	// ProjectID is the project (a level below the team) the key belongs to ("" = none): the project's model
	// list, block flag and budget cap the key.
	ProjectID string `json:"project_id"`
}

// ModelBudget is one per-model limit of a key: at most BudgetLimit (CNY) per TimePeriod ("1d", "30d", ...;
// empty = no window, the limit covers the key's whole lifetime).
type ModelBudget struct {
	BudgetLimit float64 `json:"budget_limit" yaml:"budget_limit"`
	TimePeriod  string  `json:"time_period" yaml:"time_period"`
}

// TeamRecord groups keys under a shared budget/limits (部门/项目).
type TeamRecord struct {
	ID             string         `json:"team_id"`
	Alias          string         `json:"team_alias"`
	Models         []string       `json:"models"`
	MaxBudget      *float64       `json:"max_budget"`
	BudgetDuration string         `json:"budget_duration"`
	BudgetResetAt  *time.Time     `json:"budget_reset_at"`
	Spend          float64        `json:"spend"`
	TotalSpend     float64        `json:"total_spend"`
	RPM            int64          `json:"rpm_limit"`
	TPM            int64          `json:"tpm_limit"`
	Blocked        bool           `json:"blocked"`
	CNOnly         bool           `json:"cn_only"`
	Metadata       map[string]any `json:"metadata"`
	CreatedAt      time.Time      `json:"created_at"`
	// OrgID is the organization the team belongs to ("" = none): the organization's budget, model
	// allow-list, block flag and rate limits cap the team.
	OrgID        string            `json:"organization_id"`
	SoftBudget   *float64          `json:"soft_budget"`
	BudgetLimits []BudgetWindow    `json:"budget_limits"`
	ModelAliases map[string]string `json:"model_aliases"` // client-facing name -> model group, for the team's callers
}

// UserRecord is an internal user (员工) owning keys with a personal budget.
type UserRecord struct {
	ID             string         `json:"user_id"`
	Alias          string         `json:"user_alias"`
	Email          string         `json:"user_email"`
	TeamID         string         `json:"team_id"`
	MaxBudget      *float64       `json:"max_budget"`
	BudgetDuration string         `json:"budget_duration"`
	BudgetResetAt  *time.Time     `json:"budget_reset_at"`
	Spend          float64        `json:"spend"`
	TotalSpend     float64        `json:"total_spend"`
	Blocked        bool           `json:"blocked"`
	Metadata       map[string]any `json:"metadata"`
	CreatedAt      time.Time      `json:"created_at"`
	SoftBudget     *float64       `json:"soft_budget"`
	BudgetLimits   []BudgetWindow `json:"budget_limits"`
}

// ModelRecord is a deployment defined at runtime through the admin API (stored in DB).
// Params/Info mirror the YAML model_list entry; Params["api_key"] is stored encrypted.
type ModelRecord struct {
	ID        string         `json:"id"`
	ModelName string         `json:"model_name"`
	Params    map[string]any `json:"params"`
	Info      map[string]any `json:"model_info"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
}

// PromptUse identifies the stored prompt a request used (LiteLLM: StandardLoggingPromptManagementMetadata,
// which also carries prompt_variables; the variables of a request are never recorded here).
type PromptUse struct {
	PromptID    string `json:"prompt_id"`                    // the base id, without a version suffix
	Version     int    `json:"prompt_version"`               // the version of the registry entry that was used
	Environment string `json:"prompt_environment,omitempty"` // the environment it was resolved in
	Integration string `json:"prompt_integration"`           // dotprompt | messages | generic_prompt_management
}

// SpendLog is one request record (success or failure).
type SpendLog struct {
	RequestID string `json:"request_id"`
	// ResponseID is the id the client saw in the response body (chatcmpl-…, msg_…, resp_…); "" when the
	// response carried none. Cache hits get a distinct "<id>_cache_hit<nanos>" value. Indexed for lookups;
	// exactly-once accounting stays keyed on RequestID.
	ResponseID       string    `json:"response_id"`
	StartTime        time.Time `json:"start_time"`
	EndTime          time.Time `json:"end_time"`
	Day              string    `json:"day"` // YYYY-MM-DD in the configured timezone (default Asia/Shanghai)
	KeyHash          string    `json:"key_hash"`
	KeyAlias         string    `json:"key_alias"`
	TeamID           string    `json:"team_id"`
	UserID           string    `json:"user_id"`
	EndUser          string    `json:"end_user"`
	Endpoint         string    `json:"endpoint"` // Endpoint* constant
	ModelGroup       string    `json:"model_group"`
	DeploymentID     string    `json:"deployment_id"`
	Provider         string    `json:"provider"`
	UpstreamModel    string    `json:"upstream_model"`
	PromptTokens     int64     `json:"prompt_tokens"`
	CompletionTokens int64     `json:"completion_tokens"`
	CacheReadTokens  int64     `json:"cache_read_tokens"`
	TotalTokens      int64     `json:"total_tokens"`
	Cost             float64   `json:"cost"`   // CNY
	Status           string    `json:"status"` // "success" | "failure" | "blocked"
	HTTPStatus       int       `json:"http_status"`
	ErrorCode        string    `json:"error_code"`
	ErrorMessage     string    `json:"error_message"`
	LatencyMs        int64     `json:"latency_ms"`
	TTFTMs           int64     `json:"ttft_ms"`
	Stream           bool      `json:"stream"`
	CacheHit         bool      `json:"cache_hit"`
	Attempts         int       `json:"attempts"`
	FallbackFrom     string    `json:"fallback_from"` // original group when a fallback group served it
	ClientIP         string    `json:"client_ip"`
	UserAgent        string    `json:"user_agent"`
	Tags             []string  `json:"tags"`
	// ProjectID is the project of the calling key ("" = none).
	ProjectID string `json:"project_id,omitempty"`
	// SessionID groups the requests of one client session / agent trace (taken from the request, see
	// server.requestSessionID); "" when the request named none.
	SessionID string `json:"session_id,omitempty"`
	// RouteInfo records an auto-router decision in compact form, e.g.
	// "auto=<router model>;via=<rule|semantic|complexity|default|sticky>;target=<model>;reason=<short text>".
	// "" for requests that named their model directly. The router's own helper calls (routing embedding,
	// classifier) are rows of their own with via=helper and target=<the helper model group>.
	RouteInfo string `json:"route_info,omitempty"`
	// CostBreakdown itemizes Cost (see cost.go); nil for rows that were not priced from a deployment.
	CostBreakdown *CostBreakdown `json:"cost_breakdown,omitempty"`
	// GuardrailInfo is the guardrail report of the request as a JSON array (LiteLLM's
	// standard_logging_guardrail_information: name, mode, status, duration, counts by category — never matched
	// text); nil when no guardrail ran. Stored in the row's "extra" document.
	GuardrailInfo json.RawMessage `json:"guardrail_information,omitempty"`
	// Prompt names the stored prompt the request was expanded from (prompt_id in the request body; see
	// server/prompt_request.go); nil for requests that used none. Stored in the row's "extra" document.
	Prompt       *PromptUse `json:"prompt_management_metadata,omitempty"`
	RequestBody  string     `json:"request_body,omitempty"`  // only when store_prompts is enabled (already redacted)
	ResponseBody string     `json:"response_body,omitempty"` // only when store_prompts is enabled
	// AutoCreateEndUser asks the store to create the customer record named by EndUser when this row's spend
	// is applied and no such customer exists yet (set by the gateway only while its creation caps allow it).
	AutoCreateEndUser bool `json:"auto_create_end_user,omitempty"`
	// SkipUserSpend keeps this row's cost out of the user's personal spend counter: set for team keys when
	// the personal budget does not cover them (general.user_budget_applies_to_team_keys off). The row is
	// still attributed to the user in logs and reports, and charged to the team and the membership.
	SkipUserSpend bool `json:"skip_user_spend,omitempty"`
	// Charges are the pool scopes (organization, tags, model access groups) this row's cost is charged to
	// besides its key / team / user / customer. Not a log column: it travels with the row to WriteSpend
	// (and through the disk spool) so the pool counters share the row's exactly-once guarantee.
	Charges []Charge `json:"charges,omitempty"`
	// QueueTime is how long the request spent in the gateway before its first upstream attempt started
	// (authentication, guardrails, rate-limit and capacity waits, the /queue wait); 0 when no attempt was
	// made. It feeds the queue-time histograms and is neither serialized nor persisted.
	QueueTime time.Duration `json:"-"`
	// Trace is the request's trace context and step timings for trace-exporting callbacks (see trace.go).
	// nil unless trace export is enabled; never serialized or persisted.
	Trace *TraceInfo `json:"-"`
}

// AuditLog records a management-plane action (等保审计).
type AuditLog struct {
	ID         string         `json:"id"`
	Time       time.Time      `json:"time"`
	Actor      string         `json:"actor"` // "master" or key alias/hash prefix
	Action     string         `json:"action"`
	TargetType string         `json:"target_type"`
	TargetID   string         `json:"target_id"`
	Detail     map[string]any `json:"detail"`
	ClientIP   string         `json:"client_ip"`
	Success    bool           `json:"success"`
}

// ---- query filters ----

type Page struct {
	Limit  int
	Offset int
}

type KeyFilter struct {
	TeamID string
	UserID string
	// ProjectID lists only the keys of one project.
	ProjectID string
	Search    string // alias/prefix substring
	Page
}

type LogFilter struct {
	Start, End time.Time // zero = unbounded
	KeyHash    string
	TeamID     string
	UserID     string
	ModelGroup string
	Status     string
	RequestID  string // matches the gateway request id or the response id the client saw
	EndUser    string
	Tag        string // only rows carrying this request tag
	ProjectID  string
	SessionID  string
	// Endpoints keeps only rows of these endpoint kinds ("chat", "mcp_tool_call", …); empty = all.
	Endpoints []string
	Page
}

type AuditFilter struct {
	Start, End time.Time
	Actor      string
	Action     string
	// Actions matches any of several action names (in addition to Action when both are set).
	Actions    []string
	TargetType string
	TargetID   string
	Page
}

// SummaryRow is one bucket of an aggregated spend report.
type SummaryRow struct {
	Group            string  `json:"group"` // value of the group-by dimension
	Requests         int64   `json:"requests"`
	Failures         int64   `json:"failures"`
	PromptTokens     int64   `json:"prompt_tokens"`
	CompletionTokens int64   `json:"completion_tokens"`
	TotalTokens      int64   `json:"total_tokens"`
	Cost             float64 `json:"cost"`
	AvgLatencyMs     float64 `json:"avg_latency_ms"`
	CacheHits        int64   `json:"cache_hits"`
}

// SpendDelta increments spend counters; produced by the recorder alongside log rows.
type SpendDelta struct {
	// RequestID links the delta to its SpendLog row. When set, the store applies the delta only if that row was
	// newly inserted by the same WriteSpend call, which makes retries and spool replays exactly-once.
	RequestID string
	KeyHash   string
	TeamID    string
	UserID    string
	// EndUser is the request's `user` field; when a customer record with that id exists its spend is counted too.
	EndUser string
	// CreateEndUser creates the customer record named by EndUser (no budget, not blocked) when it does not
	// exist, in the same transaction, so the spend is not lost for a customer nobody declared.
	CreateEndUser bool
	// SkipUserSpend leaves the user's personal spend counter alone (the team and membership counters still
	// follow TeamID / UserID): used for team keys when the personal budget does not cover them.
	SkipUserSpend bool
	// Charges are additional pool scopes (organization, tags, access groups) charged with the same cost.
	Charges []Charge
	Cost    float64
	At      time.Time
}

// Store is the persistence layer (SQLite / PostgreSQL / MySQL).
// All methods must be safe for concurrent use. Getters return ErrStoreNotFound when missing.
type Store interface {
	Ping(ctx context.Context) error
	Close() error

	CreateKey(ctx context.Context, k *KeyRecord) error
	GetKey(ctx context.Context, hash string) (*KeyRecord, error)
	// UpdateKey overwrites all mutable columns EXCEPT spend/total_spend/last_used_at/created_*.
	UpdateKey(ctx context.Context, k *KeyRecord) error
	DeleteKey(ctx context.Context, hash string) error
	ListKeys(ctx context.Context, f KeyFilter) ([]KeyRecord, int, error)

	CreateTeam(ctx context.Context, t *TeamRecord) error
	GetTeam(ctx context.Context, id string) (*TeamRecord, error)
	UpdateTeam(ctx context.Context, t *TeamRecord) error // same spend exclusion as UpdateKey
	DeleteTeam(ctx context.Context, id string) error
	ListTeams(ctx context.Context, p Page) ([]TeamRecord, int, error)

	CreateUser(ctx context.Context, u *UserRecord) error
	GetUser(ctx context.Context, id string) (*UserRecord, error)
	UpdateUser(ctx context.Context, u *UserRecord) error
	DeleteUser(ctx context.Context, id string) error
	ListUsers(ctx context.Context, p Page) ([]UserRecord, int, error)

	// ResetBudget zeroes the window spend of an entity ("key" | "team" | "user") and sets the next reset time,
	// only if the stored budget_reset_at is still <= now (compare-and-set so replicas don't double reset).
	ResetBudget(ctx context.Context, entity, id string, now time.Time, next time.Time) error
	// SetSpend overwrites the current-window spend of an entity (admin "reset spend"); total_spend is untouched.
	SetSpend(ctx context.Context, entity, id string, spend float64) error

	// WriteSpend inserts log rows and applies spend deltas (spend, total_spend, key last_used_at) in ONE transaction.
	// Must be idempotent on SpendLog.RequestID (duplicate rows ignored together with nothing else failing).
	WriteSpend(ctx context.Context, logs []SpendLog, deltas []SpendDelta) error
	QueryLogs(ctx context.Context, f LogFilter) ([]SpendLog, int, error)
	// Summary aggregates logs. groupBy: "day" | "model" | "key" | "team" | "user" | "provider" | "deployment" | "project" | "" (single total row).
	Summary(ctx context.Context, f LogFilter, groupBy string) ([]SummaryRow, error)
	// Purge deletes spend logs / audit logs older than the cutoffs (zero time = skip). Returns rows deleted.
	Purge(ctx context.Context, logsBefore, auditBefore time.Time) (int64, error)

	InsertAudit(ctx context.Context, a *AuditLog) error
	QueryAudit(ctx context.Context, f AuditFilter) ([]AuditLog, int, error)

	UpsertModel(ctx context.Context, m *ModelRecord) error
	DeleteModel(ctx context.Context, id string) error
	ListModels(ctx context.Context) ([]ModelRecord, error)
}

// StreamEvent is one server-sent event from an upstream. Data holds the raw JSON payload
// (without the "data: " prefix). The OpenAI "[DONE]" sentinel is never surfaced; the stream ends with io.EOF.
type StreamEvent struct {
	Event string // SSE "event:" field ("" for OpenAI-format streams)
	Data  []byte
}

// Stream is a pull-based SSE stream. Recv returns io.EOF at a clean end.
// Close must be idempotent and release the underlying connection.
type Stream interface {
	Recv() (StreamEvent, error)
	Close() error
}

// Alert is a notification pushed to 飞书/钉钉/企业微信/webhook.
type Alert struct {
	Type      string // "budget" | "cooldown" | "failure" | "guardrail" | "system"
	Level     string // "info" | "warn" | "error"
	Title     string
	Body      string
	DedupeKey string // alerts with the same key are suppressed within the configured interval
}

// Alerter delivers alerts asynchronously; Notify never blocks the request path.
type Alerter interface {
	Notify(a Alert)
}
