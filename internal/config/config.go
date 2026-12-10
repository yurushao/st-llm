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

	"stllm/internal/core"
	"stllm/internal/preset"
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
	Alerting    Alerting           `yaml:"alerting"`
	Logging     Logging            `yaml:"logging"`
	Deployments []*core.Deployment `yaml:"-"` // built from ModelList by Load
}

type Server struct {
	Host            string   `yaml:"host"`
	Port            int      `yaml:"port"`
	TLSCertFile     string   `yaml:"tls_cert_file"`
	TLSKeyFile      string   `yaml:"tls_key_file"`
	MaxBodyMB       int      `yaml:"max_body_mb"`       // request body cap, default 32
	ShutdownTimeout Duration `yaml:"shutdown_timeout"`  // graceful drain, default 30s
	AdminAllowedIPs []string `yaml:"admin_allowed_ips"` // CIDRs/IPs allowed to call management API + UI; empty = all
	TrustedProxies  []string `yaml:"trusted_proxies"`   // CIDRs whose X-Forwarded-For is trusted
	CORSOrigins     []string `yaml:"cors_origins"`
	Timezone        string   `yaml:"timezone"` // default Asia/Shanghai
	DisableUI       bool     `yaml:"disable_ui"`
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
}

type ModelEntry struct {
	ModelName     string       `yaml:"model_name"`
	Params        ModelParams  `yaml:"params"`
	LitellmParams *ModelParams `yaml:"litellm_params"` // accepted for LiteLLM config compatibility
	ModelInfo     ModelInfo    `yaml:"model_info"`
}

type ModelParams struct {
	Model         string            `yaml:"model" json:"model"` // "provider/upstream-model"
	APIKey        string            `yaml:"api_key" json:"api_key"`
	APIBase       string            `yaml:"api_base" json:"api_base"`
	APIVersion    string            `yaml:"api_version" json:"api_version"`
	Format        string            `yaml:"format" json:"format"` // override wire format
	Region        string            `yaml:"region" json:"region"`
	Weight        int               `yaml:"weight" json:"weight"`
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
}

type Cache struct {
	Enabled     bool     `yaml:"enabled"`
	Backend     string   `yaml:"backend"`       // memory | redis
	TTL         Duration `yaml:"ttl"`           // default 1h
	MaxEntries  int      `yaml:"max_entries"`   // memory backend, default 10000
	MaxEntryKB  int      `yaml:"max_entry_kb"`  // skip caching larger responses, default 512
	MaxMemoryMB int      `yaml:"max_memory_mb"` // memory backend byte cap, default 256
	Scope       string   `yaml:"scope"`         // global | team | key (default key: no cross-tenant leakage)
}

type RateLimit struct {
	Backend    string `yaml:"backend"` // memory | redis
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
}

type Callback struct {
	Type          string            `yaml:"type"` // webhook | file | langfuse
	URL           string            `yaml:"url"`  // webhook
	Headers       map[string]string `yaml:"headers"`
	Path          string            `yaml:"path"` // file (JSONL, rotated by size)
	MaxSizeMB     int               `yaml:"max_size_mb"`
	Host          string            `yaml:"host"` // langfuse
	PublicKey     string            `yaml:"public_key"`
	SecretKey     string            `yaml:"secret_key"`
	BatchSize     int               `yaml:"batch_size"`
	FlushInterval Duration          `yaml:"flush_interval"`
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
	cfg := &Config{}
	if len(root.Content) > 0 {
		dec := root.Content[0]
		if err := dec.Decode(cfg); err != nil {
			return nil, fmt.Errorf("配置文件解析失败: %w", err)
		}
	}
	cfg.applyDefaults()
	if err := cfg.build(); err != nil {
		return nil, err
	}
	return cfg, cfg.validate()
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
	if g.AuthCacheTTL == 0 {
		g.AuthCacheTTL = Duration(5 * time.Second)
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
}

func (c *Config) build() error {
	c.Deployments = c.Deployments[:0]
	seen := map[string]int{}
	for i := range c.ModelList {
		e := &c.ModelList[i]
		if e.LitellmParams != nil && e.Params.Model == "" {
			e.Params = *e.LitellmParams
		}
		d, err := BuildDeployment(e.ModelName, e.Params, e.ModelInfo, &c.Router, c.General.USDToCNY)
		if err != nil {
			return fmt.Errorf("model_list[%d] (%s): %w", i, e.ModelName, err)
		}
		d.Source = "config"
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
		Weight: p.Weight, Order: p.Order, RPM: p.RPM, TPM: p.TPM, MaxParallel: p.MaxParallel,
		Timeout: p.Timeout.D(), StreamIdle: p.StreamIdle.D(), Proxy: p.Proxy,
		Headers: p.Headers, ExtraBody: p.ExtraBody, DropParams: p.DropParams,
		StreamUsage: !ps.NoStreamUsage, SkipTLSVerify: p.SkipTLSVerify,
		Pricing: info.Pricing, MaxInputTok: info.MaxInputTokens, MaxOutputTok: info.MaxOutputTokens, Tags: info.Tags,
	}
	if p.StreamUsage != nil {
		d.StreamUsage = *p.StreamUsage
	}
	if d.APIBase == "" {
		return nil, fmt.Errorf("厂商 %s 需要显式配置 api_base", ps.Name)
	}
	if !strings.HasPrefix(d.APIBase, "http://") && !strings.HasPrefix(d.APIBase, "https://") {
		return nil, fmt.Errorf("api_base 必须以 http:// 或 https:// 开头: %s", d.APIBase)
	}
	switch d.Format {
	case core.FormatOpenAI, core.FormatAzure, core.FormatAnthropic:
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
	if d.Weight <= 0 {
		d.Weight = 1
	}
	if r != nil {
		if d.Timeout == 0 {
			d.Timeout = r.Timeout.D()
		}
		if d.StreamIdle == 0 {
			d.StreamIdle = r.StreamIdle.D()
		}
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
	sum := sha256.Sum256([]byte(strings.Join([]string{modelName, d.Provider, upstream, d.APIBase, d.APIVersion, d.APIKey}, "\x00")))
	d.ID = hex.EncodeToString(sum[:6])
	return d, nil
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
	if (c.Cache.Enabled && c.Cache.Backend == "redis" || c.RateLimit.Backend == "redis") && c.General.RedisURL == "" {
		return fmt.Errorf("使用 redis 后端时必须设置 general.redis_url")
	}
	if _, err := time.LoadLocation(c.Server.Timezone); err != nil {
		return fmt.Errorf("server.timezone 无效: %w", err)
	}
	for _, g := range c.Guardrails {
		switch g.Type {
		case "pii", "keyword", "regex", "webhook":
		default:
			return fmt.Errorf("guardrail %s: 不支持的 type %q", g.Name, g.Type)
		}
		for _, p := range g.Patterns {
			if _, err := regexp.Compile(p.Regex); err != nil {
				return fmt.Errorf("guardrail %s: 正则 %q 无效: %w", g.Name, p.Name, err)
			}
		}
	}
	return nil
}
