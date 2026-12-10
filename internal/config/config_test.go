package config

import (
	"os"
	"strings"
	"testing"
	"time"

	"stllm/internal/core"
)

const minimal = `
general: { master_key: sk-master-0123456789abcdef }
model_list:
  - model_name: deepseek-chat
    params: { model: deepseek/deepseek-chat, api_key: os.environ/TEST_DS_KEY, rpm: 10, timeout: 45 }
    model_info: { input_cost_per_mtok: 2, output_cost_per_mtok: 8 }
  - model_name: claude
    litellm_params: { model: anthropic/claude-sonnet-4-5, api_key: "k-${TEST_DS_KEY}-x" }
    model_info: { input_cost_per_token: 0.000003, output_cost_per_token: 0.000015 }
  - model_name: local
    params: { model: Qwen2.5-72B, api_base: "http://10.0.0.1:8000/v1/" }
  - model_name: az
    params: { model: azure/dep1, api_base: "https://x.openai.azure.com" }
`

func TestParseDefaultsAndPresets(t *testing.T) {
	t.Setenv("TEST_DS_KEY", "secret")
	cfg, err := Parse([]byte(minimal))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Port != 4000 || cfg.Server.Timezone != "Asia/Shanghai" || cfg.Router.Strategy != "simple-shuffle" ||
		cfg.General.SecretKey != cfg.General.MasterKey || cfg.Cache.Scope != "key" || !*cfg.RateLimit.FailOpen {
		t.Fatalf("defaults not applied: %+v", cfg)
	}
	if len(cfg.Deployments) != 4 {
		t.Fatalf("deployments = %d", len(cfg.Deployments))
	}
	ds, cl, lo, az := cfg.Deployments[0], cfg.Deployments[1], cfg.Deployments[2], cfg.Deployments[3]
	if ds.APIBase != "https://api.deepseek.com/v1" || ds.APIKey != "secret" || ds.Region != core.RegionCN || ds.Format != core.FormatOpenAI ||
		ds.Timeout != 45*time.Second || ds.RPM != 10 || ds.Weight != 1 || ds.Pricing.Currency != "CNY" || !ds.StreamUsage {
		t.Fatalf("deepseek: %+v", ds)
	}
	if cl.Format != core.FormatAnthropic || cl.Region != core.RegionGlobal || cl.APIKey != "k-secret-x" ||
		cl.Pricing.Currency != "USD" || cl.Pricing.InputPerMTok != 3 || cl.Pricing.OutputPerMTok != 15 || cl.Timeout != 600*time.Second {
		t.Fatalf("claude (litellm_params + per-token USD): %+v", cl)
	}
	if lo.Provider != "custom" || lo.UpstreamModel != "Qwen2.5-72B" || lo.APIBase != "http://10.0.0.1:8000/v1" || lo.Region != core.RegionPrivate {
		t.Fatalf("custom endpoint: %+v", lo)
	}
	if az.Format != core.FormatAzure || az.APIVersion == "" || az.UpstreamModel != "dep1" {
		t.Fatalf("azure: %+v", az)
	}
	ids := map[string]bool{}
	for _, d := range cfg.Deployments {
		if d.ID == "" || ids[d.ID] {
			t.Fatalf("deployment ids must be unique and stable: %q", d.ID)
		}
		ids[d.ID] = true
	}
	again, _ := Parse([]byte(minimal))
	if again.Deployments[0].ID != ds.ID {
		t.Fatal("deployment id must be deterministic across reloads")
	}
}

func TestValidationErrors(t *testing.T) {
	os.Unsetenv("NOPE_MISSING")
	cases := map[string]string{
		"missing env":      "general: { master_key: os.environ/NOPE_MISSING }",
		"short master":     "general: { master_key: short }",
		"bad strategy":     "general: { master_key: sk-master-0123456789abcdef }\nrouter: { routing_strategy: magic }",
		"unknown provider": "general: { master_key: sk-master-0123456789abcdef }\nmodel_list: [{ model_name: a, params: { model: nosuch/model } }]",
		"no api_base":      "general: { master_key: sk-master-0123456789abcdef }\nmodel_list: [{ model_name: a, params: { model: vllm/m } }]",
		"bad scheme":       "general: { master_key: sk-master-0123456789abcdef }\nmodel_list: [{ model_name: a, params: { model: custom/m, api_base: ftp://x } }]",
		"bad region":       "general: { master_key: sk-master-0123456789abcdef }\nmodel_list: [{ model_name: a, params: { model: deepseek/m, region: mars } }]",
		"bad currency":     "general: { master_key: sk-master-0123456789abcdef }\nmodel_list: [{ model_name: a, params: { model: deepseek/m }, model_info: { currency: EUR } }]",
		"redis missing":    "general: { master_key: sk-master-0123456789abcdef }\nrate_limit: { backend: redis }",
		"bad regex":        "general: { master_key: sk-master-0123456789abcdef }\nguardrails: [{ type: regex, patterns: [{ name: x, regex: '(' }] }]",
		"bad guardrail":    "general: { master_key: sk-master-0123456789abcdef }\nguardrails: [{ type: magic }]",
		"bad duration":     "general: { master_key: sk-master-0123456789abcdef }\nrouter: { timeout: soon }",
		"bad yaml":         "general: [",
		"bad timezone":     "general: { master_key: sk-master-0123456789abcdef }\nserver: { timezone: Mars/Olympus }",
	}
	for name, y := range cases {
		if _, err := Parse([]byte(y)); err == nil {
			t.Errorf("%s: expected an error", name)
		} else if strings.Contains(err.Error(), "sk-master-0123456789abcdef") {
			t.Errorf("%s: error leaks the master key: %v", name, err)
		}
	}
}

func TestExampleConfigIsValid(t *testing.T) {
	for _, k := range []string{"STLLM_MASTER_KEY", "STLLM_SECRET_KEY", "DEEPSEEK_API_KEY", "DASHSCOPE_API_KEY_A", "DASHSCOPE_API_KEY_B",
		"ZHIPU_API_KEY", "ARK_API_KEY", "ANTHROPIC_API_KEY", "AZURE_API_KEY", "SILICONFLOW_API_KEY"} {
		t.Setenv(k, "example-value-0123456789")
	}
	cfg, err := Load("../../config.example.yaml")
	if err != nil {
		t.Fatalf("config.example.yaml must stay valid: %v", err)
	}
	if len(cfg.Deployments) < 8 || len(cfg.Guardrails) != 2 {
		t.Fatalf("unexpected example content: %d deployments, %d guardrails", len(cfg.Deployments), len(cfg.Guardrails))
	}
}

func TestEnvInNumericField(t *testing.T) {
	t.Setenv("TEST_PORT", "4321")
	t.Setenv("TEST_NUMERIC_SECRET", "1234567890123456")
	cfg, err := Parse([]byte("server: { port: os.environ/TEST_PORT }\ngeneral: { master_key: os.environ/TEST_NUMERIC_SECRET }"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.Port != 4321 || cfg.General.MasterKey != "1234567890123456" {
		t.Fatalf("port=%d master=%q", cfg.Server.Port, cfg.General.MasterKey)
	}
}

func TestLoggingMetricsPerKey(t *testing.T) {
	const head = "general: { master_key: sk-master-0123456789abcdef }\n"
	cfg, err := Parse([]byte(head))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Logging.MetricsPerKey || cfg.Logging.MetricsMaxSeries != DefaultMetricsMaxSeries || DefaultMetricsMaxSeries != 2000 {
		t.Fatalf("defaults: per_key=%v max_series=%d", cfg.Logging.MetricsPerKey, cfg.Logging.MetricsMaxSeries)
	}
	cfg, err = Parse([]byte(head + "logging: { metrics_per_key: true, metrics_max_series: 50 }"))
	if err != nil || !cfg.Logging.MetricsPerKey || cfg.Logging.MetricsMaxSeries != 50 {
		t.Fatalf("explicit values: %+v, %v", cfg.Logging, err)
	}
	for _, bad := range []string{"-1", "1000001", "many"} {
		if _, err := Parse([]byte(head + "logging: { metrics_per_key: true, metrics_max_series: " + bad + " }")); err == nil {
			t.Errorf("metrics_max_series: %s must be rejected", bad)
		}
	}
}

func TestRouterKeysQueueAndRetryAfter(t *testing.T) {
	cfg, err := Parse([]byte(`
general: { master_key: sk-test-master-key-000000 }
router: { num_retries: 1, fallbacks: { a: [b] }, retry_after: 3 }
queue: { max_size: 5, max_wait: 2s }
model_list:
  - model_name: a
    params: { model: deepseek/deepseek-chat, api_key: k }
  - model_name: b
    params: { model: deepseek/deepseek-chat, api_key: k2 }
  - model_name: c
    params: { model: azure/dep, credential_name: shared }
`))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Router.Keys["num_retries"] || !cfg.Router.Keys["fallbacks"] || !cfg.Router.Keys["retry_after"] || cfg.Router.Keys["cooldown_time"] || cfg.Router.Keys["routing_strategy"] {
		t.Fatalf("router keys: %v", cfg.Router.Keys)
	}
	if cfg.Router.RetryAfter != 3 || cfg.Queue.MaxSize != 5 || cfg.Queue.MaxPerKey != 100 || cfg.Queue.MaxWait.D() != 2*time.Second {
		t.Fatalf("queue / retry_after: %+v %d", cfg.Queue, cfg.Router.RetryAfter)
	}
	if cfg.Router.HealthCheckSpendLogs == nil || !*cfg.Router.HealthCheckSpendLogs {
		t.Fatal("health_check_spend_logs should default to true")
	}
	var c *core.Deployment
	for _, d := range cfg.Deployments {
		if d.ModelName == "c" {
			c = d
		}
	}
	if c == nil || c.CredentialName != "shared" || c.APIBase != "" || c.APIKey != "" {
		t.Fatalf("deployment with a credential reference: %+v", c)
	}
	for _, bad := range []string{
		"router: { retry_after: -1 }", "router: { retry_after: 301 }", "queue: { max_size: -1 }", "queue: { max_wait: 2h }",
		"model_list:\n  - model_name: x\n    params: { model: deepseek/deepseek-chat, api_key: k, credential_name: s }",
	} {
		if _, err := Parse([]byte("general: { master_key: sk-test-master-key-000000 }\n" + bad)); err == nil {
			t.Fatalf("accepted: %s", bad)
		}
	}
	empty, err := Parse([]byte("general: { master_key: sk-test-master-key-000000 }\n"))
	if err != nil || len(empty.Router.Keys) != 0 || empty.Queue.MaxSize != 1000 || empty.Queue.MaxWait.D() != time.Minute {
		t.Fatalf("defaults: %v %+v", err, empty)
	}
}
