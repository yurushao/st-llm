package server

import (
	"fmt"
	"os"
	"strings"

	"stllm/internal/config"
	"stllm/internal/core"
	"stllm/internal/preset"
)

// This file holds the LiteLLM-compatibility layer for runtime-defined models (/model/new, /model/update, /model/info).
// LiteLLM clients send "litellm_params" with a few conventions the native "params" block does not have:
//   - api_key / api_base may be "os.environ/NAME" references resolved by the gateway process;
//   - the provider prefix may be omitted for well-known model families ("gpt-4o", "claude-...");
//   - a provider's default endpoint can be overridden process-wide with <PROVIDER>_API_BASE / <PROVIDER>_BASE_URL;
//   - per-token prices live in litellm_params (input_cost_per_token ...), not only in model_info;
//   - mock_response makes the deployment answer locally without calling any upstream.

// bareModelProviders maps well-known model-name prefixes to the provider LiteLLM would infer for them.
var bareModelProviders = []struct{ prefix, provider string }{
	{"gpt-", "openai"}, {"chatgpt-", "openai"}, {"o1", "openai"}, {"o3", "openai"}, {"o4", "openai"},
	{"text-embedding-", "openai"}, {"dall-e", "openai"}, {"whisper-", "openai"}, {"tts-", "openai"},
	{"claude-", "anthropic"}, {"gemini-", "gemini"}, {"deepseek-", "deepseek"}, {"qwen-", "dashscope"},
	{"glm-", "zhipu"}, {"moonshot-", "moonshot"},
}

func inferProvider(model string) string {
	for _, p := range bareModelProviders {
		if strings.HasPrefix(model, p.prefix) {
			return p.provider
		}
	}
	return ""
}

// envRefValue resolves a LiteLLM-style "os.environ/NAME" reference; other values are returned unchanged.
func envRefValue(v string) string {
	if name, ok := strings.CutPrefix(v, "os.environ/"); ok {
		if !envRefAllowed(name) {
			return ""
		}
		return os.Getenv(name)
	}
	return v
}

// envRefAllowed rejects references to the gateway's own secrets and infrastructure credentials.
func envRefAllowed(name string) bool {
	up := strings.ToUpper(name)
	if strings.HasPrefix(up, "STLLM_") {
		return false
	}
	for _, bad := range []string{"DB_PASSWORD", "DATABASE_URL", "REDIS_PASSWORD", "REDIS_URL", "MASTER_KEY", "SECRET_KEY"} {
		if strings.Contains(up, bad) {
			return false
		}
	}
	return name != ""
}

// providerEnvBase returns the process-wide endpoint override for a provider, e.g. OPENAI_API_BASE or
// OPENAI_BASE_URL for "openai" (the same variables LiteLLM and the vendor SDKs honour).
func providerEnvBase(provider string) string {
	up := strings.ToUpper(strings.ReplaceAll(provider, "-", "_"))
	for _, name := range []string{up + "_API_BASE", up + "_BASE_URL"} {
		if v := strings.TrimSpace(os.Getenv(name)); v != "" {
			return v
		}
	}
	return ""
}

func numberOf(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	}
	return 0, false
}

// modelSpec converts the stored params/model_info maps of a runtime-defined model into the typed config
// structures, applying the LiteLLM conventions above. apiKey handling (decryption) stays with the caller:
// the returned params carry api_key exactly as stored.
func modelSpec(recParams, recInfo map[string]any) (config.ModelParams, config.ModelInfo, string, error) {
	var p config.ModelParams
	var info config.ModelInfo
	params, inf := shallowCopy(recParams), shallowCopy(recInfo)
	mock, _ := params["mock_response"].(string)

	// LiteLLM's drop_params is a boolean ("drop what the provider rejects"); ours is an explicit list.
	if _, isList := params["drop_params"].([]any); !isList {
		delete(params, "drop_params")
	}
	// LiteLLM keeps deployment tags in litellm_params.
	if tags, ok := params["tags"].([]any); ok && inf["tags"] == nil {
		inf["tags"] = tags
	}
	// Per-token prices given in litellm_params act as the deployment's custom pricing.
	for _, f := range []string{"input_cost_per_token", "output_cost_per_token"} {
		if _, has := inf[f]; !has {
			if v, ok := numberOf(params[f]); ok {
				inf[f] = v
			}
		}
	}
	for from, to := range map[string]string{
		"cache_read_input_token_cost": "cache_read_cost_per_mtok", "cache_creation_input_token_cost": "cache_write_cost_per_mtok",
	} {
		v, ok := numberOf(params[from])
		if !ok {
			v, ok = numberOf(inf[from])
		}
		if _, has := inf[to]; ok && !has {
			inf[to] = v * 1e6
		}
	}
	// Type-tolerant decoding: LiteLLM clients send fields we do not model (aws_*, vertex_*, ...); ignore those
	// whose JSON type does not fit instead of rejecting the whole request.
	for _, m := range []map[string]any{params, inf} {
		for k, v := range m {
			if v == nil {
				delete(m, k)
			}
		}
	}
	if err := remarshal(params, &p); err != nil {
		return p, info, "", fmt.Errorf("params 字段类型不正确: %w", err)
	}
	if err := remarshal(inf, &info); err != nil {
		return p, info, "", fmt.Errorf("model_info 字段类型不正确: %w", err)
	}
	p.APIBase = envRefValue(p.APIBase)

	provider, _, hasPrefix := strings.Cut(p.Model, "/")
	if _, known := preset.Lookup(provider); !hasPrefix || !known {
		if inferred := inferProvider(p.Model); inferred != "" && !hasPrefix {
			provider = inferred
			p.Model = inferred + "/" + p.Model
		} else {
			provider = ""
		}
	}
	if p.APIBase == "" && provider != "" {
		p.APIBase = providerEnvBase(provider)
	}
	if mock != "" && p.APIBase == "" && provider == "" {
		// A mock deployment never calls out; give unknown providers a placeholder endpoint so it validates.
		p.APIBase = "http://mock.invalid"
	}
	return p, info, mock, nil
}

// litellmParamsView renders stored params for /model/info without ever exposing a credential.
func litellmParamsView(d *core.Deployment, stored map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range stored {
		switch k {
		case "api_key", "aws_secret_access_key", "aws_access_key_id", "aws_session_token", "vertex_credentials", "s3_secret_access_key", "s3_access_key_id":
			continue
		}
		out[k] = v
	}
	out["model"] = d.Provider + "/" + d.UpstreamModel
	if m, ok := stored["model"].(string); ok && m != "" {
		out["model"] = m
	}
	if d.Pricing.InputPerMTok > 0 || d.Pricing.OutputPerMTok > 0 {
		out["input_cost_per_token"] = d.Pricing.InputPerMTok / 1e6
		out["output_cost_per_token"] = d.Pricing.OutputPerMTok / 1e6
	}
	return out
}
