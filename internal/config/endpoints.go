package config

import (
	"fmt"
	"strings"

	"stllm/internal/core"
)

// EndpointInfo are the model_info fields about which gateway endpoints a deployment serves, and the Realtime
// audio prices.
//
// Gating (enforced by the gateway before any upstream call, see server/endpoint_gate.go):
//
//  1. enforce_supported_endpoints: true with a supported_endpoints list — the list is the allow-list
//     (LiteLLM's semantics; a list without the flag is informational, as in LiteLLM).
//  2. enforce_supported_endpoints: false — no gating at all, whatever the mode.
//  3. flag unset — derived from mode: embedding, image, rerank, audio, moderation and realtime deployments
//     serve only their own endpoint family; chat / completion / responses (and an unset mode) serve everything,
//     so configurations written before gating existed keep working.
type EndpointInfo struct {
	// SupportedEndpoints: a list of paths ("/v1/embeddings", "/chat/completions", "generateContent"), or one path.
	SupportedEndpoints        any   `yaml:"supported_endpoints" json:"supported_endpoints"`
	EnforceSupportedEndpoints *bool `yaml:"enforce_supported_endpoints" json:"enforce_supported_endpoints"`

	// LiteLLM-style per-token USD prices of audio tokens (Realtime API), used when the per-mtok fields of the
	// pricing are empty.
	InputCostPerAudioToken     float64 `yaml:"input_cost_per_audio_token" json:"input_cost_per_audio_token"`
	OutputCostPerAudioToken    float64 `yaml:"output_cost_per_audio_token" json:"output_cost_per_audio_token"`
	CacheReadCostPerAudioToken float64 `yaml:"cache_read_input_audio_token_cost" json:"cache_read_input_audio_token_cost"`

	// LiteLLM-style USD prices of usage that is not counted in tokens, used when the stllm fields
	// (audio_input_cost_per_second, audio_output_cost_per_second, cost_per_1k_search_units) are empty:
	// per second of audio (Realtime translation sessions) and per rerank query (one search unit).
	InputCostPerSecond  float64 `yaml:"input_cost_per_second" json:"input_cost_per_second"`
	OutputCostPerSecond float64 `yaml:"output_cost_per_second" json:"output_cost_per_second"`
	InputCostPerQuery   float64 `yaml:"input_cost_per_query" json:"input_cost_per_query"`
}

// NormalizeEndpoint reduces an endpoint spelling to its comparable form: lower case, one leading slash, without
// an /openai, /v1beta or /v1 prefix; a Google method ("models/x:generateContent", "generateContent") becomes
// "/generatecontent". "" for an empty input.
func NormalizeEndpoint(s string) string {
	s = strings.ToLower(strings.Trim(strings.TrimSpace(s), "/"))
	if s == "" {
		return ""
	}
	p := "/" + s
	for _, prefix := range []string{"/openai", "/v1beta", "/v1"} {
		if rest, ok := strings.CutPrefix(p, prefix); ok && (rest == "" || rest[0] == '/') {
			p = rest
		}
	}
	if i := strings.LastIndexByte(p, ':'); i >= 0 {
		p = "/" + p[i+1:]
	}
	if p == "" {
		return "/"
	}
	return p
}

// modeEndpoints is the endpoint family of the modes that restrict a deployment (rule 3 above), as shown to
// callers. LiteLLM's mode names are accepted next to stllm's.
var modeEndpoints = map[string][]string{
	core.ModeEmbedding:    {"/v1/embeddings"},
	core.ModeImage:        {"/v1/images/generations", "/v1/images/edits"},
	"image_generation":    {"/v1/images/generations", "/v1/images/edits"},
	core.ModeRerank:       {"/v1/rerank"},
	core.ModeAudio:        {"/v1/audio/speech", "/v1/audio/transcriptions"},
	"audio_speech":        {"/v1/audio/speech"},
	"audio_transcription": {"/v1/audio/transcriptions"},
	"moderation":          {"/v1/moderations"},
	core.ModeRealtime:     {"/v1/realtime"},
}

func applyEndpointInfo(d *core.Deployment, info ModelInfo) error {
	var listed []string
	switch v := info.SupportedEndpoints.(type) {
	case nil:
	case string:
		listed = []string{v}
	case []string:
		listed = v
	case []any:
		for _, e := range v {
			s, ok := e.(string)
			if !ok {
				return fmt.Errorf("model_info.supported_endpoints 必须是字符串列表")
			}
			listed = append(listed, s)
		}
	default:
		return fmt.Errorf("model_info.supported_endpoints 必须是字符串列表")
	}
	var shown []string
	switch {
	case info.EnforceSupportedEndpoints != nil && *info.EnforceSupportedEndpoints:
		for _, s := range listed {
			if NormalizeEndpoint(s) != "" && len(shown) < 32 {
				shown = append(shown, strings.TrimSpace(s))
			}
		}
		if len(shown) == 0 {
			return fmt.Errorf("model_info.enforce_supported_endpoints 需要同时提供非空的 supported_endpoints 列表, 例如 [\"/v1/embeddings\"]")
		}
	case info.EnforceSupportedEndpoints != nil: // explicit false: no gating
	default:
		shown = modeEndpoints[strings.ToLower(d.Mode)]
	}
	if len(shown) > 0 {
		d.EndpointsShown = shown
		d.Endpoints = make([]string, len(shown))
		for i, s := range shown {
			d.Endpoints[i] = NormalizeEndpoint(s)
		}
	}

	pr := &d.Pricing
	if pr.AudioInputPerMTok < 0 || pr.AudioOutputPerMTok < 0 || pr.AudioCacheReadPerMTok < 0 ||
		info.InputCostPerAudioToken < 0 || info.OutputCostPerAudioToken < 0 || info.CacheReadCostPerAudioToken < 0 {
		return fmt.Errorf("音频 token 单价不能为负数")
	}
	// Per-token audio prices are USD like input_cost_per_token; they only apply when the deployment is priced
	// in USD (or not priced at all yet), never mixed into a CNY price list.
	perToken := info.InputCostPerAudioToken > 0 || info.OutputCostPerAudioToken > 0 || info.CacheReadCostPerAudioToken > 0
	if perToken {
		cur := strings.ToUpper(pr.Currency)
		usdTokens := (info.InputCostPerToken > 0 || info.OutputCostPerToken > 0) && pr.InputPerMTok == 0 && pr.OutputPerMTok == 0
		if cur == "USD" || (cur == "" && pr.InputPerMTok == 0 && pr.OutputPerMTok == 0) || usdTokens {
			if pr.AudioInputPerMTok == 0 {
				pr.AudioInputPerMTok = info.InputCostPerAudioToken * 1e6
			}
			if pr.AudioOutputPerMTok == 0 {
				pr.AudioOutputPerMTok = info.OutputCostPerAudioToken * 1e6
			}
			if pr.AudioCacheReadPerMTok == 0 {
				pr.AudioCacheReadPerMTok = info.CacheReadCostPerAudioToken * 1e6
			}
			if cur == "" {
				pr.Currency = "USD"
			}
		} else {
			return fmt.Errorf("input_cost_per_audio_token 等按 token 计价的音频单价以美元计, 不能与人民币价目混用; 请改用 audio_input_cost_per_mtok / audio_output_cost_per_mtok")
		}
	}
	if pr.AudioInputPerSecond < 0 || pr.AudioOutputPerSecond < 0 || pr.Per1KSearchUnits < 0 ||
		info.InputCostPerSecond < 0 || info.OutputCostPerSecond < 0 || info.InputCostPerQuery < 0 {
		return fmt.Errorf("按时长 / 按检索次数的单价不能为负数")
	}
	// The same rule for LiteLLM's per-second and per-query prices: USD, never mixed into a CNY price list.
	if info.InputCostPerSecond > 0 || info.OutputCostPerSecond > 0 || info.InputCostPerQuery > 0 {
		cur := strings.ToUpper(pr.Currency)
		usdTokens := (info.InputCostPerToken > 0 || info.OutputCostPerToken > 0) && pr.InputPerMTok == 0 && pr.OutputPerMTok == 0
		if cur == "USD" || (cur == "" && pr.InputPerMTok == 0 && pr.OutputPerMTok == 0) || usdTokens || perToken {
			if pr.AudioInputPerSecond == 0 {
				pr.AudioInputPerSecond = info.InputCostPerSecond
			}
			if pr.AudioOutputPerSecond == 0 {
				pr.AudioOutputPerSecond = info.OutputCostPerSecond
			}
			if pr.Per1KSearchUnits == 0 {
				pr.Per1KSearchUnits = info.InputCostPerQuery * 1000
			}
			if cur == "" {
				pr.Currency = "USD"
			}
		} else {
			return fmt.Errorf("input_cost_per_second / output_cost_per_second / input_cost_per_query 以美元计, 不能与人民币价目混用; 请改用 audio_input_cost_per_second / audio_output_cost_per_second / cost_per_1k_search_units")
		}
	}
	return nil
}
