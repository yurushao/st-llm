package config

import (
	"reflect"
	"testing"

	"stllm/internal/core"
)

func TestNormalizeEndpoint(t *testing.T) {
	for in, want := range map[string]string{
		"/v1/embeddings": "/embeddings", "embeddings": "/embeddings", "/openai/v1/chat/completions": "/chat/completions",
		"V1/Messages/": "/messages", "/v1beta/models/gemini-pro:generateContent": "/generatecontent", "generateContent": "/generatecontent",
		"streamGenerateContent": "/streamgeneratecontent", "/v1/realtime": "/realtime", "/v1": "/", "": "", "  ": "",
		"/v1beta/interactions": "/interactions", "/v1x/foo": "/v1x/foo",
	} {
		if got := NormalizeEndpoint(in); got != want {
			t.Errorf("NormalizeEndpoint(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEndpointInfo(t *testing.T) {
	yes, no := true, false
	build := func(info ModelInfo) (*core.Deployment, error) {
		return BuildDeployment("m", ModelParams{Model: "custom/x", APIBase: "http://127.0.0.1:1/v1", APIKey: "k"}, info, nil, 7.2)
	}
	for _, tc := range []struct {
		name string
		info ModelInfo
		want []string // normalized allow-list; nil = unrestricted
		err  bool
	}{
		{"no mode", ModelInfo{}, nil, false},
		{"chat mode", ModelInfo{Mode: "chat"}, nil, false},
		{"embedding mode", ModelInfo{Mode: "embedding"}, []string{"/embeddings"}, false},
		{"audio mode", ModelInfo{Mode: "audio"}, []string{"/audio/speech", "/audio/transcriptions", "/audio/translations"}, false},
		{"litellm audio_transcription mode", ModelInfo{Mode: "audio_transcription"}, []string{"/audio/transcriptions", "/audio/translations"}, false},
		{"realtime mode", ModelInfo{Mode: "realtime"}, []string{"/realtime"}, false},
		{"mode default switched off", ModelInfo{Mode: "embedding", EndpointInfo: EndpointInfo{EnforceSupportedEndpoints: &no}}, nil, false},
		{"list without the flag is informational", ModelInfo{EndpointInfo: EndpointInfo{SupportedEndpoints: []any{"/v1/embeddings"}}}, nil, false},
		{"enforced list", ModelInfo{Mode: "embedding", EndpointInfo: EndpointInfo{SupportedEndpoints: []any{"/v1/embeddings", "chat/completions"}, EnforceSupportedEndpoints: &yes}},
			[]string{"/embeddings", "/chat/completions"}, false},
		{"enforced single string", ModelInfo{EndpointInfo: EndpointInfo{SupportedEndpoints: "/v1/rerank", EnforceSupportedEndpoints: &yes}}, []string{"/rerank"}, false},
		{"enforce without a list", ModelInfo{EndpointInfo: EndpointInfo{EnforceSupportedEndpoints: &yes}}, nil, true},
		{"list of the wrong type", ModelInfo{EndpointInfo: EndpointInfo{SupportedEndpoints: []any{1}, EnforceSupportedEndpoints: &yes}}, nil, true},
	} {
		d, err := build(tc.info)
		if (err != nil) != tc.err {
			t.Errorf("%s: err = %v", tc.name, err)
			continue
		}
		if err == nil && !reflect.DeepEqual(d.Endpoints, tc.want) {
			t.Errorf("%s: endpoints %v, want %v", tc.name, d.Endpoints, tc.want)
		}
	}
	// Audio prices: per-token USD (LiteLLM names) and per-mtok fields; never mixed into a CNY price list.
	d, err := build(ModelInfo{InputCostPerToken: 4e-6, OutputCostPerToken: 16e-6, EndpointInfo: EndpointInfo{InputCostPerAudioToken: 32e-6, OutputCostPerAudioToken: 64e-6, CacheReadCostPerAudioToken: 0.4e-6}})
	if err != nil || d.Pricing.Currency != "USD" || d.Pricing.AudioInputPerMTok != 32 || d.Pricing.AudioOutputPerMTok != 64 || d.Pricing.AudioCacheReadPerMTok < 0.399 || d.Pricing.AudioCacheReadPerMTok > 0.401 {
		t.Fatalf("per-token audio prices: %+v %v", d, err)
	}
	if _, err := build(ModelInfo{Pricing: core.Pricing{InputPerMTok: 2, OutputPerMTok: 8}, EndpointInfo: EndpointInfo{InputCostPerAudioToken: 32e-6}}); err == nil {
		t.Fatal("USD per-token audio prices on a CNY price list must be refused")
	}
	if _, err := build(ModelInfo{Pricing: core.Pricing{AudioInputPerMTok: -1}}); err == nil {
		t.Fatal("negative audio price must be refused")
	}
}

func TestDataPlaneDefaultsAndValidation(t *testing.T) {
	c := &Config{}
	c.applyDataPlaneDefaults()
	if c.General.PassthroughAccountResources != "admin" || c.General.GoogleNativeStreamDefault != "json_array" || !*c.Realtime.Enabled ||
		!*c.Realtime.MeterWebRTCCalls || c.Realtime.MaxMessageKB != 16<<10 || c.Realtime.MaxSessions != 2000 {
		t.Fatalf("defaults: %+v %+v", c.General.DataPlaneExt, c.Realtime)
	}
	if err := c.validateDataPlane(); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*Config){
		func(c *Config) { c.General.PassthroughAccountResources = "everyone" },
		func(c *Config) { c.General.GoogleNativeStreamDefault = "ndjson" },
		func(c *Config) { c.Realtime.MaxMessageKB = -1 },
		func(c *Config) { c.Realtime.BudgetCheckInterval = Duration(1) },
		func(c *Config) { c.Realtime.IdleTimeout = -1 },
	} {
		bad := &Config{}
		bad.applyDataPlaneDefaults()
		mutate(bad)
		if bad.validateDataPlane() == nil {
			t.Fatalf("invalid setting accepted: %+v %+v", bad.General.DataPlaneExt, bad.Realtime)
		}
	}
}
