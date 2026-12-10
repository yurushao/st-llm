package provider

import (
	"context"
	"net/http"
	"testing"

	"stllm/internal/core"
)

func TestRealtimeURLAndAuth(t *testing.T) {
	oa := &core.Deployment{Provider: "openai", Format: core.FormatOpenAI, APIBase: "https://api.openai.com/v1", APIKey: "sk-long-lived"}
	az := &core.Deployment{Provider: "azure", Format: core.FormatAzure, APIBase: "https://res.openai.azure.com/openai/deployments/x?api-version=2024-10-21", APIKey: "az-key", APIVersion: "2024-10-21"}
	for _, tc := range []struct {
		dep        *core.Deployment
		sub, query string
		want       string
	}{
		{oa, "", "model=gpt-realtime", "https://api.openai.com/v1/realtime?model=gpt-realtime"},
		{oa, "/client_secrets", "", "https://api.openai.com/v1/realtime/client_secrets"},
		{oa, "/calls/rtc_1/hangup", "", "https://api.openai.com/v1/realtime/calls/rtc_1/hangup"},
		{az, "", "model=dep", "https://res.openai.azure.com/openai/v1/realtime?model=dep"},
		{az, "/calls", "", "https://res.openai.azure.com/openai/v1/realtime/calls"},
	} {
		got, err := realtimeURL(tc.dep, tc.sub, tc.query)
		if err != nil || got != tc.want {
			t.Errorf("realtimeURL(%s, %q) = %q, %v; want %q", tc.dep.Provider, tc.sub, got, err, tc.want)
		}
	}
	for _, d := range []*core.Deployment{
		{Format: core.FormatAnthropic, APIBase: "https://api.anthropic.com"},
		{Format: core.FormatGemini, APIBase: "https://generativelanguage.googleapis.com"},
		{Format: core.FormatOpenAI, APIBase: "https://x", Cloud: &core.CloudParams{AWSRegion: "us-east-1"}},
	} {
		if RealtimeSupported(d) {
			t.Errorf("%s must not be a realtime upstream", d.Format)
		}
		if _, err := realtimeURL(d, "", ""); err == nil {
			t.Errorf("%s: realtimeURL must fail", d.Format)
		}
	}
	// Credentials: the deployment's key by default; an ephemeral secret replaces it entirely.
	h := http.Header{"Authorization": {"Bearer client-key"}, "Api-Key": {"client-key"}}
	realtimeAuth(h, oa, "")
	if h.Get("Authorization") != "Bearer sk-long-lived" || h.Get("Api-Key") != "" {
		t.Fatalf("openai auth: %v", h)
	}
	realtimeAuth(h, az, "")
	if h.Get("Api-Key") != "az-key" || h.Get("Authorization") != "" {
		t.Fatalf("azure auth: %v", h)
	}
	realtimeAuth(h, az, "ek_123")
	if h.Get("Authorization") != "Bearer ek_123" || h.Get("Api-Key") != "" {
		t.Fatalf("ephemeral auth must not send the long-lived key: %v", h)
	}
	// A deployment behind a mandatory proxy is refused rather than dialed around the proxy.
	px := *oa
	px.Proxy = "http://proxy.internal:3128"
	if _, err := New(Options{}).RealtimeDial(context.Background(), &px, RealtimeDialOptions{Query: "model=x"}); err == nil || core.AsError(err).Status != 400 {
		t.Fatalf("proxy deployment: %v", err)
	}
}

func TestRealtimeCallID(t *testing.T) {
	for in, want := range map[string]string{
		"/v1/realtime/calls/rtc_abc123": "rtc_abc123", "https://api.openai.com/v1/realtime/calls/rtc_X-1/": "rtc_X-1",
		"rtc_only": "rtc_only", "": "", "/v1/realtime/calls/": "calls", "/v1/realtime/calls/bad id": "", "/v1/realtime/calls/a%2Fb": "b",
		"/v1/realtime/calls/../../etc": "etc",
	} {
		if got := RealtimeCallID(in); got != want {
			t.Errorf("RealtimeCallID(%q) = %q, want %q", in, got, want)
		}
	}
}
