package config

import (
	"fmt"
	"time"
)

// DataPlaneExt are `general:` switches of the vendor-shaped client surfaces (pass-through, Google-native).
type DataPlaneExt struct {
	// PassthroughAccountResources decides who may send a vendor pass-through request that names no model
	// (file, batch, cached-content, stored-response and listing APIs under /openai, /gemini, …). Such a request
	// acts on resources of the provider ACCOUNT behind the deployment: the gateway cannot tell which caller
	// owns a file or batch there, so everyone who is admitted can list, read and delete everyone else's.
	//
	//	admin   (default) master key and admin keys only
	//	granted admins, plus keys whose own metadata — or, when the key lists none, whose team's metadata —
	//	        carries allowed_passthrough_routes (LiteLLM's field): a list of gateway path prefixes such as
	//	        "/openai/v1/files" or "/gemini"
	//	any     every key that may call a model group of that vendor. Only sound when one provider account
	//	        serves exactly one tenant (one gateway, or one set of deployments, per customer).
	PassthroughAccountResources string `yaml:"passthrough_account_resources"`
	// GoogleNativeStreamDefault is the framing of POST /v1beta/models/{model}:streamGenerateContent when the
	// request does not say (neither ?alt=sse nor "Accept: text/event-stream"): "json_array" (default; what
	// Google's API does) or "sse" (what LiteLLM does for the same route). Google's SDKs always send alt=sse.
	GoogleNativeStreamDefault string `yaml:"google_native_stream_default"`
}

// Realtime configures the OpenAI Realtime API surface: the WebSocket proxy (GET /v1/realtime) and the HTTP
// routes (client_secrets, calls, sessions). See server/realtime.go.
type Realtime struct {
	// Enabled: default true. When false the routes answer 404.
	Enabled *bool `yaml:"enabled"`
	// MaxMessageKB caps one WebSocket message in either direction (default 16384 = 16 MiB; audio is sent as
	// base64 inside JSON events). A larger message closes the session with code 1009.
	MaxMessageKB int `yaml:"max_message_kb"`
	// IdleTimeout closes a session on which neither side sent anything for this long (default 10m).
	IdleTimeout Duration `yaml:"idle_timeout"`
	// MaxSessionDuration closes a session after this long whatever its activity (default 2h; negative = no limit).
	MaxSessionDuration Duration `yaml:"max_session_duration"`
	// HandshakeTimeout bounds the upstream connection + upgrade (default 15s).
	HandshakeTimeout Duration `yaml:"handshake_timeout"`
	// WriteTimeout bounds one write to a peer that stopped reading (default 30s): backpressure never holds
	// a session forever.
	WriteTimeout Duration `yaml:"write_timeout"`
	// PingInterval: the gateway pings both peers this often to keep intermediaries from dropping the
	// connection (default 30s; negative = off).
	PingInterval Duration `yaml:"ping_interval"`
	// BudgetCheckInterval: how often a running session re-validates the key (revoked, blocked, expired) and
	// its budgets (default 30s; also re-checked after every billed response). A failing check closes the
	// session with code 1008.
	BudgetCheckInterval Duration `yaml:"budget_check_interval"`
	// MaxSessions caps concurrent realtime sessions on this gateway process (default 2000; negative = no cap).
	MaxSessions int `yaml:"max_sessions"`
	// MeterWebRTCCalls: after relaying a WebRTC SDP exchange (POST /v1/realtime/calls) the gateway joins the
	// call's event channel upstream as an observer to meter and bill it, and hangs the call up when the
	// caller's budget is exhausted or its key revoked. Default true. When the observer cannot join, the call
	// is hung up and the client gets 503: a call the gateway cannot meter is not started.
	MeterWebRTCCalls *bool `yaml:"meter_webrtc_calls"`
	// LogEvents stores the text of the session (user text items, transcripts and text output) in the spend
	// rows when general.store_prompts is on. Default true. Audio is never stored.
	LogEvents *bool `yaml:"log_events"`
}

func (c *Config) applyDataPlaneDefaults() {
	g := &c.General
	if g.PassthroughAccountResources == "" {
		g.PassthroughAccountResources = "admin"
	}
	if g.GoogleNativeStreamDefault == "" {
		g.GoogleNativeStreamDefault = "json_array"
	}
	r := &c.Realtime
	t := true
	if r.Enabled == nil {
		r.Enabled = &t
	}
	if r.MeterWebRTCCalls == nil {
		r.MeterWebRTCCalls = &t
	}
	if r.LogEvents == nil {
		r.LogEvents = &t
	}
	if r.MaxMessageKB == 0 {
		r.MaxMessageKB = 16 << 10
	}
	if r.IdleTimeout == 0 {
		r.IdleTimeout = Duration(10 * time.Minute)
	}
	if r.MaxSessionDuration == 0 {
		r.MaxSessionDuration = Duration(2 * time.Hour)
	}
	if r.HandshakeTimeout == 0 {
		r.HandshakeTimeout = Duration(15 * time.Second)
	}
	if r.WriteTimeout == 0 {
		r.WriteTimeout = Duration(30 * time.Second)
	}
	if r.PingInterval == 0 {
		r.PingInterval = Duration(30 * time.Second)
	}
	if r.BudgetCheckInterval == 0 {
		r.BudgetCheckInterval = Duration(30 * time.Second)
	}
	if r.MaxSessions == 0 {
		r.MaxSessions = 2000
	}
}

func (c *Config) validateDataPlane() error {
	switch c.General.PassthroughAccountResources {
	case "admin", "granted", "any":
	default:
		return fmt.Errorf("general.passthrough_account_resources: 不支持的取值 %q (可选: admin, granted, any)", c.General.PassthroughAccountResources)
	}
	switch c.General.GoogleNativeStreamDefault {
	case "json_array", "sse":
	default:
		return fmt.Errorf("general.google_native_stream_default: 不支持的取值 %q (可选: json_array, sse)", c.General.GoogleNativeStreamDefault)
	}
	r := &c.Realtime
	if r.MaxMessageKB < 1 || r.MaxMessageKB > 256<<10 {
		return fmt.Errorf("realtime.max_message_kb 必须在 1 到 262144 之间")
	}
	if r.IdleTimeout < 0 || r.HandshakeTimeout < 0 || r.WriteTimeout < 0 {
		return fmt.Errorf("realtime 的 idle_timeout / handshake_timeout / write_timeout 不能为负数")
	}
	if r.BudgetCheckInterval.D() < time.Second {
		return fmt.Errorf("realtime.budget_check_interval 不能小于 1s")
	}
	return nil
}
