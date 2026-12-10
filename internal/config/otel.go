package config

import (
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"
)

// OTel configures OpenTelemetry export over OTLP/HTTP (binary protobuf). See config.example.yaml.
type OTel struct {
	Enabled bool `yaml:"enabled"`
	// Endpoint is the OTLP/HTTP base URL (e.g. http://otel-collector:4318); /v1/traces, /v1/metrics and
	// /v1/logs are appended. The *_endpoint fields override it per signal with a full URL. When empty the
	// standard OTEL_EXPORTER_OTLP_ENDPOINT environment variable is used.
	Endpoint        string            `yaml:"endpoint"`
	TracesEndpoint  string            `yaml:"traces_endpoint"`
	MetricsEndpoint string            `yaml:"metrics_endpoint"`
	LogsEndpoint    string            `yaml:"logs_endpoint"`
	Headers         map[string]string `yaml:"headers"`     // e.g. Authorization: "Bearer os.environ/..." is NOT expanded; use ${ENV}
	Compression     string            `yaml:"compression"` // gzip (default) | none
	Timeout         Duration          `yaml:"timeout"`     // per export attempt, default 10s
	InsecureSkipTLS bool              `yaml:"insecure_skip_verify"`
	CAFile          string            `yaml:"ca_file"`

	Traces  *bool `yaml:"traces"`  // default true
	Metrics bool  `yaml:"metrics"` // default false
	Logs    bool  `yaml:"logs"`    // default false

	// SampleRatio is the head sampling ratio for traces the gateway starts (0..1, default 1).
	SampleRatio *float64 `yaml:"sample_ratio"`
	// ParentBased follows the caller's sampled flag when the request carries a valid traceparent
	// (default true); false applies sample_ratio to those requests as well.
	ParentBased *bool `yaml:"parent_based"`
	// AlwaysSampleErrors exports the trace of every failed or blocked request regardless of the ratio
	// (default true).
	AlwaysSampleErrors *bool `yaml:"always_sample_errors"`
	// AcceptTraceparent joins the caller's trace (W3C traceparent / tracestate request headers), default true.
	AcceptTraceparent *bool `yaml:"accept_traceparent"`
	// PropagateUpstream sends traceparent / tracestate to the upstream provider, default true.
	PropagateUpstream *bool `yaml:"propagate_upstream"`
	// CaptureContent adds prompts and completions (after input guardrails masked them) to spans. Default false.
	CaptureContent bool `yaml:"capture_content"`
	MaxContentKB   int  `yaml:"max_content_kb"` // per captured attribute, default 32

	ServiceName        string            `yaml:"service_name"`        // default "stllm" (or OTEL_SERVICE_NAME)
	ServiceInstanceID  string            `yaml:"service_instance_id"` // default: random per process
	ResourceAttributes map[string]string `yaml:"resource_attributes"`

	QueueSize       int      `yaml:"queue_size"`        // spans / log records buffered, default 8192
	BatchSize       int      `yaml:"batch_size"`        // default 512
	FlushInterval   Duration `yaml:"flush_interval"`    // default 2s
	MetricInterval  Duration `yaml:"metric_interval"`   // default 60s
	MaxRetryElapsed Duration `yaml:"max_retry_elapsed"` // default 30s
	MetricMaxSeries int      `yaml:"metric_max_series"` // per instrument, default 2000
}

func boolDefault(p **bool, v bool) {
	if *p == nil {
		*p = &v
	}
}

func (o *OTel) applyDefaults() {
	boolDefault(&o.Traces, true)
	boolDefault(&o.ParentBased, true)
	boolDefault(&o.AlwaysSampleErrors, true)
	boolDefault(&o.AcceptTraceparent, true)
	boolDefault(&o.PropagateUpstream, true)
	if o.SampleRatio == nil {
		one := 1.0
		o.SampleRatio = &one
	}
	if o.MaxContentKB == 0 {
		o.MaxContentKB = 32
	}
	if !o.Enabled {
		return
	}
	if o.Endpoint == "" && o.TracesEndpoint == "" && o.MetricsEndpoint == "" && o.LogsEndpoint == "" {
		o.Endpoint = strings.TrimSpace(os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT"))
	}
	if o.ServiceName == "" {
		if o.ServiceName = strings.TrimSpace(os.Getenv("OTEL_SERVICE_NAME")); o.ServiceName == "" {
			o.ServiceName = "stllm"
		}
	}
}

func (o *OTel) validate() error {
	if !o.Enabled {
		return nil
	}
	if !*o.Traces && !o.Metrics && !o.Logs {
		return fmt.Errorf("otel: 已启用但 traces / metrics / logs 全部关闭")
	}
	check := func(name, raw string, required bool) error {
		if raw == "" {
			if required {
				return fmt.Errorf("otel.%s 不能为空 (示例: http://otel-collector:4318)", name)
			}
			return nil
		}
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("otel.%s 必须是 http:// 或 https:// 地址", name)
		}
		return nil
	}
	needBase := (*o.Traces && o.TracesEndpoint == "") || (o.Metrics && o.MetricsEndpoint == "") || (o.Logs && o.LogsEndpoint == "")
	if err := check("endpoint", o.Endpoint, needBase); err != nil {
		return err
	}
	for name, raw := range map[string]string{"traces_endpoint": o.TracesEndpoint, "metrics_endpoint": o.MetricsEndpoint, "logs_endpoint": o.LogsEndpoint} {
		if err := check(name, raw, false); err != nil {
			return err
		}
	}
	switch strings.ToLower(o.Compression) {
	case "", "gzip", "none":
	default:
		return fmt.Errorf("otel.compression 仅支持 gzip 或 none")
	}
	if r := *o.SampleRatio; r < 0 || r > 1 || r != r {
		return fmt.Errorf("otel.sample_ratio 必须在 0 到 1 之间")
	}
	if o.MaxContentKB < 0 || o.MaxContentKB > 1024 {
		return fmt.Errorf("otel.max_content_kb 必须在 1 到 1024 之间")
	}
	if o.QueueSize < 0 || o.QueueSize > 1_000_000 || o.BatchSize < 0 || o.BatchSize > 10000 {
		return fmt.Errorf("otel.queue_size 必须在 1 到 1000000 之间, batch_size 在 1 到 10000 之间")
	}
	for name, d := range map[string]Duration{"timeout": o.Timeout, "flush_interval": o.FlushInterval,
		"metric_interval": o.MetricInterval, "max_retry_elapsed": o.MaxRetryElapsed} {
		if d < 0 || d.D() > time.Hour {
			return fmt.Errorf("otel.%s 必须在 0 到 1h 之间", name)
		}
	}
	return nil
}
