package observe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"stllm/internal/config"
	"stllm/internal/core"
)

// datadogSink ships spend logs to the Datadog Logs intake (POST /api/v2/logs, DD-API-KEY header, gzip'd JSON
// array). Limits from the "Send logs" API reference are respected: at most 1000 entries and 5 MB uncompressed
// per request, 1 MB per log (prompt/response bodies are dropped from a log that would exceed it).
//
// Each entry carries the Datadog fields (ddsource, service, hostname, ddtags, message, status) and the whole
// spend log under the "stllm" attribute. Implemented from the public API reference; NOT verified against a
// real Datadog account. LLM Observability is not implemented.
type datadogSink struct {
	url      string
	apiKey   string
	source   string
	service  string
	host     string
	tags     string
	chunk    int
	compress bool
	client   *http.Client
	backoff  time.Duration
}

const (
	ddMaxEntries  = 1000
	ddMaxPayload  = 4500 << 10 // below the documented 5 MB uncompressed limit
	ddMaxLogBytes = 900 << 10  // below the documented 1 MB per log
)

func newDatadogSink(c config.Callback) (*datadogSink, error) {
	if c.APIKey == "" {
		return nil, errors.New("datadog 回调需要配置 api_key")
	}
	target := strings.TrimSpace(c.URL)
	if target == "" {
		site := strings.TrimSpace(c.Site)
		if site == "" {
			site = "datadoghq.com"
		}
		if strings.ContainsAny(site, "/:@?# ") {
			return nil, errors.New("datadog 回调的 site 应为站点域名，例如 datadoghq.com、datadoghq.eu、us5.datadoghq.com")
		}
		target = "https://http-intake.logs." + site + "/api/v2/logs"
	} else if !validHTTPURL(target) {
		return nil, errors.New("datadog 回调的 url 必须以 http:// 或 https:// 开头")
	}
	chunk := c.BatchSize
	if chunk <= 0 || chunk > ddMaxEntries {
		chunk = ddMaxEntries
	}
	client, err := newSinkHTTPClient(15*time.Second, c.SkipTLSVerify, c.CAFile)
	if err != nil {
		return nil, err
	}
	host, _ := os.Hostname()
	s := &datadogSink{url: target, apiKey: c.APIKey, source: c.Source, service: c.Service, host: host,
		tags: strings.Join(c.Tags, ","), chunk: chunk, compress: boolOr(c.Compress, true), client: client, backoff: 200 * time.Millisecond}
	if s.source == "" {
		s.source = "stllm"
	}
	if s.service == "" {
		s.service = "stllm"
	}
	return s, nil
}

func (s *datadogSink) Name() string { return "datadog" }

type ddEntry struct {
	Source    string         `json:"ddsource"`
	Tags      string         `json:"ddtags,omitempty"`
	Hostname  string         `json:"hostname,omitempty"`
	Service   string         `json:"service"`
	Message   string         `json:"message"`
	Status    string         `json:"status"`
	Timestamp int64          `json:"timestamp"` // epoch milliseconds
	Log       *core.SpendLog `json:"stllm"`
}

func (s *datadogSink) entry(l *core.SpendLog) []byte {
	status := "info"
	if l.Status != "" && l.Status != "success" {
		status = "error"
	}
	t := l.EndTime
	if t.IsZero() {
		t = l.StartTime
	}
	e := ddEntry{Source: s.source, Tags: s.tags, Hostname: s.host, Service: s.service, Status: status,
		Timestamp: t.UnixMilli(), Log: l,
		Message: fmt.Sprintf("%s %s model=%s status=%s http=%d tokens=%d cost=%.6f latency_ms=%d",
			l.RequestID, l.Endpoint, l.ModelGroup, l.Status, l.HTTPStatus, l.TotalTokens, l.Cost, l.LatencyMs)}
	b, err := json.Marshal(&e)
	if err == nil && len(b) > ddMaxLogBytes { // keep the metadata, drop the bodies
		slim := *l
		slim.RequestBody, slim.ResponseBody = "", ""
		e.Log = &slim
		b, err = json.Marshal(&e)
	}
	if err != nil || len(b) > ddMaxLogBytes {
		return nil
	}
	return b
}

func (s *datadogSink) Write(ctx context.Context, logs []core.SpendLog) error {
	var buf bytes.Buffer
	n := 0
	flush := func() error {
		if n == 0 {
			return nil
		}
		buf.WriteByte(']')
		err := s.post(ctx, buf.Bytes())
		buf.Reset()
		n = 0
		return err
	}
	for i := range logs {
		e := s.entry(&logs[i])
		if e == nil {
			continue
		}
		if n > 0 && (n >= s.chunk || buf.Len()+len(e)+2 > ddMaxPayload) {
			if err := flush(); err != nil {
				return err
			}
		}
		if n == 0 {
			buf.WriteByte('[')
		} else {
			buf.WriteByte(',')
		}
		buf.Write(e)
		n++
	}
	return flush()
}

func (s *datadogSink) post(ctx context.Context, payload []byte) error {
	body := payload
	if s.compress {
		body = gzipBytes(payload)
	}
	_, _, err := sendRetry(ctx, s.client, 3, s.backoff, func(ctx context.Context) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(body))
		if err != nil {
			return nil, errors.New("invalid request URL")
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("DD-API-KEY", s.apiKey)
		if s.compress {
			req.Header.Set("Content-Encoding", "gzip")
		}
		return req, nil
	})
	if err != nil {
		return fmt.Errorf("datadog: %w", err)
	}
	return nil
}

func (s *datadogSink) Close() error {
	s.client.CloseIdleConnections()
	return nil
}
