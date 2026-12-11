package observe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"stllm/internal/config"
	"stllm/internal/core"
)

// Sink is a spend-log callback. Write receives batches produced by the Recorder; the slice is shared with other
// sinks and must not be modified. Implementations must be safe for concurrent use.
type Sink interface {
	Name() string
	Write(ctx context.Context, logs []core.SpendLog) error
	Close() error
}

// NewSinks builds the configured callbacks. Any invalid entry fails the whole call (already built sinks are closed).
func NewSinks(cfgs []config.Callback, logger *slog.Logger) ([]Sink, error) {
	if logger == nil {
		logger = slog.Default()
	}
	sinks := make([]Sink, 0, len(cfgs))
	fail := func(i int, err error) ([]Sink, error) {
		for _, s := range sinks {
			_ = s.Close()
		}
		return nil, fmt.Errorf("logging.callbacks[%d]: %w", i, err)
	}
	for i, c := range cfgs {
		var (
			s   Sink
			err error
		)
		switch strings.ToLower(strings.TrimSpace(c.Type)) {
		case "webhook":
			s, err = newWebhookSink(c)
		case "file":
			s, err = newFileSink(c, logger)
		case "langfuse":
			s, err = newLangfuseSink(c)
		case "langfuse_otel":
			s, err = newLangfuseOTelSink(c, logger)
		case "s3":
			s, err = newS3Sink(c, logger)
		case "aliyun_sls", "sls":
			s, err = newSLSSink(c)
		case "datadog":
			s, err = newDatadogSink(c)
		case "elasticsearch", "opensearch":
			s, err = newElasticSink(c, strings.ToLower(strings.TrimSpace(c.Type)))
		case "kafka":
			s, err = newKafkaSink(c, logger)
		default:
			err = fmt.Errorf("不支持的回调类型 %q (可选: webhook, file, langfuse, langfuse_otel, s3, aliyun_sls, datadog, elasticsearch, opensearch, kafka)", c.Type)
		}
		if err != nil {
			return fail(i, err)
		}
		sinks = append(sinks, s)
	}
	return sinks, nil
}

// ---- shared HTTP helper ----

const maxRespBody = 64 << 10

// httpStatusError is a non-2xx response.
type httpStatusError struct {
	Status int
	Body   string
}

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("HTTP %d: %s", e.Status, RedactSecrets(truncate(e.Body, 300)))
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func retryableStatus(code int) bool {
	return code >= 500 || code == http.StatusTooManyRequests || code == http.StatusRequestTimeout
}

// postJSON POSTs body up to tries times, retrying network errors and 5xx/429/408 with exponential backoff.
// prepare may decorate each attempt's request (auth headers). It returns the final 2xx status and body.
// Errors never contain the request URL (it may embed a token).
func postJSON(ctx context.Context, client *http.Client, url string, headers map[string]string, body []byte,
	tries int, backoff time.Duration, prepare func(*http.Request)) (int, []byte, error) {
	var lastErr error
	for attempt := 0; attempt < tries; attempt++ {
		if attempt > 0 {
			if err := sleepCtx(ctx, backoff<<(attempt-1)); err != nil {
				return 0, nil, fmt.Errorf("%s (aborted: %w)", redactErr(lastErr), err)
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return 0, nil, errors.New("invalid request URL")
		}
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
		req.Header.Set("User-Agent", "stllm-gateway")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		if prepare != nil {
			prepare(req)
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr = errors.New(redactErr(err))
			if ctx.Err() != nil {
				return 0, nil, lastErr
			}
			continue
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxRespBody))
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxRespBody))
		resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return resp.StatusCode, respBody, nil
		}
		lastErr = &httpStatusError{Status: resp.StatusCode, Body: string(respBody)}
		if !retryableStatus(resp.StatusCode) {
			return resp.StatusCode, respBody, lastErr
		}
	}
	return 0, nil, lastErr
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func newHTTPClient(timeout time.Duration) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.MaxIdleConnsPerHost = 4
	tr.ResponseHeaderTimeout = timeout
	return &http.Client{Timeout: timeout, Transport: tr}
}

func validHTTPURL(raw string) bool {
	return strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://")
}

// ---- webhook ----

type webhookSink struct {
	url     string
	headers map[string]string
	chunk   int
	client  *http.Client
	backoff time.Duration
}

func newWebhookSink(c config.Callback) (*webhookSink, error) {
	if !validHTTPURL(c.URL) {
		return nil, errors.New("webhook 回调需要以 http:// 或 https:// 开头的 url")
	}
	chunk := c.BatchSize
	if chunk <= 0 {
		chunk = 500
	}
	return &webhookSink{url: c.URL, headers: c.Headers, chunk: chunk, client: newHTTPClient(10 * time.Second),
		backoff: 200 * time.Millisecond}, nil
}

func (s *webhookSink) Name() string { return "webhook" }

func (s *webhookSink) Write(ctx context.Context, logs []core.SpendLog) error {
	for start := 0; start < len(logs); start += s.chunk {
		end := min(start+s.chunk, len(logs))
		body, err := json.Marshal(struct {
			Logs []core.SpendLog `json:"logs"`
		}{logs[start:end]})
		if err != nil {
			return err
		}
		if _, _, err := postJSON(ctx, s.client, s.url, s.headers, body, 3, s.backoff, nil); err != nil {
			return fmt.Errorf("webhook %s: %w", RedactURL(s.url), err)
		}
	}
	return nil
}

func (s *webhookSink) Close() error {
	s.client.CloseIdleConnections()
	return nil
}

// ---- file (JSONL with size rotation) ----

const fileSinkKeep = 10

type fileSink struct {
	path    string
	maxSize int64
	keep    int
	logger  *slog.Logger
	now     func() time.Time

	mu     sync.Mutex
	f      *os.File
	size   int64
	closed bool
}

func newFileSink(c config.Callback, logger *slog.Logger) (*fileSink, error) {
	if strings.TrimSpace(c.Path) == "" {
		return nil, errors.New("file 回调需要配置 path")
	}
	maxMB := c.MaxSizeMB
	if maxMB <= 0 {
		maxMB = 100
	}
	s := &fileSink{path: filepath.Clean(c.Path), maxSize: int64(maxMB) << 20, keep: fileSinkKeep, logger: logger, now: time.Now}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return nil, fmt.Errorf("创建日志目录失败: %w", err)
	}
	if err := s.open(); err != nil {
		return nil, fmt.Errorf("打开日志文件失败: %w", err)
	}
	return s, nil
}

func (s *fileSink) Name() string { return "file" }

func (s *fileSink) open() error {
	f, err := os.OpenFile(s.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	// Tighten permissions of a pre-existing file; these logs may contain prompts.
	if st.Mode().Perm()&0o077 != 0 {
		_ = f.Chmod(0o600)
	}
	s.f, s.size = f, st.Size()
	return nil
}

func (s *fileSink) Write(_ context.Context, logs []core.SpendLog) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("file sink closed")
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	flush := func() error {
		if buf.Len() == 0 {
			return nil
		}
		if s.f == nil {
			if err := s.open(); err != nil {
				return err
			}
		}
		n, err := s.f.Write(buf.Bytes())
		s.size += int64(n)
		buf.Reset()
		return err
	}
	for i := range logs {
		before := buf.Len()
		if err := enc.Encode(&logs[i]); err != nil { // Encode terminates each record with '\n'
			buf.Truncate(before)
			continue
		}
		// Rotate before the write that would push the file over the limit, on a record boundary.
		if s.size+int64(before) > 0 && s.size+int64(buf.Len()) > s.maxSize {
			line := append([]byte(nil), buf.Bytes()[before:]...)
			buf.Truncate(before)
			if err := flush(); err != nil {
				return err
			}
			if err := s.rotate(); err != nil {
				return err
			}
			buf.Write(line)
		}
		if buf.Len() >= 1<<20 {
			if err := flush(); err != nil {
				return err
			}
		}
	}
	return flush()
}

// rotatedParts splits the path so that "/dir/spend.jsonl" rotates to "/dir/spend.<stamp>.jsonl".
func (s *fileSink) rotatedParts() (dir, stem, ext string) {
	dir = filepath.Dir(s.path)
	base := filepath.Base(s.path)
	ext = filepath.Ext(base)
	stem = strings.TrimSuffix(base, ext)
	if ext == "" {
		ext = ".jsonl"
	}
	return
}

var reRotStamp = regexp.MustCompile(`^(\d{8}-\d{6})(?:\.(\d+))?$`)

func (s *fileSink) rotate() error {
	if s.f != nil {
		_ = s.f.Sync()
		_ = s.f.Close()
		s.f = nil
	}
	dir, stem, ext := s.rotatedParts()
	stamp := s.now().Format("20060102-150405")
	target := filepath.Join(dir, stem+"."+stamp+ext)
	for n := 1; ; n++ { // several rotations within one second get a numeric suffix
		if _, err := os.Lstat(target); errors.Is(err, os.ErrNotExist) {
			break
		}
		target = filepath.Join(dir, stem+"."+stamp+"."+strconv.Itoa(n)+ext)
	}
	if err := os.Rename(s.path, target); err != nil && !errors.Is(err, os.ErrNotExist) {
		// Keep appending to the oversized file rather than losing records.
		s.logger.Error("spend log file rotation failed", "error", err.Error())
		return s.open()
	}
	s.prune(dir, stem, ext)
	return s.open()
}

// prune keeps only the newest s.keep rotated files.
func (s *fileSink) prune(dir, stem, ext string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	type rot struct {
		name, stamp string
		n           int
	}
	var rots []rot
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasPrefix(name, stem+".") || !strings.HasSuffix(name, ext) {
			continue
		}
		mid := strings.TrimSuffix(strings.TrimPrefix(name, stem+"."), ext)
		m := reRotStamp.FindStringSubmatch(mid)
		if m == nil {
			continue
		}
		n, _ := strconv.Atoi(m[2])
		rots = append(rots, rot{name, m[1], n})
	}
	sort.Slice(rots, func(i, j int) bool {
		if rots[i].stamp != rots[j].stamp {
			return rots[i].stamp < rots[j].stamp
		}
		return rots[i].n < rots[j].n
	})
	for i := 0; i < len(rots)-s.keep; i++ {
		if err := os.Remove(filepath.Join(dir, rots[i].name)); err != nil {
			s.logger.Warn("removing old spend log file failed", "file", rots[i].name, "error", err.Error())
		}
	}
}

func (s *fileSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if s.f == nil {
		return nil
	}
	err := s.f.Sync()
	if cerr := s.f.Close(); err == nil {
		err = cerr
	}
	s.f = nil
	return err
}

// ---- langfuse ----

// langfuseSink posts traces to Langfuse through the LEGACY batch API `POST {host}/api/public/ingestion`
// (trace-create + generation-create events, HTTP Basic auth).
//
// Caveats: newer Langfuse versions may have disabled or removed this endpoint for traces/generations in favour of
// OTLP (`/api/public/otel/v1/traces`), and this sink has only been tested against a mock, never against a real
// Langfuse server. A 4xx answer from the endpoint is the expected symptom of an unsupported server version.
type langfuseSink struct {
	endpoint string
	public   string
	secret   string
	chunk    int
	client   *http.Client
	backoff  time.Duration
}

func newLangfuseSink(c config.Callback) (*langfuseSink, error) {
	host := strings.TrimRight(strings.TrimSpace(c.Host), "/")
	if host == "" {
		host = "https://cloud.langfuse.com"
	}
	if !validHTTPURL(host) {
		return nil, errors.New("langfuse 回调的 host 必须以 http:// 或 https:// 开头")
	}
	if c.PublicKey == "" || c.SecretKey == "" {
		return nil, errors.New("langfuse 回调需要配置 public_key 与 secret_key")
	}
	chunk := c.BatchSize
	if chunk <= 0 {
		chunk = 100
	}
	return &langfuseSink{endpoint: host + "/api/public/ingestion", public: c.PublicKey, secret: c.SecretKey,
		chunk: chunk, client: newHTTPClient(10 * time.Second), backoff: 200 * time.Millisecond}, nil
}

func (s *langfuseSink) Name() string { return "langfuse" }

type langfuseEvent struct {
	ID        string         `json:"id"`
	Type      string         `json:"type"`
	Timestamp string         `json:"timestamp"`
	Body      map[string]any `json:"body"`
}

const iso8601 = "2006-01-02T15:04:05.000Z07:00"

func isoTime(t time.Time) string { return t.UTC().Format(iso8601) }

// jsonOrString embeds s as raw JSON when it is a valid document, otherwise as a string.
func jsonOrString(s string) any {
	if t := strings.TrimSpace(s); t != "" && (t[0] == '{' || t[0] == '[') && json.Valid([]byte(t)) {
		return json.RawMessage(t)
	}
	return s
}

// langfuseEvents maps one spend log to a trace-create and a generation-create event. Event ids are derived
// from the request id so that retried batches are de-duplicated by Langfuse.
func langfuseEvents(l *core.SpendLog) []langfuseEvent {
	start, end := l.StartTime, l.EndTime
	if end.IsZero() {
		end = start
	}
	if start.IsZero() {
		start = end
	}
	name := l.Endpoint
	if name == "" {
		name = "request"
	}
	meta := map[string]any{
		"key_alias": l.KeyAlias, "team": l.TeamID, "user": l.UserID, "provider": l.Provider,
		"cost": l.Cost, "cost_currency": "CNY", "status": l.Status, "http_status": l.HTTPStatus,
		"model_group": l.ModelGroup, "deployment_id": l.DeploymentID, "stream": l.Stream,
		"cache_hit": l.CacheHit, "attempts": l.Attempts, "latency_ms": l.LatencyMs,
	}
	if l.FallbackFrom != "" {
		meta["fallback_from"] = l.FallbackFrom
	}
	if l.ErrorCode != "" {
		meta["error_code"] = l.ErrorCode
	}

	trace := map[string]any{
		"id": l.RequestID, "name": name, "timestamp": isoTime(start), "metadata": meta,
	}
	if uid := firstNonEmptyStr(l.EndUser, l.UserID); uid != "" {
		trace["userId"] = uid
	}
	if len(l.Tags) > 0 {
		trace["tags"] = l.Tags
	}

	model := firstNonEmptyStr(l.UpstreamModel, l.ModelGroup)
	gen := map[string]any{
		"id": l.RequestID + "-gen", "traceId": l.RequestID, "name": name, "model": model,
		"startTime": isoTime(start), "endTime": isoTime(end),
		"usage": map[string]any{
			"input": l.PromptTokens, "output": l.CompletionTokens,
			"total": l.PromptTokens + l.CompletionTokens, "unit": "TOKENS",
		},
		"metadata": meta,
	}
	if l.Stream && l.TTFTMs > 0 {
		gen["completionStartTime"] = isoTime(start.Add(time.Duration(l.TTFTMs) * time.Millisecond))
	}
	if l.RequestBody != "" {
		in := jsonOrString(l.RequestBody)
		trace["input"], gen["input"] = in, in
	}
	if l.ResponseBody != "" {
		out := jsonOrString(l.ResponseBody)
		trace["output"], gen["output"] = out, out
	}
	if l.Status != "" && l.Status != "success" {
		gen["level"] = "ERROR"
		gen["statusMessage"] = firstNonEmptyStr(l.ErrorMessage, l.ErrorCode, l.Status)
	}
	ts := isoTime(end)
	return []langfuseEvent{
		{ID: l.RequestID + "-trace-create", Type: "trace-create", Timestamp: ts, Body: trace},
		{ID: l.RequestID + "-generation-create", Type: "generation-create", Timestamp: ts, Body: gen},
	}
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func (s *langfuseSink) Write(ctx context.Context, logs []core.SpendLog) error {
	for start := 0; start < len(logs); start += s.chunk {
		end := min(start+s.chunk, len(logs))
		events := make([]langfuseEvent, 0, 2*(end-start))
		for i := start; i < end; i++ {
			if logs[i].RequestID == "" {
				continue
			}
			events = append(events, langfuseEvents(&logs[i])...)
		}
		if len(events) == 0 {
			continue
		}
		body, err := json.Marshal(struct {
			Batch []langfuseEvent `json:"batch"`
		}{events})
		if err != nil {
			return err
		}
		_, resp, err := postJSON(ctx, s.client, s.endpoint, nil, body, 3, s.backoff, func(r *http.Request) {
			r.SetBasicAuth(s.public, s.secret)
		})
		if err != nil {
			var se *httpStatusError
			if errors.As(err, &se) && se.Status >= 400 && se.Status < 500 {
				return fmt.Errorf("langfuse: %w (this sink uses the legacy /api/public/ingestion API, which newer "+
					"Langfuse versions may have disabled or removed in favour of OTLP; it is unverified against a real server)", err)
			}
			return fmt.Errorf("langfuse: %w", err)
		}
		// The ingestion API answers 207 with per-event results; surface rejected events.
		var res struct {
			Errors []struct {
				ID      string `json:"id"`
				Status  int    `json:"status"`
				Message string `json:"message"`
			} `json:"errors"`
		}
		if json.Unmarshal(resp, &res) == nil && len(res.Errors) > 0 {
			e := res.Errors[0]
			return fmt.Errorf("langfuse: %d/%d events rejected (first: id=%s status=%d %s)",
				len(res.Errors), len(events), e.ID, e.Status, truncate(e.Message, 200))
		}
	}
	return nil
}

func (s *langfuseSink) Close() error {
	s.client.CloseIdleConnections()
	return nil
}
