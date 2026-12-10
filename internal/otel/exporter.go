package otel

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mrand "math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Config configures an Exporter. Zero values get the defaults noted on each field.
type Config struct {
	// Endpoint is the OTLP/HTTP base URL (http://collector:4318); the signal paths /v1/traces, /v1/metrics and
	// /v1/logs are appended. The per-signal *Endpoint fields override it with a full URL.
	Endpoint        string
	TracesEndpoint  string
	MetricsEndpoint string
	LogsEndpoint    string
	Headers         map[string]string // sent on every export (auth tokens)
	Compression     string            // "gzip" (default) | "none"
	Timeout         time.Duration     // per HTTP attempt, default 10s
	InsecureSkipTLS bool
	CAFile          string

	Traces  bool // export spans
	Metrics bool // export metrics
	Logs    bool // export log records

	QueueSize      int           // spans / log records buffered, default 8192; overflow is dropped and counted
	BatchSize      int           // max items per export request, default 512
	FlushInterval  time.Duration // max time an item waits for its batch, default 2s
	MetricInterval time.Duration // metric export period, default 60s
	// MaxRetryElapsed bounds how long one batch is retried (retryable statuses and network errors) before it is
	// dropped, default 30s. Retry-After is honoured within this bound.
	MaxRetryElapsed time.Duration

	Resource Resource
	Scope    Scope
	Logger   *slog.Logger
	Client   *http.Client // tests; nil = own client built from Timeout / TLS settings
}

// Stats is a snapshot of exporter counters.
type Stats struct {
	SpansExported, SpansDropped   int64
	LogsExported, LogsDropped     int64
	MetricExports, MetricFailures int64
	Requests, Retries, Failures   int64
	Rejected                      int64 // items the receiver reported as rejected (partial success)
}

// Exporter batches spans and log records and exports them, together with periodically collected metrics,
// over OTLP/HTTP protobuf. Enqueue* never block: when the queue is full the item is dropped and counted.
type Exporter struct {
	cfg    Config
	log    *slog.Logger
	client *http.Client
	urls   [3]string // traces, metrics, logs
	// zips holds one reusable gzip compressor per signal; each is only touched by that signal's goroutine.
	zips [3]struct {
		buf bytes.Buffer
		w   *gzip.Writer
	}

	spans chan Span
	logs  chan LogRecord
	// collect returns the current cumulative metrics; set through SetMetricSource before any export.
	collect atomic.Pointer[func(now time.Time) []Metric]

	stop     chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
	// shutdownCtx is cancelled when the Shutdown deadline passes, aborting in-flight retries.
	shutdownCtx    context.Context
	shutdownCancel context.CancelFunc
	closing        atomic.Bool

	spansExported, spansDropped atomic.Int64
	logsExported, logsDropped   atomic.Int64
	metricExports, metricFails  atomic.Int64
	requests, retries, failures atomic.Int64
	rejected                    atomic.Int64
	lastWarn                    atomic.Int64 // unix seconds of the last failure log line (rate limit)
}

const (
	sigTraces = iota
	sigMetrics
	sigLogs
)

var sigPaths = [3]string{"/v1/traces", "/v1/metrics", "/v1/logs"}
var sigNames = [3]string{"traces", "metrics", "logs"}

// New validates the configuration and starts the export goroutines.
func New(cfg Config) (*Exporter, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Second
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = 8192
	}
	if cfg.BatchSize <= 0 {
		cfg.BatchSize = 512
	}
	if cfg.BatchSize > cfg.QueueSize {
		cfg.BatchSize = cfg.QueueSize
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = 2 * time.Second
	}
	if cfg.MetricInterval <= 0 {
		cfg.MetricInterval = 60 * time.Second
	}
	if cfg.MaxRetryElapsed <= 0 {
		cfg.MaxRetryElapsed = 30 * time.Second
	}
	switch strings.ToLower(cfg.Compression) {
	case "", "gzip":
		cfg.Compression = "gzip"
	case "none":
		cfg.Compression = "none"
	default:
		return nil, fmt.Errorf("otel: compression %q is not supported (gzip, none)", cfg.Compression)
	}
	e := &Exporter{cfg: cfg, log: cfg.Logger, stop: make(chan struct{})}
	e.shutdownCtx, e.shutdownCancel = context.WithCancel(context.Background())
	overrides := [3]string{cfg.TracesEndpoint, cfg.MetricsEndpoint, cfg.LogsEndpoint}
	enabled := [3]bool{cfg.Traces, cfg.Metrics, cfg.Logs}
	for i := range e.urls {
		if !enabled[i] {
			continue
		}
		raw := overrides[i]
		if raw == "" {
			if cfg.Endpoint == "" {
				return nil, fmt.Errorf("otel: endpoint is required for %s", sigNames[i])
			}
			raw = strings.TrimRight(cfg.Endpoint, "/") + sigPaths[i]
		}
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("otel: %s endpoint must be an http(s) URL", sigNames[i])
		}
		e.urls[i] = raw
	}
	for k, v := range cfg.Headers {
		if !validHeader(k, v) {
			return nil, fmt.Errorf("otel: invalid header %q", k)
		}
	}
	if e.client = cfg.Client; e.client == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.MaxIdleConnsPerHost = 4
		tr.DisableCompression = true
		if cfg.InsecureSkipTLS || cfg.CAFile != "" {
			tc := &tls.Config{InsecureSkipVerify: cfg.InsecureSkipTLS} //nolint:gosec // explicit operator opt-in
			if cfg.CAFile != "" {
				pem, err := os.ReadFile(cfg.CAFile)
				if err != nil {
					return nil, fmt.Errorf("otel: reading ca_file: %w", err)
				}
				pool := x509.NewCertPool()
				if !pool.AppendCertsFromPEM(pem) {
					return nil, errors.New("otel: ca_file holds no PEM certificate")
				}
				tc.RootCAs = pool
			}
			tr.TLSClientConfig = tc
		}
		e.client = &http.Client{Timeout: cfg.Timeout, Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	if cfg.Traces {
		e.spans = make(chan Span, cfg.QueueSize)
		e.wg.Add(1)
		go runBatcher(e, e.spans, func(buf []byte, items []Span) []byte {
			return EncodeTraces(buf, &e.cfg.Resource, &e.cfg.Scope, items)
		}, sigTraces, &e.spansExported, &e.spansDropped)
	}
	if cfg.Logs {
		e.logs = make(chan LogRecord, cfg.QueueSize)
		e.wg.Add(1)
		go runBatcher(e, e.logs, func(buf []byte, items []LogRecord) []byte {
			return EncodeLogs(buf, &e.cfg.Resource, &e.cfg.Scope, items)
		}, sigLogs, &e.logsExported, &e.logsDropped)
	}
	if cfg.Metrics {
		e.wg.Add(1)
		go e.runMetrics()
	}
	return e, nil
}

func validHeader(k, v string) bool {
	if k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		if c := k[i]; c <= ' ' || c >= 0x7f || c == ':' {
			return false
		}
	}
	return !strings.ContainsAny(v, "\r\n\x00")
}

// TracesEnabled / LogsEnabled / MetricsEnabled report which signals are exported.
func (e *Exporter) TracesEnabled() bool  { return e != nil && e.spans != nil }
func (e *Exporter) LogsEnabled() bool    { return e != nil && e.logs != nil }
func (e *Exporter) MetricsEnabled() bool { return e != nil && e.cfg.Metrics }

// EnqueueSpan hands a finished span to the exporter without blocking.
func (e *Exporter) EnqueueSpan(s Span) {
	if e == nil || e.spans == nil || e.closing.Load() {
		return
	}
	select {
	case e.spans <- s:
	default:
		e.spansDropped.Add(1)
	}
}

// EnqueueLog hands a log record to the exporter without blocking.
func (e *Exporter) EnqueueLog(r LogRecord) {
	if e == nil || e.logs == nil || e.closing.Load() {
		return
	}
	select {
	case e.logs <- r:
	default:
		e.logsDropped.Add(1)
	}
}

// SetMetricSource installs the function that returns the current cumulative metrics.
func (e *Exporter) SetMetricSource(fn func(now time.Time) []Metric) {
	if e != nil {
		e.collect.Store(&fn)
	}
}

func (e *Exporter) Stats() Stats {
	return Stats{
		SpansExported: e.spansExported.Load(), SpansDropped: e.spansDropped.Load(),
		LogsExported: e.logsExported.Load(), LogsDropped: e.logsDropped.Load(),
		MetricExports: e.metricExports.Load(), MetricFailures: e.metricFails.Load(),
		Requests: e.requests.Load(), Retries: e.retries.Load(), Failures: e.failures.Load(),
		Rejected: e.rejected.Load(),
	}
}

// runBatcher drains one queue: a batch is exported when it reaches BatchSize or FlushInterval after its first
// item. On stop it drains what is queued and returns.
func runBatcher[T any](e *Exporter, ch chan T, encode func([]byte, []T) []byte, sig int, exported, dropped *atomic.Int64) {
	defer e.wg.Done()
	batch := make([]T, 0, e.cfg.BatchSize)
	var buf []byte
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	armed := false
	flush := func() {
		if armed {
			timer.Stop()
			armed = false
		}
		if len(batch) == 0 {
			return
		}
		buf = encode(buf, batch)
		if err := e.send(sig, buf, len(batch)); err != nil {
			dropped.Add(int64(len(batch)))
			e.warn(sig, len(batch), err)
		} else {
			exported.Add(int64(len(batch)))
		}
		clear(batch) // release references held by the items
		batch = batch[:0]
		if cap(buf) > 4<<20 {
			buf = nil
		}
	}
	for {
		select {
		case it := <-ch:
			batch = append(batch, it)
			if len(batch) >= e.cfg.BatchSize {
				flush()
			} else if !armed {
				timer.Reset(e.cfg.FlushInterval)
				armed = true
			}
		case <-timer.C:
			armed = false
			flush()
		case <-e.stop:
			for {
				select {
				case it := <-ch:
					batch = append(batch, it)
					if len(batch) >= e.cfg.BatchSize {
						flush()
					}
				default:
					flush()
					return
				}
			}
		}
	}
}

func (e *Exporter) runMetrics() {
	defer e.wg.Done()
	t := time.NewTicker(e.cfg.MetricInterval)
	defer t.Stop()
	var buf []byte
	export := func() {
		fn := e.collect.Load()
		if fn == nil {
			return
		}
		ms := (*fn)(time.Now())
		if len(ms) == 0 {
			return
		}
		buf = EncodeMetrics(buf, &e.cfg.Resource, &e.cfg.Scope, ms)
		if err := e.send(sigMetrics, buf, len(ms)); err != nil {
			e.metricFails.Add(1)
			e.warn(sigMetrics, len(ms), err)
			return
		}
		e.metricExports.Add(1)
	}
	for {
		select {
		case <-t.C:
			export()
		case <-e.stop:
			export() // cumulative: the final export carries everything recorded so far
			return
		}
	}
}

func (e *Exporter) warn(sig, n int, err error) {
	e.failures.Add(1)
	now := time.Now().Unix()
	last := e.lastWarn.Load()
	if now-last < 10 || !e.lastWarn.CompareAndSwap(last, now) { // at most one line per 10s
		return
	}
	e.log.Warn("otel export failed, batch dropped", "signal", sigNames[sig], "items", n, "error", err.Error())
}

// statusError is a non-2xx export response.
type statusError struct {
	code int
	body string
}

func (s *statusError) Error() string {
	if s.body == "" {
		return "HTTP " + strconv.Itoa(s.code)
	}
	return "HTTP " + strconv.Itoa(s.code) + ": " + s.body
}

// retryable lists the statuses the OTLP/HTTP specification marks as retryable.
func retryable(code int) bool {
	switch code {
	case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

// send exports one encoded request, retrying retryable statuses and network errors with exponential backoff
// and jitter until MaxRetryElapsed. A Retry-After header (seconds or HTTP date) replaces the backoff delay.
// Errors never contain the endpoint URL or header values.
func (e *Exporter) send(sig int, payload []byte, items int) error {
	body := payload
	gz := e.cfg.Compression == "gzip"
	if gz {
		// One compressor per signal goroutine, reused across batches (a fresh gzip.Writer allocates ~1 MB).
		z := &e.zips[sig]
		if z.w == nil {
			z.w, _ = gzip.NewWriterLevel(&z.buf, gzip.BestSpeed)
		}
		z.buf.Reset()
		z.w.Reset(&z.buf)
		_, _ = z.w.Write(payload)
		_ = z.w.Close()
		body = z.buf.Bytes()
		if z.buf.Cap() > 4<<20 {
			defer func() { z.buf = bytes.Buffer{}; z.w = nil }()
		}
	}
	deadline := time.Now().Add(e.cfg.MaxRetryElapsed)
	backoff := 500 * time.Millisecond
	var lastErr error
	for attempt := 0; ; attempt++ {
		wait, err := e.post(sig, body, gz, items)
		if err == nil {
			return nil
		}
		lastErr = err
		var se *statusError
		if errors.As(err, &se) && !retryable(se.code) {
			return err
		}
		if e.shutdownCtx.Err() != nil {
			return fmt.Errorf("%w (shutdown)", lastErr)
		}
		delay := wait
		if delay <= 0 {
			delay = backoff/2 + time.Duration(mrand.Int64N(int64(backoff/2)+1)) // jitter in [b/2, b]
			if backoff < 8*time.Second {
				backoff *= 2
			}
		}
		if time.Now().Add(delay).After(deadline) {
			return fmt.Errorf("%w (gave up after %d attempts)", lastErr, attempt+1)
		}
		e.retries.Add(1)
		t := time.NewTimer(delay)
		select {
		case <-t.C:
		case <-e.shutdownCtx.Done():
			t.Stop()
			return fmt.Errorf("%w (shutdown)", lastErr)
		}
	}
}

// post performs one HTTP attempt. The returned duration is the server's Retry-After, when present.
func (e *Exporter) post(sig int, body []byte, gz bool, items int) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(e.shutdownCtx, e.cfg.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.urls[sig], bytes.NewReader(body))
	if err != nil {
		return 0, &statusError{code: 0, body: "invalid endpoint"}
	}
	req.Header.Set("Content-Type", "application/x-protobuf")
	req.Header.Set("User-Agent", "stllm-otlp-exporter")
	if gz {
		req.Header.Set("Content-Encoding", "gzip")
	}
	for k, v := range e.cfg.Headers {
		req.Header.Set(k, v)
	}
	e.requests.Add(1)
	resp, err := e.client.Do(req)
	if err != nil {
		return 0, errors.New(netErr(err))
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if ps, ok := DecodePartialSuccess(respBody); ok && ps.Rejected > 0 {
			// Partial success must not be retried: count and report.
			e.rejected.Add(ps.Rejected)
			e.log.Warn("otel receiver rejected part of a batch", "signal", sigNames[sig], "rejected", ps.Rejected,
				"items", items, "message", truncate(ps.Message, 200))
		}
		return 0, nil
	}
	return parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()),
		&statusError{code: resp.StatusCode, body: truncate(printable(respBody), 200)}
}

// netErr strips the URL from a transport error (it may embed credentials).
func netErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		return "request failed: " + ue.Err.Error()
	}
	return "request failed: " + err.Error()
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// printable renders a response body (a protobuf Status or plain text) as loggable text.
func printable(b []byte) string {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		if c >= 0x20 && c < 0x7f {
			out = append(out, c)
		} else if len(out) > 0 && out[len(out)-1] != ' ' {
			out = append(out, ' ')
		}
	}
	return strings.TrimSpace(string(out))
}

const maxRetryAfter = 60 * time.Second

// parseRetryAfter accepts delta-seconds or an HTTP date; the result is capped at 60s.
func parseRetryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	var d time.Duration
	if secs, err := strconv.ParseFloat(v, 64); err == nil {
		d = time.Duration(secs * float64(time.Second))
	} else if t, err := http.ParseTime(v); err == nil {
		d = t.Sub(now)
	}
	if d <= 0 {
		return 0
	}
	return min(d, maxRetryAfter)
}

// Shutdown stops intake, flushes what is queued (and a final metric export) and waits until ctx is done;
// past the deadline in-flight exports are aborted and their items counted as dropped. Idempotent.
func (e *Exporter) Shutdown(ctx context.Context) error {
	if e == nil {
		return nil
	}
	e.closing.Store(true)
	e.stopOnce.Do(func() { close(e.stop) })
	done := make(chan struct{})
	go func() { e.wg.Wait(); close(done) }()
	select {
	case <-done:
		e.shutdownCancel()
		e.client.CloseIdleConnections()
		return nil
	case <-ctx.Done():
		e.shutdownCancel()
		<-done
		e.client.CloseIdleConnections()
		return ctx.Err()
	}
}
