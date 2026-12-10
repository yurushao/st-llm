package observe

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"stllm/internal/config"
	"stllm/internal/core"
)

const (
	alertQueueSize     = 256
	alertTimeout       = 5 * time.Second
	alertTries         = 3 // first attempt + 2 retries
	alertDedupeMax     = 4096
	alertDefaultDedupe = 10 * time.Minute
	alertTitlePrefix   = "【stllm 网关告警】"
)

// shanghai is a fixed UTC+8 zone (China has no DST), so alert times do not depend on tzdata being installed.
var shanghai = time.FixedZone("Asia/Shanghai", 8*3600)

type queuedAlert struct {
	alert core.Alert
	at    time.Time
}

type alertChannel struct {
	kind    string // feishu | dingtalk | wecom | webhook
	url     string
	secret  string
	headers map[string]string
	safeURL string
	queue   chan queuedAlert
}

// Alerter pushes alerts to 飞书 / 钉钉 / 企业微信 / generic webhooks. It implements core.Alerter.
// Every channel has its own bounded queue and goroutine, so a failing channel never delays the others.
type Alerter struct {
	channels []*alertChannel
	events   map[string]struct{} // empty = all
	dedupe   time.Duration
	client   *http.Client
	logger   *slog.Logger
	metrics  *Metrics
	now      func() time.Time
	backoff  time.Duration

	mu     sync.Mutex // guards seen, closed and sends on channel queues
	seen   map[string]time.Time
	closed bool

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	sent, failed, dropped, suppressed atomic.Int64
}

// AlerterStats are cumulative delivery counters.
type AlerterStats struct {
	Sent       int64 `json:"sent"`       // successful channel deliveries
	Failed     int64 `json:"failed"`     // channel deliveries that failed after retries
	Dropped    int64 `json:"dropped"`    // deliveries dropped because a channel queue was full or the alerter closed
	Suppressed int64 `json:"suppressed"` // alerts filtered out by the event filter or de-duplication
}

var _ core.Alerter = (*Alerter)(nil)

// NewAlerter builds the alerter and starts one worker per valid channel. Invalid channels are logged and skipped.
// httpClient may be nil; requests are always bounded by a 5s timeout.
func NewAlerter(cfg config.Alerting, httpClient *http.Client, logger *slog.Logger) *Alerter {
	if logger == nil {
		logger = slog.Default()
	}
	if httpClient == nil {
		httpClient = newHTTPClient(alertTimeout)
	}
	a := &Alerter{
		events: map[string]struct{}{}, dedupe: cfg.DedupeInterval.D(), client: httpClient, logger: logger,
		now: time.Now, backoff: 300 * time.Millisecond, seen: map[string]time.Time{},
	}
	if a.dedupe <= 0 {
		a.dedupe = alertDefaultDedupe
	}
	for _, e := range cfg.Events {
		if e = strings.ToLower(strings.TrimSpace(e)); e != "" {
			a.events[e] = struct{}{}
		}
	}
	a.ctx, a.cancel = context.WithCancel(context.Background())
	for i, c := range cfg.Channels {
		kind := strings.ToLower(strings.TrimSpace(c.Type))
		switch kind {
		case "feishu", "dingtalk", "wecom", "webhook":
		case "lark":
			kind = "feishu"
		default:
			logger.Error("alert channel skipped: unsupported type", "index", i, "type", c.Type)
			continue
		}
		if u, err := url.Parse(c.URL); err != nil || !validHTTPURL(c.URL) || u.Host == "" {
			logger.Error("alert channel skipped: invalid url", "index", i, "type", kind)
			continue
		}
		ch := &alertChannel{kind: kind, url: c.URL, secret: c.Secret, headers: c.Headers,
			safeURL: RedactURL(c.URL), queue: make(chan queuedAlert, alertQueueSize)}
		a.channels = append(a.channels, ch)
		a.wg.Add(1)
		go a.worker(ch)
	}
	return a
}

// SetMetrics attaches a metrics sink for delivery counters. Call it before the first Notify.
func (a *Alerter) SetMetrics(m *Metrics) { a.metrics = m }

// Stats returns the delivery counters.
func (a *Alerter) Stats() AlerterStats {
	return AlerterStats{Sent: a.sent.Load(), Failed: a.failed.Load(), Dropped: a.dropped.Load(), Suppressed: a.suppressed.Load()}
}

// Notify queues an alert for every channel. It never blocks: when a channel queue is full the alert is dropped
// for that channel and counted.
func (a *Alerter) Notify(alert core.Alert) {
	if a == nil || len(a.channels) == 0 {
		return
	}
	if len(a.events) > 0 {
		if _, ok := a.events[strings.ToLower(alert.Type)]; !ok {
			a.suppressed.Add(1)
			return
		}
	}
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		a.dropped.Add(int64(len(a.channels)))
		return
	}
	if alert.DedupeKey != "" {
		if until, ok := a.seen[alert.DedupeKey]; ok && now.Before(until) {
			a.suppressed.Add(1)
			return
		}
		a.rememberLocked(alert.DedupeKey, now)
	}
	item := queuedAlert{alert: alert, at: now}
	for _, ch := range a.channels {
		select {
		case ch.queue <- item:
		default:
			a.dropped.Add(1)
			a.metrics.AlertEvent(ch.kind, false)
		}
	}
}

// rememberLocked records a dedupe key, keeping the map bounded.
func (a *Alerter) rememberLocked(key string, now time.Time) {
	if len(a.seen) >= alertDedupeMax {
		for k, until := range a.seen {
			if !now.Before(until) {
				delete(a.seen, k)
			}
		}
		// Still full of live keys: evict arbitrary entries (worst case an alert repeats early).
		for k := range a.seen {
			if len(a.seen) < alertDedupeMax {
				break
			}
			delete(a.seen, k)
		}
	}
	a.seen[key] = now.Add(a.dedupe)
}

func (a *Alerter) worker(ch *alertChannel) {
	defer a.wg.Done()
	for item := range ch.queue {
		if a.ctx.Err() != nil {
			a.dropped.Add(1)
			continue
		}
		err := a.deliver(ch, item)
		a.metrics.AlertEvent(ch.kind, err == nil)
		if err != nil {
			a.failed.Add(1)
			a.logger.Error("alert delivery failed", "channel", ch.kind, "url", ch.safeURL,
				"alert_type", item.alert.Type, "title", item.alert.Title, "error", RedactSecrets(err.Error()))
			continue
		}
		a.sent.Add(1)
	}
}

// Close stops intake and waits for queued alerts to be delivered until ctx expires; the rest is dropped.
func (a *Alerter) Close(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	a.mu.Lock()
	if !a.closed {
		a.closed = true
		for _, ch := range a.channels {
			close(ch.queue)
		}
	}
	a.mu.Unlock()

	done := make(chan struct{})
	go func() { a.wg.Wait(); close(done) }()
	select {
	case <-done:
		a.cancel()
		return nil
	case <-ctx.Done():
		a.cancel() // aborts in-flight requests and backoffs; workers then drain their queues as dropped
		<-done
		return fmt.Errorf("alerter close: %w", ctx.Err())
	}
}

// ---- message rendering ----

func levelText(level string) string {
	switch strings.ToLower(level) {
	case "error", "critical", "fatal":
		return "严重"
	case "warn", "warning":
		return "警告"
	case "info", "":
		return "提示"
	default:
		return level
	}
}

// truncateUTF8 cuts s to at most max bytes on a rune boundary.
func truncateUTF8(s string, max int) string {
	if len(s) <= max {
		return s
	}
	const tail = "\n…(内容过长已截断)"
	cut := max - len(tail)
	if cut < 0 {
		cut = 0
	}
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + tail
}

func alertTitle(a core.Alert) string {
	title := strings.TrimSpace(a.Title)
	if title == "" {
		title = "未命名告警"
	}
	return alertTitlePrefix + title
}

func alertTime(at time.Time) string {
	return at.In(shanghai).Format("2006-01-02 15:04:05") + " (Asia/Shanghai)"
}

// alertText renders the plain-text form used by 飞书.
func alertText(a core.Alert, at time.Time) string {
	var b strings.Builder
	b.WriteString(alertTitle(a))
	b.WriteString("\n级别: " + levelText(a.Level))
	if a.Type != "" {
		b.WriteString("\n类型: " + a.Type)
	}
	if body := strings.TrimSpace(a.Body); body != "" {
		b.WriteString("\n" + body)
	}
	b.WriteString("\n时间: " + alertTime(at))
	return b.String()
}

// alertMarkdown renders the markdown form used by 钉钉 and 企业微信 (blank lines force line breaks in both).
func alertMarkdown(a core.Alert, at time.Time) string {
	var b strings.Builder
	b.WriteString("### " + alertTitle(a))
	b.WriteString("\n\n**级别**: " + levelText(a.Level))
	if a.Type != "" {
		b.WriteString("\n\n**类型**: " + a.Type)
	}
	if body := strings.TrimSpace(a.Body); body != "" {
		b.WriteString("\n\n" + strings.ReplaceAll(body, "\n", "\n\n"))
	}
	b.WriteString("\n\n**时间**: " + alertTime(at))
	return b.String()
}

func hmacSHA256Base64(key, msg string) string {
	h := hmac.New(sha256.New, []byte(key))
	h.Write([]byte(msg))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// feishuSign: base64(HMAC-SHA256(key = timestamp + "\n" + secret, message = "")).
func feishuSign(timestampSec, secret string) string {
	return hmacSHA256Base64(timestampSec+"\n"+secret, "")
}

// dingtalkSign: base64(HMAC-SHA256(key = secret, message = timestamp + "\n" + secret)); URL-encode before use.
func dingtalkSign(timestampMs, secret string) string {
	return hmacSHA256Base64(secret, timestampMs+"\n"+secret)
}

// buildRequest returns the target URL and JSON body for one delivery attempt. Signatures embed the current time,
// so it is called again for every retry.
func (a *Alerter) buildRequest(ch *alertChannel, item queuedAlert) (string, []byte, error) {
	al, target := item.alert, ch.url
	var payload any
	switch ch.kind {
	case "feishu":
		p := map[string]any{"msg_type": "text", "content": map[string]string{"text": truncateUTF8(alertText(al, item.at), 15000)}}
		if ch.secret != "" {
			ts := strconv.FormatInt(a.now().Unix(), 10)
			p["timestamp"], p["sign"] = ts, feishuSign(ts, ch.secret)
		}
		payload = p
	case "dingtalk":
		payload = map[string]any{"msgtype": "markdown", "markdown": map[string]string{
			"title": truncateUTF8(alertTitle(al), 200), "text": truncateUTF8(alertMarkdown(al, item.at), 15000),
		}}
		if ch.secret != "" {
			ts := strconv.FormatInt(a.now().UnixMilli(), 10)
			sep := "&"
			if !strings.Contains(target, "?") {
				sep = "?"
			}
			target += sep + "timestamp=" + ts + "&sign=" + url.QueryEscape(dingtalkSign(ts, ch.secret))
		}
	case "wecom":
		// 企业微信 limits markdown content to 4096 bytes.
		payload = map[string]any{"msgtype": "markdown", "markdown": map[string]string{
			"content": truncateUTF8(alertMarkdown(al, item.at), 4000),
		}}
	default:
		payload = map[string]any{
			"type": al.Type, "level": al.Level, "title": al.Title, "body": al.Body,
			"time": item.at.In(shanghai).Format(time.RFC3339),
		}
	}
	body, err := json.Marshal(payload)
	return target, body, err
}

// botResult is the union of the response envelopes of the three IM bots.
type botResult struct {
	Code       json.RawMessage `json:"code"`       // 飞书
	Msg        string          `json:"msg"`        //
	ErrCode    json.RawMessage `json:"errcode"`    // 钉钉 / 企业微信
	ErrMsg     string          `json:"errmsg"`     //
	StatusCode json.RawMessage `json:"StatusCode"` // 飞书 legacy
	StatusMsg  string          `json:"StatusMessage"`
}

// nonZero reports whether a JSON code value (number or numeric string) is present and not zero.
func nonZero(raw json.RawMessage) (string, bool) {
	s := strings.Trim(strings.TrimSpace(string(raw)), `"`)
	if s == "" || s == "null" {
		return "", false
	}
	if n, err := strconv.ParseFloat(s, 64); err == nil && n == 0 {
		return "", false
	}
	return s, true
}

// checkBotResponse treats an HTTP 200 answer carrying a non-zero code/errcode as a failure.
func checkBotResponse(kind string, body []byte) error {
	if kind == "webhook" {
		return nil
	}
	var res botResult
	if err := json.Unmarshal(body, &res); err != nil {
		return fmt.Errorf("unexpected response body: %s", truncate(string(body), 200))
	}
	if code, bad := nonZero(res.ErrCode); bad {
		return fmt.Errorf("errcode=%s errmsg=%s", code, truncate(res.ErrMsg, 200))
	}
	if code, bad := nonZero(res.Code); bad {
		return fmt.Errorf("code=%s msg=%s", code, truncate(res.Msg, 200))
	}
	if code, bad := nonZero(res.StatusCode); bad {
		return fmt.Errorf("StatusCode=%s StatusMessage=%s", code, truncate(res.StatusMsg, 200))
	}
	return nil
}

// deliver sends one alert to one channel: 5s per attempt, retrying network errors and 5xx/429. Application-level
// rejections (non-zero errcode: bad signature, keyword mismatch, rate limit) are not retried.
func (a *Alerter) deliver(ch *alertChannel, item queuedAlert) error {
	var lastErr error
	for attempt := 0; attempt < alertTries; attempt++ {
		if attempt > 0 {
			if err := sleepCtx(a.ctx, a.backoff<<(attempt-1)); err != nil {
				break
			}
		}
		target, body, err := a.buildRequest(ch, item)
		if err != nil {
			return err
		}
		var headers map[string]string
		if ch.kind == "webhook" {
			headers = ch.headers
		}
		ctx, cancel := context.WithTimeout(a.ctx, alertTimeout)
		_, resp, err := postJSON(ctx, a.client, target, headers, body, 1, 0, nil)
		cancel()
		if err == nil {
			return checkBotResponse(ch.kind, resp)
		}
		lastErr = err
		var se *httpStatusError
		if errors.As(err, &se) && !retryableStatus(se.Status) {
			break
		}
		if a.ctx.Err() != nil {
			break
		}
	}
	return lastErr
}
