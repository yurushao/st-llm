package observe

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"stllm/internal/config"
	"stllm/internal/core"
)

type capturedReq struct {
	path   string
	query  url.Values
	header http.Header
	body   map[string]any
}

// botServer records requests and answers with the configured body/status.
type botServer struct {
	*httptest.Server
	mu     sync.Mutex
	reqs   []capturedReq
	reply  atomic.Value // string
	status atomic.Int32
	failN  atomic.Int32 // answer 500 this many times first
	block  chan struct{}
}

func newBotServer(t *testing.T, reply string) *botServer {
	b := &botServer{}
	b.reply.Store(reply)
	b.status.Store(200)
	b.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Read the body first: net/http only notices a client disconnect once the body is consumed.
		raw, _ := io.ReadAll(r.Body)
		if b.block != nil {
			select {
			case <-b.block:
			case <-r.Context().Done():
				return
			}
		}
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		b.mu.Lock()
		b.reqs = append(b.reqs, capturedReq{path: r.URL.Path, query: r.URL.Query(), header: r.Header.Clone(), body: body})
		b.mu.Unlock()
		if b.failN.Load() > 0 {
			b.failN.Add(-1)
			http.Error(w, "oops", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(int(b.status.Load()))
		_, _ = io.WriteString(w, b.reply.Load().(string))
	}))
	t.Cleanup(b.Close)
	return b
}

func (b *botServer) requests() []capturedReq {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]capturedReq(nil), b.reqs...)
}

func testAlert() core.Alert {
	return core.Alert{Type: "budget", Level: "warn", Title: "团队预算已用 80%", Body: "团队: 研发部\n已用: ¥800 / ¥1000", DedupeKey: "budget:team-a:0.8"}
}

func closeAlerter(t *testing.T, a *Alerter) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := a.Close(ctx); err != nil {
		t.Fatalf("close: %v", err)
	}
}

func mac(key, msg string) string {
	h := hmac.New(sha256.New, []byte(key))
	h.Write([]byte(msg))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func TestAlerterFeishuPayloadAndSignature(t *testing.T) {
	srv := newBotServer(t, `{"code":0,"msg":"success","data":{}}`)
	const secret = "feishu-secret-xyz"
	a := NewAlerter(config.Alerting{Channels: []config.AlertChannel{
		{Type: "feishu", URL: srv.URL + "/open-apis/bot/v2/hook/0123456789abcdef0123456789abcdef", Secret: secret},
	}}, nil, quietLogger())
	fixed := time.Date(2026, 12, 9, 4, 30, 0, 0, time.UTC) // 12:30 in Shanghai
	a.now = func() time.Time { return fixed }
	a.Notify(testAlert())
	closeAlerter(t, a)

	reqs := srv.requests()
	if len(reqs) != 1 {
		t.Fatalf("requests = %d", len(reqs))
	}
	body := reqs[0].body
	if body["msg_type"] != "text" {
		t.Fatalf("msg_type = %v", body["msg_type"])
	}
	text := body["content"].(map[string]any)["text"].(string)
	for _, want := range []string{"【stllm 网关告警】团队预算已用 80%", "级别: 警告", "团队: 研发部", "时间: 2026-12-09 12:30:00 (Asia/Shanghai)"} {
		if !strings.Contains(text, want) {
			t.Fatalf("text missing %q:\n%s", want, text)
		}
	}
	ts, isStr := body["timestamp"].(string)
	if !isStr || ts != strconv.FormatInt(fixed.Unix(), 10) {
		t.Fatalf("timestamp = %#v, want seconds as string", body["timestamp"])
	}
	// Recompute: key = timestamp + "\n" + secret, empty message.
	if want := mac(ts+"\n"+secret, ""); body["sign"] != want {
		t.Fatalf("sign = %v, want %s", body["sign"], want)
	}
	if st := a.Stats(); st.Sent != 1 || st.Failed != 0 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestAlerterFeishuWithoutSecretHasNoSign(t *testing.T) {
	srv := newBotServer(t, `{"StatusCode":0,"StatusMessage":"success"}`)
	a := NewAlerter(config.Alerting{Channels: []config.AlertChannel{{Type: "feishu", URL: srv.URL + "/hook/abc"}}}, nil, quietLogger())
	a.Notify(testAlert())
	closeAlerter(t, a)
	body := srv.requests()[0].body
	if _, has := body["sign"]; has {
		t.Fatal("sign present without secret")
	}
	if _, has := body["timestamp"]; has {
		t.Fatal("timestamp present without secret")
	}
	if a.Stats().Sent != 1 {
		t.Fatalf("stats = %+v", a.Stats())
	}
}

func TestAlerterDingTalkPayloadAndSignature(t *testing.T) {
	srv := newBotServer(t, `{"errcode":0,"errmsg":"ok"}`)
	const secret = "SECabcdef0123456789"
	a := NewAlerter(config.Alerting{Channels: []config.AlertChannel{
		{Type: "dingtalk", URL: srv.URL + "/robot/send?access_token=tok123456", Secret: secret},
	}}, nil, quietLogger())
	fixed := time.Date(2026, 12, 9, 4, 30, 0, 123e6, time.UTC)
	a.now = func() time.Time { return fixed }
	a.Notify(testAlert())
	closeAlerter(t, a)

	reqs := srv.requests()
	if len(reqs) != 1 {
		t.Fatalf("requests = %d", len(reqs))
	}
	q := reqs[0].query
	if q.Get("access_token") != "tok123456" {
		t.Fatalf("access_token lost: %v", q)
	}
	ts := q.Get("timestamp")
	if ts != strconv.FormatInt(fixed.UnixMilli(), 10) {
		t.Fatalf("timestamp = %q, want milliseconds", ts)
	}
	// Recompute: key = secret, message = timestamp + "\n" + secret. Query() already URL-decoded the value.
	if want := mac(secret, ts+"\n"+secret); q.Get("sign") != want {
		t.Fatalf("sign = %q, want %q", q.Get("sign"), want)
	}
	body := reqs[0].body
	md := body["markdown"].(map[string]any)
	if body["msgtype"] != "markdown" || md["title"] != "【stllm 网关告警】团队预算已用 80%" {
		t.Fatalf("body = %v", body)
	}
	text := md["text"].(string)
	for _, want := range []string{"【stllm 网关告警】团队预算已用 80%", "警告", "已用: ¥800 / ¥1000", "2026-12-09 12:30:00"} {
		if !strings.Contains(text, want) {
			t.Fatalf("markdown missing %q:\n%s", want, text)
		}
	}
}

func TestAlerterWeComAndGenericWebhook(t *testing.T) {
	wecom := newBotServer(t, `{"errcode":0,"errmsg":"ok"}`)
	hook := newBotServer(t, `whatever, not json`)
	a := NewAlerter(config.Alerting{Channels: []config.AlertChannel{
		{Type: "wecom", URL: wecom.URL + "/cgi-bin/webhook/send?key=693a91f6-7xxx-4bc4-97a0-0ec2sifa5aaa"},
		{Type: "webhook", URL: hook.URL + "/alerts", Headers: map[string]string{"X-Auth": "s3cret"}},
		{Type: "pagerduty", URL: hook.URL}, // unsupported: skipped
		{Type: "wecom", URL: "not a url"},  // invalid: skipped
	}}, nil, quietLogger())
	if len(a.channels) != 2 {
		t.Fatalf("channels = %d", len(a.channels))
	}
	long := testAlert()
	long.Body = strings.Repeat("超长内容", 3000) // 36 KB of UTF-8
	a.Notify(long)
	closeAlerter(t, a)

	w := wecom.requests()
	if len(w) != 1 || w[0].body["msgtype"] != "markdown" {
		t.Fatalf("wecom requests = %+v", w)
	}
	content := w[0].body["markdown"].(map[string]any)["content"].(string)
	if !strings.Contains(content, "【stllm 网关告警】团队预算已用 80%") || len(content) > 4096 || !strings.Contains(content, "已截断") {
		t.Fatalf("wecom content len=%d", len(content))
	}
	if w[0].query.Get("key") == "" {
		t.Fatal("wecom key lost")
	}

	h := hook.requests()
	if len(h) != 1 {
		t.Fatalf("webhook requests = %d", len(h))
	}
	b := h[0].body
	if b["type"] != "budget" || b["level"] != "warn" || b["title"] != "团队预算已用 80%" || b["body"] != long.Body {
		t.Fatalf("generic payload = %v", b)
	}
	if ts, err := time.Parse(time.RFC3339, b["time"].(string)); err != nil || ts.IsZero() {
		t.Fatalf("time = %v", b["time"])
	} else if _, off := ts.Zone(); off != 8*3600 {
		t.Fatalf("time zone offset = %d", off)
	}
	if h[0].header.Get("X-Auth") != "s3cret" {
		t.Fatal("custom header missing")
	}
	if st := a.Stats(); st.Sent != 2 || st.Failed != 0 {
		t.Fatalf("stats = %+v", st)
	}
}

func TestAlerterDedupeAndEventFilter(t *testing.T) {
	srv := newBotServer(t, `{"errcode":0}`)
	a := NewAlerter(config.Alerting{
		Channels:       []config.AlertChannel{{Type: "wecom", URL: srv.URL}},
		Events:         []string{"budget", "System"},
		DedupeInterval: config.Duration(time.Minute),
	}, nil, quietLogger())
	var mu sync.Mutex
	now := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	a.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }

	a.Notify(testAlert())                                              // sent
	a.Notify(testAlert())                                              // duplicate
	a.Notify(core.Alert{Type: "cooldown", Title: "x"})                 // filtered
	a.Notify(core.Alert{Type: "system", Title: "no key 1"})            // no dedupe key: always sent
	a.Notify(core.Alert{Type: "system", Title: "no key 2"})            // sent
	a.Notify(core.Alert{Type: "budget", Title: "y", DedupeKey: "k:2"}) // different key: sent
	advance(59 * time.Second)
	a.Notify(testAlert()) // still inside the window
	advance(2 * time.Second)
	a.Notify(testAlert()) // window expired: sent
	closeAlerter(t, a)

	if got := len(srv.requests()); got != 5 {
		t.Fatalf("delivered = %d, want 5", got)
	}
	if st := a.Stats(); st.Sent != 5 || st.Suppressed != 3 {
		t.Fatalf("stats = %+v", st)
	}
	// Notify after Close is a counted no-op.
	a.Notify(core.Alert{Type: "system", Title: "late"})
	if st := a.Stats(); st.Dropped != 1 || len(srv.requests()) != 5 {
		t.Fatalf("after close: %+v", st)
	}
}

func TestAlerterDedupeMapIsBounded(t *testing.T) {
	srv := newBotServer(t, `{"errcode":0}`)
	srv.block = make(chan struct{}) // deliveries hang; only the map matters here
	a := NewAlerter(config.Alerting{Channels: []config.AlertChannel{{Type: "wecom", URL: srv.URL}}}, nil, quietLogger())
	for i := 0; i < alertDedupeMax*3; i++ {
		a.Notify(core.Alert{Type: "system", Title: "t", DedupeKey: "k" + strconv.Itoa(i)})
	}
	a.mu.Lock()
	size := len(a.seen)
	a.mu.Unlock()
	if size > alertDedupeMax {
		t.Fatalf("dedupe map grew to %d", size)
	}
	if st := a.Stats(); st.Dropped == 0 {
		t.Fatalf("queue overflow not counted: %+v", st)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := a.Close(ctx); err == nil {
		t.Fatal("close should report the expired deadline")
	}
}

func TestAlerterNonZeroErrcodeIsFailureAndURLIsRedacted(t *testing.T) {
	cases := []struct{ kind, reply, wantInLog string }{
		{"dingtalk", `{"errcode":310000,"errmsg":"sign not match"}`, "310000"},
		{"dingtalk", `{"errcode":"310000","errmsg":"keywords not in content"}`, "310000"},
		{"wecom", `{"errcode":93000,"errmsg":"invalid webhook url"}`, "93000"},
		{"feishu", `{"code":19021,"msg":"sign match fail or timestamp is not within one hour from current time"}`, "19021"},
		{"feishu", `{"StatusCode":9499,"StatusMessage":"Bad Request"}`, "9499"},
		{"feishu", `<html>gateway</html>`, "unexpected response"},
	}
	for _, c := range cases {
		srv := newBotServer(t, c.reply)
		var logBuf bytes.Buffer
		var logMu sync.Mutex
		logger := slog.New(slog.NewTextHandler(&lockedWriter{w: &logBuf, mu: &logMu}, nil))
		const token = "0123456789abcdef0123456789abcdef"
		a := NewAlerter(config.Alerting{Channels: []config.AlertChannel{
			{Type: c.kind, URL: srv.URL + "/hook/" + token + "?access_token=" + token + "&key=" + token, Secret: "topsecretvalue"},
		}}, nil, logger)
		m := NewMetrics()
		a.SetMetrics(m)
		a.Notify(testAlert())
		closeAlerter(t, a)
		if got := len(srv.requests()); got != 1 {
			t.Fatalf("%s %s: %d requests, application errors must not be retried", c.kind, c.reply, got)
		}
		if st := a.Stats(); st.Failed != 1 || st.Sent != 0 {
			t.Fatalf("%s %s: stats = %+v", c.kind, c.reply, st)
		}
		logMu.Lock()
		out := logBuf.String()
		logMu.Unlock()
		if !strings.Contains(out, "alert delivery failed") || !strings.Contains(out, c.wantInLog) {
			t.Fatalf("%s: failure not logged: %s", c.kind, out)
		}
		if strings.Contains(out, token) || strings.Contains(out, "topsecretvalue") {
			t.Fatalf("%s: log leaks webhook token: %s", c.kind, out)
		}
		if body := scrape(t, m); !strings.Contains(body, `stllm_alerts_total{channel="`+c.kind+`",result="error"} 1`) {
			t.Fatalf("metric missing:\n%s", grepLines(body, "stllm_alerts"))
		}
	}
}

type lockedWriter struct {
	w  io.Writer
	mu *sync.Mutex
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func TestAlerterRetriesAndChannelIsolation(t *testing.T) {
	base := runtime.NumGoroutine()
	flaky := newBotServer(t, `{"errcode":0,"errmsg":"ok"}`)
	flaky.failN.Store(2) // two 500s, then success on the third (last) try
	down := newBotServer(t, `{}`)
	down.failN.Store(1000)
	stuck := newBotServer(t, `{}`)
	stuck.block = make(chan struct{})
	healthy := newBotServer(t, `{"code":0}`)

	a := NewAlerter(config.Alerting{Channels: []config.AlertChannel{
		{Type: "wecom", URL: stuck.URL},
		{Type: "dingtalk", URL: down.URL},
		{Type: "wecom", URL: flaky.URL},
		{Type: "feishu", URL: healthy.URL},
	}}, nil, quietLogger())
	a.backoff = time.Millisecond

	start := time.Now()
	a.Notify(testAlert())
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Fatalf("Notify blocked for %v", d)
	}
	waitFor(t, "healthy + flaky delivered, down exhausted", func() bool {
		st := a.Stats()
		return st.Sent == 2 && st.Failed == 1
	})
	if got := len(flaky.requests()); got != 3 {
		t.Fatalf("flaky attempts = %d, want 3", got)
	}
	if got := len(down.requests()); got != 3 {
		t.Fatalf("down attempts = %d, want 3 (1 + 2 retries)", got)
	}
	if got := len(healthy.requests()); got != 1 {
		t.Fatalf("healthy attempts = %d", got)
	}
	// The stuck channel is still in flight; Close with a short deadline must abort it.
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start = time.Now()
	if err := a.Close(ctx); err == nil {
		t.Fatal("expected deadline error from Close")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("Close took %v", d)
	}
	close(stuck.block)
	for _, s := range []*botServer{flaky, down, stuck, healthy} {
		s.CloseClientConnections()
	}
	a.client.CloseIdleConnections()
	checkNoLeak(t, base+8) // httptest servers keep their accept loops until cleanup
}

func TestAlerterNoChannelsIsNoop(t *testing.T) {
	a := NewAlerter(config.Alerting{}, nil, nil)
	a.Notify(testAlert())
	closeAlerter(t, a)
	var nilAlerter *Alerter
	nilAlerter.Notify(testAlert())
}

func TestRedactURL(t *testing.T) {
	cases := map[string]string{
		"https://open.feishu.cn/open-apis/bot/v2/hook/0123456789abcdef0123456789abcdef": "https://open.feishu.cn/open-apis/bot/v2/hook/***",
		"https://oapi.dingtalk.com/robot/send?access_token=abcdef":                      "https://oapi.dingtalk.com/robot/send?***",
		"https://user:pass@example.com/a/b?x=1":                                         "https://example.com/a/b?***",
		"::bad":                                                                         "[invalid-url]",
	}
	for in, want := range cases {
		if got := RedactURL(in); got != want {
			t.Errorf("RedactURL(%q) = %q, want %q", in, got, want)
		}
	}
}
