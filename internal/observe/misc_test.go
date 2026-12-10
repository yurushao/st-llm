package observe

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"stllm/internal/config"
	"stllm/internal/core"
)

// ---- metrics ----

func scrape(t testing.TB, m *Metrics) string {
	t.Helper()
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if rec.Code != 200 {
		t.Fatalf("scrape status %d", rec.Code)
	}
	body, _ := io.ReadAll(rec.Body)
	return string(body)
}

func grepLines(body, sub string) string {
	var out []string
	for _, line := range strings.Split(body, "\n") {
		if strings.Contains(line, sub) && !strings.HasPrefix(line, "#") {
			out = append(out, line)
		}
	}
	return strings.Join(out, "\n")
}

func TestMetricsScrape(t *testing.T) {
	m := NewMetrics()
	l := mkLog("req-secret-id-123", 0.5)
	l.KeyHash, l.UserID, l.EndUser, l.KeyAlias = "keyhash-deadbeef", "user-zhangsan", "enduser-42", "alias-zzz"
	l.CacheReadTokens, l.Stream, l.TTFTMs = 40, true, 300
	m.ObserveRequest(l)
	m.ObserveRequest(l)

	fail := mkLog("req-2", 0)
	fail.Status, fail.PromptTokens, fail.CompletionTokens = "failure", 0, 0
	m.ObserveRequest(fail)

	// Unresolved request: ModelGroup holds whatever the client sent.
	raw := mkLog("req-3", 0)
	raw.ModelGroup, raw.Provider, raw.DeploymentID, raw.Status = "client-typed-garbage-model", "", "", "failure"
	raw.Endpoint = "/v1/../../etc/passwd"
	m.ObserveRequest(raw)

	hit := mkLog("req-4", 0)
	hit.CacheHit = true
	m.ObserveRequest(hit)

	m.InFlight(3)
	m.InFlight(-1)
	m.RateLimited("key")
	m.RateLimited("team")
	m.RateLimited("bogus-scope")
	m.GuardrailEvent("pii-default", "mask")
	m.GuardrailEvent("kw", "block")
	m.CacheEvent(true)
	m.CacheEvent(false)
	m.CacheEvent(false)
	m.UpstreamAttempt("deepseek", "deepseek-chat", true, 1500*time.Millisecond)
	m.UpstreamAttempt("deepseek", "deepseek-chat", false, 200*time.Second)
	m.SetDeploymentHealthy("d1", "deepseek-chat", "deepseek", true)
	m.SetDeploymentHealthy("d2", "deepseek-chat", "deepseek", false)
	m.RecorderEvent("written", 7)
	m.RecorderEvent("spooled", 2)
	m.RecorderEvent("replayed", 2)
	m.RecorderEvent("dropped", 1)
	m.AlertEvent("feishu", true)
	m.AlertEvent("dingtalk", false)

	body := scrape(t, m)
	want := []string{
		`stllm_requests_total{endpoint="chat",model="deepseek-chat",provider="deepseek",status="success"} 3`,
		`stllm_requests_total{endpoint="chat",model="deepseek-chat",provider="deepseek",status="failure"} 1`,
		`stllm_requests_total{endpoint="other",model="unknown",provider="unknown",status="failure"} 1`,
		`stllm_tokens_total{model="deepseek-chat",provider="deepseek",type="prompt"} 300`,
		`stllm_tokens_total{model="deepseek-chat",provider="deepseek",type="completion"} 60`,
		`stllm_tokens_total{model="deepseek-chat",provider="deepseek",type="cache_read"} 80`,
		`stllm_spend_cny_total{model="deepseek-chat",provider="deepseek",team="team-a"} 1`,
		`stllm_request_duration_seconds_bucket{model="deepseek-chat",provider="deepseek",le="1"} 4`,
		`stllm_request_duration_seconds_bucket{model="deepseek-chat",provider="deepseek",le="0.05"} 0`,
		`stllm_request_duration_seconds_bucket{model="deepseek-chat",provider="deepseek",le="300"} 4`,
		`stllm_ttft_seconds_count{model="deepseek-chat",provider="deepseek"} 2`,
		`stllm_ttft_seconds_bucket{model="deepseek-chat",provider="deepseek",le="0.35"} 2`,
		`stllm_cache_hit_requests_total{model="deepseek-chat"} 1`,
		`stllm_in_flight_requests 2`,
		`stllm_rate_limited_total{scope="key"} 1`,
		`stllm_rate_limited_total{scope="team"} 1`,
		`stllm_rate_limited_total{scope="other"} 1`,
		`stllm_guardrail_events_total{action="mask",guardrail="pii-default"} 1`,
		`stllm_guardrail_events_total{action="block",guardrail="kw"} 1`,
		`stllm_cache_lookups_total{result="hit"} 1`,
		`stllm_cache_lookups_total{result="miss"} 2`,
		`stllm_upstream_attempts_total{model="deepseek-chat",provider="deepseek",result="ok"} 1`,
		`stllm_upstream_attempts_total{model="deepseek-chat",provider="deepseek",result="error"} 1`,
		`stllm_upstream_attempt_duration_seconds_bucket{model="deepseek-chat",provider="deepseek",le="2"} 1`,
		`stllm_upstream_attempt_duration_seconds_bucket{model="deepseek-chat",provider="deepseek",le="300"} 2`,
		`stllm_deployment_healthy{deployment="d1",model="deepseek-chat",provider="deepseek"} 1`,
		`stllm_deployment_healthy{deployment="d2",model="deepseek-chat",provider="deepseek"} 0`,
		`stllm_recorder_records_total{kind="written"} 7`,
		`stllm_recorder_records_total{kind="spooled"} 2`,
		`stllm_recorder_records_total{kind="replayed"} 2`,
		`stllm_recorder_records_total{kind="dropped"} 1`,
		`stllm_alerts_total{channel="feishu",result="ok"} 1`,
		`stllm_alerts_total{channel="dingtalk",result="error"} 1`,
		"go_goroutines",
	}
	for _, w := range want {
		if !strings.Contains(body, w) {
			t.Errorf("scrape is missing %s\n%s", w, grepLines(body, strings.SplitN(w, "{", 2)[0]))
		}
	}
	// No high-cardinality or sensitive values anywhere in the exposition.
	for _, banned := range []string{"keyhash-deadbeef", "user-zhangsan", "enduser-42", "alias-zzz", "req-secret-id-123",
		"client-typed-garbage-model", "etc/passwd", "key_hash", "request_id", "user_id"} {
		if strings.Contains(body, banned) {
			t.Errorf("scrape contains high-cardinality value %q:\n%s", banned, grepLines(body, banned))
		}
	}
	// Every gateway series uses only the allowed label names.
	allowed := map[string]bool{"endpoint": true, "model": true, "provider": true, "status": true, "type": true, "team": true,
		"scope": true, "guardrail": true, "action": true, "result": true, "deployment": true, "kind": true, "channel": true, "le": true}
	mfs, err := m.Registry().Gather()
	if err != nil {
		t.Fatal(err)
	}
	gateway := 0
	for _, mf := range mfs {
		if !strings.HasPrefix(mf.GetName(), "stllm_") {
			continue
		}
		gateway++
		for _, metric := range mf.GetMetric() {
			for _, lp := range metric.GetLabel() {
				if !allowed[lp.GetName()] {
					t.Errorf("%s has unexpected label %q", mf.GetName(), lp.GetName())
				}
			}
		}
	}
	if gateway != 15 {
		t.Errorf("gateway metric families = %d, want 15", gateway)
	}

	m.ResetDeploymentHealth()
	if strings.Contains(scrape(t, m), "stllm_deployment_healthy{") {
		t.Error("deployment health not reset")
	}
}

func TestMetricsLabelCardinalityIsCapped(t *testing.T) {
	m := NewMetrics()
	for i := 0; i < 3000; i++ {
		l := mkLog("r", 0.1)
		l.ModelGroup = fmt.Sprintf("model-%d", i)
		l.TeamID = fmt.Sprintf("team-%d", i)
		m.ObserveRequest(l)
	}
	mfs, _ := m.Registry().Gather()
	for _, mf := range mfs {
		if mf.GetName() == "stllm_requests_total" {
			if n := len(mf.GetMetric()); n > 1001 { // 1000 distinct models + "other"
				t.Fatalf("requests_total has %d series", n)
			}
		}
		if mf.GetName() == "stllm_spend_cny_total" {
			if n := len(mf.GetMetric()); n > 2100 {
				t.Fatalf("spend_cny_total has %d series", n)
			}
		}
	}
	if !strings.Contains(scrape(t, m), `model="other"`) {
		t.Fatal(`overflowing model labels should collapse into "other"`)
	}
	var nilMetrics *Metrics // optional everywhere
	nilMetrics.ObserveRequest(mkLog("x", 1))
	nilMetrics.RecorderEvent("written", 1)
	nilMetrics.AlertEvent("feishu", true)
	nilMetrics.InFlight(1)
}

// ---- logger ----

func TestLoggerRedaction(t *testing.T) {
	var buf bytes.Buffer
	log := NewLogger(config.Logging{Level: "debug", Format: "json"}, &buf)
	secrets := []string{
		"sk-abcdef1234567890ABCDEF", "eyJhbGciOiJIUzI1NiJ9.payload.sig", "hunter2pass", "azure-key-99887766",
		"querysecret123", "plainkey456", "tok_live_998877", "s3cr3t-in-struct", "sk-group-0011223344", "dXNlcjpwYXNzd29yZA==",
	}
	log.Info("upstream call failed with key sk-abcdef1234567890ABCDEF",
		"header", "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
		"dsn", "postgres://admin:hunter2pass@db.internal:5432/stllm",
		"azure", "api-key: azure-key-99887766",
		"url", "https://api.example.com/v1/chat?api_key=querysecret123&model=gpt-4o&key=plainkey456",
		"authorization", "tok_live_998877",
		"err", errors.New(`Post "https://x.example.com/hook?access_token=tok_live_998877": dial tcp: refused`),
		"cfg", map[string]string{"api_key": "s3cr3t-in-struct"},
		slog.Group("upstream", slog.String("x-api-key", "sk-group-0011223344"), slog.String("model", "qwen-max")),
		"basic", "Proxy-Authorization: Basic dXNlcjpwYXNzd29yZA==",
		"tokens", 1234, "model", "deepseek-chat", "latency", 1500*time.Millisecond,
	)
	log.With("api_key", "sk-abcdef1234567890ABCDEF").WithGroup("g").Debug("with attrs", "note", "token=tok_live_998877")
	out := buf.String()
	for _, s := range secrets {
		if strings.Contains(out, s) {
			t.Errorf("log output leaks %q:\n%s", s, out)
		}
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 {
		t.Fatalf("lines = %d", len(lines))
	}
	var rec map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &rec); err != nil {
		t.Fatalf("not json: %v", err)
	}
	// Non-secret content survives.
	if rec["model"] != "deepseek-chat" || rec["tokens"] != 1234.0 || rec["level"] != "INFO" {
		t.Fatalf("record = %v", rec)
	}
	if !strings.Contains(rec["dsn"].(string), "db.internal:5432/stllm") || !strings.Contains(rec["url"].(string), "model=gpt-4o") {
		t.Fatalf("over-redaction: dsn=%v url=%v", rec["dsn"], rec["url"])
	}
	if rec["upstream"].(map[string]any)["model"] != "qwen-max" {
		t.Fatalf("group lost: %v", rec["upstream"])
	}
	if !strings.Contains(rec["msg"].(string), "upstream call failed with key sk-"+redacted) {
		t.Fatalf("msg = %v", rec["msg"])
	}
}

func TestLoggerFormatAndLevel(t *testing.T) {
	var buf bytes.Buffer
	log := NewLogger(config.Logging{Level: "warn", Format: "text"}, &buf)
	log.Info("hidden")
	log.Warn("shown", "auth", "Bearer abcdefghijklmnop")
	out := buf.String()
	if strings.Contains(out, "hidden") || !strings.Contains(out, "level=WARN") || !strings.Contains(out, "msg=shown") {
		t.Fatalf("text output = %q", out)
	}
	if strings.Contains(out, "abcdefghijklmnop") {
		t.Fatalf("leak: %q", out)
	}
	buf.Reset()
	NewLogger(config.Logging{}, &buf).Info("default is json info")
	if !json.Valid(bytes.TrimSpace(buf.Bytes())) {
		t.Fatalf("default format should be json: %q", buf.String())
	}
	NewLogger(config.Logging{}, nil).Info("nil writer is fine")
}

func TestRedactSecrets(t *testing.T) {
	cases := []struct{ in, mustNotContain, mustContain string }{
		{"Authorization: Bearer abc.def.ghi-123456", "abc.def.ghi", "Authorization"},
		{`{"api_key":"sk-1234567890abcdef","model":"m"}`, "1234567890abcdef", `"model":"m"`},
		{`{\"x-api-key\":\"zzzzyyyyxxxx1111\"}`, "zzzzyyyyxxxx1111", "x-api-key"},
		{"GET /v1/models?key=AIzaSyD-abcdefg&alt=json", "AIzaSyD-abcdefg", "alt=json"},
		{"redis://:p4ssw0rd@redis:6379/0", "p4ssw0rd", "redis:6379/0"},
		{"https://token-only@host.example/path", "token-only", "host.example/path"},
		{"key sk-proj-AbCdEf123456 rejected", "AbCdEf123456", "rejected"},
		{"password=hunter2 user=bob", "hunter2", "user=bob"},
		{"secret_key: abcd1234efgh", "abcd1234efgh", "secret_key"},
	}
	for _, c := range cases {
		got := RedactSecrets(c.in)
		if strings.Contains(got, c.mustNotContain) || !strings.Contains(got, c.mustContain) {
			t.Errorf("RedactSecrets(%q) = %q", c.in, got)
		}
	}
	// Ordinary text is left alone.
	for _, s := range []string{"prompt_tokens=120 completion_tokens=30", "model deepseek-chat took 1.2s", "团队预算已用 80%", "task-force", "cache key miss"} {
		if got := RedactSecrets(s); got != s {
			t.Errorf("RedactSecrets(%q) changed it to %q", s, got)
		}
	}
	uerr := &url.Error{Op: "Post", URL: "https://h.example/hook/abcdef0123456789abcdef?key=zzz", Err: errors.New("EOF")}
	if got := redactErr(uerr); strings.Contains(got, "abcdef0123456789abcdef") || strings.Contains(got, "zzz") || !strings.Contains(got, "EOF") {
		t.Errorf("redactErr = %q", got)
	}
}

// ---- cost ----

func TestCost(t *testing.T) {
	const fx = 7.2
	cases := []struct {
		name string
		p    core.Pricing
		u    core.Usage
		want float64
	}{
		{"zero", core.Pricing{}, core.Usage{PromptTokens: 1000, CompletionTokens: 1000}, 0},
		{"cny basic", core.Pricing{InputPerMTok: 2, OutputPerMTok: 8, Currency: "CNY"},
			core.Usage{PromptTokens: 1_000_000, CompletionTokens: 500_000}, 2 + 4},
		{"default currency is cny", core.Pricing{InputPerMTok: 2, OutputPerMTok: 8},
			core.Usage{PromptTokens: 1000, CompletionTokens: 1000}, 0.002 + 0.008},
		{"usd converted", core.Pricing{InputPerMTok: 3, OutputPerMTok: 15, Currency: "USD"},
			core.Usage{PromptTokens: 1_000_000, CompletionTokens: 1_000_000}, 18 * fx},
		{"usd lowercase", core.Pricing{InputPerMTok: 1, Currency: "usd"}, core.Usage{PromptTokens: 1_000_000}, fx},
		{"cache read priced", core.Pricing{InputPerMTok: 4, OutputPerMTok: 16, CacheReadPerMTok: 1},
			core.Usage{PromptTokens: 1_000_000, CacheReadTokens: 600_000, CompletionTokens: 100_000},
			0.4*4 + 0.6*1 + 0.1*16},
		{"cache read falls back to input", core.Pricing{InputPerMTok: 4, OutputPerMTok: 16},
			core.Usage{PromptTokens: 1_000_000, CacheReadTokens: 600_000}, 4},
		{"cache write priced", core.Pricing{InputPerMTok: 3, OutputPerMTok: 15, CacheReadPerMTok: 0.3, CacheWritePerMTok: 3.75, Currency: "USD"},
			core.Usage{PromptTokens: 1_000_000, CacheReadTokens: 200_000, CacheWriteTokens: 300_000, CompletionTokens: 10_000},
			(0.5*3 + 0.2*0.3 + 0.3*3.75 + 0.01*15) * fx},
		{"cache write falls back to input", core.Pricing{InputPerMTok: 2, CacheReadPerMTok: 0.5},
			core.Usage{PromptTokens: 1_000_000, CacheReadTokens: 500_000, CacheWriteTokens: 500_000}, 0.5*0.5 + 0.5*2},
		{"per request and per image", core.Pricing{PerRequest: 0.01, PerImage: 0.2}, core.Usage{Images: 3}, 0.01 + 0.6},
		{"per request in usd", core.Pricing{PerRequest: 0.01, PerImage: 0.04, Currency: "USD"}, core.Usage{Images: 2}, 0.09 * fx},
		{"cached exceeds prompt is clamped", core.Pricing{InputPerMTok: 10, CacheReadPerMTok: 1},
			core.Usage{PromptTokens: 1_000_000, CacheReadTokens: 5_000_000, CacheWriteTokens: 5_000_000}, 1},
		{"negative usage never negative", core.Pricing{InputPerMTok: 10, OutputPerMTok: 10},
			core.Usage{PromptTokens: -500, CompletionTokens: -500, Images: -1}, 0},
		{"negative prices never negative", core.Pricing{InputPerMTok: -10, OutputPerMTok: -10, PerRequest: -1},
			core.Usage{PromptTokens: 1000, CompletionTokens: 1000}, 0},
	}
	for _, c := range cases {
		got := Cost(c.p, c.u, fx)
		if math.Abs(got-c.want) > 1e-9 || got < 0 {
			t.Errorf("%s: Cost = %.10f, want %.10f", c.name, got, c.want)
		}
	}
	if got := Cost(core.Pricing{InputPerMTok: 1, Currency: "USD"}, core.Usage{PromptTokens: 1e6}, math.NaN()); got != 0 {
		t.Errorf("NaN rate: %v", got)
	}
	if got := Cost(core.Pricing{InputPerMTok: 1, Currency: "USD"}, core.Usage{PromptTokens: 1e6}, -7); got != 0 {
		t.Errorf("negative rate: %v", got)
	}
}

func TestBudgetCrossed(t *testing.T) {
	th := []float64{0.8, 1.0}
	cases := []struct {
		old, new, max float64
		th            []float64
		want          float64
		ok            bool
	}{
		{0, 50, 100, th, 0, false},
		{70, 79.99, 100, th, 0, false},
		{79, 80, 100, th, 0.8, true},
		{79, 85, 100, th, 0.8, true},
		{80, 90, 100, th, 0, false}, // already past 0.8, must not re-alert
		{90, 100, 100, th, 1.0, true},
		{50, 150, 100, th, 1.0, true}, // crosses both: highest wins
		{50, 150, 100, []float64{1.0, 0.8, 0.5}, 1.0, true},
		{100, 120, 100, th, 0, false},
		{0, 100, 0, th, 0, false},  // no budget
		{0, 100, -5, th, 0, false}, // invalid budget
		{0, 100, 100, nil, 0, false},
		{90, 80, 100, th, 0, false}, // spend went down (budget reset)
		{0, 10, 100, []float64{0, -1, 0.05}, 0.05, true},
		{0, 250, 100, []float64{0.8, 1, 2}, 2, true},
	}
	for i, c := range cases {
		got, ok := BudgetCrossed(c.old, c.new, c.max, c.th)
		if got != c.want || ok != c.ok {
			t.Errorf("case %d: BudgetCrossed(%v, %v, %v, %v) = %v, %v; want %v, %v", i, c.old, c.new, c.max, c.th, got, ok, c.want, c.ok)
		}
	}
}
