package server

import (
	"context"
	"fmt"
	"math"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"stllm/internal/mockllm"
)

// perKeyHarness is newHarness with extra keys in the logging block: baseConfig already has that block, so
// they cannot be appended as a second top-level section the way newHarness's extra argument works.
func perKeyHarness(t *testing.T, logging string) *harness {
	t.Helper()
	const block = "logging: { level: error }"
	if !strings.Contains(baseConfig, block) {
		t.Fatal("baseConfig no longer has the expected logging block")
	}
	tmpl := strings.Replace(baseConfig, block, "logging: { level: error, "+logging+" }", 1)
	mock := mockllm.New()
	up := httptest.NewServer(mock.Handler())
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf(tmpl, up.URL, dir)), 0o600); err != nil {
		t.Fatal(err)
	}
	app, err := New(context.Background(), cfgPath)
	if err != nil {
		up.Close()
		t.Fatalf("server.New: %v", err)
	}
	gw := httptest.NewServer(app.Handler())
	t.Cleanup(func() {
		gw.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = app.Shutdown(ctx)
		up.Close()
	})
	return &harness{t: t, app: app, gw: gw, mock: mock, up: up}
}

var sampleRe = regexp.MustCompile(`^([a-zA-Z_:][a-zA-Z0-9_:]*)\{(.*)\} (\S+)$`)
var labelRe = regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\.)*)"`)

type promSample struct {
	labels map[string]string
	value  float64
}

// promSamples returns the labelled samples of one metric from a text exposition.
func promSamples(t *testing.T, body, name string) (out []promSample) {
	t.Helper()
	for _, line := range strings.Split(body, "\n") {
		m := sampleRe.FindStringSubmatch(line)
		if m == nil || m[1] != name {
			continue
		}
		v, err := strconv.ParseFloat(m[3], 64)
		if err != nil {
			t.Fatalf("bad sample value in %q", line)
		}
		s := promSample{labels: map[string]string{}, value: v}
		for _, lm := range labelRe.FindAllStringSubmatch(m[2], -1) {
			s.labels[lm[1]] = lm[2]
		}
		out = append(out, s)
	}
	return out
}

func (h *harness) scrapeMetrics() string {
	h.t.Helper()
	r := h.do("GET", "/metrics", masterKey, nil)
	if r.Status != 200 {
		h.t.Fatalf("GET /metrics: %d %s", r.Status, r.Body)
	}
	return string(r.Body)
}

// rowCost waits for the single spend log row of a key and returns its cost.
func (h *harness) rowCost(hash string) (cost float64) {
	h.t.Helper()
	eventually(h.t, "spend log row of "+hash, func() bool {
		data, _ := h.do("GET", "/spend/logs?limit=100&api_key="+hash, masterKey, nil).JSON(h.t)["data"].([]any)
		if len(data) != 1 {
			return false
		}
		cost, _ = data[0].(map[string]any)["cost"].(float64)
		return cost > 0
	})
	return cost
}

func TestMetricsPerKeyLiteLLMFamilies(t *testing.T) {
	h := perKeyHarness(t, "metrics_per_key: true")
	if r := h.do("POST", "/team/new", masterKey, map[string]any{"team_id": "rd", "team_alias": "研发部"}); r.Status != 200 {
		t.Fatalf("team/new: %d %s", r.Status, r.Body)
	}
	key, hash := h.genKey(map[string]any{"key_alias": "rd-app", "team_id": "rd"})
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "你好")); r.Status != 200 {
		t.Fatalf("chat: %d %s", r.Status, r.Body)
	}
	cost := h.rowCost(hash)

	// the contract of LiteLLM's test_spend_surface_consistency_e2e: every litellm_spend_metric_total series of
	// the key carries the key's team, and they add up to the cost on the spend log row
	body := h.scrapeMetrics()
	var sum float64
	var n int
	for _, s := range promSamples(t, body, "litellm_spend_metric_total") {
		if s.labels["hashed_api_key"] != hash {
			continue
		}
		if s.labels["team"] != "rd" || s.labels["api_key_alias"] != "rd-app" || s.labels["requested_model"] != "chat-ok" || s.labels["model"] != "mock-chat" {
			t.Errorf("unexpected labels on the key's spend series: %v", s.labels)
		}
		sum += s.value
		n++
	}
	if n != 1 || math.Abs(sum-cost) > 1e-9*math.Max(1, cost) {
		t.Fatalf("litellm_spend_metric_total for the key: %d series summing to %v, spend log row cost %v", n, sum, cost)
	}
	// test_prometheus_cardinality_e2e: litellm_requests_metric_total carries the key alias
	for _, name := range []string{"litellm_requests_metric_total", "litellm_proxy_total_requests_metric_total"} {
		ss := promSamples(t, body, name)
		if len(ss) != 1 || ss[0].value != 1 || ss[0].labels["api_key_alias"] != "rd-app" || ss[0].labels["hashed_api_key"] != hash {
			t.Errorf("%s: %+v", name, ss)
		}
	}
	for _, name := range []string{"litellm_total_tokens_metric_total", "litellm_input_tokens_metric_total", "litellm_output_tokens_metric_total"} {
		if ss := promSamples(t, body, name); len(ss) != 1 || ss[0].value <= 0 || ss[0].labels["hashed_api_key"] != hash {
			t.Errorf("%s: %+v", name, ss)
		}
	}
	if !strings.Contains(body, "stllm_requests_total{") {
		t.Error("the stllm_* families must stay exported")
	}
	// /metrics stays behind admin auth
	if r := h.do("GET", "/metrics", key, nil); r.Status == 200 {
		t.Error("/metrics answered a plain virtual key")
	}
	if r := h.do("GET", "/metrics", "", nil); r.Status == 200 {
		t.Error("/metrics answered without credentials")
	}
}

func TestMetricsPerKeyOffByDefault(t *testing.T) {
	h := newHarness(t, "")
	key, hash := h.genKey(map[string]any{"key_alias": "plain"})
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "hi")); r.Status != 200 {
		t.Fatalf("chat: %d %s", r.Status, r.Body)
	}
	h.rowCost(hash)
	body := h.scrapeMetrics()
	if strings.Contains(body, "litellm_") || strings.Contains(body, hash) || strings.Contains(body, "stllm_metrics_per_key") {
		t.Fatal("per-key families exported although logging.metrics_per_key is off")
	}
	if !strings.Contains(body, "stllm_requests_total{") {
		t.Fatal("stllm_requests_total missing")
	}
}

func TestMetricsPerKeySeriesCap(t *testing.T) {
	h := perKeyHarness(t, "metrics_per_key: true, metrics_max_series: 1")
	k1, h1 := h.genKey(map[string]any{"key_alias": "first"})
	k2, h2 := h.genKey(map[string]any{"key_alias": "second"})
	for _, k := range []string{k1, k2} {
		if r := h.do("POST", "/v1/chat/completions", k, chatBody("chat-ok", "hi")); r.Status != 200 {
			t.Fatalf("chat: %d %s", r.Status, r.Body)
		}
	}
	c1, c2 := h.rowCost(h1), h.rowCost(h2)
	body := h.scrapeMetrics()
	ss := promSamples(t, body, "litellm_spend_metric_total")
	if len(ss) != 2 {
		t.Fatalf("want the first key's series + other, got %+v", ss)
	}
	got := map[string]float64{}
	for _, s := range ss {
		got[s.labels["hashed_api_key"]] = s.value
		if s.labels["hashed_api_key"] == "other" && (s.labels["api_key_alias"] != "other" || s.labels["team"] != "other") {
			t.Errorf("overflow series labels: %v", s.labels)
		}
	}
	if _, leaked := got[h2]; leaked {
		t.Fatal("the second key got its own series beyond the cap")
	}
	if math.Abs(got[h1]-c1) > 1e-12 || math.Abs(got["other"]-c2) > 1e-12 {
		t.Fatalf("spend: first=%v (row %v) other=%v (row %v)", got[h1], c1, got["other"], c2)
	}
	if ss := promSamples(t, body, "stllm_metrics_per_key_overflow_total"); len(ss) == 0 {
		t.Error("overflow counter missing")
	}
}
