package observe

import (
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"stllm/internal/core"
)

// series is one gathered sample of a family.
type series struct {
	names  []string // label names, sorted (Gather's order)
	labels map[string]string
	value  float64
}

// family returns the gathered series of one metric family (nil when it is not exported).
func family(t testing.TB, m *Metrics, name string) (out []series) {
	t.Helper()
	mfs, err := m.Registry().Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, mf := range mfs {
		if mf.GetName() != name {
			continue
		}
		for _, s := range mf.GetMetric() {
			e := series{labels: map[string]string{}}
			for _, lp := range s.GetLabel() {
				e.names = append(e.names, lp.GetName())
				e.labels[lp.GetName()] = lp.GetValue()
			}
			if s.GetCounter() != nil {
				e.value = s.GetCounter().GetValue()
			} else {
				e.value = s.GetGauge().GetValue()
			}
			out = append(out, e)
		}
	}
	return out
}

// sumWhere adds up the series of a family whose labels include want.
func sumWhere(t testing.TB, m *Metrics, name string, want map[string]string) (sum float64, n int) {
	t.Helper()
next:
	for _, s := range family(t, m, name) {
		for k, v := range want {
			if s.labels[k] != v {
				continue next
			}
		}
		sum += s.value
		n++
	}
	return sum, n
}

func TestPerKeyOffExportsNothing(t *testing.T) {
	m := NewMetrics()
	if m.PerKeyEnabled() {
		t.Fatal("per-key metrics must be off by default")
	}
	m.ObserveRequest(mkLog("r1", 0.5))
	max := 10.0
	m.SetBudget(BudgetKey, "kh", "alias", &max, 1, nil)
	m.ForgetBudget(BudgetKey, "kh")
	if out := scrape(t, m); strings.Contains(out, "litellm_") || strings.Contains(out, "stllm_metrics_per_key") {
		t.Fatalf("default registry exports per-key families:\n%s", out)
	}
	var nilMetrics *Metrics
	nilMetrics.SetBudget(BudgetKey, "kh", "alias", &max, 1, nil)
	nilMetrics.ForgetBudget(BudgetKey, "kh")
	if nilMetrics.PerKeyEnabled() {
		t.Fatal("nil metrics report per-key on")
	}
}

func TestPerKeyFamiliesAndLabels(t *testing.T) {
	m := NewMetricsWith(MetricsOptions{PerKey: true})
	l := mkLog("r1", 0.25)
	m.ObserveRequest(l)
	m.ObserveRequest(l)

	// exact LiteLLM label sets (litellm/types/integrations/prometheus.py + org labels appended by get_labels)
	wantLabels := map[string]string{
		"litellm_spend_metric_total":                 "api_key_alias,api_provider,client_ip,end_user,hashed_api_key,model,model_id,org_alias,org_id,requested_model,service_tier,team,team_alias,user,user_agent,user_email",
		"litellm_requests_metric_total":              "api_key_alias,api_provider,client_ip,end_user,hashed_api_key,model,model_id,org_alias,org_id,requested_model,team,team_alias,user,user_agent,user_email",
		"litellm_total_tokens_metric_total":          "api_key_alias,api_provider,end_user,hashed_api_key,model,model_id,org_alias,org_id,requested_model,team,team_alias,user,user_email",
		"litellm_input_tokens_metric_total":          "api_key_alias,api_provider,end_user,hashed_api_key,model,model_id,org_alias,org_id,requested_model,team,team_alias,user,user_email",
		"litellm_output_tokens_metric_total":         "api_key_alias,api_provider,end_user,hashed_api_key,model,model_id,org_alias,org_id,requested_model,team,team_alias,user,user_email",
		"litellm_proxy_total_requests_metric_total":  "api_key_alias,api_provider,client_ip,end_user,hashed_api_key,model_id,org_alias,org_id,requested_model,route,status_code,team,team_alias,user,user_agent,user_email",
		"litellm_proxy_failed_requests_metric_total": "",
	}
	for name, want := range wantLabels {
		ss := family(t, m, name)
		if want == "" {
			if len(ss) != 0 {
				t.Errorf("%s: unexpected series after successes only", name)
			}
			continue
		}
		if len(ss) != 1 {
			t.Fatalf("%s: %d series, want 1", name, len(ss))
		}
		if got := strings.Join(ss[0].names, ","); got != want {
			t.Errorf("%s labels:\n got %s\nwant %s", name, got, want)
		}
	}

	ls := family(t, m, "litellm_spend_metric_total")[0].labels
	for k, want := range map[string]string{
		"hashed_api_key": "kh-r", "api_key_alias": "alias", "team": "team-a", "user": "user-1", "model": "deepseek-chat",
		"requested_model": "deepseek-chat", "model_id": "d1", "api_provider": "deepseek",
		"end_user": "None", "team_alias": "None", "user_email": "None", "client_ip": "None", "user_agent": "None",
		"service_tier": "None", "org_id": "None", "org_alias": "None",
	} {
		if ls[k] != want {
			t.Errorf("spend label %s = %q, want %q", k, ls[k], want)
		}
	}
	for name, want := range map[string]float64{
		"litellm_spend_metric_total": 0.5, "litellm_requests_metric_total": 2, "litellm_total_tokens_metric_total": 240,
		"litellm_input_tokens_metric_total": 200, "litellm_output_tokens_metric_total": 40,
		"litellm_proxy_total_requests_metric_total": 2,
	} {
		if got, _ := sumWhere(t, m, name, map[string]string{"hashed_api_key": "kh-r"}); got != want {
			t.Errorf("%s = %v, want %v", name, got, want)
		}
	}
	if got, _ := sumWhere(t, m, "litellm_proxy_total_requests_metric_total", map[string]string{"status_code": "200"}); got != 2 {
		t.Errorf("proxy total status_code=200 = %v", got)
	}

	// the stllm_* families are untouched by the option
	plain := NewMetrics()
	plain.ObserveRequest(l)
	plain.ObserveRequest(l)
	stllm := func(s string) (out []string) {
		for _, line := range strings.Split(s, "\n") {
			if strings.HasPrefix(line, "stllm_") && !strings.HasPrefix(line, "stllm_metrics_per_key") {
				out = append(out, line)
			}
		}
		return out
	}
	if a, b := stllm(scrape(t, m)), stllm(scrape(t, plain)); strings.Join(a, "\n") != strings.Join(b, "\n") || len(a) == 0 {
		t.Errorf("stllm_* series differ with the option on:\n%v\n%v", a, b)
	}
}

func TestPerKeyFailuresAndUnresolved(t *testing.T) {
	m := NewMetricsWith(MetricsOptions{PerKey: true})
	fail := mkLog("f1", 0)
	fail.Status, fail.HTTPStatus, fail.ErrorCode = "failure", 429, "rate_limit_exceeded"
	fail.PromptTokens, fail.CompletionTokens, fail.TotalTokens = 0, 0, 0
	m.ObserveRequest(fail)
	if n := len(family(t, m, "litellm_requests_metric_total")); n != 0 {
		t.Errorf("an unbilled failure created %d litellm_requests_metric series", n)
	}
	if got, _ := sumWhere(t, m, "litellm_proxy_failed_requests_metric_total", map[string]string{
		"hashed_api_key": "kh-f", "exception_status": "429", "exception_class": "rate_limit_exceeded"}); got != 1 {
		t.Errorf("proxy failed = %v, want 1", got)
	}
	if got, _ := sumWhere(t, m, "litellm_proxy_total_requests_metric_total", map[string]string{"status_code": "429"}); got != 1 {
		t.Errorf("proxy total 429 = %v, want 1", got)
	}

	// a failure that was billed (cut stream) still lands its spend, but is not a successful LLM call
	billed := mkLog("b1", 0.125)
	billed.Status, billed.HTTPStatus = "failure", 502
	m.ObserveRequest(billed)
	if got, _ := sumWhere(t, m, "litellm_spend_metric_total", map[string]string{"hashed_api_key": "kh-b"}); got != 0.125 {
		t.Errorf("billed failure spend = %v", got)
	}
	if got, _ := sumWhere(t, m, "litellm_requests_metric_total", map[string]string{"hashed_api_key": "kh-b"}); got != 0 {
		t.Errorf("billed failure counted as %v successful calls", got)
	}

	// unauthenticated / unresolved: raw client model strings must not mint series
	for i := 0; i < 50; i++ {
		raw := &core.SpendLog{Endpoint: core.EndpointChat, ModelGroup: fmt.Sprintf("made-up-%d", i), Status: "failure", HTTPStatus: 401, ErrorCode: "invalid_api_key"}
		m.ObserveRequest(raw)
	}
	ss := family(t, m, "litellm_proxy_total_requests_metric_total")
	if len(ss) != 3 {
		t.Fatalf("proxy total has %d series, want 3", len(ss))
	}
	if got, n := sumWhere(t, m, "litellm_proxy_total_requests_metric_total", map[string]string{
		"hashed_api_key": "None", "requested_model": "other", "status_code": "401"}); got != 50 || n != 1 {
		t.Errorf("unresolved requests: sum %v in %d series", got, n)
	}

	// a fallback-served request is labelled with the group the client asked for on the proxy family only
	fb := mkLog("x1", 0.5)
	fb.FallbackFrom = "primary"
	m.ObserveRequest(fb)
	if got, _ := sumWhere(t, m, "litellm_proxy_total_requests_metric_total", map[string]string{"hashed_api_key": "kh-x", "requested_model": "primary"}); got != 1 {
		t.Errorf("fallback proxy total = %v", got)
	}
	if got, _ := sumWhere(t, m, "litellm_spend_metric_total", map[string]string{"hashed_api_key": "kh-x", "requested_model": "deepseek-chat"}); got != 0.5 {
		t.Errorf("fallback spend = %v", got)
	}
}

func TestPerKeySeriesCapFoldsIntoOther(t *testing.T) {
	const max, keys = 5, 40
	m := NewMetricsWith(MetricsOptions{PerKey: true, MaxSeries: max})
	var wg sync.WaitGroup
	for i := 0; i < keys; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				l := mkLog("r", 0.5)
				l.KeyHash = fmt.Sprintf("key-%d", i)
				if j%5 == 4 {
					l.Status, l.HTTPStatus, l.ErrorCode = "failure", 500, "upstream_error"
				}
				m.ObserveRequest(l)
			}
		}(i)
	}
	wg.Wait()
	for name, want := range map[string]float64{
		"litellm_spend_metric_total": keys * 10 * 0.5, "litellm_requests_metric_total": keys * 8,
		"litellm_total_tokens_metric_total": keys * 10 * 120, "litellm_input_tokens_metric_total": keys * 10 * 100,
		"litellm_output_tokens_metric_total": keys * 10 * 20, "litellm_proxy_total_requests_metric_total": keys * 10,
		"litellm_proxy_failed_requests_metric_total": keys * 2,
	} {
		ss := family(t, m, name)
		if len(ss) > max+1 {
			t.Errorf("%s has %d series, cap is %d + other", name, len(ss), max)
		}
		total, _ := sumWhere(t, m, name, nil)
		if math.Abs(total-want) > 1e-9 {
			t.Errorf("%s total = %v, want %v (overflow must not drop anything)", name, total, want)
		}
		if other, n := sumWhere(t, m, name, map[string]string{"hashed_api_key": "other"}); n != 1 || other <= 0 {
			t.Errorf("%s: %d overflow series carrying %v", name, n, other)
		}
	}
	for _, e := range family(t, m, "litellm_spend_metric_total") {
		if e.labels["hashed_api_key"] != "other" {
			continue
		}
		for k, v := range e.labels { // every label that varies is folded; the constant ones stay "None"
			if v != "other" && v != "None" {
				t.Errorf("overflow series label %s = %q", k, v)
			}
		}
		for _, k := range []string{"api_key_alias", "team", "user", "model", "requested_model", "model_id", "api_provider"} {
			if e.labels[k] != "other" {
				t.Errorf("overflow series label %s = %q, want other", k, e.labels[k])
			}
		}
	}
	if got, _ := sumWhere(t, m, "stllm_metrics_per_key_overflow_total", map[string]string{"series": "usage"}); got <= 0 {
		t.Error("overflow counter not incremented")
	}
}

func TestPerKeyLabelValuesAreSafe(t *testing.T) {
	m := NewMetricsWith(MetricsOptions{PerKey: true})
	l := mkLog("r1", 0.5)
	l.KeyAlias = "line\nbreak \"quoted\" back\\slash sep\x00nul"
	l.TeamID = "bad\xff\xfeutf8"
	l.UserID = strings.Repeat("用", 100) // 300 bytes: must be cut on a rune boundary
	l.ModelGroup = "a" + strings.Repeat("模", 40)
	m.ObserveRequest(l) // must not panic (the client rejects invalid UTF-8)
	out := scrape(t, m)
	ls := family(t, m, "litellm_spend_metric_total")[0].labels
	if got := ls["api_key_alias"]; got != `line break "quoted" back\slash sep nul` {
		t.Errorf("alias = %q", got)
	}
	if !strings.Contains(out, `api_key_alias="line break \"quoted\" back\\slash sep nul"`) {
		t.Error("exposition does not escape the alias")
	}
	if got := ls["team"]; got != "bad��utf8" {
		t.Errorf("team = %q", got)
	}
	if got := ls["user"]; len(got) > maxLabelLen || got != strings.Repeat("用", maxLabelLen/3) {
		t.Errorf("user = %q (%d bytes)", got, len(got))
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "litellm_") && !strings.Contains(line, "} ") {
			t.Errorf("broken exposition line: %q", line)
		}
	}
	for _, v := range []string{"plain-ascii", "中文别名", ""} {
		if got := safeLabel(v); got != v {
			t.Errorf("safeLabel(%q) = %q", v, got)
		}
	}
}

func TestSetBudget(t *testing.T) {
	m := NewMetricsWith(MetricsOptions{PerKey: true, MaxSeries: 2})
	max := 10.0
	reset := time.Now().Add(36 * time.Hour)
	m.SetBudget(BudgetKey, "kh1", "app-1", &max, 2.5, &reset)
	m.SetBudget(BudgetTeam, "t1", "", nil, 7, nil)
	m.SetBudget(BudgetUser, "u1", "ignored", &max, 11, nil)
	m.SetBudget("org", "o1", "", &max, 1, nil) // unknown scope
	m.SetBudget(BudgetKey, "", "x", &max, 1, nil)

	if got, n := sumWhere(t, m, "litellm_remaining_api_key_budget_metric", map[string]string{"hashed_api_key": "kh1", "api_key_alias": "app-1"}); n != 1 || got != 7.5 {
		t.Errorf("remaining key budget = %v (%d series)", got, n)
	}
	if got, n := sumWhere(t, m, "litellm_api_key_max_budget_metric", map[string]string{"hashed_api_key": "kh1"}); n != 1 || got != 10 {
		t.Errorf("max key budget = %v (%d series)", got, n)
	}
	if got, n := sumWhere(t, m, "litellm_api_key_budget_remaining_hours_metric", map[string]string{"hashed_api_key": "kh1"}); n != 1 || got < 35.9 || got > 36 {
		t.Errorf("remaining hours = %v (%d series)", got, n)
	}
	// no budget: +Inf remaining, alias "" (not "None"), no max series — as LiteLLM does
	if got, n := sumWhere(t, m, "litellm_remaining_team_budget_metric", map[string]string{"team": "t1", "team_alias": ""}); n != 1 || !math.IsInf(got, 1) {
		t.Errorf("remaining team budget = %v (%d series)", got, n)
	}
	if n := len(family(t, m, "litellm_team_max_budget_metric")); n != 0 {
		t.Errorf("team without budget has %d max-budget series", n)
	}
	ss := family(t, m, "litellm_remaining_user_budget_metric")
	if len(ss) != 1 || ss[0].value != -1 || len(ss[0].names) != 1 || ss[0].labels["user"] != "u1" {
		t.Errorf("user budget series: %v", ss)
	}

	// rename + budget removed: the old series go away
	m.SetBudget(BudgetKey, "kh1", "app-renamed", nil, 3, nil)
	if n := len(family(t, m, "litellm_remaining_api_key_budget_metric")); n != 1 {
		t.Errorf("%d remaining series after a rename", n)
	}
	if n := len(family(t, m, "litellm_api_key_max_budget_metric")) + len(family(t, m, "litellm_api_key_budget_remaining_hours_metric")); n != 0 {
		t.Errorf("%d stale max/hours series", n)
	}

	// cap: a third key is not exported until a slot is freed
	m.SetBudget(BudgetKey, "kh2", "", &max, 0, nil)
	m.SetBudget(BudgetKey, "kh3", "", &max, 0, nil)
	if n := len(family(t, m, "litellm_remaining_api_key_budget_metric")); n != 2 {
		t.Errorf("%d key budget series, cap is 2", n)
	}
	if got, _ := sumWhere(t, m, "stllm_metrics_per_key_overflow_total", map[string]string{"series": "budget_key"}); got != 1 {
		t.Errorf("budget overflow counter = %v", got)
	}
	m.ForgetBudget(BudgetKey, "kh1")
	m.SetBudget(BudgetKey, "kh3", "", &max, 4, nil)
	if got, n := sumWhere(t, m, "litellm_remaining_api_key_budget_metric", map[string]string{"hashed_api_key": "kh3"}); n != 1 || got != 6 {
		t.Errorf("kh3 after a slot was freed: %v (%d series)", got, n)
	}
	if _, n := sumWhere(t, m, "litellm_remaining_api_key_budget_metric", map[string]string{"hashed_api_key": "kh1"}); n != 0 {
		t.Error("forgotten key still exported")
	}
}

func benchLog(i int) *core.SpendLog {
	l := mkLog("r", 0.001)
	l.KeyHash = fmt.Sprintf("%064x", i)
	l.KeyAlias = fmt.Sprintf("app-%d", i)
	l.TeamID = fmt.Sprintf("team-%d", i%20)
	l.UserID = fmt.Sprintf("user-%d", i%50)
	return l
}

func benchObserve(b *testing.B, opts MetricsOptions, keys int) {
	m := NewMetricsWith(opts)
	logs := make([]*core.SpendLog, keys)
	for i := range logs {
		logs[i] = benchLog(i)
		m.ObserveRequest(logs[i])
	}
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			m.ObserveRequest(logs[i%keys])
			i++
		}
	})
}

func BenchmarkObserveRequestPerKeyOff(b *testing.B) { benchObserve(b, MetricsOptions{}, 500) }
func BenchmarkObserveRequestPerKeyOn(b *testing.B) {
	benchObserve(b, MetricsOptions{PerKey: true}, 500)
}
func BenchmarkObserveRequestPerKeyOverflow(b *testing.B) {
	benchObserve(b, MetricsOptions{PerKey: true, MaxSeries: 10}, 500)
}
