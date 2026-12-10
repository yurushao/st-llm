package server

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"stllm/internal/core"
	"stllm/internal/mockllm"
)

// newTunedHarness is newExtHarness with extra lines for the `general:` and `router:` blocks (two-space
// indented) and further top-level YAML.
func newTunedHarness(t *testing.T, general, router, tail string) *harness {
	t.Helper()
	mock := mockllm.New()
	up := httptest.NewServer(mock.Handler())
	dir := t.TempDir()
	cfg := fmt.Sprintf(baseConfig+extModels, up.URL, dir)
	cfg = strings.Replace(cfg, "general:\n", "general:\n"+general, 1)
	cfg = strings.Replace(cfg, "router:\n", "router:\n"+router, 1)
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfg+tail), 0o600); err != nil {
		t.Fatal(err)
	}
	app, err := New(context.Background(), cfgPath)
	if err != nil {
		up.Close()
		t.Fatalf("server.New: %v", err)
	}
	gw := httptest.NewServer(app.Handler())
	h := &harness{t: t, app: app, gw: gw, mock: mock, up: up}
	t.Cleanup(func() {
		gw.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = app.Shutdown(ctx)
		up.Close()
	})
	return h
}

func (h *harness) logsBy(query string) []map[string]any {
	h.t.Helper()
	r := h.do("GET", "/spend/logs?limit=100&"+query, masterKey, nil)
	if r.Status != 200 {
		h.t.Fatalf("/spend/logs?%s: %d %s", query, r.Status, r.Body)
	}
	data, _ := r.JSON(h.t)["data"].([]any)
	out := make([]map[string]any, 0, len(data))
	for _, d := range data {
		out = append(out, d.(map[string]any))
	}
	return out
}

func num(v any) float64 {
	f, _ := v.(float64)
	return f
}

// The request log is searchable by the id the client saw in the response body; a cache hit is logged under
// its own id, so a lookup by the original id finds exactly the paid row.
func TestSpendLogLookupByResponseID(t *testing.T) {
	h := newHarness(t, "cache:\n  enabled: true\n")
	key, hash := h.genKey(nil)

	// non-stream chat
	r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "响应编号", "cache", map[string]any{"no-cache": true}))
	if r.Status != 200 {
		t.Fatalf("chat: %d %s", r.Status, r.Body)
	}
	respID, _ := r.JSON(t)["id"].(string)
	gwID := r.Header.Get("X-Request-Id")
	if respID == "" || gwID == "" || respID == gwID {
		t.Fatalf("ids: response %q gateway %q", respID, gwID)
	}
	var rows []map[string]any
	eventually(t, "row by response id", func() bool {
		rows = h.logsBy("request_id=" + url.QueryEscape(respID))
		return len(rows) == 1
	})
	row := rows[0]
	if row["request_id"] != respID || row["gateway_request_id"] != gwID || row["litellm_call_id"] != gwID || row["response_id"] != respID {
		t.Fatalf("row ids: %v / %v / %v / %v", row["request_id"], row["gateway_request_id"], row["litellm_call_id"], row["response_id"])
	}
	if byGW := h.logsBy("request_id=" + gwID); len(byGW) != 1 || byGW[0]["request_id"] != respID {
		t.Fatalf("lookup by the gateway request id: %v", byGW)
	}
	if other := h.logsBy("request_id=" + url.QueryEscape(respID) + "&api_key=" + strings.Repeat("0", 64)); len(other) != 0 {
		t.Fatal("response id lookup ignored the key filter")
	}
	// LiteLLM's bare-array form
	bare := h.jsonAny(h.do("GET", "/spend/logs?request_id="+url.QueryEscape(respID), masterKey, nil)).([]any)
	if len(bare) != 1 || bare[0].(map[string]any)["request_id"] != respID {
		t.Fatalf("bare /spend/logs: %v", bare)
	}

	// streaming chat: the id of the chunks
	sr := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "流式编号", "stream", true, "cache", map[string]any{"no-cache": true}))
	var streamID string
	for _, line := range strings.Split(string(sr.Body), "\n") {
		if data, ok := strings.CutPrefix(line, "data: "); ok && strings.HasPrefix(data, "{") {
			var chunk map[string]any
			if json.Unmarshal([]byte(data), &chunk) == nil {
				streamID, _ = chunk["id"].(string)
				break
			}
		}
	}
	if streamID == "" {
		t.Fatalf("no chunk id in stream: %s", sr.Body)
	}
	eventually(t, "stream row by response id", func() bool { return len(h.logsBy("request_id="+url.QueryEscape(streamID))) == 1 })

	// Anthropic Messages: msg_…
	mr := h.do("POST", "/v1/messages", key, map[string]any{"model": "claude", "max_tokens": 16,
		"messages": []any{map[string]any{"role": "user", "content": "你好"}}})
	if mr.Status != 200 {
		t.Fatalf("messages: %d %s", mr.Status, mr.Body)
	}
	msgID, _ := mr.JSON(t)["id"].(string)
	if msgID == "" {
		t.Fatalf("no message id: %s", mr.Body)
	}
	eventually(t, "messages row by response id", func() bool {
		got := h.logsBy("request_id=" + url.QueryEscape(msgID))
		return len(got) == 1 && got[0]["call_type"] == "anthropic_messages"
	})

	// cache: the hit carries the cached body (same id) but is logged under a distinct id, at zero cost
	body := chatBody("chat-ok", "缓存命中的编号")
	first := h.do("POST", "/v1/chat/completions", key, body)
	second := h.do("POST", "/v1/chat/completions", key, body)
	if first.Status != 200 || second.Status != 200 || second.Header.Get("X-Stllm-Cache") != "HIT" {
		t.Fatalf("cache pair: %d %d %q", first.Status, second.Status, second.Header.Get("X-Stllm-Cache"))
	}
	paidID, _ := first.JSON(t)["id"].(string)
	if id2, _ := second.JSON(t)["id"].(string); id2 != paidID {
		t.Fatalf("the cached body must be returned unchanged: %q vs %q", id2, paidID)
	}
	eventually(t, "cache rows", func() bool {
		hit := 0
		for _, row := range h.spendRows(hash) {
			if row["cache_hit"] == "True" {
				hit++
				if id, _ := row["request_id"].(string); !strings.HasPrefix(id, paidID+"_cache_hit") || num(row["spend"]) != 0 {
					t.Fatalf("cache-hit row: id %v spend %v", row["request_id"], row["spend"])
				}
			}
		}
		return hit == 1
	})
	if paid := h.logsBy("request_id=" + url.QueryEscape(paidID)); len(paid) != 1 || paid[0]["cache_hit"] != "False" || num(paid[0]["spend"]) <= 0 {
		t.Fatalf("lookup by the original id must find exactly the paid row: %v", paid)
	}
}

// A request rejected before routing still names provider and deployment when the model group leaves no doubt,
// and the 429 says which limit was hit in the terms LiteLLM clients match on — without the key hash.
func TestRateLimitErrorAndUnroutedAttribution(t *testing.T) {
	h := newHarness(t, "")
	key, hash := h.genKey(map[string]any{"rpm_limit": 1, "models": []string{"chat-ok", "lb"}})
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "一")); r.Status != 200 {
		t.Fatalf("first: %d %s", r.Status, r.Body)
	}
	r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "二"))
	body := string(r.Body)
	if r.Status != 429 || r.Header.Get("Retry-After") == "" {
		t.Fatalf("second: %d %s", r.Status, body)
	}
	for _, want := range []string{"Rate limit exceeded for api_key", "Limit type: requests", "Current limit: 1", "Remaining: 0", "RPM 1"} {
		if !strings.Contains(body, want) {
			t.Fatalf("429 body lacks %q: %s", want, body)
		}
	}
	if strings.Contains(body, hash) || strings.Contains(body, key) {
		t.Fatalf("429 body leaks the key: %s", body)
	}
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("lb", "三")); r.Status != 429 {
		t.Fatalf("third: %d", r.Status)
	}
	var okRow, failRow, lbRow map[string]any
	eventually(t, "rows", func() bool {
		okRow, failRow, lbRow = nil, nil, nil
		for _, row := range h.spendRows(hash) {
			switch {
			case row["status"] == "success":
				okRow = row
			case row["model_group"] == "lb":
				lbRow = row
			default:
				failRow = row
			}
		}
		return okRow != nil && failRow != nil && lbRow != nil
	})
	if failRow["custom_llm_provider"] != okRow["custom_llm_provider"] || failRow["custom_llm_provider"] == "" ||
		failRow["model_id"] != okRow["model_id"] || failRow["model_id"] == "" {
		t.Fatalf("rejected row lost its attribution: provider %v/%v deployment %v/%v",
			failRow["custom_llm_provider"], okRow["custom_llm_provider"], failRow["model_id"], okRow["model_id"])
	}
	// "lb" has two deployments of one provider: the provider is certain, the deployment is not.
	if lbRow["custom_llm_provider"] != "custom" || lbRow["model_id"] != "" {
		t.Fatalf("two-deployment group: provider %v deployment %v", lbRow["custom_llm_provider"], lbRow["model_id"])
	}

	tkey, _ := h.genKey(map[string]any{"tpm_limit": 5})
	if r := h.do("POST", "/v1/chat/completions", tkey, chatBody("chat-ok", strings.Repeat("很长的输入 ", 40))); r.Status != 200 {
		t.Fatalf("tpm first: %d %s", r.Status, r.Body)
	}
	tr := h.do("POST", "/v1/chat/completions", tkey, chatBody("chat-ok", "再来"))
	if tr.Status != 429 || !strings.Contains(string(tr.Body), "Limit type: tokens") || !strings.Contains(string(tr.Body), "Remaining: 0") {
		t.Fatalf("tpm second: %d %s", tr.Status, tr.Body)
	}
}

func TestTimeoutStatusIsConfigurable(t *testing.T) {
	for want, routerLine := range map[int]string{504: "", 408: "  timeout_status: 408\n"} {
		h := newTunedHarness(t, "", routerLine, "")
		key, hash := h.genKey(nil)
		r := h.do("POST", "/v1/chat/completions", key, chatBody("slow", "x"))
		if r.Status != want || !strings.Contains(strings.ToLower(string(r.Body)), "timeout") {
			t.Fatalf("timeout_status %d: got %d %s", want, r.Status, r.Body)
		}
		eventually(t, "timeout row", func() bool {
			rows := h.spendRows(hash)
			return len(rows) == 1 && int(num(rows[0]["http_status"])) == want
		})
	}
	if _, err := os.Stat("/nonexistent"); err == nil {
		t.Skip()
	}
}

func customerSpend(h *harness, id string) (float64, bool) {
	r := h.do("GET", "/customer/info?end_user_id="+url.QueryEscape(id), masterKey, nil)
	if r.Status != 200 {
		return 0, false
	}
	return num(r.JSON(h.t)["spend"]), true
}

// A paid request naming an undeclared customer creates the customer record, within the configured caps.
func TestAutoCreatedCustomers(t *testing.T) {
	chat := func(h *harness, key, model, user string) resp {
		return h.do("POST", "/v1/chat/completions", key, chatBody(model, "你好", "user", user))
	}
	t.Run("default", func(t *testing.T) {
		h := newTunedHarness(t, "", "", "")
		key, hash := h.genKey(nil)
		for i := 0; i < 2; i++ {
			if r := chat(h, key, "chat-ok", "walk-in"); r.Status != 200 {
				t.Fatalf("chat: %d %s", r.Status, r.Body)
			}
		}
		if r := chat(h, key, "lb", "free-rider"); r.Status != 200 { // "lb" has no price: nothing was spent
			t.Fatalf("free chat: %d %s", r.Status, r.Body)
		}
		var total float64
		eventually(t, "rows", func() bool {
			total = 0
			rows := h.spendRows(hash)
			for _, row := range rows {
				total += num(row["spend"])
			}
			return len(rows) == 3
		})
		eventually(t, "customer spend", func() bool {
			s, ok := customerSpend(h, "walk-in")
			return ok && math.Abs(s-total) < 1e-9 && total > 0
		})
		if _, ok := customerSpend(h, "free-rider"); ok {
			t.Fatal("a request that cost nothing must not create a customer")
		}
		// Once it exists it is an ordinary customer: it can be given a budget and blocked.
		if r := h.do("POST", "/customer/block", masterKey, map[string]any{"user_ids": []string{"walk-in"}}); r.Status != 200 {
			t.Fatalf("block: %d %s", r.Status, r.Body)
		}
		eventually(t, "blocked", func() bool { return chat(h, key, "chat-ok", "walk-in").Status == 403 })
	})
	t.Run("per-key cap", func(t *testing.T) {
		h := newTunedHarness(t, "  auto_create_customers_per_key_hourly: 2\n", "", "")
		key, _ := h.genKey(nil)
		other, _ := h.genKey(nil)
		for _, u := range []string{"c1", "c2", "c3", "c4", "c1"} {
			if r := chat(h, key, "chat-ok", u); r.Status != 200 {
				t.Fatalf("a request beyond the cap must still be served: %d %s", r.Status, r.Body)
			}
		}
		if r := chat(h, other, "chat-ok", "o1"); r.Status != 200 {
			t.Fatal(r.Status)
		}
		eventually(t, "created within the cap", func() bool {
			_, a := customerSpend(h, "c1")
			_, b := customerSpend(h, "c2")
			_, o := customerSpend(h, "o1")
			return a && b && o
		})
		time.Sleep(300 * time.Millisecond) // let any (wrong) later write land
		for _, u := range []string{"c3", "c4"} {
			if _, ok := customerSpend(h, u); ok {
				t.Fatalf("customer %s created beyond the per-key cap", u)
			}
		}
		if n := len(h.logsBy("end_user=c3")); n != 1 {
			t.Fatalf("the request beyond the cap must still be logged with its end user: %d rows", n)
		}
	})
	t.Run("total cap", func(t *testing.T) {
		h := newTunedHarness(t, "  auto_create_customers_max: 2\n", "", "")
		h.ok("POST", "/customer/new", masterKey, map[string]any{"user_id": "declared"})
		key, _ := h.genKey(nil)
		for _, u := range []string{"t1", "t2", "t3", "declared"} {
			if r := chat(h, key, "chat-ok", u); r.Status != 200 {
				t.Fatal(r.Status)
			}
		}
		eventually(t, "first auto-created", func() bool { _, ok := customerSpend(h, "t1"); return ok })
		eventually(t, "declared customer is charged", func() bool { s, ok := customerSpend(h, "declared"); return ok && s > 0 })
		time.Sleep(300 * time.Millisecond)
		for _, u := range []string{"t2", "t3"} { // one declared + one auto-created already reach the ceiling of 2
			if _, ok := customerSpend(h, u); ok {
				t.Fatalf("customer %s created beyond the total cap", u)
			}
		}
	})
	t.Run("off", func(t *testing.T) {
		h := newTunedHarness(t, "  auto_create_customers: false\n", "", "")
		key, hash := h.genKey(nil)
		if r := chat(h, key, "chat-ok", "nobody"); r.Status != 200 {
			t.Fatal(r.Status)
		}
		eventually(t, "row", func() bool { return len(h.spendRows(hash)) == 1 })
		time.Sleep(200 * time.Millisecond)
		if _, ok := customerSpend(h, "nobody"); ok {
			t.Fatal("auto-creation is switched off")
		}
	})
}

// A user's personal budget covers the user's personal keys. By default a team key answers to the team and
// the membership only; with user_budget_applies_to_team_keys it answers to the personal budget as well.
func TestUserBudgetAndTeamKeys(t *testing.T) {
	setup := func(h *harness) (p1, p2, team string) {
		h.ok("POST", "/user/new", masterKey, map[string]any{"user_id": "u-b", "max_budget": 0.0001})
		h.ok("POST", "/team/new", masterKey, map[string]any{"team_id": "t-b"})
		h.ok("POST", "/team/member_add", masterKey, map[string]any{"team_id": "t-b", "member": map[string]any{"user_id": "u-b", "role": "user"}})
		p1, _ = h.genKey(map[string]any{"user_id": "u-b"})
		p2, _ = h.genKey(map[string]any{"user_id": "u-b"})
		team, _ = h.genKey(map[string]any{"user_id": "u-b", "team_id": "t-b"})
		return
	}
	chat := func(h *harness, key string) int {
		return h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "预算")).Status
	}
	userSpend := func(h *harness) float64 {
		info, _ := h.do("GET", "/user/info?user_id=u-b", masterKey, nil).JSON(h.t)["user_info"].(map[string]any)
		return num(info["spend"])
	}
	teamSpend := func(h *harness) float64 {
		info, _ := h.do("GET", "/team/info?team_id=t-b", masterKey, nil).JSON(h.t)["team_info"].(map[string]any)
		return num(info["spend"])
	}

	t.Run("default: team keys are exempt", func(t *testing.T) {
		h := newTunedHarness(t, "", "", "")
		p1, p2, team := setup(h)
		// Team traffic first: it must neither be limited by nor count against the personal budget.
		for i := 0; i < 3; i++ {
			if s := chat(h, team); s != 200 {
				t.Fatalf("team key call %d: %d", i, s)
			}
		}
		eventually(t, "team spend recorded", func() bool { return teamSpend(h) > 0 })
		if s := userSpend(h); s != 0 {
			t.Fatalf("team-key spend counted against the personal spend: %v", s)
		}
		if chat(h, p1) != 200 || chat(h, p1) != 422 {
			t.Fatal("the personal budget must stop the first personal key")
		}
		if s := chat(h, p2); s != 422 {
			t.Fatalf("the second personal key shares the personal budget: %d", s)
		}
		if s := chat(h, team); s != 200 {
			t.Fatalf("the team key must keep serving: %d", s)
		}
		eventually(t, "personal spend recorded", func() bool { return userSpend(h) > 0 })
		// The team-key rows are still attributed to the user in the log.
		if rows := h.logsBy("user_id=u-b&team_id=t-b"); len(rows) != 4 {
			t.Fatalf("team-key rows attributed to the user: %d", len(rows))
		}
	})
	t.Run("opt-in: the personal budget covers team keys", func(t *testing.T) {
		h := newTunedHarness(t, "  user_budget_applies_to_team_keys: true\n", "", "")
		p1, _, team := setup(h)
		if chat(h, team) != 200 {
			t.Fatal("first team call")
		}
		if s := chat(h, team); s != 422 {
			t.Fatalf("the personal budget must stop the team key too: %d", s)
		}
		if s := chat(h, p1); s != 422 {
			t.Fatalf("and the personal key: %d", s)
		}
		eventually(t, "team-key spend counted for the user", func() bool { return userSpend(h) > 0 })
	})
}

// Tag spend, daily activity, the spend report and /spend/calculate, all served from the daily rollup.
func TestUsageReports(t *testing.T) {
	h := newTunedHarness(t, "", "", "")
	h.ok("POST", "/team/new", masterKey, map[string]any{"team_id": "t-rep"})
	h.ok("POST", "/user/new", masterKey, map[string]any{"user_id": "u-rep", "user_email": "rep@example.com"})
	key, hash := h.genKey(map[string]any{"team_id": "t-rep", "user_id": "u-rep", "key_alias": "report-key"})
	otherKey, otherHash := h.genKey(map[string]any{"key_alias": "other-key"})
	for i := 0; i < 3; i++ {
		r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", fmt.Sprintf("报表 %d", i), "user", "cust-r",
			"metadata", map[string]any{"tags": []string{"proj-a", "nightly"}}))
		if r.Status != 200 {
			t.Fatalf("chat %d: %d %s", i, r.Status, r.Body)
		}
	}
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("bad-request", "失败的一次", "tags", []string{"proj-a"})); r.Status < 400 {
		t.Fatalf("failing call: %d", r.Status)
	}
	if r := h.do("POST", "/v1/chat/completions", otherKey, chatBody("chat-ok", "别人的", "tags", []string{"proj-b"})); r.Status != 200 {
		t.Fatal(r.Status)
	}
	var paid float64
	eventually(t, "rows", func() bool {
		paid = 0
		rows := h.spendRows(hash)
		for _, row := range rows {
			paid += num(row["spend"])
		}
		return len(rows) == 4 && len(h.spendRows(otherHash)) == 1
	})
	today := time.Now().In(h.app.loc).Format("2006-01-02")
	rng := "start_date=" + today + "&end_date=" + today
	get := func(path string) resp { return h.do("GET", path, masterKey, nil) }
	approx := func(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

	// ---- tags
	var tagA map[string]any
	for _, path := range []string{"/spend/tags", "/global/spend/tags?" + rng} {
		tags := h.jsonAny(get(path)).([]any)
		tagA = nil
		for _, e := range tags {
			if m := e.(map[string]any); m["individual_request_tag"] == "proj-a" {
				tagA = m
			}
		}
		if tagA == nil || num(tagA["log_count"]) != 4 || !approx(num(tagA["total_spend"]), paid) {
			t.Fatalf("%s: proj-a = %v (paid %v) in %v", path, tagA, paid, tags)
		}
	}
	if only := h.jsonAny(get("/spend/tags?tags=nightly")).([]any); len(only) != 1 || num(only[0].(map[string]any)["log_count"]) != 3 {
		t.Fatalf("tags filter: %v", only)
	}
	names, _ := get("/global/spend/all_tag_names").JSON(t)["tag_names"].([]any)
	if fmt.Sprint(names) != "[nightly proj-a proj-b]" {
		t.Fatalf("tag names: %v", names)
	}
	if rows := h.logsBy("tag=proj-a"); len(rows) != 4 {
		t.Fatalf("logs by tag: %d", len(rows))
	}
	if rows := h.logsBy("tag=nightly&status=success"); len(rows) != 3 {
		t.Fatalf("logs by tag and status: %d", len(rows))
	}
	sum := get("/spend/summary?tag=proj-b").JSON(t)["data"].([]any)
	if len(sum) != 1 || num(sum[0].(map[string]any)["requests"]) != 1 {
		t.Fatalf("summary by tag: %v", sum)
	}
	if eu, _ := get("/global/all_end_users").JSON(t)["end_users"].([]any); fmt.Sprint(eu) != "[cust-r]" {
		t.Fatalf("end users: %v", eu)
	}

	// ---- daily activity
	type page struct {
		Results []struct {
			Date      string
			Metrics   map[string]float64
			Breakdown struct {
				Models    map[string]struct{ Metrics map[string]float64 }
				Providers map[string]struct{ Metrics map[string]float64 }
				APIKeys   map[string]struct {
					Metrics  map[string]float64
					Metadata map[string]any
				} `json:"api_keys"`
				Entities map[string]struct {
					Metrics         map[string]float64
					APIKeyBreakdown map[string]struct{ Metrics map[string]float64 } `json:"api_key_breakdown"`
				}
			}
		}
		Metadata map[string]any
	}
	fetch := func(path string) page {
		t.Helper()
		r := get(path)
		if r.Status != 200 {
			t.Fatalf("%s: %d %s", path, r.Status, r.Body)
		}
		var p page
		if err := json.Unmarshal(r.Body, &p); err != nil {
			t.Fatalf("%s: %v in %s", path, err, r.Body)
		}
		return p
	}
	team := fetch("/team/daily/activity?" + rng + "&team_ids=t-rep")
	if len(team.Results) != 1 || team.Results[0].Date != today {
		t.Fatalf("team activity: %+v", team)
	}
	m := team.Results[0].Metrics
	if m["api_requests"] != 4 || m["successful_requests"] != 3 || m["failed_requests"] != 1 || !approx(m["spend"], paid) ||
		m["total_tokens"] != m["prompt_tokens"]+m["completion_tokens"] || m["total_tokens"] <= 0 {
		t.Fatalf("team metrics: %v (paid %v)", m, paid)
	}
	b := team.Results[0].Breakdown
	if ent, ok := b.Entities["t-rep"]; !ok || ent.Metrics["api_requests"] != 4 || ent.APIKeyBreakdown[hash].Metrics["api_requests"] != 4 {
		t.Fatalf("entities: %+v", b.Entities)
	}
	if k := b.APIKeys[hash]; k.Metrics["api_requests"] != 4 || k.Metadata["key_alias"] != "report-key" || k.Metadata["team_id"] != "t-rep" ||
		k.Metadata["user_email"] != "rep@example.com" || k.Metadata["key_exists"] != true {
		t.Fatalf("api_keys: %+v", b.APIKeys)
	}
	if b.Models["chat-ok"].Metrics["api_requests"] != 3 || b.Models["bad-request"].Metrics["failed_requests"] != 1 || b.Providers["custom"].Metrics["api_requests"] != 4 {
		t.Fatalf("models %+v providers %+v", b.Models, b.Providers)
	}
	md := team.Metadata
	if num(md["total_api_requests"]) != 4 || num(md["total_failed_requests"]) != 1 || !approx(num(md["total_spend"]), paid) ||
		num(md["page"]) != 1 || num(md["total_pages"]) != 1 || md["has_more"] != false {
		t.Fatalf("metadata: %v", md)
	}
	// the whole gateway, one (day, team) group per page
	all1 := fetch("/team/daily/activity?" + rng + "&page_size=1")
	all2 := fetch("/team/daily/activity?" + rng + "&page_size=1&page=2")
	if num(all1.Metadata["total_pages"]) != 2 || all1.Metadata["has_more"] != true || all2.Metadata["has_more"] != false ||
		len(all1.Results) != 1 || len(all2.Results) != 1 || len(all1.Results[0].Breakdown.Entities) != 1 ||
		num(all1.Metadata["total_api_requests"])+num(all2.Metadata["total_api_requests"]) != 5 {
		t.Fatalf("paging: %v / %v", all1.Metadata, all2.Metadata)
	}
	yesterday := time.Now().In(h.app.loc).AddDate(0, 0, -1).Format("2006-01-02")
	empty := fetch("/team/daily/activity?start_date=" + yesterday + "&end_date=" + yesterday)
	if len(empty.Results) != 0 || num(empty.Metadata["total_pages"]) != 0 || num(empty.Metadata["page"]) != 1 || empty.Metadata["has_more"] != false {
		t.Fatalf("empty range: %+v", empty)
	}
	for _, q := range []string{"end_date=" + today, "start_date=" + today, "start_date=yesterday&end_date=" + today, "start_date=" + today + "&end_date=" + yesterday} {
		if r := get("/team/daily/activity?" + q); r.Status != 400 {
			t.Fatalf("daily activity with %q: %d", q, r.Status)
		}
	}
	user := fetch("/user/daily/activity?" + rng + "&api_key=" + hash)
	if len(user.Results) != 1 || user.Results[0].Metrics["api_requests"] != 4 || user.Results[0].Breakdown.APIKeys[hash].Metrics["successful_requests"] != 3 {
		t.Fatalf("user activity: %+v", user)
	}
	if byUser := fetch("/user/daily/activity?" + rng + "&user_id=u-rep"); byUser.Results[0].Metrics["api_requests"] != 4 {
		t.Fatalf("user filter: %+v", byUser)
	}
	if agg := fetch("/user/daily/activity/aggregated?" + rng); agg.Results[0].Metrics["api_requests"] != 5 {
		t.Fatalf("aggregated: %+v", agg)
	}
	tag := fetch("/tag/daily/activity?" + rng + "&tags=proj-a,nightly")
	if len(tag.Results) != 1 || tag.Results[0].Breakdown.Entities["proj-a"].Metrics["api_requests"] != 4 || tag.Results[0].Breakdown.Entities["nightly"].Metrics["api_requests"] != 3 {
		t.Fatalf("tag activity: %+v", tag)
	}
	for _, prefix := range []string{"/customer", "/end_user"} {
		cust := fetch(prefix + "/daily/activity?" + rng)
		if len(cust.Results) != 1 || cust.Results[0].Breakdown.Entities["cust-r"].Metrics["api_requests"] != 3 || !approx(cust.Results[0].Metrics["spend"], paid) {
			t.Fatalf("%s activity: %+v", prefix, cust)
		}
	}
	export := h.jsonAny(get("/user/daily/activity/export?" + rng + "&api_key=" + hash)).([]any)
	if len(export) != 1 || export[0].(map[string]any)["user_id"] != "u-rep" || num(export[0].(map[string]any)["api_requests"]) != 4 {
		t.Fatalf("export: %v", export)
	}

	// ---- report
	rep := h.jsonAny(get("/global/spend/report?" + rng + "&group_by=team")).([]any)
	found := false
	for _, e := range rep[0].(map[string]any)["teams"].([]any) {
		if tm := e.(map[string]any); tm["team_id"] == "t-rep" {
			found = approx(num(tm["total_spend"]), paid) && num(tm["api_requests"]) == 4
		}
	}
	if len(rep) != 1 || rep[0].(map[string]any)["group_by_day"] != today || !found {
		t.Fatalf("report by team: %v", rep)
	}
	byCust := h.jsonAny(get("/global/spend/report?" + rng + "&group_by=customer")).([]any)
	if c := byCust[0].(map[string]any)["customers"].([]any)[0].(map[string]any); c["customer"] != "cust-r" || !approx(num(c["total_spend"]), paid) {
		t.Fatalf("report by customer: %v", byCust)
	}
	byKey := h.jsonAny(get("/global/spend/report?" + rng + "&group_by=api_key&api_key=" + hash)).([]any)
	if len(byKey) != 1 || byKey[0].(map[string]any)["api_key"] != hash || !approx(num(byKey[0].(map[string]any)["total_cost"]), paid) {
		t.Fatalf("report by key: %v", byKey)
	}
	if r := get("/global/spend/report?group_by=team"); r.Status != 400 {
		t.Fatalf("report without dates: %d", r.Status)
	}
	if r := get("/global/spend/report?" + rng + "&group_by=planet"); r.Status != 400 {
		t.Fatalf("report with a bad group_by: %d", r.Status)
	}
	act := h.jsonAny(get("/global/activity/model?" + rng)).([]any)
	if len(act) != 2 || act[0].(map[string]any)["model"] != "chat-ok" || num(act[0].(map[string]any)["sum_api_requests"]) != 4 {
		t.Fatalf("activity by model: %v", act)
	}
	if exc := get("/global/activity/exceptions?" + rng).JSON(t); num(exc["sum_api_exceptions"]) != 1 {
		t.Fatalf("exceptions: %v", exc)
	}

	// ---- authorization: reports are for global viewers; the team report also for that team's administrator
	for _, path := range []string{"/spend/tags", "/team/daily/activity?" + rng, "/global/spend/report?" + rng, "/tag/daily/activity?" + rng, "/customer/daily/activity?" + rng} {
		if r := h.do("GET", path, key, nil); r.Status != 403 {
			t.Fatalf("ordinary key on %s: %d", path, r.Status)
		}
	}
	// A user's key may read that user's own activity — whatever user_id it asks for — without joined metadata;
	// a key that belongs to no user may not.
	own := h.do("GET", "/user/daily/activity?"+rng+"&user_id=someone-else", key, nil)
	var ownPage page
	if own.Status != 200 || json.Unmarshal(own.Body, &ownPage) != nil || len(ownPage.Results) != 1 || ownPage.Results[0].Metrics["api_requests"] != 4 {
		t.Fatalf("own activity: %d %s", own.Status, own.Body)
	}
	ownExp := h.jsonAny(h.do("GET", "/user/daily/activity/export?"+rng+"&include_metadata=true&own_view=false", key, nil)).([]any)
	if len(ownExp) != 1 || ownExp[0].(map[string]any)["api_key"] != hash {
		t.Fatalf("own export: %v", ownExp)
	}
	if _, has := ownExp[0].(map[string]any)["key_metadata"]; has {
		t.Fatalf("own export must not carry metadata: %v", ownExp)
	}
	if adminExp := h.jsonAny(get("/user/daily/activity/export?" + rng + "&api_key=" + hash)).([]any); adminExp[0].(map[string]any)["key_metadata"] == nil {
		t.Fatalf("administrator export carries metadata: %v", adminExp)
	}
	for _, path := range []string{"/user/daily/activity?" + rng, "/user/daily/activity/export?" + rng} {
		if r := h.do("GET", path, otherKey, nil); r.Status != 403 {
			t.Fatalf("a key without a user on %s: %d", path, r.Status)
		}
	}
	h.ok("POST", "/team/member_add", masterKey, map[string]any{"team_id": "t-rep", "member": map[string]any{"user_id": "u-rep", "role": "admin"}})
	if r := h.do("GET", "/team/daily/activity?"+rng+"&team_id=t-rep", key, nil); r.Status != 200 {
		t.Fatalf("team administrator reading its team: %d %s", r.Status, r.Body)
	} else {
		var p page
		_ = json.Unmarshal(r.Body, &p)
		if len(p.Results) != 1 || len(p.Results[0].Breakdown.Entities) != 1 || p.Results[0].Metrics["api_requests"] != 4 {
			t.Fatalf("team administrator must see exactly its team: %s", r.Body)
		}
	}
	if r := h.do("GET", "/team/daily/activity?"+rng+"&team_id=other-team", key, nil); r.Status != 403 {
		t.Fatalf("team administrator reading another team: %d", r.Status)
	}

	// ---- /spend/calculate
	calc := h.do("POST", "/spend/calculate", key, map[string]any{"model": "chat-ok", "messages": []any{map[string]any{"role": "user", "content": "估算这次请求的费用"}}})
	if calc.Status != 200 || num(calc.JSON(t)["cost"]) <= 0 || calc.JSON(t)["model_group"] != "chat-ok" {
		t.Fatalf("calculate: %d %s", calc.Status, calc.Body)
	}
	exact := h.do("POST", "/spend/calculate", masterKey, map[string]any{"model": "chat-ok",
		"completion_response": map[string]any{"usage": map[string]any{"prompt_tokens": 1000, "completion_tokens": 500, "total_tokens": 1500}}})
	if exact.Status != 200 || !approx(num(exact.JSON(t)["cost"]), 1000*1000/1e6+500*2000/1e6) {
		t.Fatalf("calculate from a response: %d %s", exact.Status, exact.Body)
	}
	restricted, _ := h.genKey(map[string]any{"models": []string{"lb"}})
	for want, body := range map[int]map[string]any{
		403: {"model": "chat-ok", "messages": []any{}},
		400: {"model": "no-such-model", "messages": []any{}},
	} {
		k := restricted
		if want == 400 {
			k = masterKey
		}
		if r := h.do("POST", "/spend/calculate", k, body); r.Status != want {
			t.Fatalf("calculate %v: %d %s", body["model"], r.Status, r.Body)
		}
	}
	if r := h.do("POST", "/spend/calculate", "sk-not-a-key", map[string]any{"model": "chat-ok"}); r.Status != 401 {
		t.Fatalf("calculate without a valid key: %d", r.Status)
	}
	if r := h.do("POST", "/spend/calculate", masterKey, map[string]any{"model": "chat-ok"}); r.Status != 400 {
		t.Fatalf("calculate without messages: %d", r.Status)
	}
}

func modelNew(h *harness, name, apiKey string, params, info map[string]any) string {
	h.t.Helper()
	p := map[string]any{"model": "custom/mock-chat", "api_base": h.up.URL + "/v1", "api_key": apiKey}
	for k, v := range params {
		p[k] = v
	}
	body := map[string]any{"model_name": name, "litellm_params": p}
	if info != nil {
		body["model_info"] = info
	}
	r := h.do("POST", "/model/new", masterKey, body)
	if r.Status != 200 {
		h.t.Fatalf("model/new %s: %d %s", name, r.Status, r.Body)
	}
	mi, _ := r.JSON(h.t)["model_info"].(map[string]any)
	id, _ := mi["id"].(string)
	if id == "" {
		id, _ = r.JSON(h.t)["id"].(string)
	}
	if id == "" {
		h.t.Fatalf("model/new %s returned no id: %s", name, r.Body)
	}
	return id
}

// Zero-weight backups, per-deployment cooldown settings and per-request retries, as LiteLLM clients configure them.
func TestRouterKnobs(t *testing.T) {
	h := newTunedHarness(t, "", "", "")
	primary := modelNew(h, "pair", "fail-500", map[string]any{"weight": 1, "cooldown_time": 1},
		map[string]any{"allowed_fails_policy": map[string]any{"InternalServerErrorAllowedFails": 0}})
	backup := modelNew(h, "pair", "pair-backup", map[string]any{"weight": 0}, nil)
	key, _ := h.genKey(nil)
	noRetry := func() resp {
		return h.do("POST", "/v1/chat/completions", key, chatBody("pair", "x", "router_settings_override", map[string]any{"num_retries": 0}))
	}
	// Retries off: the weighted deployment is always the pick, its failure reaches the client and benches it.
	if r := noRetry(); r.Status != 500 || r.Header.Get("X-Litellm-Model-Id") != "" {
		t.Fatalf("first call must surface the primary's failure: %d %s", r.Status, r.Body)
	}
	if h.mock.Hits("pair-backup") != 0 {
		t.Fatal("the zero-weight backup was picked while the weighted deployment was available")
	}
	// While the primary is benched every call lands on the backup.
	for i := 0; i < 5; i++ {
		if r := noRetry(); r.Status != 200 || r.Header.Get("X-Litellm-Model-Id") != backup {
			t.Fatalf("call %d during the cooldown: %d served by %q, want backup %q", i, r.Status, r.Header.Get("X-Litellm-Model-Id"), backup)
		}
	}
	// The per-deployment cooldown (1s, not the router's 200ms... nor longer) lapses and the primary is tried again.
	time.Sleep(400 * time.Millisecond)
	if r := noRetry(); r.Status != 200 {
		t.Fatalf("the deployment's own cooldown_time (1s) must outlast the router default (200ms): %d", r.Status)
	}
	eventually(t, "primary back in rotation", func() bool { return noRetry().Status == 500 })
	_ = primary

	// With retries the failure of the weighted deployment is absorbed by the backup inside one request.
	modelNew(h, "pair2", "fail-503", map[string]any{"weight": 5, "cooldown_time": 0}, nil) // cooldown_time 0: never benched
	b2 := modelNew(h, "pair2", "pair2-backup", map[string]any{"weight": 0}, nil)
	for i := 0; i < 6; i++ {
		r := h.do("POST", "/v1/chat/completions", key, chatBody("pair2", "x"))
		if r.Status != 200 || r.Header.Get("X-Litellm-Model-Id") != b2 || r.Header.Get("X-Stllm-Attempts") != "2" {
			t.Fatalf("retry onto the backup, call %d: %d by %q after %s attempts", i, r.Status, r.Header.Get("X-Litellm-Model-Id"), r.Header.Get("X-Stllm-Attempts"))
		}
	}
	if h.mock.Hits("fail-503") < 6 {
		t.Fatalf("a deployment with cooldown_time 0 must never be benched: tried %d times", h.mock.Hits("fail-503"))
	}
	// num_retries can also be raised per request (top-level form), up to the router's ceiling.
	modelNew(h, "solo-fail", "fail-500", nil, nil)
	for retries, attempts := range map[int]int{0: 1, 4: 5, 1000: 11} { // 1000 is capped at the router's ceiling of 10
		before := h.mock.Hits("fail-500")
		if r := h.do("POST", "/v1/chat/completions", key, chatBody("solo-fail", "x", "num_retries", retries)); r.Status != 500 {
			t.Fatalf("solo-fail: %d", r.Status)
		}
		if got := h.mock.Hits("fail-500") - before; got != attempts {
			t.Fatalf("num_retries %d: %d upstream attempts, want %d", retries, got, attempts)
		}
	}

	// A caller may not use a per-request fallback to reach a model its key is not allowed to call.
	narrow, _ := h.genKey(map[string]any{"models": []string{"always-fail-x"}})
	modelNew(h, "always-fail-x", "fail-503", nil, nil)
	for _, field := range []string{"fallbacks", "context_window_fallbacks", "content_policy_fallbacks"} {
		hits := h.mock.Hits("good-key")
		r := h.do("POST", "/v1/chat/completions", narrow, chatBody("always-fail-x", "x", field, []string{"chat-ok"}))
		if r.Status == 200 || h.mock.Hits("good-key") != hits {
			t.Fatalf("%s let a restricted key reach chat-ok: %d %s", field, r.Status, r.Body)
		}
	}
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("always-fail-x", "x", "fallbacks", []string{"chat-ok"})); r.Status != 200 ||
		r.Header.Get("X-Stllm-Fallback-From") != "always-fail-x" {
		t.Fatalf("an unrestricted key may name its fallback: %d %s", r.Status, r.Body)
	}
	// per-request context-window fallbacks (LiteLLM's router_settings_override form)
	modelNew(h, "tiny-ctx", "fail-context", nil, nil)
	r := h.do("POST", "/v1/chat/completions", key, chatBody("tiny-ctx", "x", "router_settings_override",
		map[string]any{"context_window_fallbacks": []any{map[string]any{"tiny-ctx": []string{"chat-ok"}}}}))
	if r.Status != 200 || r.Header.Get("X-Stllm-Fallback-From") != "tiny-ctx" {
		t.Fatalf("per-request context window fallback: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("tiny-ctx", "x")); r.Status == 200 {
		t.Fatal("without a fallback the context-window error must reach the client")
	}
	// The override never reaches the upstream.
	if lb := h.mock.LastBody("/chat/completions"); lb["router_settings_override"] != nil || lb["num_retries"] != nil || lb["context_window_fallbacks"] != nil {
		t.Fatalf("gateway routing fields forwarded upstream: %v", lb)
	}
}

// Sub-resource calls on stored responses are rate limited and logged (zero tokens, no cost).
func TestResponsesSubResourcesAreLimitedAndLogged(t *testing.T) {
	h := newExtHarness(t, "", "")
	key, hash := h.genKey(map[string]any{"rpm_limit": 3})
	r := h.do("POST", "/v1/responses", key, respBody("chat-ok", "你好"))
	if r.Status != 200 {
		t.Fatalf("create: %d %s", r.Status, r.Body)
	}
	rid, _ := r.JSON(t)["id"].(string)
	if g := h.do("GET", "/v1/responses/"+rid, key, nil); g.Status != 200 {
		t.Fatalf("get: %d %s", g.Status, g.Body)
	}
	if g := h.do("GET", "/v1/responses/"+rid+"/input_items", key, nil); g.Status != 200 {
		t.Fatalf("input_items: %d %s", g.Status, g.Body)
	}
	// rpm_limit 3 is used up by create + get + input_items
	g := h.do("GET", "/v1/responses/"+rid, key, nil)
	if g.Status != http.StatusTooManyRequests || g.Header.Get("Retry-After") == "" {
		t.Fatalf("4th call in the window: %d %s", g.Status, g.Body)
	}
	if nf := h.do("GET", "/v1/responses/resp_unknown", masterKey, nil); nf.Status != 404 {
		t.Fatalf("unknown response: %d", nf.Status)
	}
	eventually(t, "sub-resource rows", func() bool {
		tags := map[string]int{}
		for _, row := range h.spendRows(hash) {
			if row["call_type"] != "aresponses" {
				return false
			}
			for _, tg := range row["request_tags"].([]any) {
				tags[tg.(string)]++
				if num(row["spend"]) != 0 || num(row["total_tokens"]) != 0 {
					t.Fatalf("sub-resource row must be free: %v", row)
				}
			}
		}
		return tags["responses:get"] == 2 && tags["responses:input_items"] == 1 && len(h.spendRows(hash)) == 4
	})
}

func TestResetSpendLiteLLMShape(t *testing.T) {
	h := newHarness(t, "")
	key, hash := h.genKey(map[string]any{"max_budget": 0.0001})
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "花掉预算")); r.Status != 200 {
		t.Fatal(r.Status)
	}
	var recorded float64
	eventually(t, "spend persisted", func() bool {
		recorded = num(h.do("GET", "/key/info?key="+hash, masterKey, nil).JSON(t)["info"].(map[string]any)["spend"])
		return recorded > 0
	})
	if r := h.do("POST", "/key/"+hash+"/reset_spend", masterKey, map[string]any{"reset_to": recorded * 2}); r.Status != 400 {
		t.Fatalf("reset_to above the current spend: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/key/"+hash+"/reset_spend", masterKey, map[string]any{"reset_to": -1}); r.Status != 400 {
		t.Fatalf("negative reset_to: %d", r.Status)
	}
	if r := h.do("POST", "/key/"+hash+"/reset_spend", key, map[string]any{"reset_to": 0}); r.Status != 403 {
		t.Fatalf("a key resetting itself: %d", r.Status)
	}
	r := h.do("POST", "/key/"+key+"/reset_spend", masterKey, map[string]any{"reset_to": 0.0}) // by plaintext key, like LiteLLM
	if r.Status != 200 || num(r.JSON(t)["previous_spend"]) != recorded || num(r.JSON(t)["spend"]) != 0 {
		t.Fatalf("reset_spend: %d %s (recorded %v)", r.Status, r.Body, recorded)
	}
	if s := num(h.do("GET", "/key/info?key="+hash, masterKey, nil).JSON(t)["info"].(map[string]any)["spend"]); s != 0 {
		t.Fatalf("spend after reset: %v", s)
	}
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "重置后")); r.Status != 200 {
		t.Fatalf("after reset: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/key/"+strings.Repeat("a", 64)+"/reset_spend", masterKey, map[string]any{"reset_to": 0}); r.Status != 404 {
		t.Fatalf("unknown key: %d", r.Status)
	}
}

func TestNonAdminModelNewWording(t *testing.T) {
	h := newHarness(t, "")
	key, _ := h.genKey(nil)
	r := h.do("POST", "/model/new", key, map[string]any{"model_name": "x", "litellm_params": map[string]any{"model": "openai/gpt-x"}})
	if r.Status != 403 || !strings.Contains(string(r.Body), "does not have permission to make this model call") {
		t.Fatalf("non-admin /model/new: %d %s", r.Status, r.Body)
	}
}

var _ = core.RoleUser

// A model group's default per-key limit is one bucket per (key, group): an alias of the group shares it, other
// keys and other groups do not.
func TestModelGroupDefaultKeyLimit(t *testing.T) {
	h := newTunedHarness(t, "", "", "")
	modelNew(h, "capped", "capped-key", map[string]any{"default_api_key_rpm_limit": 2}, nil)
	if r := h.do("POST", "/config/reload", masterKey, nil); r.Status != 200 {
		t.Fatalf("reload: %d %s", r.Status, r.Body)
	}
	a, hashA := h.genKey(nil)
	b, _ := h.genKey(nil)
	call := func(key, model string) resp { return h.do("POST", "/v1/chat/completions", key, chatBody(model, "x")) }
	if call(a, "capped").Status != 200 || call(a, "capped").Status != 200 {
		t.Fatal("the first two calls are within the per-key limit")
	}
	r := call(a, "capped")
	if r.Status != 429 || !strings.Contains(string(r.Body), "Rate limit exceeded for api_key") || strings.Contains(string(r.Body), hashA) {
		t.Fatalf("third call of the same key: %d %s", r.Status, r.Body)
	}
	if s := call(b, "capped").Status; s != 200 {
		t.Fatalf("another key has its own bucket: %d", s)
	}
	if s := call(a, "chat-ok").Status; s != 200 {
		t.Fatalf("another model group is not affected: %d", s)
	}
	if s := call(masterKey, "capped").Status; s != 200 {
		t.Fatalf("the master key is not rate limited: %d", s)
	}
}
