package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"stllm/internal/core"
)

func (h *harness) logsOf(t *testing.T, query string) []map[string]any {
	t.Helper()
	r := h.do("GET", "/spend/logs?limit=100&"+query, masterKey, nil)
	if r.Status != 200 {
		t.Fatalf("spend/logs?%s: %d %s", query, r.Status, r.Body)
	}
	data, _ := r.JSON(t)["data"].([]any)
	out := make([]map[string]any, 0, len(data))
	for _, d := range data {
		out = append(out, d.(map[string]any))
	}
	return out
}

func TestSessionIDExtraction(t *testing.T) {
	mk := func(ua string, hdr ...string) *http.Request {
		r := httptest.NewRequest("POST", "/v1/chat/completions", nil)
		if ua != "" {
			r.Header.Set("User-Agent", ua)
		}
		for i := 0; i+1 < len(hdr); i += 2 {
			r.Header.Set(hdr[i], hdr[i+1])
		}
		return r
	}
	cases := []struct {
		name string
		req  *http.Request
		body map[string]any
		want string
	}{
		{"none", mk(""), map[string]any{}, ""},
		{"stllm header wins", mk("", "X-Stllm-Session-Id", "s1", "X-Litellm-Session-Id", "s2"), map[string]any{"litellm_session_id": "s3"}, "s1"},
		{"litellm header", mk("", "x-litellm-session-id", "sess-42"), nil, "sess-42"},
		{"trace header", mk("", "x-litellm-trace-id", "trace-1"), nil, "trace-1"},
		{"body top level", mk(""), map[string]any{"litellm_session_id": "body-1"}, "body-1"},
		{"metadata", mk(""), map[string]any{"metadata": map[string]any{"session_id": "meta-1"}}, "meta-1"},
		{"litellm_metadata", mk(""), map[string]any{"litellm_metadata": map[string]any{"session_id": "lm-1"}}, "lm-1"},
		{"body beats vendor header", mk("", "X-Claude-Code-Session-Id", "e96634a3-fa28-4083"), map[string]any{"metadata": map[string]any{"session_id": "meta-2"}}, "meta-2"},
		{"vendor header", mk("", "X-Claude-Code-Session-Id", "e96634a3-fa28-4083-b354-55542e2dca01"), nil, "e96634a3-fa28-4083-b354-55542e2dca01"},
		{"vendor header too short", mk("", "X-Acme-Session-Id", "abc"), nil, ""},
		{"bare x-session-id", mk("", "X-Session-Id", "opencode-123456"), nil, "opencode-123456"},
		{"codex only for codex", mk("curl/8", "Session-Id", "0123456789abcdef"), nil, ""},
		{"codex", mk("codex_cli_rs/0.1", "Session-Id", "0123456789abcdef"), nil, "0123456789abcdef"},
		{"claude code user_id", mk(""), map[string]any{"metadata": map[string]any{"user_id": "user_abc_account_x_session_0f0e0d0c-1234"}}, "0f0e0d0c-1234"},
		{"hostile value rejected", mk("", "X-Stllm-Session-Id", "<script>alert(1)</script>"), nil, ""},
		{"too long rejected", mk("", "X-Stllm-Session-Id", strings.Repeat("a", 129)), nil, ""},
		{"wrong type ignored", mk(""), map[string]any{"litellm_session_id": 7, "metadata": map[string]any{"session_id": []any{"x"}}}, ""},
	}
	for _, c := range cases {
		if got := requestSessionID(c.req, c.body); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestSessionView(t *testing.T) {
	h := newHarness(t, "")
	key, _ := h.genKey(map[string]any{"key_alias": "sess"})
	for i := 0; i < 3; i++ {
		if r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", fmt.Sprintf("turn %d", i)), "X-Stllm-Session-Id", "conv-A"); r.Status != 200 {
			t.Fatalf("chat: %d %s", r.Status, r.Body)
		}
	}
	if r := h.do("POST", "/v1/messages", key, map[string]any{"model": "claude", "max_tokens": 8,
		"messages": []any{map[string]any{"role": "user", "content": "hi"}}, "metadata": map[string]any{"user_id": "u_session_conv-B-12345"}}); r.Status != 200 {
		t.Fatalf("messages: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "no session")); r.Status != 200 {
		t.Fatalf("chat: %d %s", r.Status, r.Body)
	}
	eventually(t, "5 rows logged", func() bool { return len(h.logsOf(t, "")) == 5 })

	r := h.do("GET", "/spend/logs/session/ui?session_id=conv-A&page_size=2", masterKey, nil)
	if r.Status != 200 {
		t.Fatalf("session/ui: %d %s", r.Status, r.Body)
	}
	m := r.JSON(t)
	if m["total"].(float64) != 3 || m["total_pages"].(float64) != 2 || len(m["data"].([]any)) != 2 {
		t.Fatalf("session page: %s", r.Body)
	}
	for _, row := range m["data"].([]any) {
		if row.(map[string]any)["session_id"] != "conv-A" {
			t.Fatalf("row of another session: %v", row)
		}
	}
	if r := h.do("GET", "/spend/logs/session/ui", masterKey, nil); r.Status != 400 {
		t.Fatalf("missing session_id: %d %s", r.Status, r.Body)
	}
	if r := h.do("GET", "/spend/logs/session/ui?session_id=conv-A", key, nil); r.Status != 401 && r.Status != 403 {
		t.Fatalf("an ordinary key read the session view: %d %s", r.Status, r.Body)
	}

	r = h.do("GET", "/spend/sessions", masterKey, nil)
	if r.Status != 200 {
		t.Fatalf("sessions: %d %s", r.Status, r.Body)
	}
	m = r.JSON(t)
	rows := m["data"].([]any)
	if m["total"].(float64) != 2 || len(rows) != 2 {
		t.Fatalf("sessions: %s", r.Body)
	}
	byID := map[string]map[string]any{}
	for _, row := range rows {
		byID[row.(map[string]any)["session_id"].(string)] = row.(map[string]any)
	}
	if a := byID["conv-A"]; a == nil || a["requests"].(float64) != 3 || a["cost"].(float64) <= 0 || a["total_tokens"].(float64) <= 0 {
		t.Fatalf("conv-A summary: %v", byID)
	}
	if b := byID["conv-B-12345"]; b == nil || b["requests"].(float64) != 1 {
		t.Fatalf("conv-B summary: %v", byID)
	}
	if got := h.logsOf(t, "session_id=conv-B-12345"); len(got) != 1 {
		t.Fatalf("/spend/logs?session_id filter: %v", got)
	}
}

func TestHealthProbesAreLoggedUnderServiceAccount(t *testing.T) {
	h := newHarness(t, "")
	key, hash := h.genKey(map[string]any{"key_alias": "customer"})
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "hi")); r.Status != 200 {
		t.Fatalf("chat: %d", r.Status)
	}
	r := h.do("GET", "/health?model=chat-ok", masterKey, nil)
	if r.Status != 200 {
		t.Fatalf("health: %d %s", r.Status, r.Body)
	}
	m := r.JSON(t)
	if m["healthy_count"].(float64) != 1 || m["unhealthy_count"].(float64) != 0 || len(m["results"].([]any)) != 1 {
		t.Fatalf("health for one model probed more than that model: %s", r.Body)
	}
	if r := h.do("GET", "/health?model=nope", masterKey, nil); r.Status != 400 {
		t.Fatalf("health for an unknown model: %d %s", r.Status, r.Body)
	}
	var probe map[string]any
	eventually(t, "probe row", func() bool {
		rows := h.logsOf(t, "tag="+HealthCheckAccount)
		if len(rows) != 1 {
			return false
		}
		probe = rows[0]
		return true
	})
	if probe["api_key"] != HealthCheckAccount || probe["key_alias"] != HealthCheckAccount || probe["model_group"] != "chat-ok" ||
		probe["call_type"] != EndpointHealthCheck || probe["team_id"] != "" || probe["status"] != "success" {
		t.Fatalf("probe row: %v", probe)
	}
	if tags := probe["request_tags"].([]any); len(tags) != 1 || tags[0] != HealthCheckAccount {
		t.Fatalf("probe tags: %v", tags)
	}
	// The customer's key is charged for its own request only, and nothing can authenticate as the account.
	eventually(t, "customer spend", func() bool {
		k := h.do("GET", "/key/info?key="+hash, masterKey, nil).JSON(t)["info"].(map[string]any)
		return k["spend"].(float64) > 0
	})
	rows := h.logsOf(t, "api_key="+hash)
	if len(rows) != 1 {
		t.Fatalf("customer rows: %d", len(rows))
	}
	if r := h.do("POST", "/v1/chat/completions", HealthCheckAccount, chatBody("chat-ok", "hi")); r.Status != 401 {
		t.Fatalf("the service account name authenticated: %d", r.Status)
	}
}

func TestHealthProbeLoggingCanBeDisabled(t *testing.T) {
	h := newHarness(t, "")
	off := false
	cfg := *h.app.cfg.Load()
	cfg.Router.HealthCheckSpendLogs = &off
	h.app.cfg.Store(&cfg)
	if r := h.do("GET", "/health?model=chat-ok", masterKey, nil); r.Status != 200 {
		t.Fatalf("health: %d", r.Status)
	}
	if r := h.do("POST", "/v1/chat/completions", masterKey, chatBody("chat-ok", "marker")); r.Status != 200 {
		t.Fatalf("chat: %d", r.Status)
	}
	eventually(t, "marker row", func() bool { return len(h.logsOf(t, "")) >= 1 })
	if rows := h.logsOf(t, "tag="+HealthCheckAccount); len(rows) != 0 {
		t.Fatalf("probe logged although disabled: %v", rows)
	}
}

func TestRequestQueueWaitsForCapacity(t *testing.T) {
	h := newHarness(t, "")
	h.addModel(t, "one-slot", map[string]any{"model": "custom/mock-chat", "api_base": h.up.URL + "/v1", "api_key": "slow-150ms", "max_parallel_requests": 1})
	key, _ := h.genKey(map[string]any{"key_alias": "q"})

	// Without the queue, concurrent requests beyond the deployment's capacity fail.
	var wg sync.WaitGroup
	codes := make([]int, 4)
	for i := range codes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			codes[i] = h.do("POST", "/v1/chat/completions", key, chatBody("one-slot", fmt.Sprintf("direct %d", i))).Status
		}(i)
	}
	wg.Wait()
	ok, busy := 0, 0
	for _, c := range codes {
		switch c {
		case 200:
			ok++
		case 503:
			busy++
		}
	}
	if ok == 0 || busy == 0 || ok+busy != 4 {
		t.Fatalf("direct requests: %v", codes)
	}

	// Through the queue every one of them is served, one at a time.
	start := time.Now()
	resps := make([]resp, 4)
	for i := range resps {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			resps[i] = h.do("POST", "/queue/chat/completions", key, chatBody("one-slot", fmt.Sprintf("queued %d", i)))
		}(i)
	}
	wg.Wait()
	for i, r := range resps {
		if r.Status != 200 || content(t, r) == "" {
			t.Fatalf("queued request %d: %d %s", i, r.Status, r.Body)
		}
		if r.Header.Get("X-Litellm-Priority") != "128" {
			t.Fatalf("priority header: %q", r.Header.Get("X-Litellm-Priority"))
		}
	}
	if d := time.Since(start); d < 550*time.Millisecond {
		t.Fatalf("4 requests through a 1-slot 150ms deployment finished in %s: they did not queue", d)
	}
	st := h.do("GET", "/queue/status", masterKey, nil).JSON(t)
	if st["waiting"].(float64) != 0 || st["served_total"].(float64) < 3 {
		t.Fatalf("queue status: %v", st)
	}
	// Queued requests are billed and logged like any other.
	eventually(t, "queued rows", func() bool { return len(h.logsOf(t, "model=one-slot&status=success")) == ok+4 })
	// Streaming works through the queue too.
	r := h.do("POST", "/v1/queue/chat/completions", key, chatBody("one-slot", "stream", "stream", true))
	if r.Status != 200 || len(parseSSE(t, r.Body)) == 0 {
		t.Fatalf("queued stream: %d %s", r.Status, r.Body)
	}
	// The priority field never reaches the upstream.
	if r := h.do("POST", "/queue/chat/completions", key, chatBody("one-slot", "prio", "priority", 3)); r.Status != 200 || r.Header.Get("X-Litellm-Priority") != "3" {
		t.Fatalf("priority request: %d %s", r.Status, r.Body)
	}
	if _, sent := h.mock.LastBody("/chat/completions")["priority"]; sent {
		t.Fatal("priority was forwarded to the upstream")
	}
	for _, bad := range []any{-1, 256, "high", 1.5} {
		if r := h.do("POST", "/queue/chat/completions", key, chatBody("one-slot", "bad", "priority", bad)); r.Status != 400 {
			t.Fatalf("priority %v accepted: %d", bad, r.Status)
		}
	}
	// Auth and model access are those of the chat endpoint.
	if r := h.do("POST", "/queue/chat/completions", "sk-wrong-key-000000000000", chatBody("one-slot", "x")); r.Status != 401 {
		t.Fatalf("unauthenticated queue request: %d", r.Status)
	}
	limited, _ := h.genKey(map[string]any{"models": []string{"chat-ok"}})
	if r := h.do("POST", "/queue/chat/completions", limited, chatBody("one-slot", "x")); r.Status != 403 {
		t.Fatalf("queue request for a model outside the key's list: %d %s", r.Status, r.Body)
	}
}

// addModel registers a database model through the management API.
func (h *harness) addModel(t *testing.T, name string, params map[string]any) string {
	t.Helper()
	r := h.do("POST", "/model/new", masterKey, map[string]any{"model_name": name, "litellm_params": params})
	if r.Status != 200 {
		t.Fatalf("model/new %s: %d %s", name, r.Status, r.Body)
	}
	return r.JSON(t)["model_id"].(string)
}

func TestRequestQueuePriorityOrder(t *testing.T) {
	h := newHarness(t, "")
	h.addModel(t, "one-slot", map[string]any{"model": "custom/mock-chat", "api_base": h.up.URL + "/v1", "api_key": "slow-600ms", "max_parallel_requests": 1})
	var mu sync.Mutex
	var order []string
	var wg sync.WaitGroup
	send := func(name string, prio int) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := h.do("POST", "/queue/chat/completions", masterKey, chatBody("one-slot", name, "priority", prio))
			if r.Status != 200 {
				t.Errorf("%s: %d %s", name, r.Status, r.Body)
			}
			mu.Lock()
			order = append(order, name)
			mu.Unlock()
		}()
	}
	waiting := func(n int) {
		eventually(t, fmt.Sprintf("%d waiting", n), func() bool {
			return h.do("GET", "/queue/status", masterKey, nil).JSON(t)["waiting"].(float64) == float64(n)
		})
	}
	send("first", 128) // takes the slot
	eventually(t, "slot taken", func() bool { return h.mock.Hits("slow-600ms") == 1 })
	send("low", 200)
	waiting(1)
	send("low-2", 200)
	waiting(2)
	send("urgent", 1) // arrives last, served before the two waiting ones
	waiting(3)
	wg.Wait()
	if got := strings.Join(order, ","); got != "first,urgent,low,low-2" {
		t.Fatalf("service order %s, want first,urgent,low,low-2", got)
	}
}

func TestRequestQueueBounds(t *testing.T) {
	h := newHarness(t, "\nqueue: { max_size: 2, max_per_key: 1, max_wait: 300ms }\n")
	h.addModel(t, "one-slot", map[string]any{"model": "custom/mock-chat", "api_base": h.up.URL + "/v1", "api_key": "slow-2s", "max_parallel_requests": 1})
	k1, _ := h.genKey(map[string]any{"key_alias": "k1"})
	k2, _ := h.genKey(map[string]any{"key_alias": "k2"})
	k3, _ := h.genKey(map[string]any{"key_alias": "k3"})
	var wg sync.WaitGroup
	results := map[string]resp{}
	var mu sync.Mutex
	send := func(name, key string) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := h.do("POST", "/queue/chat/completions", key, chatBody("one-slot", name))
			mu.Lock()
			results[name] = r
			mu.Unlock()
		}()
	}
	waiting := func(n int) {
		eventually(t, fmt.Sprintf("%d waiting", n), func() bool {
			return h.do("GET", "/queue/status", masterKey, nil).JSON(t)["waiting"].(float64) == float64(n)
		})
	}
	send("holder", masterKey)
	eventually(t, "slot taken", func() bool { return h.mock.Hits("slow-2s") == 1 })
	send("k1-a", k1)
	waiting(1)
	// one key may park only max_per_key requests
	r := h.do("POST", "/queue/chat/completions", k1, chatBody("one-slot", "k1-b"))
	if r.Status != 503 || errCode(t, r) != CodeQueueFull || r.Header.Get("Retry-After") == "" {
		t.Fatalf("second waiting request of one key: %d %s", r.Status, r.Body)
	}
	send("k2-a", k2)
	waiting(2)
	// the whole queue holds max_size
	if r := h.do("POST", "/queue/chat/completions", k3, chatBody("one-slot", "k3-a")); r.Status != 503 || errCode(t, r) != CodeQueueFull {
		t.Fatalf("request beyond max_size: %d %s", r.Status, r.Body)
	}
	wg.Wait()
	// the waiters gave up at max_wait with the capacity error, well before the holder finished
	for _, name := range []string{"k1-a", "k2-a"} {
		r := results[name]
		if r.Status != 503 || errCode(t, r) != core.CodeNoDeployment || !strings.Contains(string(r.Body), "queue wait exceeded") {
			t.Fatalf("%s: %d %s", name, r.Status, r.Body)
		}
		if r.Header.Get("X-Stllm-Queue-Wait-Ms") == "" {
			t.Fatalf("%s: no wait header", name)
		}
	}
	if results["holder"].Status != 200 {
		t.Fatalf("holder: %d", results["holder"].Status)
	}
	st := h.do("GET", "/queue/status", masterKey, nil).JSON(t)
	if st["waiting"].(float64) != 0 || st["timed_out_total"].(float64) != 2 || st["rejected_total"].(float64) != 2 {
		t.Fatalf("queue status: %v", st)
	}
}

func TestRequestQueueClientDisconnectLeavesQueue(t *testing.T) {
	h := newHarness(t, "")
	h.addModel(t, "one-slot", map[string]any{"model": "custom/mock-chat", "api_base": h.up.URL + "/v1", "api_key": "slow-500ms", "max_parallel_requests": 1})
	go h.do("POST", "/queue/chat/completions", masterKey, chatBody("one-slot", "holder"))
	eventually(t, "slot taken", func() bool { return h.mock.Hits("slow-500ms") == 1 })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		raw, _ := json.Marshal(chatBody("one-slot", "leaver"))
		req, _ := http.NewRequestWithContext(ctx, "POST", h.gw.URL+"/queue/chat/completions", strings.NewReader(string(raw)))
		req.Header.Set("Authorization", "Bearer "+masterKey)
		if res, err := http.DefaultClient.Do(req); err == nil {
			res.Body.Close()
		}
	}()
	eventually(t, "1 waiting", func() bool {
		return h.do("GET", "/queue/status", masterKey, nil).JSON(t)["waiting"].(float64) == 1
	})
	cancel()
	<-done
	eventually(t, "queue drained", func() bool {
		return h.do("GET", "/queue/status", masterKey, nil).JSON(t)["waiting"].(float64) == 0
	})
}
