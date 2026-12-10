package server

import (
	"context"
	"fmt"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/redis/go-redis/v9"

	"stllm/internal/mockllm"
)

// Multi-replica end-to-end test: TWO gateway App instances share one real redis-server (rate limiter and
// response cache) and one database, the way a production deployment behind a load balancer does. It is
// skipped when no redis-server binary is installed.
//
// The database is a SQLite file opened by both replicas (WAL); set STLLM_TEST_POSTGRES_URL to run the same
// test against PostgreSQL instead (the test creates its own keys and teams with random ids and leaves the
// rest of that database alone).

const (
	// mrAuthTTL is general.auth_cache_ttl of both replicas: how long a replica serves a cached key / team
	// record (and therefore how stale its view of another replica's writes may be).
	mrAuthTTL = 200 * time.Millisecond
	// mrRecorderFlush is the recorder's flush interval (observe.RecorderOptions.FlushInterval; the gateway
	// runs with its default, 1s): how long a finished request's spend may wait before it is in the database.
	mrRecorderFlush = time.Second
	// mrSlack absorbs what the documented bound does not name: the database write itself, the 10 ms polling
	// step of this test, and scheduling noise (the race detector slows everything down several times).
	mrSlack = time.Second
)

// redisProc is a throw-away redis-server child process that can be stopped and started again on the same
// port (to simulate an outage). It is always killed in cleanup; nothing else is ever signalled.
type redisProc struct {
	bin, dir string
	port     int
	mu       sync.Mutex
	cmd      *exec.Cmd
	done     chan struct{}
}

func findRedisServer() string {
	if p, err := exec.LookPath("redis-server"); err == nil {
		return p
	}
	for _, p := range []string{"/opt/homebrew/bin/redis-server", "/usr/local/bin/redis-server", "/usr/bin/redis-server"} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

func startRedisProc(t *testing.T) *redisProc {
	t.Helper()
	bin := findRedisServer()
	if bin == "" {
		t.Skip("redis-server binary not found (PATH, /opt/homebrew/bin); skipping the multi-replica test")
	}
	p := &redisProc{bin: bin, dir: t.TempDir()}
	t.Cleanup(p.stop)
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		l, lerr := net.Listen("tcp", "127.0.0.1:0")
		if lerr != nil {
			t.Fatalf("free port: %v", lerr)
		}
		p.port = l.Addr().(*net.TCPAddr).Port
		_ = l.Close()
		if err = p.start(); err == nil {
			return p
		}
	}
	t.Fatalf("could not start redis-server: %v", err)
	return nil
}

func (p *redisProc) addr() string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(p.port)) }

// start launches the server (no persistence, loopback only) and waits until it answers PING.
func (p *redisProc) start() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	cmd := exec.Command(p.bin, "--port", strconv.Itoa(p.port), "--bind", "127.0.0.1", "--protected-mode", "yes",
		"--dir", p.dir, "--save", "", "--appendonly", "no", "--daemonize", "no")
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	p.cmd, p.done = cmd, done

	c := redis.NewClient(&redis.Options{Addr: p.addr(), MaxRetries: -1, DialerRetries: 1})
	defer c.Close()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-done:
			p.cmd = nil
			return fmt.Errorf("redis-server exited during startup (port %d)", p.port)
		default:
		}
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		err := c.Ping(ctx).Err()
		cancel()
		if err == nil {
			return nil
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = cmd.Process.Kill()
	<-done
	p.cmd = nil
	return fmt.Errorf("redis-server did not become ready on %s", p.addr())
}

// stop kills the server this test started and waits for it to exit. Safe to call more than once.
func (p *redisProc) stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cmd == nil {
		return
	}
	_ = p.cmd.Process.Kill()
	<-p.done
	p.cmd = nil
}

const multiReplicaConfig = `
general:
  master_key: ` + masterKey + `
  secret_key: test-secret-key-0123456789abcdef
  database_url: %[2]s
  redis_url: redis://%[3]s/0
  allow_loopback_model_endpoints: true
  auth_cache_ttl: ` + "200ms" + `
router:
  num_retries: 0
cache: { enabled: true, backend: redis, scope: key }
rate_limit: { backend: redis%[4]s }
logging: { level: error }
model_list:
  - model_name: chat-ok
    params: { model: custom/mock-chat, api_base: %[1]s/v1, api_key: good-key }
    model_info: { input_cost_per_mtok: 1000, output_cost_per_mtok: 2000 }
  # no price: a request costs nothing, so it can probe a replica's budget view without spending on it
  - model_name: free
    params: { model: custom/mock-chat, api_base: %[1]s/v1, api_key: free-key }
  - model_name: slow
    params: { model: custom/mock-chat, api_base: %[1]s/v1, api_key: slow-700ms }
`

// replicaPair is two gateways (a, b) on one redis and one database, in front of one mock upstream.
type replicaPair struct {
	a, b  *harness
	redis *redisProc
	seq   atomic.Int64
}

// newReplicaPair starts the stack. rateLimit is appended inside the rate_limit mapping (", algorithm: fixed").
func newReplicaPair(t *testing.T, rateLimit string) *replicaPair {
	t.Helper()
	rp := startRedisProc(t)
	mock := mockllm.New()
	up := httptest.NewServer(mock.Handler())
	t.Cleanup(up.Close)
	dir := t.TempDir()
	dbURL := "sqlite://" + filepath.Join(dir, "stllm.db")
	if pg := os.Getenv("STLLM_TEST_POSTGRES_URL"); pg != "" {
		dbURL = pg
		t.Chdir(dir) // with a server database the recorder's spool lives in ./data/spool
	}
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf(multiReplicaConfig, up.URL, dbURL, rp.addr(), rateLimit)), 0o600); err != nil {
		t.Fatal(err)
	}
	p := &replicaPair{redis: rp}
	for _, slot := range []**harness{&p.a, &p.b} {
		app, err := New(context.Background(), cfgPath)
		if err != nil {
			t.Fatalf("server.New: %v", err)
		}
		gw := httptest.NewServer(app.Handler())
		*slot = &harness{t: t, app: app, gw: gw, mock: mock, up: up}
		t.Cleanup(func() {
			gw.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = app.Shutdown(ctx)
		})
	}
	return p
}

// at returns the harness of a replica bound to the (sub)test t, so failures are reported on the right test.
func (p *replicaPair) at(t *testing.T) (a, b *harness) {
	ca, cb := *p.a, *p.b
	ca.t, cb.t = t, t
	return &ca, &cb
}

// prompt returns a text no other request of this test run uses, i.e. a guaranteed cache miss.
func (p *replicaPair) prompt(what string) string {
	return fmt.Sprintf("%s-%d-%d", what, time.Now().UnixNano(), p.seq.Add(1))
}

func (h *harness) chatTo(key, model, text string, kv ...any) resp {
	return h.do("POST", "/v1/chat/completions", key, chatBody(model, text, kv...))
}

func errField(t *testing.T, r resp, field string) string {
	t.Helper()
	e, _ := r.JSON(t)["error"].(map[string]any)
	s, _ := e[field].(string)
	return s
}

func TestMultiReplicaRedis(t *testing.T) {
	p := newReplicaPair(t, "")

	// Everything in "shared" runs side by side on the healthy stack; the outage test needs it for itself.
	t.Run("shared", func(t *testing.T) {
		t.Run("RPMAlternating", func(t *testing.T) { t.Parallel(); p.testRPMAlternating(t) })
		t.Run("RPMConcurrentBurst", func(t *testing.T) { t.Parallel(); p.testRPMBurst(t) })
		t.Run("TPM", func(t *testing.T) { t.Parallel(); p.testTPM(t) })
		t.Run("MaxParallel", func(t *testing.T) { t.Parallel(); p.testMaxParallel(t) })
		t.Run("CacheSharing", func(t *testing.T) { t.Parallel(); p.testCacheSharing(t) })
		t.Run("BudgetKey", func(t *testing.T) {
			t.Parallel()
			a, _ := p.at(t)
			key, _ := a.genKey(map[string]any{"max_budget": tiny})
			p.testBudgetPropagation(t, key, "API Key")
		})
		t.Run("BudgetTeam", func(t *testing.T) {
			t.Parallel()
			a, _ := p.at(t)
			team := fmt.Sprintf("mr-team-%d", time.Now().UnixNano())
			a.ok("POST", "/team/new", masterKey, map[string]any{"team_id": team, "max_budget": tiny})
			key, _ := a.genKey(map[string]any{"team_id": team})
			p.testBudgetPropagation(t, key, "团队")
		})
		t.Run("BudgetWindow", func(t *testing.T) {
			t.Parallel()
			a, _ := p.at(t)
			key, _ := a.genKey(map[string]any{"budget_limits": []any{
				map[string]any{"budget_duration": "1h", "max_budget": tiny},
				map[string]any{"budget_duration": "1d", "max_budget": 100},
			}})
			p.testBudgetPropagation(t, key, "over 1h budget")
		})
		t.Run("KeyBlockAndDelete", func(t *testing.T) { t.Parallel(); p.testKeyBlockDelete(t) })
	})
	if t.Failed() {
		return
	}
	t.Run("RedisOutage", p.testRedisOutage)
}

// A key's RPM is one budget for both replicas: alternating requests get exactly N successes, the headers
// count down across replicas, and both replicas answer the same 429.
func (p *replicaPair) testRPMAlternating(t *testing.T) {
	a, b := p.at(t)
	const n = 6
	key, _ := a.genKey(map[string]any{"rpm_limit": n})
	reps := []*harness{a, b}
	var ok int
	var rejected []resp
	for i := 0; i < 2*n; i++ {
		r := reps[i%2].chatTo(key, "free", p.prompt("rpm"))
		switch r.Status {
		case 200:
			ok++
			// The i-th admitted request reports n-i remaining, whichever replica served it.
			if lim, rem := r.Header.Get("X-Ratelimit-Limit-Requests"), r.Header.Get("X-Ratelimit-Remaining-Requests"); lim != strconv.Itoa(n) || rem != strconv.Itoa(n-ok) {
				t.Fatalf("request %d (replica %d): limit %q remaining %q, want %d / %d", i, i%2, lim, rem, n, n-ok)
			}
			if got := r.Header.Get("X-Ratelimit-Api_key-Remaining-Requests"); got != strconv.Itoa(n-ok) {
				t.Fatalf("request %d: x-ratelimit-api_key-remaining-requests = %q", i, got)
			}
		case 429:
			rejected = append(rejected, r)
		default:
			t.Fatalf("request %d: %d %s", i, r.Status, r.Body)
		}
	}
	if ok != n || len(rejected) != n {
		t.Fatalf("%d successes and %d rejections across both replicas, want exactly %d and %d", ok, len(rejected), n, n)
	}
	// The first n requests were the admitted ones (strict alternation), so both replicas served and rejected.
	ra, rb := rejected[0], rejected[1] // request n went to replica a (n is even), n+1 to b
	for _, r := range []resp{ra, rb} {
		if errCode(t, r) != "rate_limit_exceeded" || errField(t, r, "type") != "rate_limit_error" {
			t.Fatalf("429 shape: %s", r.Body)
		}
		if msg := errField(t, r, "message"); !strings.Contains(msg, "RPM 6") || !strings.Contains(msg, "Rate limit exceeded for api_key. Limit type: requests. Current limit: 6, Remaining: 0.") {
			t.Fatalf("429 message: %q", msg)
		}
	}
	if string(ra.Body) != string(rb.Body) {
		t.Fatalf("the replicas answer different 429 bodies:\n a: %s\n b: %s", ra.Body, rb.Body)
	}
	sa, errA := strconv.Atoi(ra.Header.Get("Retry-After"))
	sb, errB := strconv.Atoi(rb.Header.Get("Retry-After"))
	if errA != nil || errB != nil || sa < 1 || sa > 120 || sa-sb > 1 || sb-sa > 1 {
		t.Fatalf("Retry-After a=%q b=%q: want 1..120 seconds, equal within a second", ra.Header.Get("Retry-After"), rb.Header.Get("Retry-After"))
	}
}

// A concurrent burst split over both replicas never admits more than the limit (the check-and-charge is one
// atomic script), and with enough demand admits exactly the limit.
func (p *replicaPair) testRPMBurst(t *testing.T) {
	a, b := p.at(t)
	const n, calls = 10, 40
	key, _ := a.genKey(map[string]any{"rpm_limit": n})
	reps := []*harness{a, b}
	var ok, limited, other atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < calls; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			switch r := reps[i%2].chatTo(key, "free", p.prompt("burst")); r.Status {
			case 200:
				ok.Add(1)
			case 429:
				limited.Add(1)
			default:
				other.Add(1)
				t.Errorf("burst request %d: %d %s", i, r.Status, r.Body)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	if ok.Load() != n || limited.Load() != calls-n || other.Load() != 0 {
		t.Fatalf("burst over two replicas: %d ok / %d limited / %d other, want exactly %d / %d / 0", ok.Load(), limited.Load(), other.Load(), n, calls-n)
	}
}

// TPM: the tokens a request used on one replica are what the other replica sees.
func (p *replicaPair) testTPM(t *testing.T) {
	a, b := p.at(t)
	key, _ := a.genKey(map[string]any{"tpm_limit": 1})
	// Any headroom admits a request, so the first one passes and uses more than the whole limit.
	if r := a.chatTo(key, "free", p.prompt("tpm")); r.Status != 200 || r.Header.Get("X-Ratelimit-Limit-Tokens") != "1" || r.Header.Get("X-Ratelimit-Remaining-Tokens") != "0" {
		t.Fatalf("first request on a: %d %v %s", r.Status, r.Header, r.Body)
	}
	var bodies [2]string
	for i, h := range []*harness{b, a} {
		r := h.chatTo(key, "free", p.prompt("tpm"))
		if r.Status != 429 || errCode(t, r) != "rate_limit_exceeded" || r.Header.Get("Retry-After") == "" ||
			!strings.Contains(errField(t, r, "message"), "Limit type: tokens. Current limit: 1, Remaining: 0.") {
			t.Fatalf("replica %d after the limit was used on a: %d %s", i, r.Status, r.Body)
		}
		bodies[i] = string(r.Body)
	}
	if bodies[0] != bodies[1] {
		t.Fatalf("the replicas answer different TPM 429 bodies:\n b: %s\n a: %s", bodies[0], bodies[1])
	}
}

// max_parallel_requests: requests in flight on one replica occupy the slots the other replica sees.
func (p *replicaPair) testMaxParallel(t *testing.T) {
	a, b := p.at(t)
	key, _ := a.genKey(map[string]any{"max_parallel_requests": 2})
	held := make(chan resp, 2)
	for _, h := range []*harness{a, b} {
		go func(h *harness) { held <- h.chatTo(key, "slow", p.prompt("hold")) }(h)
	}
	// Both slow requests (700 ms upstream) are in flight once the mock has seen them.
	eventually(t, "two slow requests in flight", func() bool { return p.a.mock.Hits("slow-700ms") >= 2 })
	for i, h := range []*harness{a, b} {
		r := h.chatTo(key, "free", p.prompt("third"))
		if r.Status != 429 || errCode(t, r) != "rate_limit_exceeded" || r.Header.Get("Retry-After") != "1" ||
			!strings.Contains(errField(t, r, "message"), "Limit type: parallel_requests. Current limit: 2, Remaining: 0.") {
			t.Fatalf("replica %d with both slots taken: %d %q %s", i, r.Status, r.Header.Get("Retry-After"), r.Body)
		}
	}
	for i := 0; i < 2; i++ {
		if r := <-held; r.Status != 200 {
			t.Fatalf("held request: %d %s", r.Status, r.Body)
		}
	}
	// The slots are released when the requests finish (right after the response is written).
	for i, h := range []*harness{b, a} {
		eventually(t, "a slot is free again", func() bool { return h.chatTo(key, "free", p.prompt("after")).Status == 200 })
		_ = i
	}
}

// A response cached through replica a is a HIT on replica b, for the same key only (cache.scope: key).
func (p *replicaPair) testCacheSharing(t *testing.T) {
	a, b := p.at(t)
	key, _ := a.genKey(nil)
	other, _ := a.genKey(nil)
	text := p.prompt("共享缓存")
	req := chatBody("chat-ok", text, "temperature", 0)
	r1 := a.do("POST", "/v1/chat/completions", key, req)
	if r1.Status != 200 || r1.Header.Get("X-Stllm-Cache") != "MISS" {
		t.Fatalf("first request on a: %d %q %s", r1.Status, r1.Header.Get("X-Stllm-Cache"), r1.Body)
	}
	// The write to redis is synchronous with the response, so b must hit immediately.
	r2 := b.do("POST", "/v1/chat/completions", key, req)
	if r2.Status != 200 || r2.Header.Get("X-Stllm-Cache") != "HIT" || content(t, r2) != "echo: "+text || content(t, r2) != content(t, r1) {
		t.Fatalf("same request on b: %d cache=%q %s", r2.Status, r2.Header.Get("X-Stllm-Cache"), r2.Body)
	}
	// Stream replay on b from the response a cached.
	req["stream"] = true
	r3 := b.do("POST", "/v1/chat/completions", key, req)
	if r3.Status != 200 || r3.Header.Get("X-Stllm-Cache") != "HIT" || !strings.Contains(string(r3.Body), text) || !strings.Contains(string(r3.Body), "[DONE]") {
		t.Fatalf("stream replay on b: %d cache=%q %s", r3.Status, r3.Header.Get("X-Stllm-Cache"), r3.Body)
	}
	delete(req, "stream")
	// Another key must not read it, on either replica; it then has its own entry, shared as well.
	if r := b.do("POST", "/v1/chat/completions", other, req); r.Status != 200 || r.Header.Get("X-Stllm-Cache") != "MISS" {
		t.Fatalf("cache leaked across keys on b: %d %q", r.Status, r.Header.Get("X-Stllm-Cache"))
	}
	if r := a.do("POST", "/v1/chat/completions", other, req); r.Status != 200 || r.Header.Get("X-Stllm-Cache") != "HIT" {
		t.Fatalf("the other key's own entry (written by b) on a: %d %q", r.Status, r.Header.Get("X-Stllm-Cache"))
	}
	// A streamed answer written by b serves a non-stream request on a.
	text2 := p.prompt("先流式")
	s := chatBody("chat-ok", text2, "stream", true)
	if r := b.do("POST", "/v1/chat/completions", key, s); r.Status != 200 || r.Header.Get("X-Stllm-Cache") != "MISS" {
		t.Fatalf("stream on b: %d %q", r.Status, r.Header.Get("X-Stllm-Cache"))
	}
	delete(s, "stream")
	if r := a.do("POST", "/v1/chat/completions", key, s); r.Status != 200 || r.Header.Get("X-Stllm-Cache") != "HIT" || content(t, r) != "echo: "+text2 {
		t.Fatalf("stream→cache across replicas: %d %q %s", r.Status, r.Header.Get("X-Stllm-Cache"), r.Body)
	}
	// Exactly two upstream calls were made for the first text (key, other) and one for the second.
	if n := p.a.mock.Hits("good-key"); n < 3 {
		t.Fatalf("upstream hits = %d", n)
	}
}

// Budget propagation: the key's budget is spent through replica a ONLY. Replica a refuses at once (its own
// accounting); replica b learns it from the database and must refuse within auth_cache_ttl + the recorder's
// flush interval, as the README documents. b is only ever probed with a zero-cost model, so nothing b does
// itself can exhaust the budget: a refusal on b is propagation and nothing else.
func (p *replicaPair) testBudgetPropagation(t *testing.T, key, wantInMessage string) {
	a, b := p.at(t)
	// Both replicas have the key (and its team) in their auth cache with nothing spent.
	for i, h := range []*harness{a, b} {
		if r := h.chatTo(key, "free", "probe"); r.Status != 200 {
			t.Fatalf("priming replica %d: %d %s", i, r.Status, r.Body)
		}
	}
	bound := mrAuthTTL + mrRecorderFlush + mrSlack
	sent := time.Now()
	if r := a.chatTo(key, "chat-ok", p.prompt("spend")); r.Status != 200 || r.Header.Get("X-Stllm-Cache") != "MISS" {
		t.Fatalf("the paid request on a: %d %s", r.Status, r.Body)
	}
	paid := time.Now()
	// In-replica enforcement is immediate (the spend is added when the request finishes, which can trail the
	// response by a moment).
	var onA resp
	for {
		if onA = a.chatTo(key, "free", "probe"); onA.Status == 422 {
			break
		}
		if onA.Status != 200 || time.Since(paid) > 500*time.Millisecond {
			t.Fatalf("replica a did not enforce its own spend within 500ms: %d %s", onA.Status, onA.Body)
		}
		time.Sleep(5 * time.Millisecond)
	}
	localDelay := time.Since(paid)
	var onB resp
	for {
		if onB = b.chatTo(key, "free", "probe"); onB.Status == 422 {
			break
		}
		if onB.Status != 200 {
			t.Fatalf("probe on b: %d %s", onB.Status, onB.Body)
		}
		if time.Since(sent) > bound {
			t.Fatalf("replica b still serves the key %v after its budget was spent on a (documented bound: auth_cache_ttl %v + flush %v; allowed here %v)",
				time.Since(sent), mrAuthTTL, mrRecorderFlush, bound)
		}
		time.Sleep(10 * time.Millisecond)
	}
	delay := time.Since(sent)
	for name, r := range map[string]resp{"a": onA, "b": onB} {
		if errCode(t, r) != "budget_exceeded" || !strings.Contains(errField(t, r, "message"), wantInMessage) {
			t.Fatalf("refusal on %s: %s (want budget_exceeded naming %q)", name, r.Body, wantInMessage)
		}
	}
	t.Logf("budget propagation a→b: %v after the paid request was sent (a itself: %v after its response); documented bound auth_cache_ttl %v + flush %v = %v, asserted <= %v",
		delay.Round(time.Millisecond), localDelay.Round(time.Millisecond), mrAuthTTL, mrRecorderFlush, mrAuthTTL+mrRecorderFlush, bound)
}

// Blocking, unblocking and deleting a key through replica a is honoured by replica b within auth_cache_ttl.
func (p *replicaPair) testKeyBlockDelete(t *testing.T) {
	a, b := p.at(t)
	key, hash := a.genKey(nil)
	bound := mrAuthTTL + mrSlack/2
	// until polls replica b (whose cache holds the previous state) until it answers want.
	until := func(what string, want int, wantCode string) time.Duration {
		t.Helper()
		start := time.Now()
		for {
			r := b.chatTo(key, "free", "probe")
			if r.Status == want {
				if wantCode != "" && errCode(t, r) != wantCode {
					t.Fatalf("%s: %d with code %q, want %q", what, r.Status, errCode(t, r), wantCode)
				}
				return time.Since(start)
			}
			if time.Since(start) > bound {
				t.Fatalf("%s: replica b still answers %d after %v (auth_cache_ttl %v, allowed %v): %s", what, r.Status, time.Since(start), mrAuthTTL, bound, r.Body)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	prime := func() {
		t.Helper()
		if r := b.chatTo(key, "free", "probe"); r.Status != 200 {
			t.Fatalf("priming b: %d %s", r.Status, r.Body)
		}
	}

	prime()
	a.ok("POST", "/key/block", masterKey, map[string]any{"key": hash})
	if r := a.chatTo(key, "free", "probe"); r.Status != 401 || errCode(t, r) != "key_blocked" {
		t.Fatalf("replica a after its own /key/block: %d %s", r.Status, r.Body)
	}
	blocked := until("block on a", 401, "key_blocked")

	a.ok("POST", "/key/unblock", masterKey, map[string]any{"key": hash})
	unblocked := until("unblock on a", 200, "")

	prime()
	a.ok("POST", "/key/delete", masterKey, map[string]any{"keys": []string{key}})
	if r := a.chatTo(key, "free", "probe"); r.Status != 401 {
		t.Fatalf("replica a after its own /key/delete: %d %s", r.Status, r.Body)
	}
	deleted := until("delete on a", 401, "")
	t.Logf("honoured by b after: block %v, unblock %v, delete %v (auth_cache_ttl %v, asserted <= %v)",
		blocked.Round(time.Millisecond), unblocked.Round(time.Millisecond), deleted.Round(time.Millisecond), mrAuthTTL, bound)
}

// Redis goes away mid-flight. With the default rate_limit.fail_open requests keep succeeding and every
// replica enforces the limits on its own (the documented degradation: N per replica instead of N in total);
// the cache degrades to misses. When redis is back the replicas share counters and cache again.
func (p *replicaPair) testRedisOutage(t *testing.T) {
	a, b := p.at(t)
	const n = 3
	key, _ := a.genKey(map[string]any{"rpm_limit": n})
	cacheKey, _ := a.genKey(nil)

	p.redis.stop()
	outage := time.Now()
	for i, h := range []*harness{a, b} {
		for j := 0; j < n; j++ {
			if r := h.chatTo(key, "free", p.prompt("outage")); r.Status != 200 || r.Header.Get("X-Ratelimit-Remaining-Requests") != strconv.Itoa(n-1-j) {
				t.Fatalf("replica %d request %d during the outage: %d remaining=%q %s", i, j, r.Status, r.Header.Get("X-Ratelimit-Remaining-Requests"), r.Body)
			}
		}
		// The replica-local limiter still enforces the limit.
		if r := h.chatTo(key, "free", p.prompt("outage")); r.Status != 429 || errCode(t, r) != "rate_limit_exceeded" || r.Header.Get("Retry-After") == "" {
			t.Fatalf("replica %d over its local limit during the outage: %d %s", i, r.Status, r.Body)
		}
	}
	// The cache is a miss on both replicas, and requests are still served from the upstream.
	text := p.prompt("outage-cache")
	for i, h := range []*harness{a, b} {
		if r := h.chatTo(cacheKey, "chat-ok", text); r.Status != 200 || r.Header.Get("X-Stllm-Cache") != "MISS" || content(t, r) != "echo: "+text {
			t.Fatalf("replica %d cacheable request during the outage: %d %q %s", i, r.Status, r.Header.Get("X-Stllm-Cache"), r.Body)
		}
	}
	// Enough rate-limited traffic on both replicas to open the limiter's circuit breaker (5 consecutive redis
	// failures) as well, so the recovery below has to go through its cool-down. A dead redis must not slow
	// requests down either.
	busy, _ := a.genKey(map[string]any{"rpm_limit": 1000})
	start := time.Now()
	for i := 0; i < 40; i++ {
		if r := []*harness{a, b}[i%2].chatTo(busy, "free", p.prompt("fast")); r.Status != 200 {
			t.Fatalf("request with redis down: %d %s", r.Status, r.Body)
		}
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("40 requests with redis down took %v", d)
	}
	t.Logf("redis down for %v: %d+%d requests admitted on a rate limit of %d (per-replica enforcement), cache = MISS", time.Since(outage).Round(time.Millisecond), n, n, n)

	if err := p.redis.start(); err != nil {
		t.Fatalf("restarting redis on the same port: %v", err)
	}
	back := time.Now()
	// Recovery of the limiter: a fresh key with RPM 2, four alternating requests. Two successes mean both
	// replicas are back on the shared counters; four mean at least one still runs on its local fallback (its
	// breaker has not probed yet: 2s cool-down).
	var limiterBack time.Duration
	for {
		k, _ := a.genKey(map[string]any{"rpm_limit": 2})
		ok := 0
		for i := 0; i < 4; i++ {
			switch r := []*harness{a, b}[i%2].chatTo(k, "free", p.prompt("recover")); r.Status {
			case 200:
				ok++
			case 429:
			default:
				t.Fatalf("request after redis came back: %d %s", r.Status, r.Body)
			}
		}
		if ok == 2 {
			limiterBack = time.Since(back)
			break
		}
		if ok < 2 || time.Since(back) > 8*time.Second {
			t.Fatalf("%v after redis came back: %d of 4 alternating requests admitted on RPM 2, want 2 (shared counters)", time.Since(back), ok)
		}
		time.Sleep(100 * time.Millisecond)
	}
	// Recovery of the cache (its breaker cools down for 5s): written through a, hit on b.
	var cacheBack time.Duration
	for {
		text := p.prompt("recover-cache")
		ra := a.chatTo(cacheKey, "chat-ok", text)
		rb := b.chatTo(cacheKey, "chat-ok", text)
		if ra.Status != 200 || rb.Status != 200 {
			t.Fatalf("cacheable requests after redis came back: %d / %d", ra.Status, rb.Status)
		}
		if rb.Header.Get("X-Stllm-Cache") == "HIT" {
			cacheBack = time.Since(back)
			break
		}
		if time.Since(back) > 15*time.Second {
			t.Fatalf("cache still not shared %v after redis came back", time.Since(back))
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Logf("after redis came back: shared rate limiting again after %v, shared cache after %v", limiterBack.Round(time.Millisecond), cacheBack.Round(time.Millisecond))
}

// rate_limit.algorithm: fixed on two replicas sharing redis: one window per key for both replicas, anchored
// at the key's first request, with Retry-After counting down to its end on either replica.
func TestMultiReplicaRedisFixedWindow(t *testing.T) {
	p := newReplicaPair(t, ", algorithm: fixed")
	a, b := p.at(t)
	const n = 4
	key, hash := a.genKey(map[string]any{"rpm_limit": n, "tpm_limit": 100000})
	reps := []*harness{a, b}
	opened := time.Now()
	for i := 0; i < n; i++ {
		r := reps[i%2].chatTo(key, "free", p.prompt("fixed"))
		if r.Status != 200 || r.Header.Get("X-Ratelimit-Remaining-Requests") != strconv.Itoa(n-1-i) {
			t.Fatalf("request %d: %d remaining=%q %s", i, r.Status, r.Header.Get("X-Ratelimit-Remaining-Requests"), r.Body)
		}
	}
	time.Sleep(1100 * time.Millisecond) // Retry-After must count down from the first request, not restart
	for i, h := range reps {
		r := h.chatTo(key, "free", p.prompt("fixed"))
		if r.Status != 429 || !strings.Contains(errField(t, r, "message"), "Limit type: requests. Current limit: 4, Remaining: 0.") {
			t.Fatalf("replica %d over the limit: %d %s", i, r.Status, r.Body)
		}
		// The window closes 60s after it opened; at least 1.1s of it are gone, and the header rounds up.
		secs, err := strconv.Atoi(r.Header.Get("Retry-After"))
		left := 60*time.Second - time.Since(opened)
		if err != nil || secs > 59 || time.Duration(secs)*time.Second < left-time.Second {
			t.Fatalf("replica %d: Retry-After %q with about %v of the window left", i, r.Header.Get("Retry-After"), left.Round(time.Millisecond))
		}
	}
	// The window lives in redis under the fixed-window key, with the requests of both replicas in it.
	c := redis.NewClient(&redis.Options{Addr: p.redis.addr()})
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	fk := "stllm:rl:{rl}:f:key:" + hash
	got, err := c.HGetAll(ctx, fk).Result()
	if err != nil || got["r"] != strconv.Itoa(n) {
		t.Fatalf("%s = %v (%v), want r=%d", fk, got, err, n)
	}
	start, _ := strconv.ParseInt(got["s"], 10, 64)
	if d := time.UnixMilli(start).Sub(opened); d < -time.Second || d > time.Second {
		t.Fatalf("window start %v is not the time of the first request (%v)", time.UnixMilli(start), opened)
	}
	if ttl := c.PTTL(ctx, fk).Val(); ttl <= 0 || ttl > 61*time.Second {
		t.Fatalf("pttl = %v", ttl)
	}
	if n, _ := c.Exists(ctx, "stllm:rl:{rl}:c:key:"+hash).Result(); n != 0 {
		t.Fatal("the sliding-window key was written under algorithm: fixed")
	}
}

// The memory backend honours rate_limit.algorithm as well, and an unknown value refuses to start.
func TestRateLimitAlgorithmFixedMemory(t *testing.T) {
	h := newHarness(t, "\nrate_limit: { algorithm: fixed }\n")
	key, _ := h.genKey(map[string]any{"rpm_limit": 2})
	for i := 0; i < 2; i++ {
		if r := h.chatTo(key, "chat-ok", "x"); r.Status != 200 {
			t.Fatalf("request %d: %d %s", i, r.Status, r.Body)
		}
	}
	r := h.chatTo(key, "chat-ok", "x")
	// The whole window is still ahead: 60s minus the few milliseconds since the first request, rounded up.
	if ra := r.Header.Get("Retry-After"); r.Status != 429 || (ra != "60" && ra != "59") {
		t.Fatalf("third request: %d Retry-After=%q %s", r.Status, ra, r.Body)
	}

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	bad := fmt.Sprintf(baseConfig, "http://127.0.0.1:1", dir) + "\nrate_limit: { algorithm: token-bucket }\n"
	if err := os.WriteFile(cfgPath, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if app, err := New(context.Background(), cfgPath); err == nil {
		_ = app.Shutdown(context.Background())
		t.Fatal("an unknown rate_limit.algorithm must be rejected at startup")
	} else if !strings.Contains(err.Error(), "rate_limit.algorithm") {
		t.Fatalf("unexpected error: %v", err)
	}
}
