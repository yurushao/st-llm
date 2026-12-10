package mcp

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"stllm/internal/mcp/mcptest"
)

func upstream(url, transport string) *Upstream {
	return &Upstream{
		ID: "srv1", Alias: "fake", URL: url, Transport: transport, Policy: TrustedPolicy, Headers: http.Header{},
		CallTimeout: 2 * time.Second, ConnectTimeout: 2 * time.Second, MaxResponseBytes: 1 << 20,
		ToolsTTL: time.Minute, AllowedFails: 2, Cooldown: 150 * time.Millisecond,
	}
}

func newPool(t *testing.T, ups ...*Upstream) (*Pool, *[]Event) {
	t.Helper()
	var mu sync.Mutex
	events := &[]Event{}
	p := NewPool(Options{UserAgent: "stllm-test", OnEvent: func(e Event) { mu.Lock(); *events = append(*events, e); mu.Unlock() }})
	p.Set(ups)
	t.Cleanup(p.Close)
	return p, events
}

// serve starts the fake; it is closed after the pool (cleanups run last-in first-out), because closing an
// httptest server waits for open streams.
func serve(t *testing.T, h http.Handler) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	return ts
}

func toolNames(ts []Tool) string {
	var n []string
	for _, t := range ts {
		n = append(n, t.Name)
	}
	return strings.Join(n, ",")
}

func firstText(t *testing.T, r *CallResult) string {
	t.Helper()
	if r == nil || len(r.Content) == 0 {
		t.Fatalf("empty result: %+v", r)
	}
	s, _ := r.Content[0]["text"].(string)
	return s
}

func args(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

func eventually(t *testing.T, what string, fn func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if fn() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", what)
}

func TestStreamableHandshakeListCall(t *testing.T) {
	for _, sseResp := range []bool{false, true} {
		fake := mcptest.New(mcptest.Options{PageSize: 3, SSEResponses: sseResp})
		ts := serve(t, fake)
		p, _ := newPool(t, upstream(ts.URL, TransportHTTP))
		ctx := context.Background()

		tools, err := p.ListTools(ctx, "srv1", nil)
		if err != nil {
			t.Fatalf("sse=%v ListTools: %v", sseResp, err)
		}
		// 8 definitions over 3 pages; the one with an invalid name is dropped.
		if got := toolNames(tools); got != "echo,add,slow,fail,big,whoami,rpc_error" {
			t.Fatalf("tools = %s", got)
		}
		if _, ok := tools[0].Extra["icons"]; ok {
			t.Fatal("icons must not be passed through")
		}
		if _, ok := tools[0].Extra["annotations"]; !ok {
			t.Fatal("annotations should be passed through")
		}
		res, err := p.CallTool(ctx, "srv1", "echo", args(map[string]any{"text": "你好"}), nil)
		if err != nil || firstText(t, res) != "echo: 你好" || res.IsError || !res.HasStruct {
			t.Fatalf("echo: %+v %v", res, err)
		}
		if _, leaked := res.Wire(false)["_meta"]; leaked {
			t.Fatal("upstream _meta must not be relayed")
		}
		res, err = p.CallTool(ctx, "srv1", "fail", nil, nil)
		if err != nil || !res.IsError {
			t.Fatalf("fail tool should be an isError result, got %+v %v", res, err)
		}
		var re *RPCError
		if _, err = p.CallTool(ctx, "srv1", "rpc_error", nil, nil); !errors.As(err, &re) || re.Code != -32000 {
			t.Fatalf("rpc_error: %v", err)
		}
		if fake.Inits() != 1 {
			t.Fatalf("initialize should run once per upstream+credential, ran %d times", fake.Inits())
		}
		h := p.Health("srv1")
		if h.Status != "healthy" || h.Version != VersionLatestLegacy || h.Transport != "streamable-http" {
			t.Fatalf("health = %+v", h)
		}
		p.Close()
	}
}

func TestToolsCacheSingleflightAndListChanged(t *testing.T) {
	fake := mcptest.New(mcptest.Options{ListChanged: true})
	ts := serve(t, fake)
	p, events := newPool(t, upstream(ts.URL, TransportHTTP))
	ctx := context.Background()

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := p.ListTools(ctx, "srv1", nil); err != nil {
				t.Errorf("ListTools: %v", err)
			}
		}()
	}
	wg.Wait()
	if fake.Lists() != 1 || fake.Inits() != 1 {
		t.Fatalf("20 concurrent lists should share one fetch and one handshake: lists=%d inits=%d", fake.Lists(), fake.Inits())
	}
	_, _ = p.ListTools(ctx, "srv1", nil)
	if fake.Lists() != 1 {
		t.Fatalf("second list should be served from the cache, lists=%d", fake.Lists())
	}
	// The notification stream (GET) invalidates the cache.
	time.Sleep(50 * time.Millisecond) // let the listener attach
	fake.AddTool("fresh_tool")
	eventually(t, "list_changed invalidates the cache", func() bool {
		tools, err := p.ListTools(ctx, "srv1", nil)
		return err == nil && strings.Contains(toolNames(tools), "fresh_tool")
	})
	_ = events
	// Credential-specific sessions do not share the gateway's session or cache.
	cred := http.Header{"Authorization": {"Bearer user-token"}}
	if _, err := p.ListTools(ctx, "srv1", cred); err != nil {
		t.Fatal(err)
	}
	if fake.Inits() != 2 {
		t.Fatalf("a caller credential gets its own session, inits=%d", fake.Inits())
	}
}

func TestSessionExpiryReinitialises(t *testing.T) {
	fake := mcptest.New(mcptest.Options{})
	ts := serve(t, fake)
	p, _ := newPool(t, upstream(ts.URL, TransportHTTP))
	ctx := context.Background()
	if _, err := p.CallTool(ctx, "srv1", "echo", args(map[string]any{"text": "a"}), nil); err != nil {
		t.Fatal(err)
	}
	fake.ExpireSessions()
	res, err := p.CallTool(ctx, "srv1", "echo", args(map[string]any{"text": "b"}), nil)
	if err != nil || firstText(t, res) != "echo: b" {
		t.Fatalf("call after session expiry: %+v %v", res, err)
	}
	if fake.Inits() != 2 {
		t.Fatalf("expected a re-initialise after 404, inits=%d", fake.Inits())
	}
	if h := p.Health("srv1"); h.Status != "healthy" {
		t.Fatalf("session expiry must not mark the upstream unhealthy: %+v", h)
	}
}

func TestLegacySSEFallbackAndDirect(t *testing.T) {
	for _, transport := range []string{TransportHTTP, TransportSSE} {
		fake := mcptest.New(mcptest.Options{Mode: mcptest.ModeSSE})
		ts := serve(t, fake)
		p, _ := newPool(t, upstream(ts.URL+"/sse", transport))
		ctx := context.Background()
		tools, err := p.ListTools(ctx, "srv1", nil)
		if err != nil || !strings.Contains(toolNames(tools), "echo") {
			t.Fatalf("%s: list over legacy SSE: %v %s", transport, err, toolNames(tools))
		}
		var wg sync.WaitGroup
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				res, err := p.CallTool(ctx, "srv1", "add", args(map[string]any{"a": i, "b": 1}), nil)
				if err != nil || firstText(t, res) != strings.TrimSuffix(strings.TrimSuffix(jsonNum(i+1), ".0"), ".") {
					t.Errorf("add(%d): %+v %v", i, res, err)
				}
			}(i)
		}
		wg.Wait()
		if h := p.Health("srv1"); h.Transport != "sse" || h.Version != "2024-11-05" {
			t.Fatalf("%s: health = %+v", transport, h)
		}
		// The stream dies: the next call re-establishes the session.
		fake.ExpireSessions()
		eventually(t, "call succeeds again after the SSE stream ended", func() bool {
			res, err := p.CallTool(ctx, "srv1", "echo", args(map[string]any{"text": "again"}), nil)
			return err == nil && firstText(t, res) == "echo: again"
		})
		p.Close()
	}
}

func jsonNum(i int) string { b, _ := json.Marshal(i); return string(b) }

func TestModernStatelessUpstream(t *testing.T) {
	fake := mcptest.New(mcptest.Options{Mode: mcptest.ModeModern, PageSize: 4})
	ts := serve(t, fake)
	p, _ := newPool(t, upstream(ts.URL, TransportHTTP))
	ctx := context.Background()
	tools, err := p.ListTools(ctx, "srv1", nil)
	if err != nil || len(tools) != 7 {
		t.Fatalf("modern list: %v (%d tools)", err, len(tools))
	}
	res, err := p.CallTool(ctx, "srv1", "echo", args(map[string]any{"text": "hi"}), nil)
	if err != nil || firstText(t, res) != "echo: hi" {
		t.Fatalf("modern call: %+v %v", res, err)
	}
	if h := p.Health("srv1"); h.Transport != "streamable-http-stateless" || h.Version != VersionModern {
		t.Fatalf("health = %+v", h)
	}
	if w := res.Wire(true); w["resultType"] != "complete" {
		t.Fatalf("modern wire result lacks resultType: %v", w)
	}
}

func TestCooldownAndRecovery(t *testing.T) {
	fake := mcptest.New(mcptest.Options{})
	ts := serve(t, fake)
	p, events := newPool(t, upstream(ts.URL, TransportHTTP))
	ctx := context.Background()
	if _, err := p.CallTool(ctx, "srv1", "echo", args(map[string]any{"text": "a"}), nil); err != nil {
		t.Fatal(err)
	}
	fake.SetDown(true)
	for i := 0; i < 2; i++ {
		if _, err := p.CallTool(ctx, "srv1", "echo", nil, nil); ErrorKind(err) != "http" {
			t.Fatalf("call %d while down: kind=%q err=%v", i, ErrorKind(err), err)
		}
	}
	before := fake.Calls("echo")
	var cd *CooldownError
	if _, err := p.CallTool(ctx, "srv1", "echo", nil, nil); !errors.As(err, &cd) {
		t.Fatalf("expected a cooldown error after 2 failures, got %v", err)
	}
	if fake.Calls("echo") != before {
		t.Fatal("a cooled-down upstream must not be contacted")
	}
	if h := p.Health("srv1"); h.Status != "unhealthy" || h.CooldownUntil.IsZero() {
		t.Fatalf("health during cooldown = %+v", h)
	}
	if len(*events) == 0 || (*events)[0].Kind != "cooldown_start" {
		t.Fatalf("expected a cooldown_start event, got %+v", *events)
	}
	// The cached tool list is still served while the upstream is down.
	if tools, err := p.ListTools(ctx, "srv1", nil); err == nil && len(tools) != 0 {
		t.Log("stale tools served during outage")
	}
	fake.SetDown(false)
	time.Sleep(200 * time.Millisecond)
	res, err := p.CallTool(ctx, "srv1", "echo", args(map[string]any{"text": "back"}), nil)
	if err != nil || firstText(t, res) != "echo: back" {
		t.Fatalf("recovery: %+v %v", res, err)
	}
	if h := p.Health("srv1"); h.Status != "healthy" || h.Fails != 0 {
		t.Fatalf("health after recovery = %+v", h)
	}
}

func TestTimeoutCancellationAndSizeCap(t *testing.T) {
	fake := mcptest.New(mcptest.Options{})
	ts := serve(t, fake)
	up := upstream(ts.URL, TransportHTTP)
	up.CallTimeout, up.MaxResponseBytes, up.AllowedFails = 150*time.Millisecond, 64<<10, 100
	p, _ := newPool(t, up)
	ctx := context.Background()

	start := time.Now()
	_, err := p.CallTool(ctx, "srv1", "slow", args(map[string]any{"ms": 5000}), nil)
	if ErrorKind(err) != "timeout" || time.Since(start) > 2*time.Second {
		t.Fatalf("slow tool: kind=%q err=%v after %v", ErrorKind(err), err, time.Since(start))
	}
	eventually(t, "the upstream is told the request was cancelled", func() bool { return fake.Cancelled() >= 1 })

	// The caller going away is not the upstream's fault.
	cctx, cancel := context.WithCancel(ctx)
	go func() { time.Sleep(30 * time.Millisecond); cancel() }()
	_, err = p.CallTool(cctx, "srv1", "slow", args(map[string]any{"ms": 5000}), nil)
	if ErrorKind(err) != "cancelled" {
		t.Fatalf("cancelled call: kind=%q err=%v", ErrorKind(err), err)
	}
	if h := p.Health("srv1"); h.Fails != 1 {
		t.Fatalf("only the timeout counts as a failure, fails=%d", h.Fails)
	}

	_, err = p.CallTool(ctx, "srv1", "big", args(map[string]any{"bytes": 200 << 10}), nil)
	if ErrorKind(err) != "too_large" {
		t.Fatalf("oversized response: kind=%q err=%v", ErrorKind(err), err)
	}
	res, err := p.CallTool(ctx, "srv1", "big", args(map[string]any{"bytes": 1024}), nil)
	if err != nil || len(firstText(t, res)) != 1024 {
		t.Fatalf("small big: %v", err)
	}
}

func TestCredentialsAndHeaders(t *testing.T) {
	fake := mcptest.New(mcptest.Options{RequireHeader: "Authorization", RequireValue: "Bearer static-secret"})
	ts := serve(t, fake)
	up := upstream(ts.URL, TransportHTTP)
	up.Headers = http.Header{"Authorization": {"Bearer static-secret"}, "X-Team": {"platform"}}
	p, _ := newPool(t, up)
	ctx := context.Background()
	res, err := p.CallTool(ctx, "srv1", "whoami", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := firstText(t, res); !strings.Contains(got, "authorization=Bearer static-secret") || !strings.Contains(got, "x-team=platform") {
		t.Fatalf("static headers not sent: %q", got)
	}
	// A caller-supplied credential replaces the static one; a wrong one is the caller's problem, not an outage.
	for i := 0; i < 5; i++ {
		_, err = p.CallTool(ctx, "srv1", "whoami", nil, http.Header{"Authorization": {"Bearer wrong"}})
		if ErrorKind(err) != "auth" {
			t.Fatalf("wrong caller credential: kind=%q err=%v", ErrorKind(err), err)
		}
	}
	if h := p.Health("srv1"); h.Status != "healthy" {
		t.Fatalf("rejected caller credentials must not cool the upstream down: %+v", h)
	}
	if msg := SafeError(err); strings.Contains(msg, "wrong") || strings.Contains(msg, ts.URL) {
		t.Fatalf("SafeError leaks: %q", msg)
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	var hit bool
	evil := serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	ts := serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL, http.StatusTemporaryRedirect)
	}))
	up := upstream(ts.URL, TransportHTTP)
	up.Headers = http.Header{"X-Api-Key": {"secret"}}
	p, _ := newPool(t, up)
	if _, err := p.ListTools(context.Background(), "srv1", nil); err == nil {
		t.Fatal("expected an error for a redirecting upstream")
	}
	if hit {
		t.Fatal("the redirect target was contacted (credentials would have followed)")
	}
}

func TestDialGuardAndURLPolicy(t *testing.T) {
	fake := mcptest.New(mcptest.Options{})
	ts := serve(t, fake) // 127.0.0.1
	up := upstream(ts.URL, TransportHTTP)
	up.Policy = GuardPolicy{AllowPrivate: true} // loopback not allowed
	p, _ := newPool(t, up)
	_, err := p.ListTools(context.Background(), "srv1", nil)
	if err == nil || !strings.Contains(err.Error(), "拒绝连接") {
		t.Fatalf("the dial-time guard should refuse loopback, got %v", err)
	}
	if fake.Inits() != 0 {
		t.Fatal("the guarded upstream was contacted")
	}

	orig := lookupHost
	lookupHost = func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "rebind.test":
			return []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("127.0.0.1")}, nil
		case "internal.test":
			return []netip.Addr{netip.MustParseAddr("10.1.2.3")}, nil
		case "public.test":
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		}
		return nil, errors.New("no such host")
	}
	defer func() { lookupHost = orig }()
	def := GuardPolicy{AllowPrivate: true}
	strict := GuardPolicy{}
	cases := []struct {
		url    string
		policy GuardPolicy
		ok     bool
	}{
		{"https://public.test/mcp", strict, true},
		{"https://unresolvable.test/mcp", strict, true}, // enforced at dial time
		{"http://127.0.0.1:9000/mcp", def, false},
		{"http://127.0.0.1:9000/mcp", TrustedPolicy, true},
		{"http://localhost:9000/mcp", def, false},
		{"http://[::1]:9000/mcp", def, false},
		{"http://[::ffff:127.0.0.1]/mcp", def, false},
		{"http://[64:ff9b::7f00:1]/mcp", def, false},
		{"http://rebind.test/mcp", def, false},
		{"http://internal.test/mcp", def, true},
		{"http://internal.test/mcp", strict, false},
		{"http://10.0.0.8/mcp", strict, false},
		{"http://169.254.169.254/latest/meta-data/", TrustedPolicy, false},
		{"http://100.100.100.200/", TrustedPolicy, false},
		{"http://[fe80::1]/mcp", TrustedPolicy, false},
		{"http://0.0.0.0/mcp", TrustedPolicy, false},
		{"file:///etc/passwd", TrustedPolicy, false},
		{"https://user:pw@public.test/mcp", TrustedPolicy, false},
		{"https://public.test/mcp#frag", TrustedPolicy, false},
	}
	for _, c := range cases {
		if err := c.policy.CheckURL(c.url); (err == nil) != c.ok {
			t.Errorf("CheckURL(%s, %+v) = %v, want ok=%v", c.url, c.policy, err, c.ok)
		}
	}
}

func TestResolveEndpointStaysOnOrigin(t *testing.T) {
	cases := []struct {
		ref string
		ok  bool
	}{
		{"/messages?sessionId=1", true},
		{"messages?sessionId=1", true},
		{"https://mcp.example.com/messages", true},
		{"https://evil.example.net/messages", false},
		{"http://mcp.example.com/messages", false}, // scheme downgrade
		{"//169.254.169.254/latest", false},
		{"https://mcp.example.com:8443/x", false},
	}
	for _, c := range cases {
		if _, ok := resolveEndpoint("https://mcp.example.com/sse", c.ref); ok != c.ok {
			t.Errorf("resolveEndpoint(%q) ok=%v, want %v", c.ref, ok, c.ok)
		}
	}
}

func TestSessionSigner(t *testing.T) {
	mac := func(b []byte) []byte {
		m := hmac.New(sha256.New, []byte("test-key"))
		m.Write(b)
		return m.Sum(nil)
	}
	s := NewSessionSigner(mac, time.Hour)
	now := time.Now()
	tok := s.Issue("key-a", "2025-06-18", now)
	if !ValidSessionID(tok) {
		t.Fatalf("session id is not visible ASCII: %q", tok)
	}
	if v, ok := s.Verify(tok, "key-a", now); !ok || v != "2025-06-18" {
		t.Fatalf("verify own token: %q %v", v, ok)
	}
	if _, ok := s.Verify(tok, "key-b", now); ok {
		t.Fatal("a session must be bound to the credential that created it")
	}
	if _, ok := s.Verify(tok, "key-a", now.Add(2*time.Hour)); ok {
		t.Fatal("an expired session must be refused")
	}
	if _, ok := s.Verify(tok[:len(tok)-2]+"zz", "key-a", now); ok {
		t.Fatal("a tampered session must be refused")
	}
	if !s.Revoke(tok, "key-a", now) {
		t.Fatal("revoke failed")
	}
	if _, ok := s.Verify(tok, "key-a", now); ok {
		t.Fatal("a revoked session must be refused")
	}
}

func TestSetKeepsUnchangedServers(t *testing.T) {
	fake := mcptest.New(mcptest.Options{})
	ts := serve(t, fake)
	p, _ := newPool(t, upstream(ts.URL, TransportHTTP))
	ctx := context.Background()
	if _, err := p.ListTools(ctx, "srv1", nil); err != nil {
		t.Fatal(err)
	}
	p.Set([]*Upstream{upstream(ts.URL, TransportHTTP)}) // identical definition
	if _, err := p.ListTools(ctx, "srv1", nil); err != nil || fake.Inits() != 1 {
		t.Fatalf("an unchanged server should keep its session: inits=%d err=%v", fake.Inits(), err)
	}
	changed := upstream(ts.URL, TransportHTTP)
	changed.Headers = http.Header{"X-New": {"1"}}
	p.Set([]*Upstream{changed})
	if _, err := p.ListTools(ctx, "srv1", nil); err != nil || fake.Inits() != 2 {
		t.Fatalf("a changed server should start over: inits=%d err=%v", fake.Inits(), err)
	}
	eventually(t, "the old session is terminated with DELETE", func() bool { return fake.Deletes() >= 1 })
	p.Set(nil)
	if _, err := p.ListTools(ctx, "srv1", nil); !errors.Is(err, ErrUnknownServer) {
		t.Fatalf("removed server: %v", err)
	}
}
