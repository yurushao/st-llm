package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"stllm/internal/core"
	"stllm/internal/mockllm"
	"stllm/internal/ws"
)

const realtimeModels = `
  - model_name: rt
    params: { model: openai/gpt-realtime-mock, api_base: %[1]s/v1, api_key: rt-key }
    model_info: { mode: realtime, input_cost_per_mtok: 4, output_cost_per_mtok: 16, cache_read_cost_per_mtok: 0.4, audio_input_cost_per_mtok: 32, audio_output_cost_per_mtok: 64, audio_cache_read_cost_per_mtok: 0.4, currency: USD }
  - model_name: rt-azure
    params: { model: azure/rt-deploy, api_base: %[1]s, api_key: rt-azure-key }
    model_info: { mode: realtime }
  - model_name: rt-401
    params: { model: openai/gpt-realtime-mock, api_base: %[1]s/v1, api_key: fail-401 }
    model_info: { mode: realtime }
  - model_name: rt-lb
    params: { model: openai/gpt-realtime-mock, api_base: %[1]s/v1, api_key: fail-503 }
    model_info: { mode: realtime }
  - model_name: rt-lb
    params: { model: openai/gpt-realtime-mock, api_base: %[1]s/v1, api_key: rt-lb-good }
    model_info: { mode: realtime }
`

func newRealtimeHarness(t *testing.T, extra string) *harness {
	t.Helper()
	return newHarnessWith(t, realtimeModels, extra)
}

// newHarnessWith is newHarness with more model_list entries (a template taking the mock's URL as %[1]s).
func newHarnessWith(t *testing.T, models, extra string) *harness {
	t.Helper()
	mock := mockllm.New()
	up := httptest.NewServer(mock.Handler())
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	cfg := fmt.Sprintf(baseConfig, up.URL, dir) + strings.TrimPrefix(fmt.Sprintf(models, up.URL), "\n") + extra
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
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

// rtClient is a test WebSocket client of the gateway.
type rtClient struct {
	t    *testing.T
	conn *ws.Conn
}

func wsURL(base, path string) string { return "ws" + strings.TrimPrefix(base, "http") + path }

func (h *harness) rtDial(path, key string, opts ...func(*ws.DialOptions)) (*rtClient, *http.Response, error) {
	o := ws.DialOptions{Header: http.Header{}, HandshakeTimeout: 5 * time.Second}
	if key != "" {
		o.Header.Set("Authorization", "Bearer "+key)
	}
	for _, f := range opts {
		f(&o)
	}
	c, resp, err := ws.Dial(context.Background(), wsURL(h.gw.URL, path), o)
	if err != nil {
		return nil, resp, err
	}
	h.t.Cleanup(func() { _ = c.Close() })
	return &rtClient{t: h.t, conn: c}, resp, nil
}

func (c *rtClient) send(v any) {
	c.t.Helper()
	b, _ := json.Marshal(v)
	if err := c.conn.WriteMessage(ws.OpText, b); err != nil {
		c.t.Fatalf("send: %v", err)
	}
}

// next reads events until one of the wanted type arrives.
func (c *rtClient) next(typ string) map[string]any {
	c.t.Helper()
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		_, data, err := c.conn.ReadMessage()
		if err != nil {
			c.t.Fatalf("waiting for %s: %v", typ, err)
		}
		var ev map[string]any
		if json.Unmarshal(data, &ev) != nil {
			c.t.Fatalf("not JSON: %.200s", data)
		}
		if ev["type"] == typ {
			return ev
		}
	}
}

// closeErr reads until the connection ends and returns how.
func (c *rtClient) closeErr() error {
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		if _, _, err := c.conn.ReadMessage(); err != nil {
			return err
		}
	}
}

func (c *rtClient) say(text string) map[string]any {
	c.t.Helper()
	c.send(map[string]any{"type": "conversation.item.create", "item": map[string]any{"type": "message", "role": "user",
		"content": []any{map[string]any{"type": "input_text", "text": text}}}})
	c.send(map[string]any{"type": "response.create"})
	return c.next("response.done")
}

func wantClose(t *testing.T, err error, code int) *ws.CloseError {
	t.Helper()
	var ce *ws.CloseError
	if !errors.As(err, &ce) || ce.Code != code {
		t.Fatalf("want close code %d, got %v", code, err)
	}
	return ce
}

func (h *harness) logs(query string) []map[string]any {
	h.t.Helper()
	r := h.do("GET", "/spend/logs?"+query, masterKey, nil)
	var rows []map[string]any
	if err := json.Unmarshal(r.Body, &rows); err != nil {
		h.t.Fatalf("spend logs: %d %s", r.Status, r.Body)
	}
	return rows
}

func TestRealtimeWebSocketSessionIsMeteredPerResponse(t *testing.T) {
	h := newRealtimeHarness(t, "")
	key, hash := h.genKey(map[string]any{"models": []string{"rt"}})
	c, _, err := h.rtDial("/v1/realtime?model=rt", key)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if ev := c.next("session.created"); ev["session"].(map[string]any)["model"] != "gpt-realtime-mock" {
		t.Fatalf("the provider must see the upstream model: %v", ev)
	}
	// in=100 (60 audio, 20 cached of which 10 audio), out=50 (30 audio)
	done := c.say("hello __usage:100,50,60,30,20,10__")
	usage := done["response"].(map[string]any)["usage"].(map[string]any)
	if usage["input_tokens"].(float64) != 100 || usage["output_tokens"].(float64) != 50 {
		t.Fatalf("usage relayed unchanged: %v", usage)
	}
	c.say("second")
	_ = c.conn.WriteClose(ws.CloseNormal, "bye")
	wantClose(t, c.closeErr(), ws.CloseNormal)

	// Credentials: the provider saw the deployment's key, never the gateway key.
	hs := h.mock.RealtimeHandshakes()
	if len(hs) != 1 || hs[0].Authorization != "Bearer rt-key" || !strings.Contains(hs[0].Query, "model=gpt-realtime-mock") {
		t.Fatalf("upstream handshake: %+v", hs)
	}
	var rows []map[string]any
	eventually(t, "two response rows and the session row", func() bool {
		rows = h.logs("api_key=" + hash)
		return len(rows) == 3
	})
	var session map[string]any
	var first map[string]any
	for _, r := range rows {
		switch {
		case r["total_tokens"].(float64) == 0:
			session = r
		case r["prompt_tokens"].(float64) == 100:
			first = r
		}
	}
	if session == nil || first == nil {
		t.Fatalf("rows: %v", rows)
	}
	// uncached text 30 @4, uncached audio 50 @32, cached text 10 @0.4, cached audio 10 @0.4, out text 20 @16, out audio 30 @64 (USD/Mtok) x 7.2
	want := (30*4 + 50*32 + 10*0.4 + 10*0.4 + 20*16 + 30*64) / 1e6 * 7.2
	if got := first["spend"].(float64); got < want*0.999999 || got > want*1.000001 {
		t.Fatalf("response cost %v, want %v", got, want)
	}
	cb := first["metadata"].(map[string]any)["cost_breakdown"].(map[string]any)
	if cb["audio_output_cost"].(float64) <= 0 || cb["total_cost"].(float64) != first["spend"].(float64) {
		t.Fatalf("cost breakdown: %v", cb)
	}
	if first["session_id"] != session["gateway_request_id"] || first["endpoint"] != core.EndpointRealtime {
		t.Fatalf("response row must point at the session row: %v / %v", first, session)
	}
	if !strings.HasPrefix(first["request_id"].(string), "resp_mock") {
		t.Fatalf("response row is found by the provider's response id: %v", first["request_id"])
	}
	if ri, _ := session["route_info"].(string); !strings.Contains(ri, "responses=2") || !strings.Contains(ri, "close=1000") {
		t.Fatalf("session summary: %q", ri)
	}
	if session["spend"].(float64) != 0 || session["status"] != "success" {
		t.Fatalf("session row: %v", session)
	}
	// The key was charged for both responses.
	info := h.do("GET", "/key/info?key="+key, masterKey, nil).JSON(t)["info"].(map[string]any)
	if info["spend"].(float64) < want {
		t.Fatalf("key spend %v < %v", info["spend"], want)
	}
	if n := h.app.realtimeSessionCount(); n != 0 {
		t.Fatalf("%d sessions still registered", n)
	}
}

func TestRealtimeAuthMatrix(t *testing.T) {
	h := newRealtimeHarness(t, "\nserver:\n  cors_origins: [\"https://app.example\"]\n")
	key, _ := h.genKey(map[string]any{"models": []string{"rt", "rt-azure"}})
	other, _ := h.genKey(map[string]any{"models": []string{"chat-ok"}})

	status := func(path, k string, opts ...func(*ws.DialOptions)) int {
		t.Helper()
		_, resp, err := h.rtDial(path, k, opts...)
		if err == nil {
			return 101
		}
		if resp == nil {
			t.Fatalf("%s: %v", path, err)
		}
		return resp.StatusCode
	}
	origin := func(o string) func(*ws.DialOptions) { return func(d *ws.DialOptions) { d.Header.Set("Origin", o) } }
	proto := func(p ...string) func(*ws.DialOptions) { return func(d *ws.DialOptions) { d.Subprotocols = p } }

	for _, tc := range []struct {
		name, path, key string
		opts            []func(*ws.DialOptions)
		want            int
	}{
		{"no credential", "/v1/realtime?model=rt", "", nil, 401},
		{"unknown key", "/v1/realtime?model=rt", "sk-nope", nil, 401},
		{"forged session token", "/v1/realtime?model=rt", "ek_stllm_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", nil, 401},
		{"key without access to the model", "/v1/realtime?model=rt", other, nil, 403},
		{"missing model", "/v1/realtime", key, nil, 400},
		{"unknown model", "/v1/realtime?model=nope", masterKey, nil, 400},
		{"chat model is not a realtime upstream", "/v1/realtime?model=claude", masterKey, nil, 503},
		{"embedding model is refused by the endpoint gate", "/v1/realtime?model=embed", masterKey, nil, 400},
		{"realtime model on chat is refused too (checked below)", "/v1/realtime?model=rt", key, nil, 101},
		{"foreign origin", "/v1/realtime?model=rt", key, []func(*ws.DialOptions){origin("https://evil.example")}, 403},
		{"allowed origin", "/v1/realtime?model=rt", key, []func(*ws.DialOptions){origin("https://app.example")}, 101},
		{"key in the browser subprotocol", "/v1/realtime?model=rt", "", []func(*ws.DialOptions){proto("realtime", "openai-insecure-api-key."+key)}, 101},
		{"bad key in the subprotocol", "/v1/realtime?model=rt", "", []func(*ws.DialOptions){proto("realtime", "openai-insecure-api-key.sk-nope")}, 401},
		{"path without /v1", "/realtime?model=rt", key, nil, 101},
		{"azure-style path and upstream", "/openai/v1/realtime?model=rt-azure", key, nil, 101},
		{"upstream rejects its credential", "/v1/realtime?model=rt-401", masterKey, nil, 401},
		{"router retries another deployment", "/v1/realtime?model=rt-lb", masterKey, nil, 101},
	} {
		if got := status(tc.path, tc.key, tc.opts...); got != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, got, tc.want)
		}
	}
	// The subprotocol the gateway selected is "realtime": the credential entry is never echoed.
	c, _, err := h.rtDial("/v1/realtime?model=rt", "", proto("realtime", "openai-insecure-api-key."+key, "openai-beta.realtime-v1"))
	if err != nil {
		t.Fatal(err)
	}
	if c.conn.Subprotocol() != "realtime" {
		t.Fatalf("selected subprotocol %q", c.conn.Subprotocol())
	}
	// Nothing of the client's credential reached the provider, in any header.
	for _, hs := range h.mock.RealtimeHandshakes() {
		joined := hs.Authorization + hs.APIKey + strings.Join(hs.Subprotocols, ",") + hs.Query
		if strings.Contains(joined, key) || strings.Contains(joined, masterKey) {
			t.Fatalf("a gateway credential reached the provider: %+v", hs)
		}
		if hs.Path == "/openai/v1/realtime" && (hs.APIKey != "rt-azure-key" || !strings.Contains(hs.Query, "model=rt-deploy")) {
			t.Fatalf("azure upstream handshake: %+v", hs)
		}
	}
	last := h.mock.RealtimeHandshakes()
	if last[len(last)-1].Beta != "realtime=v1" {
		t.Fatalf("the beta subprotocol must become the OpenAI-Beta header: %+v", last[len(last)-1])
	}
	// A plain GET (no upgrade) is told what the route is, after authentication.
	if r := h.do("GET", "/v1/realtime?model=rt", key, nil); r.Status != http.StatusUpgradeRequired {
		t.Fatalf("plain GET: %d %s", r.Status, r.Body)
	}
	if r := h.do("GET", "/v1/realtime?model=rt", "", nil); r.Status != 401 {
		t.Fatalf("plain GET without a key: %d", r.Status)
	}
	// The endpoint gate works in the other direction as well: a realtime-only model does not serve chat.
	r := h.do("POST", "/v1/chat/completions", masterKey, chatBody("rt", "hi"))
	if r.Status != 400 || !strings.Contains(string(r.Body), "/v1/chat/completions is not supported by model=rt. Supported endpoints: /v1/realtime") {
		t.Fatalf("chat on a realtime model: %d %s", r.Status, r.Body)
	}
}

func TestRealtimeBudgetCutsSessionOff(t *testing.T) {
	h := newRealtimeHarness(t, "\nrealtime:\n  budget_check_interval: 1s\n")
	// One response of 1M audio output tokens costs 64 USD: far beyond the budget.
	key, _ := h.genKey(map[string]any{"models": []string{"rt"}, "max_budget": 1.0})
	c, _, err := h.rtDial("/v1/realtime?model=rt", key)
	if err != nil {
		t.Fatal(err)
	}
	c.next("session.created")
	c.send(map[string]any{"type": "conversation.item.create", "item": map[string]any{"type": "message", "role": "user",
		"content": []any{map[string]any{"type": "input_text", "text": "__usage:10,1000000,0,1000000,0,0__"}}}})
	c.send(map[string]any{"type": "response.create"})
	c.next("response.done") // the response that exhausts the budget is still delivered
	ev := c.next("error")
	if e := ev["error"].(map[string]any); e["code"] != core.CodeBudgetExceeded {
		t.Fatalf("error event: %v", ev)
	}
	ce := wantClose(t, c.closeErr(), ws.ClosePolicyViolation)
	if ce.Reason != core.CodeBudgetExceeded {
		t.Fatalf("close reason %q", ce.Reason)
	}
	// And the next session is refused before the upgrade.
	if _, resp, err := h.rtDial("/v1/realtime?model=rt", key); err == nil || resp == nil || resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("a session on an exhausted budget: %v %v", resp, err)
	}
}

func TestRealtimeRevokedKeyClosesSession(t *testing.T) {
	h := newRealtimeHarness(t, "\nrealtime:\n  budget_check_interval: 1s\n")
	key, _ := h.genKey(map[string]any{"models": []string{"rt"}})
	c, _, err := h.rtDial("/v1/realtime?model=rt", key)
	if err != nil {
		t.Fatal(err)
	}
	c.next("session.created")
	c.say("still fine")
	if r := h.do("POST", "/key/block", masterKey, map[string]any{"key": key}); r.Status != 200 {
		t.Fatalf("block: %d %s", r.Status, r.Body)
	}
	c.next("error")
	wantClose(t, c.closeErr(), ws.ClosePolicyViolation)
}

func TestRealtimeRateLimitCountsSessions(t *testing.T) {
	h := newRealtimeHarness(t, "")
	key, _ := h.genKey(map[string]any{"models": []string{"rt"}, "max_parallel_requests": 1})
	c, _, err := h.rtDial("/v1/realtime?model=rt", key)
	if err != nil {
		t.Fatal(err)
	}
	c.next("session.created")
	if _, resp, err := h.rtDial("/v1/realtime?model=rt", key); err == nil || resp == nil || resp.StatusCode != 429 {
		t.Fatalf("second parallel session: %v %v", resp, err)
	}
	_ = c.conn.WriteClose(ws.CloseNormal, "")
	_ = c.closeErr()
	eventually(t, "the slot is free again", func() bool {
		c2, _, err := h.rtDial("/v1/realtime?model=rt", key)
		if err != nil {
			return false
		}
		_ = c2.conn.Close()
		return true
	})
	// RPM: one upgrade is one request.
	rpmKey, _ := h.genKey(map[string]any{"models": []string{"rt"}, "rpm_limit": 2})
	for i := 0; i < 2; i++ {
		ci, _, err := h.rtDial("/v1/realtime?model=rt", rpmKey)
		if err != nil {
			t.Fatalf("session %d: %v", i, err)
		}
		_ = ci.conn.Close()
	}
	if _, resp, err := h.rtDial("/v1/realtime?model=rt", rpmKey); err == nil || resp == nil || resp.StatusCode != 429 {
		t.Fatalf("third session within the minute: %v %v", resp, err)
	}
}

func TestRealtimeGuardrailsOnClientText(t *testing.T) {
	h := newRealtimeHarness(t, `
guardrails:
  - { name: words, type: keyword, stage: input, action: block, keywords: [forbidden-word] }
  - { name: pii, type: pii, stage: input, action: mask, entities: [phone] }
`)
	key, _ := h.genKey(map[string]any{"models": []string{"rt"}})
	c, _, err := h.rtDial("/v1/realtime?model=rt", key)
	if err != nil {
		t.Fatal(err)
	}
	c.next("session.created")
	// Blocked: the event is not forwarded, the client gets an error event naming it, the session lives on.
	c.send(map[string]any{"type": "conversation.item.create", "event_id": "evt_1", "item": map[string]any{"type": "message", "role": "user",
		"content": []any{map[string]any{"type": "input_text", "text": "say the forbidden-word"}}}})
	ev := c.next("error")
	if e := ev["error"].(map[string]any); e["code"] != core.CodeContentPolicy || e["event_id"] != "evt_1" {
		t.Fatalf("error event: %v", ev)
	}
	// Masked: the provider receives the rewritten text.
	done := c.say("我的手机号是 13812345678")
	out := done["response"].(map[string]any)["output"].([]any)[0].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if strings.Contains(out, "13812345678") || strings.Contains(out, "forbidden-word") {
		t.Fatalf("the provider saw unmasked or blocked text: %q", out)
	}
	// Instructions are inspected as well.
	c.send(map[string]any{"type": "session.update", "session": map[string]any{"type": "realtime", "instructions": "use the forbidden-word"}})
	c.next("error")
	if sess := h.mock.LastBody("/realtime:session.update"); sess != nil {
		t.Fatalf("a blocked session.update reached the provider: %v", sess)
	}
	// Audio is relayed untouched.
	c.send(map[string]any{"type": "input_audio_buffer.append", "audio": strings.Repeat("QUJD", 500)})
	c.send(map[string]any{"type": "input_audio_buffer.commit"})
	c.next("conversation.item.input_audio_transcription.completed")
}

func TestRealtimeUpstreamMisbehaviour(t *testing.T) {
	h := newRealtimeHarness(t, "\nrealtime:\n  max_message_kb: 64\n")
	open := func(t *testing.T) *rtClient {
		t.Helper()
		c, _, err := h.rtDial("/v1/realtime?model=rt", masterKey)
		if err != nil {
			t.Fatal(err)
		}
		c.next("session.created")
		t.Cleanup(func() { _ = c.conn.Close() })
		return c
	}
	ask := func(c *rtClient, text string) {
		c.send(map[string]any{"type": "conversation.item.create", "item": map[string]any{"type": "message", "role": "user",
			"content": []any{map[string]any{"type": "input_text", "text": text}}}})
		c.send(map[string]any{"type": "response.create"})
	}
	t.Run("fragmented message with an interleaved ping is reassembled and metered", func(t *testing.T) {
		c := open(t)
		ask(c, "__fragment__ __usage:7,5,0,0,0,0__")
		done := c.next("response.done")
		if done["response"].(map[string]any)["usage"].(map[string]any)["input_tokens"].(float64) != 7 {
			t.Fatalf("reassembled event: %v", done)
		}
	})
	t.Run("abrupt upstream close ends the session with 1011", func(t *testing.T) {
		c := open(t)
		ask(c, "__abrupt__")
		wantClose(t, c.closeErr(), ws.CloseInternalError)
	})
	t.Run("upstream close code is relayed", func(t *testing.T) {
		c := open(t)
		ask(c, "__close:4003__")
		wantClose(t, c.closeErr(), 4003)
	})
	t.Run("oversized upstream message is rejected with 1009", func(t *testing.T) {
		c := open(t)
		ask(c, "__big:200__")
		wantClose(t, c.closeErr(), ws.CloseMessageTooBig)
	})
	t.Run("masked server frame is a protocol error", func(t *testing.T) {
		c := open(t)
		ask(c, "__masked__")
		wantClose(t, c.closeErr(), ws.CloseInternalError)
	})
	t.Run("oversized client message closes the session with 1009", func(t *testing.T) {
		c := open(t)
		_ = c.conn.WriteMessage(ws.OpText, []byte(`{"type":"input_audio_buffer.append","audio":"`+strings.Repeat("A", 100<<10)+`"}`))
		wantClose(t, c.closeErr(), ws.CloseMessageTooBig)
	})
	t.Run("binary and large messages below the limit pass", func(t *testing.T) {
		c := open(t)
		c.send(map[string]any{"type": "input_audio_buffer.append", "audio": strings.Repeat("A", 40<<10)})
		c.send(map[string]any{"type": "input_audio_buffer.commit"})
		c.next("input_audio_buffer.committed")
	})
	eventually(t, "every session is recorded and released", func() bool { return h.app.realtimeSessionCount() == 0 })
}

func TestRealtimeIdleAndMaxDuration(t *testing.T) {
	h := newRealtimeHarness(t, "\nrealtime:\n  idle_timeout: 300ms\n  ping_interval: 50ms\n")
	c, _, err := h.rtDial("/v1/realtime?model=rt", masterKey)
	if err != nil {
		t.Fatal(err)
	}
	c.next("session.created")
	start := time.Now()
	ce := wantClose(t, c.closeErr(), ws.CloseGoingAway)
	if ce.Reason != "idle timeout" || time.Since(start) > 3*time.Second {
		t.Fatalf("idle close: %+v after %v", ce, time.Since(start))
	}
	h2 := newRealtimeHarness(t, "\nrealtime:\n  max_session_duration: 300ms\n")
	c2, _, err := h2.rtDial("/v1/realtime?model=rt", masterKey)
	if err != nil {
		t.Fatal(err)
	}
	c2.next("session.created")
	stop := make(chan struct{})
	go func() { // keep the session busy: only the total limit can end it
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			case <-time.After(40 * time.Millisecond):
				_ = c2.conn.WriteMessage(ws.OpText, []byte(`{"type":"input_audio_buffer.clear"}`))
			}
		}
	}()
	ce = wantClose(t, c2.closeErr(), ws.CloseGoingAway)
	close(stop)
	if ce.Reason != "maximum session duration reached" {
		t.Fatalf("max duration close: %+v", ce)
	}
}

func TestRealtimeShutdownClosesSessions(t *testing.T) {
	h := newRealtimeHarness(t, "")
	c, _, err := h.rtDial("/v1/realtime?model=rt", masterKey)
	if err != nil {
		t.Fatal(err)
	}
	c.next("session.created")
	c.say("one")
	done := make(chan struct{})
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		h.app.shutdownRealtime(ctx)
		close(done)
	}()
	wantClose(t, c.closeErr(), ws.CloseGoingAway)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown did not wait for the session to be recorded")
	}
	if _, resp, err := h.rtDial("/v1/realtime?model=rt", masterKey); err == nil || resp == nil || resp.StatusCode != 503 {
		t.Fatalf("a session during shutdown: %v %v", resp, err)
	}
}

func TestRealtimeNoGoroutineLeak(t *testing.T) {
	h := newRealtimeHarness(t, "")
	key, _ := h.genKey(map[string]any{"models": []string{"rt"}})
	cycle := func(i int) {
		c, _, err := ws.Dial(context.Background(), wsURL(h.gw.URL, "/v1/realtime?model=rt"), ws.DialOptions{Header: http.Header{"Authorization": {"Bearer " + key}}})
		if err != nil {
			t.Errorf("dial %d: %v", i, err)
			return
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, _, err := c.ReadMessage(); err != nil { // session.created
			t.Errorf("cycle %d: %v", i, err)
			return
		}
		switch i % 3 {
		case 0: // clean close handshake
			_ = c.WriteClose(ws.CloseNormal, "")
			for {
				if _, _, err := c.ReadMessage(); err != nil {
					break
				}
			}
		case 1: // the client just vanishes
		case 2: // the provider drops the connection mid-response
			_ = c.WriteMessage(ws.OpText, []byte(`{"type":"conversation.item.create","item":{"type":"message","role":"user","content":[{"type":"input_text","text":"__abrupt__"}]}}`))
			_ = c.WriteMessage(ws.OpText, []byte(`{"type":"response.create"}`))
			for {
				if _, _, err := c.ReadMessage(); err != nil {
					break
				}
			}
		}
	}
	for i := 0; i < 10; i++ { // warm up: connection pools, lazily started goroutines
		cycle(i)
	}
	eventually(t, "warm-up sessions gone", func() bool { return h.app.realtimeSessionCount() == 0 })
	time.Sleep(400 * time.Millisecond)
	before := runtime.NumGoroutine()
	var wg sync.WaitGroup
	sem := make(chan struct{}, 16)
	for i := 0; i < 300; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			cycle(i)
		}(i)
	}
	wg.Wait()
	eventually(t, "all sessions released", func() bool { return h.app.realtimeSessionCount() == 0 })
	deadline := time.Now().Add(10 * time.Second)
	for {
		runtime.GC()
		after := runtime.NumGoroutine()
		if after <= before+5 {
			break
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			t.Fatalf("goroutines: %d before, %d after 300 sessions\n%s", before, after, buf[:runtime.Stack(buf, true)])
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// ---------- HTTP: client secrets and WebRTC calls ----------

func TestRealtimeClientSecretIsAGatewayToken(t *testing.T) {
	h := newRealtimeHarness(t, "\nrealtime:\n  budget_check_interval: 1s\n")
	key, hash := h.genKey(map[string]any{"models": []string{"rt"}})
	body := map[string]any{"model": "rt", "expires_after": map[string]any{"anchor": "created_at", "seconds": 600},
		"session": map[string]any{"type": "realtime", "model": "rt", "instructions": nil,
			"audio": map[string]any{"input": map[string]any{"turn_detection": nil}}}}

	if r := h.do("POST", "/v1/realtime/client_secrets", "", body); r.Status != 401 {
		t.Fatalf("no key: %d", r.Status)
	}
	if r := h.do("POST", "/v1/realtime/calls", "", nil); r.Status != 401 {
		t.Fatalf("calls without a credential: %d %s", r.Status, r.Body)
	}
	r := h.do("POST", "/v1/realtime/client_secrets", key, body)
	if r.Status != 200 {
		t.Fatalf("mint: %d %s", r.Status, r.Body)
	}
	doc := r.JSON(t)
	token, _ := doc["value"].(string)
	if !strings.HasPrefix(token, rtTokenPrefix) || strings.Contains(string(r.Body), "ek_mock_") {
		t.Fatalf("the client must get a gateway token, never the provider's secret: %s", r.Body)
	}
	// The provider got the upstream model inside the session, no top-level model, the top-level null dropped
	// and the nested null kept.
	up := h.mock.LastBody("/realtime/client_secrets")
	sess := up["session"].(map[string]any)
	if _, has := up["model"]; has || sess["model"] != "gpt-realtime-mock" {
		t.Fatalf("upstream body: %v", up)
	}
	if _, has := sess["instructions"]; has {
		t.Fatalf("top-level null must be dropped: %v", sess)
	}
	if in := sess["audio"].(map[string]any)["input"].(map[string]any); in["turn_detection"] != nil || len(in) != 1 {
		t.Fatalf("nested null must be kept: %v", sess)
	}
	// The token cannot mint, list or chat: it is not a key.
	if r := h.do("POST", "/v1/chat/completions", token, chatBody("chat-ok", "hi")); r.Status != 401 {
		t.Fatalf("token on chat: %d", r.Status)
	}
	if r := h.do("POST", "/v1/realtime/client_secrets", token, body); r.Status != 401 {
		t.Fatalf("token minting a token: %d", r.Status)
	}
	// A tampered token is refused.
	if r := h.do("POST", "/v1/realtime/calls", token[:len(token)-2]+"zz", "v=0\r\n", "Content-Type", "application/sdp"); r.Status != 401 {
		t.Fatalf("tampered token: %d %s", r.Status, r.Body)
	}

	// WebSocket with the token (browser form): the provider sees ITS ephemeral secret, on the minting deployment.
	c, _, err := h.rtDial("/v1/realtime", "", func(d *ws.DialOptions) { d.Subprotocols = []string{"realtime", rtCredentialSub + token} })
	if err != nil {
		t.Fatalf("dial with token: %v", err)
	}
	c.next("session.created")
	hs := h.mock.RealtimeHandshakes()
	if got := hs[len(hs)-1].Authorization; !strings.HasPrefix(got, "Bearer ek_mock_") {
		t.Fatalf("upstream credential for a token session: %q", got)
	}
	c.say("__usage:10,10,0,0,0,0__")
	// The session is billed to the key that minted the token.
	eventually(t, "token session billed to the minting key", func() bool {
		for _, row := range h.logs("api_key=" + hash) {
			if row["total_tokens"].(float64) == 20 {
				return true
			}
		}
		return false
	})
	// The token is bound to its model.
	if _, resp, err := h.rtDial("/v1/realtime?model=rt-lb", "", func(d *ws.DialOptions) { d.Subprotocols = []string{rtCredentialSub + token} }); err == nil || resp == nil || resp.StatusCode != 403 {
		t.Fatalf("token on another model: %v %v", resp, err)
	}
	// Revoking the key kills the live token session and the token.
	if r := h.do("POST", "/key/delete", masterKey, map[string]any{"keys": []string{key}}); r.Status != 200 {
		t.Fatalf("delete key: %d %s", r.Status, r.Body)
	}
	wantClose(t, c.closeErr(), ws.ClosePolicyViolation)
	if _, resp, err := h.rtDial("/v1/realtime", token); err == nil || resp == nil || resp.StatusCode != 401 {
		t.Fatalf("token of a deleted key: %v %v", resp, err)
	}
	if r := h.do("POST", "/v1/realtime/calls", token, "v=0\r\n", "Content-Type", "application/sdp"); r.Status != 401 || !strings.Contains(string(r.Body), "can no longer be used") {
		t.Fatalf("call with the token of a deleted key: %d %s", r.Status, r.Body)
	}
}

func TestRealtimeLegacySessionsAndTranscription(t *testing.T) {
	h := newRealtimeHarness(t, "")
	r := h.do("POST", "/v1/realtime/sessions", masterKey, map[string]any{"model": "rt", "voice": "alloy"})
	if r.Status != 200 {
		t.Fatalf("sessions: %d %s", r.Status, r.Body)
	}
	cs := r.JSON(t)["client_secret"].(map[string]any)
	if !strings.HasPrefix(cs["value"].(string), rtTokenPrefix) || strings.Contains(string(r.Body), "ek_mock_") {
		t.Fatalf("legacy session secret: %s", r.Body)
	}
	if up := h.mock.LastBody("/realtime/sessions"); up["model"] != "gpt-realtime-mock" || up["voice"] != "alloy" {
		t.Fatalf("upstream body: %v", up)
	}
	r = h.do("POST", "/v1/realtime/client_secrets", masterKey, map[string]any{"session": map[string]any{"type": "transcription",
		"audio": map[string]any{"input": map[string]any{"transcription": map[string]any{"model": "rt"}}}}})
	if r.Status != 200 {
		t.Fatalf("transcription secret: %d %s", r.Status, r.Body)
	}
	sess := r.JSON(t)["session"].(map[string]any)
	if m := sess["audio"].(map[string]any)["input"].(map[string]any)["transcription"].(map[string]any)["model"]; m != "gpt-realtime-mock" || sess["type"] != "transcription" {
		t.Fatalf("transcription session: %v", sess)
	}
	r = h.do("POST", "/v1/realtime/client_secrets", masterKey, map[string]any{"model": "rt", "session": map[string]any{"type": "translation", "model": "rt"}})
	if r.Status != 400 || !strings.Contains(string(r.Body), "translations endpoint") {
		t.Fatalf("translation session: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/realtime/client_secrets", masterKey, map[string]any{"session": map[string]any{"type": "realtime"}}); r.Status != 400 || !strings.Contains(strings.ToLower(string(r.Body)), "model is required") {
		t.Fatalf("no model: %d %s", r.Status, r.Body)
	}
}

func sdpForm(t *testing.T, sdp string, session map[string]any) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("sdp", sdp)
	if session != nil {
		js, _ := json.Marshal(session)
		_ = mw.WriteField("session", string(js))
	}
	_ = mw.Close()
	return buf.Bytes(), mw.FormDataContentType()
}

func TestRealtimeWebRTCCallIsRelayedAndMetered(t *testing.T) {
	h := newRealtimeHarness(t, "\nrealtime:\n  budget_check_interval: 1s\n")
	key, hash := h.genKey(map[string]any{"models": []string{"rt"}})
	mint := func() string {
		t.Helper()
		r := h.do("POST", "/v1/realtime/client_secrets", key, map[string]any{"model": "rt", "session": map[string]any{"type": "realtime"}})
		if r.Status != 200 {
			t.Fatalf("mint: %d %s", r.Status, r.Body)
		}
		return r.JSON(t)["value"].(string)
	}
	// Browser flow: token + bare SDP. Two responses, then the provider ends the call.
	r := h.do("POST", "/v1/realtime/calls", mint(), "v=0\r\na=mock:responses=2\r\na=mock:end\r\n", "Content-Type", "application/sdp")
	if r.Status != 201 || r.Header.Get("Content-Type") != "application/sdp" || !strings.HasPrefix(string(r.Body), "v=0") {
		t.Fatalf("call: %d %q %s", r.Status, r.Header.Get("Content-Type"), r.Body)
	}
	loc := r.Header.Get("Location")
	if !strings.HasPrefix(loc, "/v1/realtime/calls/rtc_mock") {
		t.Fatalf("Location: %q", loc)
	}
	up := h.mock.LastBody("/realtime/calls")
	if a, _ := up["authorization"].(string); !strings.HasPrefix(a, "Bearer ek_mock_") || up["content_type"] != "application/sdp" {
		t.Fatalf("the offer must go upstream with the provider's ephemeral secret: %v", up)
	}
	var rows []map[string]any
	eventually(t, "the call's responses and the call row", func() bool {
		rows = nil
		for _, row := range h.logs("api_key=" + hash) {
			if ri, _ := row["route_info"].(string); strings.HasPrefix(ri, "realtime=call") || row["total_tokens"].(float64) == 200 {
				rows = append(rows, row)
			}
		}
		return len(rows) == 3
	})
	for _, row := range rows {
		if row["total_tokens"].(float64) == 200 && row["spend"].(float64) <= 0 {
			t.Fatalf("an observed response must be billed: %v", row)
		}
	}
	eventually(t, "observer released", func() bool { return h.app.realtimeSessionCount() == 0 })
	if n := h.mock.RealtimeHangups(strings.TrimPrefix(loc, "/v1/realtime/calls/")); n != 0 {
		t.Fatalf("a call the provider ended must not be hung up again (%d)", n)
	}

	// Backend flow: gateway key + multipart form; the session model is mapped to the upstream model.
	form, ct := sdpForm(t, "v=0\r\na=mock:responses=1\r\n", map[string]any{"type": "realtime", "model": "rt", "instructions": "be brief"})
	r = h.do("POST", "/v1/realtime/calls", key, form, "Content-Type", ct)
	if r.Status != 201 {
		t.Fatalf("call with a key: %d %s", r.Status, r.Body)
	}
	up = h.mock.LastBody("/realtime/calls")
	if up["authorization"] != "Bearer rt-key" || !strings.Contains(up["session"].(string), `"model":"gpt-realtime-mock"`) {
		t.Fatalf("upstream call with the deployment key: %v", up)
	}
	callID := strings.TrimPrefix(r.Header.Get("Location"), "/v1/realtime/calls/")
	eventually(t, "observer joined", func() bool { return h.app.realtimeSessionCount() == 1 })
	// Somebody else's key cannot end the call; the owner can.
	stranger, _ := h.genKey(map[string]any{"models": []string{"rt"}})
	if r := h.do("POST", "/v1/realtime/calls/"+callID+"/hangup", stranger, nil); r.Status != 404 {
		t.Fatalf("hangup by a stranger: %d", r.Status)
	}
	if r := h.do("POST", "/v1/realtime/calls/"+callID+"/hangup", key, nil); r.Status != 200 {
		t.Fatalf("hangup: %d %s", r.Status, r.Body)
	}
	eventually(t, "hung up at the provider and released", func() bool {
		return h.mock.RealtimeHangups(callID) == 1 && h.app.realtimeSessionCount() == 0
	})

	// A call the gateway cannot observe is hung up and refused.
	r = h.do("POST", "/v1/realtime/calls", mint(), "v=0\r\na=mock:nojoin\r\n", "Content-Type", "application/sdp")
	if r.Status != 503 || !strings.Contains(string(r.Body), "could not join this call") {
		t.Fatalf("unobservable call: %d %s", r.Status, r.Body)
	}
	hung := 0
	for _, id := range h.mock.RealtimeCalls() {
		hung += h.mock.RealtimeHangups(id)
	}
	if hung != 2 {
		t.Fatalf("the unobservable call must be hung up (hangups=%d)", hung)
	}

	// Revoking the key hangs a running call up.
	r = h.do("POST", "/v1/realtime/calls", mint(), "v=0\r\na=mock:responses=1\r\n", "Content-Type", "application/sdp")
	if r.Status != 201 {
		t.Fatalf("call: %d %s", r.Status, r.Body)
	}
	running := strings.TrimPrefix(r.Header.Get("Location"), "/v1/realtime/calls/")
	if r := h.do("POST", "/key/block", masterKey, map[string]any{"key": key}); r.Status != 200 {
		t.Fatalf("block: %d %s", r.Status, r.Body)
	}
	eventually(t, "revoked key's call hung up", func() bool { return h.mock.RealtimeHangups(running) == 1 })

	// An observer connection that drops (not a clean end of the call) hangs the call up too.
	form2, ct2 := sdpForm(t, "v=0\r\na=mock:responses=1\r\na=mock:drop\r\n", map[string]any{"type": "realtime", "model": "rt"})
	r = h.do("POST", "/v1/realtime/calls", masterKey, form2, "Content-Type", ct2)
	if r.Status != 201 {
		t.Fatalf("call: %d %s", r.Status, r.Body)
	}
	dropped := strings.TrimPrefix(r.Header.Get("Location"), "/v1/realtime/calls/")
	eventually(t, "dropped observer hangs the call up", func() bool { return h.mock.RealtimeHangups(dropped) == 1 })
}

func TestRealtimeDisabledAndUnmeteredCalls(t *testing.T) {
	h := newRealtimeHarness(t, "\nrealtime:\n  meter_webrtc_calls: false\n")
	form, ct := sdpForm(t, "v=0\r\n", map[string]any{"type": "realtime", "model": "rt"})
	r := h.do("POST", "/v1/realtime/calls", masterKey, form, "Content-Type", ct)
	if r.Status != 201 || h.app.realtimeSessionCount() != 0 {
		t.Fatalf("unmetered call: %d %s", r.Status, r.Body)
	}
	off := newRealtimeHarness(t, "\nrealtime:\n  enabled: false\n")
	if r := off.do("POST", "/v1/realtime/client_secrets", masterKey, map[string]any{"model": "rt"}); r.Status != 404 {
		t.Fatalf("disabled: %d", r.Status)
	}
	if _, resp, err := off.rtDial("/v1/realtime?model=rt", masterKey); err == nil || resp == nil || resp.StatusCode != 404 {
		t.Fatalf("disabled websocket: %v %v", resp, err)
	}
}

// A slow reader must not hold a session forever: the write timeout ends it.
func TestRealtimeBackpressureIsBounded(t *testing.T) {
	h := newRealtimeHarness(t, "\nrealtime:\n  write_timeout: 300ms\n  max_message_kb: 4096\n")
	// A raw client that completes the handshake and then never reads.
	c, _, err := ws.Dial(context.Background(), wsURL(h.gw.URL, "/v1/realtime?model=rt"), ws.DialOptions{Header: http.Header{"Authorization": {"Bearer " + masterKey}}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if tc, ok := c.NetConn().(*net.TCPConn); ok {
		_ = tc.SetReadBuffer(4 << 10)
	}
	// Ask for many large messages without reading any of them.
	for i := 0; i < 40; i++ {
		msg := fmt.Sprintf(`{"type":"conversation.item.create","item":{"type":"message","role":"user","content":[{"type":"input_text","text":"__big:2000__ %d"}]}}`, i)
		if c.WriteMessage(ws.OpText, []byte(msg)) != nil || c.WriteMessage(ws.OpText, []byte(`{"type":"response.create"}`)) != nil {
			break
		}
	}
	eventually(t, "the stuck session is closed by the write timeout", func() bool { return h.app.realtimeSessionCount() == 0 })
	_, _ = io.Copy(io.Discard, c.NetConn())
}

// rawRealtime completes the upgrade by hand on a TCP socket, so the test controls every frame on the wire.
func (h *harness) rawRealtime(t *testing.T) (net.Conn, *bufio.Reader) {
	t.Helper()
	nc, err := net.Dial("tcp", strings.TrimPrefix(h.gw.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = nc.Close() })
	_ = nc.SetDeadline(time.Now().Add(10 * time.Second))
	const key = "dGhlIHNhbXBsZSBub25jZQ=="
	fmt.Fprintf(nc, "GET /v1/realtime?model=rt HTTP/1.1\r\nHost: gw\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nAuthorization: Bearer %s\r\n\r\n", key, masterKey)
	br := bufio.NewReader(nc)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 101 || resp.Header.Get("Sec-Websocket-Accept") != ws.AcceptKey(key) {
		t.Fatalf("upgrade: %v %+v", err, resp)
	}
	if resp.Header.Get("X-Request-Id") == "" {
		t.Fatalf("the 101 response carries the request id: %v", resp.Header)
	}
	return nc, br
}

// readUntilClose reads server frames until the close frame and returns its code; text frames are collected.
func readUntilClose(t *testing.T, br *bufio.Reader, texts *[]string) int {
	t.Helper()
	for {
		f, err := ws.ReadFrame(br, 1<<20)
		if err != nil {
			t.Fatalf("reading frames: %v", err)
		}
		if f.Masked {
			t.Fatal("a server frame must not be masked")
		}
		switch f.Opcode {
		case ws.OpText:
			if texts != nil {
				*texts = append(*texts, string(f.Payload))
			}
		case ws.OpClose:
			if len(f.Payload) < 2 {
				return ws.CloseNoStatus
			}
			return int(f.Payload[0])<<8 | int(f.Payload[1])
		}
	}
}

// RFC 6455 rules enforced on the client side of the proxy, frame by frame.
func TestRealtimeWireRules(t *testing.T) {
	h := newRealtimeHarness(t, "")
	mk := [4]byte{0x11, 0x22, 0x33, 0x44}
	frame := func(fin bool, op byte, masked bool, payload string) []byte {
		return ws.AppendFrame(nil, ws.Frame{Fin: fin, Opcode: op, Masked: masked, MaskKey: mk, Payload: []byte(payload)})
	}
	item := `{"type":"conversation.item.create","item":{"type":"message","role":"user","content":[{"type":"input_text","text":"frag __usage:9,4,0,0,0,0__"}]}}`

	t.Run("fragmented text with an interleaved ping is relayed as one message", func(t *testing.T) {
		nc, br := h.rawRealtime(t)
		var out []byte
		out = append(out, frame(false, ws.OpText, true, item[:20])...)
		out = append(out, frame(true, ws.OpPing, true, "p1")...)
		out = append(out, frame(false, ws.OpContinuation, true, item[20:90])...)
		out = append(out, frame(true, ws.OpContinuation, true, item[90:])...)
		out = append(out, frame(true, ws.OpText, true, `{"type":"response.create"}`)...)
		if _, err := nc.Write(out); err != nil {
			t.Fatal(err)
		}
		sawPong, sawDone := false, false
		for !sawDone {
			f, err := ws.ReadFrame(br, 1<<20)
			if err != nil {
				t.Fatalf("read: %v", err)
			}
			switch {
			case f.Opcode == ws.OpPong && string(f.Payload) == "p1":
				sawPong = true
			case f.Opcode == ws.OpText && strings.Contains(string(f.Payload), `"response.done"`):
				sawDone = strings.Contains(string(f.Payload), `"input_tokens":9`)
			}
		}
		if !sawPong {
			t.Fatal("the ping between fragments was not answered")
		}
		// close handshake: the gateway echoes the code
		_, _ = nc.Write(ws.AppendFrame(nil, ws.Frame{Fin: true, Opcode: ws.OpClose, Masked: true, MaskKey: mk, Payload: []byte{0x03, 0xe9}})) // 1001
		if code := readUntilClose(t, br, nil); code != 1001 {
			t.Fatalf("close echo: %d", code)
		}
	})
	for _, tc := range []struct {
		name string
		send []byte
		want int
	}{
		{"unmasked client frame", frame(true, ws.OpText, false, `{"type":"response.create"}`), ws.CloseProtocolError},
		{"invalid UTF-8 in a text message", frame(true, ws.OpText, true, "{\"type\":\"x\xff\xfe\"}"), ws.CloseInvalidPayload},
		{"reserved bit set", func() []byte { b := frame(true, ws.OpText, true, "{}"); b[0] |= 0x40; return b }(), ws.CloseProtocolError},
		{"continuation without a start", frame(true, ws.OpContinuation, true, "x"), ws.CloseProtocolError},
		{"fragmented control frame", frame(false, ws.OpPing, true, "x"), ws.CloseProtocolError},
		{"64-bit length with the top bit set", []byte{0x81, 0xff, 0x80, 0, 0, 0, 0, 0, 0, 1, 1, 2, 3, 4}, ws.CloseProtocolError},
		{"declared length beyond the limit", []byte{0x82, 0xff, 0, 0, 0, 0x10, 0, 0, 0, 0, 1, 2, 3, 4}, ws.CloseMessageTooBig},
		{"close frame with a one-byte body", ws.AppendFrame(nil, ws.Frame{Fin: true, Opcode: ws.OpClose, Masked: true, MaskKey: mk, Payload: []byte{3}}), ws.CloseProtocolError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nc, br := h.rawRealtime(t)
			if _, err := nc.Write(tc.send); err != nil {
				t.Fatal(err)
			}
			if code := readUntilClose(t, br, nil); code != tc.want {
				t.Fatalf("close code %d, want %d", code, tc.want)
			}
		})
	}
	eventually(t, "sessions released", func() bool { return h.app.realtimeSessionCount() == 0 })
}
