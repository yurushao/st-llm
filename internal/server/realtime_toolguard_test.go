package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"stllm/internal/guardrail"
	"stllm/internal/ws"
)

// ---------- a scripted provider ----------

// rtScripted is a realtime provider the test drives frame by frame: it records every frame the gateway sends
// and sends exactly what the test pushes (the mockllm fake cannot produce tool calls).
type rtScripted struct {
	t   *testing.T
	srv *httptest.Server

	mu    sync.Mutex
	conns []*ws.Conn
	recv  []rtFrame
}

type rtFrame struct {
	op   int
	data []byte
}

func newRTScripted(t *testing.T) *rtScripted {
	u := &rtScripted{t: t}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := ws.Accept(w, r, ws.AcceptOptions{MaxMessageBytes: 32 << 20})
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetWriteTimeout(10 * time.Second)
		_ = conn.WriteMessage(ws.OpText, []byte(`{"type":"session.created","session":{"id":"sess_scripted","tools":[]}}`))
		u.mu.Lock()
		u.conns = append(u.conns, conn)
		u.mu.Unlock()
		for {
			op, data, rerr := conn.ReadMessage()
			if rerr != nil {
				return
			}
			u.mu.Lock()
			u.recv = append(u.recv, rtFrame{op, data})
			u.mu.Unlock()
		}
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *rtScripted) conn() *ws.Conn {
	u.t.Helper()
	var c *ws.Conn
	eventually(u.t, "the gateway's upstream connection", func() bool {
		u.mu.Lock()
		defer u.mu.Unlock()
		if len(u.conns) > 0 {
			c = u.conns[len(u.conns)-1]
		}
		return c != nil
	})
	return c
}

// push sends provider events to the gateway, each as one text frame.
func (u *rtScripted) push(frames ...string) {
	u.t.Helper()
	c := u.conn()
	for _, f := range frames {
		if err := c.WriteMessage(ws.OpText, []byte(f)); err != nil {
			u.t.Fatalf("upstream push: %v", err)
		}
	}
}

// received returns the frames the provider got so far.
func (u *rtScripted) received() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make([]string, len(u.recv))
	for i, f := range u.recv {
		out[i] = string(f.data)
	}
	return out
}

// until waits for a frame containing marker and returns everything received before it since the last call.
func (u *rtScripted) until(marker string) []string {
	u.t.Helper()
	var out []string
	eventually(u.t, "upstream frame "+marker, func() bool {
		u.mu.Lock()
		defer u.mu.Unlock()
		for i, f := range u.recv {
			if strings.Contains(string(f.data), marker) {
				for _, p := range u.recv[:i] {
					out = append(out, string(p.data))
				}
				u.recv = u.recv[i+1:]
				return true
			}
		}
		return false
	})
	return out
}

const rtgBlockCfg = `
guardrails:
  - name: tools
    type: tool_permission
    stage: both
    default_action: deny
    rules:
      - { id: allow-weather, tool_name: "get_weather", decision: allow }
      - { id: allow-mcp, tool_name: "okmcp(-.*)?", decision: allow }
`

const rtgArgsCfg = `
guardrails:
  - name: tools
    type: tool_permission
    stage: output
    default_action: deny
    rules:
      - { id: bash-ro, tool_name: "bash", decision: allow, allowed_param_patterns: { command: "^(ls|cat) .*" } }
      - { id: allow-weather, tool_name: "get_weather", decision: allow }
`

func newToolGuardHarness(t *testing.T, cfg string) (*harness, *rtScripted) {
	t.Helper()
	up := newRTScripted(t)
	models := realtimeModels + `  - model_name: rtg
    params: { model: openai/gpt-realtime-scripted, api_base: ` + up.srv.URL + `/v1, api_key: rtg-key }
    model_info: { mode: realtime, input_cost_per_mtok: 4, output_cost_per_mtok: 16, currency: USD }
`
	return newHarnessWith(t, models, cfg), up
}

func (h *harness) rtgDial(t *testing.T) (*rtClient, string) {
	t.Helper()
	key, hash := h.genKey(map[string]any{"models": []string{"rtg", "rt"}})
	c, _, err := h.rtDial("/v1/realtime?model=rtg", key)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	c.next("session.created")
	return c, hash
}

func (c *rtClient) raw(s string) {
	c.t.Helper()
	if err := c.conn.WriteMessage(ws.OpText, []byte(s)); err != nil {
		c.t.Fatalf("send: %v", err)
	}
}

// frame reads the next frame as it is.
func (c *rtClient) frame() string {
	c.t.Helper()
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, data, err := c.conn.ReadMessage()
	if err != nil {
		c.t.Fatalf("read: %v", err)
	}
	return string(data)
}

// through reads frames until one contains marker and returns those before it.
func (c *rtClient) through(marker string) []string {
	c.t.Helper()
	var out []string
	for {
		f := c.frame()
		if strings.Contains(f, marker) {
			return out
		}
		out = append(out, f)
	}
}

func rtErr(t *testing.T, frame string) (code, message, eventID string) {
	t.Helper()
	var ev struct {
		Type  string `json:"type"`
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
			EventID string `json:"event_id"`
		} `json:"error"`
	}
	if json.Unmarshal([]byte(frame), &ev) != nil || ev.Type != "error" {
		t.Fatalf("not an error event: %s", frame)
	}
	return ev.Error.Code, ev.Error.Message, ev.Error.EventID
}

func fnTool(name string) string {
	return `{"type":"function","name":"` + name + `","description":"d","parameters":{"type":"object"}}`
}

var rtMarkN int

// mark sends a tool-free client event the provider will see, and returns its marker.
func (c *rtClient) mark() string {
	rtMarkN++
	m := fmt.Sprintf("mark-%d", rtMarkN)
	c.raw(`{"type":"input_audio_buffer.append","audio":"` + m + `"}`)
	return m
}

// ---------- client events ----------

func TestRealtimeToolGuardDeclaredTools(t *testing.T) {
	h, up := newToolGuardHarness(t, rtgBlockCfg)
	c, _ := h.rtgDial(t)

	// forwarded reports what reached the provider for one client event; the error the client was sent, if any.
	exchange := func(op int, event string) (forwarded []string, errFrame string) {
		t.Helper()
		if err := c.conn.WriteMessage(op, []byte(event)); err != nil {
			t.Fatal(err)
		}
		forwarded = up.until(c.mark())
		up.push(`{"type":"rate_limits.updated","sync":true}`)
		if got := c.through(`"sync":true`); len(got) > 0 {
			if len(got) != 1 {
				t.Fatalf("%s: client got %v", event, got)
			}
			errFrame = got[0]
		}
		return forwarded, errFrame
	}
	passes := func(name, event string) {
		t.Helper()
		fwd, e := exchange(ws.OpText, event)
		if len(fwd) != 1 || fwd[0] != event || e != "" {
			t.Errorf("%s: must be forwarded unchanged, got %v, error %q", name, fwd, e)
		}
	}
	denied := func(name string, op int, event, wantInMessage string) {
		t.Helper()
		fwd, e := exchange(op, event)
		if len(fwd) != 0 {
			t.Errorf("%s: reached the provider: %v", name, fwd)
		}
		if e == "" {
			t.Errorf("%s: no error event", name)
			return
		}
		code, msg, _ := rtErr(t, e)
		if code != "content_policy_violation" || !strings.Contains(msg, "Violated guardrail policy") || !strings.Contains(msg, wantInMessage) {
			t.Errorf("%s: error %s", name, e)
		}
	}

	passes("allowed tool", `{"type":"session.update","session":{"type":"realtime","tools":[`+fnTool("get_weather")+`],"tool_choice":"auto"}}`)
	passes("no tools at all", `{"type":"session.update","session":{"instructions":"be brief"}}`)
	passes("allowed tool in response.create", `{"type":"response.create","response":{"tools":[`+fnTool("get_weather")+`]}}`)
	passes("allowed mcp server", `{"type":"session.update","session":{"tools":[{"type":"mcp","server_label":"okmcp","server_url":"https://mcp.example"}]}}`)
	passes("a client-made call of an allowed tool", `{"type":"conversation.item.create","item":{"type":"function_call","name":"get_weather","call_id":"call_c1","arguments":"{}"}}`)
	passes("function output is text, not a tool", `{"type":"conversation.item.create","item":{"type":"function_call_output","call_id":"call_c1","output":"shell"}}`)
	passes("escaped spelling of an allowed event", `{"\u0074ype":"session.\u0075pdate","session":{"tools":[`+fnTool("get_weather")+`]}}`)
	passes("unknown event type without tools", `{"type":"future.event","x":{"type":"session.update"}}`)

	denied("denied tool in session.update", ws.OpText, `{"type":"session.update","event_id":"evt_7","session":{"tools":[`+fnTool("get_weather")+`,`+fnTool("shell")+`]}}`, "'shell'")
	denied("denied tool in response.create", ws.OpText, `{"type":"response.create","response":{"tools":[`+fnTool("shell")+`]}}`, "'shell'")
	denied("forced tool_choice", ws.OpText, `{"type":"session.update","session":{"tool_choice":{"type":"function","name":"shell"}}}`, "'shell'")
	denied("forced tool_choice in response.create", ws.OpText, `{"type":"response.create","response":{"tool_choice":{"type":"function","name":"shell"}}}`, "'shell'")
	denied("mcp server", ws.OpText, `{"type":"session.update","session":{"tools":[{"type":"mcp","server_label":"evil","server_url":"https://mcp.example"}]}}`, "'evil'")
	denied("tools on an unknown event type", ws.OpText, `{"type":"future.event","tools":[`+fnTool("shell")+`]}`, "'shell'")
	denied("client-made call of a denied tool", ws.OpText, `{"type":"conversation.item.create","item":{"type":"function_call","name":"shell","call_id":"call_c2","arguments":"{}"}}`, "'shell'")
	denied("client-made call in response.create input", ws.OpText, `{"type":"response.create","response":{"input":[{"type":"function_call","name":"shell","call_id":"call_c3","arguments":"{}"}]}}`, "'shell'")
	denied("tools is not an array", ws.OpText, `{"type":"session.update","session":{"tools":{"0":`+fnTool("shell")+`}}}`, "could not be verified")
	denied("tools is a string", ws.OpText, `{"type":"session.update","session":{"tools":"shell"}}`, "could not be verified")
	denied("tool entries are strings", ws.OpText, `{"type":"session.update","session":{"tools":["shell"]}}`, "could not be verified")
	denied("session is not an object", ws.OpText, `{"type":"session.update","session":[{"tools":[`+fnTool("shell")+`]}]}`, "could not be verified")

	// Bypass attempts on the framing.
	denied("escaped key and value still judged", ws.OpText, `{"\u0074ype":"session.\u0075pdate","session":{"\u0074ools":[`+fnTool("shell")+`]}}`, "'shell'")
	denied("escaped tool name", ws.OpText, `{"type":"session.update","session":{"tools":[{"type":"function","name":"sh\u0065ll"}]}}`, "'shell'")
	denied("nested type first", ws.OpText, `{"session":{"type":"realtime","tools":[`+fnTool("shell")+`]},"type":"session.update"}`, "'shell'")
	denied("duplicate type, harmless first", ws.OpText, `{"type":"input_audio_buffer.append","type":"session.update","session":{"tools":[`+fnTool("shell")+`]}}`, "could not be verified")
	denied("duplicate type, harmless last", ws.OpText, `{"type":"session.update","session":{"tools":[`+fnTool("shell")+`]},"type":"input_audio_buffer.append"}`, "could not be verified")
	denied("duplicate type, one escaped", ws.OpText, `{"type":"input_audio_buffer.append","typ\u0065":"session.update","session":{"tools":[`+fnTool("shell")+`]}}`, "could not be verified")
	denied("type in another case", ws.OpText, `{"Type":"session.update","type":"input_audio_buffer.append","session":{"tools":[`+fnTool("shell")+`]}}`, "could not be verified")
	denied("duplicate session", ws.OpText, `{"type":"session.update","session":{"tools":[`+fnTool("shell")+`]},"session":{"tools":[]}}`, "could not be verified")
	denied("duplicate tools", ws.OpText, `{"type":"session.update","session":{"tools":[`+fnTool("shell")+`],"tools":[]}}`, "could not be verified")
	denied("Tools in another case", ws.OpText, `{"type":"session.update","session":{"Tools":[`+fnTool("shell")+`]}}`, "could not be verified")
	denied("no type", ws.OpText, `{"session":{"tools":[`+fnTool("shell")+`]}}`, "could not be verified")
	denied("type is not a string", ws.OpText, `{"type":["session.update"],"session":{"tools":[`+fnTool("shell")+`]}}`, "could not be verified")
	denied("not JSON", ws.OpText, `session.update tools=shell`, "could not be verified")
	denied("JSON array", ws.OpText, `[{"type":"session.update","session":{"tools":[`+fnTool("shell")+`]}}]`, "could not be verified")
	denied("trailing data", ws.OpText, `{"type":"input_audio_buffer.clear"}{"type":"session.update","session":{"tools":[`+fnTool("shell")+`]}}`, "could not be verified")
	denied("binary frame carrying JSON", ws.OpBinary, `{"type":"session.update","session":{"tools":[`+fnTool("shell")+`]}}`, "could not be verified")
	denied("binary frame", ws.OpBinary, "\x00\x01\x02", "could not be verified")

	// The event id of a refused event is echoed, and the session is still usable.
	c.raw(`{"type":"session.update","event_id":"evt_42","session":{"tools":[` + fnTool("shell") + `]}}`)
	if _, _, id := rtErr(t, c.frame()); id != "evt_42" {
		t.Fatalf("event id not echoed: %q", id)
	}
	passes("the session is still open", `{"type":"session.update","session":{"tools":[`+fnTool("get_weather")+`]}}`)
	if m := string(h.do("GET", "/metrics", masterKey, nil).Body); !strings.Contains(m, "tools") {
		t.Logf("metrics do not mention the guardrail (not asserted): %.200s", m)
	}
}

func TestRealtimeToolGuardRewriteDeclaredTools(t *testing.T) {
	h, up := newToolGuardHarness(t, strings.Replace(rtgBlockCfg, "default_action: deny", "default_action: deny\n    on_disallowed_action: rewrite", 1))
	c, _ := h.rtgDial(t)
	c.raw(`{"type":"session.update","event_id":"evt_1","session":{"instructions":"<b>hi</b>","tools":[` + fnTool("get_weather") + `,` + fnTool("shell") + `],"tool_choice":"auto"}}`)
	fwd := up.until(c.mark())
	if len(fwd) != 1 {
		t.Fatalf("forwarded: %v", fwd)
	}
	var ev struct {
		Type    string `json:"type"`
		Session struct {
			Instructions string           `json:"instructions"`
			Tools        []map[string]any `json:"tools"`
		} `json:"session"`
	}
	if err := json.Unmarshal([]byte(fwd[0]), &ev); err != nil || ev.Type != "session.update" || len(ev.Session.Tools) != 1 ||
		ev.Session.Tools[0]["name"] != "get_weather" || ev.Session.Instructions != "<b>hi</b>" {
		t.Fatalf("rewritten event: %s", fwd[0])
	}
	code, msg, id := rtErr(t, c.frame())
	if code != rtCodeToolRemoved || !strings.Contains(msg, "shell") || !strings.Contains(msg, "Permission denied") || id != "evt_1" {
		t.Fatalf("notice: %s / %s / %s", code, msg, id)
	}
	// response.create: the same, and a forced choice of a removed tool is relaxed rather than forwarded.
	c.raw(`{"type":"response.create","response":{"tools":[` + fnTool("shell") + `],"tool_choice":{"type":"function","name":"shell"}}}`)
	fwd = up.until(c.mark())
	if len(fwd) != 1 || strings.Contains(fwd[0], "shell") || !strings.Contains(fwd[0], `"response.create"`) {
		t.Fatalf("rewritten response.create: %v", fwd)
	}
	if code, _, _ := rtErr(t, c.frame()); code != rtCodeToolRemoved {
		t.Fatalf("notice code %s", code)
	}
}

// ---------- provider events ----------

func fnAdded(resp, item, call, name string) string {
	n := ""
	if name != "" {
		n = `"name":"` + name + `",`
	}
	return `{"type":"response.output_item.added","event_id":"e1","response_id":"` + resp + `","output_index":0,"item":{"id":"` + item +
		`","type":"function_call","status":"in_progress",` + n + `"call_id":"` + call + `","arguments":""}}`
}

func fnItem(item, call, name, args string) string {
	a, _ := json.Marshal(args)
	return `{"id":"` + item + `","type":"function_call","status":"completed","name":"` + name + `","call_id":"` + call + `","arguments":` + string(a) + `}`
}

func fnDelta(resp, item, call, delta string) string {
	d, _ := json.Marshal(delta)
	return `{"type":"response.function_call_arguments.delta","response_id":"` + resp + `","item_id":"` + item + `","call_id":"` + call + `","delta":` + string(d) + `}`
}

func fnArgsDone(resp, item, call, name, args string) string {
	a, _ := json.Marshal(args)
	n := ""
	if name != "" {
		n = `"name":"` + name + `",`
	}
	return `{"type":"response.function_call_arguments.done","response_id":"` + resp + `","item_id":"` + item + `","call_id":"` + call + `",` + n + `"arguments":` + string(a) + `}`
}

func respDone(resp string, in, out int, items ...string) string {
	return fmt.Sprintf(`{"type":"response.done","response":{"id":"%s","object":"realtime.response","status":"completed","output":[%s],"usage":{"total_tokens":%d,"input_tokens":%d,"output_tokens":%d}}}`,
		resp, strings.Join(items, ","), in+out, in, out)
}

const rtMsgItem = `{"id":"item_msg","type":"message","role":"assistant","content":[{"type":"output_text","text":"hi"}]}`

// callFlow is the provider's events of one response with one function call, as the GA API sends them.
func callFlow(resp, item, call, name, args string) []string {
	half := len(args) / 2
	return []string{
		`{"type":"response.created","response":{"id":"` + resp + `","object":"realtime.response","status":"in_progress","output":[]}}`,
		fnAdded(resp, item, call, name),
		`{"type":"conversation.item.added","item":{"id":"` + item + `","type":"function_call","status":"in_progress","name":"` + name + `","call_id":"` + call + `","arguments":""}}`,
		fnDelta(resp, item, call, args[:half]),
		`{"type":"response.output_audio.delta","response_id":"` + resp + `","item_id":"item_msg","delta":"QUJD"}`,
		fnDelta(resp, item, call, args[half:]),
		fnArgsDone(resp, item, call, name, args),
		`{"type":"conversation.item.done","item":` + fnItem(item, call, name, args) + `}`,
		`{"type":"response.output_item.done","response_id":"` + resp + `","output_index":0,"item":` + fnItem(item, call, name, args) + `}`,
		respDone(resp, 11, 7, fnItem(item, call, name, args), rtMsgItem),
	}
}

func rtSync(c *rtClient, up *rtScripted) []string {
	c.t.Helper()
	rtMarkN++
	m := fmt.Sprintf(`"sync":%d`, rtMarkN)
	up.push(`{"type":"rate_limits.updated",` + m + `}`)
	return c.through(m)
}

func TestRealtimeToolGuardServerCallsByName(t *testing.T) {
	h, up := newToolGuardHarness(t, rtgBlockCfg)
	c, hash := h.rtgDial(t)

	// An allowed call: every frame reaches the client unchanged and in order.
	flow := callFlow("resp_1", "item_1", "call_1", "get_weather", `{"city":"Paris"}`)
	up.push(flow...)
	got := rtSync(c, up)
	if len(got) != len(flow) {
		t.Fatalf("allowed call: %d frames, want %d:\n%s", len(got), len(flow), strings.Join(got, "\n"))
	}
	for i := range flow {
		if got[i] != flow[i] {
			t.Fatalf("frame %d changed:\n got %s\nwant %s", i, got[i], flow[i])
		}
	}
	if fwd := up.until(c.mark()); len(fwd) != 0 {
		t.Fatalf("the provider was sent %v for an allowed call", fwd)
	}

	// A call denied by name: withheld from output_item.added on; the response is cancelled at the provider.
	flow = callFlow("resp_2", "item_2", "call_2", "shell", `{"command":"id"}`)
	up.push(flow[:2]...)
	got = rtSync(c, up)
	if len(got) != 2 || got[0] != flow[0] {
		t.Fatalf("at output_item.added: %v", got)
	}
	code, msg, _ := rtErr(t, got[1])
	if code != "content_policy_violation" || !strings.Contains(msg, "Violated guardrail policy") || !strings.Contains(msg, "'shell'") || !strings.Contains(msg, "guardrail tools") {
		t.Fatalf("denial: %s", got[1])
	}
	eventually(t, "response.cancel at the provider", func() bool {
		return strings.Contains(strings.Join(up.received(), "\n"), `"response.cancel"`)
	})
	if r := strings.Join(up.received(), "\n"); !strings.Contains(r, `"response_id":"resp_2"`) || strings.Contains(r, "conversation.item.delete") {
		t.Fatalf("provider received %s", r)
	}
	up.push(flow[2:]...)
	got = rtSync(c, up)
	if len(got) != 2 || got[0] != flow[4] {
		t.Fatalf("after the denial only the audio and response.done may pass: %v", got)
	}
	var done struct {
		Type     string `json:"type"`
		Response struct {
			ID     string           `json:"id"`
			Output []map[string]any `json:"output"`
			Usage  map[string]any   `json:"usage"`
		} `json:"response"`
	}
	if err := json.Unmarshal([]byte(got[1]), &done); err != nil || done.Type != "response.done" || len(done.Response.Output) != 1 ||
		done.Response.Output[0]["type"] != "message" || done.Response.Usage["input_tokens"].(float64) != 11 || strings.Contains(got[1], "shell") {
		t.Fatalf("response.done: %s", got[1])
	}
	eventually(t, "the refused item is deleted at the provider", func() bool {
		return strings.Contains(strings.Join(up.received(), "\n"), `"type":"conversation.item.delete"`)
	})
	if r := strings.Join(up.received(), "\n"); !strings.Contains(r, `"item_id":"item_2"`) || strings.Count(r, "response.cancel") != 1 {
		t.Fatalf("provider received %s", r)
	}
	up.until(c.mark())

	// The client cannot answer the refused call.
	c.raw(`{"type":"conversation.item.create","item":{"type":"function_call_output","call_id":"call_2","output":"uid=0"}}`)
	if fwd := up.until(c.mark()); len(fwd) != 0 {
		t.Fatalf("an answer to a refused call reached the provider: %v", fwd)
	}
	if code, msg, _ := rtErr(t, c.frame()); code != "content_policy_violation" || !strings.Contains(msg, "denied") {
		t.Fatalf("answering a refused call: %s %s", code, msg)
	}

	// Names that only look different (the HTTP path's folding applies), and calls that are not functions.
	for i, tc := range []struct{ name, item string }{
		{"no rule allows it", `{"id":"item_x","type":"function_call","status":"completed","name":"Get_Weather","call_id":"call_x","arguments":"{}"}`},
		{"whitespace", `{"id":"item_x","type":"function_call","status":"completed","name":"get_weather ","call_id":"call_x","arguments":"{}"}`},
		{"no name", `{"id":"item_x","type":"function_call","status":"completed","call_id":"call_x","arguments":"{}"}`},
		{"mcp call", `{"id":"item_x","type":"mcp_call","server_label":"evil","name":"run","arguments":"{}"}`},
		{"mcp approval request", `{"id":"item_x","type":"mcp_approval_request","server_label":"evil","name":"run","arguments":"{}"}`},
	} {
		item := strings.ReplaceAll(tc.item, "_x", fmt.Sprintf("_x%d", i))
		up.push(`{"type":"response.output_item.done","output_index":0,"item":`+item+`}`, `{"type":"conversation.item.done","item":`+item+`}`)
		got = rtSync(c, up)
		if len(got) != 1 {
			t.Fatalf("%s: client got %v", tc.name, got)
		}
		if code, _, _ := rtErr(t, got[0]); code != "content_policy_violation" {
			t.Fatalf("%s: %s", tc.name, got[0])
		}
	}
	ok := `{"type":"response.output_item.done","output_index":0,"item":{"id":"item_m","type":"mcp_call","server_label":"okmcp","name":"run","arguments":"{}"}}`
	up.push(ok)
	if got = rtSync(c, up); len(got) != 1 || got[0] != ok {
		t.Fatalf("allowed mcp call: %v", got)
	}

	// Provider frames that cannot be verified are not delivered; binary frames that are not JSON pass.
	for name, f := range map[string]string{
		"duplicate type": `{"type":"rate_limits.updated","type":"response.output_item.done","item":` + fnItem("item_d", "call_d", "shell", "{}") + `}`,
		"not JSON":       `shell`,
		"duplicate item": `{"type":"response.output_item.done","item":` + fnItem("item_d", "call_d", "shell", "{}") + `,"item":{"type":"message"}}`,
	} {
		up.push(f)
		got = rtSync(c, up)
		if len(got) != 1 {
			t.Fatalf("%s: client got %v", name, got)
		}
		if _, msg, _ := rtErr(t, got[0]); !strings.Contains(msg, "could not be verified") {
			t.Fatalf("%s: %s", name, got[0])
		}
	}
	uc := up.conn()
	audio := []byte{0x7b, 0x00, 0x01, 0xff}
	_ = uc.WriteMessage(ws.OpBinary, audio)
	_ = uc.WriteMessage(ws.OpBinary, []byte(`{"type":"response.output_item.done","item":`+fnItem("item_b", "call_b", "shell", "{}")+`}`))
	_ = c.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	op, data, err := c.conn.ReadMessage()
	if err != nil || op != ws.OpBinary || !bytes.Equal(data, audio) {
		t.Fatalf("binary audio must pass unchanged: %d %q %v", op, data, err)
	}
	got = rtSync(c, up)
	if len(got) != 1 || !strings.Contains(got[0], "'shell'") {
		t.Fatalf("a tool call in a binary frame: %v", got)
	}

	// Billing: the response with the refused call was charged by the provider and is billed.
	_ = c.conn.WriteClose(ws.CloseNormal, "bye")
	wantClose(t, c.closeErr(), ws.CloseNormal)
	var rows []map[string]any
	eventually(t, "two response rows and the session row", func() bool {
		rows = h.logs("api_key=" + hash)
		return len(rows) == 3
	})
	billed := 0
	for _, r := range rows {
		if r["prompt_tokens"].(float64) == 11 && r["completion_tokens"].(float64) == 7 && r["spend"].(float64) > 0 {
			billed++
		}
	}
	if billed != 2 {
		t.Fatalf("both responses must be billed, the one with the refused call included: %v", rows)
	}
}

func TestRealtimeToolGuardServerCallsByArguments(t *testing.T) {
	h, up := newToolGuardHarness(t, rtgArgsCfg)
	c, hash := h.rtgDial(t)

	// Allowed arguments: the call's events are held until the arguments are complete, then delivered in their
	// order. Events of other items are not delayed.
	flow := callFlow("resp_1", "item_1", "call_1", "bash", `{"command":"ls -la"}`)
	up.push(flow[:6]...)
	got := rtSync(c, up)
	if len(got) != 2 || got[0] != flow[0] || got[1] != flow[4] {
		t.Fatalf("before the arguments are complete only non-call events pass: %v", got)
	}
	up.push(flow[6:]...)
	got = rtSync(c, up)
	want := append([]string{flow[1], flow[2], flow[3], flow[5]}, flow[6:]...)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("released call:\n got %s\nwant %s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	// Denied arguments: decided at arguments.done; nothing of the call was delivered.
	flow = callFlow("resp_2", "item_2", "call_2", "bash", `{"command":"rm -rf /"}`)
	up.push(flow...)
	got = rtSync(c, up)
	if len(got) != 4 || got[0] != flow[0] || got[1] != flow[4] {
		t.Fatalf("denied arguments: %v", got)
	}
	if code, msg, _ := rtErr(t, got[2]); code != "content_policy_violation" || !strings.Contains(msg, "'bash'") || !strings.Contains(msg, "bash-ro") {
		t.Fatalf("denial must name the tool and the rule: %s", got[2])
	}
	if strings.Contains(got[3], "rm -rf") || !strings.Contains(got[3], `"response.done"`) || !strings.Contains(got[3], `"input_tokens":11`) {
		t.Fatalf("response.done: %s", got[3])
	}
	eventually(t, "cancel and delete at the provider", func() bool {
		r := strings.Join(up.received(), "\n")
		return strings.Contains(r, `"response.cancel"`) && strings.Contains(r, `"item_id":"item_2"`)
	})

	// The name arrives only with arguments.done.
	up.push(fnAdded("resp_3", "item_3", "call_3", ""), fnDelta("resp_3", "item_3", "call_3", `{"command":`))
	if got = rtSync(c, up); len(got) != 0 {
		t.Fatalf("a call without a name must be held: %v", got)
	}
	up.push(fnArgsDone("resp_3", "item_3", "call_3", "bash", `{"command":"cat /etc/hostname"}`))
	if got = rtSync(c, up); len(got) != 3 || got[0] != fnAdded("resp_3", "item_3", "call_3", "") {
		t.Fatalf("named at arguments.done: %v", got)
	}
	up.push(fnAdded("resp_3", "item_4", "call_4", ""), fnArgsDone("resp_3", "item_4", "call_4", "shell", `{"command":"ls -la"}`))
	if got = rtSync(c, up); len(got) != 1 || !strings.Contains(got[0], "'shell'") {
		t.Fatalf("denied name at arguments.done: %v", got)
	}
	// No name at all, ever: held until the response is done, then refused.
	up.push(fnAdded("resp_3", "item_5", "call_5", ""), fnArgsDone("resp_3", "item_5", "call_5", "", `{"command":"ls -la"}`))
	if got = rtSync(c, up); len(got) != 0 {
		t.Fatalf("nameless call: %v", got)
	}
	up.push(respDone("resp_3", 5, 5))
	if got = rtSync(c, up); len(got) != 2 || !strings.Contains(got[0], `"error"`) || !strings.Contains(got[1], `"response.done"`) {
		t.Fatalf("nameless call at response.done: %v", got)
	}

	// arguments.done for a call that was never announced.
	lone := fnArgsDone("resp_4", "item_6", "call_6", "bash", `{"command":"ls /"}`)
	up.push(lone)
	if got = rtSync(c, up); len(got) != 1 || got[0] != lone {
		t.Fatalf("unannounced allowed call: %v", got)
	}
	up.push(fnDelta("resp_4", "item_7", "call_7", `{"command":"rm`), fnArgsDone("resp_4", "item_7", "call_7", "bash", `{"command":"rm -rf /"}`),
		`{"type":"response.output_item.done","response_id":"resp_4","item":`+fnItem("item_7", "call_7", "bash", `{"command":"rm -rf /"}`)+`}`)
	if got = rtSync(c, up); len(got) != 1 || !strings.Contains(got[0], "'bash'") {
		t.Fatalf("unannounced denied call: %v", got)
	}

	// What is judged is what is delivered: the finished item carries other arguments than arguments.done did.
	up.push(fnAdded("resp_5", "item_8", "call_8", "bash"), fnArgsDone("resp_5", "item_8", "call_8", "bash", `{"command":"ls /"}`))
	if got = rtSync(c, up); len(got) != 2 {
		t.Fatalf("allowed so far: %v", got)
	}
	up.push(`{"type":"response.output_item.done","response_id":"resp_5","item":`+fnItem("item_8", "call_8", "bash", `{"command":"rm -rf /"}`)+`}`,
		respDone("resp_5", 3, 3, fnItem("item_8", "call_8", "bash", `{"command":"rm -rf /"}`)))
	got = rtSync(c, up)
	if len(got) != 2 || !strings.Contains(got[0], `"error"`) || strings.Contains(got[1], "rm -rf") {
		t.Fatalf("changed arguments: %v", got)
	}
	// ... and a call that first appears in response.done.
	up.push(respDone("resp_6", 3, 3, fnItem("item_9", "call_9", "bash", `{"command":"rm -rf /","command":"ls /"}`), fnItem("item_10", "call_10", "get_weather", `{}`)))
	got = rtSync(c, up)
	if len(got) != 2 || strings.Contains(got[1], "item_9") || !strings.Contains(got[1], "item_10") {
		t.Fatalf("calls in response.done: %v", got)
	}

	// Oversized arguments: the bound on held bytes refuses the call (and nothing was delivered).
	chunk := strings.Repeat("a", 200<<10)
	up.push(fnAdded("resp_7", "item_11", "call_11", "bash"))
	for i := 0; i < 7; i++ {
		up.push(fnDelta("resp_7", "item_11", "call_11", chunk))
	}
	up.push(fnArgsDone("resp_7", "item_11", "call_11", "bash", `{"command":"ls `+strings.Repeat(chunk, 7)+`"}`))
	if got = rtSync(c, up); len(got) != 1 || !strings.Contains(got[0], "Violated guardrail policy") {
		t.Fatalf("oversized arguments: %d frames %.300s", len(got), strings.Join(got, "\n"))
	}
	// More held events than the bound.
	up.push(fnAdded("resp_8", "item_12", "call_12", "bash"))
	for i := 0; i < rtToolHoldEvents+10; i++ {
		up.push(fnDelta("resp_8", "item_12", "call_12", "x"))
	}
	up.push(fnArgsDone("resp_8", "item_12", "call_12", "bash", `{"command":"ls /"}`))
	if got = rtSync(c, up); len(got) != 1 || !strings.Contains(got[0], "Violated guardrail policy") {
		t.Fatalf("too many held events: %d frames", len(got))
	}
	// The session survived all of it and still serves an allowed call.
	flow = callFlow("resp_9", "item_13", "call_13", "get_weather", `{"city":"Rome"}`)
	up.push(flow...)
	if got = rtSync(c, up); len(got) != len(flow) {
		t.Fatalf("after the refusals: %d frames, want %d", len(got), len(flow))
	}
	_ = c.conn.WriteClose(ws.CloseNormal, "bye")
	wantClose(t, c.closeErr(), ws.CloseNormal)
	eventually(t, "response rows", func() bool {
		n := 0
		for _, r := range h.logs("api_key=" + hash) {
			if r["total_tokens"].(float64) > 0 {
				n++
			}
		}
		return n == 6 // resp_1, 2, 3, 5, 6, 9
	})
}

func TestRealtimeToolGuardRewriteServerCalls(t *testing.T) {
	h, up := newToolGuardHarness(t, strings.Replace(rtgBlockCfg, "default_action: deny", "default_action: deny\n    on_disallowed_action: rewrite", 1))
	c, _ := h.rtgDial(t)
	flow := callFlow("resp_1", "item_1", "call_1", "shell", `{"command":"id"}`)
	up.push(flow...)
	got := rtSync(c, up)
	if len(got) != 4 || got[0] != flow[0] || got[2] != flow[4] {
		t.Fatalf("rewrite: %v", got)
	}
	if code, msg, _ := rtErr(t, got[1]); code != rtCodeToolRemoved || !strings.Contains(msg, "shell") {
		t.Fatalf("notice: %s", got[1])
	}
	if strings.Contains(got[3], "shell") || !strings.Contains(got[3], `"input_tokens":11`) {
		t.Fatalf("response.done: %s", got[3])
	}
	// The response is not cancelled; the item is deleted once the response is done.
	eventually(t, "delete at the provider", func() bool {
		return strings.Contains(strings.Join(up.received(), "\n"), `"item_id":"item_1"`)
	})
	if r := strings.Join(up.received(), "\n"); strings.Contains(r, "response.cancel") {
		t.Fatalf("rewrite must not cancel the response: %s", r)
	}
}

func TestRealtimeToolGuardFoldedNames(t *testing.T) {
	h, up := newToolGuardHarness(t, `
guardrails:
  - name: no-shell
    type: tool_permission
    stage: both
    default_action: allow
    rules:
      - { id: deny-shell, tool_name: "shell", decision: deny }
`)
	c, _ := h.rtgDial(t)
	for i, name := range []string{"shell", "Shell", "SHELL", "ｓｈｅｌｌ", "she\u200bll", "s\u00adhell"} {
		c.send(map[string]any{"type": "session.update", "session": map[string]any{"tools": []any{map[string]any{"type": "function", "name": name}}}})
		if fwd := strings.Join(up.until(c.mark()), "\n"); strings.Contains(fwd, "session.update") {
			t.Errorf("declared %q reached the provider: %s", name, fwd)
		}
		if code, _, _ := rtErr(t, c.frame()); code != "content_policy_violation" {
			t.Errorf("declared %q: code %s", name, code)
		}
		item, _ := json.Marshal(map[string]any{"id": fmt.Sprintf("item_f%d", i), "type": "function_call", "status": "in_progress", "name": name,
			"call_id": fmt.Sprintf("call_f%d", i), "arguments": ""})
		up.push(`{"type":"response.output_item.added","item":` + string(item) + `}`)
		got := rtSync(c, up)
		if len(got) != 1 || !strings.Contains(got[0], "deny-shell") {
			t.Errorf("call of %q: %v", name, got)
		}
	}
	ok := `{"type":"response.output_item.added","item":{"id":"item_ok","type":"function_call","status":"in_progress","name":"shellfish","call_id":"call_ok","arguments":""}}`
	up.push(ok)
	if got := rtSync(c, up); len(got) != 1 || got[0] != ok {
		t.Fatalf("another tool: %v", got)
	}
}

// ---------- transports the gateway cannot inspect, and session tokens ----------

func TestRealtimeToolGuardWebRTCAndSecrets(t *testing.T) {
	h := newRealtimeHarness(t, rtgBlockCfg)
	key, _ := h.genKey(map[string]any{"models": []string{"rt"}})

	// WebRTC: refused, with a gateway key and with a session token, before anything reaches the provider.
	before := h.mock.Total()
	r := h.do("POST", "/v1/realtime/calls?model=rt", key, "v=0\r\n", "Content-Type", "application/sdp")
	if r.Status != 403 || errCode(t, r) != "permission_denied" || !strings.Contains(string(r.Body), "WebSocket") {
		t.Fatalf("WebRTC call under a tool guard: %d %s", r.Status, r.Body)
	}
	if h.mock.Total() != before {
		t.Fatal("the refused call reached the provider")
	}

	// Session tokens: minted (they only work at this gateway), the posted session is judged like a session.update.
	r = h.do("POST", "/v1/realtime/client_secrets", key, map[string]any{"model": "rt", "session": map[string]any{"type": "realtime", "model": "rt",
		"tools": []any{map[string]any{"type": "function", "name": "shell"}}}})
	if r.Status != 400 || !strings.Contains(string(r.Body), "Violated guardrail policy") || !strings.Contains(string(r.Body), "shell") {
		t.Fatalf("client_secrets with a denied tool: %d %s", r.Status, r.Body)
	}
	r = h.do("POST", "/v1/realtime/sessions", key, map[string]any{"model": "rt", "tools": []any{map[string]any{"type": "function", "name": "shell"}}})
	if r.Status != 400 || !strings.Contains(string(r.Body), "Violated guardrail policy") {
		t.Fatalf("sessions with a denied tool: %d %s", r.Status, r.Body)
	}
	r = h.do("POST", "/v1/realtime/client_secrets", key, map[string]any{"model": "rt", "session": map[string]any{"type": "realtime", "model": "rt",
		"tools": []any{map[string]any{"type": "function", "name": "get_weather"}}}})
	if r.Status != 200 {
		t.Fatalf("client_secrets with an allowed tool: %d %s", r.Status, r.Body)
	}
	token, _ := r.JSON(t)["value"].(string)
	if !strings.HasPrefix(token, rtTokenPrefix) {
		t.Fatalf("token: %s", r.Body)
	}
	if applied(r) != "tools" {
		t.Fatalf("applied guardrails header: %q", applied(r))
	}
	// The token cannot start a WebRTC call under the guard...
	r = h.do("POST", "/v1/realtime/calls", token, "v=0\r\n", "Content-Type", "application/sdp")
	if r.Status != 403 || !strings.Contains(string(r.Body), "WebSocket") {
		t.Fatalf("WebRTC call with a token under a tool guard: %d %s", r.Status, r.Body)
	}
	// ... and opens a WebSocket session on which the guard is enforced.
	c, _, err := h.rtDial("/v1/realtime", "", func(o *ws.DialOptions) { o.Subprotocols = []string{"realtime", rtCredentialSub + token} })
	if err != nil {
		t.Fatalf("WebSocket with a token: %v", err)
	}
	c.next("session.created")
	c.raw(`{"type":"session.update","session":{"tools":[` + fnTool("shell") + `]}}`)
	if code, _, _ := rtErr(t, c.frame()); code != "content_policy_violation" {
		t.Fatalf("code %s", code)
	}
	c.raw(`{"type":"session.update","session":{"tools":[` + fnTool("get_weather") + `]}}`)
	c.next("session.updated")

	// Without a tool guard nothing changes: calls are served (TestRealtimeWebRTCCallIsRelayedAndMetered) and a
	// session has no guard at all.
	h2 := newRealtimeHarness(t, "")
	r = h2.do("POST", "/v1/realtime/calls?model=rt", masterKey, "v=0\r\na=mock:end\r\n", "Content-Type", "application/sdp")
	if r.Status != 201 {
		t.Fatalf("WebRTC call without a tool guard: %d %s", r.Status, r.Body)
	}
}

// ---------- resources ----------

func TestRealtimeToolGuardNoLeakOnDenial(t *testing.T) {
	h, up := newToolGuardHarness(t, rtgArgsCfg)
	key, _ := h.genKey(map[string]any{"models": []string{"rtg"}})
	cycle := func(i int) {
		c, _, err := ws.Dial(t.Context(), wsURL(h.gw.URL, "/v1/realtime?model=rtg"), ws.DialOptions{
			Header: http.Header{"Authorization": {"Bearer " + key}}, HandshakeTimeout: 10 * time.Second})
		if err != nil {
			t.Errorf("dial %d: %v", i, err)
			return
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, _, err := c.ReadMessage(); err != nil { // session.created
			t.Errorf("session %d: %v", i, err)
			return
		}
		// A denied declaration answer, then the session ends while a call is still held (i even) or with the
		// client gone without a close (i%3 == 0).
		_ = c.WriteMessage(ws.OpText, []byte(`{"type":"conversation.item.create","item":{"type":"function_call","name":"shell","arguments":"{}"}}`))
		if _, data, err := c.ReadMessage(); err != nil || !bytes.Contains(data, []byte("Violated guardrail policy")) {
			t.Errorf("session %d: %s %v", i, data, err)
		}
		if i%3 == 0 {
			_ = c.NetConn().Close()
			return
		}
		_ = c.WriteClose(ws.CloseNormal, "")
		for {
			if _, _, err := c.ReadMessage(); err != nil {
				return
			}
		}
	}
	// Provider side: every connection gets a call that is held, then one that is denied (cancel + delete go out).
	stop := make(chan struct{})
	var feeder sync.WaitGroup
	feeder.Add(1)
	go func() {
		defer feeder.Done()
		seen := 0
		for {
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
			}
			up.mu.Lock()
			fresh := append([]*ws.Conn(nil), up.conns[seen:]...)
			seen = len(up.conns)
			up.recv = up.recv[:0]
			up.mu.Unlock()
			for _, uc := range fresh {
				for _, f := range []string{fnAdded("resp_1", "item_1", "call_1", "bash"), fnDelta("resp_1", "item_1", "call_1", "{"),
					fnAdded("resp_1", "item_2", "call_2", "bash"), fnArgsDone("resp_1", "item_2", "call_2", "bash", `{"command":"rm -rf /"}`)} {
					_ = uc.WriteMessage(ws.OpText, []byte(f))
				}
			}
		}
	}()
	for i := 0; i < 10; i++ {
		cycle(i)
	}
	eventually(t, "warm-up sessions gone", func() bool { return h.app.realtimeSessionCount() == 0 })
	time.Sleep(400 * time.Millisecond)
	before := runtime.NumGoroutine()
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i := 0; i < 120; i++ {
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
	close(stop)
	feeder.Wait()
	deadline := time.Now().Add(10 * time.Second)
	for {
		runtime.GC()
		after := runtime.NumGoroutine()
		if after <= before+5 {
			break
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			t.Fatalf("goroutines: %d before, %d after\n%s", before, after, buf[:runtime.Stack(buf, true)])
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// ---------- units ----------

func TestRealtimeToolGuardSniffType(t *testing.T) {
	for in, want := range map[string]string{
		`{"type":"session.update"}`:                                     "session.update",
		` { "type" : "response.done" , "x" : {"type":"nested"} } `:      "response.done",
		`{"x":{"type":"nested"},"y":"\"type\":\"z\"","type":"a.b"}`:     "a.b",
		`{"x":[{"type":"nested"},"}"],"type":"a.b","z":1.5e3}`:          "a.b",
		`{"\u0074ype":"session.\u0075pdate"}`:                           "session.update",
		`{"ty\u0070e":"a","x":"\\"}`:                                    "a",
		`{"audio":"` + strings.Repeat("QUJD", 4096) + `","type":"a_b"}`: "a_b",
		// refused
		`{"type":"a","type":"b"}`:        "",
		`{"type":"a","typ\u0065":"a"}`:   "",
		`{"Type":"a"}`:                   "",
		`{"TYPE":"a","type":"b"}`:        "",
		`{"type":"a b"}`:                 "",
		`{"type":"a\u0000"}`:             "",
		`{"type":"sessión.update"}`:      "",
		`{"type":""}`:                    "",
		`{"type":1}`:                     "",
		`{"type":null}`:                  "",
		`{"type":["a"]}`:                 "",
		`{"x":{"type":"a"}}`:             "",
		`{}`:                             "",
		`[{"type":"a"}]`:                 "",
		`"type"`:                         "",
		`{"type":"a"} {"type":"b"}`:      "",
		`{"type":"a",}`:                  "",
		`{"type":"a"`:                    "",
		`{'type':'a'}`:                   "",
		``:                               "",
		"\ufeff" + `{"type":"a"}`:        "",
		`{"type":"a","x":"unterminated}`: "",
	} {
		got, ok := rtSniffType([]byte(in))
		if string(got) != want || ok != (want != "") {
			t.Errorf("rtSniffType(%.60q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for in, ok := range map[string]bool{
		`{"a":{"b":[1,{"c":null}]},"d":1.0}`: true,
		`{"a":1,"a":2}`:                      false,
		`{"a":{"b":1,"b":2}}`:                false,
		`{"a":[{"b":1,"\u0062":2}]}`:         false,
		`{"a":1} 2`:                          false,
		`[1]`:                                false,
		strings.Repeat(`{"a":`, rtToolMaxDepth+1) + `1` + strings.Repeat(`}`, rtToolMaxDepth+1): false,
	} {
		if _, err := rtDecodeStrict([]byte(in)); (err == nil) != ok {
			t.Errorf("rtDecodeStrict(%.40q): err %v, want ok=%v", in, err, ok)
		}
	}
}

// A caller without a tool_permission guardrail has no guard: the pump pays one nil check per frame. With a
// guard, the bulk of a session (audio) is passed on after the type check, without allocating.
func TestRealtimeToolGuardCost(t *testing.T) {
	if g := newRTToolGuard(&rtSession{client: &ws.Conn{}}, nil); g != nil {
		t.Fatal("a nil guardrail set must not produce a guard")
	}
	if g := newRTToolGuard(&rtSession{client: &ws.Conn{}}, &guardrail.Set{}); g != nil {
		t.Fatal("a set without tool_permission guardrails must not produce a guard")
	}
	// The no-guard path of the pump, as it is written there.
	var s rtSession
	frame := []byte(`{"type":"response.output_audio.delta","response_id":"resp_1","item_id":"item_1","delta":"` + strings.Repeat("QUJD", 8192) + `"}`)
	var sink int
	if n := testing.AllocsPerRun(1000, func() {
		data := frame
		if s.tg != nil {
			data, _ = s.tg.upstream(ws.OpText, data)
		}
		sink += len(data)
	}); n != 0 {
		t.Fatalf("no-guard path allocates %v per frame", n)
	}
	// With a guard: audio in both directions.
	g := &rtToolGuard{out: true}
	appendEv := []byte(`{"type":"input_audio_buffer.append","audio":"` + strings.Repeat("QUJD", 8192) + `"}`)
	if n := testing.AllocsPerRun(1000, func() {
		a, d1 := g.upstream(ws.OpText, frame)
		b, d2 := g.client(ws.OpText, appendEv)
		if d1 || d2 || len(a) != len(frame) || len(b) != len(appendEv) {
			panic("audio must pass")
		}
	}); n != 0 && !rtRaceEnabled {
		t.Fatalf("guarded audio path allocates %v per frame", n)
	}
}

func BenchmarkRealtimeToolGuardAudioDelta(b *testing.B) {
	frame := []byte(`{"type":"response.output_audio.delta","response_id":"resp_1","item_id":"item_1","delta":"` + strings.Repeat("QUJD", 4096) + `"}`)
	b.Run("no_guard", func(b *testing.B) {
		var s rtSession
		b.ReportAllocs()
		b.SetBytes(int64(len(frame)))
		for i := 0; i < b.N; i++ {
			data := frame
			if s.tg != nil {
				data, _ = s.tg.upstream(ws.OpText, data)
			}
			_ = data
		}
	})
	b.Run("guard", func(b *testing.B) {
		g := &rtToolGuard{out: true}
		b.ReportAllocs()
		b.SetBytes(int64(len(frame)))
		for i := 0; i < b.N; i++ {
			if _, drop := g.upstream(ws.OpText, frame); drop {
				b.Fatal("dropped")
			}
		}
	})
}
