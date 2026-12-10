package guardrail

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"stllm/internal/config"
)

func regexCfg(action string, pats ...string) config.Guardrail {
	c := config.Guardrail{Name: "re", Type: "regex", Stage: "both", Action: action}
	for i := 0; i+1 < len(pats); i += 2 {
		c.Patterns = append(c.Patterns, config.GuardrailPattern{Name: pats[i], Regex: pats[i+1]})
	}
	return c
}

func TestRegexGuardrail(t *testing.T) {
	pats := []string{"employee_id", `\bEMP-\d{6}\b`, "project", `(?i)project\s+(apollo|zeus)`, "", `内部编号[A-Z]{2}\d{4}`, "empty", `x*`}
	// block
	e := mustEngine(t, regexCfg("block", pats...))
	out, v := e.Select(nil).CheckInput(bg, "my id is EMP-123456 ok")
	if !v.Blocked || v.Category != "employee_id" || v.Guardrail != "re" || out != "my id is EMP-123456 ok" {
		t.Errorf("block: %+v", v)
	}
	if strings.Contains(v.Message, "EMP-123456") || !strings.Contains(v.Message, "已被拦截") {
		t.Errorf("message: %q", v.Message)
	}
	if len(v.Hits) != 1 || v.Hits[0] != (Hit{"re", "employee_id", "EM***56"}) {
		t.Errorf("hits: %+v", v.Hits)
	}
	if _, v := e.Select(nil).CheckInput(bg, "EMP-12345 EMP-1234567 projects"); v.Blocked {
		t.Errorf("false positive: %+v", v)
	}
	if _, v := e.Select(nil).CheckInput(bg, "内部编号AB1234"); !v.Blocked || v.Category != "regex" {
		t.Errorf("unnamed pattern: %+v", v)
	}
	if _, v := e.Select(nil).CheckInput(bg, "yyy"); v.Blocked || len(v.Hits) != 0 {
		t.Errorf("empty-match pattern must not hit: %+v", v)
	}
	if _, v := e.Select(nil).CheckInput(bg, "yyxxy"); !v.Blocked || v.Category != "empty" {
		t.Errorf("non-empty match of x*: %+v", v)
	}
	// mask
	e = mustEngine(t, regexCfg("mask", pats[:6]...))
	out, v = e.Select(nil).CheckInput(bg, "工号EMP-123456参与Project  Apollo，内部编号ZX0001。")
	if want := "工号[已脱敏:employee_id]参与[已脱敏:project]，[已脱敏:regex]。"; out != want || v.Masked != 3 || v.Blocked {
		t.Errorf("mask: %q %+v", out, v)
	}
	// log
	e = mustEngine(t, regexCfg("log", pats[:6]...))
	out, v = e.Select(nil).CheckInput(bg, "EMP-123456 and project zeus")
	if out != "EMP-123456 and project zeus" || v.Blocked || v.Masked != 0 || len(v.Hits) != 2 || v.Hits[1].Category != "project" || v.Hits[1].Match != "pr***us" {
		t.Errorf("log: %q %+v", out, v)
	}
	// overlapping patterns: the longest match wins, ties go to the pattern configured first
	e = mustEngine(t, regexCfg("mask", "short", `abc`, "long", `abcdef`, "dup", `abcdef`))
	if out, _ := e.Select(nil).CheckInput(bg, "xabcdefx abc"); out != "x[已脱敏:long]x [已脱敏:short]" {
		t.Errorf("overlap: %q", out)
	}
	if _, err := New(cfgList(regexCfg("block", "bad", `(unclosed`)), nil); err == nil || !strings.Contains(err.Error(), "bad") {
		t.Errorf("bad regex: %v", err)
	}
}

func TestNewValidation(t *testing.T) {
	bad := []config.Guardrail{
		{Name: "a", Type: "nope"},
		{Name: "a", Type: "pii", Stage: "sideways"},
		{Name: "a", Type: "pii", Action: "explode"},
		{Name: "a", Type: "webhook"},
		{Name: "a", Type: "webhook", Webhook: config.GuardrailWebhook{URL: "ftp://x/y"}},
	}
	for _, c := range bad {
		if _, err := New(cfgList(c), nil); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
	if _, err := New(cfgList(piiCfg("mask"), piiCfg("mask")), nil); err == nil || !strings.Contains(err.Error(), "重复") {
		t.Errorf("duplicate names: %v", err)
	}
	// Defaults when New is handed raw (un-defaulted) config: stage input, pii → mask, others → block, default_on.
	e := mustEngine(t, config.Guardrail{Type: "pii"}, config.Guardrail{Type: "keyword", Keywords: []string{"违禁"}})
	if fmt.Sprint(e.Names()) != "[pii-0 keyword-1]" {
		t.Errorf("names %v", e.Names())
	}
	s := e.Select(nil)
	if !s.HasInput() || s.HasOutput() || s.NeedsOutputBuffering() {
		t.Error("default stage must be input")
	}
	if out, v := s.CheckInput(bg, "电话13812345678"); out != "电话138****5678" || v.Blocked {
		t.Errorf("pii default action: %q %+v", out, v)
	}
	if _, v := s.CheckInput(bg, "违禁"); !v.Blocked || v.Guardrail != "keyword-1" {
		t.Errorf("keyword default action: %+v", v)
	}
}

func TestStageActionMatrix(t *testing.T) {
	const text = "含有违禁词和电话13812345678"
	for _, stage := range []string{"input", "output", "both"} {
		for _, act := range []string{"block", "mask", "log"} {
			kw := kwCfg(act, "违禁词")
			kw.Stage = stage
			p := piiCfg(act)
			p.Stage = stage
			s := mustEngine(t, kw, p).Select(nil)
			in, out := stage != "output", stage != "input"
			if s.HasInput() != in || s.HasOutput() != out {
				t.Errorf("%s/%s: HasInput=%v HasOutput=%v", stage, act, s.HasInput(), s.HasOutput())
			}
			if s.NeedsOutputBuffering() != (out && act == "mask") {
				t.Errorf("%s/%s: NeedsOutputBuffering=%v", stage, act, s.NeedsOutputBuffering())
			}
			for _, side := range []string{"input", "output"} {
				var got string
				var v Verdict
				active := in
				if side == "input" {
					got, v = s.CheckInput(bg, text)
				} else {
					got, v = s.CheckOutput(bg, text)
					active = out
				}
				id := stage + "/" + act + "/" + side
				switch {
				case !active:
					if got != text || v.Blocked || v.Masked != 0 || len(v.Hits) != 0 {
						t.Errorf("%s: inactive stage acted: %q %+v", id, got, v)
					}
				case act == "block":
					// The first guardrail blocks; the second never runs.
					if !v.Blocked || v.Guardrail != "kw" || v.Category != "keyword" || len(v.Hits) != 1 || v.Masked != 0 || v.Message == "" {
						t.Errorf("%s: %+v", id, v)
					}
					wantSubject := map[string]string{"input": "请求内容", "output": "模型输出"}[side]
					if !strings.HasPrefix(v.Message, wantSubject) {
						t.Errorf("%s: message %q", id, v.Message)
					}
				case act == "mask":
					if got != "含有***和电话138****5678" || v.Blocked || v.Masked != 2 || len(v.Hits) != 2 {
						t.Errorf("%s: %q %+v", id, got, v)
					}
				case act == "log":
					if got != text || v.Blocked || v.Masked != 0 || len(v.Hits) != 2 || v.Guardrail != "" || v.Message != "" {
						t.Errorf("%s: %q %+v", id, got, v)
					}
				}
			}
		}
	}
}

func TestPipelineOrderAndHitCap(t *testing.T) {
	// A mask guardrail feeds its output to the next one; a later block sees the masked text.
	p := piiCfg("mask")
	re := regexCfg("block", "digits", `\d{11}`)
	if _, v := mustEngine(t, p, re).Select(nil).CheckInput(bg, "13812345678"); v.Blocked || v.Masked != 1 {
		t.Errorf("mask-then-block: %+v", v)
	}
	if _, v := mustEngine(t, re, p).Select(nil).CheckInput(bg, "13812345678"); !v.Blocked || v.Masked != 0 {
		t.Errorf("block-then-mask: %+v", v)
	}
	// Hits are capped at 32 while masking still covers everything.
	text := strings.Repeat("13812345678 ", 100)
	out, v := mustEngine(t, p).Select(nil).CheckInput(bg, text)
	if v.Masked != 100 || len(v.Hits) != maxHits || strings.Contains(out, "13812345678") || strings.Count(out, "138****5678") != 100 {
		t.Errorf("cap: masked=%d hits=%d", v.Masked, len(v.Hits))
	}
	_, v = mustEngine(t, kwCfg("log", "词")).Select(nil).CheckInput(bg, strings.Repeat("词", 500))
	if len(v.Hits) != maxHits {
		t.Errorf("log cap: %d", len(v.Hits))
	}
}

func TestSelect(t *testing.T) {
	on := kwCfg2("always", "block", "甲甲")
	off := kwCfg2("optin", "block", "乙乙")
	off.DefaultOn = boolp(false)
	on.Stage, off.Stage = "input", "input"
	off2 := kwCfg2("optin-out", "mask", "丙丙")
	off2.DefaultOn = boolp(false)
	off2.Stage = "output"
	e := mustEngine(t, on, off, off2)
	if fmt.Sprint(e.Names()) != "[always optin optin-out]" {
		t.Errorf("Names: %v", e.Names())
	}
	def := e.Select(nil)
	if def != e.Select([]string{}) || def != e.Select([]string{"unknown", "always"}) {
		t.Error("default selection should be shared")
	}
	if _, v := def.CheckInput(bg, "乙乙"); v.Blocked {
		t.Error("opt-in guardrail active by default")
	}
	if _, v := def.CheckInput(bg, "甲甲"); !v.Blocked {
		t.Error("default_on guardrail inactive")
	}
	if def.HasOutput() || def.NeedsOutputBuffering() {
		t.Error("default set has no output guardrails")
	}
	sel := e.Select([]string{"nope", "optin"})
	if _, v := sel.CheckInput(bg, "乙乙"); !v.Blocked || v.Guardrail != "optin" {
		t.Errorf("opt-in not applied: %+v", v)
	}
	if _, v := sel.CheckInput(bg, "甲甲"); !v.Blocked || v.Guardrail != "always" {
		t.Error("default_on guardrail dropped by opt-in selection")
	}
	if sel.HasOutput() {
		t.Error("optin-out not selected")
	}
	sel = e.Select([]string{"optin-out", "optin-out"})
	if !sel.HasOutput() || !sel.NeedsOutputBuffering() {
		t.Error("optin-out selected")
	}
	if out, v := sel.CheckOutput(bg, "丙丙"); out != "***" || v.Masked != 1 {
		t.Errorf("optin-out mask: %q", out)
	}
	// nil receivers are no-ops.
	var ne *Engine
	var ns *Set
	if ne.Select([]string{"x"}) != nil || ne.Names() != nil {
		t.Error("nil engine")
	}
	if ns.HasInput() || ns.HasOutput() || ns.NeedsOutputBuffering() {
		t.Error("nil set flags")
	}
	if out, v := ns.CheckInput(bg, "甲甲"); out != "甲甲" || v.Blocked {
		t.Error("nil set CheckInput")
	}
	if out, v := ns.CheckOutput(bg, "甲甲"); out != "甲甲" || v.Blocked {
		t.Error("nil set CheckOutput")
	}
	c := ns.NewStreamChecker(bg)
	if v := c.Feed("甲甲"); v.Blocked {
		t.Error("nil set stream")
	}
	if v := c.Finish(); v.Blocked || len(v.Hits) != 0 {
		t.Error("nil set stream finish")
	}
	empty := mustEngine(t)
	if s := empty.Select(nil); s.HasInput() || s.HasOutput() {
		t.Error("empty engine")
	}
}

func TestMergeVerdicts(t *testing.T) {
	a := Verdict{Masked: 2, Hits: []Hit{{"g1", "phone", "138****5678"}, {"g1", "email", "a***@b.cn"}}}
	b := Verdict{Blocked: true, Guardrail: "g2", Category: "keyword", Message: "第一条", Hits: []Hit{{"g2", "keyword", "x"}}}
	c := Verdict{Blocked: true, Guardrail: "g3", Category: "regex", Message: "第二条", Masked: 1}
	m := MergeVerdicts(a, b, c)
	if !m.Blocked || m.Guardrail != "g2" || m.Category != "keyword" || m.Message != "第一条" || m.Masked != 3 || len(m.Hits) != 3 || m.Hits[2].Guardrail != "g2" {
		t.Errorf("merge: %+v", m)
	}
	if z := MergeVerdicts(); z.Blocked || z.Hits != nil || z.Masked != 0 {
		t.Errorf("empty merge: %+v", z)
	}
	if z := MergeVerdicts(a, Verdict{}); z.Blocked || z.Masked != 2 || len(z.Hits) != 2 {
		t.Errorf("merge without block: %+v", z)
	}
	var many []Verdict
	for i := 0; i < 20; i++ {
		many = append(many, a)
	}
	if z := MergeVerdicts(many...); len(z.Hits) != maxHits || z.Masked != 40 {
		t.Errorf("merge cap: %d hits", len(z.Hits))
	}
	// Merging must not alias the inputs.
	m.Hits[0].Match = "changed"
	if a.Hits[0].Match != "138****5678" {
		t.Error("MergeVerdicts aliases input hits")
	}
}

// --- webhook -------------------------------------------------------------------------------------

type hookServer struct {
	*httptest.Server
	calls   atomic.Int32
	lastReq atomic.Value // webhookRequest
	lastHdr atomic.Value // http.Header
	handler atomic.Value // func(w http.ResponseWriter, req webhookRequest)
}

func newHookServer(t testing.TB, h func(w http.ResponseWriter, req webhookRequest)) *hookServer {
	hs := &hookServer{}
	hs.handler.Store(h)
	hs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hs.calls.Add(1)
		body, _ := io.ReadAll(r.Body)
		var req webhookRequest
		if err := json.Unmarshal(body, &req); err != nil || r.Method != http.MethodPost {
			http.Error(w, "bad", 400)
			return
		}
		hs.lastReq.Store(req)
		hs.lastHdr.Store(r.Header.Clone())
		hs.handler.Load().(func(http.ResponseWriter, webhookRequest))(w, req)
	}))
	t.Cleanup(hs.Close)
	return hs
}

func hookCfg(url, action string, failOpen bool) config.Guardrail {
	return config.Guardrail{Name: "hook", Type: "webhook", Stage: "both", Action: action,
		Webhook: config.GuardrailWebhook{URL: url, Timeout: config.Duration(300 * time.Millisecond), FailOpen: failOpen,
			Headers: map[string]string{"Authorization": "Bearer hook-token", "X-Tenant": "t1"}}}
}

func respond(action, text, category, message string) func(http.ResponseWriter, webhookRequest) {
	return func(w http.ResponseWriter, _ webhookRequest) {
		m := map[string]any{"action": action, "category": category, "message": message}
		if text != "" {
			m["text"] = text
		}
		json.NewEncoder(w).Encode(m)
	}
}

func TestWebhook(t *testing.T) {
	hs := newHookServer(t, respond("allow", "", "", ""))
	s := mustEngine(t, hookCfg(hs.URL, "block", false)).Select(nil)

	// allow
	out, v := s.CheckInput(bg, "你好 hello")
	if out != "你好 hello" || v.Blocked || len(v.Hits) != 0 {
		t.Errorf("allow: %q %+v", out, v)
	}
	req := hs.lastReq.Load().(webhookRequest)
	hdr := hs.lastHdr.Load().(http.Header)
	if req.Stage != "input" || req.Text != "你好 hello" || hdr.Get("Authorization") != "Bearer hook-token" || hdr.Get("X-Tenant") != "t1" || hdr.Get("Content-Type") != "application/json" {
		t.Errorf("request: %+v %v", req, hdr)
	}
	s.CheckOutput(bg, "out")
	if req := hs.lastReq.Load().(webhookRequest); req.Stage != "output" {
		t.Errorf("stage: %+v", req)
	}

	// block with message + category
	hs.handler.Store(respond("block", "", "politics", "内容不合规，请修改后重试"))
	_, v = s.CheckInput(bg, "bad")
	if !v.Blocked || v.Guardrail != "hook" || v.Category != "politics" || v.Message != "内容不合规，请修改后重试" || len(v.Hits) != 1 || v.Hits[0].Match != "" {
		t.Errorf("block: %+v", v)
	}
	// block without message/category → defaults
	hs.handler.Store(respond("BLOCK", "", "", ""))
	_, v = s.CheckOutput(bg, "bad")
	if !v.Blocked || v.Category != "webhook" || !strings.HasPrefix(v.Message, "模型输出") {
		t.Errorf("block defaults: %+v", v)
	}
	// mask
	hs.handler.Store(respond("mask", "masked by hook", "pii", ""))
	out, v = s.CheckInput(bg, "secret stuff")
	if out != "masked by hook" || v.Blocked || v.Masked != 1 || len(v.Hits) != 1 || v.Hits[0].Category != "pii" {
		t.Errorf("mask: %q %+v", out, v)
	}
	// mask to empty string is legitimate
	hs.handler.Store(func(w http.ResponseWriter, _ webhookRequest) { io.WriteString(w, `{"action":"mask","text":""}`) })
	if out, v = s.CheckInput(bg, "secret"); out != "" || v.Masked != 1 || v.Blocked {
		t.Errorf("mask empty: %q %+v", out, v)
	}

	// failures, fail-closed
	failures := map[string]func(http.ResponseWriter, webhookRequest){
		"500":            func(w http.ResponseWriter, _ webhookRequest) { http.Error(w, "boom", 500) },
		"302":            func(w http.ResponseWriter, _ webhookRequest) { w.WriteHeader(304) },
		"bad json":       func(w http.ResponseWriter, _ webhookRequest) { io.WriteString(w, "<html>") },
		"unknown action": respond("maybe", "", "", ""),
		"mask w/o text":  respond("mask", "", "", ""),
		"timeout":        func(w http.ResponseWriter, _ webhookRequest) { time.Sleep(800 * time.Millisecond) },
		"huge response": func(w http.ResponseWriter, _ webhookRequest) {
			io.WriteString(w, `{"action":"allow","message":"`+strings.Repeat("x", webhookMaxResponse)+`"}`)
		},
	}
	open := mustEngine(t, hookCfg(hs.URL, "block", true)).Select(nil)
	logOnly := mustEngine(t, hookCfg(hs.URL, "log", false)).Select(nil)
	for name, h := range failures {
		hs.handler.Store(h)
		start := time.Now()
		out, v = s.CheckInput(bg, "text")
		if !v.Blocked || v.Category != "webhook_error" || v.Guardrail != "hook" || !strings.Contains(v.Message, "内容安全服务暂不可用") || out != "text" {
			t.Errorf("fail-closed %s: %+v", name, v)
		}
		if name == "timeout" && time.Since(start) > 700*time.Millisecond {
			t.Errorf("timeout not enforced: %v", time.Since(start))
		}
		out, v = open.CheckInput(bg, "text")
		if v.Blocked || out != "text" || len(v.Hits) != 1 || v.Hits[0].Category != "webhook_error" {
			t.Errorf("fail-open %s: %+v", name, v)
		}
		if _, v = logOnly.CheckInput(bg, "text"); v.Blocked {
			t.Errorf("log action must never block (%s)", name)
		}
	}
	// connection refused
	hs.Close()
	if _, v = s.CheckInput(bg, "text"); !v.Blocked || v.Category != "webhook_error" {
		t.Errorf("refused, fail-closed: %+v", v)
	}
	if _, v = open.CheckInput(bg, "text"); v.Blocked {
		t.Errorf("refused, fail-open: %+v", v)
	}
}

func TestWebhookLogActionAndCancel(t *testing.T) {
	hs := newHookServer(t, respond("block", "", "abuse", "no"))
	s := mustEngine(t, hookCfg(hs.URL, "log", false)).Select(nil)
	out, v := s.CheckInput(bg, "text")
	if v.Blocked || out != "text" || len(v.Hits) != 1 || v.Hits[0].Category != "abuse" {
		t.Errorf("log+block: %+v", v)
	}
	hs.handler.Store(respond("mask", "MASKED", "", ""))
	if out, v = s.CheckInput(bg, "text"); out != "text" || v.Masked != 0 || len(v.Hits) != 1 {
		t.Errorf("log+mask: %q %+v", out, v)
	}
	// A cancelled request context fails the call (fail-closed here).
	ctx, cancel := context.WithCancel(bg)
	cancel()
	s = mustEngine(t, hookCfg(hs.URL, "block", false)).Select(nil)
	if _, v = s.CheckInput(ctx, "text"); !v.Blocked || v.Category != "webhook_error" {
		t.Errorf("cancelled ctx: %+v", v)
	}
}

func TestWebhookTextCap(t *testing.T) {
	hs := newHookServer(t, func(w http.ResponseWriter, req webhookRequest) {
		json.NewEncoder(w).Encode(map[string]any{"action": "mask", "text": fmt.Sprintf("[%d]", len(req.Text))})
	})
	s := mustEngine(t, hookCfg(hs.URL, "mask", false)).Select(nil)
	// 3-byte runes: the cap (262144) is not a multiple of 3, so the cut must back off to a rune boundary.
	text := strings.Repeat("中", webhookMaxText/3+100)
	out, v := s.CheckInput(bg, text)
	sent := webhookMaxText / 3 * 3
	if want := fmt.Sprintf("[%d]", sent) + text[sent:]; out != want || v.Masked != 1 {
		t.Errorf("cap: got prefix %q len %d, want len %d", out[:12], len(out), len(want))
	}
}

// --- concurrency ---------------------------------------------------------------------------------

func TestConcurrencyHammer(t *testing.T) {
	hs := newHookServer(t, func(w http.ResponseWriter, req webhookRequest) {
		if strings.Contains(req.Text, "HOOKBLOCK") {
			json.NewEncoder(w).Encode(map[string]any{"action": "block"})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"action": "allow"})
	})
	optin := kwCfg2("optin", "block", "仅限选择")
	optin.DefaultOn = boolp(false)
	hook := hookCfg(hs.URL, "block", false)
	hook.Webhook.Timeout = config.Duration(5 * time.Second)
	e := mustEngine(t,
		piiCfg("mask", entityNames[:]...),
		kwCfg2("kw", "mask", append(randomWords(5000, 7), "敏感词")...),
		regexCfg("log", "emp", `EMP-\d{6}`),
		optin, hook,
	)
	type tc struct{ in, out string }
	cases := []tc{
		{"电话13812345678，证件11010519491231002X", "电话138****5678，证件110105********002X"},
		{"这是敏 感 词 EMP-123456", "这是*** EMP-123456"},
		{"clean text 干净文本 1234", "clean text 干净文本 1234"},
		{"卡4111 1111 1111 1111 邮箱bob@example.com", "卡4111 **** **** 1111 邮箱b***@example.com"},
	}
	var wg sync.WaitGroup
	var fails atomic.Int32
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 150; i++ {
				c := cases[(g+i)%len(cases)]
				var s *Set
				if i%3 == 0 {
					s = e.Select([]string{"optin"})
				} else {
					s = e.Select(nil)
				}
				if out, v := s.CheckInput(bg, c.in); out != c.out || v.Blocked {
					fails.Add(1)
				}
				if out, v := s.CheckOutput(bg, c.in); out != c.out || v.Blocked {
					fails.Add(1)
				}
				if i%10 == 0 {
					if _, v := s.CheckInput(bg, "HOOKBLOCK"); !v.Blocked || v.Guardrail != "hook" {
						fails.Add(1)
					}
					if _, v := e.Select([]string{"optin"}).CheckInput(bg, "仅限选择"); !v.Blocked || v.Guardrail != "optin" {
						fails.Add(1)
					}
				}
				sc := s.NewStreamChecker(bg)
				for _, r := range c.in {
					sc.Feed(string(r))
				}
				if v := sc.Finish(); v.Blocked || (c.in != c.out) != (len(v.Hits) > 0) {
					fails.Add(1)
				}
			}
		}(g)
	}
	wg.Wait()
	if n := fails.Load(); n != 0 {
		t.Fatalf("%d concurrent checks returned wrong results", n)
	}
}
