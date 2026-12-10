package server

import (
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"stllm/internal/core"
	"stllm/internal/mockllm"
)

// autoModels are the deployments and auto-routers of the auto-router tests (%[1]s = mock URL). Every target
// has its own upstream key, so mock.Hits tells which one served.
const autoModels = `
  - model_name: cheap
    params: { model: custom/mock-cheap, api_base: %[1]s/v1, api_key: cheap-key }
    model_info: { input_cost_per_mtok: 1000, output_cost_per_mtok: 1000 }
  - model_name: big
    params: { model: custom/mock-big, api_base: %[1]s/v1, api_key: big-key }
    model_info: { input_cost_per_mtok: 9000, output_cost_per_mtok: 9000 }
  - model_name: tiny-context
    params: { model: custom/mock-tiny, api_base: %[1]s/v1, api_key: fail-context }
  - model_name: vl
    params: { model: custom_anthropic/mock-vl, api_base: %[1]s, api_key: vl-key }
  - model_name: abroad
    params: { model: custom/mock-abroad, api_base: %[1]s/v1, api_key: abroad-key, region: global }
  - model_name: embed-slow
    params: { model: custom/mock-embed, api_base: %[1]s/v1, api_key: slow-600ms }
    model_info: { mode: embedding }
  - model_name: embed-down
    params: { model: custom/mock-embed, api_base: %[1]s/v1, api_key: fail-500 }
    model_info: { mode: embedding }
  - model_name: embed-empty
    params: { model: custom/mock-embed, api_base: %[1]s/v1, api_key: embed-empty }
    model_info: { mode: embedding }
  - model_name: smart
    params:
      model: auto_router/rules
      api_key: marker-key-never-used
      api_base: http://127.0.0.1:9/never-used
      auto_router_rules:
        default_model: tiny-context
        context_window_fallbacks: [big]
        rules:
          - { name: vision, has_images: true, model: vl }
          - { name: tools, has_tools: true, model: big }
          - { name: abroad, keywords: [海外], model: abroad }
          - { name: code, keywords: [代码], regex: ['(?i)traceback'], model: wild/coder }
          - { name: long, min_prompt_tokens: 300, model: big }
          - { name: plain, keywords: [便宜], model: cheap }
    model_info: { input_cost_per_mtok: 99999999, output_cost_per_mtok: 99999999 }
  - model_name: tiered
    params:
      model: auto_router/complexity_router
      complexity_router_config:
        tiers: { SIMPLE: cheap, MEDIUM: cheap, COMPLEX: big, REASONING: big }
  - model_name: intent
    params:
      model: auto_router/intent
      auto_router_default_model: cheap
      auto_router_embedding_model: embed
      auto_router_config: '{"routes":[{"name":"big","utterances":["summarize this quarterly revenue report into three bullet points","审查这份采购合同的风险条款"],"score_threshold":0.6}]}'
  - model_name: intent-slow
    params:
      model: auto_router/intent-slow
      auto_router_default_model: cheap
      auto_router_embedding_model: embed-slow
      auto_router_timeout_ms: 150
      auto_router_config: '{"routes":[{"name":"big","utterances":["anything"]}]}'
  - model_name: intent-down
    params:
      model: auto_router/intent-down
      auto_router_default_model: cheap
      auto_router_embedding_model: embed-down
      auto_router_config: '{"routes":[{"name":"big","utterances":["anything"]}]}'
  - model_name: intent-empty
    params:
      model: auto_router/intent-empty
      auto_router_default_model: cheap
      auto_router_embedding_model: embed-empty
      auto_router_config: '{"routes":[{"name":"big","utterances":["anything"]}]}'
`

func newAutoHarness(t *testing.T, tail string) *harness {
	t.Helper()
	mock := mockllm.New()
	up := httptest.NewServer(mock.Handler())
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf(baseConfig+autoModels, up.URL, dir)+tail), 0o600); err != nil {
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

// routed asserts the auto-router headers of a successful response.
func routed(t *testing.T, r resp, router, target, via string) {
	t.Helper()
	if r.Status != 200 {
		t.Fatalf("status %d: %s", r.Status, r.Body)
	}
	if got := r.Header.Get("X-Stllm-Auto-Router"); got != router {
		t.Fatalf("X-Stllm-Auto-Router = %q, want %q (%v)", got, router, r.Header)
	}
	if got := r.Header.Get("X-Stllm-Auto-Router-Target"); got != target {
		t.Fatalf("X-Stllm-Auto-Router-Target = %q, want %q (reason %q)", got, target, r.Header.Get("X-Stllm-Auto-Router-Reason"))
	}
	if got := r.Header.Get("X-Stllm-Auto-Router-Via"); got != via {
		t.Fatalf("X-Stllm-Auto-Router-Via = %q, want %q (reason %q)", got, via, r.Header.Get("X-Stllm-Auto-Router-Reason"))
	}
}

func (h *harness) newModel(name string, params map[string]any, info map[string]any) string {
	h.t.Helper()
	body := map[string]any{"model_name": name, "litellm_params": params}
	if info != nil {
		body["model_info"] = info
	}
	r := h.do("POST", "/model/new", masterKey, body)
	if r.Status != 200 {
		h.t.Fatalf("/model/new %s: %d %s", name, r.Status, r.Body)
	}
	return r.JSON(h.t)["model_id"].(string)
}

func (h *harness) mockModel(name, upstreamKey string, extra ...any) string {
	p := map[string]any{"model": "custom/mock-" + name, "api_base": h.up.URL + "/v1", "api_key": upstreamKey}
	for i := 0; i+1 < len(extra); i += 2 {
		p[extra[i].(string)] = extra[i+1]
	}
	return h.newModel(name, p, nil)
}

func TestAutoRouterRules(t *testing.T) {
	h := newAutoHarness(t, "")
	key, hash := h.genKey(map[string]any{"key_alias": "auto"})

	// A rule on the current ask: the target serves, at the target's price, with the target's credential.
	r := h.do("POST", "/v1/chat/completions", key, chatBody("smart", "这个便宜的模型就行"))
	routed(t, r, "smart", "cheap", "rule")
	if r.Header.Get("X-Stllm-Auto-Router-Reason") != "plain" || r.Header.Get("X-Stllm-Model-Group") != "cheap" || h.mock.Hits("cheap-key") != 1 {
		t.Fatalf("rule route: %v %s", r.Header, r.Body)
	}
	if up := h.mock.LastBody("/chat/completions"); up["model"] != "mock-cheap" {
		t.Fatalf("upstream model = %v", up["model"])
	}

	// Wildcard target, regex rule, streaming.
	r = h.do("POST", "/v1/chat/completions", key, chatBody("smart", "Traceback (most recent call last)", "stream", true))
	routed(t, r, "smart", "wild/coder", "rule")
	if evs := parseSSE(t, r.Body); len(evs) < 3 || evs[len(evs)-1].Data != "[DONE]" || h.mock.Hits("wild-key") != 1 {
		t.Fatalf("stream through the router: %d events", len(evs))
	}
	if up := h.mock.LastBody("/chat/completions"); up["model"] != "coder" {
		t.Fatalf("wildcard upstream model = %v", up["model"])
	}

	// Tools.
	r = h.do("POST", "/v1/chat/completions", key, chatBody("smart", "天气", "tools",
		[]any{map[string]any{"type": "function", "function": map[string]any{"name": "get_weather", "parameters": map[string]any{"type": "object"}}}}))
	routed(t, r, "smart", "big", "rule")
	if r.Header.Get("X-Stllm-Auto-Router-Reason") != "tools" {
		t.Fatalf("tools rule: %v", r.Header)
	}

	// Images: an OpenAI-format request routed to an Anthropic-format deployment.
	img := map[string]any{"model": "smart", "messages": []any{map[string]any{"role": "user", "content": []any{
		map[string]any{"type": "text", "text": "图里是什么"},
		map[string]any{"type": "image_url", "image_url": map[string]any{"url": "data:image/png;base64,iVBORw0KGgo="}},
	}}}}
	r = h.do("POST", "/v1/chat/completions", key, img)
	routed(t, r, "smart", "vl", "rule")
	if h.mock.Hits("vl-key") != 1 {
		t.Fatal("vision target not called")
	}

	// Prompt size.
	r = h.do("POST", "/v1/chat/completions", key, chatBody("smart", strings.Repeat("很长的上下文。", 200)))
	routed(t, r, "smart", "big", "rule")
	if r.Header.Get("X-Stllm-Auto-Router-Reason") != "long" {
		t.Fatalf("long rule: %v", r.Header)
	}

	// Cheap first, escalate on a context-window error: the default target refuses, the router's
	// context_window_fallbacks model answers through the router's normal fallback machinery.
	bigBefore := h.mock.Hits("big-key")
	r = h.do("POST", "/v1/chat/completions", key, chatBody("smart", "你好"))
	routed(t, r, "smart", "tiny-context", "default")
	if r.Header.Get("X-Stllm-Fallback-From") != "tiny-context" || r.Header.Get("X-Stllm-Model-Group") != "big" ||
		h.mock.Hits("big-key") != bigBefore+1 || h.mock.Hits("fail-context") == 0 {
		t.Fatalf("context-window escalation: %v", r.Header)
	}

	// The Anthropic surface and both Responses input shapes.
	r = h.do("POST", "/v1/messages", key, map[string]any{"model": "smart", "max_tokens": 64,
		"messages": []any{map[string]any{"role": "user", "content": "便宜"}}})
	routed(t, r, "smart", "cheap", "rule")
	if r.JSON(t)["type"] != "message" {
		t.Fatalf("/v1/messages through the router: %s", r.Body)
	}
	r = h.do("POST", "/v1/responses", key, respBody("smart", "便宜一点"))
	routed(t, r, "smart", "cheap", "rule")
	r = h.do("POST", "/v1/responses", key, respBody("smart", []any{
		map[string]any{"role": "user", "content": "无关"},
		map[string]any{"role": "user", "content": []any{map[string]any{"type": "input_text", "text": "看看这段代码"}}}}, "stream", true))
	routed(t, r, "smart", "wild/coder", "rule")
	if s := readResponsesStream(t, r.Body); s.last != "response.completed" {
		t.Fatalf("responses stream through the router: %v", s.types)
	}

	// The marker's own credential and endpoint are never used.
	if h.mock.Hits("marker-key-never-used") != 0 {
		t.Fatal("the marker's api_key reached an upstream")
	}

	// A router is not an embedding model.
	if r = h.do("POST", "/v1/embeddings", key, map[string]any{"model": "smart", "input": "x"}); r.Status != 400 || errCode(t, r) != core.CodeModelNotFound {
		t.Fatalf("embeddings on a router: %d %s", r.Status, r.Body)
	}

	// The decision is in the request log (native and LiteLLM-shaped), priced at the serving model's rate.
	eventually(t, "routed rows", func() bool { return len(h.spendRows(hash)) == 10 })
	var sawEscalation bool
	for _, row := range h.spendRows(hash) {
		info, _ := row["route_info"].(string)
		if row["endpoint"] == core.EndpointEmbeddings { // the refused embeddings call: no router was involved
			if info != "" {
				t.Fatalf("route_info on a request no router handled: %v", row)
			}
			continue
		}
		if !strings.HasPrefix(info, "auto=smart;via=") || !strings.Contains(info, ";target=") || !strings.Contains(info, ";reason=") {
			t.Fatalf("route_info = %q in %v", info, row)
		}
		if row["model_group"] == "smart" {
			t.Fatalf("a row is attributed to the router itself: %v", row)
		}
		if cost := row["spend"].(float64); cost > 100 { // the marker is priced 10000x above any target
			t.Fatalf("the marker's price was applied: %v", row)
		}
		if info == "auto=smart;via=default;target=tiny-context;reason=no_rule_matched" {
			sawEscalation = row["model_group"] == "big" && row["fallback_from"] == "tiny-context"
		}
	}
	if !sawEscalation {
		t.Fatal("the escalated request is not logged as router default -> fallback")
	}
	if m := string(h.do("GET", "/metrics", masterKey, nil).Body); !strings.Contains(m, `stllm_auto_router_decisions_total{result="ok",router="smart",via="rule"} 8`) ||
		!strings.Contains(m, `stllm_auto_router_decisions_total{result="ok",router="smart",via="default"} 1`) {
		t.Fatal("auto-router metric missing")
	}
}

func TestAutoRouterAccessIsFailClosed(t *testing.T) {
	h := newAutoHarness(t, "")
	ask := chatBody("smart", "便宜") // routes to "cheap"

	// The router alone is not enough: the caller must also be allowed to call the chosen model.
	onlyRouter, _ := h.genKey(map[string]any{"models": []string{"smart"}})
	r := h.do("POST", "/v1/chat/completions", onlyRouter, ask)
	if r.Status != 403 || errCode(t, r) != core.CodeModelNotAllowed || !strings.Contains(string(r.Body), "cheap") {
		t.Fatalf("target outside the key's models: %d %s", r.Status, r.Body)
	}
	// The target alone is not enough either.
	onlyTarget, _ := h.genKey(map[string]any{"models": []string{"cheap"}})
	if r = h.do("POST", "/v1/chat/completions", onlyTarget, ask); r.Status != 403 || errCode(t, r) != core.CodeModelNotAllowed {
		t.Fatalf("router outside the key's models: %d %s", r.Status, r.Body)
	}
	if h.mock.Hits("cheap-key") != 0 {
		t.Fatal("an upstream was called for a refused request")
	}
	both, _ := h.genKey(map[string]any{"models": []string{"smart", "cheap", "tiny-context"}})
	routed(t, h.do("POST", "/v1/chat/completions", both, ask), "smart", "cheap", "rule")

	// Team allow-lists are enforced on the target as well.
	if r = h.do("POST", "/team/new", masterKey, map[string]any{"team_id": "t-auto", "models": []string{"smart", "tiny-context"}}); r.Status != 200 {
		t.Fatalf("team/new: %d %s", r.Status, r.Body)
	}
	teamKey, _ := h.genKey(map[string]any{"team_id": "t-auto"})
	if r = h.do("POST", "/v1/chat/completions", teamKey, ask); r.Status != 403 || r.JSON(t)["error"].(map[string]any)["type"] != "team_model_access_denied" {
		t.Fatalf("target outside the team's models: %d %s", r.Status, r.Body)
	}

	// Context-window escalation never reaches a model outside the allow-list: this key may call the default
	// target but not the escalation model, so it gets the context-window error instead of an answer from "big".
	bigBefore := h.mock.Hits("big-key")
	r = h.do("POST", "/v1/chat/completions", both, chatBody("smart", "你好"))
	if r.Status != 400 || errCode(t, r) != core.CodeContextWindow || h.mock.Hits("big-key") != bigBefore {
		t.Fatalf("escalation outside the allow-list: %d %s", r.Status, r.Body)
	}

	// A caller-private alias of a router is still held to the target.
	aliased, _ := h.genKey(map[string]any{"models": []string{"smart"}, "aliases": map[string]string{"mine": "smart"}})
	if r = h.do("POST", "/v1/chat/completions", aliased, chatBody("mine", "便宜")); r.Status != 403 {
		t.Fatalf("alias of a router bypassed the target check: %d %s", r.Status, r.Body)
	}

	// Data residency applies to the chosen model.
	cn, _ := h.genKey(map[string]any{"cn_only": true})
	if r = h.do("POST", "/v1/chat/completions", cn, chatBody("smart", "海外业务")); r.Status != 503 || h.mock.Hits("abroad-key") != 0 {
		t.Fatalf("cn_only key routed abroad: %d %s", r.Status, r.Body)
	}

	// The key's per-model budget is the chosen model's.
	budgeted, bhash := h.genKey(map[string]any{"model_max_budget": map[string]any{"cheap": map[string]any{"budget_limit": 0.000001, "time_period": "1d"}}})
	routed(t, h.do("POST", "/v1/chat/completions", budgeted, ask), "smart", "cheap", "rule")
	eventually(t, "per-model budget of the target blocks the router", func() bool {
		if len(h.spendRows(bhash)) == 0 {
			return false
		}
		res := h.do("POST", "/v1/chat/completions", budgeted, ask)
		return res.Status == 422 && errCode(t, res) == core.CodeBudgetExceeded
	})
	// ... while another target of the same router is still served.
	routed(t, h.do("POST", "/v1/chat/completions", budgeted, chatBody("smart", "看代码")), "smart", "wild/coder", "rule")

	// /v1/models lists a router only for callers who may call it.
	names := func(key string) string {
		var out []string
		for _, m := range h.do("GET", "/v1/models", key, nil).JSON(t)["data"].([]any) {
			out = append(out, m.(map[string]any)["id"].(string))
		}
		return "," + strings.Join(out, ",") + ","
	}
	if got := names(masterKey); !strings.Contains(got, ",smart,") || !strings.Contains(got, ",tiered,") || !strings.Contains(got, ",intent,") {
		t.Fatalf("master /v1/models: %s", got)
	}
	if got := names(onlyRouter); got != ",smart," {
		t.Fatalf("restricted key /v1/models: %s", got)
	}
	if got := names(onlyTarget); strings.Contains(got, "smart") {
		t.Fatalf("a router the key may not call is listed: %s", got)
	}
}

func TestAutoRouterComplexity(t *testing.T) {
	h := newAutoHarness(t, "")
	key, hash := h.genKey(nil)

	routed(t, h.do("POST", "/v1/chat/completions", key, chatBody("tiered", "你好")), "tiered", "cheap", "complexity")
	hard := "请一步一步推理并证明这个分布式算法的一致性, 分析并发与容错的利弊"
	r := h.do("POST", "/v1/chat/completions", key, chatBody("tiered", hard))
	routed(t, r, "tiered", "big", "complexity")
	if reason := r.Header.Get("X-Stllm-Auto-Router-Reason"); !strings.HasPrefix(reason, "tier=REASONING") {
		t.Fatalf("reason header = %q", reason)
	}

	// Only the caller's current ask is scored: a keyword-heavy system prompt does not lift a trivial ask.
	sys := strings.Repeat("Analyze step by step, prove the algorithm, evaluate concurrency and distributed architecture tradeoffs. ", 20)
	r = h.do("POST", "/v1/chat/completions", key, map[string]any{"model": "tiered", "messages": []any{
		map[string]any{"role": "system", "content": sys}, map[string]any{"role": "user", "content": "hi"}}})
	routed(t, r, "tiered", "cheap", "complexity")
	// Same on /v1/messages, where the system prompt is a top-level field.
	r = h.do("POST", "/v1/messages", key, map[string]any{"model": "tiered", "max_tokens": 32, "system": sys,
		"messages": []any{map[string]any{"role": "user", "content": "hi"}}})
	routed(t, r, "tiered", "cheap", "complexity")

	// LLM classifier through the gateway's own deployments, registered at runtime with LiteLLM's parameter names.
	h.newModel("judge", map[string]any{"model": "custom/mock-judge", "api_base": h.up.URL + "/v1", "api_key": "judge-key",
		"mock_response": `{"tier": "REASONING"}`}, map[string]any{"input_cost_per_mtok": 1000})
	h.newModel("llm-tiered", map[string]any{"model": "auto_router/complexity_router", "complexity_router_config": map[string]any{
		"classifier_type": "llm", "classifier_llm_config": map[string]any{"model": "judge"},
		"tiers": map[string]any{"SIMPLE": "cheap", "MEDIUM": "big", "COMPLEX": "big", "REASONING": "big"}}}, nil)
	lkey, lhash := h.genKey(map[string]any{"models": []string{"llm-tiered", "cheap", "big"}}) // no access to the classifier model needed
	easy := "Should I pay off my mortgage early or invest the extra money instead?"
	r = h.do("POST", "/v1/chat/completions", lkey, chatBody("llm-tiered", easy))
	routed(t, r, "llm-tiered", "big", "complexity")
	if !strings.Contains(r.Header.Get("X-Stllm-Auto-Router-Reason"), "llm_classifier") {
		t.Fatalf("classifier did not decide: %q", r.Header.Get("X-Stllm-Auto-Router-Reason"))
	}
	// The classifier call is the gateway's own: exactly one row in the caller's log, the classifier row without a key.
	eventually(t, "classifier row logged without a key", func() bool {
		rows := h.spendRows(lhash)
		if len(rows) != 1 || rows[0]["model_group"] != "big" {
			return false
		}
		all, _ := h.do("GET", "/spend/logs?limit=200", masterKey, nil).JSON(t)["data"].([]any)
		for _, a := range all {
			row := a.(map[string]any)
			if row["route_info"] == "auto=llm-tiered;via=helper;target=judge;reason=routing_classifier" {
				return row["key_hash"] == "" && row["key_alias"] == "auto-router" && row["model_group"] == "judge"
			}
		}
		return false
	})

	// A classifier that times out falls back to the heuristic; the request is served.
	h.newModel("slow-tiered", map[string]any{"model": "auto_router/complexity_router", "complexity_router_config": map[string]any{
		"classifier_type": "llm", "classifier_llm_config": map[string]any{"model": "slow", "timeout_ms": 80},
		"tiers": map[string]any{"SIMPLE": "cheap", "REASONING": "big"}}}, nil)
	start := time.Now()
	r = h.do("POST", "/v1/chat/completions", key, chatBody("slow-tiered", "hi"))
	routed(t, r, "slow-tiered", "cheap", "complexity")
	if reason := r.Header.Get("X-Stllm-Auto-Router-Reason"); !strings.Contains(reason, "classifier_failed(timeout)") || time.Since(start) > 1500*time.Millisecond {
		t.Fatalf("classifier timeout: %q after %v", reason, time.Since(start))
	}
	// The circuit is open now: the next request does not wait for the classifier at all.
	r = h.do("POST", "/v1/chat/completions", key, chatBody("slow-tiered", "hi again"))
	if reason := r.Header.Get("X-Stllm-Auto-Router-Reason"); !strings.Contains(reason, "classifier_failed(circuit_open)") {
		t.Fatalf("circuit breaker: %q", reason)
	}
	if m := string(h.do("GET", "/metrics", masterKey, nil).Body); !strings.Contains(m, `stllm_auto_router_decisions_total{result="timeout",router="slow-tiered",via="complexity"} 1`) ||
		!strings.Contains(m, `stllm_auto_router_decisions_total{result="circuit_open",router="slow-tiered",via="complexity"} 1`) {
		t.Fatal("classifier failures are not visible in metrics")
	}
	_ = hash
}

func TestAutoRouterSemantic(t *testing.T) {
	h := newAutoHarness(t, `
guardrails:
  - { name: pii, type: pii, stage: input, action: mask, entities: [phone] }
`)
	key, hash := h.genKey(map[string]any{"models": []string{"intent", "cheap", "big"}}) // the embedding model is not in the list
	utterance := "summarize this quarterly revenue report into three bullet points"

	// An ask close to a route's utterance goes to the route; the embedding of the ask is billed to the caller.
	r := h.do("POST", "/v1/chat/completions", key, chatBody("intent", utterance))
	routed(t, r, "intent", "big", "semantic")
	if h.mock.Hits("embed-key") != 2 { // one call for the router's utterances, one for the ask
		t.Fatalf("embedding calls = %d", h.mock.Hits("embed-key"))
	}
	// An overlapping ask still matches; an unrelated one goes to the default model.
	r = h.do("POST", "/v1/chat/completions", key, chatBody("intent", "please summarize this quarterly revenue report into bullet points"))
	routed(t, r, "intent", "big", "semantic")
	r = h.do("POST", "/v1/chat/completions", key, chatBody("intent", "今天上海的天气怎么样"))
	routed(t, r, "intent", "cheap", "default")
	if !strings.HasPrefix(r.Header.Get("X-Stllm-Auto-Router-Reason"), "semantic_no_match") {
		t.Fatalf("no-match reason: %q", r.Header.Get("X-Stllm-Auto-Router-Reason"))
	}
	// The same ask again: its embedding comes from the cache, no upstream embedding call, no extra row.
	calls := h.mock.Hits("embed-key")
	r = h.do("POST", "/v1/chat/completions", key, chatBody("intent", utterance))
	routed(t, r, "intent", "big", "semantic")
	if h.mock.Hits("embed-key") != calls || !strings.HasSuffix(r.Header.Get("X-Stllm-Auto-Router-Reason"), "cached") {
		t.Fatalf("ask embedding not cached: %d -> %d", calls, h.mock.Hits("embed-key"))
	}
	// /v1/responses input feeds the matcher too (string and item list).
	r = h.do("POST", "/v1/responses", key, respBody("intent", "审查这份采购合同的风险条款"))
	routed(t, r, "intent", "big", "semantic")
	r = h.do("POST", "/v1/responses", key, respBody("intent", []any{map[string]any{"role": "user", "content": "审查这份采购合同的风险条款, 谢谢"}}))
	routed(t, r, "intent", "big", "semantic")

	// What a guardrail masks for the model is masked for the embedding model as well.
	r = h.do("POST", "/v1/chat/completions", key, chatBody("intent", "我的手机号是 13812345678 帮我查一下"))
	routed(t, r, "intent", "cheap", "default")
	if in := fmt.Sprint(h.mock.LastBody("/embeddings")["input"]); strings.Contains(in, "13812345678") {
		t.Fatalf("unmasked PII sent to the embedding model: %s", in)
	}

	// Rows: 7 routed requests + 6 routing embeddings (one ask was cached), all on the caller's key; the
	// embedding rows carry their own cost and the LiteLLM-shaped "model" is provider/model.
	eventually(t, "routing embeddings billed to the caller", func() bool {
		rows := h.spendRows(hash)
		if len(rows) != 13 {
			return false
		}
		emb, embCost, total := 0, 0.0, 0.0
		for _, row := range rows {
			total += row["spend"].(float64)
			if row["endpoint"] == core.EndpointEmbeddings {
				emb++
				embCost += row["spend"].(float64)
				if row["route_info"] != "auto=intent;via=helper;target=embed;reason=routing_embedding" || row["model"] != "mock-embed" ||
					row["upstream_model"] != "mock-embed" || row["model_group"] != "embed" || row["call_type"] != "aembedding" {
					t.Fatalf("embedding row: %v", row)
				}
			}
		}
		info := h.do("GET", "/key/info?key="+hash, masterKey, nil).JSON(t)["info"].(map[string]any)
		spend := info["spend"].(float64)
		return emb == 6 && embCost > 0 && spend > total-1e-9 && spend < total+1e-9
	})
	// The router's own utterance embeddings are logged without a key.
	all, _ := h.do("GET", "/spend/logs?limit=200", masterKey, nil).JSON(t)["data"].([]any)
	found := false
	for _, a := range all {
		row := a.(map[string]any)
		if row["route_info"] == "auto=intent;via=helper;target=embed;reason=route_utterance_embeddings" {
			found = row["key_hash"] == ""
		}
	}
	if !found {
		t.Fatal("utterance embedding row missing")
	}

	// A caller over its own rate limit cannot make the gateway issue helper calls without bound: the routing
	// embedding has a bucket of its own, sized like the key's request limit.
	limited, _ := h.genKey(map[string]any{"rpm_limit": 1})
	routed(t, h.do("POST", "/v1/chat/completions", limited, chatBody("intent", "第一个问题")), "intent", "cheap", "default")
	calls = h.mock.Hits("embed-key")
	for i := 0; i < 5; i++ {
		if r = h.do("POST", "/v1/chat/completions", limited, chatBody("intent", fmt.Sprintf("另一个问题 %d", i))); r.Status != 429 {
			t.Fatalf("over the key limit: %d %s", r.Status, r.Body)
		}
	}
	if h.mock.Hits("embed-key") != calls {
		t.Fatalf("rate-limited caller still caused %d embedding calls", h.mock.Hits("embed-key")-calls)
	}
}

func TestAutoRouterSemanticNeverFailsTheRequest(t *testing.T) {
	h := newAutoHarness(t, "")
	key, hash := h.genKey(nil)
	cases := []struct{ router, class string }{
		{"intent-down", "embedding_error"}, // the embedding model answers 500
		{"intent-slow", "timeout"},         // the embedding model takes 600ms, the routing budget is 150ms
		{"intent-empty", "bad_vectors"},    // the embedding model returns empty vectors
	}
	for _, c := range cases {
		start := time.Now()
		r := h.do("POST", "/v1/chat/completions", key, chatBody(c.router, "anything"))
		routed(t, r, c.router, "cheap", "default")
		if reason := r.Header.Get("X-Stllm-Auto-Router-Reason"); reason != "semantic_error("+c.class+")" {
			t.Fatalf("%s: reason %q", c.router, reason)
		}
		if el := time.Since(start); el > 500*time.Millisecond {
			t.Fatalf("%s: took %v", c.router, el)
		}
	}
	m := string(h.do("GET", "/metrics", masterKey, nil).Body)
	for _, c := range cases {
		if !strings.Contains(m, fmt.Sprintf(`stllm_auto_router_decisions_total{result=%q,router=%q,via="default"} 1`, c.class, c.router)) {
			t.Fatalf("metric for %s/%s missing", c.router, c.class)
		}
	}
	eventually(t, "degraded decisions are in the log", func() bool {
		n := 0
		for _, row := range h.spendRows(hash) {
			if info, _ := row["route_info"].(string); strings.Contains(info, ";via=default;target=cheap;reason=semantic_error(") && row["status"] == "success" {
				n++
			}
		}
		return n == 3
	})
}

func TestAutoRouterRuntimeModels(t *testing.T) {
	h := newAutoHarness(t, "")
	key, _ := h.genKey(nil)

	// Unsupported variants and invalid configs are refused at registration.
	for name, params := range map[string]map[string]any{
		"adaptive":      {"model": "auto_router/adaptive_router", "adaptive_router_config": map[string]any{}},
		"no tiers":      {"model": "auto_router/complexity_router", "complexity_router_config": map[string]any{}},
		"bad rules":     {"model": "auto_router/rules", "auto_router_rules": map[string]any{"default_model": "cheap", "rules": []any{map[string]any{"model": "big", "regex": []any{"("}}}}},
		"no embedding":  {"model": "auto_router/x", "auto_router_config": `{"routes":[{"name":"big","utterances":["a"]}]}`, "auto_router_default_model": "cheap"},
		"llm tier pins": {"model": "auto_router/complexity_router", "complexity_router_config": map[string]any{"tiers": map[string]any{"SIMPLE": map[string]any{"model_name": "cheap", "litellm_params": map[string]any{"reasoning_effort": "high"}}}}},
	} {
		r := h.do("POST", "/model/new", masterKey, map[string]any{"model_name": "rt-bad", "litellm_params": params})
		if r.Status != 400 || !strings.Contains(string(r.Body), "自动路由配置无效") {
			t.Fatalf("%s: %d %s", name, r.Status, r.Body)
		}
	}

	// LiteLLM parameter names; auto_router_config as a JSON string; a credential on the marker is not stored.
	id := h.newModel("rt-router", map[string]any{
		"model": "auto_router/complexity_router", "api_key": "sk-alias-never-used", "input_cost_per_token": 0.0, "output_cost_per_token": 0.0,
		"complexity_router_config": map[string]any{"classifier_type": "heuristic",
			"tiers": map[string]any{"SIMPLE": "cheap", "MEDIUM": "cheap", "COMPLEX": "cheap", "REASONING": "cheap"}}}, nil)
	r := h.do("POST", "/v1/chat/completions", key, chatBody("rt-router", "say hello"))
	routed(t, r, "rt-router", "cheap", "complexity")
	if c := r.Header.Get("X-Stllm-Response-Cost"); c == "" || c == "0" { // priced by the tier, not by the zero-priced alias
		t.Fatalf("cost through a zero-priced alias: %q", c)
	}
	if h.mock.Hits("sk-alias-never-used") != 0 || h.mock.Hits("cheap-key") != 1 {
		t.Fatal("the alias credential was forwarded")
	}
	recs, err := h.app.store.ListModels(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range recs {
		if rec.ID == id {
			if _, has := rec.Params["api_key"]; has {
				t.Fatal("a marker's api_key was stored")
			}
		}
	}

	// /model/info shows the router with its definition.
	var view map[string]any
	for _, d := range h.do("GET", "/model/info", masterKey, nil).JSON(t)["data"].([]any) {
		if m := d.(map[string]any); m["model_name"] == "rt-router" {
			view = m
		}
	}
	info, _ := view["model_info"].(map[string]any)
	ar, _ := info["auto_router"].(map[string]any)
	lp, _ := view["litellm_params"].(map[string]any)
	if info["id"] != id || info["db_model"] != true || ar["kind"] != "complexity" || lp["model"] != "auto_router/complexity_router" ||
		lp["complexity_router_config"] == nil || lp["api_key"] != nil {
		t.Fatalf("/model/info entry: %v", view)
	}

	// Update: the new definition routes at once.
	r = h.do("POST", "/model/update", masterKey, map[string]any{"model_info": map[string]any{"id": id}, "litellm_params": map[string]any{
		"complexity_router_config": map[string]any{"tiers": map[string]any{"SIMPLE": "big", "REASONING": "big"}}}})
	if r.Status != 200 {
		t.Fatalf("/model/update: %d %s", r.Status, r.Body)
	}
	routed(t, h.do("POST", "/v1/chat/completions", key, chatBody("rt-router", "say hello")), "rt-router", "big", "complexity")

	// A router registered before its target exists: the request falls back to the default model, and fails
	// cleanly when there is none.
	h.newModel("early", map[string]any{"model": "auto_router/rules", "auto_router_rules": map[string]any{
		"default_model": "cheap", "rules": []any{map[string]any{"name": "later", "keywords": []any{"later"}, "model": "not-yet"}}}}, nil)
	r = h.do("POST", "/v1/chat/completions", key, chatBody("early", "route me later"))
	routed(t, r, "early", "cheap", "default")
	if !strings.HasPrefix(r.Header.Get("X-Stllm-Auto-Router-Reason"), "target_unavailable(not-yet)") {
		t.Fatalf("missing target: %q", r.Header.Get("X-Stllm-Auto-Router-Reason"))
	}
	h.mockModel("not-yet", "later-key")
	routed(t, h.do("POST", "/v1/chat/completions", key, chatBody("early", "route me later")), "early", "not-yet", "rule")

	// Routers do not chain: a target that is itself only a router is not a usable target.
	h.newModel("outer", map[string]any{"model": "auto_router/rules", "auto_router_rules": map[string]any{"default_model": "rt-router"}}, nil)
	if r = h.do("POST", "/v1/chat/completions", key, chatBody("outer", "hi")); r.Status != 503 || errCode(t, r) != core.CodeNoDeployment {
		t.Fatalf("nested router: %d %s", r.Status, r.Body)
	}

	// Another replica picks routers up from the database: simulate by writing the record directly.
	rec := &core.ModelRecord{ID: "m-replica", ModelName: "from-db", UpdatedAt: time.Now(), CreatedAt: time.Now(), Params: map[string]any{
		"model": "auto_router/rules", "auto_router_rules": map[string]any{"default_model": "cheap"}}}
	if err := h.app.store.UpsertModel(context.Background(), rec); err != nil {
		t.Fatal(err)
	}
	if err := h.app.syncDBModels(context.Background()); err != nil {
		t.Fatal(err)
	}
	routed(t, h.do("POST", "/v1/chat/completions", key, chatBody("from-db", "hi")), "from-db", "cheap", "default")

	// Block and delete.
	if r = h.do("POST", "/model/block", masterKey, map[string]any{"model_id": "m-replica"}); r.Status != 200 {
		t.Fatalf("/model/block: %d %s", r.Status, r.Body)
	}
	if r = h.do("POST", "/v1/chat/completions", key, chatBody("from-db", "hi")); r.Status != 400 || errCode(t, r) != core.CodeModelNotFound {
		t.Fatalf("blocked router still routes: %d %s", r.Status, r.Body)
	}
	if r = h.do("POST", "/model/delete", masterKey, map[string]any{"id": id}); r.Status != 200 {
		t.Fatalf("/model/delete: %d %s", r.Status, r.Body)
	}
	if r = h.do("POST", "/v1/chat/completions", key, chatBody("rt-router", "hi")); r.Status != 400 || errCode(t, r) != core.CodeModelNotFound {
		t.Fatalf("deleted router still routes: %d %s", r.Status, r.Body)
	}
	// A config reload keeps the file's routers and the database's.
	if err := h.app.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	routed(t, h.do("POST", "/v1/chat/completions", key, chatBody("smart", "便宜")), "smart", "cheap", "rule")
	routed(t, h.do("POST", "/v1/chat/completions", key, chatBody("early", "x")), "early", "cheap", "default")
}

func TestTagRoutingAndTagSplitRouter(t *testing.T) {
	h := newAutoHarness(t, "")
	// One model name shared by a plain deployment and a tagged router; the router's tier carries no tags.
	h.mockModel("shared", "plain-key")
	h.mockModel("tier", "tier-key")
	h.newModel("shared", map[string]any{"model": "auto_router/complexity_router", "tags": []any{"vip"},
		"complexity_router_config": map[string]any{"tiers": map[string]any{"SIMPLE": "tier", "MEDIUM": "tier", "COMPLEX": "tier", "REASONING": "tier"}}}, nil)

	key, hash := h.genKey(map[string]any{"models": []string{"shared", "tier"}, "router_settings": map[string]any{"enable_tag_filtering": true},
		"metadata": map[string]any{"owner": "ops", "_stllm": map[string]any{"router_settings": map[string]any{"enable_tag_filtering": false}}}})
	served := func(wantPlain, wantTier int) {
		t.Helper()
		if p, tr := h.mock.Hits("plain-key"), h.mock.Hits("tier-key"); p != wantPlain || tr != wantTier {
			t.Fatalf("plain=%d tier=%d, want %d/%d", p, tr, wantPlain, wantTier)
		}
	}

	// Untagged requests are always the plain deployment's, on every surface.
	for i := 0; i < 3; i++ {
		if r := h.do("POST", "/v1/chat/completions", key, chatBody("shared", "say hello")); r.Status != 200 || r.Header.Get("X-Stllm-Auto-Router") != "" {
			t.Fatalf("untagged chat: %d %v", r.Status, r.Header)
		}
	}
	if r := h.do("POST", "/v1/messages", key, map[string]any{"model": "shared", "max_tokens": 16, "messages": []any{map[string]any{"role": "user", "content": "hi"}}}); r.Status != 200 {
		t.Fatalf("untagged messages: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/responses", key, respBody("shared", "say hello")); r.Status != 200 {
		t.Fatalf("untagged responses: %d %s", r.Status, r.Body)
	}
	served(5, 0)

	// Tagged requests go through the router to its (untagged) tier: body metadata, header, litellm_metadata.
	r := h.do("POST", "/v1/chat/completions", key, chatBody("shared", "say hello", "metadata", map[string]any{"tags": []any{"vip"}}))
	routed(t, r, "shared", "tier", "complexity")
	r = h.do("POST", "/v1/messages", key, map[string]any{"model": "shared", "max_tokens": 16,
		"messages": []any{map[string]any{"role": "user", "content": "hi"}}}, "x-litellm-tags", "vip")
	routed(t, r, "shared", "tier", "complexity")
	r = h.do("POST", "/v1/responses", key, respBody("shared", "say hello"), "x-litellm-tags", "other, vip")
	if r.Status != 401 { // "other" was not consumed by the router and the tier carries no tags
		t.Fatalf("leftover tag must still constrain the tier: %d %s", r.Status, r.Body)
	}
	r = h.do("POST", "/v1/responses", key, respBody("shared", []any{map[string]any{"role": "user", "content": "say hello"}},
		"litellm_metadata", map[string]any{"tags": []any{"vip"}}))
	routed(t, r, "shared", "tier", "complexity")
	served(5, 3)
	if up := h.mock.LastBody("/chat/completions"); up["litellm_metadata"] != nil {
		t.Fatalf("litellm_metadata forwarded upstream: %v", up)
	}

	// Strict tag semantics: a tagged call aimed straight at an untagged deployment is refused with LiteLLM's 401.
	r = h.do("POST", "/v1/chat/completions", key, chatBody("tier", "say hello", "metadata", map[string]any{"tags": []any{"vip"}}))
	if r.Status != 401 || !strings.Contains(string(r.Body), "Not allowed to access model due to tags configuration") {
		t.Fatalf("tagged call at an untagged deployment: %d %s", r.Status, r.Body)
	}
	// A tag no router carries: the plain (untagged) deployment may not serve it either.
	if r = h.do("POST", "/v1/chat/completions", key, chatBody("shared", "x", "tags", []any{"nobody"})); r.Status != 401 {
		t.Fatalf("foreign tag: %d %s", r.Status, r.Body)
	}
	served(5, 3)

	// The switch is stored on the key, is not client-writable through metadata, and survives a metadata update.
	info := h.do("GET", "/key/info?key="+hash, masterKey, nil).JSON(t)["info"].(map[string]any)
	if rs, _ := info["router_settings"].(map[string]any); rs["enable_tag_filtering"] != true {
		t.Fatalf("/key/info router_settings: %v", info["router_settings"])
	}
	if md, _ := info["metadata"].(map[string]any); md["owner"] != "ops" || md["_stllm"] != nil {
		t.Fatalf("/key/info metadata: %v", info["metadata"])
	}
	if r = h.do("POST", "/key/update", masterKey, map[string]any{"key": hash, "metadata": map[string]any{"owner": "dev"}}); r.Status != 200 {
		t.Fatalf("/key/update: %d %s", r.Status, r.Body)
	}
	time.Sleep(120 * time.Millisecond) // auth cache TTL
	if r = h.do("POST", "/v1/chat/completions", key, chatBody("tier", "x", "tags", []any{"vip"})); r.Status != 401 {
		t.Fatalf("router_settings lost on a metadata update: %d", r.Status)
	}
	if r = h.do("POST", "/key/update", masterKey, map[string]any{"key": hash, "router_settings": map[string]any{"enable_tag_filtering": "yes"}}); r.Status != 400 {
		t.Fatalf("invalid router_settings accepted: %d %s", r.Status, r.Body)
	}
	// A request cannot switch filtering off for itself.
	r = h.do("POST", "/v1/chat/completions", key, chatBody("tier", "x", "tags", []any{"vip"}, "router_settings_override", map[string]any{"enable_tag_filtering": false}))
	if r.Status != 401 {
		t.Fatalf("request-level override disabled tag filtering: %d", r.Status)
	}

	// Without the switch, tags are plain labels and the router handles the shared name.
	loose, _ := h.genKey(nil)
	if r = h.do("POST", "/v1/chat/completions", loose, chatBody("tier", "x", "tags", []any{"vip"})); r.Status != 200 {
		t.Fatalf("tags without filtering: %d %s", r.Status, r.Body)
	}
	routed(t, h.do("POST", "/v1/chat/completions", loose, chatBody("shared", "x")), "shared", "tier", "complexity")

	// Deployment tags without any router: matching tag, "default" for everything else.
	h.newModel("pool", map[string]any{"model": "custom/mock-pool", "api_base": h.up.URL + "/v1", "api_key": "gold-key", "tags": []any{"gold"}}, nil)
	h.newModel("pool", map[string]any{"model": "custom/mock-pool", "api_base": h.up.URL + "/v1", "api_key": "default-key", "tags": []any{"default"}}, nil)
	for i := 0; i < 4; i++ {
		if r = h.do("POST", "/v1/chat/completions", key2(h), chatBody("pool", "x", "tags", []any{"gold"})); r.Status != 200 {
			t.Fatalf("gold: %d %s", r.Status, r.Body)
		}
		if r = h.do("POST", "/v1/chat/completions", key2(h), chatBody("pool", "x")); r.Status != 200 {
			t.Fatalf("untagged: %d %s", r.Status, r.Body)
		}
		if r = h.do("POST", "/v1/chat/completions", key2(h), chatBody("pool", "x", "tags", []any{"silver"})); r.Status != 200 {
			t.Fatalf("silver -> default: %d %s", r.Status, r.Body)
		}
	}
	if g, d := h.mock.Hits("gold-key"), h.mock.Hits("default-key"); g != 4 || d != 8 {
		t.Fatalf("gold=%d default=%d, want 4/8", g, d)
	}
}

// key2 mints a key with tag filtering on and no model restriction.
func key2(h *harness) string {
	k, _ := h.genKey(map[string]any{"router_settings": map[string]any{"enable_tag_filtering": true}})
	return k
}

func TestGlobalTagFilteringSwitch(t *testing.T) {
	h := newAutoHarness(t, "")
	cfgPath := h.app.cfgPath
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(raw), "router:\n", "router:\n  enable_tag_filtering: true\n", 1)
	edited = strings.Replace(edited, "  model_aliases:\n", "  model_aliases:\n    auto-alias: smart\n    chat-ok: smart\n", 1)
	if err := os.WriteFile(cfgPath, []byte(edited), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.app.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	key, _ := h.genKey(nil)
	r := h.do("POST", "/v1/chat/completions", key, chatBody("cheap", "x", "tags", []any{"vip"}))
	if r.Status != 401 || !strings.Contains(string(r.Body), "tags configuration") {
		t.Fatalf("router.enable_tag_filtering: %d %s", r.Status, r.Body)
	}
	if r = h.do("POST", "/v1/chat/completions", key, chatBody("cheap", "x")); r.Status != 200 {
		t.Fatalf("untagged with global filtering: %d %s", r.Status, r.Body)
	}
	// A gateway-wide alias of a router routes through it; an alias that shadows a real model group does not.
	routed(t, h.do("POST", "/v1/chat/completions", key, chatBody("auto-alias", "便宜")), "smart", "cheap", "rule")
	if r = h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "便宜")); r.Status != 200 || r.Header.Get("X-Stllm-Auto-Router") != "" ||
		r.Header.Get("X-Stllm-Model-Group") != "chat-ok" {
		t.Fatalf("alias shadowing a model group: %d %v", r.Status, r.Header)
	}
}

// A request that names a plain model must not pay for the routing layer: no allocation in the checks that
// run for every request.
func TestPlainRequestsPayNoRoutingAllocation(t *testing.T) {
	h := newAutoHarness(t, "")
	key, _ := h.genKey(map[string]any{"metadata": map[string]any{"owner": "ops"}})
	id, err := h.app.auth.Authenticate(context.Background(), key, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	st := &state{a: h.app, cfg: h.app.cfg.Load(), id: id}
	reg := h.app.auto.reg.Load()
	if reg == nil {
		t.Fatal("no registry")
	}
	allocs := testing.AllocsPerRun(200, func() {
		if reg.Lookup("chat-ok") != nil {
			t.Fatal("plain model found in the router registry")
		}
		if on, _ := st.tagFiltering(); on {
			t.Fatal("tag filtering on")
		}
		if !st.checkTags() || st.route != nil {
			t.Fatal("routing state created for a plain request")
		}
	})
	if allocs != 0 {
		t.Fatalf("plain-model path allocates %.0f times per request", allocs)
	}
}

func TestAutoRouterStickyResponses(t *testing.T) {
	h := newAutoHarness(t, "")
	h.newModel("native-a", map[string]any{"model": "custom/mock-resp", "api_base": h.up.URL + "/v1", "api_key": "native-a-key", "responses_api": true}, nil)
	h.newModel("conv", map[string]any{"model": "auto_router/rules", "auto_router_rules": map[string]any{
		"default_model": "cheap", "rules": []any{map[string]any{"name": "native", "keywords": []any{"native"}, "model": "native-a"}}}}, nil)
	key, _ := h.genKey(nil)
	r := h.do("POST", "/v1/responses", key, respBody("conv", "go native"))
	routed(t, r, "conv", "native-a", "rule")
	id, _ := r.JSON(t)["id"].(string)
	if r.Header.Get("X-Stllm-Responses-Mode") != "native" || id == "" {
		t.Fatalf("first turn: %v %s", r.Header, r.Body)
	}
	// The follow-up would route to "cheap" by its text; it stays with the deployment that owns the conversation.
	r = h.do("POST", "/v1/responses", key, respBody("conv", "second turn", "previous_response_id", id))
	routed(t, r, "conv", "native-a", "sticky")
	if h.mock.Hits("native-a-key") != 2 {
		t.Fatalf("follow-up left the owning deployment: %d", h.mock.Hits("native-a-key"))
	}
}
