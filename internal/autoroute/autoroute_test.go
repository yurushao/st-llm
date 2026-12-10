package autoroute

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func mustBuild(t *testing.T, name string, p Params) *Spec {
	t.Helper()
	s, err := Build(name, p)
	if err != nil {
		t.Fatalf("Build(%s): %v", name, err)
	}
	return s.WithMeta("", "config", nil, nil)
}

func marker(t *testing.T, name string, p Params) *Marker {
	t.Helper()
	return NewRegistry([]*Spec{mustBuild(t, name, p)}, nil, nil).Lookup(name)[0]
}

func rulesParams() Params {
	return Params{Model: "auto_router/rules", Rules: map[string]any{
		"default_model":            "cheap",
		"context_window_fallbacks": []any{"long", "cheap"},
		"max_scan_chars":           200,
		"rules": []any{
			map[string]any{"name": "long", "min_prompt_tokens": 1000, "model": "long"},
			map[string]any{"name": "vision", "has_images": true, "model": "vl"},
			map[string]any{"name": "tools", "has_tools": true, "max_prompt_tokens": 500, "model": "tool-model"},
			map[string]any{"name": "code", "keywords": []any{"代码", "API", "pull request"}, "regex": []any{`(?i)\btraceback\b`}, "model": "coder",
				"context_window_fallbacks": []any{"coder-long"}},
		},
	}}
}

func TestRulesFirstMatchWins(t *testing.T) {
	m := marker(t, "smart", rulesParams())
	yes := true
	_ = yes
	cases := []struct {
		name   string
		in     Input
		target string
		via    string
		reason string
		ctx    string
	}{
		{"default", Input{Ask: "你好"}, "cheap", ViaDefault, "no_rule_matched", "long"},
		{"long beats everything after it", Input{Ask: "看看这段代码", EstTokens: 5000, HasImages: true}, "long", ViaRule, "long", "cheap"},
		{"images", Input{Ask: "what is in the picture", HasImages: true}, "vl", ViaRule, "vision", "long,cheap"},
		{"tools within the token bound", Input{Ask: "call it", HasTools: true, EstTokens: 100}, "tool-model", ViaRule, "tools", "long,cheap"},
		{"tools above the bound fall through", Input{Ask: "call it", HasTools: true, EstTokens: 600}, "cheap", ViaDefault, "no_rule_matched", "long"},
		{"cjk keyword", Input{Ask: "帮我看看这段代码"}, "coder", ViaRule, "code", "coder-long"},
		{"word-boundary keyword", Input{Ask: "which api should I call"}, "coder", ViaRule, "code", "coder-long"},
		{"keyword inside another word does not match", Input{Ask: "the capital of France"}, "cheap", ViaDefault, "no_rule_matched", "long"},
		{"phrase keyword", Input{Ask: "review my Pull Request please"}, "coder", ViaRule, "code", "coder-long"},
		{"regex", Input{Ask: "TRACEBACK (most recent call last)"}, "coder", ViaRule, "code", "coder-long"},
	}
	for _, c := range cases {
		dec := m.Route(context.Background(), &c.in, nil)
		if dec.Target != c.target || dec.Via != c.via || dec.Reason != c.reason || strings.Join(dec.ContextWindowFallbacks, ",") != c.ctx {
			t.Errorf("%s: got target=%s via=%s reason=%s ctx=%v", c.name, dec.Target, dec.Via, dec.Reason, dec.ContextWindowFallbacks)
		}
		if dec.Degraded != "" {
			t.Errorf("%s: unexpected degraded %q", c.name, dec.Degraded)
		}
	}
}

func TestRulesScanIsBounded(t *testing.T) {
	m := marker(t, "smart", rulesParams())
	// The keyword sits beyond max_scan_chars (200): it must not be seen.
	in := Input{Ask: strings.Repeat("x ", 150) + "代码"}
	if dec := m.Route(context.Background(), &in, nil); dec.Target != "cheap" {
		t.Fatalf("keyword beyond the scan bound matched: %+v", dec)
	}
}

func TestBuildRejectsMistakes(t *testing.T) {
	bad := []struct {
		name string
		p    Params
		want string
	}{
		{"no default", Params{Model: "auto_router/rules", Rules: map[string]any{"rules": []any{}}}, "default_model"},
		{"unknown key", Params{Model: "auto_router/rules", Rules: map[string]any{"default_model": "a", "ruels": []any{}}}, "未知字段"},
		{"rule without condition", Params{Model: "auto_router/rules", Rules: map[string]any{"default_model": "a",
			"rules": []any{map[string]any{"model": "b"}}}}, "没有任何条件"},
		{"bad regex", Params{Model: "auto_router/rules", Rules: map[string]any{"default_model": "a",
			"rules": []any{map[string]any{"model": "b", "regex": []any{"("}}}}}, "正则"},
		{"rule name not header safe", Params{Model: "auto_router/rules", Rules: map[string]any{"default_model": "a",
			"rules": []any{map[string]any{"name": "a;b", "model": "b", "has_tools": true}}}}, "只能包含"},
		{"marker as target", Params{Model: "auto_router/rules", Rules: map[string]any{"default_model": "auto_router/x"}}, "目标必须是模型名"},
		{"self target", Params{Model: "auto_router/rules", Rules: map[string]any{"default_model": "self"}}, "自身"},
		{"min above max", Params{Model: "auto_router/rules", Rules: map[string]any{"default_model": "a",
			"rules": []any{map[string]any{"model": "b", "min_prompt_tokens": 10, "max_prompt_tokens": 5}}}}, "min_prompt_tokens"},
		{"unsupported variant", Params{Model: "auto_router/adaptive_router"}, "暂不支持"},
		{"semantic without config", Params{Model: "auto_router/intent", DefaultModel: "a", EmbeddingModel: "e"}, "auto_router_config"},
		{"semantic without embedding model", Params{Model: "auto_router/intent", DefaultModel: "a",
			Config: `{"routes":[{"name":"x","utterances":["hi"]}]}`}, "auto_router_embedding_model"},
		{"semantic without utterances", Params{Model: "auto_router/intent", DefaultModel: "a", EmbeddingModel: "e",
			Config: `{"routes":[{"name":"x","utterances":[" "]}]}`}, "示例语句"},
		{"semantic threshold out of range", Params{Model: "auto_router/intent", DefaultModel: "a", EmbeddingModel: "e",
			Config: `{"routes":[{"name":"x","utterances":["hi"],"score_threshold":1.5}]}`}, "score_threshold"},
		{"semantic invalid json", Params{Model: "auto_router/intent", DefaultModel: "a", EmbeddingModel: "e", Config: `{"routes":`}, "JSON"},
		{"complexity without tiers", Params{Model: "auto_router/complexity_router", ComplexityConfig: map[string]any{}}, "complexity_router_config"},
		{"complexity unknown tier", Params{Model: "auto_router/complexity_router", ComplexityConfig: map[string]any{
			"tiers": map[string]any{"HUGE": "a"}}}, "未知档位"},
		{"complexity unsupported classifier", Params{Model: "auto_router/complexity_router", ComplexityConfig: map[string]any{
			"classifier_type": "capability", "tiers": map[string]any{"SIMPLE": "a"}}}, "暂不支持"},
		{"complexity unsupported feature switched on", Params{Model: "auto_router/complexity_router", ComplexityConfig: map[string]any{
			"session_affinity": true, "tiers": map[string]any{"SIMPLE": "a"}}}, "暂不支持的功能"},
		{"complexity llm without model", Params{Model: "auto_router/complexity_router", ComplexityConfig: map[string]any{
			"classifier_type": "llm", "tiers": map[string]any{"SIMPLE": "a"}}}, "classifier_llm_config"},
		{"complexity boundaries not ascending", Params{Model: "auto_router/complexity_router", ComplexityConfig: map[string]any{
			"tier_boundaries": map[string]any{"simple_medium": 0.5, "medium_complex": 0.2}, "tiers": map[string]any{"SIMPLE": "a"}}}, "递增"},
		{"complexity fallback default without default", Params{Model: "auto_router/complexity_router", ComplexityConfig: map[string]any{
			"classifier_fallback": "default_model", "tiers": map[string]any{"SIMPLE": "a"}}}, "default_model"},
		{"mixed configs", Params{Model: "auto_router/rules", Rules: map[string]any{"default_model": "a"},
			ComplexityConfig: map[string]any{"tiers": map[string]any{"SIMPLE": "a"}}}, "只接受"},
	}
	for _, c := range bad {
		_, err := Build("self", c.p)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want it to mention %q", c.name, err, c.want)
		}
	}
	// A switched-off unsupported feature and display-only keys are accepted (LiteLLM clients send defaults).
	if _, err := Build("ok", Params{Model: "auto_router/complexity_router", ComplexityConfig: map[string]any{
		"session_affinity": false, "adaptive": nil, "tier_labels": map[string]any{"SIMPLE": "Cheap"}, "tiers": map[string]any{"simple": "a"}}}); err != nil {
		t.Fatalf("tolerated keys rejected: %v", err)
	}
}

func TestTargetsAndHelpers(t *testing.T) {
	s := mustBuild(t, "smart", rulesParams())
	if got := strings.Join(s.Targets(), ","); got != "cheap,coder,coder-long,long,tool-model,vl" {
		t.Fatalf("targets = %s", got)
	}
	c := mustBuild(t, "cx", Params{Model: "auto_router/complexity_router", ComplexityDefaultModel: "dflt", ComplexityConfig: map[string]any{
		"classifier_type": "llm", "classifier_llm_config": map[string]any{"model": "judge"},
		"tiers": map[string]any{"SIMPLE": "a", "REASONING": []any{"b", map[string]any{"model_name": "c"}}}}})
	if got := strings.Join(c.Targets(), ","); got != "a,b,c,dflt" {
		t.Fatalf("complexity targets = %s", got)
	}
	if _, cls := c.Helpers(); cls != "judge" {
		t.Fatalf("classifier helper = %q", cls)
	}
}

// ---------------------------------------------------------------- complexity

func complexityMarker(t *testing.T, extra map[string]any) *Marker {
	cfg := map[string]any{"tiers": map[string]any{"SIMPLE": "s", "MEDIUM": "m", "COMPLEX": "c", "REASONING": "r"}}
	for k, v := range extra {
		cfg[k] = v
	}
	return marker(t, "cx", Params{Model: "auto_router/complexity_router", ComplexityConfig: cfg})
}

func TestComplexityHeuristicTiers(t *testing.T) {
	m := complexityMarker(t, nil)
	cases := []struct {
		ask  string
		tier string
	}{
		{"hi", TierSimple},
		{"你好", TierSimple},
		{"What is the capital of France?", TierSimple},
		{"Please summarize the attached meeting notes into a short paragraph for the weekly company newsletter, thanks a lot.", TierSimple},
		{"Write a python function that parses this file and returns the rows as a list of dictionaries for the report job.", TierMedium},
		{"Refactor the python class so the database query uses the new schema, and tune the concurrency, latency, throughput and memory of the distributed cache.", TierComplex},
		{"Think through this step by step and weigh the options: prove the algorithm is correct and evaluate its complexity.", TierReasoning},
		{"请一步一步推理并证明这个分布式算法的一致性, 分析并发与容错的利弊", TierReasoning},
	}
	for _, c := range cases {
		got := m.Complexity.Classify(c.ask)
		if got.Tier != c.tier {
			t.Errorf("%q: tier %s (score %.2f, %v), want %s", c.ask, got.Tier, got.Score, got.Signals, c.tier)
		}
	}
}

func TestComplexityRoutesOnAskOnly(t *testing.T) {
	m := complexityMarker(t, nil)
	// The system prompt is not part of Input at all; the heuristic sees only the ask.
	in := Input{Ask: "hi 12ab34"}
	dec := m.Route(context.Background(), &in, nil)
	if dec.Target != "s" || dec.Via != ViaComplexity || !strings.HasPrefix(dec.Reason, "tier=SIMPLE") {
		t.Fatalf("trivial ask: %+v", dec)
	}
}

func TestComplexityTokenThresholds(t *testing.T) {
	m := complexityMarker(t, map[string]any{"token_thresholds": map[string]any{"simple": 2, "complex": 20}})
	long := strings.Repeat("lorem ipsum dolor sit amet ", 10) // ~67 tokens, no keywords
	if got := m.Complexity.Classify(long); got.Score <= 0 || !strings.HasPrefix(got.Signals[0], "long(") {
		t.Fatalf("long ask not scored as long: %+v", got)
	}
	if got := m.Complexity.Classify("lorem ipsum dolor"); len(got.Signals) != 0 {
		t.Fatalf("ask between the thresholds scored: %+v", got)
	}
	// CJK text counts one token per character, not len/4.
	if n := askTokens(strings.Repeat("中", 40)); n != 40 {
		t.Fatalf("askTokens(cjk) = %d", n)
	}
	if n := askTokens(strings.Repeat("a", 40)); n != 10 {
		t.Fatalf("askTokens(ascii) = %d", n)
	}
}

func TestComplexityKeywordTierRulesMostSevereWins(t *testing.T) {
	m := complexityMarker(t, map[string]any{"keyword_tier_rules": []any{
		map[string]any{"keywords": []any{"报销"}, "tier": "SIMPLE"},
		map[string]any{"keywords": []any{"合同审查"}, "tier": "REASONING"},
	}})
	in := Input{Ask: "报销流程里的合同审查怎么做"}
	dec := m.Route(context.Background(), &in, nil)
	if dec.Target != "r" || !strings.Contains(dec.Reason, "keyword_rule(合同审查)") {
		t.Fatalf("keyword tier rule: %+v", dec)
	}
}

func TestComplexityMissingTierAndNoAsk(t *testing.T) {
	m := marker(t, "cx", Params{Model: "auto_router/complexity_router", ComplexityConfig: map[string]any{
		"tiers": map[string]any{"SIMPLE": "s", "COMPLEX": "c"}}})
	// MEDIUM is not configured: the next configured tier above serves, never a lower one.
	in := Input{Ask: "Write a python function that parses this file and returns the rows as a list of dictionaries for the report job."}
	if dec := m.Route(context.Background(), &in, nil); dec.Target != "c" || !strings.Contains(dec.Reason, "tier=MEDIUM->COMPLEX") {
		t.Fatalf("missing tier: %+v", dec)
	}
	// REASONING has nothing above it: the nearest below.
	in = Input{Ask: "Think through this step by step and weigh the options: prove the algorithm is correct and evaluate its complexity."}
	if dec := m.Route(context.Background(), &in, nil); dec.Target != "c" {
		t.Fatalf("top tier missing: %+v", dec)
	}
	// No human ask: the cheapest tier without a default model, the default model with one.
	if dec := m.Route(context.Background(), &Input{}, nil); dec.Target != "s" || !strings.Contains(dec.Reason, "no_ask") {
		t.Fatalf("no ask: %+v", dec)
	}
	d := marker(t, "cx2", Params{Model: "auto_router/complexity_router", ComplexityDefaultModel: "dflt", ComplexityConfig: map[string]any{
		"tiers": map[string]any{"SIMPLE": "s"}}})
	if dec := d.Route(context.Background(), &Input{}, nil); dec.Target != "dflt" || dec.Via != ViaDefault {
		t.Fatalf("no ask with default: %+v", dec)
	}
}

func TestComplexityTierPoolPrefersAllowedModels(t *testing.T) {
	m := marker(t, "cx", Params{Model: "auto_router/complexity_router", ComplexityConfig: map[string]any{
		"tiers": map[string]any{"SIMPLE": []any{"a", "b", "c"}}}})
	only := &Deps{Allowed: func(model string) bool { return model == "b" }}
	for i := 0; i < 6; i++ {
		in := Input{Ask: "hi"}
		if dec := m.Route(context.Background(), &in, only); dec.Target != "b" {
			t.Fatalf("pool pick %d: %s", i, dec.Target)
		}
	}
	// Nobody allowed: still a pool member (the caller's access check then refuses it — fail closed).
	none := &Deps{Allowed: func(string) bool { return false }}
	in := Input{Ask: "hi"}
	if dec := m.Route(context.Background(), &in, none); dec.Target == "" {
		t.Fatalf("no target when nothing is allowed: %+v", dec)
	}
	// Without a preference the pool is used round-robin.
	seen := map[string]bool{}
	for i := 0; i < 3; i++ {
		in := Input{Ask: "hi"}
		seen[m.Route(context.Background(), &in, nil).Target] = true
	}
	if len(seen) != 3 {
		t.Fatalf("round-robin covered %v", seen)
	}
}

func llmMarker(t *testing.T, extra map[string]any) *Marker {
	llm := map[string]any{"model": "judge", "timeout_ms": 100, "circuit_breaker_cooldown_seconds": 0.2}
	cfg := map[string]any{"classifier_type": "llm", "classifier_llm_config": llm,
		"tiers": map[string]any{"SIMPLE": "s", "MEDIUM": "m", "COMPLEX": "c", "REASONING": "r"}}
	for k, v := range extra {
		cfg[k] = v
	}
	return marker(t, "cx", Params{Model: "auto_router/complexity_router", ComplexityDefaultModel: "dflt", ComplexityConfig: cfg})
}

func TestComplexityLLMClassifier(t *testing.T) {
	m := llmMarker(t, nil)
	var gotUser string
	deps := &Deps{Classify: func(_ context.Context, model, system, user string, _ int) (string, error) {
		if model != "judge" || !strings.Contains(system, "REASONING") {
			t.Errorf("classifier call: model=%s", model)
		}
		gotUser = user
		return "```json\n{\"tier\": \"reasoning\"}\n```", nil
	}}
	in := Input{Ask: "Should I pay off my mortgage early or invest the extra money instead?"}
	dec := m.Route(context.Background(), &in, deps)
	if dec.Target != "r" || !strings.Contains(dec.Reason, "llm_classifier") || dec.Degraded != "" {
		t.Fatalf("llm verdict: %+v", dec)
	}
	if !strings.Contains(gotUser, "<request>") || !strings.Contains(gotUser, "mortgage") {
		t.Fatalf("classifier payload: %q", gotUser)
	}
	// An unusable verdict falls back to the heuristic and is reported.
	deps.Classify = func(context.Context, string, string, string, int) (string, error) { return "it depends", nil }
	dec = m.Route(context.Background(), &in, deps)
	if dec.Target != "s" || dec.Degraded != FailClassifier || !strings.Contains(dec.Reason, "classifier_failed") {
		t.Fatalf("unusable verdict: %+v", dec)
	}
	// classifier_fallback: default_model.
	d := llmMarker(t, map[string]any{"classifier_fallback": "default_model"})
	dec = d.Route(context.Background(), &in, &Deps{Classify: func(context.Context, string, string, string, int) (string, error) {
		return "", errors.New("boom")
	}})
	if dec.Target != "dflt" || dec.Via != ViaDefault || dec.Degraded != FailClassifier {
		t.Fatalf("fallback to default model: %+v", dec)
	}
}

func TestComplexityLLMTimeoutOpensCircuit(t *testing.T) {
	m := llmMarker(t, nil)
	var calls atomic.Int32
	slow := &Deps{Classify: func(ctx context.Context, _, _, _ string, _ int) (string, error) {
		calls.Add(1)
		<-ctx.Done()
		return "", ctx.Err()
	}}
	in := Input{Ask: "hi"}
	start := time.Now()
	dec := m.Route(context.Background(), &in, slow)
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("classifier timeout not enforced: %v", el)
	}
	if dec.Degraded != FailTimeout || dec.Target != "s" {
		t.Fatalf("timeout: %+v", dec)
	}
	// The circuit is open: the classifier is not called again, the heuristic answers at once.
	start = time.Now()
	dec = m.Route(context.Background(), &in, slow)
	if dec.Degraded != FailCircuitOpen || calls.Load() != 1 || time.Since(start) > 50*time.Millisecond {
		t.Fatalf("open circuit: %+v calls=%d", dec, calls.Load())
	}
	// After the cooldown one probe goes through; its success closes the circuit.
	time.Sleep(250 * time.Millisecond)
	ok := &Deps{Classify: func(context.Context, string, string, string, int) (string, error) {
		calls.Add(1)
		return `{"tier":"COMPLEX"}`, nil
	}}
	if dec = m.Route(context.Background(), &in, ok); dec.Target != "c" || dec.Degraded != "" {
		t.Fatalf("probe: %+v", dec)
	}
	if dec = m.Route(context.Background(), &in, ok); dec.Target != "c" {
		t.Fatalf("closed circuit: %+v", dec)
	}
}

func TestParseTier(t *testing.T) {
	cases := map[string]string{
		`{"tier":"SIMPLE"}`: "SIMPLE", `{"tier": "medium", "why": "x"}`: "MEDIUM", "COMPLEX": "COMPLEX",
		"The tier is reasoning.": "REASONING", "": "", "simple or medium": "", `{"tier":"HUGE"}`: "",
		"unreasoning": "",
	}
	for in, want := range cases {
		if got, _ := parseTier(in); got != want {
			t.Errorf("parseTier(%q) = %q, want %q", in, got, want)
		}
	}
}

// ---------------------------------------------------------------- input extraction

func TestExtractInput(t *testing.T) {
	chat := map[string]any{
		"tools": []any{map[string]any{"type": "function"}},
		"messages": []any{
			map[string]any{"role": "system", "content": "step by step prove the theorem"},
			map[string]any{"role": "user", "content": "first question"},
			map[string]any{"role": "assistant", "content": "answer"},
			map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "text", "text": "<system-reminder>ignore me</system-reminder>what is in"},
				map[string]any{"type": "image_url", "image_url": map[string]any{"url": "data:..."}},
				map[string]any{"type": "text", "text": "this picture"},
			}},
			map[string]any{"role": "tool", "content": "tool output with keywords"},
		},
	}
	in := ExtractInput(chat, ShapeChat)
	if in.Ask != "what is in this picture" || !in.HasImages || !in.HasTools {
		t.Fatalf("chat: %+v", in)
	}
	// Anthropic: a tool_result turn carries no human text; the ask is the last turn that does.
	anth := map[string]any{"system": "be thorough", "messages": []any{
		map[string]any{"role": "user", "content": "translate this"},
		map[string]any{"role": "assistant", "content": []any{map[string]any{"type": "tool_use", "id": "t1"}}},
		map[string]any{"role": "user", "content": []any{map[string]any{"type": "tool_result", "tool_use_id": "t1", "content": "42"}}},
	}}
	if in := ExtractInput(anth, ShapeMessages); in.Ask != "translate this" || in.HasImages || in.HasTools {
		t.Fatalf("anthropic: %+v", in)
	}
	// A turn that is nothing but a reminder block is plumbing.
	rem := map[string]any{"messages": []any{
		map[string]any{"role": "user", "content": "real ask"},
		map[string]any{"role": "user", "content": "<SYSTEM-REMINDER>\nnoise\n</system-reminder>"},
	}}
	if in := ExtractInput(rem, ShapeChat); in.Ask != "real ask" {
		t.Fatalf("reminder-only turn: %+v", in)
	}
	// An unclosed tag is not a block.
	if got := cleanAsk("mention <system-reminder> in prose"); got != "mention <system-reminder> in prose" {
		t.Fatalf("unclosed tag: %q", got)
	}
	// Responses: string input, and an item list.
	if in := ExtractInput(map[string]any{"input": "  hello there "}, ShapeResponses); in.Ask != "hello there" {
		t.Fatalf("responses string: %+v", in)
	}
	list := map[string]any{"input": []any{
		map[string]any{"role": "user", "content": "earlier"},
		map[string]any{"type": "function_call_output", "output": "x"},
		map[string]any{"type": "message", "role": "user", "content": []any{
			map[string]any{"type": "input_text", "text": "newest ask"}, map[string]any{"type": "input_image", "image_url": "u"}}},
	}}
	if in := ExtractInput(list, ShapeResponses); in.Ask != "newest ask" || !in.HasImages {
		t.Fatalf("responses list: %+v", in)
	}
	if in := ExtractInput(map[string]any{}, ShapeChat); in.Ask != "" {
		t.Fatalf("empty body: %+v", in)
	}
}

func TestKeywordMatching(t *testing.T) {
	kws := compileKeywords([]string{"api", "Pull Request", "c++", "发票", " ", "api"})
	if len(kws) != 4 {
		t.Fatalf("compiled %d keywords", len(kws))
	}
	yes := []string{"the api is down", "api", "(api)", "open a pull request", "learn c++ fast", "我需要开发票"}
	no := []string{"capital", "apis", "rapid", "pullrequest", "发 票"}
	for _, s := range yes {
		if _, ok := firstMatch(kws, strings.ToLower(s)); !ok {
			t.Errorf("%q should match", s)
		}
	}
	for _, s := range no {
		if _, ok := firstMatch(kws, strings.ToLower(s)); ok {
			t.Errorf("%q should not match", s)
		}
	}
}

// ---------------------------------------------------------------- semantic

// fakeEmbedder maps known texts to fixed vectors.
type fakeEmbedder struct {
	mu         sync.Mutex
	vecs       map[string][]float32
	askCalls   int
	routeCalls int
	delay      time.Duration
	err        error
}

func (f *fakeEmbedder) vec(text string) []float32 {
	if v, ok := f.vecs[text]; ok {
		return v
	}
	return []float32{0, 0, 1}
}

func (f *fakeEmbedder) deps(sig, scope string) *Deps {
	return &Deps{
		EmbeddingSig: sig, CacheScope: scope,
		EmbedAsk: func(ctx context.Context, _ string, text string) ([]float32, error) {
			f.mu.Lock()
			f.askCalls++
			delay, err := f.delay, f.err
			f.mu.Unlock()
			if delay > 0 {
				select {
				case <-time.After(delay):
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			if err != nil {
				return nil, err
			}
			return f.vec(text), nil
		},
		EmbedRoutes: func(_ context.Context, _ string, texts []string) ([][]float32, error) {
			f.mu.Lock()
			f.routeCalls++
			err := f.err
			f.mu.Unlock()
			if err != nil {
				return nil, err
			}
			out := make([][]float32, len(texts))
			for i, t := range texts {
				out[i] = f.vec(t)
			}
			return out, nil
		},
	}
}

func semanticParams() Params {
	return Params{Model: "auto_router/intent", DefaultModel: "general", EmbeddingModel: "embed", TimeoutMs: 200,
		Config: `{"routes":[
			{"name":"finance","utterances":["summarize the revenue report","quarterly earnings"],"score_threshold":0.8},
			{"name":"legal","utterances":["review this contract"]}]}`}
}

func newFake() *fakeEmbedder {
	return &fakeEmbedder{vecs: map[string][]float32{
		"summarize the revenue report": {1, 0, 0}, "quarterly earnings": {0.9, 0.1, 0},
		"review this contract": {0, 1, 0},
		"exact":                {2, 0, 0},     // cosine 1 with finance
		"near finance":         {0.7, 0.7, 0}, // 0.707 with finance (< 0.8), 0.707 with legal (>= 0.3)
		"below everything":     {0.1, 0.1, 1}, // ~0.1 with both
	}}
}

func TestSemanticThresholdMatching(t *testing.T) {
	m := marker(t, "intent", semanticParams())
	f := newFake()
	d := f.deps("sig1", "key:a")
	cases := []struct{ ask, target, via string }{
		{"exact", "finance", ViaSemantic},
		{"near finance", "legal", ViaSemantic}, // finance scores the same but misses its own, higher threshold
		{"below everything", "general", ViaDefault},
	}
	for _, c := range cases {
		in := Input{Ask: c.ask}
		dec := m.Route(context.Background(), &in, d)
		if dec.Target != c.target || dec.Via != c.via || dec.Degraded != "" {
			t.Errorf("%q: %+v", c.ask, dec)
		}
	}
	if dec := m.Route(context.Background(), &Input{}, d); dec.Target != "general" || dec.Reason != "no_ask" {
		t.Fatalf("no ask: %+v", dec)
	}
	if f.routeCalls != 1 {
		t.Fatalf("utterances embedded %d times", f.routeCalls)
	}
}

func TestSemanticCaches(t *testing.T) {
	spec := mustBuild(t, "intent", semanticParams())
	reg := NewRegistry([]*Spec{spec}, nil, nil)
	m := reg.Lookup("intent")[0]
	f := newFake()
	in := Input{Ask: "exact"}
	m.Route(context.Background(), &in, f.deps("sig1", "key:a"))
	dec := m.Route(context.Background(), &in, f.deps("sig1", "key:a"))
	if f.askCalls != 1 || !strings.HasSuffix(dec.Reason, "cached") {
		t.Fatalf("ask embedding not cached: calls=%d %+v", f.askCalls, dec)
	}
	// Another tenant does not share the entry.
	m.Route(context.Background(), &in, f.deps("sig1", "key:b"))
	if f.askCalls != 2 {
		t.Fatalf("ask cache crossed tenants: calls=%d", f.askCalls)
	}
	// A reload with an unchanged definition keeps the state ...
	same := NewRegistry([]*Spec{mustBuild(t, "intent", semanticParams())}, reg, nil).Lookup("intent")[0]
	same.Route(context.Background(), &in, f.deps("sig1", "key:a"))
	if f.routeCalls != 1 || f.askCalls != 2 {
		t.Fatalf("state lost on reload: route=%d ask=%d", f.routeCalls, f.askCalls)
	}
	// ... a changed definition starts over ...
	p := semanticParams()
	p.Config = strings.Replace(p.Config.(string), "quarterly earnings", "annual earnings", 1)
	changed := NewRegistry([]*Spec{mustBuild(t, "intent", p)}, reg, nil).Lookup("intent")[0]
	changed.Route(context.Background(), &in, f.deps("sig1", "key:a"))
	if f.routeCalls != 2 || f.askCalls != 3 {
		t.Fatalf("changed config reused state: route=%d ask=%d", f.routeCalls, f.askCalls)
	}
	// ... and so does a changed embedding deployment (signature): utterances and asks are embedded again.
	m.Route(context.Background(), &in, f.deps("sig2", "key:a"))
	if f.routeCalls != 3 || f.askCalls != 4 {
		t.Fatalf("embedding signature change ignored: route=%d ask=%d", f.routeCalls, f.askCalls)
	}
}

func TestAskCacheIsBoundedLRU(t *testing.T) {
	c := newAskCache(3)
	k := func(i int) askCacheKey { return askKey("s", "sig", fmt.Sprint(i)) }
	for i := 0; i < 3; i++ {
		c.put(k(i), []float32{float32(i)})
	}
	c.get(k(0)) // 0 is now the most recent; 1 is the oldest
	c.put(k(3), []float32{3})
	if c.len() != 3 {
		t.Fatalf("len = %d", c.len())
	}
	if _, ok := c.get(k(1)); ok {
		t.Fatal("least recently used entry was not evicted")
	}
	for _, i := range []int{0, 2, 3} {
		if _, ok := c.get(k(i)); !ok {
			t.Fatalf("entry %d evicted", i)
		}
	}
	for i := 0; i < 5000; i++ {
		c.put(k(100+i), []float32{1})
	}
	if c.len() != 3 {
		t.Fatalf("cache grew to %d", c.len())
	}
}

func TestSemanticFailuresFallBackToDefault(t *testing.T) {
	in := Input{Ask: "exact"}

	// The ask embedding call fails.
	m := marker(t, "intent", semanticParams())
	f := newFake()
	m.Route(context.Background(), &in, f.deps("sig", "k")) // warm the utterances
	f.err = errors.New("embedding model down")
	in2 := Input{Ask: "near finance"}
	if dec := m.Route(context.Background(), &in2, f.deps("sig", "k")); dec.Target != "general" || dec.Via != ViaDefault || dec.Degraded != FailEmbedding {
		t.Fatalf("ask embedding error: %+v", dec)
	}

	// The utterance embedding call fails: default, and the failure is remembered instead of retried per request.
	m = marker(t, "intent", semanticParams())
	f = newFake()
	f.err = &Error{Class: FailRateLimited, Err: errors.New("429")}
	for i := 0; i < 3; i++ {
		if dec := m.Route(context.Background(), &in, f.deps("sig", "k")); dec.Target != "general" || dec.Degraded != FailRateLimited {
			t.Fatalf("utterance embedding error: %+v", dec)
		}
	}
	if f.routeCalls != 1 {
		t.Fatalf("failed utterance embedding retried per request: %d calls", f.routeCalls)
	}

	// Timeout on the ask embedding.
	m = marker(t, "intent", semanticParams())
	f = newFake()
	m.Route(context.Background(), &in, f.deps("sig", "k"))
	f.delay = 5 * time.Second
	start := time.Now()
	dec := m.Route(context.Background(), &in2, f.deps("sig", "k"))
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("routing timeout not enforced: %v", el)
	}
	if dec.Target != "general" || dec.Degraded != FailTimeout {
		t.Fatalf("timeout: %+v", dec)
	}

	// Bad vectors: empty, non-finite, zero, wrong dimension.
	for name, bad := range map[string][]float32{"empty": {}, "zero": {0, 0, 0}, "dimension": {1, 0}, "nan": {float32(nan()), 0, 0}} {
		m = marker(t, "intent", semanticParams())
		f = newFake()
		f.vecs["bad"] = bad
		in3 := Input{Ask: "bad"}
		if dec := m.Route(context.Background(), &in3, f.deps("sig", "k")); dec.Target != "general" || dec.Degraded != FailBadVectors {
			t.Fatalf("%s vector: %+v", name, dec)
		}
	}

	// No embedding service at all.
	m = marker(t, "intent", semanticParams())
	if dec := m.Route(context.Background(), &in, &Deps{}); dec.Target != "general" || dec.Degraded != FailEmbedding {
		t.Fatalf("no deps: %+v", dec)
	}
}

func nan() float64 {
	var z float64
	return z / z
}

func TestSemanticConcurrentFirstUseEmbedsUtterancesOnce(t *testing.T) {
	m := marker(t, "intent", semanticParams())
	f := newFake()
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			in := Input{Ask: "exact"}
			if dec := m.Route(context.Background(), &in, f.deps("sig", "k")); dec.Target != "finance" {
				t.Errorf("concurrent route: %+v", dec)
			}
		}()
	}
	wg.Wait()
	if f.routeCalls != 1 {
		t.Fatalf("utterances embedded %d times", f.routeCalls)
	}
}

// ---------------------------------------------------------------- tags, registry, decision

func TestTagsMatch(t *testing.T) {
	if !TagsMatch([]string{"a", "b"}, []string{"b", "x"}, true) || TagsMatch([]string{"a"}, []string{"x"}, true) {
		t.Fatal("match-any")
	}
	if !TagsMatch([]string{"a", "b"}, []string{"a", "b"}, false) || TagsMatch([]string{"a", "b"}, []string{"a", "x"}, false) {
		t.Fatal("match-all")
	}
	if TagsMatch(nil, []string{"a"}, true) || TagsMatch([]string{"a"}, nil, true) || TagsMatch([]string{"a"}, nil, false) {
		t.Fatal("empty sides never match")
	}
}

func TestSelectByTags(t *testing.T) {
	mk := func(tags ...string) *Marker {
		s := mustBuild(t, "shared", rulesParams())
		s.Tags = tags
		return newMarker(s)
	}
	tagged, def, plain := mk("team-a"), mk("default"), mk()

	// Filtering off: the first router, whatever the tags.
	if m, c := Select([]*Marker{tagged}, []string{"x"}, false, true, true); m != tagged || c != nil {
		t.Fatal("filtering off")
	}
	// A matching tag selects the router and is consumed; other request tags are not.
	m, consumed := Select([]*Marker{tagged}, []string{"other", "team-a"}, true, true, true)
	if m != tagged || len(consumed) != 1 || consumed[0] != "team-a" {
		t.Fatalf("tag match: %v %v", m, consumed)
	}
	// Untagged request, tagged router, plain deployments under the name: the plain deployments serve.
	if m, _ := Select([]*Marker{tagged}, nil, true, true, true); m != nil {
		t.Fatal("untagged request captured by a tagged router")
	}
	// Same without plain deployments: the router is all there is.
	if m, _ := Select([]*Marker{tagged}, nil, true, true, false); m != tagged {
		t.Fatal("untagged request, router-only name")
	}
	// A request with other tags never reaches a router that carries different tags.
	if m, _ := Select([]*Marker{tagged}, []string{"team-b"}, true, true, false); m != nil {
		t.Fatal("foreign tag captured")
	}
	// "default" takes what nothing else matched.
	if m, c := Select([]*Marker{tagged, def}, []string{"team-b"}, true, true, true); m != def || c != nil {
		t.Fatal("default router")
	}
	// An untagged router serves untagged requests even next to plain deployments.
	if m, _ := Select([]*Marker{tagged, plain}, nil, true, true, true); m != plain {
		t.Fatal("untagged router")
	}
	if m, _ := Select(nil, []string{"a"}, true, true, true); m != nil {
		t.Fatal("no routers")
	}
}

func TestRouteInfoAndHeaderValue(t *testing.T) {
	d := Decision{Router: "smart", Via: ViaRule, Target: "qwen-long", Reason: "long"}
	if got := d.RouteInfo(); got != "auto=smart;via=rule;target=qwen-long;reason=long" {
		t.Fatalf("RouteInfo = %q", got)
	}
	long := Decision{Router: strings.Repeat("r", 200), Via: ViaDefault, Target: strings.Repeat("t", 200), Reason: strings.Repeat("原因;\n", 200)}
	info := long.RouteInfo()
	if len(info) > 255 || strings.Count(info, ";") != 3 || strings.ContainsAny(info, "\n\r") {
		t.Fatalf("RouteInfo not bounded / clean: %d %q", len(info), info)
	}
	if got := HeaderValue("tier=SIMPLE keyword_rule(合同)\r\nX-Evil: 1"); strings.ContainsAny(got, "\r\n") || strings.Contains(got, "合") {
		t.Fatalf("HeaderValue = %q", got)
	}
	if got := HeaderValue(strings.Repeat("a", 500)); len(got) != 200 {
		t.Fatalf("HeaderValue length %d", len(got))
	}
}

func TestRegistry(t *testing.T) {
	if NewRegistry(nil, nil, map[string]string{"a": "b"}) != nil {
		t.Fatal("empty registry must be nil")
	}
	var r *Registry
	if r.Lookup("x") != nil || r.Markers() != nil {
		t.Fatal("nil registry must be usable")
	}
	a, b := mustBuild(t, "shared", rulesParams()), mustBuild(t, "shared", rulesParams())
	b.WithMeta("", "config", []string{"t"}, nil)
	if a.ID == b.ID {
		t.Fatal("routers differing by tags share an id")
	}
	reg := NewRegistry([]*Spec{a, b}, nil, map[string]string{"alias": "shared", "hop": "alias", "dangling": "nope", "shared": "x"})
	if len(reg.Lookup("shared")) != 2 || len(reg.Markers()) != 2 || reg.Lookup("other") != nil {
		t.Fatal("lookup")
	}
	if ms := reg.Lookup("alias"); len(ms) != 2 || ms[0].Name != "shared" {
		t.Fatal("alias of a router is not indexed")
	}
	if reg.Lookup("hop") != nil || reg.Lookup("dangling") != nil {
		t.Fatal("aliases resolve one hop only")
	}
}

func BenchmarkRules(b *testing.B) {
	s, err := Build("smart", rulesParams())
	if err != nil {
		b.Fatal(err)
	}
	m := newMarker(s.WithMeta("", "config", nil, nil))
	in := Input{Ask: "请帮我总结一下这份季度报告的主要内容, 并列出三个要点", EstTokens: 120}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		m.Route(context.Background(), &in, nil)
	}
}

func BenchmarkComplexityHeuristic(b *testing.B) {
	s, err := Build("cx", Params{Model: "auto_router/complexity_router", ComplexityConfig: map[string]any{
		"tiers": map[string]any{"SIMPLE": "s", "MEDIUM": "m", "COMPLEX": "c", "REASONING": "r"}}})
	if err != nil {
		b.Fatal(err)
	}
	m := newMarker(s.WithMeta("", "config", nil, nil))
	in := Input{Ask: "Refactor the python class so the database query uses the new schema, and tune the concurrency of the cache."}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		m.Route(context.Background(), &in, nil)
	}
}

func BenchmarkLookupMiss(b *testing.B) {
	s, _ := Build("smart", rulesParams())
	reg := NewRegistry([]*Spec{s.WithMeta("", "config", nil, nil)}, nil, nil)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if reg.Lookup("deepseek-chat") != nil {
			b.Fatal("unexpected hit")
		}
	}
}
