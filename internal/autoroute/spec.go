// Package autoroute implements auto-routers: virtual model groups whose target model is chosen per
// request from the prompt. The package only decides; the caller (internal/server) then runs the normal
// pipeline for the chosen model, so access control, budgets, limits, fallbacks and pricing all apply to it.
//
// Three variants exist, selected by the marker's `model`:
//
//   - "auto_router/rules"                 ordered, dependency-free rules (prompt size, images, tools,
//     keywords, regular expressions) with a default model — stllm's own variant;
//   - "auto_router/complexity_router"     LiteLLM's complexity router: a local weighted heuristic (or an
//     LLM classifier) places the caller's current ask in one of four tiers;
//   - "auto_router/<anything else>"       LiteLLM's semantic auto-router: the ask is embedded and compared
//     with example utterances of each route.
//
// A marker never serves a request itself: its api_key, api_base and prices are ignored.
package autoroute

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Prefix marks a model entry as an auto-router ("strategy marker" in LiteLLM's terms).
const Prefix = "auto_router/"

// Variants.
const (
	KindRules      = "rules"
	KindSemantic   = "semantic"
	KindComplexity = "complexity"
)

// Limits on configuration size: every one of them bounds per-request work or memory.
const (
	maxNameLen           = 128
	maxRules             = 64
	maxRuleMatchers      = 64  // keywords + regular expressions of one rule
	maxMatcherLen        = 256 // one keyword or regular expression
	maxRoutes            = 64
	maxUtterances        = 128  // per route
	maxUtterancesTotal   = 1024 // per router
	maxUtteranceLen      = 2000
	maxKeywords          = 256 // per keyword list of the complexity router
	maxKeywordRules      = 32
	maxTierPool          = 16
	maxFallbacks         = 8
	maxClassifierPrompt  = 8000
	defaultScanChars     = 8192
	maxScanChars         = 65536
	defaultInputChars    = 2000 // LiteLLM: DEFAULT_AUTO_ROUTER_MAX_INPUT_CHARS
	maxInputChars        = 16000
	defaultThreshold     = 0.3 // LiteLLM's encoder default score_threshold
	defaultRouteTimeout  = 2 * time.Second
	defaultLLMTimeout    = 3 * time.Second // LiteLLM: classifier_llm_config.timeout_ms
	minTimeout           = 50 * time.Millisecond
	maxTimeout           = 30 * time.Second
	defaultBreakerWindow = 30 * time.Second
)

// IsMarkerModel reports whether a model entry's `model` value declares an auto-router.
func IsMarkerModel(model string) bool { return strings.HasPrefix(model, Prefix) }

// Params are the raw settings of a marker entry, as written in the YAML config (`params` /
// `litellm_params`) or sent to /model/new. Field names follow LiteLLM where LiteLLM has them.
type Params struct {
	Model string
	// Semantic router. Config is LiteLLM's auto_router_config: a JSON string or an object
	// {"routes": [{"name", "description", "utterances": [...], "score_threshold"}]}.
	Config         any
	DefaultModel   string
	EmbeddingModel string
	MaxInputChars  any // auto_router_max_input_chars
	TimeoutMs      any // auto_router_timeout_ms (stllm extension)
	// Complexity router (complexity_router_config: object or JSON string).
	ComplexityConfig       any
	ComplexityDefaultModel string
	// Rule router (auto_router_rules: object or JSON string).
	Rules any
}

// ParamsFromMap picks the auto-router settings out of a generic params map (stored /model/new params).
func ParamsFromMap(m map[string]any) Params {
	s := func(k string) string { v, _ := m[k].(string); return strings.TrimSpace(v) }
	return Params{
		Model: s("model"), Config: m["auto_router_config"], DefaultModel: s("auto_router_default_model"),
		EmbeddingModel: s("auto_router_embedding_model"), MaxInputChars: m["auto_router_max_input_chars"],
		TimeoutMs: m["auto_router_timeout_ms"], ComplexityConfig: m["complexity_router_config"],
		ComplexityDefaultModel: s("complexity_router_default_model"), Rules: m["auto_router_rules"],
	}
}

// Spec is a validated auto-router definition. Immutable after Build.
type Spec struct {
	ID           string // stable id (config: derived from the definition; database: the record id)
	Name         string // public model name clients request
	Model        string // the marker's `model` value, e.g. "auto_router/complexity_router"
	Kind         string // Kind*
	Tags         []string
	AccessGroups []string
	Source       string // "config" | "db"
	// Raw are the stored params of a router registered through the admin API (credentials removed), kept so
	// the admin API can show and edit what was registered. nil for config-file routers.
	Raw map[string]any

	Rules      *RulesConfig
	Semantic   *SemanticConfig
	Complexity *ComplexityConfig

	fingerprint string
}

// RulesConfig is the rule variant: the first matching rule wins, otherwise DefaultModel.
type RulesConfig struct {
	DefaultModel string
	// ContextWindowFallbacks are tried, in order, when the chosen model refuses the request for exceeding
	// its context window ("cheap first, escalate on context-window error").
	ContextWindowFallbacks []string
	MaxScanChars           int // how much of the current ask keyword / regex rules look at
	Rules                  []Rule
}

// Rule is one routing rule. All conditions that are set must hold; Keywords and Regex together form one
// text condition that holds when any of them matches the caller's current ask.
type Rule struct {
	Name                   string
	Model                  string
	MinPromptTokens        int64 // estimated prompt tokens >= this (0 = unset)
	MaxPromptTokens        int64 // estimated prompt tokens <= this (0 = unset)
	HasImages              *bool
	HasTools               *bool
	Keywords               []string
	Regex                  []string
	ContextWindowFallbacks []string // overrides the router-wide list for this rule

	kw []keyword
	re []*regexp.Regexp
}

// SemanticConfig is the semantic variant.
type SemanticConfig struct {
	Routes         []SemanticRoute
	DefaultModel   string
	EmbeddingModel string
	MaxInputChars  int
	Timeout        time.Duration // hard bound on the whole routing step (embedding calls included)
}

// SemanticRoute routes to the model group called Name when the ask is close enough to one of Utterances.
type SemanticRoute struct {
	Name        string
	Description string
	Utterances  []string
	Threshold   float64
}

// Tiers of the complexity router, in ascending order of severity.
const (
	TierSimple    = "SIMPLE"
	TierMedium    = "MEDIUM"
	TierComplex   = "COMPLEX"
	TierReasoning = "REASONING"
)

var tierOrder = []string{TierSimple, TierMedium, TierComplex, TierReasoning}

func tierIndex(name string) int {
	for i, t := range tierOrder {
		if t == name {
			return i
		}
	}
	return -1
}

// ComplexityConfig is the complexity variant.
type ComplexityConfig struct {
	Tiers        map[string][]string // tier -> model pool (at least one tier)
	DefaultModel string
	Boundaries   [3]float64 // simple_medium, medium_complex, complex_reasoning
	TokenSimple  int        // asks shorter than this (estimated tokens) count as short
	TokenComplex int        // asks longer than this count as long
	Weights      map[string]float64
	// ReasoningOverrideMin is the score a request must reach before two reasoning markers promote it to
	// REASONING; nil tracks Boundaries[0].
	ReasoningOverrideMin *float64
	KeywordTierRules     []KeywordTierRule
	MaxScanChars         int

	ClassifierType     string // "heuristic" | "llm"
	ClassifierFallback string // "heuristic" | "default_model": what an unusable LLM verdict falls back to
	LLM                *ClassifierLLM

	// KeywordLists are the effective keyword lists of the four keyword dimensions (code_keywords,
	// reasoning_keywords, technical_keywords, simple_keywords), defaults included.
	KeywordLists map[string][]string

	code, reasoning, technical, simple []keyword
}

// KeywordTierRule forces a tier when one of its keywords occurs in the current ask.
type KeywordTierRule struct {
	Keywords []string
	Tier     string
	kw       []keyword
}

// ClassifierLLM configures the LLM classifier of the complexity router.
type ClassifierLLM struct {
	Model           string // model group called through the gateway's own chat deployments
	Timeout         time.Duration
	MaxOutputTokens int
	SystemPrompt    string // replaces the built-in rubric
	Breaker         bool
	BreakerCooldown time.Duration
}

// Build validates the settings of a marker entry called name and compiles them. Every mistake is reported
// here, at load / registration time; nothing is parsed again per request.
func Build(name string, p Params) (*Spec, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > maxNameLen {
		return nil, fmt.Errorf("model_name 不能为空且长度不超过 %d", maxNameLen)
	}
	if strings.Contains(name, "*") {
		return nil, fmt.Errorf("自动路由模型的 model_name 不能包含通配符 *")
	}
	if !IsMarkerModel(p.Model) {
		return nil, fmt.Errorf("model 必须以 %s 开头", Prefix)
	}
	variant := strings.TrimPrefix(p.Model, Prefix)
	if variant == "" {
		return nil, fmt.Errorf("model %q 缺少自动路由名称 (例如 auto_router/rules)", p.Model)
	}
	s := &Spec{Name: name, Model: p.Model}
	var err error
	switch {
	case variant == KindRules:
		s.Kind = KindRules
		if notEmpty(p.Config) || notEmpty(p.ComplexityConfig) {
			return nil, fmt.Errorf("auto_router/rules 只接受 auto_router_rules")
		}
		s.Rules, err = buildRules(p.Rules)
	case strings.HasPrefix(variant, "complexity_router"):
		s.Kind = KindComplexity
		if notEmpty(p.Config) || notEmpty(p.Rules) {
			return nil, fmt.Errorf("auto_router/complexity_router 只接受 complexity_router_config")
		}
		s.Complexity, err = buildComplexity(p.ComplexityConfig, p.ComplexityDefaultModel)
	case strings.HasPrefix(variant, "switchyard"), strings.HasPrefix(variant, "adaptive_router"), strings.HasPrefix(variant, "quality_router"):
		return nil, fmt.Errorf("暂不支持的自动路由类型 %q (支持: auto_router/rules, auto_router/complexity_router, 语义路由 auto_router/<名称>)", p.Model)
	default:
		s.Kind = KindSemantic
		if notEmpty(p.ComplexityConfig) || notEmpty(p.Rules) {
			return nil, fmt.Errorf("语义自动路由 %s 只接受 auto_router_config", p.Model)
		}
		s.Semantic, err = buildSemantic(p)
	}
	if err != nil {
		return nil, err
	}
	for _, t := range s.Targets() {
		if t == name {
			return nil, fmt.Errorf("自动路由不能把自身 (%s) 作为目标模型", name)
		}
	}
	s.seal()
	return s, nil
}

// WithMeta sets the identity fields of the spec. id "" derives a stable id from the definition and its tags
// (routers sharing a name differ by tags). Tags are not part of the fingerprint: a tag change does not
// invalidate cached embeddings.
func (s *Spec) WithMeta(id, source string, tags, accessGroups []string) *Spec {
	s.ID, s.Source = id, source
	s.Tags = cleanList(tags)
	s.AccessGroups = cleanList(accessGroups)
	if s.ID == "" {
		sum := sha256.Sum256([]byte(s.fingerprint + "\x00" + strings.Join(s.Tags, "\x00")))
		s.ID = "ar-" + hex.EncodeToString(sum[:6])
	}
	return s
}

func cleanList(in []string) []string {
	var out []string
	for _, v := range in {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// seal computes the fingerprint: a digest of everything that influences routing decisions. Runtime state
// (cached embeddings, the classifier circuit breaker) survives a reload exactly when it is unchanged.
func (s *Spec) seal() {
	view := map[string]any{"name": s.Name, "model": s.Model, "kind": s.Kind, "rules": s.Rules, "semantic": s.Semantic, "complexity": s.Complexity}
	b, _ := json.Marshal(view)
	sum := sha256.Sum256(b)
	s.fingerprint = hex.EncodeToString(sum[:])
}

// Fingerprint identifies the routing-relevant content of the spec.
func (s *Spec) Fingerprint() string { return s.fingerprint }

// Targets lists every model group the router may hand a request to (sorted, unique): rule / tier / route
// targets, default models and context-window fallbacks.
func (s *Spec) Targets() []string {
	set := map[string]bool{}
	add := func(names ...string) {
		for _, n := range names {
			if n != "" {
				set[n] = true
			}
		}
	}
	switch {
	case s.Rules != nil:
		add(s.Rules.DefaultModel)
		add(s.Rules.ContextWindowFallbacks...)
		for i := range s.Rules.Rules {
			add(s.Rules.Rules[i].Model)
			add(s.Rules.Rules[i].ContextWindowFallbacks...)
		}
	case s.Semantic != nil:
		add(s.Semantic.DefaultModel)
		for _, r := range s.Semantic.Routes {
			add(r.Name)
		}
	case s.Complexity != nil:
		add(s.Complexity.DefaultModel)
		for _, pool := range s.Complexity.Tiers {
			add(pool...)
		}
	}
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Helpers lists the model groups the router calls itself while deciding: the embedding model of a
// semantic router, the classifier model of an LLM-classified complexity router ("" = none).
func (s *Spec) Helpers() (embedding, classifier string) {
	if s.Semantic != nil {
		embedding = s.Semantic.EmbeddingModel
	}
	if s.Complexity != nil && s.Complexity.LLM != nil && s.Complexity.ClassifierType == "llm" {
		classifier = s.Complexity.LLM.Model
	}
	return
}

// DefaultModel is the model used when nothing matches or routing fails ("" when the router has none).
func (s *Spec) DefaultModel() string {
	switch {
	case s.Rules != nil:
		return s.Rules.DefaultModel
	case s.Semantic != nil:
		return s.Semantic.DefaultModel
	case s.Complexity != nil:
		return s.Complexity.DefaultModel
	}
	return ""
}

// View renders the definition for the admin API (no secrets are ever part of a spec).
func (s *Spec) View() map[string]any {
	out := map[string]any{"kind": s.Kind, "targets": s.Targets(), "default_model": s.DefaultModel()}
	emb, cls := s.Helpers()
	if emb != "" {
		out["embedding_model"] = emb
	}
	if cls != "" {
		out["classifier_model"] = cls
	}
	switch {
	case s.Rules != nil:
		rules := make([]any, len(s.Rules.Rules))
		for i, r := range s.Rules.Rules {
			rules[i] = map[string]any{"name": r.Name, "model": r.Model}
		}
		out["rules"] = rules
		if len(s.Rules.ContextWindowFallbacks) > 0 {
			out["context_window_fallbacks"] = s.Rules.ContextWindowFallbacks
		}
	case s.Semantic != nil:
		routes := make([]any, len(s.Semantic.Routes))
		for i, r := range s.Semantic.Routes {
			routes[i] = map[string]any{"name": r.Name, "utterances": len(r.Utterances), "score_threshold": r.Threshold}
		}
		out["routes"] = routes
	case s.Complexity != nil:
		out["tiers"] = s.Complexity.Tiers
		out["classifier_type"] = s.Complexity.ClassifierType
	}
	return out
}

// ---------------------------------------------------------------- generic decoding helpers

// asObject accepts an object or a JSON string holding one (LiteLLM sends auto_router_config as a string).
func asObject(v any, field string) (map[string]any, error) {
	switch t := v.(type) {
	case nil:
		return nil, fmt.Errorf("缺少 %s", field)
	case map[string]any:
		return t, nil
	case string:
		if strings.TrimSpace(t) == "" {
			return nil, fmt.Errorf("缺少 %s", field)
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(t), &m); err != nil || m == nil {
			return nil, fmt.Errorf("%s 不是合法的 JSON 对象", field)
		}
		return m, nil
	}
	return nil, fmt.Errorf("%s 必须是对象 (或 JSON 字符串)", field)
}

// notEmpty reports whether an optional setting carries anything.
func notEmpty(v any) bool { return !zeroish(v) }

// zeroish reports whether a value is absent or switched off: nil, false, 0, "", an empty list or object.
func zeroish(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case bool:
		return !t
	case string:
		return strings.TrimSpace(t) == ""
	case []any:
		return len(t) == 0
	case map[string]any:
		return len(t) == 0
	}
	if f, ok := number(v); ok {
		return f == 0
	}
	return false
}

func number(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, !math.IsNaN(n) && !math.IsInf(n, 0)
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
	}
	return 0, false
}

// obj is a config object whose keys are consumed one by one, so that leftovers can be reported.
type obj struct {
	m     map[string]any
	field string
	seen  map[string]bool
}

func newObj(m map[string]any, field string) *obj {
	return &obj{m: m, field: field, seen: map[string]bool{}}
}

func (o *obj) get(k string) (any, bool) {
	o.seen[k] = true
	v, ok := o.m[k]
	return v, ok && v != nil
}

func (o *obj) path(k string) string { return o.field + "." + k }

func (o *obj) str(k string, max int) (string, error) {
	v, ok := o.get(k)
	if !ok {
		return "", nil
	}
	s, isStr := v.(string)
	if !isStr {
		return "", fmt.Errorf("%s 必须是字符串", o.path(k))
	}
	s = strings.TrimSpace(s)
	if len(s) > max {
		return "", fmt.Errorf("%s 长度不能超过 %d", o.path(k), max)
	}
	return s, nil
}

func (o *obj) num(k string, min, max float64) (float64, bool, error) {
	v, ok := o.get(k)
	if !ok {
		return 0, false, nil
	}
	f, isNum := number(v)
	if !isNum {
		return 0, false, fmt.Errorf("%s 必须是数字", o.path(k))
	}
	if f < min || f > max {
		return 0, false, fmt.Errorf("%s 必须在 %g 到 %g 之间", o.path(k), min, max)
	}
	return f, true, nil
}

func (o *obj) integer(k string, min, max int64) (int64, bool, error) {
	f, ok, err := o.num(k, float64(min), float64(max))
	if err != nil || !ok {
		return 0, ok, err
	}
	if f != math.Trunc(f) {
		return 0, false, fmt.Errorf("%s 必须是整数", o.path(k))
	}
	return int64(f), true, nil
}

func (o *obj) boolean(k string) (*bool, error) {
	v, ok := o.get(k)
	if !ok {
		return nil, nil
	}
	b, isBool := v.(bool)
	if !isBool {
		return nil, fmt.Errorf("%s 必须是 true 或 false", o.path(k))
	}
	return &b, nil
}

// strList reads a list of non-empty strings (a single string counts as a one-element list).
func (o *obj) strList(k string, maxItems, maxLen int) ([]string, error) {
	v, ok := o.get(k)
	if !ok {
		return nil, nil
	}
	return toStrList(v, o.path(k), maxItems, maxLen)
}

func toStrList(v any, path string, maxItems, maxLen int) ([]string, error) {
	var raw []any
	switch t := v.(type) {
	case string:
		raw = []any{t}
	case []any:
		raw = t
	case []string:
		for _, s := range t {
			raw = append(raw, s)
		}
	default:
		return nil, fmt.Errorf("%s 必须是字符串列表", path)
	}
	if len(raw) > maxItems {
		return nil, fmt.Errorf("%s 最多 %d 项", path, maxItems)
	}
	out := make([]string, 0, len(raw))
	for _, e := range raw {
		s, isStr := e.(string)
		if !isStr {
			return nil, fmt.Errorf("%s 必须是字符串列表", path)
		}
		if s = strings.TrimSpace(s); s == "" {
			continue // a blank entry would match everything (keywords) or name no model
		}
		if len(s) > maxLen {
			return nil, fmt.Errorf("%s 的条目长度不能超过 %d", path, maxLen)
		}
		out = append(out, s)
	}
	return out, nil
}

// rest fails on keys that were not consumed. Keys listed in tolerated are accepted while they are switched
// off (false / null / empty): LiteLLM clients send whole config objects with defaults filled in, and a
// feature that is off needs no support. A tolerated key that is switched on is refused rather than
// silently ignored.
func (o *obj) rest(tolerated map[string]bool) error {
	var unknown, unsupported []string
	for k, v := range o.m {
		if o.seen[k] {
			continue
		}
		switch {
		case !tolerated[k]:
			unknown = append(unknown, k)
		case !zeroish(v):
			unsupported = append(unsupported, k)
		}
	}
	sort.Strings(unknown)
	sort.Strings(unsupported)
	if len(unknown) > 0 {
		return fmt.Errorf("%s 含有未知字段: %s", o.field, strings.Join(unknown, ", "))
	}
	if len(unsupported) > 0 {
		return fmt.Errorf("%s 含有暂不支持的功能: %s", o.field, strings.Join(unsupported, ", "))
	}
	return nil
}

func modelName(s, path string) (string, error) {
	if s == "" {
		return "", fmt.Errorf("%s 不能为空", path)
	}
	if len(s) > maxNameLen {
		return "", fmt.Errorf("%s 长度不能超过 %d", path, maxNameLen)
	}
	if IsMarkerModel(s) {
		return "", fmt.Errorf("%s: 目标必须是模型名 (model_name), 不能是 %s...", path, Prefix)
	}
	return s, nil
}

func modelNames(list []string, path string) ([]string, error) {
	for i, s := range list {
		if _, err := modelName(s, fmt.Sprintf("%s[%d]", path, i)); err != nil {
			return nil, err
		}
	}
	return list, nil
}

func timeoutMs(v any, path string, def time.Duration) (time.Duration, error) {
	if v == nil {
		return def, nil
	}
	f, ok := number(v)
	if !ok {
		return 0, fmt.Errorf("%s 必须是毫秒数", path)
	}
	d := time.Duration(f * float64(time.Millisecond))
	if d < minTimeout || d > maxTimeout {
		return 0, fmt.Errorf("%s 必须在 %d 到 %d 毫秒之间", path, minTimeout.Milliseconds(), maxTimeout.Milliseconds())
	}
	return d, nil
}

// ---------------------------------------------------------------- rules

func buildRules(raw any) (*RulesConfig, error) {
	m, err := asObject(raw, "auto_router_rules")
	if err != nil {
		return nil, err
	}
	o := newObj(m, "auto_router_rules")
	c := &RulesConfig{MaxScanChars: defaultScanChars}
	def, err := o.str("default_model", maxNameLen)
	if err != nil {
		return nil, err
	}
	if c.DefaultModel, err = modelName(def, o.path("default_model")); err != nil {
		return nil, err
	}
	if c.ContextWindowFallbacks, err = o.strList("context_window_fallbacks", maxFallbacks, maxNameLen); err != nil {
		return nil, err
	}
	if _, err = modelNames(c.ContextWindowFallbacks, o.path("context_window_fallbacks")); err != nil {
		return nil, err
	}
	if n, ok, nerr := o.integer("max_scan_chars", 64, maxScanChars); nerr != nil {
		return nil, nerr
	} else if ok {
		c.MaxScanChars = int(n)
	}
	rawRules, _ := o.get("rules")
	list, isList := rawRules.([]any)
	if rawRules != nil && !isList {
		return nil, fmt.Errorf("auto_router_rules.rules 必须是列表")
	}
	if len(list) > maxRules {
		return nil, fmt.Errorf("auto_router_rules.rules 最多 %d 条", maxRules)
	}
	names := map[string]bool{}
	for i, e := range list {
		rm, isObj := e.(map[string]any)
		if !isObj {
			return nil, fmt.Errorf("auto_router_rules.rules[%d] 必须是对象", i)
		}
		r, rerr := buildRule(rm, i)
		if rerr != nil {
			return nil, rerr
		}
		if names[r.Name] {
			return nil, fmt.Errorf("auto_router_rules.rules: 规则名重复: %s", r.Name)
		}
		names[r.Name] = true
		c.Rules = append(c.Rules, *r)
	}
	return c, o.rest(nil)
}

func buildRule(m map[string]any, i int) (*Rule, error) {
	o := newObj(m, fmt.Sprintf("auto_router_rules.rules[%d]", i))
	r := &Rule{}
	var err error
	if r.Name, err = o.str("name", 64); err != nil {
		return nil, err
	}
	if r.Name == "" {
		r.Name = fmt.Sprintf("rule-%d", i+1)
	}
	if !headerSafeName(r.Name) {
		return nil, fmt.Errorf("%s 只能包含字母、数字、下划线、连字符和点", o.path("name"))
	}
	model, err := o.str("model", maxNameLen)
	if err != nil {
		return nil, err
	}
	if r.Model, err = modelName(model, o.path("model")); err != nil {
		return nil, err
	}
	if n, ok, nerr := o.integer("min_prompt_tokens", 1, 1<<40); nerr != nil {
		return nil, nerr
	} else if ok {
		r.MinPromptTokens = n
	}
	if n, ok, nerr := o.integer("max_prompt_tokens", 1, 1<<40); nerr != nil {
		return nil, nerr
	} else if ok {
		r.MaxPromptTokens = n
	}
	if r.MinPromptTokens > 0 && r.MaxPromptTokens > 0 && r.MinPromptTokens > r.MaxPromptTokens {
		return nil, fmt.Errorf("%s: min_prompt_tokens 不能大于 max_prompt_tokens", o.field)
	}
	if r.HasImages, err = o.boolean("has_images"); err != nil {
		return nil, err
	}
	if r.HasTools, err = o.boolean("has_tools"); err != nil {
		return nil, err
	}
	if r.Keywords, err = o.strList("keywords", maxRuleMatchers, maxMatcherLen); err != nil {
		return nil, err
	}
	if r.Regex, err = o.strList("regex", maxRuleMatchers, maxMatcherLen); err != nil {
		return nil, err
	}
	if len(r.Keywords)+len(r.Regex) > maxRuleMatchers {
		return nil, fmt.Errorf("%s: keywords 与 regex 合计最多 %d 项", o.field, maxRuleMatchers)
	}
	if r.ContextWindowFallbacks, err = o.strList("context_window_fallbacks", maxFallbacks, maxNameLen); err != nil {
		return nil, err
	}
	if _, err = modelNames(r.ContextWindowFallbacks, o.path("context_window_fallbacks")); err != nil {
		return nil, err
	}
	if r.MinPromptTokens == 0 && r.MaxPromptTokens == 0 && r.HasImages == nil && r.HasTools == nil && len(r.Keywords) == 0 && len(r.Regex) == 0 {
		return nil, fmt.Errorf("%s 没有任何条件 (无条件的路由请使用 default_model)", o.field)
	}
	r.kw = compileKeywords(r.Keywords)
	for _, src := range r.Regex {
		re, cerr := regexp.Compile(src)
		if cerr != nil {
			return nil, fmt.Errorf("%s: 正则 %q 无效: %v", o.path("regex"), src, cerr)
		}
		r.re = append(r.re, re)
	}
	return r, o.rest(nil)
}

// headerSafeName restricts names that end up in response headers and RouteInfo.
func headerSafeName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------- semantic

func buildSemantic(p Params) (*SemanticConfig, error) {
	m, err := asObject(p.Config, "auto_router_config")
	if err != nil {
		return nil, err
	}
	c := &SemanticConfig{MaxInputChars: defaultInputChars}
	if c.DefaultModel, err = modelName(p.DefaultModel, "auto_router_default_model"); err != nil {
		return nil, err
	}
	if c.EmbeddingModel, err = modelName(p.EmbeddingModel, "auto_router_embedding_model"); err != nil {
		return nil, err
	}
	if p.MaxInputChars != nil {
		f, ok := number(p.MaxInputChars)
		if !ok || f < 16 || f > maxInputChars || f != math.Trunc(f) {
			return nil, fmt.Errorf("auto_router_max_input_chars 必须是 16 到 %d 之间的整数", maxInputChars)
		}
		c.MaxInputChars = int(f)
	}
	if c.Timeout, err = timeoutMs(p.TimeoutMs, "auto_router_timeout_ms", defaultRouteTimeout); err != nil {
		return nil, err
	}
	o := newObj(m, "auto_router_config")
	rawRoutes, _ := o.get("routes")
	list, isList := rawRoutes.([]any)
	if !isList || len(list) == 0 {
		return nil, fmt.Errorf("auto_router_config.routes 必须是非空列表")
	}
	if len(list) > maxRoutes {
		return nil, fmt.Errorf("auto_router_config.routes 最多 %d 条", maxRoutes)
	}
	total := 0
	names := map[string]bool{}
	for i, e := range list {
		rm, isObj := e.(map[string]any)
		if !isObj {
			return nil, fmt.Errorf("auto_router_config.routes[%d] 必须是对象", i)
		}
		ro := newObj(rm, fmt.Sprintf("auto_router_config.routes[%d]", i))
		r := SemanticRoute{Threshold: defaultThreshold}
		name, nerr := ro.str("name", maxNameLen)
		if nerr != nil {
			return nil, nerr
		}
		if r.Name, err = modelName(name, ro.path("name")); err != nil {
			return nil, err
		}
		if names[r.Name] {
			return nil, fmt.Errorf("auto_router_config.routes: 路由目标重复: %s", r.Name)
		}
		names[r.Name] = true
		if r.Description, err = ro.str("description", 1000); err != nil {
			return nil, err
		}
		if r.Utterances, err = ro.strList("utterances", maxUtterances, maxUtteranceLen); err != nil {
			return nil, err
		}
		if len(r.Utterances) == 0 {
			return nil, fmt.Errorf("%s 至少需要一条示例语句", ro.path("utterances"))
		}
		total += len(r.Utterances)
		if f, ok, terr := ro.num("score_threshold", 0, 1); terr != nil {
			return nil, terr
		} else if ok {
			r.Threshold = f
		}
		// Fields of the semantic-router library LiteLLM's JSON may carry; they have no effect here.
		if err = ro.rest(map[string]bool{"function_schemas": true, "llm": true, "metadata": true}); err != nil {
			return nil, err
		}
		c.Routes = append(c.Routes, r)
	}
	if total > maxUtterancesTotal {
		return nil, fmt.Errorf("auto_router_config: 示例语句合计最多 %d 条", maxUtterancesTotal)
	}
	return c, o.rest(map[string]bool{"encoder_type": true, "encoder_name": true})
}

// ---------------------------------------------------------------- complexity

// complexityUnsupported are LiteLLM complexity_router_config keys that stllm does not implement. They are
// accepted while switched off and refused otherwise (see obj.rest).
var complexityUnsupported = map[string]bool{
	"tier_model_configs": true, "enable_non_reasoning_tier": true, "tier_definitions": true, "fallback_tier": true,
	"classification_prompt": true, "classification_examples": true, "custom_dimensions": true,
	"return_raw_model_name": true, "local_heuristic": true, "capability_classifier_config": true,
	"opensource_classifier_config": true, "heuristic_first_max_tier": true, "heuristic_first_max_context_tokens": true,
	"hybrid_boundary_margin": true, "classifier_plugin": true, "adaptive": true, "escalation_keywords": true,
	"stall_escalation_enabled": true, "plan_mode_min_tier": true, "plan_mode_patterns": true,
	"route_housekeeping_to_cheapest_tier": true, "housekeeping_patterns": true, "context_compaction": true,
	"enable_context_window_escalation": true, "modality_routing": true, "modality_pin_override": true,
	"semantic_keyword_matching": true, "embedding_model": true, "cache_aware_routing": true,
	"session_affinity": true, "deployment_affinity": true, "conversation_header": true, "plugins": true,
	"reminder_markers": true, "heuristic_v2_success_threshold": true,
}

// complexityIgnored are keys that only tune features stllm does not have (or are display-only); they
// change nothing on their own, so any value is accepted.
var complexityIgnored = []string{
	"tier_labels", "adaptive_weights", "tier_distance_penalty", "adaptive_eligible", "stall_escalation_window",
	"stall_escalation_repeat_threshold", "classifier_plugin_timeout_ms", "classifier_context_window_size",
	"classifier_context_budget_chars", "classifier_context_per_turn_chars", "classifier_context_include_assistant_turns",
	"context_window_escalation_buffer", "match_threshold", "classification_mode", "cache_aware_routing_output_tokens",
	"cache_aware_routing_timeout_ms", "session_affinity_ttl_seconds", "max_tokens_from_tier_model",
}

var defaultWeights = map[string]float64{
	"tokenCount": 0.10, "codePresence": 0.30, "reasoningMarkers": 0.25, "technicalTerms": 0.25,
	"simpleIndicators": 0.05, "multiStepPatterns": 0.03, "questionComplexity": 0.02,
}

func buildComplexity(raw any, paramDefault string) (*ComplexityConfig, error) {
	m, err := asObject(raw, "complexity_router_config")
	if err != nil {
		return nil, err
	}
	o := newObj(m, "complexity_router_config")
	c := &ComplexityConfig{
		Tiers: map[string][]string{}, Boundaries: [3]float64{0.15, 0.35, 0.60}, TokenSimple: 15, TokenComplex: 400,
		Weights: map[string]float64{}, ClassifierType: "heuristic", ClassifierFallback: "heuristic", MaxScanChars: 32768,
		KeywordLists: map[string][]string{},
	}
	for _, k := range complexityIgnored {
		o.seen[k] = true
	}

	rawTiers, _ := o.get("tiers")
	tiers, isObj := rawTiers.(map[string]any)
	if !isObj || len(tiers) == 0 {
		return nil, fmt.Errorf("complexity_router_config.tiers 必须是非空对象 (SIMPLE / MEDIUM / COMPLEX / REASONING -> 模型名)")
	}
	for name, v := range tiers {
		tier := strings.ToUpper(strings.TrimSpace(name))
		if tierIndex(tier) < 0 {
			return nil, fmt.Errorf("complexity_router_config.tiers: 未知档位 %q (可选: SIMPLE, MEDIUM, COMPLEX, REASONING)", name)
		}
		pool, perr := tierPool(v, "complexity_router_config.tiers."+tier)
		if perr != nil {
			return nil, perr
		}
		if len(pool) == 0 {
			continue
		}
		if _, dup := c.Tiers[tier]; dup {
			return nil, fmt.Errorf("complexity_router_config.tiers: 档位 %s 重复", tier)
		}
		c.Tiers[tier] = pool
	}
	if len(c.Tiers) == 0 {
		return nil, fmt.Errorf("complexity_router_config.tiers 至少需要为一个档位配置模型")
	}

	def, err := o.str("default_model", maxNameLen)
	if err != nil {
		return nil, err
	}
	if def == "" {
		def = paramDefault
	}
	if def != "" {
		if c.DefaultModel, err = modelName(def, "complexity_router_config.default_model"); err != nil {
			return nil, err
		}
	}

	if v, ok := o.get("tier_boundaries"); ok {
		bm, isMap := v.(map[string]any)
		if !isMap {
			return nil, fmt.Errorf("complexity_router_config.tier_boundaries 必须是对象")
		}
		bo := newObj(bm, "complexity_router_config.tier_boundaries")
		for i, k := range []string{"simple_medium", "medium_complex", "complex_reasoning"} {
			if f, has, nerr := bo.num(k, -10, 10); nerr != nil {
				return nil, nerr
			} else if has {
				c.Boundaries[i] = f
			}
		}
		if err = bo.rest(nil); err != nil {
			return nil, err
		}
		if c.Boundaries[0] > c.Boundaries[1] || c.Boundaries[1] > c.Boundaries[2] {
			return nil, fmt.Errorf("complexity_router_config.tier_boundaries 必须递增 (simple_medium <= medium_complex <= complex_reasoning)")
		}
	}
	if v, ok := o.get("token_thresholds"); ok {
		tm, isMap := v.(map[string]any)
		if !isMap {
			return nil, fmt.Errorf("complexity_router_config.token_thresholds 必须是对象")
		}
		to := newObj(tm, "complexity_router_config.token_thresholds")
		if n, has, nerr := to.integer("simple", 0, 1<<30); nerr != nil {
			return nil, nerr
		} else if has {
			c.TokenSimple = int(n)
		}
		if n, has, nerr := to.integer("complex", 0, 1<<30); nerr != nil {
			return nil, nerr
		} else if has {
			c.TokenComplex = int(n)
		}
		if err = to.rest(nil); err != nil {
			return nil, err
		}
	}
	// LiteLLM reads dimension_weights literally: a dimension left out of an explicit map weighs nothing.
	if v, ok := o.get("dimension_weights"); ok {
		wm, isMap := v.(map[string]any)
		if !isMap {
			return nil, fmt.Errorf("complexity_router_config.dimension_weights 必须是对象")
		}
		for k, wv := range wm {
			if _, known := defaultWeights[k]; !known {
				return nil, fmt.Errorf("complexity_router_config.dimension_weights: 未知维度 %q", k)
			}
			f, isNum := number(wv)
			if !isNum || f < -10 || f > 10 {
				return nil, fmt.Errorf("complexity_router_config.dimension_weights.%s 必须是 -10 到 10 之间的数字", k)
			}
			c.Weights[k] = f
		}
	} else {
		for k, w := range defaultWeights {
			c.Weights[k] = w
		}
	}
	if f, ok, nerr := o.num("reasoning_override_min_score", -10, 10); nerr != nil {
		return nil, nerr
	} else if ok {
		c.ReasoningOverrideMin = &f
	}

	lists := []struct {
		key  string
		def  []string
		dest *[]keyword
	}{
		{"code_keywords", defaultCodeKeywords, &c.code},
		{"reasoning_keywords", defaultReasoningKeywords, &c.reasoning},
		{"technical_keywords", defaultTechnicalKeywords, &c.technical},
		{"simple_keywords", defaultSimpleKeywords, &c.simple},
	}
	for _, l := range lists {
		custom, lerr := o.strList(l.key, maxKeywords, maxMatcherLen)
		if lerr != nil {
			return nil, lerr
		}
		words := l.def
		if len(custom) > 0 {
			words = custom
		}
		if l.key == "technical_keywords" {
			extra, eerr := o.strList("custom_technical_keywords", maxKeywords, maxMatcherLen)
			if eerr != nil {
				return nil, eerr
			}
			words = append(append([]string(nil), words...), extra...)
		}
		c.KeywordLists[l.key] = words
		*l.dest = compileKeywords(words)
	}

	if v, ok := o.get("keyword_tier_rules"); ok {
		list, isList := v.([]any)
		if !isList || len(list) > maxKeywordRules {
			return nil, fmt.Errorf("complexity_router_config.keyword_tier_rules 必须是列表 (最多 %d 条)", maxKeywordRules)
		}
		for i, e := range list {
			rm, isMap := e.(map[string]any)
			if !isMap {
				return nil, fmt.Errorf("complexity_router_config.keyword_tier_rules[%d] 必须是对象", i)
			}
			ro := newObj(rm, fmt.Sprintf("complexity_router_config.keyword_tier_rules[%d]", i))
			kws, kerr := ro.strList("keywords", maxRuleMatchers, maxMatcherLen)
			if kerr != nil {
				return nil, kerr
			}
			tier, terr := ro.str("tier", 32)
			if terr != nil {
				return nil, terr
			}
			tier = strings.ToUpper(tier)
			if len(kws) == 0 || tierIndex(tier) < 0 {
				return nil, fmt.Errorf("%s 需要至少一个非空关键词和合法的 tier", ro.field)
			}
			if err = ro.rest(nil); err != nil {
				return nil, err
			}
			c.KeywordTierRules = append(c.KeywordTierRules, KeywordTierRule{Keywords: kws, Tier: tier, kw: compileKeywords(kws)})
		}
	}

	ct, err := o.str("classifier_type", 32)
	if err != nil {
		return nil, err
	}
	switch ct {
	case "", "heuristic", "rule_based", "rules":
	case "llm":
		c.ClassifierType = "llm"
	default:
		return nil, fmt.Errorf("complexity_router_config.classifier_type %q 暂不支持 (可选: heuristic, llm)", ct)
	}
	fb, err := o.str("classifier_fallback", 32)
	if err != nil {
		return nil, err
	}
	switch fb {
	case "", "heuristic":
	case "default_model":
		if c.DefaultModel == "" {
			return nil, fmt.Errorf("complexity_router_config.classifier_fallback=default_model 需要同时配置 default_model")
		}
		c.ClassifierFallback = fb
	default:
		return nil, fmt.Errorf("complexity_router_config.classifier_fallback 仅支持 heuristic 或 default_model")
	}
	rawLLM, hasLLM := o.get("classifier_llm_config")
	if c.ClassifierType == "llm" && !hasLLM {
		return nil, fmt.Errorf("classifier_type=llm 需要 classifier_llm_config.model")
	}
	if hasLLM {
		lm, isMap := rawLLM.(map[string]any)
		if !isMap {
			return nil, fmt.Errorf("complexity_router_config.classifier_llm_config 必须是对象")
		}
		if c.LLM, err = buildClassifierLLM(lm); err != nil {
			return nil, err
		}
	}
	return c, o.rest(complexityUnsupported)
}

func buildClassifierLLM(m map[string]any) (*ClassifierLLM, error) {
	o := newObj(m, "complexity_router_config.classifier_llm_config")
	l := &ClassifierLLM{Timeout: defaultLLMTimeout, Breaker: true, BreakerCooldown: defaultBreakerWindow}
	model, err := o.str("model", maxNameLen)
	if err != nil {
		return nil, err
	}
	if l.Model, err = modelName(model, o.path("model")); err != nil {
		return nil, err
	}
	rawTimeout, _ := o.get("timeout_ms")
	if l.Timeout, err = timeoutMs(rawTimeout, o.path("timeout_ms"), defaultLLMTimeout); err != nil {
		return nil, err
	}
	if n, ok, nerr := o.integer("max_output_tokens", 1, 4096); nerr != nil {
		return nil, nerr
	} else if ok {
		l.MaxOutputTokens = int(n)
	}
	if l.SystemPrompt, err = o.str("system_prompt", maxClassifierPrompt); err != nil {
		return nil, err
	}
	if b, berr := o.boolean("circuit_breaker_enabled"); berr != nil {
		return nil, berr
	} else if b != nil {
		l.Breaker = *b
	}
	if f, ok, nerr := o.num("circuit_breaker_cooldown_seconds", 0.1, 3600); nerr != nil {
		return nil, nerr
	} else if ok {
		l.BreakerCooldown = time.Duration(f * float64(time.Second))
	}
	return l, o.rest(map[string]bool{"vision": true, "reasoning_effort": true, "classification_rubric": true})
}

// tierPool reads a tier value: a model name, an object {"model_name": ...} or a list mixing both.
func tierPool(v any, path string) ([]string, error) {
	var items []any
	switch t := v.(type) {
	case nil:
		return nil, nil
	case []any:
		items = t
	default:
		items = []any{t}
	}
	if len(items) > maxTierPool {
		return nil, fmt.Errorf("%s 最多 %d 个模型", path, maxTierPool)
	}
	var out []string
	for _, it := range items {
		var name string
		switch e := it.(type) {
		case string:
			name = strings.TrimSpace(e)
		case map[string]any:
			eo := newObj(e, path)
			n, err := eo.str("model_name", maxNameLen)
			if err != nil {
				return nil, err
			}
			if n == "" {
				if n, err = eo.str("model", maxNameLen); err != nil {
					return nil, err
				}
			}
			name = n
			// Per-tier request parameter overrides are not implemented.
			if err = eo.rest(map[string]bool{"litellm_params": true}); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("%s 必须是模型名、对象或它们的列表", path)
		}
		if _, err := modelName(name, path); err != nil {
			return nil, err
		}
		dup := false
		for _, have := range out {
			dup = dup || have == name
		}
		if !dup {
			out = append(out, name)
		}
	}
	return out, nil
}
