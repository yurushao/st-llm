package config

import (
	"strings"
	"testing"

	"stllm/internal/autoroute"
)

const autoBase = `
general: { master_key: sk-master-0123456789abcdef }
router:
  model_aliases: { fast: qwen-turbo }
model_list:
  - model_name: qwen-turbo
    params: { model: dashscope/qwen-turbo, api_key: k }
  - model_name: qwen-long
    params: { model: dashscope/qwen-long, api_key: k }
  - model_name: deepseek/*
    params: { model: deepseek/*, api_key: k }
  - model_name: bge
    params: { model: custom/bge-m3, api_base: "http://10.0.0.1:8000/v1" }
    model_info: { mode: embedding }
`

func TestAutoRoutersFromYAML(t *testing.T) {
	cfg, err := Parse([]byte(autoBase + `
  - model_name: smart
    params:
      model: auto_router/rules
      api_key: never-used
      auto_router_rules:
        default_model: fast                 # a gateway-wide alias is a valid target
        context_window_fallbacks: [qwen-long]
        rules:
          - { name: long, min_prompt_tokens: 20000, model: qwen-long }
          - { name: code, keywords: [代码, traceback], regex: ['(?i)\bselect\b.+\bfrom\b'], model: deepseek/deepseek-chat }
    model_info: { tags: [team-a], access_groups: [g1] }
  - model_name: tiered
    litellm_params:
      model: auto_router/complexity_router
      complexity_router_config:
        token_thresholds: { simple: 20, complex: 300 }
        tiers: { SIMPLE: qwen-turbo, MEDIUM: qwen-turbo, COMPLEX: qwen-long, REASONING: [qwen-long, deepseek/deepseek-reasoner] }
        default_model: qwen-turbo
  - model_name: intent
    params:
      model: auto_router/intent
      auto_router_default_model: qwen-turbo
      auto_router_embedding_model: bge
      auto_router_timeout_ms: 800
      auto_router_config:
        routes:
          - { name: qwen-long, utterances: ["总结这份长文档", "summarize this report"], score_threshold: 0.6 }
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Deployments) != 4 || len(cfg.AutoRouters) != 3 {
		t.Fatalf("deployments=%d routers=%d (a router must never become a deployment)", len(cfg.Deployments), len(cfg.AutoRouters))
	}
	smart, tiered, intent := cfg.AutoRouters[0], cfg.AutoRouters[1], cfg.AutoRouters[2]
	if smart.Kind != autoroute.KindRules || smart.Source != "config" || smart.ID == "" || strings.Join(smart.Tags, ",") != "team-a" ||
		strings.Join(smart.AccessGroups, ",") != "g1" || len(smart.Rules.Rules) != 2 {
		t.Fatalf("rules router: %+v", smart)
	}
	if tiered.Kind != autoroute.KindComplexity || tiered.Complexity.TokenSimple != 20 || len(tiered.Complexity.Tiers["REASONING"]) != 2 {
		t.Fatalf("complexity router: %+v", tiered.Complexity)
	}
	if intent.Kind != autoroute.KindSemantic || intent.Semantic.EmbeddingModel != "bge" || intent.Semantic.Routes[0].Threshold != 0.6 ||
		intent.Semantic.Timeout.Milliseconds() != 800 {
		t.Fatalf("semantic router: %+v", intent.Semantic)
	}
}

func TestAutoRouterConfigMistakesAreCaughtAtLoad(t *testing.T) {
	entry := func(name, body string) string {
		return autoBase + "  - model_name: " + name + "\n    params:\n" + body
	}
	rules := func(def, extra string) string {
		return "      model: auto_router/rules\n      auto_router_rules:\n        default_model: " + def + "\n" + extra
	}
	cases := []struct{ name, yaml, want string }{
		{"unknown default model", entry("smart", rules("qwen-turbo-typo", "")), "目标模型 qwen-turbo-typo 不存在"},
		{"unknown rule target", entry("smart", rules("qwen-turbo", "        rules:\n          - { has_images: true, model: nope }\n")), "目标模型 nope 不存在"},
		{"unknown escalation model", entry("smart", rules("qwen-turbo", "        context_window_fallbacks: [nope]\n")), "目标模型 nope 不存在"},
		{"embedding model as target", entry("smart", rules("bge", "")), "不是对话模型"},
		{"unknown key", entry("smart", rules("qwen-turbo", "        defualt: x\n")), "未知字段"},
		{"bad regex", entry("smart", rules("qwen-turbo", "        rules:\n          - { regex: ['[a-'], model: qwen-long }\n")), "正则"},
		{"nested router", entry("a", rules("b", "")) + "  - model_name: b\n    params:\n" + rules("qwen-turbo", ""), "不支持嵌套"},
		{"self target", entry("smart", rules("smart", "")), "自身"},
		{"semantic: embedding model missing", entry("intent", "      model: auto_router/intent\n      auto_router_default_model: qwen-turbo\n"+
			"      auto_router_embedding_model: nope\n      auto_router_config: '{\"routes\":[{\"name\":\"qwen-long\",\"utterances\":[\"x\"]}]}'\n"), "不存在或不是向量模型"},
		{"semantic: chat model as embedding model", entry("intent", "      model: auto_router/intent\n      auto_router_default_model: qwen-turbo\n"+
			"      auto_router_embedding_model: qwen-turbo\n      auto_router_config: '{\"routes\":[{\"name\":\"qwen-long\",\"utterances\":[\"x\"]}]}'\n"), "不是向量模型"},
		{"complexity: classifier model missing", entry("cx", "      model: auto_router/complexity_router\n      complexity_router_config:\n"+
			"        classifier_type: llm\n        classifier_llm_config: { model: nope }\n        tiers: { SIMPLE: qwen-turbo }\n"), "分类模型 nope 不存在"},
		{"complexity: unknown tier model", entry("cx", "      model: auto_router/complexity_router\n      complexity_router_config:\n"+
			"        tiers: { SIMPLE: qwen-turbo, COMPLEX: nope }\n"), "目标模型 nope 不存在"},
		{"router and plain model share a name without tags", entry("qwen-turbo", rules("qwen-long", "")), "同时是自动路由和普通模型"},
		{"duplicate router", entry("smart", rules("qwen-turbo", "")) + "  - model_name: smart\n    params:\n" + rules("qwen-long", ""), "重复定义"},
		{"unsupported variant", entry("q", "      model: auto_router/quality_router\n"), "暂不支持"},
	}
	for _, c := range cases {
		_, err := Parse([]byte(c.yaml))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want it to mention %q", c.name, err, c.want)
		}
	}
	// A tagged router may share its name with a plain model (split by tags), and two routers with
	// different tags may share a name.
	ok := autoBase + "  - model_name: qwen-turbo\n    params:\n" + rules("qwen-long", "") + "    model_info: { tags: [vip] }\n" +
		"  - model_name: qwen-turbo\n    params:\n" + rules("qwen-long", "") + "    model_info: { tags: [batch] }\n"
	cfg, err := Parse([]byte(ok))
	if err != nil || len(cfg.AutoRouters) != 2 || cfg.AutoRouters[0].ID == cfg.AutoRouters[1].ID {
		t.Fatalf("tag-split routers: %v", err)
	}
}

func TestTagFilteringSettings(t *testing.T) {
	cfg, err := Parse([]byte(strings.Replace(autoBase, "model_aliases: { fast: qwen-turbo }",
		"enable_tag_filtering: true\n  tag_filtering_match_any: false", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Router.EnableTagFiltering || cfg.Router.TagFilteringMatchAny == nil || *cfg.Router.TagFilteringMatchAny {
		t.Fatalf("router tag settings: %+v", cfg.Router)
	}
}
