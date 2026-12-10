package config

import (
	"fmt"
	"sort"
	"strings"

	"stllm/internal/autoroute"
	"stllm/internal/core"
)

// AutoRouterParams are the settings of an auto-router model entry: a model_list entry whose `model` is
// "auto_router/..." is a virtual model that picks the real model per request (internal/autoroute). The
// names are LiteLLM's where LiteLLM has the feature; the values are validated by autoroute.Build.
//
//   - model_name: smart
//     params:
//     model: auto_router/rules
//     auto_router_rules:
//     default_model: qwen-turbo
//     context_window_fallbacks: [qwen-long]
//     rules:
//   - { name: long, min_prompt_tokens: 20000, model: qwen-long }
//   - { name: vision, has_images: true, model: qwen-vl }
//   - { name: code, keywords: [代码, 报错], regex: ['(?i)\btraceback\b'], model: deepseek-chat }
type AutoRouterParams struct {
	// Rule router (model: auto_router/rules).
	AutoRouterRules any `yaml:"auto_router_rules" json:"auto_router_rules"`
	// Semantic router (model: auto_router/<name>): {"routes": [{"name", "utterances", "score_threshold"}]}
	// as an object or a JSON string, the model used when no route matches, and the embedding model group.
	AutoRouterConfig         any    `yaml:"auto_router_config" json:"auto_router_config"`
	AutoRouterDefaultModel   string `yaml:"auto_router_default_model" json:"auto_router_default_model"`
	AutoRouterEmbeddingModel string `yaml:"auto_router_embedding_model" json:"auto_router_embedding_model"`
	AutoRouterMaxInputChars  any    `yaml:"auto_router_max_input_chars" json:"auto_router_max_input_chars"`
	AutoRouterTimeoutMs      any    `yaml:"auto_router_timeout_ms" json:"auto_router_timeout_ms"`
	// Complexity router (model: auto_router/complexity_router).
	ComplexityRouterConfig       any    `yaml:"complexity_router_config" json:"complexity_router_config"`
	ComplexityRouterDefaultModel string `yaml:"complexity_router_default_model" json:"complexity_router_default_model"`
}

func buildAutoRouter(e *ModelEntry) (*autoroute.Spec, error) {
	p := e.Params
	spec, err := autoroute.Build(e.ModelName, autoroute.Params{
		Model: p.Model, Config: p.AutoRouterConfig, DefaultModel: strings.TrimSpace(p.AutoRouterDefaultModel),
		EmbeddingModel: strings.TrimSpace(p.AutoRouterEmbeddingModel), MaxInputChars: p.AutoRouterMaxInputChars,
		TimeoutMs: p.AutoRouterTimeoutMs, ComplexityConfig: p.ComplexityRouterConfig,
		ComplexityDefaultModel: strings.TrimSpace(p.ComplexityRouterDefaultModel), Rules: p.AutoRouterRules,
	})
	if err != nil {
		return nil, err
	}
	return spec.WithMeta("", "config", e.ModelInfo.Tags, e.ModelInfo.AccessGroups), nil
}

// groupDeployments resolves a model name against the config file's own deployments the way the router
// does: exact group, then router.model_aliases (one hop), then wildcard groups.
func (c *Config) groupDeployments(name string) []*core.Deployment {
	exact := func(n string) []*core.Deployment {
		var out []*core.Deployment
		for _, d := range c.Deployments {
			if d.ModelName == n && !strings.Contains(n, "*") {
				out = append(out, d)
			}
		}
		return out
	}
	wild := func(n string) []*core.Deployment {
		best, bestLen := "", -1
		for _, d := range c.Deployments {
			i := strings.IndexByte(d.ModelName, '*')
			if i < 0 {
				continue
			}
			prefix, suffix := d.ModelName[:i], d.ModelName[i+1:]
			if len(n) <= len(prefix)+len(suffix) || !strings.HasPrefix(n, prefix) || !strings.HasSuffix(n, suffix) ||
				strings.Contains(n[len(prefix):len(n)-len(suffix)], "*") {
				continue
			}
			if l := len(prefix) + len(suffix); l > bestLen || (l == bestLen && d.ModelName < best) {
				best, bestLen = d.ModelName, l
			}
		}
		if bestLen < 0 {
			return nil
		}
		var out []*core.Deployment
		for _, d := range c.Deployments {
			if d.ModelName == best {
				out = append(out, d)
			}
		}
		return out
	}
	if name == "" {
		return nil
	}
	if out := exact(name); len(out) > 0 {
		return out
	}
	if target := c.Router.ModelAliases[name]; target != "" {
		if out := exact(target); len(out) > 0 {
			return out
		}
		if out := wild(target); len(out) > 0 {
			return out
		}
	}
	return wild(name)
}

func hasMode(deps []*core.Deployment, mode string) bool {
	for _, d := range deps {
		if d.Mode == mode {
			return true
		}
	}
	return false
}

// validateAutoRouters checks what only the whole configuration can tell: every model an auto-router may
// route to (or calls while routing) is a model of this file, routers do not chain, and routers sharing a
// name are told apart by tags. `stllm --check` reports these.
func (c *Config) validateAutoRouters() error {
	if len(c.AutoRouters) == 0 {
		return nil
	}
	byName := map[string][]*autoroute.Spec{}
	for _, s := range c.AutoRouters {
		byName[s.Name] = append(byName[s.Name], s)
	}
	for name, specs := range byName {
		plain := len(c.groupDeployments(name)) > 0
		seenTags := map[string]bool{}
		for _, s := range specs {
			tags := append([]string(nil), s.Tags...)
			sort.Strings(tags)
			key := strings.Join(tags, "\x00")
			if seenTags[key] {
				return fmt.Errorf("自动路由 %s 重复定义: 同名的自动路由必须用不同的 model_info.tags 区分", name)
			}
			seenTags[key] = true
			if plain && len(s.Tags) == 0 {
				return fmt.Errorf("model_name %s 同时是自动路由和普通模型: 只有给自动路由设置 model_info.tags 并启用标签路由 (enable_tag_filtering) 时两者才能共用名称", name)
			}
		}
	}
	for _, s := range c.AutoRouters {
		for _, target := range s.Targets() {
			deps := c.groupDeployments(target)
			if len(deps) == 0 {
				if _, isRouter := byName[target]; isRouter {
					return fmt.Errorf("自动路由 %s 的目标模型 %s 也是自动路由: 不支持嵌套", s.Name, target)
				}
				return fmt.Errorf("自动路由 %s 的目标模型 %s 不存在 (model_list 中没有该 model_name)", s.Name, target)
			}
			if !hasMode(deps, core.ModeChat) {
				return fmt.Errorf("自动路由 %s 的目标模型 %s 不是对话模型 (mode: chat)", s.Name, target)
			}
		}
		embedding, classifier := s.Helpers()
		if embedding != "" && !hasMode(c.groupDeployments(embedding), core.ModeEmbedding) {
			return fmt.Errorf("自动路由 %s 的 auto_router_embedding_model %s 不存在或不是向量模型 (model_info.mode: embedding)", s.Name, embedding)
		}
		if classifier != "" && !hasMode(c.groupDeployments(classifier), core.ModeChat) {
			return fmt.Errorf("自动路由 %s 的分类模型 %s 不存在或不是对话模型", s.Name, classifier)
		}
	}
	return nil
}
