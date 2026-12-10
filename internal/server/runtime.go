package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"stllm/internal/config"
	"stllm/internal/core"
)

// Runtime configuration: settings an administrator changes through the management API while the gateway
// runs — router settings and fallback rules (runtime_settings.go) and the credential store (credentials.go).
// They live in the database (stllm_docs), so every replica sees them: the replica that takes the write applies
// it at once, the others pick it up on their next model sync (every 10 seconds).
//
// Precedence for router settings: a key present under `router:` in the configuration file is owned by the
// file and cannot be changed at runtime (the write is refused, naming the key); a key absent from the file
// takes its runtime value when one is stored, otherwise the built-in default.

const (
	docRouterSetting = "router"     // one document per router setting, id = setting name
	docCredential    = "credential" // one document per credential, id = credential name
)

// runtimeState is what the last successful load of the runtime configuration produced.
type runtimeState struct {
	snap atomic.Pointer[runtimeSnapshot]
}

type runtimeSnapshot struct {
	router map[string]json.RawMessage // runtime router settings by name
	creds  map[string]*credentialDoc
	sig    string // changes whenever any document changes
}

var emptyRuntime = &runtimeSnapshot{router: map[string]json.RawMessage{}, creds: map[string]*credentialDoc{}}

func (a *App) runtimeSnap() *runtimeSnapshot {
	if s := a.runtime.snap.Load(); s != nil {
		return s
	}
	return emptyRuntime
}

type routerSettingDoc struct {
	Name      string          `json:"name"`
	Value     json.RawMessage `json:"value"`
	UpdatedAt time.Time       `json:"updated_at"`
	UpdatedBy string          `json:"updated_by"`
}

// loadRuntime reads the runtime configuration. On a store error the previous snapshot stays in effect.
func (a *App) loadRuntime(ctx context.Context) *runtimeSnapshot {
	bs, err := a.budgets()
	if err != nil {
		return a.runtimeSnap()
	}
	rdocs, err := bs.ListDocs(ctx, docRouterSetting)
	if err != nil {
		a.log.Warn("读取运行时路由设置失败, 沿用上一次的设置", "err", err)
		return a.runtimeSnap()
	}
	cdocs, err := bs.ListDocs(ctx, docCredential)
	if err != nil {
		a.log.Warn("读取凭据库失败, 沿用上一次的凭据", "err", err)
		return a.runtimeSnap()
	}
	snap := &runtimeSnapshot{router: map[string]json.RawMessage{}, creds: map[string]*credentialDoc{}}
	h := sha256.New()
	for _, raw := range rdocs {
		var d routerSettingDoc
		if json.Unmarshal(raw, &d) != nil || d.Name == "" || len(d.Value) == 0 {
			continue
		}
		snap.router[d.Name] = d.Value
		h.Write(raw)
		h.Write([]byte{0})
	}
	for _, raw := range cdocs {
		var d credentialDoc
		if json.Unmarshal(raw, &d) != nil || d.Name == "" {
			continue
		}
		snap.creds[d.Name] = &d
		h.Write(raw)
		h.Write([]byte{0})
	}
	snap.sig = hex.EncodeToString(h.Sum(nil)[:12])
	a.runtime.snap.Store(snap)
	return snap
}

// ---------- router settings ----------

// runtimeRouterSetting describes one router setting that may be changed at runtime.
type runtimeRouterSetting struct {
	name     string // LiteLLM / API name
	yamlKey  string // key under `router:` in the configuration file
	kind     string // "String" | "Integer" | "Float" | "List" | "Dict"
	describe string
	// get reads the value from a router configuration in API form.
	get func(r *config.Router) any
	// set validates an API value and applies it.
	set func(a *App, r *config.Router, raw json.RawMessage) error
}

// fallbackRules renders a fallback map in LiteLLM's list form: [{"model": ["fallback", ...]}, ...], sorted.
func fallbackRules(m map[string][]string) []map[string][]string {
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	out := make([]map[string][]string, 0, len(names))
	for _, k := range names {
		out = append(out, map[string][]string{k: append([]string(nil), m[k]...)})
	}
	return out
}

const (
	maxFallbackRules   = 500
	maxFallbackTargets = 16
)

// parseFallbackRules accepts LiteLLM's list form or a plain {"model": [...]} object and checks that every
// model named resolves to a configured model group.
func (a *App) parseFallbackRules(raw json.RawMessage) (map[string][]string, error) {
	out := map[string][]string{}
	add := func(model string, targets []string) error {
		if model == "" || len(model) > 128 {
			return core.ErrBadRequest("回退规则的模型名无效")
		}
		if len(targets) == 0 || len(targets) > maxFallbackTargets {
			return core.ErrBadRequest(fmt.Sprintf("模型 %s 的回退列表必须包含 1 到 %d 个模型", model, maxFallbackTargets))
		}
		if _, ok := a.router.Resolve(model); !ok {
			return core.ErrBadRequest("模型不存在或未配置: " + model)
		}
		for _, t := range targets {
			if _, ok := a.router.Resolve(t); !ok || t == "" {
				return core.ErrBadRequest("回退模型不存在或未配置: " + truncate(t, 128))
			}
		}
		out[model] = targets
		return nil
	}
	var list []map[string][]string
	if err := json.Unmarshal(raw, &list); err == nil {
		for _, rule := range list {
			for model, targets := range rule {
				if err := add(model, targets); err != nil {
					return nil, err
				}
			}
		}
	} else {
		var obj map[string][]string
		if err := json.Unmarshal(raw, &obj); err != nil {
			return nil, core.ErrBadRequest(`回退规则格式不正确, 应为 [{"模型": ["回退模型", ...]}, ...]`)
		}
		for model, targets := range obj {
			if err := add(model, targets); err != nil {
				return nil, err
			}
		}
	}
	if len(out) > maxFallbackRules {
		return nil, core.ErrBadRequest(fmt.Sprintf("回退规则不能超过 %d 条", maxFallbackRules))
	}
	return out, nil
}

func intSetting(name, yamlKey, describe string, lo, hi int, field func(r *config.Router) *int) runtimeRouterSetting {
	return runtimeRouterSetting{
		name: name, yamlKey: yamlKey, kind: "Integer", describe: describe,
		get: func(r *config.Router) any { return *field(r) },
		set: func(_ *App, r *config.Router, raw json.RawMessage) error {
			var v int
			if err := json.Unmarshal(raw, &v); err != nil || v < lo || v > hi {
				return paramErr(name, fmt.Sprintf("%s 必须是 %d 到 %d 之间的整数", name, lo, hi))
			}
			*field(r) = v
			return nil
		},
	}
}

func fallbackSetting(name, describe string, field func(r *config.Router) *map[string][]string) runtimeRouterSetting {
	return runtimeRouterSetting{
		name: name, yamlKey: name, kind: "List", describe: describe,
		get: func(r *config.Router) any { return fallbackRules(*field(r)) },
		set: func(a *App, r *config.Router, raw json.RawMessage) error {
			rules, err := a.parseFallbackRules(raw)
			if err != nil {
				return err
			}
			*field(r) = rules
			return nil
		},
	}
}

// routingStrategies are the values routing_strategy accepts, with their console descriptions.
var routingStrategies = map[string]string{
	"simple-shuffle":        "按权重随机 (默认)",
	"least-busy":            "选择进行中请求最少的部署",
	"latency-based-routing": "选择近期响应最快的部署",
	"usage-based-routing":   "选择本分钟 token 用量最低的部署",
	"cost-based-routing":    "选择单价最低的部署",
}

// runtimeRouterSettings is the vocabulary of GET /router/settings, POST /config/update and /fallback.
var runtimeRouterSettings = []runtimeRouterSetting{
	{
		name: "routing_strategy", yamlKey: "routing_strategy", kind: "String", describe: "部署挑选策略",
		get: func(r *config.Router) any { return r.Strategy },
		set: func(_ *App, r *config.Router, raw json.RawMessage) error {
			var v string
			if err := json.Unmarshal(raw, &v); err != nil || routingStrategies[v] == "" {
				return paramErr("routing_strategy", "routing_strategy 不支持该取值")
			}
			r.Strategy = v
			return nil
		},
	},
	intSetting("num_retries", "num_retries", "同一模型组内的重试次数", 0, 10, func(r *config.Router) *int { return &r.NumRetries }),
	intSetting("retry_after", "retry_after", "重试已尝试过的部署前的最短等待 (秒)", 0, 300, func(r *config.Router) *int { return &r.RetryAfter }),
	intSetting("allowed_fails", "allowed_fails", "每分钟允许的失败次数, 超过后部署进入冷却", 0, 1000, func(r *config.Router) *int { return &r.AllowedFails }),
	{
		name: "cooldown_time", yamlKey: "cooldown_time", kind: "Float", describe: "部署冷却时长 (秒)",
		get: func(r *config.Router) any { return r.CooldownTime.D().Seconds() },
		set: func(_ *App, r *config.Router, raw json.RawMessage) error {
			var v float64
			if err := json.Unmarshal(raw, &v); err != nil || v < 1 || v > 3600 {
				return paramErr("cooldown_time", "cooldown_time 必须在 1 到 3600 秒之间")
			}
			r.CooldownTime = config.Duration(time.Duration(v * float64(time.Second)))
			return nil
		},
	},
	fallbackSetting("fallbacks", "通用回退: 模型组重试耗尽后改用的模型", func(r *config.Router) *map[string][]string { return &r.Fallbacks }),
	fallbackSetting("context_window_fallbacks", "上下文超长时改用的模型", func(r *config.Router) *map[string][]string { return &r.ContextWindowFallbacks }),
	fallbackSetting("content_policy_fallbacks", "触发上游内容策略时改用的模型", func(r *config.Router) *map[string][]string { return &r.ContentPolicyFallbacks }),
	{
		name: "default_fallbacks", yamlKey: "default_fallbacks", kind: "List", describe: "未单独配置回退的模型使用的默认回退",
		get: func(r *config.Router) any { return append([]string{}, r.DefaultFallbacks...) },
		set: func(a *App, r *config.Router, raw json.RawMessage) error {
			var v []string
			if err := json.Unmarshal(raw, &v); err != nil || len(v) > maxFallbackTargets {
				return paramErr("default_fallbacks", fmt.Sprintf("default_fallbacks 必须是至多 %d 个模型名的列表", maxFallbackTargets))
			}
			for _, t := range v {
				if _, ok := a.router.Resolve(t); !ok {
					return core.ErrBadRequest("回退模型不存在或未配置: " + truncate(t, 128))
				}
			}
			r.DefaultFallbacks = v
			return nil
		},
	},
}

func routerSettingByName(name string) *runtimeRouterSetting {
	for i := range runtimeRouterSettings {
		if runtimeRouterSettings[i].name == name {
			return &runtimeRouterSettings[i]
		}
	}
	return nil
}

// effectiveRouter overlays the runtime router settings on the file configuration. A stored value that no
// longer validates (for example a fallback to a model that was deleted since) is skipped and logged, never
// applied half-way, and never blocks the rest.
func (a *App) effectiveRouter(cfg *config.Config, snap *runtimeSnapshot) config.Router {
	r := cfg.Router
	if snap == nil || len(snap.router) == 0 {
		return r
	}
	// The maps are shared with the immutable file configuration: give the copy its own before writing.
	r.Fallbacks, r.ContextWindowFallbacks, r.ContentPolicyFallbacks = cloneRules(r.Fallbacks), cloneRules(r.ContextWindowFallbacks), cloneRules(r.ContentPolicyFallbacks)
	for i := range runtimeRouterSettings {
		s := &runtimeRouterSettings[i]
		raw, ok := snap.router[s.name]
		if !ok || cfg.Router.Keys[s.yamlKey] {
			continue
		}
		if err := s.setStored(a, &r, raw); err != nil {
			a.log.Warn("忽略无效的运行时路由设置", "setting", s.name, "err", err)
		}
	}
	return r
}

// setStored applies a stored value. Fallback rules and default fallbacks are applied without re-checking that
// their models still exist: deleting a model must not disable every other rule, and the router skips a
// fallback name it cannot resolve.
func (s *runtimeRouterSetting) setStored(a *App, r *config.Router, raw json.RawMessage) error {
	if s.kind == "List" && strings.HasSuffix(s.name, "fallbacks") && s.name != "default_fallbacks" {
		var list []map[string][]string
		if err := json.Unmarshal(raw, &list); err != nil {
			return err
		}
		rules := map[string][]string{}
		for _, rule := range list {
			for model, targets := range rule {
				if len(targets) > 0 {
					rules[model] = targets
				}
			}
		}
		switch s.name {
		case "fallbacks":
			r.Fallbacks = rules
		case "context_window_fallbacks":
			r.ContextWindowFallbacks = rules
		case "content_policy_fallbacks":
			r.ContentPolicyFallbacks = rules
		}
		return nil
	}
	if s.name == "default_fallbacks" {
		var v []string
		if err := json.Unmarshal(raw, &v); err != nil {
			return err
		}
		r.DefaultFallbacks = v
		return nil
	}
	return s.set(a, r, raw)
}

func cloneRules(m map[string][]string) map[string][]string {
	out := make(map[string][]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
