package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"stllm/internal/auth"
	"stllm/internal/config"
	"stllm/internal/core"
)

// Management API for runtime router settings (see runtime.go for storage and precedence):
//
//	GET    /router/settings              current values, where each comes from (config | db | default), field metadata
//	POST   /config/update                {"router_settings": {"<name>": <value> | null}}; null removes the runtime value
//	POST   /fallback                     {"model", "fallback_models": [...], "fallback_type": general | context_window | content_policy}
//	GET    /fallback/{model}?fallback_type=…
//	DELETE /fallback/{model}?fallback_type=…
//
// Paths, bodies and the refusal of writes to file-owned keys follow LiteLLM.

var fallbackKeyByType = map[string]string{
	"general": "fallbacks", "context_window": "context_window_fallbacks", "content_policy": "content_policy_fallbacks",
}

// configOwnedError is the 400 answered when a write targets settings the configuration file owns. The body
// carries LiteLLM's {"detail": {"keys", "section"}} next to the usual error object.
type configOwnedError struct{ keys []string }

func (e *configOwnedError) Error() string {
	return "这些设置由配置文件定义, 不能在运行时修改: " + strings.Join(e.keys, ", ")
}

func writeConfigOwned(w http.ResponseWriter, e *configOwnedError) {
	msg := e.Error() + " (owned by the config file; edit the file and reload)"
	writeJSON(w, http.StatusBadRequest, map[string]any{
		"detail": map[string]any{"error": msg, "keys": e.keys, "section": "router_settings"},
		"error":  map[string]any{"message": msg, "type": "invalid_request_error", "code": "config_owned", "param": nil},
	})
}

// routerDefaults returns the router section of an otherwise empty configuration (nil if that cannot be built).
var routerDefaults = sync.OnceValue(func() *config.Router {
	cfg, err := config.Parse([]byte("general: {master_key: router-defaults-probe-0000}\n"))
	if err != nil || cfg == nil {
		return nil
	}
	return &cfg.Router
})

// routerSettingSource reports where the current value of a setting comes from.
func routerSettingSource(cfg *config.Config, snap *runtimeSnapshot, s *runtimeRouterSetting) string {
	if cfg.Router.Keys[s.yamlKey] {
		return "config"
	}
	if _, ok := snap.router[s.name]; ok {
		return "db"
	}
	return "default"
}

func (a *App) routerSettingsGet(w http.ResponseWriter, _ *http.Request, _ *auth.Identity) error {
	cfg, snap := a.cfg.Load(), a.runtimeSnap()
	eff := a.effectiveRouter(cfg, snap)
	defaults := routerDefaults()
	values, source := map[string]any{}, map[string]string{}
	fields := make([]any, 0, len(runtimeRouterSettings))
	for i := range runtimeRouterSettings {
		s := &runtimeRouterSettings[i]
		values[s.name] = s.get(&eff)
		source[s.name] = routerSettingSource(cfg, snap, s)
		f := map[string]any{
			"field_name": s.name, "field_type": s.kind, "field_description": s.describe, "field_value": values[s.name],
			"field_default": nil, "source": source[s.name], "runtime_updatable": source[s.name] != "config",
		}
		if defaults != nil {
			f["field_default"] = s.get(defaults)
		}
		if s.name == "routing_strategy" {
			opts := make([]string, 0, len(routingStrategies))
			for k := range routingStrategies {
				opts = append(opts, k)
			}
			sort.Strings(opts)
			f["options"] = opts
		}
		fields = append(fields, f)
	}
	writeJSON(w, 200, map[string]any{
		"fields": fields, "current_values": values, "source": source,
		"routing_strategy_descriptions": routingStrategies,
	})
	return nil
}

// writeRouterSettings validates and stores a set of runtime router settings (a nil value removes one), then
// applies them on this replica. Nothing is stored unless every value validates.
func (a *App) writeRouterSettings(r *http.Request, id *auth.Identity, changes map[string]json.RawMessage) error {
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	cfg := a.cfg.Load()
	var owned, unknown []string
	for name := range changes {
		s := routerSettingByName(name)
		switch {
		case s == nil:
			unknown = append(unknown, name)
		case cfg.Router.Keys[s.yamlKey]:
			owned = append(owned, name)
		}
	}
	sort.Strings(owned)
	sort.Strings(unknown)
	if len(unknown) > 0 {
		names := make([]string, 0, len(runtimeRouterSettings))
		for i := range runtimeRouterSettings {
			names = append(names, runtimeRouterSettings[i].name)
		}
		return core.ErrBadRequest("不支持在运行时修改的 router_settings: " + truncate(strings.Join(unknown, ", "), 200) +
			" (可修改: " + strings.Join(names, ", ") + ")")
	}
	if len(owned) > 0 {
		return &configOwnedError{keys: owned}
	}
	probe := a.effectiveRouter(cfg, a.runtimeSnap())
	type write struct {
		name string
		body []byte // nil = delete
	}
	var writes []write
	names := make([]string, 0, len(changes))
	for name := range changes {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		raw := changes[name]
		s := routerSettingByName(name)
		if len(raw) == 0 || string(raw) == "null" {
			writes = append(writes, write{name: name})
			continue
		}
		if err := s.set(a, &probe, raw); err != nil {
			return err
		}
		stored, err := json.Marshal(s.get(&probe))
		if err != nil {
			return err
		}
		if s.kind == "List" && string(stored) == "[]" { // an empty rule list is "no runtime value"
			writes = append(writes, write{name: name})
			continue
		}
		body, err := json.Marshal(routerSettingDoc{Name: name, Value: stored, UpdatedAt: time.Now().UTC(), UpdatedBy: actor(id)})
		if err != nil {
			return err
		}
		writes = append(writes, write{name: name, body: body})
	}
	for _, wr := range writes {
		if wr.body == nil {
			if err := bs.DeleteDoc(r.Context(), docRouterSetting, wr.name); err != nil && !errors.Is(err, core.ErrStoreNotFound) {
				return err
			}
			continue
		}
		if err := bs.PutDoc(r.Context(), docRouterSetting, wr.name, wr.body, false); err != nil {
			return err
		}
	}
	a.audit(r, id, "router_settings.update", "router_settings", strings.Join(names, ","), map[string]any{"settings": changes})
	return a.resyncNow(r)
}

// resyncNow applies the stored runtime configuration and models on this replica immediately.
func (a *App) resyncNow(r *http.Request) error {
	a.dbModelsMu.Lock()
	a.dbModelSig = ""
	a.dbModelsMu.Unlock()
	return a.syncDBModels(r.Context())
}

// runtimeHandler lets handlers return a configOwnedError through the usual adminHandler error path.
func (a *App) runtimeHandler(h adminHandler) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
		err := h(w, r, id)
		var owned *configOwnedError
		if errors.As(err, &owned) {
			writeConfigOwned(w, owned)
			return nil
		}
		return err
	}
}

// configUpdate serves POST /config/update. Only the router_settings section can be changed at runtime; every
// other part of the configuration is file-based (edit the file, then SIGHUP or POST /config/reload).
func (a *App) configUpdate(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	var other []string
	for k := range p {
		if k != "router_settings" {
			other = append(other, k)
		}
	}
	sort.Strings(other)
	if len(other) > 0 {
		return core.ErrBadRequest("运行时只支持修改 router_settings; 其余配置请修改配置文件后重载 (unsupported sections: " +
			truncate(strings.Join(other, ", "), 200) + ")")
	}
	var changes map[string]json.RawMessage
	if raw, ok := p["router_settings"]; !ok || json.Unmarshal(raw, &changes) != nil || len(changes) == 0 {
		return paramErr("router_settings", "缺少参数 router_settings (对象)")
	}
	if err := a.writeRouterSettings(r, id, changes); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"message": "Config updated successfully"})
	return nil
}

// fallbackTarget reads the model (path or body) and the fallback type (default general) of a /fallback call.
func fallbackTarget(model, typ string) (string, *runtimeRouterSetting, error) {
	if typ == "" {
		typ = "general"
	}
	key, ok := fallbackKeyByType[typ]
	if !ok {
		return "", nil, paramErr("fallback_type", "fallback_type 仅支持 general / context_window / content_policy")
	}
	if model == "" || len(model) > 128 {
		return "", nil, paramErr("model", "缺少参数 model")
	}
	return typ, routerSettingByName(key), nil
}

// storedFallbackRules reads the runtime rules of one fallback setting straight from the database (not from
// the cached snapshot), so an edit builds on what another replica wrote a moment ago.
func (a *App) storedFallbackRules(r *http.Request, s *runtimeRouterSetting) (map[string][]string, error) {
	bs, err := a.budgets()
	if err != nil {
		return nil, err
	}
	rules := map[string][]string{}
	raw, err := bs.GetDoc(r.Context(), docRouterSetting, s.name)
	if errors.Is(err, core.ErrStoreNotFound) {
		return rules, nil
	}
	if err != nil {
		return nil, err
	}
	var d routerSettingDoc
	var list []map[string][]string
	if json.Unmarshal(raw, &d) == nil && json.Unmarshal(d.Value, &list) == nil {
		for _, rule := range list {
			for m, t := range rule {
				rules[m] = t
			}
		}
	}
	return rules, nil
}

// storeFallbackRules stores the runtime rules of one fallback setting as they are (existing rules are not
// re-validated: a rule for a model deleted since must not block an edit of another rule) and applies them.
func (a *App) storeFallbackRules(r *http.Request, id *auth.Identity, s *runtimeRouterSetting, rules map[string][]string, detail map[string]any) error {
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	if len(rules) == 0 {
		if err := bs.DeleteDoc(r.Context(), docRouterSetting, s.name); err != nil && !errors.Is(err, core.ErrStoreNotFound) {
			return err
		}
	} else {
		stored, _ := json.Marshal(fallbackRules(rules))
		body, _ := json.Marshal(routerSettingDoc{Name: s.name, Value: stored, UpdatedAt: time.Now().UTC(), UpdatedBy: actor(id)})
		if err := bs.PutDoc(r.Context(), docRouterSetting, s.name, body, false); err != nil {
			return err
		}
	}
	a.audit(r, id, "router_settings.update", "router_settings", s.name, detail)
	return a.resyncNow(r)
}

func (a *App) fallbackCreate(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	var req struct {
		Model          string   `json:"model"`
		FallbackModels []string `json:"fallback_models"`
		FallbackType   string   `json:"fallback_type"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		return core.ErrBadRequest("请求体不是合法的 JSON 对象")
	}
	typ, s, err := fallbackTarget(req.Model, req.FallbackType)
	if err != nil {
		return err
	}
	if a.cfg.Load().Router.Keys[s.yamlKey] {
		return &configOwnedError{keys: []string{s.name}}
	}
	if len(req.FallbackModels) == 0 {
		return paramErr("fallback_models", "fallback_models 不能为空")
	}
	for _, t := range req.FallbackModels {
		if t == req.Model {
			return paramErr("fallback_models", "模型不能回退到自身")
		}
	}
	if len(req.FallbackModels) > maxFallbackTargets {
		return paramErr("fallback_models", "fallback_models 过多")
	}
	for _, name := range append([]string{req.Model}, req.FallbackModels...) {
		if _, ok := a.router.Resolve(name); !ok || name == "" {
			return core.ErrBadRequest("模型不存在或未配置: " + truncate(name, 128))
		}
	}
	rules, err := a.storedFallbackRules(r, s)
	if err != nil {
		return err
	}
	if _, replacing := rules[req.Model]; !replacing && len(rules) >= maxFallbackRules {
		return core.ErrBadRequest("回退规则数量已达上限")
	}
	rules[req.Model] = req.FallbackModels
	if err := a.storeFallbackRules(r, id, s, rules, map[string]any{"model": req.Model, "fallback_models": req.FallbackModels, "fallback_type": typ}); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{
		"model": req.Model, "fallback_models": req.FallbackModels, "fallback_type": typ,
		"message": "Fallback configuration created successfully",
	})
	return nil
}

func (a *App) fallbackGet(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	model := r.PathValue("model")
	typ, s, err := fallbackTarget(model, r.URL.Query().Get("fallback_type"))
	if err != nil {
		return err
	}
	eff := a.effectiveRouter(a.cfg.Load(), a.runtimeSnap())
	for _, rule := range s.get(&eff).([]map[string][]string) {
		if targets, ok := rule[model]; ok {
			writeJSON(w, 200, map[string]any{"model": model, "fallback_models": targets, "fallback_type": typ})
			return nil
		}
	}
	return core.ErrNotFound("模型 " + truncate(model, 128) + " 没有配置 " + typ + " 回退 (No " + typ + " fallbacks configured for model)")
}

func (a *App) fallbackDelete(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	model := r.PathValue("model")
	typ, s, err := fallbackTarget(model, r.URL.Query().Get("fallback_type"))
	if err != nil {
		return err
	}
	if a.cfg.Load().Router.Keys[s.yamlKey] {
		return &configOwnedError{keys: []string{s.name}}
	}
	rules, err := a.storedFallbackRules(r, s)
	if err != nil {
		return err
	}
	if _, ok := rules[model]; !ok {
		return core.ErrNotFound("模型 " + truncate(model, 128) + " 没有配置 " + typ + " 回退 (No " + typ + " fallbacks configured for model)")
	}
	delete(rules, model)
	if err := a.storeFallbackRules(r, id, s, rules, map[string]any{"deleted_fallback": model, "fallback_type": typ}); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"model": model, "fallback_type": typ, "message": "Fallback configuration deleted successfully"})
	return nil
}
