package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"stllm/internal/auth"
	"stllm/internal/core"
	"stllm/internal/prompt"
)

// Prompt management (LiteLLM: the prompt registry behind /prompts and prompt_id on a request).
//
//	GET    /prompts/list[?environment=]            prompts the caller may use (administrators: every prompt, with its template)
//	POST   /prompts                                create a prompt, or add a version to an existing one
//	GET    /prompts/{id}[/info][?environment=]     one version with its template (id or id.vN)
//	GET    /prompts/{id}/versions[?environment=]   every version, newest first
//	PUT    /prompts/{id}                           add a version (the id must exist)
//	PATCH  /prompts/{id}[?environment=]            change prompt_info of a version (annotations, restricted)
//	DELETE /prompts/{id}[?environment=]            delete every version (of one environment)
//	POST   /prompts/render                         render a stored or an inline prompt without calling a model
//	POST   /prompts/test                           render an inline .prompt document and run it as a streamed chat completion
//	POST   /utils/dotprompt_json_converter         a .prompt file -> {"prompt_id", "json_data": {"content", "metadata"}}
//
// A prompt is identified by its id and exists in one or more environments (prompt_info.environment,
// default "development"); every environment has its own version numbers 1, 2, 3, … A version's definition
// (litellm_params) is immutable: POST / PUT always write the next version, and PATCH — which rewrites a
// version in place in LiteLLM — only accepts prompt_info here.
//
// Three kinds of definition (litellm_params.prompt_integration):
//
//	dotprompt                  dotprompt_content (a .prompt document: YAML frontmatter + template with
//	                           "System:" / "User:" / "Assistant:" markers) or prompt_data {"content", "metadata"}
//	messages                   prompt_template: [{"role", "content"}] (or one string = a user message),
//	                           prompt_template_model, prompt_template_optional_params, input
//	generic_prompt_management  api_base (+ api_key, provider_specific_query_params, timeout, cache_ttl): the
//	                           prompt is fetched from a service implementing LiteLLM's generic contract
//
// Storage and replicas: one document per version in stllm_docs (kind "promptver", id "<id>|<environment>|<n>",
// written with an atomic create, so two replicas can never both write version n), one small document per
// prompt for its access flag (kind "prompt") and one generation marker (kind "promptgen") that every write
// replaces. The replica that takes a write applies it at once; the others compare the marker on their sync
// tick (10 seconds) and reload when it changed; every replica also reloads in full every five minutes. The
// compiled registry is swapped atomically; a version whose document no longer compiles is kept as broken
// (requests naming it fail) and never affects the others.
//
// Access: only global administrators create, change, delete or read prompts with their templates. Which
// prompts a key may use on the data plane: see promptGrant in prompt_request.go.
//
// Secrets: api_key of an external source is encrypted at rest and never returned; reads list it under
// secret_fields. A new version that leaves it out keeps the previous version's key as long as it talks to
// the same address with the same parameters; otherwise it must be supplied again.

const (
	docPromptVer  = "promptver"
	docPromptHead = "prompt"
	docPromptGen  = "promptgen"

	maxPrompts          = 500       // prompt ids
	maxPromptVersions   = 100       // versions of one prompt, all environments together
	maxPromptBody       = 256 << 10 // litellm_params of one version, as JSON
	maxPromptHTTPBody   = 512 << 10
	maxPromptTotalBytes = 32 << 20 // every stored version together
	maxPromptInfoBytes  = 16 << 10
	maxPromptID         = 128
	maxPromptEnv        = 64
	promptFullReload    = 5 * time.Minute

	defaultPromptEnv = "development"
	promptMetaList   = "prompts" // key / team metadata: the prompts the key (team) may use
)

// promptServeOrder is the environment a request without prompt_environment is served from: the first of
// these the prompt exists in, else the alphabetically first one (LiteLLM: PROMPT_ENVIRONMENT_SERVE_PRECEDENCE).
var promptServeOrder = [...]string{"production", "staging", "development"}

var reservedPromptIDs = map[string]bool{"list": true, "test": true, "render": true}

// refusedPromptIntegrations are LiteLLM's vendor integrations this gateway does not implement.
var refusedPromptIntegrations = map[string]bool{
	"langfuse": true, "humanloop": true, "arize_phoenix": true, "bitbucket": true, "gitlab": true, "custom": true,
	"langsmith": true, "braintrust": true, "opik": true,
}

type promptVerDoc struct {
	PromptID  string         `json:"prompt_id"`
	Env       string         `json:"environment"`
	Version   int            `json:"version"`
	Params    map[string]any `json:"litellm_params"`        // normalized; api_key as {"$enc": ciphertext}
	Info      map[string]any `json:"prompt_info,omitempty"` // annotations (label, …); never prompt_type / environment / restricted
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	CreatedBy string         `json:"created_by,omitempty"`
}

type promptHeadDoc struct {
	PromptID   string    `json:"prompt_id"`
	Restricted bool      `json:"restricted"`
	UpdatedAt  time.Time `json:"updated_at"`
	UpdatedBy  string    `json:"updated_by,omitempty"`
}

func promptVerID(id, env string, version int) string {
	return id + "|" + env + "|" + strconv.Itoa(version)
}

// promptVer is one compiled version.
type promptVer struct {
	doc  *promptVerDoc
	hash string
	size int
	// src serves the prompt: the compiled template, or the external source. nil when the document does
	// not compile (err says why).
	src          prompt.Source
	spec         *prompt.Spec // the compiled template; nil for an external source
	integration  string
	ignoreModel  bool
	ignoreParams bool
	err          error
}

type promptEntry struct {
	id         string
	restricted bool
	envs       map[string][]*promptVer // ascending by version
	count      int
}

func (e *promptEntry) envNames() []string {
	out := make([]string, 0, len(e.envs))
	for env := range e.envs {
		out = append(out, env)
	}
	sort.Strings(out)
	return out
}

// serveEnv is the environment used when a request names none.
func (e *promptEntry) serveEnv() string {
	for _, env := range promptServeOrder {
		if len(e.envs[env]) > 0 {
			return env
		}
	}
	if names := e.envNames(); len(names) > 0 {
		return names[0]
	}
	return defaultPromptEnv
}

// resolve finds a version: env "" = the serving environment, version 0 = the latest.
func (e *promptEntry) resolve(env string, version int) *promptVer {
	if env == "" {
		env = e.serveEnv()
	}
	vers := e.envs[env]
	if len(vers) == 0 {
		return nil
	}
	if version == 0 {
		return vers[len(vers)-1]
	}
	for _, v := range vers {
		if v.doc.Version == version {
			return v
		}
	}
	return nil
}

// promptRegistry is the compiled state of the stored prompts. Immutable once published.
type promptRegistry struct {
	byID  map[string]*promptEntry
	bytes int
	sig   string
}

var emptyPromptRegistry = &promptRegistry{byID: map[string]*promptEntry{}}

// promptState is the App state of prompt management.
type promptState struct {
	reg atomic.Pointer[promptRegistry]

	mu       sync.Mutex // serializes loads
	gen      string     // generation marker the registry was loaded at
	loadedAt time.Time
	loaded   bool

	wmu  sync.Mutex       // serializes writes on this replica (replicas are serialized by the atomic create)
	chat http.HandlerFunc // the chat completions handler, for /prompts/test
}

func (a *App) promptReg() *promptRegistry {
	if r := a.prompts.reg.Load(); r != nil {
		return r
	}
	return emptyPromptRegistry
}

// syncPrompts is the periodic sync: it reloads the registry when another replica wrote (the generation
// marker changed) and, as a backstop, every promptFullReload. On a store error the registry in force stays.
func (a *App) syncPrompts(ctx context.Context) error {
	bs, ok := a.store.(core.BudgetStore)
	if !ok {
		return nil
	}
	gen, err := promptGen(ctx, bs)
	if err != nil {
		return err
	}
	p := &a.prompts
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.loaded && gen == p.gen && time.Since(p.loadedAt) < promptFullReload {
		return nil
	}
	return a.loadPromptsLocked(ctx, bs, gen)
}

// reloadPrompts loads the registry now (after a write on this replica, and before one).
func (a *App) reloadPrompts(ctx context.Context) error {
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	gen, err := promptGen(ctx, bs)
	if err != nil {
		return err
	}
	p := &a.prompts
	p.mu.Lock()
	defer p.mu.Unlock()
	return a.loadPromptsLocked(ctx, bs, gen)
}

func promptGen(ctx context.Context, bs core.BudgetStore) (string, error) {
	raw, err := bs.GetDoc(ctx, docPromptGen, "gen")
	if errors.Is(err, core.ErrStoreNotFound) {
		return "", nil
	}
	return string(raw), err
}

// bumpPromptGen tells the other replicas that the stored prompts changed.
func (a *App) bumpPromptGen(ctx context.Context) error {
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]any{"gen": newID("pg-"), "at": time.Now().UTC()})
	return bs.PutDoc(ctx, docPromptGen, "gen", body, false)
}

func (a *App) loadPromptsLocked(ctx context.Context, bs core.BudgetStore, gen string) error {
	p := &a.prompts
	vers, err := bs.ListDocs(ctx, docPromptVer)
	if err != nil {
		return err
	}
	heads, err := bs.ListDocs(ctx, docPromptHead)
	if err != nil {
		return err
	}
	h := sha256.New()
	for _, raw := range vers {
		h.Write(raw)
		h.Write([]byte{0})
	}
	h.Write([]byte{1})
	for _, raw := range heads {
		h.Write(raw)
		h.Write([]byte{0})
	}
	sig := hex.EncodeToString(h.Sum(nil)[:16])
	prev := a.promptReg()
	p.gen, p.loadedAt = gen, time.Now()
	if p.loaded && prev.sig == sig {
		return nil
	}
	old := map[string]*promptVer{}
	for _, e := range prev.byID {
		for _, vs := range e.envs {
			for _, v := range vs {
				old[promptVerID(v.doc.PromptID, v.doc.Env, v.doc.Version)] = v
			}
		}
	}
	reg := &promptRegistry{byID: map[string]*promptEntry{}, sig: sig}
	for _, raw := range vers {
		var d promptVerDoc
		if prompt.DecodeJSON(bytes.NewReader(raw), &d) != nil || !validPromptID(d.PromptID) || !validPromptEnv(d.Env) || d.Version < 1 {
			a.log.Warn("忽略无法读取的提示词版本文档", "bytes", len(raw))
			continue
		}
		sum := sha256.Sum256(raw)
		hash := hex.EncodeToString(sum[:12])
		v := old[promptVerID(d.PromptID, d.Env, d.Version)]
		if v == nil || v.hash != hash {
			v = a.buildPromptVer(&d)
			v.hash, v.size = hash, len(raw)
			if v.err != nil {
				a.log.Warn("数据库中的提示词版本无法加载", "prompt", d.PromptID, "environment", d.Env, "version", d.Version, "err", v.err.Error())
			}
		}
		e := reg.byID[d.PromptID]
		if e == nil {
			e = &promptEntry{id: d.PromptID, envs: map[string][]*promptVer{}}
			reg.byID[d.PromptID] = e
		}
		e.envs[d.Env] = append(e.envs[d.Env], v)
		e.count++
		reg.bytes += len(raw)
	}
	for _, e := range reg.byID {
		for _, vs := range e.envs {
			sort.Slice(vs, func(i, j int) bool { return vs[i].doc.Version < vs[j].doc.Version })
		}
	}
	flagged, unreadable := map[string]bool{}, 0
	for _, raw := range heads {
		var hd promptHeadDoc
		if err := json.Unmarshal(raw, &hd); err != nil || hd.PromptID == "" {
			unreadable++
			continue
		}
		flagged[hd.PromptID] = true
		if e := reg.byID[hd.PromptID]; e != nil {
			e.restricted = hd.Restricted
		}
	}
	if unreadable > 0 {
		// Which prompts the unreadable flags belong to is unknown. Fail closed: every prompt without a
		// readable flag of its own is treated as restricted until the documents are repaired.
		a.log.Error("存在无法读取的提示词访问标记文档 (stllm_docs kind=prompt); 没有可读标记的提示词均按受限处理", "unreadable", unreadable)
		for id, e := range reg.byID {
			if !flagged[id] {
				e.restricted = true
			}
		}
	}
	p.reg.Store(reg)
	p.loaded = true
	return nil
}

// ---------- definitions ----------

func validPromptID(id string) bool {
	if id == "" || len(id) > maxPromptID || reservedPromptIDs[id] {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || (i > 0 && (c == '.' || c == '_' || c == '-'))
		if !ok {
			return false
		}
	}
	if base, v := splitPromptRef(id); v != 0 || base != id {
		return false // "name.v2" addresses version 2 of "name"
	}
	return true
}

func validPromptEnv(env string) bool {
	if env == "" || len(env) > maxPromptEnv {
		return false
	}
	for i := 0; i < len(env); i++ {
		c := env[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || (i > 0 && (c == '_' || c == '-'))) {
			return false
		}
	}
	return true
}

// splitPromptRef splits "name.vN" into the base id and the version (0 when the reference names none).
// LiteLLM also cuts at the first ".v" or "_v" anywhere in an id ("my_validator" -> "my"); here only a
// trailing ".v<digits>" is a version.
func splitPromptRef(ref string) (base string, version int) {
	i := strings.LastIndex(ref, ".v")
	if i <= 0 || i+2 >= len(ref) || len(ref)-(i+2) > 9 {
		return ref, 0
	}
	n := 0
	for _, c := range []byte(ref[i+2:]) {
		if c < '0' || c > '9' {
			return ref, 0
		}
		n = n*10 + int(c-'0')
	}
	if n == 0 {
		return ref, 0
	}
	return ref[:i], n
}

func promptNotFound(ref string) *core.Error {
	return core.ErrNotFound("提示词不存在: " + truncate(ref, 160) + " (Prompt " + truncate(ref, 160) + " not found)")
}

func promptBool(m map[string]any, key string) (bool, error) {
	v, ok := m[key]
	if !ok {
		return false, nil
	}
	b, isBool := v.(bool)
	if !isBool {
		return false, paramErr("litellm_params."+key, "litellm_params."+key+" 必须是布尔值")
	}
	return b, nil
}

func promptSeconds(m map[string]any, key string, max time.Duration) (time.Duration, bool, error) {
	v, ok := m[key]
	if !ok {
		return 0, false, nil
	}
	var f float64
	switch t := v.(type) {
	case json.Number:
		var err error
		if f, err = t.Float64(); err != nil {
			return 0, false, paramErr("litellm_params."+key, "litellm_params."+key+" 必须是秒数")
		}
	case float64:
		f = t
	default:
		return 0, false, paramErr("litellm_params."+key, "litellm_params."+key+" 必须是秒数")
	}
	if f < 0 || f > max.Seconds() {
		return 0, false, paramErr("litellm_params."+key, fmt.Sprintf("litellm_params.%s 必须在 0 到 %d 秒之间", key, int(max.Seconds())))
	}
	return time.Duration(f * float64(time.Second)), true, nil
}

// promptClient is the HTTP client external prompt sources are fetched with: the client of runtime
// guardrails (address policy enforced on connect, no redirects, no environment proxy), chosen on every fetch
// so that a change of general.allow_loopback_model_endpoints applies at once.
func (a *App) promptClient() *http.Client {
	return guardrailHTTPClient(a.cfg.Load().General.AllowLoopbackModelEndpoints)
}

var promptParamFields = map[string]map[string]bool{
	prompt.IntegrationDotprompt: {"dotprompt_content": true, "prompt_data": true},
	prompt.IntegrationMessages:  {"prompt_template": true, "prompt_template_model": true, "prompt_template_optional_params": true, "input": true},
	prompt.IntegrationGeneric:   {"api_base": true, "api_key": true, "provider_specific_query_params": true, "timeout": true, "cache_ttl": true},
}

var promptCommonFields = map[string]bool{
	"prompt_id": true, "prompt_integration": true, "ignore_prompt_manager_model": true, "ignore_prompt_manager_optional_params": true,
}

// normalizePromptParams validates the litellm_params of a definition that arrived over the API and returns
// them in normalized, plain form (api_key in the clear; sealPromptParams encrypts it). id is the prompt's id.
func (a *App) normalizePromptParams(id string, lp map[string]any) (map[string]any, error) {
	lp, _ = dropNulls(lp).(map[string]any)
	integ, _ := lp["prompt_integration"].(string)
	integ = strings.ToLower(strings.TrimSpace(integ))
	if integ == "" {
		return nil, paramErr("litellm_params.prompt_integration", "缺少 litellm_params.prompt_integration (prompt_integration is required)")
	}
	fields := promptParamFields[integ]
	if fields == nil {
		msg := "不支持的 prompt_integration: " + truncate(integ, 64) + " (Unsupported prompt: " + truncate(integ, 64) + "; supported: dotprompt, messages, generic_prompt_management)"
		if refusedPromptIntegrations[integ] {
			msg = "本网关未实现 " + integ + " 提示词集成 (the " + integ + " prompt integration is not implemented by this gateway; supported: dotprompt, messages, generic_prompt_management — a service that speaks LiteLLM's generic prompt management contract can front it)"
		}
		return nil, paramErr("litellm_params.prompt_integration", msg)
	}
	out := map[string]any{"prompt_integration": integ}
	for k := range lp {
		switch {
		case k == "prompt_file" || k == "prompt_directory":
			return nil, paramErr("litellm_params."+k, "通过接口创建的提示词不能读取本地文件; 请用 dotprompt_content 直接提供内容 (local files are not read through the API)")
		case promptCommonFields[k]:
		case fields[k]:
		default:
			return nil, paramErr("litellm_params."+truncate(k, 64), "litellm_params 含有 "+integ+" 不支持的字段: "+truncate(k, 64)+" (unknown field for this prompt_integration)")
		}
	}
	for _, k := range []string{"ignore_prompt_manager_model", "ignore_prompt_manager_optional_params"} {
		b, err := promptBool(lp, k)
		if err != nil {
			return nil, err
		}
		out[k] = b
	}
	remoteID := id
	if v, has := lp["prompt_id"]; has {
		s, ok := v.(string)
		if !ok || s == "" || len(s) > 256 {
			return nil, paramErr("litellm_params.prompt_id", "litellm_params.prompt_id 必须是非空字符串")
		}
		if integ != prompt.IntegrationGeneric && s != id {
			if base, _ := splitPromptRef(s); base != id {
				return nil, paramErr("litellm_params.prompt_id", "litellm_params.prompt_id 必须与 prompt_id 相同 (must equal prompt_id)")
			}
			s = id
		}
		remoteID = s
	}
	out["prompt_id"] = remoteID

	switch integ {
	case prompt.IntegrationDotprompt:
		_, hasContent := lp["dotprompt_content"]
		data, hasData := lp["prompt_data"]
		switch {
		case hasContent && hasData:
			return nil, paramErr("litellm_params", "dotprompt_content 与 prompt_data 只能提供一个 (give dotprompt_content or prompt_data, not both)")
		case hasContent:
			s, ok := lp["dotprompt_content"].(string)
			if !ok {
				return nil, paramErr("litellm_params.dotprompt_content", "dotprompt_content 必须是字符串")
			}
			out["dotprompt_content"] = s
		case hasData:
			if s, isStr := data.(string); isStr { // LiteLLM also takes the JSON as a string
				var parsed any
				if prompt.DecodeJSON(strings.NewReader(s), &parsed) != nil {
					return nil, paramErr("litellm_params.prompt_data", "prompt_data 不是合法的 JSON")
				}
				data = parsed
			}
			m, ok := data.(map[string]any)
			if !ok {
				return nil, paramErr("litellm_params.prompt_data", "prompt_data 必须是 {\"content\", \"metadata\"} 对象")
			}
			if _, flat := m["content"]; !flat { // keyed by template id: only this prompt's own entry
				inner, isMap := m[id].(map[string]any)
				if len(m) != 1 || !isMap {
					return nil, paramErr("litellm_params.prompt_data", "prompt_data 必须是 {\"content\": \"...\", \"metadata\": {...}} (send a flat template for this prompt)")
				}
				m = inner
			}
			for k := range m {
				if k != "content" && k != "metadata" {
					return nil, paramErr("litellm_params.prompt_data", "prompt_data 只能包含 content 与 metadata")
				}
			}
			content, ok := m["content"].(string)
			if !ok {
				return nil, paramErr("litellm_params.prompt_data.content", "prompt_data.content 必须是字符串")
			}
			meta := map[string]any{}
			if mv, has := m["metadata"]; has {
				if meta, ok = mv.(map[string]any); !ok {
					return nil, paramErr("litellm_params.prompt_data.metadata", "prompt_data.metadata 必须是对象")
				}
			}
			out["prompt_data"] = map[string]any{"content": content, "metadata": meta}
		default:
			return nil, paramErr("litellm_params.dotprompt_content", "dotprompt 提示词需要 dotprompt_content 或 prompt_data (dotprompt_content or prompt_data is required)")
		}
	case prompt.IntegrationMessages:
		tv, has := lp["prompt_template"]
		if !has {
			return nil, paramErr("litellm_params.prompt_template", "messages 提示词需要 prompt_template (prompt_template is required)")
		}
		out["prompt_template"] = tv
		if v, has := lp["prompt_template_model"]; has {
			s, ok := v.(string)
			if !ok {
				return nil, paramErr("litellm_params.prompt_template_model", "prompt_template_model 必须是字符串")
			}
			out["prompt_template_model"] = s
		}
		if v, has := lp["prompt_template_optional_params"]; has {
			m, ok := v.(map[string]any)
			if !ok {
				return nil, paramErr("litellm_params.prompt_template_optional_params", "prompt_template_optional_params 必须是对象")
			}
			out["prompt_template_optional_params"] = m
		}
		if v, has := lp["input"]; has {
			out["input"] = v
		}
	case prompt.IntegrationGeneric:
		base, _ := lp["api_base"].(string)
		base = strings.TrimRight(strings.TrimSpace(base), "/")
		if base == "" {
			return nil, paramErr("litellm_params.api_base", "generic_prompt_management 需要 api_base (api_base is required in generic_prompt_config)")
		}
		if strings.HasPrefix(base, "os.environ/") {
			return nil, paramErr("litellm_params.api_base", "提示词定义不支持环境变量引用 (os.environ/ references are not supported in prompt definitions)")
		}
		if !a.cfg.Load().General.AllowLoopbackModelEndpoints {
			if cerr := modelGuard.CheckURL(base); cerr != nil {
				return nil, paramErr("litellm_params.api_base", "api_base 的地址不被允许: "+cerr.Error())
			}
		}
		out["api_base"] = base
		if v, has := lp["api_key"]; has {
			s, ok := v.(string)
			if !ok || len(s) > 4096 {
				return nil, paramErr("litellm_params.api_key", "api_key 必须是字符串")
			}
			if strings.HasPrefix(s, "os.environ/") {
				return nil, paramErr("litellm_params.api_key", "提示词定义不支持环境变量引用 (os.environ/ references are not supported in prompt definitions)")
			}
			out["api_key"] = s // "" = no key (and do not carry the previous one)
		}
		if v, has := lp["provider_specific_query_params"]; has {
			m, ok := v.(map[string]any)
			if !ok || len(m) > 32 {
				return nil, paramErr("litellm_params.provider_specific_query_params", "provider_specific_query_params 必须是对象 (至多 32 项)")
			}
			q := map[string]any{}
			for k, qv := range m {
				var s string
				switch t := qv.(type) {
				case string:
					s = t
				case json.Number:
					s = t.String()
				case bool:
					s = strconv.FormatBool(t)
				default:
					return nil, paramErr("litellm_params.provider_specific_query_params", "provider_specific_query_params 的值必须是字符串、数字或布尔值")
				}
				if k == "" || k == "prompt_id" || strings.HasPrefix(k, "$") || len(k) > 128 || len(s) > 1024 {
					return nil, paramErr("litellm_params.provider_specific_query_params", "provider_specific_query_params 含有无效的键或过长的值 (prompt_id cannot be overridden)")
				}
				q[k] = s
			}
			if len(q) > 0 {
				out["provider_specific_query_params"] = q
			}
		}
		if d, set, err := promptSeconds(lp, "timeout", prompt.MaxHTTPTimeout); err != nil {
			return nil, err
		} else if set {
			if d <= 0 {
				return nil, paramErr("litellm_params.timeout", "litellm_params.timeout 必须大于 0")
			}
			out["timeout"] = d.Seconds()
		}
		if d, set, err := promptSeconds(lp, "cache_ttl", prompt.MaxHTTPTTL); err != nil {
			return nil, err
		} else if set {
			out["cache_ttl"] = d.Seconds()
		}
	}
	return out, nil
}

// sealPromptParams encrypts the secret of a plain definition for storage.
func (a *App) sealPromptParams(plain map[string]any) (map[string]any, error) {
	out := shallowCopy(plain)
	if s, ok := plain["api_key"].(string); ok {
		if s == "" {
			delete(out, "api_key")
		} else {
			enc, err := a.suite.Encrypt(s)
			if err != nil {
				return nil, err
			}
			out["api_key"] = map[string]any{guardrailEncKey: enc}
		}
	}
	return out, nil
}

// promptParamsView is litellm_params as a read returns them: without the secret, whose presence is reported
// in secrets.
func promptParamsView(stored map[string]any) (view map[string]any, secrets []string) {
	view = make(map[string]any, len(stored)+2)
	for k, v := range stored {
		if m, ok := v.(map[string]any); ok {
			if _, isEnc := m[guardrailEncKey]; isEnc {
				secrets = append(secrets, "litellm_params."+k)
				continue
			}
		}
		view[k] = v
	}
	return view, secrets
}

func numSeconds(v any) time.Duration {
	switch t := v.(type) {
	case json.Number:
		f, _ := t.Float64()
		return time.Duration(f * float64(time.Second))
	case float64:
		return time.Duration(t * float64(time.Second))
	}
	return 0
}

// buildPromptVer compiles a stored version. It never fails: a document that does not compile yields a
// version whose err is set.
func (a *App) buildPromptVer(d *promptVerDoc) *promptVer {
	v := &promptVer{doc: d}
	lp := d.Params
	v.integration, _ = lp["prompt_integration"].(string)
	v.ignoreModel, _ = lp["ignore_prompt_manager_model"].(bool)
	v.ignoreParams, _ = lp["ignore_prompt_manager_optional_params"].(bool)
	switch v.integration {
	case prompt.IntegrationDotprompt:
		if s, ok := lp["dotprompt_content"].(string); ok {
			v.spec, v.err = prompt.ParseDotprompt(s)
		} else if m, ok := lp["prompt_data"].(map[string]any); ok {
			content, _ := m["content"].(string)
			meta, _ := m["metadata"].(map[string]any)
			v.spec, v.err = prompt.NewDotprompt(strings.TrimSpace(content), meta)
		} else {
			v.err = errors.New("the dotprompt definition has no content")
		}
	case prompt.IntegrationMessages:
		var defs []prompt.MessageDef
		if defs, v.err = prompt.MessageDefs(lp["prompt_template"]); v.err == nil {
			model, _ := lp["prompt_template_model"].(string)
			params, _ := lp["prompt_template_optional_params"].(map[string]any)
			v.spec, v.err = prompt.NewMessages(defs, model, params, lp["input"], prompt.Options{})
		}
	case prompt.IntegrationGeneric:
		cfg := prompt.HTTPConfig{Client: a.promptClient, TTL: prompt.DefaultHTTPTTL}
		cfg.APIBase, _ = lp["api_base"].(string)
		cfg.PromptID, _ = lp["prompt_id"].(string)
		if m, ok := lp["api_key"].(map[string]any); ok {
			enc, _ := m[guardrailEncKey].(string)
			key, err := a.suite.Decrypt(enc)
			if err != nil {
				v.err = errors.New("the api_key of the external prompt source cannot be decrypted (did secret_key change?)")
				return v
			}
			cfg.APIKey = key
		}
		if q, ok := lp["provider_specific_query_params"].(map[string]any); ok {
			cfg.Query = map[string]string{}
			for k, qv := range q {
				cfg.Query[k], _ = qv.(string)
			}
		}
		if t, has := lp["timeout"]; has {
			cfg.Timeout = numSeconds(t)
		}
		if t, has := lp["cache_ttl"]; has {
			cfg.TTL = numSeconds(t)
		}
		src, err := prompt.NewHTTPSource(cfg)
		if err != nil {
			v.err = err
			return v
		}
		v.src = src
		return v
	default:
		v.err = errors.New("unknown prompt_integration")
	}
	if v.err == nil {
		v.src = prompt.StaticSource{Spec: v.spec}
	} else {
		v.spec = nil
	}
	return v
}

// ---------- views ----------

func (v *promptVer) info(restricted bool) map[string]any {
	info := map[string]any{}
	for k, val := range v.doc.Info {
		info[k] = val
	}
	info["prompt_type"], info["environment"], info["restricted"] = "db", v.doc.Env, restricted
	return info
}

// view renders a version in LiteLLM's PromptSpec shape. versioned: prompt_id carries the ".vN" suffix (what
// create / update return); otherwise it is the base id.
func (v *promptVer) view(restricted, versioned bool) map[string]any {
	lp, secrets := promptParamsView(v.doc.Params)
	id := v.doc.PromptID
	if versioned {
		id += ".v" + strconv.Itoa(v.doc.Version)
	}
	out := map[string]any{
		"prompt_id": id, "litellm_params": lp, "prompt_info": v.info(restricted),
		"created_at": v.doc.CreatedAt, "updated_at": v.doc.UpdatedAt, "version": v.doc.Version, "environment": v.doc.Env,
		"created_by": nilIfBlank(v.doc.CreatedBy),
	}
	if len(secrets) > 0 {
		out["secret_fields"] = secrets
	}
	if v.err != nil {
		out["load_error"] = truncate(v.err.Error(), 300) // the stored definition no longer compiles on this replica
	}
	return out
}

// publicView is what a caller without administrator rights sees of a prompt it may use: no template, no
// address, no parameters.
func (v *promptVer) publicView() map[string]any {
	return map[string]any{
		"prompt_id":      v.doc.PromptID,
		"litellm_params": map[string]any{"prompt_id": v.doc.PromptID, "prompt_integration": v.integration},
		"prompt_info":    map[string]any{"prompt_type": "db", "environment": v.doc.Env},
		"created_at":     v.doc.CreatedAt, "updated_at": v.doc.UpdatedAt, "version": v.doc.Version, "environment": v.doc.Env,
	}
}

// ---------- handlers ----------

func (a *App) registerPrompts(mux *routeMux, rd, wr func(pattern string, h adminHandler)) {
	a.prompts.chat = a.handleChat(core.FormatOpenAI)
	mux.HandleFunc("GET /prompts/list", a.promptList) // every key: the prompts it may use, without templates
	wr("POST /prompts", a.promptCreate)
	rd("GET /prompts/{id}", a.promptInfo)
	rd("GET /prompts/{id}/info", a.promptInfo)
	rd("GET /prompts/{id}/versions", a.promptVersions)
	wr("PUT /prompts/{id}", a.promptUpdate)
	wr("PATCH /prompts/{id}", a.promptPatch)
	wr("DELETE /prompts/{id}", a.promptDelete)
	rd("POST /prompts/render", a.promptRender)
	mux.HandleFunc("POST /prompts/test", a.promptTest)                          // any key: runs as that key's chat completion
	mux.HandleFunc("POST /utils/dotprompt_json_converter", a.promptConvertFile) // any key: a pure conversion
}

func (a *App) promptList(w http.ResponseWriter, r *http.Request) {
	id, aerr := a.authenticate(r)
	if aerr != nil {
		writeErr(w, r, aerr, core.FormatOpenAI)
		return
	}
	env := r.URL.Query().Get("environment")
	// Templates are management data: an administrator key calling from outside the management allow-list
	// gets the same view as any other key.
	admin := isGlobal(id, false) && (a.adminIPs.Empty() || a.adminIPs.Contains(clientIP(r)))
	reg := a.promptReg()
	ids := sortedKeys(reg.byID)
	out := make([]any, 0, len(ids))
	for _, pid := range ids {
		e := reg.byID[pid]
		if !admin && !promptListed(id, e) {
			continue
		}
		for _, name := range e.envNames() { // the latest version of every environment, as LiteLLM lists them
			if env != "" && name != env {
				continue
			}
			v := e.envs[name][len(e.envs[name])-1]
			if admin {
				out = append(out, v.view(e.restricted, false))
			} else if promptGrant(id, e, v) == promptAllowed {
				out = append(out, v.publicView())
			}
		}
	}
	writeJSON(w, 200, map[string]any{"prompts": out})
}

func (a *App) promptVersions(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	base, _ := splitPromptRef(r.PathValue("id"))
	env := r.URL.Query().Get("environment")
	out := []any{}
	if e := a.promptReg().byID[base]; e != nil {
		var all []*promptVer
		for name, vs := range e.envs {
			if env == "" || name == env {
				all = append(all, vs...)
			}
		}
		sort.Slice(all, func(i, j int) bool {
			if all[i].doc.Version != all[j].doc.Version {
				return all[i].doc.Version > all[j].doc.Version
			}
			return all[i].doc.Env < all[j].doc.Env
		})
		for _, v := range all {
			out = append(out, v.view(e.restricted, false))
		}
	}
	if len(out) == 0 {
		return core.ErrNotFound("提示词没有任何版本: " + truncate(base, 160) + " (No versions found for prompt ID " + truncate(base, 160) + ")")
	}
	writeJSON(w, 200, map[string]any{"prompts": out})
	return nil
}

func (a *App) promptInfo(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	ref := r.PathValue("id")
	base, version := splitPromptRef(ref)
	env := r.URL.Query().Get("environment")
	e := a.promptReg().byID[base]
	if e == nil {
		return promptNotFound(ref)
	}
	v := e.resolve(env, version)
	if v == nil {
		return promptNotFound(ref)
	}
	var raw any
	if v.spec != nil && v.integration == prompt.IntegrationDotprompt {
		raw = map[string]any{"litellm_prompt_id": base, "content": v.spec.Content, "metadata": v.spec.Metadata}
	}
	out := map[string]any{"prompt_spec": v.view(e.restricted, false), "raw_prompt_template": raw, "environments": e.envNames()}
	if v.spec != nil {
		out["variables"] = v.spec.Variables()
	}
	writeJSON(w, 200, out)
	return nil
}

// promptRequest is a parsed create / update / patch body (LiteLLM: Prompt, PatchPromptRequest).
type promptRequest struct {
	id            string
	params        map[string]any // litellm_params; nil when absent
	env           string         // prompt_info.environment ("" when absent)
	info          map[string]any // annotations
	infoDrop      []string       // annotations sent as null (PATCH removes them)
	hasInfo       bool
	restricted    bool
	hasRestricted bool
}

func parsePromptRequest(w http.ResponseWriter, r *http.Request) (*promptRequest, error) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPromptHTTPBody))
	if err != nil {
		return nil, core.NewError(http.StatusRequestEntityTooLarge, core.CodeBodyTooLarge, fmt.Sprintf("请求体超过上限 %d KiB 或无法读取", maxPromptHTTPBody>>10))
	}
	var body map[string]any
	if err := prompt.DecodeJSON(bytes.NewReader(raw), &body); err != nil || body == nil {
		return nil, core.ErrBadRequest("请求体不是合法的 JSON 对象")
	}
	req := &promptRequest{}
	for k, v := range body {
		if v == nil {
			continue
		}
		switch k {
		case "prompt_id":
			s, ok := v.(string)
			if !ok {
				return nil, paramErr("prompt_id", "prompt_id 必须是字符串")
			}
			req.id = s
		case "litellm_params":
			m, ok := v.(map[string]any)
			if !ok {
				return nil, paramErr("litellm_params", "litellm_params 必须是对象")
			}
			req.params = m
		case "prompt_info":
			m, ok := v.(map[string]any)
			if !ok {
				return nil, paramErr("prompt_info", "prompt_info 必须是对象")
			}
			req.hasInfo, req.info = true, map[string]any{}
			for ik, iv := range m {
				switch ik {
				case "prompt_type":
					if s, _ := iv.(string); iv != nil && s != "db" && s != "config" {
						return nil, paramErr("prompt_info.prompt_type", "prompt_info.prompt_type 必须是 db 或 config")
					}
				case "environment":
					if iv == nil {
						continue
					}
					s, ok := iv.(string)
					if !ok || !validPromptEnv(s) {
						return nil, paramErr("prompt_info.environment", fmt.Sprintf("prompt_info.environment 只能包含字母、数字、下划线和连字符, 不超过 %d 字节", maxPromptEnv))
					}
					req.env = s
				case "restricted":
					if iv == nil {
						continue
					}
					b, ok := iv.(bool)
					if !ok {
						return nil, paramErr("prompt_info.restricted", "prompt_info.restricted 必须是布尔值")
					}
					req.restricted, req.hasRestricted = b, true
				default:
					if strings.HasPrefix(ik, "$") {
						return nil, paramErr("prompt_info", "prompt_info 的字段名不能以 $ 开头")
					}
					if iv != nil {
						req.info[ik] = iv
					} else {
						req.infoDrop = append(req.infoDrop, ik)
					}
				}
			}
			if b, _ := json.Marshal(req.info); len(b) > maxPromptInfoBytes {
				return nil, paramErr("prompt_info", fmt.Sprintf("prompt_info 超过上限 %d KiB", maxPromptInfoBytes>>10))
			}
		case "created_at", "updated_at", "version", "environment", "created_by", "secret_fields", "load_error":
			// what a read returns: accepted so that an object can be sent back, never applied
		default:
			return nil, paramErr(truncate(k, 64), "未知字段: "+truncate(k, 64)+" (unknown field; a prompt has prompt_id, litellm_params, prompt_info)")
		}
	}
	return req, nil
}

func (a *App) promptCreate(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	req, err := parsePromptRequest(w, r)
	if err != nil {
		return err
	}
	if !validPromptID(req.id) {
		return paramErr("prompt_id", fmt.Sprintf("prompt_id 只能包含字母、数字、点、下划线和连字符 (以字母或数字开头), 不超过 %d 字节, 不能以 .v<数字> 结尾, 也不能是 list / test / render", maxPromptID))
	}
	return a.promptWrite(w, r, id, req, false)
}

func (a *App) promptUpdate(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	req, err := parsePromptRequest(w, r)
	if err != nil {
		return err
	}
	req.id, _ = splitPromptRef(r.PathValue("id")) // the path names the prompt, as in LiteLLM
	return a.promptWrite(w, r, id, req, true)
}

// promptWrite adds a version: POST (create the prompt or add to it) and PUT (the prompt must exist).
func (a *App) promptWrite(w http.ResponseWriter, r *http.Request, id *auth.Identity, req *promptRequest, mustExist bool) error {
	if req.params == nil {
		return paramErr("litellm_params", "缺少 litellm_params (litellm_params is required)")
	}
	plain, err := a.normalizePromptParams(req.id, req.params)
	if err != nil {
		return err
	}
	env := req.env
	if env == "" {
		env = defaultPromptEnv
	}
	ctx := r.Context()
	p := &a.prompts
	p.wmu.Lock()
	defer p.wmu.Unlock()
	if err := a.reloadPrompts(ctx); err != nil { // version numbers and caps are decided on the stored state
		return err
	}
	reg := a.promptReg()
	e := reg.byID[req.id]
	if e == nil {
		if mustExist {
			return core.ErrNotFound("提示词不存在: " + truncate(req.id, 160) + " (Prompt with ID " + truncate(req.id, 160) + " not found)")
		}
		if len(reg.byID) >= maxPrompts {
			return core.ErrBadRequest(fmt.Sprintf("提示词数量已达上限 %d", maxPrompts))
		}
	} else if e.count >= maxPromptVersions {
		return core.ErrBadRequest(fmt.Sprintf("提示词 %s 的版本数已达上限 %d; 请删除不再使用的环境或提示词 (version limit reached)", req.id, maxPromptVersions))
	}
	// An external source's key is kept across versions only while it would be sent to the same place.
	if plain["prompt_integration"] == prompt.IntegrationGeneric {
		if _, sent := plain["api_key"]; !sent && e != nil {
			if prev := latestPromptVer(e, env); prev != nil {
				if enc, had := prev.doc.Params["api_key"]; had {
					same := prev.integration == prompt.IntegrationGeneric
					for _, k := range []string{"api_base", "prompt_id", "provider_specific_query_params"} {
						ob, _ := json.Marshal(prev.doc.Params[k])
						nb, _ := json.Marshal(plain[k])
						same = same && bytes.Equal(ob, nb)
					}
					if !same {
						return paramErr("litellm_params.api_key", "外部提示词源的地址或参数发生了变更, 必须重新提供 api_key (api_key must be supplied again when the address or its parameters change; send \"\" for none)")
					}
					plain["api_key"] = enc // already sealed
				}
			}
		}
	}
	stored, err := a.sealPromptParams(plain)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	d := &promptVerDoc{PromptID: req.id, Env: env, Params: stored, Info: req.info, CreatedAt: now, UpdatedAt: now, CreatedBy: actor(id)}
	if len(d.Info) == 0 {
		d.Info = nil
	}
	if b, _ := json.Marshal(stored); len(b) > maxPromptBody {
		return core.NewError(http.StatusRequestEntityTooLarge, core.CodeBodyTooLarge, fmt.Sprintf("提示词定义超过上限 %d KiB (the prompt definition is too large)", maxPromptBody>>10))
	}
	if built := a.buildPromptVer(d); built.err != nil {
		e := core.ErrBadRequest("提示词定义无效 (invalid prompt): " + truncate(built.err.Error(), 400))
		e.Param = "litellm_params"
		return e
	}
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	next := 1
	if e != nil {
		if vs := e.envs[env]; len(vs) > 0 {
			next = vs[len(vs)-1].doc.Version + 1
		}
	}
	// The access flag is written before the version it protects.
	restricted := e != nil && e.restricted
	if req.hasRestricted && (e == nil || req.restricted != e.restricted) {
		if err := a.putPromptHead(ctx, req.id, req.restricted, id); err != nil {
			return err
		}
		restricted = req.restricted
	}
	var body []byte
	for attempt := 0; ; attempt++ {
		d.Version = next
		if body, err = json.Marshal(d); err != nil {
			return err
		}
		if reg.bytes+len(body) > maxPromptTotalBytes {
			return core.ErrBadRequest(fmt.Sprintf("存储的提示词总量已达上限 %d MiB", maxPromptTotalBytes>>20))
		}
		err = bs.PutDoc(ctx, docPromptVer, promptVerID(req.id, env, next), body, true)
		if err == nil {
			break
		}
		var ce *core.Error
		if errors.As(err, &ce) && ce.Status == http.StatusConflict && attempt < 8 {
			next++ // another replica wrote this version in the meantime
			continue
		}
		return err
	}
	action := "prompt.new"
	if e != nil {
		action = "prompt.update"
	}
	a.audit(r, id, action, "prompt", req.id, map[string]any{
		"version": d.Version, "environment": env, "prompt_integration": stored["prompt_integration"], "restricted": restricted,
		"fields": sortedKeys(stored), "bytes": len(body),
	})
	if err := a.bumpPromptGen(ctx); err != nil {
		return err
	}
	if err := a.reloadPrompts(ctx); err != nil {
		return err
	}
	v := &promptVer{doc: d}
	if cur := a.promptReg().byID[req.id]; cur != nil {
		if rv := cur.resolve(env, d.Version); rv != nil {
			v = rv
		}
	}
	writeJSON(w, 200, v.view(restricted, true))
	return nil
}

func latestPromptVer(e *promptEntry, env string) *promptVer {
	if vs := e.envs[env]; len(vs) > 0 {
		return vs[len(vs)-1]
	}
	return e.resolve("", 0)
}

func (a *App) putPromptHead(ctx context.Context, pid string, restricted bool, id *auth.Identity) error {
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	body, err := json.Marshal(promptHeadDoc{PromptID: pid, Restricted: restricted, UpdatedAt: time.Now().UTC(), UpdatedBy: actor(id)})
	if err != nil {
		return err
	}
	return bs.PutDoc(ctx, docPromptHead, pid, body, false)
}

// promptPatch changes prompt_info of one version (the latest of the environment, or id.vN): its annotations
// (merged), and the prompt's access flag. A version's definition is immutable, so litellm_params is refused.
func (a *App) promptPatch(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	req, err := parsePromptRequest(w, r)
	if err != nil {
		return err
	}
	if req.params != nil {
		return paramErr("litellm_params", "提示词版本的定义不可修改; 请用 PUT /prompts/{id} 写入新版本 (a version's litellm_params are immutable: PUT /prompts/{id} writes a new version)")
	}
	if !req.hasInfo {
		return paramErr("prompt_info", "缺少 prompt_info (nothing to change)")
	}
	ref := r.PathValue("id")
	base, version := splitPromptRef(ref)
	env := r.URL.Query().Get("environment")
	if env == "" {
		env = defaultPromptEnv
	}
	if req.env != "" && req.env != env {
		return paramErr("prompt_info.environment", "prompt_info.environment 与 ?environment= 不一致; 版本不能移动到另一个环境 (a version cannot be moved to another environment)")
	}
	ctx := r.Context()
	p := &a.prompts
	p.wmu.Lock()
	defer p.wmu.Unlock()
	if err := a.reloadPrompts(ctx); err != nil {
		return err
	}
	e := a.promptReg().byID[base]
	var v *promptVer
	if e != nil {
		v = e.resolve(env, version)
	}
	if v == nil {
		return core.ErrNotFound("提示词不存在: " + truncate(ref, 160) + " (Prompt with ID " + truncate(base, 160) + " not found in environment " + truncate(env, maxPromptEnv) + ")")
	}
	restricted := e.restricted
	if req.hasRestricted && req.restricted != e.restricted {
		if err := a.putPromptHead(ctx, base, req.restricted, id); err != nil {
			return err
		}
		restricted = req.restricted
	}
	// Annotations merge: a key that is sent replaces the stored one, null removes it, the others stay (so
	// switching the access flag does not wipe a label). LiteLLM replaces prompt_info as a whole.
	d := *v.doc
	d.Info, d.UpdatedAt = map[string]any{}, time.Now().UTC()
	for k, val := range v.doc.Info {
		d.Info[k] = val
	}
	for k, val := range req.info {
		d.Info[k] = val
	}
	for _, k := range req.infoDrop {
		delete(d.Info, k)
	}
	if len(d.Info) == 0 {
		d.Info = nil
	}
	body, err := json.Marshal(&d)
	if err != nil {
		return err
	}
	if b, _ := json.Marshal(d.Info); len(b) > maxPromptInfoBytes {
		return paramErr("prompt_info", fmt.Sprintf("prompt_info 超过上限 %d KiB", maxPromptInfoBytes>>10))
	}
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	if err := bs.PutDoc(ctx, docPromptVer, promptVerID(base, env, d.Version), body, false); err != nil {
		return err
	}
	a.audit(r, id, "prompt.patch", "prompt", base, map[string]any{
		"version": d.Version, "environment": env, "restricted": restricted, "info_fields": sortedKeys(req.info),
	})
	if err := a.bumpPromptGen(ctx); err != nil {
		return err
	}
	if err := a.reloadPrompts(ctx); err != nil {
		return err
	}
	out := &promptVer{doc: &d}
	if cur := a.promptReg().byID[base]; cur != nil {
		if rv := cur.resolve(env, d.Version); rv != nil {
			out = rv
		}
	}
	writeJSON(w, 200, out.view(restricted, true))
	return nil
}

func (a *App) promptDelete(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	ref := r.PathValue("id")
	base, _ := splitPromptRef(ref)
	env := r.URL.Query().Get("environment")
	ctx := r.Context()
	p := &a.prompts
	p.wmu.Lock()
	defer p.wmu.Unlock()
	if err := a.reloadPrompts(ctx); err != nil {
		return err
	}
	e := a.promptReg().byID[base]
	if e == nil || (env != "" && len(e.envs[env]) == 0) {
		return core.ErrNotFound("提示词不存在: " + truncate(ref, 160) + " (Prompt with ID " + truncate(ref, 160) + " not found)")
	}
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	deleted, remaining := 0, 0
	for name, vs := range e.envs {
		if env != "" && name != env {
			remaining += len(vs)
			continue
		}
		for _, v := range vs {
			if derr := bs.DeleteDoc(ctx, docPromptVer, promptVerID(base, name, v.doc.Version)); derr != nil && !errors.Is(derr, core.ErrStoreNotFound) {
				return derr
			}
			deleted++
		}
	}
	if remaining == 0 { // the prompt is gone: so is its access flag (a later prompt of this id starts unrestricted)
		if derr := bs.DeleteDoc(ctx, docPromptHead, base); derr != nil && !errors.Is(derr, core.ErrStoreNotFound) {
			return derr
		}
	}
	a.audit(r, id, "prompt.delete", "prompt", base, map[string]any{"environment": nilIfBlank(env), "versions_deleted": deleted, "versions_remaining": remaining})
	if err := a.bumpPromptGen(ctx); err != nil {
		return err
	}
	if err := a.reloadPrompts(ctx); err != nil {
		return err
	}
	msg := "Prompt " + base + " deleted successfully"
	if env != "" {
		msg += " from " + env
	}
	writeJSON(w, 200, map[string]any{"message": msg})
	return nil
}

// promptRender renders a prompt without calling a model: a stored one (prompt_id [+ prompt_version,
// prompt_environment]) or an inline definition (dotprompt_content, or litellm_params as in a create).
func (a *App) promptRender(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPromptHTTPBody))
	if err != nil {
		return core.NewError(http.StatusRequestEntityTooLarge, core.CodeBodyTooLarge, "请求体过大或无法读取")
	}
	var body map[string]any
	if err := prompt.DecodeJSON(bytes.NewReader(raw), &body); err != nil || body == nil {
		return core.ErrBadRequest("请求体不是合法的 JSON 对象")
	}
	for k := range body {
		switch k {
		case "prompt_id", "prompt_version", "prompt_environment", "prompt_label", "prompt_variables", "dotprompt_content", "litellm_params":
		default:
			return paramErr(truncate(k, 64), "未知字段: "+truncate(k, 64))
		}
	}
	pr, perr := parsePromptFields(body)
	if perr != nil {
		return perr
	}
	var v *promptVer
	out := map[string]any{}
	switch {
	case body["dotprompt_content"] != nil || body["litellm_params"] != nil:
		lp, _ := body["litellm_params"].(map[string]any)
		if s, ok := body["dotprompt_content"].(string); ok && lp == nil {
			lp = map[string]any{"prompt_integration": prompt.IntegrationDotprompt, "dotprompt_content": s}
		} else if lp == nil || body["dotprompt_content"] != nil {
			return paramErr("litellm_params", "请提供 dotprompt_content (字符串) 或 litellm_params (对象) 之一")
		}
		plain, err := a.normalizePromptParams("inline", lp)
		if err != nil {
			return err
		}
		if plain["prompt_integration"] == prompt.IntegrationGeneric {
			return paramErr("litellm_params.prompt_integration", "外部提示词源需要先保存再渲染 (save an external prompt before rendering it)")
		}
		v = a.buildPromptVer(&promptVerDoc{PromptID: "inline", Env: defaultPromptEnv, Params: plain})
		if v.err != nil {
			e := core.ErrBadRequest("提示词定义无效 (invalid prompt): " + truncate(v.err.Error(), 400))
			e.Param = "litellm_params"
			return e
		}
	case pr.id != "":
		e := a.promptReg().byID[pr.base]
		if e != nil {
			v = e.resolve(pr.env, pr.version)
		}
		if v == nil {
			return promptNotFound(pr.id)
		}
		out["prompt_id"], out["version"], out["environment"] = pr.base, v.doc.Version, v.doc.Env
	default:
		return paramErr("prompt_id", "请提供 prompt_id、dotprompt_content 或 litellm_params")
	}
	spec, msgs, rerr := v.render(r.Context(), pr)
	if rerr != nil {
		return rerr
	}
	list := make([]any, len(msgs))
	for i, m := range msgs {
		list[i] = map[string]any{"role": m.Role, "content": m.Content}
	}
	out["prompt_integration"], out["messages"], out["variables"] = v.integration, list, spec.Variables()
	out["model"] = nilIfBlank(spec.Model)
	out["optional_params"] = spec.Params
	if spec.Params == nil {
		out["optional_params"] = map[string]any{}
	}
	out["ignore_prompt_manager_model"], out["ignore_prompt_manager_optional_params"] = v.ignoreModel, v.ignoreParams
	writeJSON(w, 200, out)
	return nil
}

// promptTest implements LiteLLM's POST /prompts/test: an inline .prompt document is rendered and run as a
// streamed chat completion. The call goes through the ordinary chat pipeline as the calling key — model
// access, budgets, rate limits, guardrails and the request log all apply — so any key may use it, exactly as
// it could send the rendered messages itself.
func (a *App) promptTest(w http.ResponseWriter, r *http.Request) {
	if _, aerr := a.authenticate(r); aerr != nil {
		writeErr(w, r, aerr, core.FormatOpenAI)
		return
	}
	fail := func(e *core.Error) { writeErr(w, r, e, core.FormatOpenAI) }
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPromptHTTPBody))
	if err != nil {
		fail(core.NewError(http.StatusRequestEntityTooLarge, core.CodeBodyTooLarge, "请求体过大或无法读取"))
		return
	}
	var body map[string]any
	if err := prompt.DecodeJSON(bytes.NewReader(raw), &body); err != nil || body == nil {
		fail(core.ErrBadRequest("请求体不是合法的 JSON 对象"))
		return
	}
	for k := range body {
		if k != "dotprompt_content" && k != "prompt_variables" && k != "conversation_history" {
			fail(paramErr(truncate(k, 64), "未知字段: "+truncate(k, 64)+" (dotprompt_content, prompt_variables, conversation_history)"))
			return
		}
	}
	content, ok := body["dotprompt_content"].(string)
	if !ok {
		fail(paramErr("dotprompt_content", "缺少 dotprompt_content (dotprompt_content is required)"))
		return
	}
	vars, _ := body["prompt_variables"].(map[string]any)
	if v, has := body["prompt_variables"]; has && v != nil && vars == nil {
		fail(paramErr("prompt_variables", "prompt_variables 必须是对象"))
		return
	}
	spec, err := prompt.ParseDotprompt(content)
	if err != nil {
		e := core.ErrBadRequest("提示词定义无效 (invalid prompt): " + truncate(err.Error(), 400))
		e.Param = "dotprompt_content"
		fail(e)
		return
	}
	if spec.Model == "" {
		fail(paramErr("dotprompt_content", "dotprompt 的 frontmatter 中缺少 model (Model is required in dotprompt metadata)"))
		return
	}
	msgs, err := spec.Render(vars)
	if err != nil {
		fail(promptError(err))
		return
	}
	if len(msgs) == 0 {
		fail(core.ErrBadRequest("渲染后的提示词没有任何消息 (No messages found in rendered prompt)"))
		return
	}
	var out []any
	if hv, has := body["conversation_history"]; has && hv != nil {
		// LiteLLM: the system messages of the prompt, then the history instead of the prompt's other messages.
		hist, ok := hv.([]any)
		if !ok || len(hist) > prompt.MaxMessages {
			fail(paramErr("conversation_history", "conversation_history 必须是消息数组"))
			return
		}
		if len(hist) > 0 {
			for _, m := range msgs {
				if m.Role == "system" {
					out = append(out, map[string]any{"role": m.Role, "content": m.Content})
				}
			}
			for _, h := range hist {
				m, isMap := h.(map[string]any)
				role, _ := m["role"].(string)
				text, isStr := m["content"].(string)
				if !isMap || !isStr || len(m) != 2 || (role != "user" && role != "assistant" && role != "system") {
					fail(paramErr("conversation_history", "conversation_history 的每一项必须是 {\"role\", \"content\"} (字符串)"))
					return
				}
				out = append(out, map[string]any{"role": role, "content": text})
			}
		}
	}
	if out == nil {
		for _, m := range msgs {
			out = append(out, map[string]any{"role": m.Role, "content": m.Content})
		}
	}
	chat := map[string]any{}
	for k, v := range spec.Params {
		chat[k] = cloneJSON(v)
	}
	chat["model"], chat["messages"], chat["stream"] = spec.Model, out, true
	payload, err := json.Marshal(chat)
	if err != nil {
		fail(core.ErrInternal("encode", err))
		return
	}
	r2 := r.Clone(r.Context())
	r2.Body = io.NopCloser(bytes.NewReader(payload))
	r2.ContentLength = int64(len(payload))
	r2.Header.Set("Content-Type", "application/json")
	a.prompts.chat(w, r2)
}

// promptConvertFile implements LiteLLM's POST /utils/dotprompt_json_converter: a .prompt file upload (form
// field "file") is returned as {"prompt_id": <file name without extension>, "json_data": {"content", "metadata"}}.
func (a *App) promptConvertFile(w http.ResponseWriter, r *http.Request) {
	if _, aerr := a.authenticate(r); aerr != nil {
		writeErr(w, r, aerr, core.FormatOpenAI)
		return
	}
	fail := func(e *core.Error) { writeErr(w, r, e, core.FormatOpenAI) }
	r.Body = http.MaxBytesReader(w, r.Body, maxPromptHTTPBody)
	mr, err := r.MultipartReader()
	if err != nil {
		fail(core.ErrBadRequest("请求必须是 multipart/form-data, 并在 file 字段中上传 .prompt 文件"))
		return
	}
	for parts := 0; parts < 8; parts++ {
		part, err := mr.NextPart()
		if err != nil {
			break
		}
		if part.FormName() != "file" {
			continue
		}
		name := part.FileName()
		if i := strings.LastIndexAny(name, `/\`); i >= 0 {
			name = name[i+1:]
		}
		stem, isPrompt := strings.CutSuffix(name, ".prompt")
		if !isPrompt || stem == "" {
			fail(core.ErrBadRequest("文件名必须以 .prompt 结尾 (File must have .prompt extension)"))
			return
		}
		data, err := io.ReadAll(part)
		if err != nil {
			fail(core.NewError(http.StatusRequestEntityTooLarge, core.CodeBodyTooLarge, fmt.Sprintf("文件超过上限 %d KiB 或无法读取", maxPromptHTTPBody>>10)))
			return
		}
		meta, body, err := prompt.SplitFrontmatter(string(data))
		if err != nil {
			fail(core.ErrBadRequest("无法解析 .prompt 文件 (Error converting prompt file): " + truncate(err.Error(), 300)))
			return
		}
		writeJSON(w, 200, map[string]any{"prompt_id": truncate(stem, maxPromptID), "json_data": map[string]any{"content": strings.TrimSpace(body), "metadata": meta}})
		return
	}
	fail(core.ErrBadRequest("缺少 file 字段 (the form has no file)"))
}
