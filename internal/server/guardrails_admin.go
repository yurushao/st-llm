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
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"stllm/internal/auth"
	"stllm/internal/config"
	"stllm/internal/core"
	"stllm/internal/guardrail"
	"stllm/internal/mcp"
)

// Runtime guardrail registry: guardrails created through the management API while the gateway runs, next to
// the ones the configuration file defines (LiteLLM: the guardrail registry behind /guardrails).
//
//	GET    /guardrails/list, /v2/guardrails/list   every guardrail (configuration file and database)
//	POST   /guardrails                             create   {"guardrail": {"guardrail_name", "litellm_params": {...}, "guardrail_info": {...}}}
//	GET    /guardrails/{id}, /guardrails/{id}/info one (by guardrail_id or name)
//	PUT    /guardrails/{id}                        replace
//	PATCH  /guardrails/{id}                        change some fields
//	DELETE /guardrails/{id}
//	POST   /guardrails/apply_guardrail, /apply_guardrail   run one guardrail over a text (tool_permission: over a tool)
//
// A definition is accepted in LiteLLM's shape (litellm_params: guardrail = the type, mode = pre_call |
// post_call | during_call, default_on, then the type's own fields) or in the shape of a `guardrails:` entry
// of the configuration file (type, stage, action, ...).
//
// Storage and replicas: one document per guardrail in stllm_docs (kind "guardrail", id = the name, so a name
// is unique across replicas). The replica that takes a write applies it at once; the others pick it up on
// their next sync tick (10 seconds). The effective engine is the file's guardrails followed by the database
// ones in the order they were created (LiteLLM runs guardrails in registration order); each database
// guardrail is compiled on its own, so one that no longer compiles is skipped with a warning and never
// affects the others or the file's guardrails.
//
// Ownership: a guardrail defined in the configuration file is owned by the file — it is listed (location
// "config") but cannot be changed or deleted here, and its name cannot be reused.
//
// Secrets: fields that hold credentials (see guardrailSecretKey; every header value) are encrypted at rest
// with the gateway's secret key and are never returned by any route, not even masked: reads list their paths
// under secret_fields. On update an omitted secret keeps its stored value (an empty string removes it), unless
// the update changes an address the secret would be sent to — then it must be supplied again.
//
// Hardening for definitions that arrive over the API (the configuration file is trusted, the API is not):
// local files are never read (keyword_files and any *_file / *_path field are refused), URLs are held to the
// SSRF policy of a model api_base at save time and again on every connection, "os.environ/NAME" references
// are for the master key only, only in credential and address fields, and never name the gateway's own secrets.

const (
	docGuardrail         = "guardrail"
	maxRuntimeGuardrails = 200
	maxGuardrailBody     = 1 << 20
	maxGuardrailName     = 128 // bytes
	guardrailEncKey      = "$enc"
)

type guardrailDoc struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Def is the definition in configuration-file form (type, stage, action, default_on, ...), without the
	// name. Secret leaves are stored as {"$enc": "<ciphertext>"}.
	Def       map[string]any `json:"def"`
	Info      map[string]any `json:"info,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	CreatedBy string         `json:"created_by,omitempty"`
	UpdatedBy string         `json:"updated_by,omitempty"`
}

// guardrailRegistry is the compiled state of the runtime guardrails on this replica.
type guardrailRegistry struct {
	mu     sync.Mutex
	file   *guardrail.Engine          // guardrails of the configuration file as last compiled
	built  map[string]*builtGuardrail // database guardrails by name
	sig    string                     // signature of the documents behind built
	loaded bool
}

type builtGuardrail struct {
	hash    string            // of the stored document and the address policy it was compiled under
	eng     *guardrail.Engine // nil when the document does not compile
	created time.Time         // decides the position among the database guardrails
}

// setFileGuardrails installs the engine compiled from the configuration file (startup and reload) together
// with the database guardrails already compiled, in one swap: a reload never drops the runtime guardrails.
func (a *App) setFileGuardrails(eng *guardrail.Engine) {
	g := &a.guardReg
	g.mu.Lock()
	defer g.mu.Unlock()
	g.file = eng
	a.composeGuardrailsLocked()
}

// composeGuardrailsLocked publishes file + database guardrails as the effective engine.
func (a *App) composeGuardrailsLocked() {
	g := &a.guardReg
	names := make([]string, 0, len(g.built))
	for n, b := range g.built {
		if b.eng == nil {
			continue
		}
		if g.file.Has(n) { // the file gained a guardrail of this name after the database one was created
			a.log.Warn("数据库中的护栏与配置文件中的护栏同名, 已忽略数据库中的定义", "guardrail", n)
			continue
		}
		names = append(names, n)
	}
	// Registration order (LiteLLM's), by name where the times are equal: the guardrail created first runs
	// first, and an update keeps its place. The order is the same on every replica.
	sort.Slice(names, func(i, j int) bool {
		a, b := g.built[names[i]], g.built[names[j]]
		if !a.created.Equal(b.created) {
			return a.created.Before(b.created)
		}
		return names[i] < names[j]
	})
	engines := make([]*guardrail.Engine, 0, len(names)+1)
	engines = append(engines, g.file)
	for _, n := range names {
		engines = append(engines, g.built[n].eng)
	}
	eng, err := guardrail.Merge(engines...)
	if err != nil { // cannot happen (names are unique by construction); the file's guardrails stay in force
		a.log.Error("合并护栏失败, 仅使用配置文件中的护栏", "err", err)
		eng = g.file
	}
	a.guard.Store(eng)
}

// syncGuardrails loads the runtime guardrails from the database and rebuilds the engine when they changed.
// On a store error the engine in force stays.
func (a *App) syncGuardrails(ctx context.Context) error {
	bs, ok := a.store.(core.BudgetStore)
	if !ok {
		return nil
	}
	raws, err := bs.ListDocs(ctx, docGuardrail)
	if err != nil {
		return err
	}
	loopback := a.cfg.Load().General.AllowLoopbackModelEndpoints
	h := sha256.New()
	fmt.Fprintf(h, "%t|", loopback)
	for _, raw := range raws {
		h.Write(raw)
		h.Write([]byte{0})
	}
	sig := hex.EncodeToString(h.Sum(nil)[:12])

	g := &a.guardReg
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.loaded && sig == g.sig {
		return nil
	}
	built := make(map[string]*builtGuardrail, len(raws))
	for _, raw := range raws {
		var d guardrailDoc
		if json.Unmarshal(raw, &d) != nil || d.Name == "" {
			continue
		}
		sum := sha256.Sum256(raw)
		hash := fmt.Sprintf("%t|%x", loopback, sum[:12])
		if prev := g.built[d.Name]; prev != nil && prev.hash == hash {
			built[d.Name] = prev // unchanged: keep the compiled guardrail (and its warning already logged)
			continue
		}
		b := &builtGuardrail{hash: hash, created: d.CreatedAt}
		if eng, err := a.compileGuardrail(d.Name, d.Def, loopback); err != nil {
			a.log.Warn("忽略无法加载的数据库护栏", "guardrail", d.Name, "id", d.ID, "err", err.Error())
		} else {
			b.eng = eng
		}
		built[d.Name] = b
	}
	g.built, g.sig, g.loaded = built, sig, true
	a.composeGuardrailsLocked()
	return nil
}

// ---------- compiling a stored definition ----------

var (
	guardrailClientOnce sync.Once
	guardrailClients    [2]*http.Client // [0] API policy, [1] loopback allowed
)

// guardrailHTTPClient is the client runtime guardrails call out with: the address policy is enforced on the
// address actually connected to, redirects are not followed and the environment's proxy is not used (a proxy
// would make the connection to an address the policy never sees).
func guardrailHTTPClient(allowLoopback bool) *http.Client {
	guardrailClientOnce.Do(func() {
		mk := func(p mcp.GuardPolicy) *http.Client {
			d := &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second, Control: p.Control}
			tr := &http.Transport{
				DialContext: d.DialContext, MaxIdleConnsPerHost: 16, IdleConnTimeout: 90 * time.Second,
				TLSHandshakeTimeout: 5 * time.Second, ForceAttemptHTTP2: true,
			}
			return &http.Client{Timeout: 10 * time.Second, Transport: tr,
				CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		}
		guardrailClients[0] = mk(modelGuard)
		guardrailClients[1] = mk(mcp.TrustedPolicy)
	})
	if allowLoopback {
		return guardrailClients[1]
	}
	return guardrailClients[0]
}

// compileGuardrail turns a stored definition into a one-guardrail engine.
func (a *App) compileGuardrail(name string, stored map[string]any, allowLoopback bool) (*guardrail.Engine, error) {
	plain, err := a.guardrailPlain(stored)
	if err != nil {
		return nil, err
	}
	c, err := guardrailConfig(name, plain)
	if err != nil {
		return nil, err
	}
	return guardrail.New([]config.Guardrail{*c}, guardrailHTTPClient(allowLoopback))
}

// guardrailConfig decodes a plain definition into the configuration-file structure. Going through YAML keeps
// this file independent of the structure's fields: whatever a guardrail type accepts in the configuration
// file it accepts here. Unknown fields are an error, never silently dropped.
func guardrailConfig(name string, plain map[string]any) (*config.Guardrail, error) {
	doc, err := yaml.Marshal(plain)
	if err != nil {
		return nil, err
	}
	var c config.Guardrail
	dec := yaml.NewDecoder(bytes.NewReader(doc))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("护栏定义无效: %s", strings.TrimPrefix(err.Error(), "yaml: "))
	}
	c.Name = name
	if strings.TrimSpace(c.Type) == "" {
		return nil, errors.New("缺少护栏类型 (litellm_params.guardrail / type)")
	}
	return &c, nil
}

// guardrailPlain decrypts the secret leaves of a stored definition and resolves environment references.
func (a *App) guardrailPlain(stored map[string]any) (map[string]any, error) {
	var ferr error
	out := mapLeaves(stored, "", false, func(path, _ string, _ bool, v any) (any, bool) {
		if m, ok := v.(map[string]any); ok {
			enc, isEnc := m[guardrailEncKey].(string)
			if !isEnc {
				return nil, true // an ordinary map: descend
			}
			plain, err := a.suite.Decrypt(enc)
			if err != nil {
				ferr = fmt.Errorf("解密护栏密钥字段失败 (secret_key 是否变更?): %w", err)
				return "", false
			}
			v = plain
		}
		if s, ok := v.(string); ok && !guardrailOpaquePath(path) {
			if ref, isRef := strings.CutPrefix(s, "os.environ/"); isRef {
				if _, set := os.LookupEnv(ref); !set || !envRefAllowed(ref) {
					ferr = fmt.Errorf("引用的环境变量 %s 未设置", ref)
					return "", false
				}
				return os.Getenv(ref), false
			}
		}
		return v, false
	})
	if ferr != nil {
		return nil, ferr
	}
	return out.(map[string]any), nil
}

// mapLeaves rebuilds a JSON value, calling fn for every map and every leaf. For a map, fn returning
// descend=true keeps walking into it; otherwise (and for leaves) fn's value replaces it. A leaf for which fn
// returns the dropLeaf sentinel is removed from its parent map.
func mapLeaves(v any, path string, inHeaders bool, fn func(path, key string, inHeaders bool, v any) (repl any, descend bool)) any {
	return mapLeavesKey(v, path, "", inHeaders, fn)
}

type dropLeafT struct{}

var dropLeaf = dropLeafT{}

func mapLeavesKey(v any, path, key string, inHeaders bool, fn func(path, key string, inHeaders bool, v any) (any, bool)) any {
	switch t := v.(type) {
	case map[string]any:
		if path != "" {
			if repl, descend := fn(path, key, inHeaders, t); !descend {
				return repl
			}
		}
		out := make(map[string]any, len(t))
		for k, c := range t {
			p := k
			if path != "" {
				p = path + "." + k
			}
			r := mapLeavesKey(c, p, k, inHeaders || strings.HasSuffix(strings.ToLower(key), "headers"), fn)
			if r == dropLeaf {
				continue
			}
			out[k] = r
		}
		return out
	case []any:
		out := make([]any, 0, len(t))
		for i, c := range t {
			r := mapLeavesKey(c, fmt.Sprintf("%s[%d]", path, i), key, inHeaders, fn)
			if r == dropLeaf {
				continue
			}
			out = append(out, r)
		}
		return out
	default:
		repl, _ := fn(path, key, inHeaders, v)
		return repl
	}
}

// guardrailSecretKey reports whether a field name holds a credential. It errs on the side of hiding.
func guardrailSecretKey(key string) bool {
	k := strings.ToLower(key)
	for _, part := range []string{"secret", "password", "token", "access_key", "credential", "authorization"} {
		if strings.Contains(k, part) {
			return true
		}
	}
	return strings.HasSuffix(k, "key") || k == "ak" || k == "sk" || strings.HasSuffix(k, "_ak") || strings.HasSuffix(k, "_sk")
}

func guardrailAddressKey(key string) bool {
	k := strings.ToLower(key)
	for _, suf := range []string{"url", "base", "endpoint", "host", "uri"} {
		if strings.HasSuffix(k, suf) {
			return true
		}
	}
	return false
}

// guardrailOpaquePath reports whether a leaf sits under a map whose keys are caller-chosen names rather than
// field names (tool_permission's allowed_param_patterns: argument path -> pattern). Such a leaf is data: an
// argument called "path", "url" or "api_key" is neither a file to read, an address to dial nor a secret.
func guardrailOpaquePath(path string) bool {
	return strings.Contains(path, "allowed_param_patterns.")
}

func guardrailFileKey(key string) bool {
	k := strings.ToLower(key)
	return strings.HasSuffix(k, "_file") || strings.HasSuffix(k, "_files") || strings.HasSuffix(k, "_path") ||
		strings.HasSuffix(k, "_dir") || k == "file" || k == "path"
}

// resolveRef resolves an environment reference for inspection (never for display).
func resolveRef(s string) string {
	if strings.HasPrefix(s, "os.environ/") {
		return envRefValue(s)
	}
	return s
}

func isHTTPURL(s string) bool {
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

// sealGuardrailDef validates a plain definition that arrived over the API and returns its stored form
// (secret leaves encrypted). addrs lists the addresses the definition talks to, for the update rule.
func (a *App) sealGuardrailDef(plain map[string]any, id *auth.Identity) (stored map[string]any, addrs []string, err error) {
	allowLoopback := a.cfg.Load().General.AllowLoopbackModelEndpoints
	var ferr error
	fail := func(e error) {
		if ferr == nil {
			ferr = e
		}
	}
	out := mapLeaves(plain, "", false, func(path, key string, inHeaders bool, v any) (any, bool) {
		if strings.HasPrefix(key, "$") {
			fail(core.ErrBadRequest("字段名不能以 $ 开头: " + truncate(path, 80)))
			return nil, false
		}
		if guardrailOpaquePath(path) { // an argument pattern: plain data whatever the argument is called
			if _, isStr := v.(string); !isStr {
				fail(paramErr(path, "allowed_param_patterns 的值必须是正则表达式字符串: "+truncate(path, 80)))
				return nil, false
			}
			return v, false
		}
		if guardrailFileKey(key) {
			fail(paramErr(path, "通过接口创建的护栏不能读取本地文件 ("+truncate(path, 80)+"); 请直接提供内容, 或在配置文件中定义该护栏"))
			return nil, false
		}
		if _, isMap := v.(map[string]any); isMap {
			return nil, true
		}
		s, isStr := v.(string)
		if !isStr {
			return v, false
		}
		secret := inHeaders || guardrailSecretKey(key)
		addr := guardrailAddressKey(key)
		resolved := s
		if ref, isRef := strings.CutPrefix(s, "os.environ/"); isRef {
			switch {
			case !id.IsMaster:
				fail(core.ErrForbidden(core.CodePermissionDenied, "只有主密钥可以在护栏中引用环境变量 (os.environ/...)"))
			case !secret && !addr:
				fail(paramErr(path, "环境变量引用只能用于密钥字段与地址字段: "+truncate(path, 80)))
			case !envRefAllowed(ref):
				fail(core.ErrBadRequest("不允许引用该环境变量: " + truncate(ref, 80)))
			default:
				if _, set := os.LookupEnv(ref); !set {
					fail(core.ErrBadRequest("环境变量未设置: " + truncate(ref, 80) + " (environment variable is not set)"))
				}
			}
			resolved = envRefValue(s)
		}
		if addr || isHTTPURL(resolved) {
			if isHTTPURL(resolved) && !allowLoopback {
				if cerr := modelGuard.CheckURL(resolved); cerr != nil {
					fail(paramErr(path, truncate(path, 80)+" 的地址不被允许: "+cerr.Error()))
				}
			}
			if !secret {
				addrs = append(addrs, path+"="+s)
			}
		}
		if !secret {
			return s, false
		}
		if s == "" {
			return dropLeaf, false // an empty secret removes the field
		}
		enc, eerr := a.suite.Encrypt(s)
		if eerr != nil {
			fail(eerr)
			return nil, false
		}
		return map[string]any{guardrailEncKey: enc}, false
	})
	if ferr != nil {
		return nil, nil, ferr
	}
	if plain["type"] == "bedrock" && !id.IsMaster {
		// Like an os.environ/ reference: only the master key may make a guardrail use the gateway's own
		// AWS credentials (the definition names none).
		if b, _ := plain["bedrock"].(map[string]any); b["aws_access_key_id"] == nil || b["aws_access_key_id"] == "" {
			return nil, nil, core.ErrForbidden(core.CodePermissionDenied,
				"只有主密钥可以创建使用网关自身 AWS 凭证的 Bedrock 护栏; 请在定义中提供 aws_access_key_id / aws_secret_access_key")
		}
	}
	sort.Strings(addrs)
	return out.(map[string]any), addrs, nil
}

// guardrailPublic strips the secret leaves of a stored definition and returns their paths.
func guardrailPublic(stored map[string]any) (map[string]any, []string) {
	secrets := []string{}
	out := mapLeaves(stored, "", false, func(path, key string, inHeaders bool, v any) (any, bool) {
		if m, ok := v.(map[string]any); ok {
			if _, isEnc := m[guardrailEncKey]; !isEnc {
				return nil, true
			}
			secrets = append(secrets, path)
			return dropLeaf, false
		}
		if _, isStr := v.(string); isStr && (inHeaders || guardrailSecretKey(key)) && !guardrailOpaquePath(path) { // configuration-file guardrails hold them in clear
			secrets = append(secrets, path)
			return dropLeaf, false
		}
		return v, false
	})
	sort.Strings(secrets)
	return out.(map[string]any), secrets
}

// storedAddrs lists the addresses of a stored definition in the form sealGuardrailDef reports them.
func storedAddrs(stored map[string]any) []string {
	var addrs []string
	mapLeaves(stored, "", false, func(path, key string, inHeaders bool, v any) (any, bool) {
		if m, ok := v.(map[string]any); ok {
			_, isEnc := m[guardrailEncKey]
			return nil, !isEnc
		}
		if s, ok := v.(string); ok && !inHeaders && !guardrailSecretKey(key) && !guardrailOpaquePath(path) && (guardrailAddressKey(key) || isHTTPURL(resolveRef(s))) {
			addrs = append(addrs, path+"="+s)
		}
		return v, false
	})
	sort.Strings(addrs)
	return addrs
}

// carrySecrets copies the encrypted leaves of old that next does not set. removed lists the paths the caller
// cleared with an empty string (those are not carried). It returns the carried paths.
func carrySecrets(old, next map[string]any, removed map[string]bool, prefix string) []string {
	var carried []string
	for k, ov := range old {
		path := k
		if prefix != "" {
			path = prefix + "." + k
		}
		om, isMap := ov.(map[string]any)
		if !isMap {
			continue
		}
		if _, isEnc := om[guardrailEncKey]; isEnc {
			if _, set := next[k]; !set && !removed[path] {
				next[k] = om
				carried = append(carried, path)
			}
			continue
		}
		nm, ok := next[k].(map[string]any)
		if !ok {
			if _, present := next[k]; present {
				continue // replaced by a non-map value
			}
			nm = map[string]any{}
		}
		if c := carrySecrets(om, nm, removed, path); len(c) > 0 {
			next[k] = nm
			carried = append(carried, c...)
		}
	}
	return carried
}

// emptySecretPaths lists the secret leaves a request set to "" (a request to remove them).
func emptySecretPaths(plain map[string]any) map[string]bool {
	out := map[string]bool{}
	mapLeaves(plain, "", false, func(path, key string, inHeaders bool, v any) (any, bool) {
		if _, isMap := v.(map[string]any); isMap {
			return nil, true
		}
		if s, ok := v.(string); ok && s == "" && (inHeaders || guardrailSecretKey(key)) && !guardrailOpaquePath(path) {
			out[path] = true
		}
		return v, false
	})
	return out
}

// ---------- request / response shapes ----------

// litellmOnlyGuardrails are LiteLLM guardrail integrations stllm has no equivalent for: a definition naming
// one is refused instead of being stored as something that would never run.
var litellmOnlyGuardrails = map[string]bool{}

func init() {
	for _, n := range strings.Fields(`aporia dynamoai guardrails_ai lakera lakera_v2 hide-secrets hiddenlayer aim
		cato_networks pangea crowdstrike_aidr lasso pillar grayswan panw_prisma_airs cisco_ai_defense azure/prompt_shield
		azure/text_moderations model_armor noma noma_v2 zscaler_ai_guard javelin enkryptai ibm_guardrails
		mcp_security onyx promptguard xecguard prompt_security generic_guardrail_api qualifire
		ovalix microsoft_purview semantic_guard mcp_end_user_permission akto
		mcp_jwt_signer llm_as_a_judge deepkeep qostodian_nexus rubrik vigil_guard repelloai singulr headroom compresr
		typesafe straiker alice reco agent_365 llm_shield_proxy conduct airia wingback decision_model collieai`) {
		litellmOnlyGuardrails[n] = true
	}
}

// guardrailTypeAliases maps LiteLLM integration names onto stllm guardrail types where the two differ.
var guardrailTypeAliases = map[string]string{}

// litellmParamAliases renames LiteLLM's litellm_params fields to the stllm field (a dotted path into the
// definition) of the same meaning, per type. LiteLLM fields without an equivalent are not listed: they reach
// the strict decoder and are refused by name.
var litellmParamAliases = map[string]map[string]string{
	"presidio": {
		"presidio_analyzer_api_base":   "presidio.analyzer_url",
		"presidio_anonymizer_api_base": "presidio.anonymizer_url",
		"presidio_language":            "presidio.language",
	},
	"openai_moderation": {
		"api_key":  "openai_moderation.api_key",
		"api_base": "openai_moderation.api_base",
		"model":    "openai_moderation.model",
	},
	"bedrock": {
		"guardrailIdentifier":          "bedrock.guardrail_identifier",
		"guardrailVersion":             "bedrock.guardrail_version",
		"aws_region_name":              "bedrock.aws_region_name",
		"aws_access_key_id":            "bedrock.aws_access_key_id",
		"aws_secret_access_key":        "bedrock.aws_secret_access_key",
		"aws_session_token":            "bedrock.aws_session_token",
		"aws_bedrock_runtime_endpoint": "bedrock.aws_bedrock_runtime_endpoint",
	},
}

// customCodeTimeout translates LiteLLM's custom_code `timeout` (seconds, a number) into custom_code_timeout.
func customCodeTimeout(def map[string]any, v any) error {
	var secs float64
	switch t := v.(type) {
	case float64:
		secs = t
	case json.Number:
		f, err := t.Float64()
		if err != nil {
			return paramErr("litellm_params.timeout", "timeout 必须是秒数")
		}
		secs = f
	default:
		return paramErr("litellm_params.timeout", "timeout 必须是秒数")
	}
	if !(secs > 0) || secs > 3600 {
		return paramErr("litellm_params.timeout", "timeout 必须大于 0")
	}
	def["custom_code_timeout"] = time.Duration(secs * float64(time.Second)).String()
	return nil
}

// setDefPath sets a dotted path in a definition, creating the maps on the way.
func setDefPath(def map[string]any, path string, v any) {
	for {
		head, rest, nested := strings.Cut(path, ".")
		if !nested {
			def[head] = v
			return
		}
		m, ok := def[head].(map[string]any)
		if !ok {
			m = map[string]any{}
			def[head] = m
		}
		def, path = m, rest
	}
}

// contentFilterWords translates the one part of LiteLLM's litellm_content_filter guardrail that has an exact
// equivalent here — blocked_words ([{"keyword", "action": "BLOCK" | "MASK"}]) — into a keyword guardrail.
// Its other features (prebuilt patterns, categories, word files) have none and are refused by name.
func contentFilterWords(def map[string]any, lp map[string]any) error {
	for k := range lp {
		switch k {
		case "guardrail", "mode", "default_on", "blocked_words":
		default:
			return paramErr("litellm_params."+k, "litellm_content_filter 仅支持 blocked_words; 不支持 "+truncate(k, 64)+
				" (请改用 stllm 的 keyword / regex / pii 护栏)")
		}
	}
	list, _ := lp["blocked_words"].([]any)
	if len(list) == 0 {
		return paramErr("litellm_params.blocked_words", "litellm_content_filter 需要非空的 blocked_words")
	}
	action := ""
	words := make([]any, 0, len(list))
	for _, e := range list {
		m, _ := e.(map[string]any)
		w, _ := m["keyword"].(string)
		a, _ := m["action"].(string)
		a = strings.ToLower(a)
		if w == "" || a != "mask" && a != "block" || action != "" && a != action {
			return paramErr("litellm_params.blocked_words", "blocked_words 的每一项需要 keyword, 且 action 必须全部为 BLOCK 或全部为 MASK")
		}
		action = a
		words = append(words, w)
	}
	def["keywords"], def["action"] = words, action
	return nil
}

// presidioEntities translates LiteLLM's pii_entities_config ({"ENTITY": "MASK" | "BLOCK"}): the entity list,
// and one action for the whole guardrail (stllm has no per-entity action; a mixed map is refused).
func presidioEntities(def map[string]any, v any) error {
	m, ok := v.(map[string]any)
	if !ok {
		return paramErr("litellm_params.pii_entities_config", "pii_entities_config 必须是对象")
	}
	names := sortedKeys(m)
	action := ""
	ents := make([]any, 0, len(names))
	for _, n := range names {
		a, _ := m[n].(string)
		a = strings.ToLower(a)
		if a != "mask" && a != "block" || action != "" && a != action {
			return paramErr("litellm_params.pii_entities_config", "pii_entities_config 的动作必须全部为 MASK 或全部为 BLOCK (stllm 不支持按实体分别设置动作)")
		}
		action = a
		ents = append(ents, n)
	}
	if len(ents) > 0 {
		setDefPath(def, "presidio.entities", ents)
		def["action"] = action
	}
	return nil
}

func guardrailType(v any) (string, error) {
	s, ok := v.(string)
	s = strings.ToLower(strings.TrimSpace(s))
	if !ok || s == "" {
		return "", paramErr("litellm_params.guardrail", "litellm_params.guardrail (护栏类型) 必须是非空字符串")
	}
	if alias, ok := guardrailTypeAliases[s]; ok {
		return alias, nil
	}
	if litellmOnlyGuardrails[s] {
		return "", paramErr("litellm_params.guardrail", "stllm 未实现 LiteLLM 的 "+s+" 护栏 (guardrail integration not supported)")
	}
	return s, nil // guardrail.New decides whether the type exists
}

// stageFromMode maps LiteLLM's mode (a string or a list) to a stage.
func stageFromMode(v any) (string, error) {
	var modes []string
	switch t := v.(type) {
	case string:
		modes = []string{t}
	case []any:
		for _, m := range t {
			s, ok := m.(string)
			if !ok {
				return "", paramErr("litellm_params.mode", "litellm_params.mode 必须是字符串或字符串数组")
			}
			modes = append(modes, s)
		}
	default:
		return "", paramErr("litellm_params.mode", "litellm_params.mode 必须是字符串或字符串数组")
	}
	in, out := false, false
	for _, m := range modes {
		switch strings.TrimSpace(m) {
		case "pre_call", "during_call": // during_call runs alongside the call in LiteLLM; here it is checked before the call
			in = true
		case "post_call":
			out = true
		default:
			return "", paramErr("litellm_params.mode", "不支持的 mode "+truncate(m, 40)+" (可选: pre_call, during_call, post_call)")
		}
	}
	switch {
	case in && out:
		return "both", nil
	case out:
		return "output", nil
	case in:
		return "input", nil
	}
	return "", paramErr("litellm_params.mode", "litellm_params.mode 不能为空")
}

func modeFromStage(stage string) any {
	switch stage {
	case "output":
		return "post_call"
	case "both":
		return []string{"pre_call", "post_call"}
	}
	return "pre_call"
}

// guardrailRequest is a parsed create / update body.
type guardrailRequest struct {
	name    string
	def     map[string]any // configuration-file form; only the fields the request set
	info    map[string]any
	hasInfo bool
	litellm bool // the body used litellm_params
}

var guardrailEnvelopeFields = map[string]bool{
	"guardrail_name": true, "name": true, "guardrail_info": true, "guardrail_id": true, "created_at": true,
	"updated_at": true, "guardrail_definition_location": true, "secret_fields": true, "litellm_params": true,
	"team_id": true, "status": true,
}

// litellmDefaults fills what a complete LiteLLM-shaped definition leaves out with LiteLLM's defaults where
// they differ from the configuration file's.
func (req *guardrailRequest) litellmDefaults() {
	if !req.litellm {
		return
	}
	if _, set := req.def["default_on"]; !set {
		req.def["default_on"] = false // the configuration-file form defaults to true
	}
	if _, set := req.def["action"]; !set && req.def["type"] == "presidio" {
		req.def["action"] = "mask" // LiteLLM's Presidio guardrail masks unless told to block
	}
}

// parseGuardrailRequest reads a create / update body. knownType is the type of the guardrail being changed
// ("" on create), used when a partial update does not repeat it.
func parseGuardrailRequest(w http.ResponseWriter, r *http.Request, knownType string) (*guardrailRequest, error) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxGuardrailBody))
	if err != nil {
		return nil, core.ErrBadRequest("请求体过大或无法读取")
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, core.ErrBadRequest("请求体不是合法的 JSON 对象")
	}
	if inner, ok := body["guardrail"].(map[string]any); ok { // {"guardrail": {...}} (create / PUT)
		body = inner
	}
	body, _ = dropNulls(body).(map[string]any)
	req := &guardrailRequest{def: map[string]any{}}
	for _, k := range []string{"guardrail_name", "name"} {
		if v, present := body[k]; present {
			s, ok := v.(string)
			if !ok {
				return nil, paramErr("guardrail_name", "guardrail_name 必须是字符串")
			}
			req.name = strings.TrimSpace(s)
			break
		}
	}
	if v, present := body["guardrail_info"]; present {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, paramErr("guardrail_info", "guardrail_info 必须是对象")
		}
		req.info, req.hasInfo = m, true
	}
	if v, present := body["litellm_params"]; present {
		lp, ok := v.(map[string]any)
		if !ok {
			return nil, paramErr("litellm_params", "litellm_params 必须是对象")
		}
		req.litellm = true
		typ := knownType
		if tv, set := lp["guardrail"]; set {
			if s, _ := tv.(string); strings.EqualFold(strings.TrimSpace(s), "litellm_content_filter") {
				if err := contentFilterWords(req.def, lp); err != nil {
					return nil, err
				}
				tv = "keyword"
			}
			if typ, err = guardrailType(tv); err != nil {
				return nil, err
			}
			req.def["type"] = typ
		}
		for k, val := range lp {
			switch k {
			case "guardrail":
			case "blocked_words":
				if _, done := req.def["keywords"]; !done || typ != "keyword" {
					req.def[k] = val // not a content filter: left to the strict decoder
				}
			case "mode":
				stage, serr := stageFromMode(val)
				if serr != nil {
					return nil, serr
				}
				req.def["stage"] = stage
			default:
				if typ == "presidio" && k == "pii_entities_config" {
					if perr := presidioEntities(req.def, val); perr != nil {
						return nil, perr
					}
				} else if typ == "custom_code" && k == "timeout" {
					if val != nil {
						if terr := customCodeTimeout(req.def, val); terr != nil {
							return nil, terr
						}
					}
				} else if alias := litellmParamAliases[typ][k]; alias != "" {
					setDefPath(req.def, alias, val)
				} else if nested, ok := val.(map[string]any); ok {
					if cur, ok := req.def[k].(map[string]any); ok { // e.g. an alias already created the block
						req.def[k] = mergeMaps(cur, nested)
					} else {
						req.def[k] = nested
					}
				} else {
					req.def[k] = val
				}
			}
		}
	}
	for k, val := range body { // configuration-file form, at the top level
		if !guardrailEnvelopeFields[k] {
			req.def[k] = val
		}
	}
	if t, ok := req.def["type"].(string); ok {
		req.def["type"] = strings.ToLower(strings.TrimSpace(t))
	}
	return req, nil
}

func dropNulls(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, c := range t {
			if c != nil {
				out[k] = dropNulls(c)
			}
		}
		return out
	case []any:
		out := make([]any, 0, len(t))
		for _, c := range t {
			if c != nil {
				out = append(out, dropNulls(c))
			}
		}
		return out
	}
	return v
}

func validGuardrailName(name string) bool {
	if name == "" || len(name) > maxGuardrailName || !utf8.ValidString(name) || strings.TrimSpace(name) != name {
		return false
	}
	for _, c := range name {
		if unicode.IsControl(c) || c == '/' || c == '\\' || c == ',' {
			return false
		}
	}
	return true
}

// guardrailView renders a guardrail in LiteLLM's GuardrailInfoResponse shape. def must carry no secrets.
func guardrailView(id, name, location string, def map[string]any, secrets []string, info map[string]any, created, updated *time.Time) map[string]any {
	lp := map[string]any{}
	for k, v := range def {
		switch k {
		case "type":
			lp["guardrail"] = v
		case "stage":
		case "name":
		default:
			lp[k] = v
		}
	}
	stage, _ := def["stage"].(string)
	lp["mode"] = modeFromStage(stage)
	if _, ok := lp["default_on"]; !ok {
		lp["default_on"] = true // the configuration file's default
	}
	if info == nil {
		info = map[string]any{}
	}
	out := map[string]any{
		"guardrail_id": id, "guardrail_name": name, "litellm_params": lp, "guardrail_info": info,
		"guardrail_definition_location": location, "secret_fields": secrets,
		"created_at": nil, "updated_at": nil,
	}
	if created != nil {
		out["created_at"] = created.UTC()
	}
	if updated != nil {
		out["updated_at"] = updated.UTC()
	}
	return out
}

func (d *guardrailDoc) view() map[string]any {
	def, secrets := guardrailPublic(d.Def)
	return guardrailView(d.ID, d.Name, "db", def, secrets, d.Info, &d.CreatedAt, &d.UpdatedAt)
}

// configGuardrailID is the stable id of a configuration-file guardrail.
func configGuardrailID(name string) string {
	sum := sha256.Sum256([]byte(name))
	return "cfg-" + hex.EncodeToString(sum[:8])
}

// configGuardrailView renders a configuration-file guardrail (secrets stripped, empty fields omitted).
func configGuardrailView(c *config.Guardrail) map[string]any {
	def := map[string]any{}
	if doc, err := yaml.Marshal(c); err == nil {
		_ = yaml.Unmarshal(doc, &def)
	}
	def, _ = pruneEmpty(def).(map[string]any)
	if def == nil {
		def = map[string]any{}
	}
	delete(def, "name")
	def["default_on"] = c.DefaultOn == nil || *c.DefaultOn
	if len(c.KeywordFiles) > 0 || len(c.Keywords) > 50 { // word lists are not echoed in bulk
		delete(def, "keywords")
		def["keywords_count"] = len(c.Keywords)
	}
	def, secrets := guardrailPublic(def)
	return guardrailView(configGuardrailID(c.Name), c.Name, "config", def, secrets, nil, nil, nil)
}

func pruneEmpty(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, c := range t {
			if p := pruneEmpty(c); p != nil {
				out[k] = p
			}
		}
		if len(out) == 0 {
			return nil
		}
		return out
	case []any:
		if len(t) == 0 {
			return nil
		}
		return t
	case string:
		if t == "" || t == "0s" {
			return nil
		}
	case bool:
		if !t {
			return nil
		}
	case int:
		if t == 0 {
			return nil
		}
	case float64:
		if t == 0 {
			return nil
		}
	}
	return v
}

// ---------- storage ----------

func (a *App) listGuardrailDocs(ctx context.Context) ([]*guardrailDoc, error) {
	bs, err := a.budgets()
	if err != nil {
		return nil, err
	}
	raws, err := bs.ListDocs(ctx, docGuardrail)
	if err != nil {
		return nil, err
	}
	out := make([]*guardrailDoc, 0, len(raws))
	for _, raw := range raws {
		var d guardrailDoc
		if json.Unmarshal(raw, &d) == nil && d.Name != "" {
			out = append(out, &d)
		}
	}
	return out, nil
}

func (a *App) configGuardrail(ref string) *config.Guardrail {
	gs := a.cfg.Load().Guardrails
	for i := range gs {
		if gs[i].Name == ref || configGuardrailID(gs[i].Name) == ref {
			return &gs[i]
		}
	}
	return nil
}

// findGuardrailDoc looks a database guardrail up by guardrail_id or by name.
func (a *App) findGuardrailDoc(ctx context.Context, ref string) (*guardrailDoc, error) {
	docs, err := a.listGuardrailDocs(ctx)
	if err != nil {
		return nil, err
	}
	for _, d := range docs {
		if d.ID == ref {
			return d, nil
		}
	}
	for _, d := range docs {
		if d.Name == ref {
			return d, nil
		}
	}
	return nil, nil
}

func guardrailNotFound(ref string) *core.Error {
	return core.ErrNotFound("护栏不存在: " + truncate(ref, 64) + " (Guardrail with ID " + truncate(ref, 64) + " not found)")
}

func guardrailFileOwned(name string) *core.Error {
	return core.ErrBadRequest("护栏 " + truncate(name, 64) + " 定义在配置文件中, 只能通过修改配置文件变更 (guardrail is defined in the config file and cannot be changed through the API)")
}

// writableGuardrail resolves the target of a write: a database guardrail, else 400 for a file-owned one, else 404.
func (a *App) writableGuardrail(r *http.Request) (*guardrailDoc, error) {
	ref := r.PathValue("id")
	d, err := a.findGuardrailDoc(r.Context(), ref)
	if err != nil {
		return nil, err
	}
	if d != nil {
		return d, nil
	}
	if c := a.configGuardrail(ref); c != nil {
		return nil, guardrailFileOwned(c.Name)
	}
	return nil, guardrailNotFound(ref)
}

// ---------- handlers ----------

func (a *App) registerGuardrails(rd, wr func(pattern string, h adminHandler)) {
	rd("GET /guardrails/list", a.guardrailList)
	rd("GET /v2/guardrails/list", a.guardrailList)
	wr("POST /guardrails", a.guardrailCreate)
	rd("GET /guardrails/{id}", a.guardrailGet)
	rd("GET /guardrails/{id}/info", a.guardrailGet)
	wr("PUT /guardrails/{id}", a.guardrailUpdate(false))
	wr("PATCH /guardrails/{id}", a.guardrailUpdate(true))
	wr("DELETE /guardrails/{id}", a.guardrailDelete)
	rd("POST /guardrails/apply_guardrail", a.guardrailApply)
	rd("POST /apply_guardrail", a.guardrailApply)
	wr("POST /guardrails/custom_code/test", a.customCodeTest) // try a custom_code rule; see guardrail_customcode.go
}

func (a *App) guardrailList(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	docs, err := a.listGuardrailDocs(r.Context())
	if err != nil {
		return err
	}
	cfg := a.cfg.Load()
	out := make([]any, 0, len(cfg.Guardrails)+len(docs))
	for i := range cfg.Guardrails {
		out = append(out, configGuardrailView(&cfg.Guardrails[i]))
	}
	live := a.guard.Load()
	for _, d := range docs {
		v := d.view()
		v["active"] = live.Has(d.Name) && a.configGuardrail(d.Name) == nil // false: it failed to load on this replica
		out = append(out, v)
	}
	writeJSON(w, 200, map[string]any{"guardrails": out})
	return nil
}

func (a *App) guardrailGet(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	ref := r.PathValue("id")
	d, err := a.findGuardrailDoc(r.Context(), ref)
	if err != nil {
		return err
	}
	if d != nil {
		writeJSON(w, 200, d.view())
		return nil
	}
	if c := a.configGuardrail(ref); c != nil {
		writeJSON(w, 200, configGuardrailView(c))
		return nil
	}
	return guardrailNotFound(ref)
}

// checkGuardrailDef validates a complete plain definition by compiling it, and returns its stored form.
func (a *App) checkGuardrailDef(name string, plain map[string]any, id *auth.Identity) (map[string]any, []string, error) {
	stored, addrs, err := a.sealGuardrailDef(plain, id)
	if err != nil {
		return nil, nil, err
	}
	if _, err := a.compileGuardrail(name, stored, a.cfg.Load().General.AllowLoopbackModelEndpoints); err != nil {
		return nil, nil, core.ErrBadRequest("护栏配置无效 (Guardrail configuration error): " + truncate(err.Error(), 400))
	}
	return stored, addrs, nil
}

func (a *App) guardrailCreate(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	req, err := parseGuardrailRequest(w, r, "")
	if err != nil {
		return err
	}
	if !validGuardrailName(req.name) {
		return paramErr("guardrail_name", fmt.Sprintf("guardrail_name 不能为空, 不超过 %d 字节, 不能包含控制字符、斜杠或逗号", maxGuardrailName))
	}
	if a.configGuardrail(req.name) != nil {
		return guardrailFileOwned(req.name)
	}
	req.litellmDefaults()
	docs, err := a.listGuardrailDocs(r.Context())
	if err != nil {
		return err
	}
	if len(docs) >= maxRuntimeGuardrails {
		return core.ErrBadRequest(fmt.Sprintf("护栏数量已达上限 %d", maxRuntimeGuardrails))
	}
	stored, _, err := a.checkGuardrailDef(req.name, req.def, id)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	d := &guardrailDoc{ID: newID("gr-"), Name: req.name, Def: stored, Info: req.info, CreatedAt: now, UpdatedAt: now,
		CreatedBy: actor(id), UpdatedBy: actor(id)}
	if err := a.putGuardrailDoc(r.Context(), d, true); err != nil {
		var ce *core.Error
		if errors.As(err, &ce) && ce.Status == http.StatusConflict {
			return core.NewError(http.StatusConflict, core.CodeConflict, "护栏已存在: "+truncate(req.name, 64)+" (guardrail already exists)")
		}
		return err
	}
	a.audit(r, id, "guardrail.new", "guardrail", d.Name, map[string]any{"guardrail_id": d.ID, "type": d.Def["type"], "fields": sortedKeys(d.Def)})
	if err := a.syncGuardrails(r.Context()); err != nil {
		return err
	}
	writeJSON(w, 200, d.view())
	return nil
}

func (a *App) putGuardrailDoc(ctx context.Context, d *guardrailDoc, create bool) error {
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	body, err := json.Marshal(d)
	if err != nil {
		return err
	}
	return bs.PutDoc(ctx, docGuardrail, d.Name, body, create)
}

// guardrailUpdate serves PUT (replace the definition) and PATCH (merge into it).
func (a *App) guardrailUpdate(merge bool) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
		old, err := a.writableGuardrail(r)
		if err != nil {
			return err
		}
		oldType, _ := old.Def["type"].(string)
		req, err := parseGuardrailRequest(w, r, oldType)
		if err != nil {
			return err
		}
		name := old.Name
		if req.name != "" && req.name != old.Name {
			if !validGuardrailName(req.name) {
				return paramErr("guardrail_name", "guardrail_name 无效")
			}
			if a.configGuardrail(req.name) != nil {
				return guardrailFileOwned(req.name)
			}
			name = req.name
		}
		next := req.def
		if merge {
			base, _ := guardrailPublic(old.Def)
			next = mergeMaps(base, req.def)
		} else {
			if _, set := next["type"]; !set {
				return paramErr("litellm_params.guardrail", "缺少护栏类型 (litellm_params.guardrail / type)")
			}
			req.litellmDefaults()
		}
		removed := emptySecretPaths(next)
		stored, addrs, err := a.sealGuardrailDef(next, id)
		if err != nil {
			return err
		}
		if fmt.Sprint(stored["type"]) == fmt.Sprint(old.Def["type"]) {
			if carried := carrySecrets(old.Def, stored, removed, ""); len(carried) > 0 &&
				strings.Join(addrs, "\n") != strings.Join(storedAddrs(old.Def), "\n") {
				sort.Strings(carried)
				// A stored secret is only ever sent where it was stored for.
				return core.ErrBadRequest("护栏的地址发生了变更, 必须重新提供密钥字段: " + truncate(strings.Join(carried, ", "), 300) +
					" (secret fields must be supplied again when an address changes)")
			}
		}
		if _, err := a.compileGuardrail(name, stored, a.cfg.Load().General.AllowLoopbackModelEndpoints); err != nil {
			return core.NewError(http.StatusUnprocessableEntity, core.CodeInvalidRequest,
				"护栏配置无效, 未做变更 (Invalid guardrail configuration, update rejected): "+truncate(err.Error(), 400))
		}
		d := &guardrailDoc{ID: old.ID, Name: name, Def: stored, Info: old.Info, CreatedAt: old.CreatedAt, CreatedBy: old.CreatedBy,
			UpdatedAt: time.Now().UTC(), UpdatedBy: actor(id)}
		if req.hasInfo {
			d.Info = req.info
		}
		if name != old.Name {
			if refs := a.policyRefs(old.Name); len(refs) > 0 { // policies name guardrails: a rename would orphan them
				return core.NewError(http.StatusConflict, core.CodeConflict, "护栏 "+truncate(old.Name, 64)+
					" 被护栏策略引用, 不能改名 (guardrail is referenced by policies: "+truncate(strings.Join(refs, ", "), 300)+")")
			}
		}
		if name != old.Name { // a rename: the new name is claimed first, then the old document removed
			if err := a.putGuardrailDoc(r.Context(), d, true); err != nil {
				var ce *core.Error
				if errors.As(err, &ce) && ce.Status == http.StatusConflict {
					return core.NewError(http.StatusConflict, core.CodeConflict, "护栏已存在: "+truncate(name, 64)+" (guardrail already exists)")
				}
				return err
			}
			if bs, berr := a.budgets(); berr == nil {
				if derr := bs.DeleteDoc(r.Context(), docGuardrail, old.Name); derr != nil && !errors.Is(derr, core.ErrStoreNotFound) {
					return derr
				}
			}
		} else if err := a.putGuardrailDoc(r.Context(), d, false); err != nil {
			return err
		}
		detail := map[string]any{"guardrail_id": d.ID, "type": d.Def["type"], "fields": sortedKeys(req.def)}
		if name != old.Name {
			detail["renamed_from"] = old.Name
		}
		a.audit(r, id, "guardrail.update", "guardrail", d.Name, detail)
		if err := a.syncGuardrails(r.Context()); err != nil {
			return err
		}
		writeJSON(w, 200, d.view())
		return nil
	}
}

// mergeMaps overlays patch on base: maps merge recursively, everything else is replaced.
func mergeMaps(base, patch map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(patch))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range patch {
		if pm, ok := v.(map[string]any); ok {
			if bm, ok := out[k].(map[string]any); ok {
				out[k] = mergeMaps(bm, pm)
				continue
			}
		}
		out[k] = v
	}
	return out
}

func (a *App) guardrailDelete(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	d, err := a.writableGuardrail(r)
	if err != nil {
		return err
	}
	if refs := a.policyRefs(d.Name); len(refs) > 0 { // a policy would be left adding a guardrail that is gone
		return core.NewError(http.StatusConflict, core.CodeConflict, "护栏 "+truncate(d.Name, 64)+
			" 仍被护栏策略引用, 请先修改或删除这些策略 (guardrail is referenced by policies: "+truncate(strings.Join(refs, ", "), 300)+")")
	}
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	if err := bs.DeleteDoc(r.Context(), docGuardrail, d.Name); err != nil && !errors.Is(err, core.ErrStoreNotFound) {
		return err
	}
	a.audit(r, id, "guardrail.delete", "guardrail", d.Name, map[string]any{"guardrail_id": d.ID, "type": d.Def["type"]})
	if err := a.syncGuardrails(r.Context()); err != nil {
		return err
	}
	writeJSON(w, 200, d.view())
	return nil
}

// guardrailApply runs one guardrail over a text (LiteLLM: /guardrails/apply_guardrail): the answer carries
// the text as the guardrail leaves it; a block is a 400.
func (a *App) guardrailApply(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	var req struct {
		Name      string  `json:"guardrail_name"`
		Text      *string `json:"text"`
		InputType string  `json:"input_type"`
		// A tool_permission guardrail judges tools, not text: tool_name / tool_type name the tool, arguments
		// (an object, or its JSON as a string) make it a tool call.
		ToolName  *string         `json:"tool_name"`
		ToolType  string          `json:"tool_type"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxGuardrailBody)).Decode(&req); err != nil {
		return core.ErrBadRequest("请求体不是合法的 JSON 对象")
	}
	set := a.guard.Load().Only(req.Name)
	if set == nil {
		return core.ErrNotFound("护栏不存在: " + truncate(req.Name, 64) + " (guardrail not found)")
	}
	if set.HasToolAny() {
		if req.ToolName == nil && req.ToolType == "" {
			return paramErr("tool_name", "tool_permission 护栏判定的是工具而不是文本: 请提供 tool_name (以及可选的 tool_type、arguments)")
		}
		ref := guardrail.ToolRef{Type: req.ToolType}
		if req.ToolName != nil {
			ref.Name = *req.ToolName
		}
		if ref.Type == "" {
			ref.Type = "function"
		}
		if args := bytes.TrimSpace(req.Arguments); len(args) > 0 && !bytes.Equal(args, []byte("null")) {
			ref.IsCall, ref.Args = true, string(args)
			var asString string
			if json.Unmarshal(args, &asString) == nil {
				ref.Args = asString
			}
		}
		v := set.CheckToolsAnyStage([]guardrail.ToolRef{ref})
		out := map[string]any{"allowed": v.Allowed(), "tool_name": ref.Name, "tool_type": ref.Type, "checked_arguments": ref.IsCall}
		if !v.Allowed() {
			out["rule_id"], out["message"] = v.Denied[0].RuleID, v.Denied[0].Message
		}
		writeJSON(w, 200, out)
		return nil
	}
	if req.Text == nil {
		return paramErr("text", "缺少 text (仅支持文本)")
	}
	var (
		text string
		v    guardrail.Verdict
	)
	switch req.InputType {
	case "", "request":
		if !set.HasInput() {
			return core.ErrBadRequest("该护栏不作用于请求内容 (mode 不含 pre_call); 请使用 input_type: response")
		}
		text, v = set.CheckInput(r.Context(), *req.Text)
	case "response":
		if !set.HasOutput() {
			return core.ErrBadRequest("该护栏不作用于模型输出 (mode 不含 post_call); 请使用 input_type: request")
		}
		text, v = set.CheckOutput(r.Context(), *req.Text)
	default:
		return paramErr("input_type", "input_type 仅支持 request 或 response")
	}
	if v.Blocked {
		return core.ErrBadRequest(v.Message + " (blocked by guardrail " + truncate(v.Guardrail, 64) + ", category " + truncate(v.Category, 64) + ")")
	}
	writeJSON(w, 200, map[string]any{"response_text": text, "masked": v.Masked})
	return nil
}
