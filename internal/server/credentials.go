package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"stllm/internal/auth"
	"stllm/internal/core"
	"stllm/internal/secure"
)

// Credential store: reusable provider credentials that models reference by name instead of carrying a key
// each (LiteLLM: /credentials and litellm_params.litellm_credential_name). Rotating a provider key is then
// one write, picked up by every model that names the credential — on this replica at once, on the others at
// their next model sync.
//
//	POST   /credentials                    {"credential_name", "credential_values": {"api_key", "api_base", "api_version"}, "credential_info": {...}}
//	GET    /credentials                    list
//	GET    /credentials/by_name/{name}     one
//	PATCH  /credentials/{name}             change values / info (omitted values keep their stored value)
//	DELETE /credentials/{name}             refused while a model references it
//	GET    /credentials/migrate-encryption/check
//
// Every value is encrypted at rest with the gateway's secret key (AES-256-GCM or SM4-GCM, like model keys).
// A secret is never returned by any route: reads list which secret fields are set and echo only the
// non-secret api_base and api_version. Writing requires a global administrator; "os.environ/NAME" references
// follow the rule for models (master key only, never the gateway's own secrets, the variable must be set).
// An api_base is held to the same SSRF policy as an api_base given to /model/new.

type credentialDoc struct {
	Name      string            `json:"name"`
	Info      map[string]any    `json:"info,omitempty"`
	Values    map[string]string `json:"values"` // field -> encrypted value
	CreatedAt time.Time         `json:"created_at"`
	UpdatedAt time.Time         `json:"updated_at"`
	CreatedBy string            `json:"created_by,omitempty"`
	UpdatedBy string            `json:"updated_by,omitempty"`
}

// credentialFields are the values a credential may carry; true marks a secret (never returned).
var credentialFields = map[string]bool{"api_key": true, "api_base": false, "api_version": false}

var credentialNamePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$`)

const maxCredentials = 1000

func (a *App) credentialView(d *credentialDoc, usedBy []string) map[string]any {
	values := map[string]any{}
	secrets := []string{}
	for field, enc := range d.Values {
		if credentialFields[field] {
			secrets = append(secrets, field)
			continue
		}
		if plain, err := a.suite.Decrypt(enc); err == nil {
			values[field] = plain
		}
	}
	sort.Strings(secrets)
	info := d.Info
	if info == nil {
		info = map[string]any{}
	}
	if usedBy == nil {
		usedBy = []string{}
	}
	return map[string]any{
		"credential_name": d.Name, "credential_info": info, "credential_values": values, "secret_fields": secrets,
		"created_at": d.CreatedAt, "updated_at": d.UpdatedAt, "created_by": d.CreatedBy, "updated_by": d.UpdatedBy,
		"used_by": usedBy,
	}
}

// credentialUsers maps credential name -> sorted model names that reference it (config file and database).
func (a *App) credentialUsers() map[string][]string {
	out := map[string][]string{}
	seen := map[string]bool{}
	for _, g := range a.router.Groups() {
		for _, d := range a.router.GroupDeployments(g) {
			if d.CredentialName != "" && !seen[d.CredentialName+"\x00"+d.ModelName] {
				seen[d.CredentialName+"\x00"+d.ModelName] = true
				out[d.CredentialName] = append(out[d.CredentialName], d.ModelName)
			}
		}
	}
	for _, v := range out {
		sort.Strings(v)
	}
	return out
}

// setCredentialValues validates and encrypts the given values into d (an empty string removes a field).
func (a *App) setCredentialValues(d *credentialDoc, values map[string]any, id *auth.Identity) error {
	if d.Values == nil {
		d.Values = map[string]string{}
	}
	for field, v := range values {
		if _, known := credentialFields[field]; !known {
			return paramErr("credential_values", "credential_values 不支持字段 "+truncate(field, 64)+" (可用: api_key, api_base, api_version)")
		}
		if v == nil {
			continue
		}
		val, ok := v.(string)
		if !ok || len(val) > 8192 {
			return paramErr("credential_values", "credential_values."+field+" 必须是字符串")
		}
		val = strings.TrimSpace(val)
		if val == "" {
			delete(d.Values, field)
			continue
		}
		if name, isRef := strings.CutPrefix(val, "os.environ/"); isRef {
			if !id.IsMaster {
				return core.ErrForbidden(core.CodePermissionDenied, "只有主密钥可以在凭据中引用环境变量 (os.environ/...)")
			}
			if !envRefAllowed(name) {
				return core.ErrBadRequest("不允许引用该环境变量: " + name)
			}
			if _, set := os.LookupEnv(name); !set {
				return core.ErrBadRequest("环境变量未设置: " + name + " (environment variable is not set)")
			}
		}
		if a.isSecretRef(val) { // secret manager reference: api_key only, same rules as os.environ/ (see secretrefs.go)
			if field != "api_key" {
				return paramErr("credential_values", "credential_values."+field+" 不支持密钥管理器引用 (仅 api_key)")
			}
			if serr := a.checkSecretRefWrite(context.Background(), val, id, "凭据"); serr != nil {
				return serr
			}
		}
		if field == "api_base" && !a.cfg.Load().General.AllowLoopbackModelEndpoints {
			if err := modelGuard.CheckURL(envRefValue(val)); err != nil {
				return core.ErrBadRequest("api_base 不被允许: " + err.Error())
			}
		}
		enc, err := a.suite.Encrypt(val)
		if err != nil {
			return err
		}
		d.Values[field] = enc
	}
	if d.Values["api_key"] == "" {
		return paramErr("credential_values", "credential_values.api_key 不能为空")
	}
	return nil
}

func (a *App) getCredential(r *http.Request, name string) (*credentialDoc, error) {
	bs, err := a.budgets()
	if err != nil {
		return nil, err
	}
	raw, err := bs.GetDoc(r.Context(), docCredential, name)
	if errors.Is(err, core.ErrStoreNotFound) {
		return nil, core.ErrNotFound("凭据不存在: " + truncate(name, 64) + " (credential not found)")
	}
	if err != nil {
		return nil, err
	}
	var d credentialDoc
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, core.ErrInternal("凭据记录损坏", err)
	}
	return &d, nil
}

func (a *App) putCredential(r *http.Request, d *credentialDoc, create bool) error {
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	body, err := json.Marshal(d)
	if err != nil {
		return err
	}
	if err := bs.PutDoc(r.Context(), docCredential, d.Name, body, create); err != nil {
		return err
	}
	return a.resyncNow(r)
}

func (a *App) credentialNew(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	var req struct {
		Name   string         `json:"credential_name"`
		Info   map[string]any `json:"credential_info"`
		Values map[string]any `json:"credential_values"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		return core.ErrBadRequest("请求体不是合法的 JSON 对象")
	}
	if !credentialNamePattern.MatchString(req.Name) {
		return paramErr("credential_name", "credential_name 只能包含字母、数字和 _ . - , 以字母或数字开头, 长度不超过 64")
	}
	if len(a.runtimeSnap().creds) >= maxCredentials {
		return core.ErrBadRequest(fmt.Sprintf("凭据数量已达上限 %d", maxCredentials))
	}
	now := time.Now().UTC()
	d := &credentialDoc{Name: req.Name, Info: req.Info, CreatedAt: now, UpdatedAt: now, CreatedBy: actor(id), UpdatedBy: actor(id)}
	if err := a.setCredentialValues(d, req.Values, id); err != nil {
		return err
	}
	if err := a.putCredential(r, d, true); err != nil {
		var ce *core.Error
		if errors.As(err, &ce) && ce.Status == http.StatusConflict {
			return core.NewError(http.StatusConflict, core.CodeConflict, "凭据已存在: "+req.Name+" (credential already exists)")
		}
		return err
	}
	a.audit(r, id, "credential.new", "credential", d.Name, map[string]any{"fields": sortedKeys(d.Values)})
	writeJSON(w, 200, map[string]any{"success": true, "message": "Credential created successfully", "credential": a.credentialView(d, nil)})
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (a *App) credentialList(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	docs, err := bs.ListDocs(r.Context(), docCredential)
	if err != nil {
		return err
	}
	users := a.credentialUsers()
	out := make([]any, 0, len(docs))
	for _, raw := range docs {
		var d credentialDoc
		if json.Unmarshal(raw, &d) == nil && d.Name != "" {
			out = append(out, a.credentialView(&d, users[d.Name]))
		}
	}
	writeJSON(w, 200, map[string]any{"success": true, "credentials": out})
	return nil
}

func (a *App) credentialGet(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	d, err := a.getCredential(r, r.PathValue("name"))
	if err != nil {
		return err
	}
	writeJSON(w, 200, a.credentialView(d, a.credentialUsers()[d.Name]))
	return nil
}

func (a *App) credentialUpdate(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	var req struct {
		Info   map[string]any `json:"credential_info"`
		Values map[string]any `json:"credential_values"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		return core.ErrBadRequest("请求体不是合法的 JSON 对象")
	}
	d, err := a.getCredential(r, r.PathValue("name"))
	if err != nil {
		return err
	}
	if req.Info != nil {
		d.Info = req.Info
	}
	if err := a.setCredentialValues(d, req.Values, id); err != nil {
		return err
	}
	d.UpdatedAt, d.UpdatedBy = time.Now().UTC(), actor(id)
	if err := a.putCredential(r, d, false); err != nil {
		return err
	}
	a.audit(r, id, "credential.update", "credential", d.Name, map[string]any{"fields": sortedKeys(req.Values)})
	writeJSON(w, 200, map[string]any{"success": true, "message": "Credential updated successfully", "credential": a.credentialView(d, a.credentialUsers()[d.Name])})
	return nil
}

func (a *App) credentialDelete(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	name := r.PathValue("name")
	if _, err := a.getCredential(r, name); err != nil {
		return err
	}
	// Models that name the credential would stop being served: refuse, the operator detaches them first.
	// Database models are checked in the store (another replica may have added one a moment ago).
	users := a.credentialUsers()[name]
	recs, err := a.store.ListModels(r.Context())
	if err != nil {
		return err
	}
	for i := range recs {
		if credentialNameOf(recs[i].Params) == name {
			users = append(users, recs[i].ModelName)
		}
	}
	if len(users) > 0 {
		sort.Strings(users)
		return core.NewError(http.StatusConflict, core.CodeConflict,
			"凭据仍被模型引用, 不能删除: "+truncate(strings.Join(dedupe(users), ", "), 300)+" (credential is still referenced by models)")
	}
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	if err := bs.DeleteDoc(r.Context(), docCredential, name); err != nil {
		return err
	}
	a.audit(r, id, "credential.delete", "credential", name, nil)
	if err := a.resyncNow(r); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"success": true, "message": "Credential deleted successfully"})
	return nil
}

func dedupe(sorted []string) []string {
	out := sorted[:0]
	for i, s := range sorted {
		if i == 0 || s != sorted[i-1] {
			out = append(out, s)
		}
	}
	return out
}

// credentialNameOf reads the credential reference of stored model params (either spelling).
func credentialNameOf(params map[string]any) string {
	for _, k := range [...]string{"credential_name", "litellm_credential_name"} {
		if s, _ := params[k].(string); s != "" {
			return s
		}
	}
	return ""
}

// resolveCredentials fills in the credentials of the deployments that name one. A deployment whose credential
// is missing, cannot be decrypted or leaves it without an endpoint is left out (and logged): the gateway never
// calls a provider with an empty or stale key. Deployments are immutable, so a resolved one is a copy.
func (a *App) resolveCredentials(deps []*core.Deployment, snap *runtimeSnapshot) []*core.Deployment {
	out := deps[:0:0]
	for _, d := range deps {
		if d.CredentialName == "" {
			out = append(out, d)
			continue
		}
		c := snap.creds[d.CredentialName]
		if c == nil {
			a.log.Warn("模型引用的凭据不存在, 已跳过该部署", "model", d.ModelName, "deployment", d.ID, "credential", d.CredentialName)
			continue
		}
		cp := *d
		ok := true
		for field, enc := range c.Values {
			plain, err := a.suite.Decrypt(enc)
			if err != nil {
				a.log.Warn("凭据无法解密 (secret_key 是否变更?), 已跳过该部署", "model", d.ModelName, "credential", d.CredentialName, "field", field)
				ok = false
				break
			}
			if name, isRef := strings.CutPrefix(plain, "os.environ/"); isRef {
				if _, set := os.LookupEnv(name); !set {
					a.log.Warn("凭据引用的环境变量未设置, 已跳过该部署", "model", d.ModelName, "credential", d.CredentialName, "env", name)
					ok = false
					break
				}
			}
			plain = envRefValue(plain)
			if field == "api_key" && a.isSecretRef(plain) {
				v, rerr := a.resolveSecretRef(context.Background(), plain)
				if rerr != nil {
					a.log.Warn("凭据引用的密钥无法解析, 已跳过该部署", "model", d.ModelName, "credential", d.CredentialName, "err", rerr)
					ok = false
					break
				}
				plain = v
			}
			switch field {
			case "api_key":
				cp.APIKey = plain
			case "api_base":
				cp.APIBase = strings.TrimRight(plain, "/")
				// The endpoint now comes from the management API: re-check every outbound connection.
				cp.Guarded = cp.Guarded || !a.cfg.Load().General.AllowLoopbackModelEndpoints
			case "api_version":
				cp.APIVersion = plain
			}
		}
		if !ok {
			continue
		}
		if cp.APIKey == "" || !(strings.HasPrefix(cp.APIBase, "http://") || strings.HasPrefix(cp.APIBase, "https://")) {
			a.log.Warn("凭据未提供可用的 api_key / api_base, 已跳过该部署", "model", d.ModelName, "credential", d.CredentialName)
			continue
		}
		out = append(out, &cp)
	}
	return out
}

// credentialEncryptionCheck serves GET /credentials/migrate-encryption/check: a scan of every stored provider
// secret (credential values and the api_key of database models). residual_legacy counts values stored without
// the encryption envelope; total_undecryptable counts values the current secret key cannot decrypt (written
// under another secret_key or crypto suite).
func (a *App) credentialEncryptionCheck(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	docs, err := bs.ListDocs(r.Context(), docCredential)
	if err != nil {
		return err
	}
	recs, err := a.store.ListModels(r.Context())
	if err != nil {
		return err
	}
	scanned, legacy, bad := 0, 0, 0
	check := func(v string) {
		if v == "" {
			return
		}
		scanned++
		if !secure.IsEncrypted(v) {
			legacy++
			return
		}
		if _, err := a.suite.Decrypt(v); err != nil {
			bad++
		}
	}
	for _, raw := range docs {
		var d credentialDoc
		if json.Unmarshal(raw, &d) != nil {
			continue
		}
		for _, v := range d.Values {
			check(v)
		}
	}
	for i := range recs {
		if v, _ := recs[i].Params["api_key"].(string); v != "" {
			check(v)
		}
	}
	writeJSON(w, 200, map[string]any{
		"status": "success",
		"report": map[string]any{"total_scanned": scanned, "residual_legacy": legacy, "total_undecryptable": bad, "crypto_suite": a.suite.Name()},
	})
	return nil
}
