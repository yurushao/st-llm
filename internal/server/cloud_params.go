package server

import (
	"context"
	"os"
	"strings"
	"time"

	"stllm/internal/auth"
	"stllm/internal/config"
	"stllm/internal/convert"
	"stllm/internal/core"
	"stllm/internal/provider"
)

// Cloud credentials of runtime-defined models (vertex_credentials, aws_access_key_id, aws_secret_access_key,
// aws_session_token) are handled like api_key: encrypted at rest, never returned by any endpoint, and
// "os.environ/NAME" references are reserved to the master key.

func isSecretCloudParam(k string) bool {
	for _, f := range config.SecretCloudParams {
		if f == k {
			return true
		}
	}
	return false
}

func cloudParamPtrs(p *config.ModelParams) map[string]*string {
	return map[string]*string{
		"aws_access_key_id": &p.AWSAccessKeyID, "aws_secret_access_key": &p.AWSSecretKey, "aws_session_token": &p.AWSSessionToken,
	}
}

// openCloudParams replaces the stored cloud credential fields of p with their usable values (decrypted,
// environment references resolved) and returns, per field, the value to store (plaintext or the reference
// itself). id is the caller of a write (nil when a stored model is loaded): references are validated then.
func (a *App) openCloudParams(p *config.ModelParams, id *auth.Identity) (map[string]string, *core.Error) {
	store := map[string]string{}
	open := func(field, stored string) (string, *core.Error) {
		if stored == "" {
			return "", nil
		}
		plain, err := a.suite.Decrypt(stored)
		if err != nil {
			return "", core.ErrBadRequest(field + " 无法解密 (secret_key 是否变更?)")
		}
		store[field] = plain
		name, isRef := strings.CutPrefix(plain, "os.environ/")
		if !isRef {
			return plain, nil
		}
		if id != nil {
			if !id.IsMaster {
				return "", core.ErrForbidden(core.CodePermissionDenied, "只有主密钥可以在模型配置中引用环境变量 (os.environ/...)")
			}
			if !envRefAllowed(name) {
				return "", core.ErrBadRequest("不允许引用该环境变量: " + name)
			}
		}
		if _, set := os.LookupEnv(name); !set || !envRefAllowed(name) {
			return "", core.ErrBadRequest("环境变量未设置: " + name + " (environment variable is not set)")
		}
		return os.Getenv(name), nil
	}
	creds, cerr := open("vertex_credentials", string(p.VertexCredentials))
	if cerr != nil {
		return nil, cerr
	}
	p.VertexCredentials = config.CredentialJSON(creds)
	for field, ptr := range cloudParamPtrs(p) {
		v, verr := open(field, *ptr)
		if verr != nil {
			return nil, verr
		}
		*ptr = v
	}
	return store, nil
}

// sealCloudParams writes the cloud credentials back into the record's params, encrypted.
func (a *App) sealCloudParams(params map[string]any, plain map[string]string) error {
	for field, v := range plain {
		enc, err := a.suite.Encrypt(v)
		if err != nil {
			return err
		}
		params[field] = enc
	}
	return nil
}

// checkCloudDeployment refuses a runtime-defined cloud model that could only work with the gateway process's
// own cloud identity (environment credentials, metadata server): that identity is reserved to the
// configuration file, a model added through the API must carry its own credential.
func checkCloudDeployment(d *core.Deployment) *core.Error {
	c := d.Cloud
	if c == nil {
		return nil
	}
	switch {
	case c.VertexProject != "":
		if c.VertexCredentials == "" {
			return core.ErrBadRequest("vertex_ai 模型需要 vertex_credentials (服务账号密钥 JSON); 使用网关自身身份 (元数据服务 / GOOGLE_APPLICATION_CREDENTIALS) 的模型只能在配置文件中定义")
		}
		if err := provider.ValidateServiceAccount(c.VertexCredentials); err != nil {
			return core.ErrBadRequest("vertex_credentials 无效: " + err.Error())
		}
	case c.AWSRegion != "":
		if d.APIKey == "" && (c.AWSAccessKeyID == "" || c.AWSSecretKey == "") {
			return core.ErrBadRequest("bedrock 模型需要 aws_access_key_id / aws_secret_access_key 或 api_key (Bedrock API Key); 使用网关进程环境变量凭证的模型只能在配置文件中定义")
		}
	}
	return nil
}

// upstreamCountTokens answers /v1/messages/count_tokens with the provider's own tokenizer when the model is
// served by a Gemini deployment (Gemini API / Vertex AI countTokens). ok is false when the estimate must be
// used instead: another provider, no access, or the upstream call failed. stop is true when the request was
// already answered (rate limited).
func (st *state) upstreamCountTokens() (n int64, ok, stop bool) {
	model, _ := st.body["model"].(string)
	if model == "" {
		return 0, false, false
	}
	if target, isAlias := st.id.ResolveAlias(model); isAlias {
		model = target
	}
	group, ok := st.a.router.Resolve(model)
	if !ok || st.a.auth.CheckModel(st.id, model, group) != nil {
		return 0, false, false
	}
	admit := st.residencyFilter(nil)
	var dep *core.Deployment
	for _, d := range st.a.router.GroupDeployments(group) {
		if d.Format == core.FormatGemini && !d.Blocked && !strings.Contains(d.UpstreamModel, "*") && admit(d) {
			dep = d
			break
		}
	}
	if dep == nil {
		return 0, false, false
	}
	oa, err := convert.AnthropicToOpenAIRequest(st.body)
	if err != nil {
		return 0, false, false
	}
	st.model, st.group = model, group
	if !st.rateLimit() { // counts against the caller's request limits like any upstream call; answered on refusal
		return 0, false, true
	}
	if st.ticket != nil {
		defer st.ticket.Release(0)
	}
	ctx, cancel := context.WithTimeout(st.r.Context(), 15*time.Second)
	defer cancel()
	n, served, cerr := st.a.upstream.CountTokens(ctx, dep, dep.UpstreamModel, oa)
	if !served || cerr != nil {
		return 0, false, false
	}
	return n, true, false
}
