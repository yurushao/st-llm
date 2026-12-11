package provider

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"stllm/internal/convert"
	"stllm/internal/core"
)

// ---- IBM watsonx.ai ----
//
// Authentication is an IBM Cloud IAM access token obtained from the deployment's API key
// (https://cloud.ibm.com/apidocs/iam-identity-token-api: POST /identity/token with
// grant_type=urn:ibm:params:oauth:grant-type:apikey&apikey=…; the answer carries access_token and expires_in).
// Tokens are cached per API key and refreshed five minutes before they expire; concurrent requests share one
// exchange. A 401 for a token the gateway sent drops it, so the next attempt fetches a fresh one.
//
// The IAM endpoint is https://iam.cloud.ibm.com/identity/token; STLLM_WATSONX_IAM_URL (an operator setting of
// the gateway process, never a request or deployment parameter) replaces it for IBM Cloud Pak / test setups.
// The form encoding of the token request follows the IAM API reference's field list; its literal curl example
// could not be opened when this was written.

const (
	watsonxDefaultIAM     = "https://iam.cloud.ibm.com/identity/token"
	watsonxDefaultVersion = "2023-10-25" // the version date the API reference uses in its examples
	watsonxTokenSkew      = 5 * time.Minute
)

type watsonxToken struct {
	value   string
	expires time.Time
}

type watsonxTokens struct {
	mu     sync.Mutex
	tokens map[[32]byte]watsonxToken
	flight map[[32]byte]chan struct{}
}

var watsonxCache = &watsonxTokens{tokens: map[[32]byte]watsonxToken{}, flight: map[[32]byte]chan struct{}{}}

func watsonxIAMURL() string {
	if v := strings.TrimSpace(os.Getenv("STLLM_WATSONX_IAM_URL")); v != "" {
		return v
	}
	return watsonxDefaultIAM
}

// watsonxAccessToken returns a cached IAM token for the deployment's API key, exchanging the key when needed.
func (c *Client) watsonxAccessToken(ctx context.Context, dep *core.Deployment) (string, error) {
	if dep.APIKey == "" {
		e := core.NewError(http.StatusUnauthorized, core.CodeInvalidAPIKey, prefix(dep.Provider)+"watsonx 部署缺少 api_key (IBM Cloud API Key)")
		e.Provider, e.Upstream = dep.Provider, true
		return "", e
	}
	iam := watsonxIAMURL()
	key := sha256.Sum256([]byte(iam + "\x00" + dep.APIKey))
	wc := watsonxCache
	for {
		wc.mu.Lock()
		if t, ok := wc.tokens[key]; ok && time.Until(t.expires) > watsonxTokenSkew {
			wc.mu.Unlock()
			return t.value, nil
		}
		if wait, busy := wc.flight[key]; busy {
			wc.mu.Unlock()
			select {
			case <-wait:
				continue
			case <-ctx.Done():
				return "", ctxError(dep.Provider, ctx.Err())
			}
		}
		done := make(chan struct{})
		wc.flight[key] = done
		wc.mu.Unlock()
		tok, exp, err := c.watsonxExchange(ctx, dep, iam)
		wc.mu.Lock()
		delete(wc.flight, key)
		if err == nil {
			if len(wc.tokens) >= 256 { // bounded: drop everything rather than track ages
				clear(wc.tokens)
			}
			wc.tokens[key] = watsonxToken{tok, exp}
		}
		wc.mu.Unlock()
		close(done)
		return tok, err
	}
}

func watsonxForget(dep *core.Deployment, token string) {
	key := sha256.Sum256([]byte(watsonxIAMURL() + "\x00" + dep.APIKey))
	watsonxCache.mu.Lock()
	if t, ok := watsonxCache.tokens[key]; ok && t.value == token {
		delete(watsonxCache.tokens, key)
	}
	watsonxCache.mu.Unlock()
}

func (c *Client) watsonxExchange(ctx context.Context, dep *core.Deployment, iam string) (string, time.Time, error) {
	fail := func(status int, code, msg string, cause error) (string, time.Time, error) {
		e := core.NewError(status, code, prefix(dep.Provider)+msg)
		e.Provider, e.Upstream, e.Cause = dep.Provider, true, redactErr(cause, dep.APIKey)
		return "", time.Time{}, e
	}
	tr, terr := c.transport(dep)
	if terr != nil {
		return fail(http.StatusBadGateway, core.CodeUpstreamError, "出站代理地址无效", terr)
	}
	form := url.Values{"grant_type": {"urn:ibm:params:oauth:grant-type:apikey"}, "apikey": {dep.APIKey}}
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, iam, strings.NewReader(form.Encode()))
	if err != nil {
		return fail(http.StatusBadGateway, core.CodeUpstreamError, "IAM 地址无效", nil)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.opts.UserAgent)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return "", time.Time{}, transportError(ctx, dep, rctx.Err() == context.DeadlineExceeded && ctx.Err() == nil, err, phaseConnect)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		var ed struct {
			ErrorMessage string `json:"errorMessage"`
			ErrorCode    string `json:"errorCode"`
		}
		_ = json.Unmarshal(body, &ed)
		msg := "IAM 令牌换取失败 (HTTP " + http.StatusText(resp.StatusCode) + ")"
		if ed.ErrorCode != "" {
			msg += ": " + ed.ErrorCode + " " + redact(truncateUTF8(ed.ErrorMessage, 200), dep.APIKey)
		}
		switch {
		case resp.StatusCode == http.StatusBadRequest, resp.StatusCode == http.StatusUnauthorized, resp.StatusCode == http.StatusForbidden:
			return fail(http.StatusUnauthorized, core.CodeInvalidAPIKey, msg, nil) // a rejected API key
		case resp.StatusCode == http.StatusTooManyRequests:
			return fail(http.StatusTooManyRequests, core.CodeRateLimited, msg, nil)
		}
		return fail(http.StatusBadGateway, core.CodeUpstreamError, msg, nil)
	}
	var tok struct {
		AccessToken string  `json:"access_token"`
		ExpiresIn   float64 `json:"expires_in"`
		Expiration  float64 `json:"expiration"`
	}
	if json.Unmarshal(body, &tok) != nil || tok.AccessToken == "" {
		return fail(http.StatusBadGateway, core.CodeUpstreamError, "IAM 返回了无法解析的令牌响应", nil)
	}
	exp := time.Now().Add(time.Hour)
	switch {
	case tok.ExpiresIn > 0:
		exp = time.Now().Add(time.Duration(tok.ExpiresIn) * time.Second)
	case tok.Expiration > 0:
		exp = time.Unix(int64(tok.Expiration), 0)
	}
	return tok.AccessToken, exp, nil
}

// watsonxCall authenticates with the IAM token and reads watsonx's {"errors":[{"code","message"}]} documents.
func (c *Client) watsonxCall(dep *core.Deployment, target string) *nativeCall {
	sent := ""
	return &nativeCall{
		url: target,
		prepare: func(ctx context.Context, req *http.Request) error {
			tok, err := c.watsonxAccessToken(ctx, dep)
			if err != nil {
				return err
			}
			sent = tok
			req.Header.Set("Authorization", "Bearer "+tok)
			return nil
		},
		classify: func(ce *core.Error, status int, _ http.Header, body []byte) *core.Error {
			var ed struct {
				Errors []struct {
					Code    string `json:"code"`
					Message string `json:"message"`
				} `json:"errors"`
			}
			if json.Unmarshal(body, &ed) == nil && len(ed.Errors) > 0 && ed.Errors[0].Message != "" {
				nc := ClassifyError(dep.Provider, status, nil, marshalBody(map[string]any{"error": map[string]any{
					"message": ed.Errors[0].Message, "code": ed.Errors[0].Code}}))
				nc.RetryAfter = ce.RetryAfter
				ce = nc
			}
			if status == http.StatusUnauthorized && sent != "" {
				watsonxForget(dep, sent)
			}
			ce.Message = redact(redact(ce.Message, sent), dep.APIKey)
			return ce
		},
	}
}

func watsonxURL(dep *core.Deployment, path string) (string, *core.Error) {
	base, query, err := adapterBase(dep)
	if err != nil {
		return "", err
	}
	if !hasQueryKey(query, "version") {
		version := dep.APIVersion
		if version == "" {
			version = watsonxDefaultVersion
		}
		if query != "" {
			query += "&"
		}
		query += "version=" + url.QueryEscape(version)
	}
	return addQuery(base+path, query), nil
}

func watsonxChat(c *Client, ctx context.Context, dep *core.Deployment, call Call, model string) (*Response, error) {
	body, berr := decodeBody(dep, call.Body)
	if berr != nil {
		return nil, berr
	}
	wbody, err := convert.OpenAIToWatsonxChat(body, model)
	if err != nil {
		return nil, convertErr(dep, err)
	}
	path := "/ml/v1/text/chat"
	if call.Stream {
		path = "/ml/v1/text/chat_stream"
	}
	target, uerr := watsonxURL(dep, path)
	if uerr != nil {
		return nil, uerr
	}
	resp, derr := c.Do(ctx, dep, Call{Endpoint: call.Endpoint, Model: model, Body: marshalBody(wbody), Stream: call.Stream, native: c.watsonxCall(dep, target)})
	if derr != nil {
		return nil, derr
	}
	return finishChat(dep, resp, call, body, model, convert.WatsonxToOpenAIChat, convert.WatsonxToOpenAIStream)
}

func watsonxEmbed(c *Client, ctx context.Context, dep *core.Deployment, call Call, model string) (*Response, error) {
	body, berr := decodeBody(dep, call.Body)
	if berr != nil {
		return nil, berr
	}
	raw, err := convert.OpenAIToWatsonxEmbed(body, model)
	if err != nil {
		return nil, convertErr(dep, err)
	}
	target, uerr := watsonxURL(dep, "/ml/v1/text/embeddings")
	if uerr != nil {
		return nil, uerr
	}
	resp, derr := c.Do(ctx, dep, Call{Endpoint: call.Endpoint, Model: model, Body: raw, native: c.watsonxCall(dep, target)})
	if derr != nil {
		return nil, derr
	}
	out, cerr := convert.WatsonxEmbedResponse(resp.Body, model, body["encoding_format"] == "base64")
	if cerr != nil {
		return nil, convertErr(dep, cerr)
	}
	resp.Body, resp.ContentType = out, "application/json"
	return resp, nil
}

// ---- Replicate ----
//
// POST /v1/models/{owner}/{name}/predictions (official models) or POST /v1/predictions with "version"
// ("owner/name:version" or a bare version id), "Prefer: wait" so that a quick prediction is answered in the
// same request, then GET /v1/predictions/{id} until the prediction is terminal. The poll URL is built from the
// prediction id and the deployment's own api_base: URLs found in the response are never followed, so the
// provider credential cannot be sent to a host the response names.
//
// A stream request is served by running the prediction to its end and replaying the answer as one stream
// (Replicate's own SSE stream lives on a different host and is not used).

const (
	replicateMaxPollBody = 8 << 20
	replicatePollMin     = 500 * time.Millisecond
	replicatePollMax     = 3 * time.Second
)

func replicateChat(c *Client, ctx context.Context, dep *core.Deployment, call Call, model string) (*Response, error) {
	body, berr := decodeBody(dep, call.Body)
	if berr != nil {
		return nil, berr
	}
	input, err := convert.OpenAIToReplicateInput(body)
	if err != nil {
		return nil, convertErr(dep, err)
	}
	base, query, uerr := adapterBase(dep)
	if uerr != nil {
		return nil, uerr
	}
	req := map[string]any{"input": input}
	target := base + "/predictions"
	owner, name, isModel := strings.Cut(model, "/")
	switch {
	case strings.Contains(model, ":") || !isModel:
		req["version"] = model
	case owner == "" || name == "" || strings.Contains(name, "/"):
		e := core.ErrBadRequest("Replicate 模型名应为 owner/name 或 owner/name:version")
		e.Provider = dep.Provider
		return nil, e
	default:
		target = base + "/models/" + url.PathEscape(owner) + "/" + url.PathEscape(name) + "/predictions"
	}
	// The whole prediction (create + polling) runs under the deployment's timeout, like any non-stream call.
	if dep.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, dep.Timeout)
		defer cancel()
	}
	resp, derr := c.Do(ctx, dep, Call{Endpoint: call.Endpoint, Model: model, Body: marshalBody(req),
		native: plainCall(addQuery(target, query), map[string]string{"Prefer": "wait"})})
	if derr != nil {
		return nil, derr
	}
	pred, perr := convert.ParseReplicatePrediction(resp.Body)
	if perr != nil {
		return nil, convertErr(dep, perr)
	}
	wait := replicatePollMin
	for !pred.Terminal() {
		if !replicateIDOK(pred.ID) {
			return nil, convertErr(dep, core.NewError(http.StatusBadGateway, core.CodeUpstreamError, "Replicate 返回了无效的 prediction id"))
		}
		select {
		case <-ctx.Done():
			if ctx.Err() == context.DeadlineExceeded {
				return nil, timeoutError(dep.Provider, "上游响应超时（等待 prediction 完成）", ctx.Err())
			}
			return nil, ctxError(dep.Provider, ctx.Err())
		case <-time.After(wait):
		}
		wait = min(wait*2, replicatePollMax)
		poll, gerr := c.Do(ctx, dep, Call{Endpoint: call.Endpoint, Model: model, Method: http.MethodGet,
			native: plainCall(addQuery(base+"/predictions/"+pred.ID, query), nil)})
		if gerr != nil {
			return nil, gerr
		}
		if len(poll.Body) > replicateMaxPollBody {
			return nil, convertErr(dep, core.NewError(http.StatusBadGateway, core.CodeUpstreamError, "上游响应体超过大小上限"))
		}
		if pred, perr = convert.ParseReplicatePrediction(poll.Body); perr != nil {
			return nil, convertErr(dep, perr)
		}
		resp = poll
	}
	return finishChat(dep, resp, call, body, model, func(_ []byte, m string) ([]byte, error) { return pred.ToOpenAI(m) }, nil)
}

func replicateIDOK(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for i := 0; i < len(id); i++ {
		ch := id[i]
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '_' || ch == '-') {
			return false
		}
	}
	return true
}

// ---- Amazon SageMaker ----
//
// POST https://runtime.sagemaker.{region}.amazonaws.com/endpoints/{EndpointName}/invocations, SigV4
// (https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_runtime_InvokeEndpoint.html). The body is
// whatever the endpoint's container takes. Two payload templates, chosen by the deployment's
// extra_body.sagemaker_payload (a deployment setting; the same field in a client request is ignored):
//
//	messages (default)  the OpenAI chat body without "model" — the "Messages API" that TGI, LMI and JumpStart
//	                    chat containers accept on /invocations; the answer is an OpenAI chat.completion
//	tgi                 {"inputs": <prompt>, "parameters": {...}} -> [{"generated_text": ...}]
//
// Optional deployment extra_body fields set the routing headers: sagemaker_inference_component,
// sagemaker_target_variant, sagemaker_target_model, sagemaker_custom_attributes.
// InvokeEndpointWithResponseStream is not used: a stream request is answered by replaying the complete answer.
// The SigV4 signing name "sagemaker" is the one AWS SDKs use; it is not stated on the API reference page.

const sagemakerService = "sagemaker"

var sagemakerHeaderFields = map[string]string{
	"sagemaker_inference_component": "X-Amzn-SageMaker-Inference-Component",
	"sagemaker_target_variant":      "X-Amzn-SageMaker-Target-Variant",
	"sagemaker_target_model":        "X-Amzn-SageMaker-Target-Model",
	"sagemaker_custom_attributes":   "X-Amzn-SageMaker-Custom-Attributes",
}

func sagemakerChat(c *Client, ctx context.Context, dep *core.Deployment, call Call, model string) (*Response, error) {
	if dep.Cloud == nil || dep.Cloud.AWSRegion == "" {
		return nil, awsConfigError(dep, "部署缺少 aws_region_name")
	}
	body, berr := decodeBody(dep, call.Body)
	if berr != nil {
		return nil, berr
	}
	// Deployment settings come from the deployment, never from the client's body.
	payload, _ := dep.ExtraBody["sagemaker_payload"].(string)
	headers := map[string]string{}
	for field, header := range sagemakerHeaderFields {
		if v, ok := dep.ExtraBody[field].(string); ok && v != "" && validHeaderValue(v) && len(v) <= 1024 {
			headers[header] = v
		}
		delete(body, field)
	}
	delete(body, "sagemaker_payload")
	var raw []byte
	one := convert.PassOpenAIChat
	switch payload {
	case "", "messages":
		out := make(map[string]any, len(body))
		for k, v := range body {
			out[k] = v
		}
		delete(out, "model")
		delete(out, "stream")
		delete(out, "stream_options")
		raw = marshalBody(out)
	case "tgi":
		var err error
		if raw, err = convert.OpenAIToTGI(body); err != nil {
			return nil, convertErr(dep, err)
		}
		one = convert.TGIToOpenAI
	default:
		e := core.NewError(http.StatusBadRequest, core.CodeInvalidRequest, prefix(dep.Provider)+"sagemaker_payload 只支持 messages 或 tgi")
		e.Provider = dep.Provider
		return nil, e
	}
	base, query, uerr := adapterBase(dep)
	if uerr != nil {
		return nil, uerr
	}
	target := addQuery(base+"/endpoints/"+awsURIEncode(model, true)+"/invocations", query)
	secrets := bedrockSecrets(dep)
	nc := &nativeCall{
		url:      target,
		classify: awsClassify(dep.Provider, secrets),
		prepare: func(_ context.Context, req *http.Request) error {
			h := req.Header
			h.Set("Accept", "application/json")
			for k, v := range headers {
				h.Set(k, v)
			}
			cl := dep.Cloud
			cred := awsCredentials{AccessKeyID: cl.AWSAccessKeyID, SecretKey: cl.AWSSecretKey, SessionToken: cl.AWSSessionToken}
			if cred.AccessKeyID == "" && cl.Ambient {
				cred = awsCredentials{AccessKeyID: os.Getenv("AWS_ACCESS_KEY_ID"), SecretKey: os.Getenv("AWS_SECRET_ACCESS_KEY"), SessionToken: os.Getenv("AWS_SESSION_TOKEN")}
			}
			if cred.AccessKeyID == "" || cred.SecretKey == "" {
				return awsConfigError(dep, "未找到 AWS 凭证: 请配置 aws_access_key_id / aws_secret_access_key (配置文件中的部署也可使用 AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY 环境变量)")
			}
			h.Del("Authorization")
			signAWSRequest(req, raw, cred, cl.AWSRegion, sagemakerService, time.Now())
			return nil
		},
	}
	resp, derr := c.Do(ctx, dep, Call{Endpoint: call.Endpoint, Model: model, Body: raw, native: nc})
	if derr != nil {
		return nil, derr
	}
	resp.Body = bytes.TrimSpace(resp.Body)
	return finishChat(dep, resp, call, body, model, one, nil)
}
