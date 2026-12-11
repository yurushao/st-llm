package provider

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"stllm/internal/convert"
	"stllm/internal/core"
)

// Native cloud adapters: Google Gemini (Gemini API and Vertex AI), Claude on Vertex AI, AWS Bedrock.
//
// The gateway pipeline keeps speaking its two pivot formats. A deployment with Format "gemini" or "bedrock"
// receives an OpenAI-format body like any OpenAI-compatible upstream; this layer translates it to the vendor's
// request (package convert), sends it with the vendor's authentication, and translates the answer back, so that
// usage extraction, cost, guardrails, the response cache, the /v1/messages and /v1/responses bridges and router
// retries / fallbacks across mixed-format model groups work without knowing about the vendor format.
// Claude on Vertex AI (rawPredict) and on Bedrock (InvokeModel) keep Format "anthropic": the body is an
// Anthropic Messages body with the vendor's small differences, and the response passes through.

// nativeCall carries what an adapter decided for one upstream request (see Call.native).
type nativeCall struct {
	url string
	// prepare authenticates the request; it runs after every other header is set.
	prepare func(ctx context.Context, req *http.Request) error
	// classify refines the generic error classification with the vendor's error vocabulary.
	classify func(ce *core.Error, status int, h http.Header, body []byte) *core.Error
	// stream wraps the response body when it is not SSE (nil = SSE).
	stream func(body io.ReadCloser, idle time.Duration, cancel context.CancelFunc, parent context.Context) core.Stream
}

func isVertex(dep *core.Deployment) bool { return dep.Cloud != nil && dep.Cloud.VertexProject != "" }

// isBedrock: AWS credentials on a deployment mean Bedrock, except for a SageMaker deployment (adapter_more.go),
// which carries them too and must never be treated as a Bedrock one (native calls, /bedrock pass-through).
func isBedrock(dep *core.Deployment) bool {
	return dep.Cloud != nil && dep.Cloud.AWSRegion != "" && dep.Provider != "sagemaker"
}

// isNative reports whether a deployment is served by a native adapter.
func isNative(dep *core.Deployment) bool {
	switch dep.Format {
	case core.FormatGemini, core.FormatBedrock:
		return true
	case core.FormatAnthropic:
		return isVertex(dep) || isBedrock(dep)
	}
	return false
}

func unsupportedEndpoint(dep *core.Deployment, endpoint string) *core.Error {
	e := core.NewError(http.StatusBadRequest, core.CodeInvalidRequest, prefix(dep.Provider)+"该部署（format="+dep.Format+"）不支持接口 "+endpoint)
	e.Provider, e.Upstream = dep.Provider, true
	return e
}

func (c *Client) doNative(ctx context.Context, dep *core.Deployment, call Call, model string) (*Response, error) {
	if call.Method != "" && call.Method != http.MethodPost || call.Path != "" || call.BodyReader != nil || call.RawBody {
		return nil, unsupportedEndpoint(dep, call.Endpoint)
	}
	switch {
	case dep.Format == core.FormatGemini:
		switch call.Endpoint {
		case core.EndpointChat:
			return c.geminiChat(ctx, dep, call, model)
		case core.EndpointEmbeddings:
			return c.geminiEmbed(ctx, dep, call, model)
		}
	case dep.Format == core.FormatBedrock:
		if !isBedrock(dep) {
			return nil, awsConfigError(dep, "部署缺少 aws_region_name")
		}
		switch call.Endpoint {
		case core.EndpointChat:
			return c.bedrockConverse(ctx, dep, call, model)
		case core.EndpointEmbeddings:
			return c.bedrockEmbed(ctx, dep, call, model)
		}
	case dep.Format == core.FormatAnthropic && call.Endpoint == core.EndpointMessages:
		if isVertex(dep) {
			return c.vertexAnthropic(ctx, dep, call, model)
		}
		return c.bedrockAnthropic(ctx, dep, call, model)
	}
	return nil, unsupportedEndpoint(dep, call.Endpoint)
}

// decodeBody parses a JSON request body the way the gateway does (numbers kept as json.Number).
func decodeBody(dep *core.Deployment, raw []byte) (map[string]any, *core.Error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil || m == nil {
		e := core.ErrBadRequest("请求体不是合法的 JSON 对象")
		e.Provider = dep.Provider
		return nil, e
	}
	return m, nil
}

func marshalBody(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if enc.Encode(v) != nil {
		return nil
	}
	b := buf.Bytes()
	return b[:len(b)-1]
}

// wantsStreamUsage reads stream_options.include_usage of an OpenAI-format request.
func wantsStreamUsage(body map[string]any) bool {
	so, _ := body["stream_options"].(map[string]any)
	inc, _ := so["include_usage"].(bool)
	return inc
}

func convertErr(dep *core.Deployment, err error) *core.Error {
	e := core.AsError(err)
	if e.Provider == "" {
		c := *e
		c.Provider = dep.Provider
		return &c
	}
	return e
}

// baseAndQuery splits a deployment's api_base into the base URL without trailing slash and its query string.
func baseAndQuery(dep *core.Deployment) (base, query string, err *core.Error) {
	base = dep.APIBase
	if i := strings.IndexByte(base, '#'); i >= 0 {
		base = base[:i]
	}
	if i := strings.IndexByte(base, '?'); i >= 0 {
		base, query = base[:i], base[i+1:]
	}
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	lower := strings.ToLower(base)
	if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
		e := core.NewError(http.StatusBadGateway, core.CodeUpstreamError, prefix(dep.Provider)+"部署未配置有效的 api_base（需以 http:// 或 https:// 开头）")
		e.Provider, e.Upstream = dep.Provider, true
		return "", "", e
	}
	return base, query, nil
}

func addQuery(u, query string) string {
	if query == "" {
		return u
	}
	if strings.Contains(u, "?") {
		return u + "&" + query
	}
	return u + "?" + query
}

// hasHeader reports whether the deployment's admin-configured headers set the named header.
func hasHeader(dep *core.Deployment, name string) bool {
	for k := range dep.Headers {
		if strings.EqualFold(strings.TrimSpace(k), name) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------------------------
// Google: Gemini API and Vertex AI
// ---------------------------------------------------------------------------------------------

var geminiVersions = []string{"/v1beta", "/v1alpha", "/v1beta1", "/v1"}

// geminiVersionedBase returns the Gemini API base with its version segment (default v1beta).
func geminiVersionedBase(base string) string {
	lower := strings.ToLower(base)
	for _, v := range geminiVersions {
		if strings.HasSuffix(lower, v) {
			return base
		}
	}
	return base + "/v1beta"
}

// vertexModelsBase returns ".../v1/projects/{project}/locations/{location}/publishers/{publisher}/models".
// Reference: https://cloud.google.com/vertex-ai/generative-ai/docs/model-reference/inference and
// https://cloud.google.com/vertex-ai/generative-ai/docs/learn/locations (the global endpoint has no region prefix;
// config.applyVertex picks the host).
func vertexModelsBase(dep *core.Deployment, base, publisher string) string {
	lower := strings.ToLower(base)
	if !strings.HasSuffix(lower, "/v1") && !strings.HasSuffix(lower, "/v1beta1") {
		base += "/v1"
	}
	return base + "/projects/" + url.PathEscape(dep.Cloud.VertexProject) + "/locations/" + url.PathEscape(dep.Cloud.VertexLocation) +
		"/publishers/" + publisher + "/models"
}

// googleURL builds the URL of a Gemini model method (generateContent, streamGenerateContent, ...).
func googleURL(dep *core.Deployment, model, action string, sse bool) (string, *core.Error) {
	base, query, err := baseAndQuery(dep)
	if err != nil {
		return "", err
	}
	model = strings.TrimPrefix(model, "models/")
	var u string
	if isVertex(dep) {
		u = vertexModelsBase(dep, base, "google") + "/" + url.PathEscape(model) + ":" + action
	} else {
		u = geminiVersionedBase(base) + "/models/" + url.PathEscape(model) + ":" + action
	}
	if sse {
		u += "?alt=sse"
	}
	return addQuery(u, query), nil
}

// googleAuth authenticates a request: an API key header for the Gemini API
// (https://ai.google.dev/api: x-goog-api-key), an OAuth2 bearer token for Vertex AI.
func (c *Client) googleAuth(dep *core.Deployment, token *string) func(context.Context, *http.Request) error {
	return func(ctx context.Context, req *http.Request) error {
		h := req.Header
		h.Del("X-Api-Key")
		h.Del("Anthropic-Version")
		if isVertex(dep) {
			h.Del("X-Goog-Api-Key")
			tok, err := c.vertexToken(ctx, dep)
			if err != nil {
				return err
			}
			*token = tok
			h.Set("Authorization", "Bearer "+tok)
			return nil
		}
		if !hasHeader(dep, "Authorization") {
			h.Del("Authorization") // buildHeader's OpenAI-style default; the Gemini API takes the key in its own header
		}
		if dep.APIKey != "" && !hasHeader(dep, "X-Goog-Api-Key") && !hasHeader(dep, "Authorization") {
			h.Set("X-Goog-Api-Key", dep.APIKey)
		}
		return nil
	}
}

// doGoogle sends one Gemini API / Vertex AI request. A Vertex access token can be revoked or rotated before the
// expiry the token endpoint announced: a 401 answered to a token the gateway did send drops that token and the
// request is repeated once with a fresh one, instead of failing the caller and cooling the deployment down.
func (c *Client) doGoogle(ctx context.Context, dep *core.Deployment, call Call, target string) (*Response, error) {
	nc, token := c.googleCall(dep, target)
	call.native = nc
	resp, err := c.Do(ctx, dep, call)
	if err == nil || *token == "" {
		return resp, err
	}
	if ce := core.AsError(err); ce.Status != http.StatusUnauthorized || !ce.Upstream {
		return resp, err
	}
	call.native, _ = c.googleCall(dep, target)
	return c.Do(ctx, dep, call)
}

func (c *Client) googleCall(dep *core.Deployment, target string) (*nativeCall, *string) {
	token := new(string)
	return &nativeCall{
		url:     target,
		prepare: c.googleAuth(dep, token),
		classify: func(ce *core.Error, status int, h http.Header, body []byte) *core.Error {
			ce = googleClassify(ce, status, h, body)
			if *token != "" {
				if ce.Status == http.StatusUnauthorized {
					c.invalidateVertexToken(*token) // revoked before its expiry: the next attempt fetches a fresh one
				}
				ce.Message = redact(ce.Message, *token)
			}
			return ce
		},
	}, token
}

func (c *Client) geminiChat(ctx context.Context, dep *core.Deployment, call Call, model string) (*Response, error) {
	body, berr := decodeBody(dep, call.Body)
	if berr != nil {
		return nil, berr
	}
	gbody, err := convert.OpenAIToGeminiRequest(body, model, convert.GeminiOptions{Vertex: isVertex(dep)})
	if err != nil {
		return nil, convertErr(dep, err)
	}
	action := "generateContent"
	if call.Stream {
		action = "streamGenerateContent"
	}
	target, uerr := googleURL(dep, model, action, call.Stream)
	if uerr != nil {
		return nil, uerr
	}
	resp, derr := c.doGoogle(ctx, dep, Call{Endpoint: call.Endpoint, Model: model, Body: marshalBody(gbody), Stream: call.Stream}, target)
	if derr != nil {
		return nil, derr
	}
	if call.Stream {
		if !isJSONContentType(resp.ContentType) {
			resp.Stream = convert.GeminiToOpenAIStream(resp.Stream, model, wantsStreamUsage(body))
			return resp, nil
		}
		// A JSON document answering a stream request: convert it and replay it as a one-event stream.
		_ = resp.Stream.Close()
	}
	out, cerr := convert.GeminiToOpenAIResponse(resp.Body, model)
	if cerr != nil {
		return nil, convertErr(dep, cerr)
	}
	resp.Body, resp.ContentType = out, "application/json"
	if call.Stream {
		s, serr := convert.SynthesizeStream(core.FormatOpenAI, out, wantsStreamUsage(body))
		if serr != nil {
			return nil, convertErr(dep, serr)
		}
		resp.Stream = s
	}
	return resp, nil
}

func (c *Client) geminiEmbed(ctx context.Context, dep *core.Deployment, call Call, model string) (*Response, error) {
	body, berr := decodeBody(dep, call.Body)
	if berr != nil {
		return nil, berr
	}
	asBase64 := body["encoding_format"] == "base64"
	var raw []byte
	var err error
	action := "batchEmbedContents"
	if isVertex(dep) {
		action = "predict"
		raw, err = convert.VertexEmbedRequest(body)
	} else {
		raw, err = convert.GeminiEmbedRequest(body, model)
	}
	if err != nil {
		return nil, convertErr(dep, err)
	}
	target, uerr := googleURL(dep, model, action, false)
	if uerr != nil {
		return nil, uerr
	}
	resp, derr := c.doGoogle(ctx, dep, Call{Endpoint: call.Endpoint, Model: model, Body: raw}, target)
	if derr != nil {
		return nil, derr
	}
	var out []byte
	if isVertex(dep) {
		out, err = convert.VertexEmbedResponse(resp.Body, model, asBase64)
	} else {
		out, err = convert.GeminiEmbedResponse(resp.Body, model, asBase64)
	}
	if err != nil {
		return nil, convertErr(dep, err)
	}
	resp.Body, resp.ContentType = out, "application/json"
	return resp, nil
}

// CountTokens asks a Gemini deployment (Gemini API or Vertex AI) for the exact prompt token count of an
// OpenAI-format chat request (countTokens: https://ai.google.dev/api/tokens). ok is false for deployments of
// any other format.
func (c *Client) CountTokens(ctx context.Context, dep *core.Deployment, model string, openAIBody map[string]any) (tokens int64, ok bool, err error) {
	if dep.Format != core.FormatGemini {
		return 0, false, nil
	}
	if model == "" {
		model = dep.UpstreamModel
	}
	gbody, cerr := convert.OpenAIToGeminiRequest(openAIBody, model, convert.GeminiOptions{Vertex: isVertex(dep)})
	if cerr != nil {
		return 0, true, convertErr(dep, cerr)
	}
	// countTokens takes the prompt-defining fields only.
	req := map[string]any{"contents": gbody["contents"]}
	if !isVertex(dep) {
		gen := map[string]any{"model": "models/" + strings.TrimPrefix(model, "models/"), "contents": gbody["contents"]}
		for _, k := range []string{"systemInstruction", "tools"} {
			if v, has := gbody[k]; has {
				gen[k] = v
			}
		}
		req = map[string]any{"generateContentRequest": gen}
	} else {
		for _, k := range []string{"systemInstruction", "tools"} {
			if v, has := gbody[k]; has {
				req[k] = v
			}
		}
	}
	target, uerr := googleURL(dep, model, "countTokens", false)
	if uerr != nil {
		return 0, true, uerr
	}
	resp, derr := c.doGoogle(ctx, dep, Call{Endpoint: core.EndpointChat, Model: model, Body: marshalBody(req)}, target)
	if derr != nil {
		return 0, true, derr
	}
	var out struct {
		TotalTokens json.Number `json:"totalTokens"`
	}
	if json.Unmarshal(resp.Body, &out) != nil {
		return 0, true, convertErr(dep, core.NewError(http.StatusBadGateway, core.CodeUpstreamError, "上游返回了无法解析的响应"))
	}
	n, _ := out.TotalTokens.Int64()
	return n, true, nil
}

// vertexAnthropic serves Claude on Vertex AI: an Anthropic Messages body sent to rawPredict / streamRawPredict
// with anthropic_version in the body and the model in the URL only
// (https://platform.claude.com/docs/en/build-with-claude/claude-on-vertex-ai).
const vertexAnthropicVersion = "vertex-2023-10-16"

func (c *Client) vertexAnthropic(ctx context.Context, dep *core.Deployment, call Call, model string) (*Response, error) {
	body, berr := decodeBody(dep, call.Body)
	if berr != nil {
		return nil, berr
	}
	delete(body, "model")
	if _, set := body["anthropic_version"]; !set {
		body["anthropic_version"] = vertexAnthropicVersion
	}
	action := "rawPredict"
	if call.Stream {
		action = "streamRawPredict"
		body["stream"] = true
	} else {
		delete(body, "stream")
	}
	base, query, uerr := baseAndQuery(dep)
	if uerr != nil {
		return nil, uerr
	}
	target := addQuery(vertexModelsBase(dep, base, "anthropic")+"/"+url.PathEscape(model)+":"+action, query)
	hdr := http.Header{}
	if v := call.Header.Get("Anthropic-Beta"); v != "" {
		hdr.Set("Anthropic-Beta", v)
	}
	return c.doGoogle(ctx, dep, Call{Endpoint: call.Endpoint, Model: model, Body: marshalBody(body), Stream: call.Stream, Header: hdr}, target)
}

// ---------------------------------------------------------------------------------------------
// AWS Bedrock
// ---------------------------------------------------------------------------------------------

const (
	bedrockService          = "bedrock" // SigV4 service name of both bedrock and bedrock-runtime endpoints
	bedrockAnthropicVersion = "bedrock-2023-05-31"
	bedrockMaxEmbedInputs   = 256
	bedrockEmbedParallel    = 8
)

func awsConfigError(dep *core.Deployment, msg string) *core.Error {
	e := core.NewError(http.StatusUnauthorized, core.CodeInvalidAPIKey, prefix(dep.Provider)+msg)
	e.Provider, e.Upstream = dep.Provider, true
	return e
}

// bedrockURL builds "{base}/model/{modelId}/{operation}". The model id is strictly percent-encoded as one
// path segment, like the AWS SDKs do: ids contain ':' and inference-profile ARNs contain '/'.
// Reference: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_Converse.html
func bedrockURL(dep *core.Deployment, model, operation string) (string, *core.Error) {
	base, _, err := baseAndQuery(dep)
	if err != nil {
		return "", err
	}
	return base + "/model/" + awsURIEncode(model, true) + "/" + operation, nil
}

// bedrockAuthMode resolves how a Bedrock deployment authenticates: a Bedrock API key (bearer token,
// https://docs.aws.amazon.com/bedrock/latest/userguide/api-keys-use.html) or SigV4 credentials. Credentials of
// the gateway process (AWS_BEARER_TOKEN_BEDROCK, AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / AWS_SESSION_TOKEN)
// are only considered for configuration-file deployments.
func bedrockAuthMode(dep *core.Deployment) (bearer string, cred awsCredentials, err *core.Error) {
	cl := dep.Cloud
	switch {
	case dep.APIKey != "":
		return dep.APIKey, cred, nil
	case cl.AWSAccessKeyID != "" && cl.AWSSecretKey != "":
		return "", awsCredentials{AccessKeyID: cl.AWSAccessKeyID, SecretKey: cl.AWSSecretKey, SessionToken: cl.AWSSessionToken}, nil
	case !cl.Ambient:
		return "", cred, awsConfigError(dep, "部署未配置 AWS 凭证 (通过管理接口添加的模型必须自带 aws_access_key_id / aws_secret_access_key 或 api_key)")
	}
	if tok := os.Getenv("AWS_BEARER_TOKEN_BEDROCK"); tok != "" {
		return tok, cred, nil
	}
	cred = awsCredentials{AccessKeyID: os.Getenv("AWS_ACCESS_KEY_ID"), SecretKey: os.Getenv("AWS_SECRET_ACCESS_KEY"), SessionToken: os.Getenv("AWS_SESSION_TOKEN")}
	if cred.AccessKeyID == "" || cred.SecretKey == "" {
		return "", cred, awsConfigError(dep, "未找到 AWS 凭证: 请配置 aws_access_key_id / aws_secret_access_key、api_key (Bedrock API Key) 或设置 AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY 环境变量")
	}
	return "", cred, nil
}

// bedrockSecrets lists what must never appear in an error message.
func bedrockSecrets(dep *core.Deployment) []string {
	out := []string{dep.APIKey}
	if dep.Cloud != nil {
		out = append(out, dep.Cloud.AWSSecretKey, dep.Cloud.AWSSessionToken)
		if dep.Cloud.Ambient {
			out = append(out, os.Getenv("AWS_SECRET_ACCESS_KEY"), os.Getenv("AWS_SESSION_TOKEN"), os.Getenv("AWS_BEARER_TOKEN_BEDROCK"))
		}
	}
	return out
}

// bedrockCall prepares one Bedrock request: bearer or SigV4 authentication over the final headers and body.
func (c *Client) bedrockCall(dep *core.Deployment, target string, body []byte, stream, invoke bool) *nativeCall {
	secrets := bedrockSecrets(dep)
	nc := &nativeCall{
		url:      target,
		classify: awsClassify(dep.Provider, secrets),
		prepare: func(_ context.Context, req *http.Request) error {
			h := req.Header
			for _, name := range []string{"X-Api-Key", "Anthropic-Version", "Anthropic-Beta", "X-Goog-Api-Key", "Cache-Control"} {
				h.Del(name)
			}
			h.Set("Accept", "application/json")
			if stream {
				h.Set("Accept", "application/vnd.amazon.eventstream")
			}
			bearer, cred, err := bedrockAuthMode(dep)
			if err != nil {
				return err
			}
			if bearer != "" {
				h.Set("Authorization", "Bearer "+bearer)
				return nil
			}
			signAWSRequest(req, body, cred, dep.Cloud.AWSRegion, bedrockService, time.Now())
			return nil
		},
	}
	if stream {
		nc.stream = func(rb io.ReadCloser, idle time.Duration, cancel context.CancelFunc, parent context.Context) core.Stream {
			return newBedrockStream(rb, idle, cancel, parent, dep.Provider, invoke, secrets)
		}
	}
	return nc
}

func (c *Client) bedrockDo(ctx context.Context, dep *core.Deployment, call Call, model, operation string, body []byte, stream, invoke bool) (*Response, error) {
	target, uerr := bedrockURL(dep, model, operation)
	if uerr != nil {
		return nil, uerr
	}
	return c.Do(ctx, dep, Call{Endpoint: call.Endpoint, Model: model, Body: body, Stream: stream, native: c.bedrockCall(dep, target, body, stream, invoke)})
}

func (c *Client) bedrockConverse(ctx context.Context, dep *core.Deployment, call Call, model string) (*Response, error) {
	body, berr := decodeBody(dep, call.Body)
	if berr != nil {
		return nil, berr
	}
	bbody, err := convert.OpenAIToBedrockRequest(body, model, dep.MaxOutputTok)
	if err != nil {
		return nil, convertErr(dep, err)
	}
	op := "converse"
	if call.Stream {
		op = "converse-stream"
	}
	resp, derr := c.bedrockDo(ctx, dep, call, model, op, marshalBody(bbody), call.Stream, false)
	if derr != nil {
		return nil, derr
	}
	if call.Stream {
		if !isJSONContentType(resp.ContentType) {
			resp.Stream = convert.BedrockToOpenAIStream(resp.Stream, model, wantsStreamUsage(body))
			return resp, nil
		}
		_ = resp.Stream.Close()
	}
	out, cerr := convert.BedrockToOpenAIResponse(resp.Body, model)
	if cerr != nil {
		return nil, convertErr(dep, cerr)
	}
	resp.Body, resp.ContentType = out, "application/json"
	if call.Stream {
		s, serr := convert.SynthesizeStream(core.FormatOpenAI, out, wantsStreamUsage(body))
		if serr != nil {
			return nil, convertErr(dep, serr)
		}
		resp.Stream = s
	}
	return resp, nil
}

// bedrockAnthropic serves Claude through InvokeModel / InvokeModelWithResponseStream: an Anthropic Messages body
// with anthropic_version "bedrock-2023-05-31", no model and no stream field, beta flags in the body
// (https://docs.aws.amazon.com/bedrock/latest/userguide/model-parameters-anthropic-claude-messages.html).
// The streamed chunks are the Messages stream events, base64-wrapped in event-stream frames.
func (c *Client) bedrockAnthropic(ctx context.Context, dep *core.Deployment, call Call, model string) (*Response, error) {
	if !isBedrock(dep) {
		return nil, awsConfigError(dep, "部署缺少 aws_region_name")
	}
	body, berr := decodeBody(dep, call.Body)
	if berr != nil {
		return nil, berr
	}
	delete(body, "model")
	delete(body, "stream")
	if _, set := body["anthropic_version"]; !set {
		body["anthropic_version"] = bedrockAnthropicVersion
	}
	if _, set := body["anthropic_beta"]; !set {
		var betas []any
		for _, v := range call.Header.Values("Anthropic-Beta") {
			for _, b := range strings.Split(v, ",") {
				if b = strings.TrimSpace(b); b != "" {
					betas = append(betas, b)
				}
			}
		}
		if len(betas) > 0 {
			body["anthropic_beta"] = betas
		}
	}
	op := "invoke"
	if call.Stream {
		op = "invoke-with-response-stream"
	}
	return c.bedrockDo(ctx, dep, call, model, op, marshalBody(body), call.Stream, true)
}

// bedrockEmbed serves OpenAI-format embeddings with Titan / Cohere embedding models through InvokeModel.
// Titan embeds one text per call: the inputs are sent as parallel calls (bounded) and merged in order.
func (c *Client) bedrockEmbed(ctx context.Context, dep *core.Deployment, call Call, model string) (*Response, error) {
	body, berr := decodeBody(dep, call.Body)
	if berr != nil {
		return nil, berr
	}
	bodies, err := convert.BedrockEmbedRequests(body, model)
	if err != nil {
		return nil, convertErr(dep, err)
	}
	if len(bodies) > bedrockMaxEmbedInputs {
		e := core.ErrBadRequest("单次请求的 input 条数超过该模型的上限 " + strconv.Itoa(bedrockMaxEmbedInputs))
		e.Provider = dep.Provider
		return nil, e
	}
	responses := make([][]byte, len(bodies))
	var (
		mu       sync.Mutex
		firstErr error
		tokens   int64
		last     *Response
		wg       sync.WaitGroup
	)
	ectx, cancel := context.WithCancel(ctx)
	defer cancel()
	sem := make(chan struct{}, bedrockEmbedParallel)
	for i := range bodies {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if ectx.Err() != nil {
				return
			}
			resp, derr := c.bedrockDo(ectx, dep, call, model, "invoke", bodies[i], false, true)
			mu.Lock()
			defer mu.Unlock()
			if derr != nil {
				if firstErr == nil {
					firstErr = derr
					cancel() // the remaining calls are pointless
				}
				return
			}
			responses[i], last = resp.Body, resp
			if n, perr := strconv.ParseInt(resp.Header.Get("X-Amzn-Bedrock-Input-Token-Count"), 10, 64); perr == nil && n > 0 {
				tokens += n
			}
		}(i)
	}
	wg.Wait()
	if firstErr != nil {
		if e := ctx.Err(); e != nil {
			return nil, ctxError(dep.Provider, e)
		}
		return nil, firstErr
	}
	out, cerr := convert.BedrockEmbedResponse(model, responses, tokens, body["encoding_format"] == "base64")
	if cerr != nil {
		return nil, convertErr(dep, cerr)
	}
	return &Response{Status: http.StatusOK, Header: last.Header, ContentType: "application/json", Body: out}, nil
}
