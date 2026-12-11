package provider

import (
	"context"
	"net/http"
	"strings"

	"stllm/internal/convert"
	"stllm/internal/core"
	"stllm/internal/preset"
)

// Native adapters for providers whose own API is not OpenAI-compatible (Cohere v2, 阿里云 DashScope native,
// IBM watsonx.ai, Replicate, Amazon SageMaker) and rerank normalisation for every OpenAI-format deployment.
//
// Like the cloud adapters of native.go, the gateway pipeline keeps speaking OpenAI: the deployment's Format
// stays "openai", and this layer — selected by the deployment's provider preset (preset.Adapter, preset.Rerank)
// — translates the request, authenticates the way the provider wants, and translates the answer back, so that
// usage, cost, guardrails, caching, retries and fallbacks need not know the provider.
//
// An adapter serves chat and / or embeddings. Whatever else a strict adapter is asked for is refused with a
// clear 400 instead of being sent to the provider as an OpenAI-shaped request it would not understand.

type adapterFunc func(c *Client, ctx context.Context, dep *core.Deployment, call Call, model string) (*Response, error)

type adapter struct {
	chat, embed adapterFunc
	strict      bool
}

var adapters map[string]*adapter

func init() { // assigned in init: the handlers call Client.Do, which consults this table
	adapters = map[string]*adapter{
		"cohere":    {chat: cohereChat, embed: cohereEmbed, strict: true},
		"dashscope": {chat: dashscopeChat, embed: dashscopeEmbed, strict: true},
		"watsonx":   {chat: watsonxChat, embed: watsonxEmbed, strict: true},
		"replicate": {chat: replicateChat, strict: true},
		"sagemaker": {chat: sagemakerChat, strict: true},
	}
}

// AdapterEndpoints reports which gateway endpoints a native adapter serves (provider matrix, GET /providers).
func AdapterEndpoints(name string) []string {
	ad := adapters[name]
	if ad == nil {
		return nil
	}
	var out []string
	if ad.chat != nil {
		out = append(out, core.EndpointChat)
	}
	if ad.embed != nil {
		out = append(out, core.EndpointEmbeddings)
	}
	return out
}

// hasAdapter reports whether a deployment is served by a native adapter (its host is not OpenAI-compatible).
func hasAdapter(dep *core.Deployment) bool {
	if dep.Format != core.FormatOpenAI && dep.Format != "" {
		return false
	}
	ps, _ := preset.Lookup(dep.Provider)
	return adapters[ps.Adapter] != nil
}

// doAdapter serves a call through the deployment's native adapter or the rerank normaliser. handled is false
// when the call is an ordinary OpenAI-compatible one.
func (c *Client) doAdapter(ctx context.Context, dep *core.Deployment, call Call, model string) (resp *Response, err error, handled bool) {
	if dep.Format != core.FormatOpenAI && dep.Format != "" {
		return nil, nil, false
	}
	plain := (call.Method == "" || call.Method == http.MethodPost) && call.Path == "" && call.BodyReader == nil && !call.RawBody
	ps, _ := preset.Lookup(dep.Provider)
	ad := adapters[ps.Adapter]
	if call.Endpoint == core.EndpointRerank && plain {
		if ad != nil && ad.strict && ps.Rerank == "" { // a provider with its own API and no rerank endpoint
			return nil, unsupportedAdapterEndpoint(dep, ps.Adapter, call.Endpoint), true
		}
		resp, err = c.rerank(ctx, dep, call, model, ps.Rerank)
		return resp, err, true
	}
	if ad == nil {
		return nil, nil, false
	}
	var fn adapterFunc
	switch call.Endpoint {
	case core.EndpointChat:
		fn = ad.chat
	case core.EndpointEmbeddings:
		fn = ad.embed
	}
	if fn == nil || !plain {
		if !ad.strict {
			return nil, nil, false
		}
		return nil, unsupportedAdapterEndpoint(dep, ps.Adapter, call.Endpoint), true
	}
	resp, err = fn(c, ctx, dep, call, model)
	return resp, err, true
}

func unsupportedAdapterEndpoint(dep *core.Deployment, adapter, endpoint string) *core.Error {
	e := core.NewError(http.StatusBadRequest, core.CodeInvalidRequest, prefix(dep.Provider)+"该厂商的原生适配（"+adapter+"）不支持接口 "+endpoint)
	e.Provider, e.Upstream = dep.Provider, true
	return e
}

// plainCall is a nativeCall that only fixes the URL: the deployment's Bearer key (buildHeader) authenticates.
// extra headers are set last.
func plainCall(target string, extra map[string]string) *nativeCall {
	return &nativeCall{
		url: target,
		prepare: func(_ context.Context, req *http.Request) error {
			for k, v := range extra {
				req.Header.Set(k, v)
			}
			return nil
		},
		classify: func(ce *core.Error, _ int, _ http.Header, _ []byte) *core.Error { return ce },
	}
}

// adapterBase returns the deployment's api_base without trailing slash and its query.
func adapterBase(dep *core.Deployment) (string, string, *core.Error) {
	return baseAndQuery(dep)
}

// finishChat turns a provider's answer into what the pipeline expects of an OpenAI-format deployment: the
// converted document, and for a stream request either the converted stream or — when the provider answered a
// stream request with one JSON document — that document replayed as a stream.
func finishChat(dep *core.Deployment, resp *Response, call Call, body map[string]any, model string,
	one func([]byte, string) ([]byte, error), stream func(core.Stream, string, bool) core.Stream) (*Response, error) {
	if call.Stream {
		if !isJSONContentType(resp.ContentType) && stream != nil {
			resp.Stream = stream(resp.Stream, model, wantsStreamUsage(body))
			return resp, nil
		}
		if resp.Stream != nil {
			_ = resp.Stream.Close()
		}
	}
	out, cerr := one(resp.Body, model)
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

// ---- rerank ----

// rerankURL is where a dialect's rerank endpoint lives relative to the deployment's api_base.
func rerankURL(dep *core.Deployment, dialect, model string) (string, error) {
	base, query, berr := adapterBase(dep)
	if berr != nil {
		return "", berr
	}
	switch dialect {
	case "dashscope":
		// The native text-rerank API serves every rerank model (the compatible one only some): it lives under
		// /api/v1 of the same host as compatible-mode.
		lower := strings.ToLower(base)
		if i := strings.Index(lower, "/compatible-mode"); i >= 0 {
			base = base[:i] + "/api/v1"
		}
		return addQuery(base+"/services/rerank/text-rerank/text-rerank", query), nil
	case "tei":
		if strings.HasSuffix(strings.ToLower(base), "/v1") { // TEI serves /rerank at the root, next to /v1/embeddings
			base = base[:len(base)-len("/v1")]
		}
		return addQuery(base+"/rerank", query), nil
	}
	return URL(dep, core.EndpointRerank, model)
}

// rerank serves POST /rerank for any OpenAI-format deployment: the client's Cohere-style request is written in
// the provider's dialect and the provider's answer is normalised (convert/rerank.go).
func (c *Client) rerank(ctx context.Context, dep *core.Deployment, call Call, model, dialect string) (*Response, error) {
	body, berr := decodeBody(dep, call.Body)
	if berr != nil {
		return nil, berr
	}
	req, err := convert.ParseRerankRequest(body)
	if err != nil {
		return nil, convertErr(dep, err)
	}
	raw, err := convert.BuildRerankRequest(dialect, req, model)
	if err != nil {
		return nil, convertErr(dep, err)
	}
	target, uerr := rerankURL(dep, dialect, model)
	if uerr != nil {
		return nil, uerr
	}
	resp, derr := c.Do(ctx, dep, Call{Endpoint: call.Endpoint, Model: model, Body: raw, Header: call.Header, native: plainCall(target, nil)})
	if derr != nil {
		return nil, derr
	}
	out, nerr := convert.NormalizeRerankResponse(resp.Body, req, model)
	if nerr != nil {
		return nil, convertErr(dep, nerr)
	}
	resp.Body, resp.ContentType = out, "application/json"
	return resp, nil
}

// ---- Cohere v2 ----

func cohereChat(c *Client, ctx context.Context, dep *core.Deployment, call Call, model string) (*Response, error) {
	body, berr := decodeBody(dep, call.Body)
	if berr != nil {
		return nil, berr
	}
	cbody, err := convert.OpenAIToCohereChat(body, model, call.Stream)
	if err != nil {
		return nil, convertErr(dep, err)
	}
	base, query, uerr := adapterBase(dep)
	if uerr != nil {
		return nil, uerr
	}
	resp, derr := c.Do(ctx, dep, Call{Endpoint: call.Endpoint, Model: model, Body: marshalBody(cbody), Stream: call.Stream,
		native: plainCall(addQuery(base+"/chat", query), nil)})
	if derr != nil {
		return nil, derr
	}
	return finishChat(dep, resp, call, body, model, convert.CohereToOpenAIChat, convert.CohereToOpenAIStream)
}

func cohereEmbed(c *Client, ctx context.Context, dep *core.Deployment, call Call, model string) (*Response, error) {
	body, berr := decodeBody(dep, call.Body)
	if berr != nil {
		return nil, berr
	}
	raw, err := convert.OpenAIToCohereEmbed(body, model)
	if err != nil {
		return nil, convertErr(dep, err)
	}
	base, query, uerr := adapterBase(dep)
	if uerr != nil {
		return nil, uerr
	}
	resp, derr := c.Do(ctx, dep, Call{Endpoint: call.Endpoint, Model: model, Body: raw, native: plainCall(addQuery(base+"/embed", query), nil)})
	if derr != nil {
		return nil, derr
	}
	out, cerr := convert.CohereEmbedResponse(resp.Body, model, body["encoding_format"] == "base64")
	if cerr != nil {
		return nil, convertErr(dep, cerr)
	}
	resp.Body, resp.ContentType = out, "application/json"
	return resp, nil
}

// ---- 阿里云 DashScope native ----

func dashscopeChat(c *Client, ctx context.Context, dep *core.Deployment, call Call, model string) (*Response, error) {
	body, berr := decodeBody(dep, call.Body)
	if berr != nil {
		return nil, berr
	}
	dbody, multimodal, err := convert.OpenAIToDashScope(body, model, call.Stream)
	if err != nil {
		return nil, convertErr(dep, err)
	}
	base, query, uerr := adapterBase(dep)
	if uerr != nil {
		return nil, uerr
	}
	path := "/services/aigc/text-generation/generation"
	if multimodal {
		path = "/services/aigc/multimodal-generation/generation"
	}
	var extra map[string]string
	if call.Stream {
		extra = map[string]string{"X-DashScope-SSE": "enable"}
	}
	resp, derr := c.Do(ctx, dep, Call{Endpoint: call.Endpoint, Model: model, Body: marshalBody(dbody), Stream: call.Stream,
		native: plainCall(addQuery(base+path, query), extra)})
	if derr != nil {
		return nil, derr
	}
	return finishChat(dep, resp, call, body, model, convert.DashScopeToOpenAI, convert.DashScopeToOpenAIStream)
}

func dashscopeEmbed(c *Client, ctx context.Context, dep *core.Deployment, call Call, model string) (*Response, error) {
	body, berr := decodeBody(dep, call.Body)
	if berr != nil {
		return nil, berr
	}
	raw, err := convert.OpenAIToDashScopeEmbed(body, model)
	if err != nil {
		return nil, convertErr(dep, err)
	}
	base, query, uerr := adapterBase(dep)
	if uerr != nil {
		return nil, uerr
	}
	resp, derr := c.Do(ctx, dep, Call{Endpoint: call.Endpoint, Model: model, Body: raw,
		native: plainCall(addQuery(base+"/services/embeddings/text-embedding/text-embedding", query), nil)})
	if derr != nil {
		return nil, derr
	}
	out, cerr := convert.DashScopeEmbedResponse(resp.Body, model, body["encoding_format"] == "base64")
	if cerr != nil {
		return nil, convertErr(dep, cerr)
	}
	resp.Body, resp.ContentType = out, "application/json"
	return resp, nil
}
