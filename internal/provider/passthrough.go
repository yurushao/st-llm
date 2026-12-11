package provider

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"

	"stllm/internal/core"
)

// Vendor pass-through: the client speaks a vendor's own API (its SDK, with the gateway as base URL) and the
// gateway forwards the request body untouched to a deployment of that vendor, replacing the credential.

// Vendors of the pass-through routes.
const (
	VendorGemini    = "gemini"
	VendorVertex    = "vertex_ai"
	VendorBedrock   = "bedrock"
	VendorAnthropic = "anthropic"
	VendorOpenAI    = "openai"
	VendorAzure     = "azure"
)

// VendorOf names the pass-through vendor a deployment can serve ("" = none).
func VendorOf(dep *core.Deployment) string {
	switch {
	case isVertex(dep):
		return VendorVertex
	case isBedrock(dep):
		return VendorBedrock
	}
	switch dep.Format {
	case core.FormatGemini:
		return VendorGemini
	case core.FormatAnthropic:
		return VendorAnthropic
	case core.FormatAzure:
		return VendorAzure
	case core.FormatOpenAI, "":
		if hasAdapter(dep) { // not an OpenAI-compatible host: /openai/… pass-through must not reach it
			return ""
		}
		return VendorOpenAI
	}
	return ""
}

// PassRequest is one vendor-format request to forward.
type PassRequest struct {
	Method string
	// Path is the vendor path as the client sent it (percent-encoded, starting with "/"), already validated
	// with CleanVendorPath.
	Path     string
	RawQuery string
	Header   http.Header // client headers; credentials and hop-by-hop headers are never forwarded
	Body     []byte
	Stream   bool // the response is expected to be a stream: never negotiate compression
}

// PassResponse is the upstream's answer, whatever its status. The caller must Close Body.
type PassResponse struct {
	Status int
	Header http.Header
	Body   io.ReadCloser
}

// CleanVendorPath validates a client-supplied vendor path: it must be an absolute path that cannot leave the
// vendor's base URL. Dot segments are rejected in every spelling (literal, percent-encoded, behind an encoded
// slash or backslash, double-encoded), as are control characters and anything that could be read as a query,
// fragment, scheme or authority.
func CleanVendorPath(escaped string) (string, bool) {
	if escaped == "" || escaped[0] != '/' || len(escaped) > 4096 || strings.ContainsAny(escaped, "?#\\") {
		return "", false
	}
	for _, seg := range strings.Split(escaped[1:], "/") {
		dec, err := url.PathUnescape(seg)
		if err != nil {
			return "", false
		}
		for i := 0; i < len(dec); i++ {
			if dec[i] < 0x20 || dec[i] == 0x7f || dec[i] == '\\' {
				return "", false
			}
		}
		// A segment may legitimately hold an encoded "/" (a Bedrock ARN); none of its pieces may be a dot segment.
		for _, piece := range strings.Split(dec, "/") {
			if piece == "." || piece == ".." {
				return "", false
			}
		}
		// Double encoding ("%252e%252e") would be decoded once more by a lenient upstream.
		if again, err := url.PathUnescape(dec); err == nil && again != dec {
			for _, piece := range strings.Split(strings.ReplaceAll(again, "\\", "/"), "/") {
				if piece == "." || piece == ".." {
					return "", false
				}
			}
		}
	}
	return escaped, true
}

// vendorQueryCredentials are query parameters that carry a client credential and are never forwarded.
var vendorQueryCredentials = map[string]struct{}{"key": {}, "api_key": {}, "api-key": {}, "access_token": {}, "token": {}}

func stripCredentialQuery(raw string) string {
	if raw == "" {
		return ""
	}
	var kept []string
	for _, part := range strings.Split(raw, "&") {
		if part == "" {
			continue
		}
		k, _, _ := strings.Cut(part, "=")
		if d, err := url.QueryUnescape(k); err == nil {
			k = d
		}
		if _, bad := vendorQueryCredentials[strings.ToLower(k)]; bad {
			continue
		}
		kept = append(kept, part)
	}
	return strings.Join(kept, "&")
}

func trimVersionSuffix(base string, versions ...string) string {
	lb := strings.ToLower(base)
	for _, v := range versions {
		if strings.HasSuffix(lb, v) {
			return base[:len(base)-len(v)]
		}
	}
	return base
}

// passURL maps the client's vendor path onto the deployment's endpoint. The scheme and host always come from
// the deployment; the client only contributes a validated path and its query.
func passURL(dep *core.Deployment, vendor string, req PassRequest) (string, *core.Error) {
	base, depQuery, err := baseAndQuery(dep)
	if err != nil {
		return "", err
	}
	path := req.Path
	query := stripCredentialQuery(req.RawQuery)
	lowerBase := strings.ToLower(base)
	switch vendor {
	case VendorGemini:
		// The client path carries its own API version (/v1beta/models/...): it replaces the deployment's.
		base = trimVersionSuffix(base, geminiVersions...)
	case VendorVertex:
		base = trimVersionSuffix(base, "/v1beta1", "/v1")
	case VendorBedrock:
	case VendorAnthropic:
		if strings.HasPrefix(path, "/v1/") && strings.HasSuffix(lowerBase, "/v1") {
			base = base[:len(base)-3]
		} else if !strings.HasPrefix(path, "/v1/") && !strings.HasSuffix(lowerBase, "/v1") {
			path = "/v1" + path
		}
	case VendorOpenAI:
		// An OpenAI SDK base_url may or may not include /v1; the deployment's api_base already ends with its version.
		if rest, ok := strings.CutPrefix(path, "/v1/"); ok {
			path = "/" + rest
		}
	case VendorAzure:
		base = azureResourceBase(base)
		if !strings.HasPrefix(strings.ToLower(path), "/openai/") {
			path = "/openai" + path
		}
		if dep.APIVersion != "" && !hasQueryKey(query, "api-version") && !strings.HasPrefix(strings.ToLower(path), "/openai/v1/") {
			if query != "" {
				query += "&"
			}
			query += "api-version=" + url.QueryEscape(dep.APIVersion)
		}
	default:
		return "", unsupportedEndpoint(dep, "passthrough")
	}
	return addQuery(addQuery(base+path, query), depQuery), nil
}

// passDropPrefixes are client headers the pass-through never forwards in addition to blockedHeaders: SigV4
// material of the client's own (placeholder) credentials, gateway-only headers and browser / edge metadata.
var passDropPrefixes = []string{"X-Amz-", "X-Stllm-", "X-Litellm-", "Sec-", "Cf-", "X-Goog-Api-", "X-Goog-User-Project"}

// Passthrough forwards a vendor-format request to a deployment and returns the upstream response unread.
// A non-2xx status is NOT an error here: the caller relays the vendor's own error body. The returned error is a
// *core.Error for transport failures and misconfiguration only.
func (c *Client) Passthrough(ctx context.Context, dep *core.Deployment, preq PassRequest) (*PassResponse, error) {
	vendor := VendorOf(dep)
	target, uerr := passURL(dep, vendor, preq)
	if uerr != nil {
		return nil, uerr
	}
	if e := ctx.Err(); e != nil {
		return nil, ctxError(dep.Provider, e)
	}
	tr, err := c.transport(dep)
	if err != nil {
		e := core.NewError(http.StatusBadGateway, core.CodeUpstreamError, prefix(dep.Provider)+"出站代理地址无效（仅支持 http/https/socks5）")
		e.Provider, e.Upstream, e.Cause = dep.Provider, true, err
		return nil, e
	}
	method := preq.Method
	if method == "" {
		method = http.MethodPost
	}
	var rd io.Reader
	if len(preq.Body) > 0 || method == http.MethodPost {
		rd = bytes.NewReader(preq.Body)
	}
	rctx, cancel := context.WithCancel(ctx)
	req, err := http.NewRequestWithContext(rctx, method, target, rd)
	if err != nil {
		cancel()
		e := core.NewError(http.StatusBadGateway, core.CodeUpstreamError, prefix(dep.Provider)+"上游地址无效，请检查 api_base 配置")
		e.Provider, e.Upstream = dep.Provider, true
		return nil, e
	}
	// Forwarded client headers: what blockedHeaders admits (no credentials, no hop-by-hop), minus passDropPrefixes.
	fwd := http.Header{}
	for k, vs := range preq.Header {
		ck := http.CanonicalHeaderKey(k)
		drop := false
		for _, p := range passDropPrefixes {
			if strings.HasPrefix(ck, p) {
				drop = true
				break
			}
		}
		if !drop {
			fwd[ck] = vs
		}
	}
	c.buildHeader(req, dep, Call{Header: fwd, ContentType: preq.Header.Get("Content-Type"), Stream: preq.Stream})
	if rd == nil {
		req.Header.Del("Content-Type")
	}
	// The client's Accept (JSON, SSE, AWS event stream) is part of the vendor contract.
	accept := preq.Header.Get("Accept")
	if accept != "" && !validHeaderValue(accept) {
		accept = ""
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	// Vendor authentication on top of buildHeader's defaults.
	switch vendor {
	case VendorGemini, VendorVertex:
		if perr := c.googleAuth(dep, new(string))(ctx, req); perr != nil {
			cancel()
			return nil, perr
		}
	case VendorBedrock:
		if perr := c.bedrockCall(dep, target, preq.Body, false, false).prepare(ctx, req); perr != nil {
			cancel()
			return nil, perr
		}
		if accept != "" { // prepare defaults Accept to JSON; Accept is not a signed header
			req.Header.Set("Accept", accept)
		}
	}

	var timedOut atomic.Bool
	var timer *time.Timer
	if dep.Timeout > 0 { // bounds the time to response headers; the body is under the idle watchdog
		timer = time.AfterFunc(dep.Timeout, func() {
			timedOut.Store(true)
			cancel()
		})
	}
	resp, rerr := tr.RoundTrip(req)
	if timer != nil && !timer.Stop() && rerr == nil {
		resp.Body.Close()
		cancel()
		if e := ctx.Err(); e != nil {
			return nil, ctxError(dep.Provider, e)
		}
		return nil, timeoutError(dep.Provider, "上游响应超时（等待响应头）", context.DeadlineExceeded)
	}
	if rerr != nil {
		cancel()
		return nil, transportError(ctx, dep, timedOut.Load(), rerr, phaseConnect)
	}
	return &PassResponse{Status: resp.StatusCode, Header: resp.Header, Body: newIdleReader(resp.Body, dep.StreamIdle, cancel)}, nil
}

// ClassifyVendorError classifies a non-2xx pass-through response for the router (retry, cooldown), with the
// vendor's error vocabulary. The message never contains the deployment's credential.
func (c *Client) ClassifyVendorError(dep *core.Deployment, status int, h http.Header, body []byte) *core.Error {
	ce := ClassifyError(dep.Provider, status, h, body)
	switch VendorOf(dep) {
	case VendorGemini, VendorVertex:
		ce = googleClassify(ce, status, h, body)
	case VendorBedrock:
		ce = awsClassify(dep.Provider, bedrockSecrets(dep))(ce, status, h, body)
	}
	ce.Message = redact(ce.Message, dep.APIKey)
	return ce
}
