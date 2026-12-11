package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"stllm/internal/convert"
	"stllm/internal/core"
	"stllm/internal/guardrail"
	"stllm/internal/observe"
	"stllm/internal/provider"
	"stllm/internal/router"
)

// Vendor pass-through routes (LiteLLM: "pass-through endpoints"):
//
//	/gemini/{path...}                 Gemini API            google-genai SDK, base URL = <gateway>/gemini
//	/vertex_ai/{path...} /vertex-ai/  Vertex AI             Gemini and Claude publisher models
//	/bedrock/{path...}                Bedrock Runtime       boto3 / AWS SDKs, endpoint_url = <gateway>/bedrock
//	/anthropic/{path...}              Anthropic API         anthropic SDK, base_url = <gateway>/anthropic
//	/openai/{path...}                 OpenAI-compatible     openai SDK, base_url = <gateway>/openai[/v1]
//	/azure/{path...}                  Azure OpenAI          AzureOpenAI SDK, azure_endpoint = <gateway>/azure
//
// The client authenticates with a gateway key, speaks the vendor's own API and receives the vendor's own
// response. The gateway resolves the model named in the vendor path or body to a model group, applies the same
// access control, budgets, rate limits, data-residency rules and input guardrails as on its own endpoints, picks
// a deployment of that vendor through the router (retries and cooldowns included; no cross-model fallbacks: the
// body is vendor-specific), replaces the credential, forwards the body and relays the response while reading
// the usage out of it for the spend log.
//
// What is never done: forwarding the client's gateway key (or any client credential header / query parameter)
// upstream, and letting the client choose the upstream host or leave the vendor base path.

const (
	passMaxErrorBody = 256 << 10
	passMaxSniff     = 16 << 20 // bytes of a non-stream body kept for usage extraction / output guardrails
	passMaxText      = 1 << 20
)

// passVendor describes one pass-through mount.
type passVendor struct {
	vendor string
	mounts []string
}

var passVendors = []passVendor{
	{provider.VendorGemini, []string{"/gemini"}},
	{provider.VendorVertex, []string{"/vertex_ai", "/vertex-ai"}},
	{provider.VendorBedrock, []string{"/bedrock"}},
	{provider.VendorAnthropic, []string{"/anthropic"}},
	{provider.VendorOpenAI, []string{"/openai", "/openai_passthrough"}},
	{provider.VendorAzure, []string{"/azure"}},
}

func (a *App) registerPassthrough(mux *routeMux) {
	for _, pv := range passVendors {
		for _, mount := range pv.mounts {
			h := a.handlePassthrough(pv.vendor, mount)
			for _, method := range []string{"GET", "POST", "DELETE"} {
				mux.HandleFunc(method+" "+mount+"/{path...}", h)
			}
		}
	}
}

var (
	geminiPathRe  = regexp.MustCompile(`^/(v1|v1beta|v1alpha)/models/([^/:]+):([A-Za-z]+)$`)
	geminiModelRe = regexp.MustCompile(`^/(v1|v1beta|v1alpha)/models/([^/:]+)$`)
	vertexPathRe  = regexp.MustCompile(`^/(v1|v1beta1)/projects/([^/]+)/locations/([^/]+)/publishers/(google|anthropic)/models/([^/:]+):(generateContent|streamGenerateContent|countTokens|predict|rawPredict|streamRawPredict|embedContent)$`)
	bedrockPathRe = regexp.MustCompile(`^/model/([^/]+)/(converse|converse-stream|invoke|invoke-with-response-stream|count-tokens)$`)
	azureDeployRe = regexp.MustCompile(`(?i)^(/openai)?/deployments/([^/]+)(/.*)$`)
)

// passCall is what the gateway understood of one vendor request.
type passCall struct {
	vendor string
	path   string // validated, percent-encoded vendor path
	query  string
	model  string // model named by the path or body ("" = none: resource-style request)
	action string // vendor method (generateContent, converse-stream, ...), "" when unknown
	stream bool
	// billable marks requests whose response carries generation usage (everything but token counting / listings).
	billable  bool
	publisher string         // vertex_ai: google | anthropic
	body      map[string]any // decoded JSON body, nil when the body is not a JSON object
	raw       []byte
	// modelInBody: the model travels in the JSON body (rewritten when the caller used a gateway model name).
	modelInBody bool
}

// parsePassCall extracts model, method and stream flag from a vendor request. The error is what the caller is told.
func parsePassCall(vendor, method, path, query string, raw []byte) (*passCall, *core.Error) {
	pc := &passCall{vendor: vendor, path: path, query: query, raw: raw, billable: method == http.MethodPost}
	if len(raw) > 0 && raw[0] == '{' {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		var m map[string]any
		if dec.Decode(&m) == nil {
			pc.body = m
		}
	}
	bodyModel := func() {
		if m, _ := pc.body["model"].(string); m != "" {
			pc.model, pc.modelInBody = strings.TrimPrefix(m, "models/"), true
		}
		pc.stream, _ = pc.body["stream"].(bool)
	}
	notServed := func() (*passCall, *core.Error) {
		return nil, core.NewError(http.StatusNotFound, core.CodeNotFound, "该直通路由不支持此路径 (unsupported pass-through path)")
	}
	switch vendor {
	case provider.VendorGemini:
		if m := geminiPathRe.FindStringSubmatch(path); m != nil {
			pc.model, pc.action = geminiUnescape(m[2]), m[3]
			pc.stream = pc.action == "streamGenerateContent"
			pc.billable = pc.action != "countTokens"
		} else if m := geminiModelRe.FindStringSubmatch(path); m != nil && method == http.MethodGet {
			pc.model = geminiUnescape(m[2])
		} else {
			bodyModel() // cachedContents, batches: the model is in the body; files, model listing: none
			pc.stream, pc.modelInBody, pc.billable = false, false, false
		}
	case provider.VendorVertex:
		m := vertexPathRe.FindStringSubmatch(path)
		if m == nil || method != http.MethodPost {
			return notServed()
		}
		pc.publisher, pc.model, pc.action = m[4], geminiUnescape(m[5]), m[6]
		pc.stream = pc.action == "streamGenerateContent" || pc.action == "streamRawPredict"
		pc.billable = pc.action != "countTokens"
	case provider.VendorBedrock:
		m := bedrockPathRe.FindStringSubmatch(path)
		if m == nil || method != http.MethodPost {
			return notServed()
		}
		pc.model, pc.action = geminiUnescape(m[1]), m[2]
		pc.stream = strings.HasSuffix(pc.action, "stream")
		pc.billable = pc.action != "count-tokens"
	case provider.VendorAzure:
		if m := azureDeployRe.FindStringSubmatch(path); m != nil {
			pc.model = geminiUnescape(m[2])
			pc.stream, _ = pc.body["stream"].(bool)
		} else {
			bodyModel()
		}
	default: // anthropic, openai
		bodyModel()
		if strings.HasSuffix(path, "/count_tokens") {
			pc.billable = false
		}
	}
	if len(pc.model) > 256 {
		return nil, core.ErrBadRequest("model 名称过长")
	}
	return pc, nil
}

func geminiUnescape(seg string) string {
	if d, err := url.PathUnescape(seg); err == nil {
		return d
	}
	return seg
}

// passCredential extracts the gateway key from the places vendor SDKs put their credential.
func passCredential(r *http.Request) string {
	for _, h := range []string{"X-Stllm-Api-Key", "X-Litellm-Api-Key"} {
		if v := strings.TrimSpace(r.Header.Get(h)); v != "" {
			return strings.TrimPrefix(v, "Bearer ")
		}
	}
	if v := r.Header.Get("Authorization"); v != "" {
		// AWS SDKs sign with the "access key id" they were given: the gateway key rides in the Credential scope.
		if rest, ok := strings.CutPrefix(v, "AWS4-HMAC-SHA256 "); ok {
			if i := strings.Index(rest, "Credential="); i >= 0 {
				cred := rest[i+len("Credential="):]
				if j := strings.IndexAny(cred, "/, "); j >= 0 {
					cred = cred[:j]
				}
				return cred
			}
			return ""
		}
		return bearer(r)
	}
	if v := bearer(r); v != "" { // x-api-key (Anthropic), api-key (Azure)
		return v
	}
	if v := r.Header.Get("X-Goog-Api-Key"); v != "" {
		return v
	}
	return r.URL.Query().Get("key")
}

func passErrorFormat(vendor string) string {
	switch vendor {
	case provider.VendorAnthropic:
		return core.FormatAnthropic
	case provider.VendorGemini, provider.VendorVertex:
		return core.FormatGemini
	case provider.VendorBedrock:
		return core.FormatBedrock
	}
	return core.FormatOpenAI
}

var googleStatusNames = map[int]string{
	400: "INVALID_ARGUMENT", 401: "UNAUTHENTICATED", 403: "PERMISSION_DENIED", 404: "NOT_FOUND", 409: "ABORTED",
	413: "INVALID_ARGUMENT", 422: "FAILED_PRECONDITION", 429: "RESOURCE_EXHAUSTED", 499: "CANCELLED",
	500: "INTERNAL", 502: "UNAVAILABLE", 503: "UNAVAILABLE", 504: "DEADLINE_EXCEEDED",
}

var awsErrorNames = map[int]string{
	400: "ValidationException", 401: "UnrecognizedClientException", 403: "AccessDeniedException", 404: "ResourceNotFoundException",
	408: "ModelTimeoutException", 413: "ValidationException", 422: "ValidationException", 429: "ThrottlingException",
	500: "InternalServerException", 502: "ServiceUnavailableException", 503: "ServiceUnavailableException", 504: "ModelTimeoutException",
}

// vendorErrorBody renders a gateway error in the error shape of a vendor API, so the vendor's SDK reports it
// properly (google.rpc.Status for Google, {"message"} + x-amzn-ErrorType for AWS).
func vendorErrorBody(w http.ResponseWriter, e *core.Error, format string) []byte {
	status := e.Status
	if status < 400 || status > 599 {
		status = 500
	}
	if format == core.FormatBedrock {
		name := awsErrorNames[status]
		if name == "" {
			name = "InternalServerException"
		}
		w.Header().Set("X-Amzn-Errortype", name)
		b, _ := json.Marshal(map[string]any{"message": e.Message})
		return b
	}
	name := googleStatusNames[status]
	if name == "" {
		name = "UNKNOWN"
	}
	b, _ := json.Marshal(map[string]any{"error": map[string]any{"code": status, "message": e.Message, "status": name}})
	return b
}

func (a *App) handlePassthrough(vendor, mount string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		st := a.newState(w, r, "passthrough:"+vendor, passErrorFormat(vendor))
		// The pipeline reads the key from the usual headers: present the vendor-style credential that way on a
		// private copy of the request (the copy is never forwarded).
		if key := passCredential(r); key != "" {
			rc := r.Clone(r.Context())
			rc.Header.Set("Authorization", "Bearer "+key)
			st.r = rc
		}
		if !st.authenticate() {
			return
		}
		path, ok := provider.CleanVendorPath(strings.TrimPrefix(r.URL.EscapedPath(), mount))
		if !ok {
			st.fail(core.ErrBadRequest("无效的路径 (invalid pass-through path)"))
			return
		}
		if vendor == provider.VendorOpenAI && azureDeployRe.MatchString(path) {
			vendor = provider.VendorAzure // Azure SDK shape under /openai/deployments/...
			path = "/openai" + strings.TrimPrefix(path, "/openai")
		}
		var raw []byte
		if r.Method == http.MethodPost {
			var err error
			raw, err = io.ReadAll(http.MaxBytesReader(w, r.Body, int64(st.cfg.Server.MaxBodyMB)<<20))
			if err != nil {
				var mbe *http.MaxBytesError
				if errors.As(err, &mbe) {
					st.fail(core.NewError(http.StatusRequestEntityTooLarge, core.CodeBodyTooLarge, fmt.Sprintf("请求体超过上限 %d MB", st.cfg.Server.MaxBodyMB)))
				} else {
					st.fail(core.ErrBadRequest("读取请求体失败"))
				}
				return
			}
		}
		pc, perr := parsePassCall(vendor, r.Method, path, r.URL.RawQuery, raw)
		if perr != nil {
			st.fail(perr)
			return
		}
		a.servePassthrough(st, pc)
	}
}

// passMatches reports whether a deployment can serve a vendor call (vendor, and for Vertex AI the publisher).
func passMatches(d *core.Deployment, pc *passCall) bool {
	if provider.VendorOf(d) != pc.vendor {
		return false
	}
	if pc.vendor == provider.VendorVertex {
		return (pc.publisher == "anthropic") == (d.Format == core.FormatAnthropic)
	}
	return true
}

// passTarget maps the model named in a vendor request to a model group of the gateway.
//
// The name is first taken as a gateway model name (group or alias), provided the group has a deployment of the
// vendor. Otherwise it is taken as the vendor's own model id and matched against the upstream model of the
// vendor's deployments; a group the caller may use is preferred. A request that names no model (file,
// cache and listing APIs) is bound to the first group of the vendor the caller may use.
// upstream is non-empty when only deployments with exactly that upstream model may serve.
func (a *App) passTarget(st *state, pc *passCall) (name, upstream string, ok bool) {
	hasVendor := func(group string) bool {
		for _, d := range a.router.GroupDeployments(group) {
			if passMatches(d, pc) {
				return true
			}
		}
		return false
	}
	if pc.model != "" {
		target := pc.model
		if t, isAlias := st.id.ResolveAlias(target); isAlias {
			target = t
		}
		if g, found := a.router.Resolve(target); found && hasVendor(g) {
			return pc.model, "", true
		}
	}
	groups := append([]string(nil), a.router.Groups()...)
	sort.Strings(groups)
	fallback := ""
	for _, g := range groups {
		if strings.Contains(g, "*") {
			continue
		}
		for _, d := range a.router.GroupDeployments(g) {
			if !passMatches(d, pc) || (pc.model != "" && d.UpstreamModel != pc.model) {
				continue
			}
			if a.auth.CheckModel(st.id, g, g) == nil {
				return g, pc.model, true
			}
			if fallback == "" {
				fallback = g
			}
			break
		}
	}
	if fallback != "" {
		return fallback, pc.model, true // resolveModel answers the missing permission
	}
	return "", "", false
}

func (a *App) servePassthrough(st *state, pc *passCall) {
	// A request that names no model (file, batch, cache, stored-response and listing APIs) acts on resources of
	// the provider account as a whole: the gateway cannot tell which caller owns them, so only administrators
	// may send one. (The gateway's own /v1/files and /v1/batches keep per-key ownership.)
	// general.passthrough_account_resources widens that for deployments where one provider account serves one
	// tenant; see passthrough_access.go.
	if pc.model == "" && !st.passAccountResourcesAllowed() {
		st.fail(core.ErrForbidden(core.CodePermissionDenied, "未指定模型的直通请求 (文件、批处理、缓存、列表等账号级资源) 仅限管理员密钥 (model-less pass-through requests require an admin key)"))
		return
	}
	name, upstream, ok := a.passTarget(st, pc)
	if !ok {
		if pc.model == "" {
			st.fail(core.NewError(http.StatusBadRequest, core.CodeModelNotFound, "没有可用于该直通路由的模型部署 (no deployment configured for this pass-through route)"))
			return
		}
		name = pc.model // resolveModel reports "not found" / "no access" exactly like the gateway's own endpoints
	}
	// The gateway pipeline works on a body that names the model group; the vendor body stays as received.
	st.body = shallowCopy(pc.body)
	st.body["model"], st.body["stream"] = name, pc.stream
	if !st.resolveModel() {
		return
	}
	st.stream = pc.stream
	st.log.Stream = pc.stream

	// Input guardrails: blocking ones block; masking ones rewrite the text fields of the vendor body (the body
	// is then re-serialized, otherwise it is forwarded byte for byte).
	st.gr.noRewrite = true // the vendor body is forwarded as received: a disallowed tool is refused, never stripped
	if pc.body != nil {
		var masked map[string]any
		okGuard := st.applyInputGuardrails(func(fn func(string) string) {
			if nb, n := mapVendorInputTexts(pc, fn); n > 0 {
				masked = nb
			}
		})
		if !okGuard {
			return
		}
		if masked != nil {
			if b, err := json.Marshal(masked); err == nil {
				pc.body, pc.raw = masked, b
			}
		}
	} else if !st.selectGuards() {
		return
	}
	var skillPin *core.Deployment // container.skills: only the caller's custom skills, on their account (skills.go)
	if pc.body != nil && pc.body["container"] != nil {
		var okSkills bool
		if skillPin, okSkills = st.skillRefs(pc.body); !okSkills {
			return
		}
	}
	st.est = int64(len(pc.raw) / 4)
	if !st.rateLimit() {
		return
	}

	var (
		resp    *provider.PassResponse
		lastDep *core.Deployment
		upErr   *passUpstreamError
	)
	filter := st.residencyFilter(func(d *core.Deployment) bool {
		return passMatches(d, pc) && (upstream == "" || d.UpstreamModel == upstream) && (skillPin == nil || onAccount(skillPin)(d))
	})
	lease, err := st.execute(router.Request{Model: st.model, Filter: filter, EstTokens: st.est, DisableFallbacks: true},
		func(ctx context.Context, dep *core.Deployment, upModel string) error {
			preq := provider.PassRequest{Method: st.r.Method, Path: passPath(pc, dep, upModel), RawQuery: pc.query, Header: passClientHeaders(st.r), Body: pc.raw, Stream: pc.stream}
			if pc.modelInBody && pc.body != nil && upModel != "" && pc.body["model"] != upModel && !strings.Contains(upModel, "*") {
				nb := shallowCopy(pc.body) // the caller used a gateway model name: the upstream needs its own id
				nb["model"] = upModel
				if b, merr := json.Marshal(nb); merr == nil {
					preq.Body = b
				}
			}
			rs, derr := a.upstream.Passthrough(ctx, dep, preq)
			if derr != nil {
				return derr
			}
			lastDep = dep
			if rs.Status >= 400 {
				body, _ := io.ReadAll(io.LimitReader(rs.Body, passMaxErrorBody))
				_ = rs.Body.Close()
				ce := a.upstream.ClassifyVendorError(dep, rs.Status, rs.Header, body)
				upErr = &passUpstreamError{status: rs.Status, header: rs.Header, body: body, err: ce, dep: dep}
				return ce
			}
			resp = rs
			return nil
		})
	if err != nil {
		ce := core.AsError(err)
		if upErr != nil && upErr.err == ce {
			st.relayVendorError(upErr)
			return
		}
		st.fail(ce)
		return
	}
	st.lease = lease
	st.setRouteHeaders("MISS")
	st.relayVendorResponse(pc, resp, lastDep)
}

// passUpstreamError is a non-2xx vendor response kept so the caller receives the vendor's own error document.
type passUpstreamError struct {
	status int
	header http.Header
	body   []byte
	err    *core.Error
	dep    *core.Deployment
}

// passClientHeaders copies the client's headers for forwarding. Credential headers are dropped by the provider
// layer (blockedHeaders); the gateway's own key headers are dropped here as well so they can never leak.
func passClientHeaders(r *http.Request) http.Header {
	out := make(http.Header, len(r.Header))
	for k, vs := range r.Header {
		switch http.CanonicalHeaderKey(k) {
		case "Authorization", "X-Api-Key", "Api-Key", "X-Goog-Api-Key", "X-Stllm-Api-Key", "X-Litellm-Api-Key", "Cookie", "Proxy-Authorization":
			continue
		}
		out[k] = vs
	}
	return out
}

// passPath returns the vendor path for one deployment: the model segment carries the deployment's upstream
// model (the caller may have used a gateway model name), and Vertex AI paths are pinned to the deployment's
// project and location — the caller cannot aim the gateway's service account at another project.
func passPath(pc *passCall, dep *core.Deployment, upModel string) string {
	if upModel == "" || strings.Contains(upModel, "*") {
		upModel = pc.model
	}
	switch pc.vendor {
	case provider.VendorGemini:
		if m := geminiPathRe.FindStringSubmatch(pc.path); m != nil {
			return "/" + m[1] + "/models/" + url.PathEscape(strings.TrimPrefix(upModel, "models/")) + ":" + m[3]
		}
		if m := geminiModelRe.FindStringSubmatch(pc.path); m != nil && pc.model != "" {
			return "/" + m[1] + "/models/" + url.PathEscape(strings.TrimPrefix(upModel, "models/"))
		}
	case provider.VendorVertex:
		if m := vertexPathRe.FindStringSubmatch(pc.path); m != nil && dep.Cloud != nil {
			return "/" + m[1] + "/projects/" + url.PathEscape(dep.Cloud.VertexProject) + "/locations/" + url.PathEscape(dep.Cloud.VertexLocation) +
				"/publishers/" + m[4] + "/models/" + url.PathEscape(upModel) + ":" + m[6]
		}
	case provider.VendorBedrock:
		if m := bedrockPathRe.FindStringSubmatch(pc.path); m != nil {
			return "/model/" + awsPathSegment(upModel) + "/" + m[2]
		}
	case provider.VendorAzure:
		if m := azureDeployRe.FindStringSubmatch(pc.path); m != nil {
			return "/openai/deployments/" + url.PathEscape(upModel) + m[3]
		}
	}
	return pc.path
}

// awsPathSegment percent-encodes a Bedrock model id as one path segment (':' and '/' included), like AWS SDKs.
func awsPathSegment(s string) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&15])
		}
	}
	return b.String()
}

// passRelayHeader reports whether an upstream response header is relayed to the client.
func passRelayHeader(name string) bool {
	switch name {
	case "Content-Type", "Retry-After", "Request-Id", "Content-Disposition", "Openai-Processing-Ms", "Openai-Version":
		return true
	}
	for _, p := range []string{"X-Amzn-", "X-Amz-", "Anthropic-", "X-Goog-", "X-Ratelimit-", "X-Ms-", "Apim-"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func copyVendorHeaders(dst, src http.Header) {
	for k, vs := range src {
		ck := http.CanonicalHeaderKey(k)
		if !passRelayHeader(ck) {
			continue
		}
		dst.Del(ck)
		for _, v := range vs {
			dst.Add(ck, v)
		}
	}
}

// relayVendorError answers with the vendor's own error document (status, body, vendor headers) after the
// router gave up, and records the failure with the gateway's classification.
func (st *state) relayVendorError(ue *passUpstreamError) {
	body := ue.body
	for _, secret := range depSecrets(ue.dep) { // defence in depth: an upstream echoing the credential
		if len(secret) >= 4 && bytes.Contains(body, []byte(secret)) {
			body = bytes.ReplaceAll(body, []byte(secret), []byte("***"))
		}
	}
	copyVendorHeaders(st.w.Header(), ue.header)
	if st.w.Header().Get("Content-Type") == "" {
		st.w.Header().Set("Content-Type", "application/json")
	}
	st.w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	st.w.WriteHeader(ue.status)
	_, _ = st.w.Write(body)
	st.finishErr(st.clientError(ue.err))
}

// depSecrets lists the credential strings of a deployment (for redaction only).
func depSecrets(d *core.Deployment) []string {
	if d == nil {
		return nil
	}
	out := []string{d.APIKey}
	if d.Cloud != nil {
		out = append(out, d.Cloud.AWSSecretKey, d.Cloud.AWSSessionToken)
	}
	return out
}

// relayVendorResponse streams a 2xx vendor response to the client while a meter reads usage (and, when output
// guardrails apply, the generated text) out of it.
func (st *state) relayVendorResponse(pc *passCall, resp *provider.PassResponse, dep *core.Deployment) {
	defer resp.Body.Close()
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	meter := newPassMeter(pc, ct, resp.Header)
	var checker *guardrail.StreamChecker
	outputGuard := (st.guards.HasOutput() || st.guards.HasToolOutput()) && pc.billable
	h := st.w.Header()
	copyVendorHeaders(h, resp.Header)

	finish := func(streamErr *core.Error, blocked bool) {
		usage, ok := meter.usage()
		if !ok && pc.billable {
			usage = core.Usage{PromptTokens: st.est, CompletionTokens: convert.EstimateTokens(meter.text.String()), Estimated: true}
		}
		cost := observe.Cost(dep.Pricing, usage, st.cfg.General.USDToCNY)
		if st.cfg.General.StorePrompts {
			st.respText = meter.text.String()
		}
		st.log.ResponseID = meter.id
		switch {
		case blocked:
			st.log.Status, st.log.HTTPStatus, st.log.ErrorCode = "blocked", http.StatusOK, core.CodeContentPolicy
		case streamErr != nil:
			st.log.Status = "failure"
			if streamErr.Status == 499 {
				st.log.Status = "cancelled"
			}
			st.log.HTTPStatus, st.log.ErrorCode, st.log.ErrorMessage = streamErr.Status, streamErr.Code, truncate(streamErr.Message, 500)
		}
		st.finish(usage, cost, streamErr)
	}

	// Output guardrails need the text before it leaves: a non-stream body is checked as a whole.
	if outputGuard && meter.kind == passKindJSON {
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, passMaxSniff+1))
		if rerr != nil || len(body) > passMaxSniff {
			e := core.NewError(http.StatusBadGateway, core.CodeUpstreamError, "上游响应无法完成内容安全检查 (读取失败或超过大小上限)")
			e.Upstream = rerr != nil
			writeErr(st.w, st.r, e, st.format)
			finish(e, false)
			return
		}
		meter.Write(body)
		meter.flush()
		_, v := st.guards.CheckOutputRec(st.r.Context(), meter.text.String(), st.gr.rec)
		st.noteVerdict(v)
		// tool_permission on the tool calls of a non-streamed vendor body (a streamed one cannot be inspected
		// here: on these routes the guardrail holds on the tools the request declares, see checkDeclaredTools).
		if _, tv, okTools := st.checkResponseTools(body); !okTools || tv != nil {
			if okTools { // "rewrite" cannot be applied to a vendor-format body: withhold it instead
				st.noteToolBlock(tv)
			}
			v.Blocked, v.Guardrail = true, tv.Denied[0].Guardrail
			v.Message = truncate(tv.Error(), 1500)
		}
		if v.Blocked || v.Masked > 0 { // masking a vendor-format body is not supported: withhold it instead
			st.a.metrics.GuardrailEvent(v.Guardrail, "block")
			for k := range h {
				if passRelayHeader(k) && k != "Retry-After" {
					h.Del(k)
				}
			}
			st.guardHeaders()
			writeErr(st.w, st.r, core.NewError(http.StatusBadRequest, core.CodeContentPolicy, guardBlockMessage(v, "模型输出触发了内容安全策略, 已被拦截")), st.format)
			finish(nil, true)
			return
		}
		st.ttft = sinceStart(st)
		h.Set("Content-Length", strconv.Itoa(len(body)))
		st.w.WriteHeader(resp.Status)
		_, _ = st.w.Write(body)
		finish(nil, false)
		return
	}
	if outputGuard {
		checker = st.guards.NewStreamChecker(st.r.Context())
		meter.onText = func(delta string) bool {
			v := checker.Feed(delta)
			if v.Blocked {
				st.noteVerdict(v)
				st.a.metrics.GuardrailEvent(v.Guardrail, "block")
			}
			return !v.Blocked
		}
	}

	if meter.kind != passKindJSON {
		h.Set("Cache-Control", "no-cache, no-transform")
		h.Set("X-Accel-Buffering", "no")
	}
	h.Del("Content-Length")
	st.w.WriteHeader(resp.Status)
	rc := http.NewResponseController(st.w)
	_ = rc.Flush()
	buf := make([]byte, 32<<10)
	var streamErr *core.Error
	blocked := false
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			if st.ttft == 0 {
				st.ttft = sinceStart(st)
			}
			// The meter sees the bytes first: a blocking output guardrail stops the stream before the
			// offending chunk is written.
			if !meter.Write(buf[:n]) {
				blocked = true
				break
			}
			if _, werr := st.w.Write(buf[:n]); werr != nil {
				streamErr = &core.Error{Status: 499, Code: core.CodeInvalidRequest, Message: "客户端已断开连接", Cause: werr}
				break
			}
			_ = rc.Flush()
		}
		if rerr != nil {
			if rerr != io.EOF {
				if st.r.Context().Err() != nil {
					streamErr = &core.Error{Status: 499, Code: core.CodeInvalidRequest, Message: "客户端已断开连接", Cause: rerr}
				} else {
					streamErr = core.NewError(http.StatusBadGateway, core.CodeUpstreamError, "上游流式响应中断")
					streamErr.Upstream, streamErr.Provider, streamErr.Cause = true, dep.Provider, rerr
				}
			}
			break
		}
	}
	meter.flush()
	if checker != nil && !blocked && streamErr == nil {
		if v := checker.Finish(); v.Blocked {
			blocked = true
		}
	}
	if blocked || streamErr != nil && streamErr.Status != 499 {
		// The status line is out: the only honest signal left is an aborted response.
		defer func() { panic(http.ErrAbortHandler) }()
	}
	finish(streamErr, blocked)
}

func sinceStart(st *state) time.Duration { return time.Since(st.start) }

// ---------- usage / text meter over a vendor response ----------

const (
	passKindJSON = iota
	passKindSSE
	passKindEventStream
	passKindOther
)

// passMeter reads usage and generated text out of a relayed vendor response without altering it.
type passMeter struct {
	pc     *passCall
	kind   int
	header http.Header
	onText func(delta string) bool // returns false to stop the relay (output guardrail)

	text strings.Builder
	u    core.Usage
	has  bool
	id   string // the response id the client sees (chatcmpl-…, msg_…, resp_…), "" when the vendor format has none

	// JSON
	buf      bytes.Buffer
	overflow bool
	// SSE
	pending []byte
	event   string
	data    []byte
	hasData bool
	oa, an  *convert.Meter
	rs      *convert.ResponsesMeter
	// AWS event stream
	es provider.EventStreamDecoder
}

func newPassMeter(pc *passCall, contentType string, h http.Header) *passMeter {
	m := &passMeter{pc: pc, header: h, kind: passKindOther}
	switch {
	case strings.HasPrefix(contentType, "text/event-stream"):
		m.kind = passKindSSE
	case strings.Contains(contentType, "vnd.amazon.eventstream"):
		m.kind = passKindEventStream
	case strings.Contains(contentType, "json"):
		m.kind = passKindJSON
	}
	if !pc.billable {
		m.kind = passKindOther
	}
	return m
}

func (m *passMeter) addText(s string) bool {
	if s == "" {
		return true
	}
	if m.text.Len() < passMaxText {
		m.text.WriteString(s)
	}
	return m.onText == nil || m.onText(s)
}

func (m *passMeter) setUsage(u core.Usage, ok bool) {
	if ok {
		m.u, m.has = u, true
	}
}

// anthropicWire reports whether the response speaks the Anthropic Messages format.
func (m *passMeter) anthropicWire() bool {
	switch m.pc.vendor {
	case provider.VendorAnthropic:
		return true
	case provider.VendorVertex:
		return m.pc.publisher == "anthropic"
	case provider.VendorBedrock:
		return strings.HasPrefix(m.pc.action, "invoke")
	}
	return false
}

// Write feeds relayed bytes. It returns false when the output guardrail asked to stop.
func (m *passMeter) Write(p []byte) bool {
	switch m.kind {
	case passKindJSON:
		if m.buf.Len()+len(p) > passMaxSniff {
			m.overflow = true
			m.buf.Reset()
		} else if !m.overflow {
			m.buf.Write(p)
		}
	case passKindSSE:
		return m.feedSSE(p)
	case passKindEventStream:
		_, _ = m.es.Write(p)
		for {
			msg, ok, err := m.es.Next()
			if err != nil || !ok {
				break
			}
			if !m.eventStreamMessage(msg) {
				return false
			}
		}
	}
	return true
}

func (m *passMeter) feedSSE(p []byte) bool {
	m.pending = append(m.pending, p...)
	off := 0
	defer func() { m.pending = append(m.pending[:0], m.pending[min(off, len(m.pending)):]...) }()
	for {
		i := bytes.IndexByte(m.pending[off:], '\n')
		if i < 0 {
			if len(m.pending)-off > passMaxSniff { // a line without end: stop metering rather than buffer without bound
				off, m.kind = len(m.pending), passKindOther
			}
			return true
		}
		line := bytes.TrimSuffix(m.pending[off:off+i], []byte("\r"))
		off += i + 1
		keep := true
		switch {
		case len(line) == 0:
			if m.hasData {
				keep = m.sseEvent(m.event, m.data)
			}
			m.event, m.data, m.hasData = "", nil, false
		case line[0] == ':':
		default:
			name, value, _ := bytes.Cut(line, []byte(":"))
			value = bytes.TrimPrefix(value, []byte(" "))
			switch string(name) {
			case "event":
				m.event = string(value)
			case "data":
				if m.hasData {
					m.data = append(m.data, '\n')
				}
				m.data = append(m.data, value...)
				m.hasData = true
			}
		}
		if !keep {
			return false
		}
	}
}

func (m *passMeter) sseEvent(event string, data []byte) bool {
	if bytes.Equal(data, []byte("[DONE]")) {
		return true
	}
	ev := core.StreamEvent{Event: event, Data: append([]byte(nil), data...)}
	if m.id == "" {
		m.id = streamEventID(data)
	}
	switch {
	case m.anthropicWire():
		if m.an == nil {
			m.an = convert.NewMeter(core.FormatAnthropic, false, 0)
		}
		m.an.Observe(ev)
		return m.addText(convert.DeltaText(core.FormatAnthropic, ev))
	case m.pc.vendor == provider.VendorGemini || m.pc.vendor == provider.VendorVertex:
		m.setUsage(convert.UsageFromGemini(data))
		return m.addText(convert.GeminiResponseText(data))
	case strings.HasPrefix(event, "response.") || bytes.Contains(data, []byte(`"type":"response.`)):
		if m.rs == nil {
			m.rs = convert.NewResponsesMeter(false, 0)
		}
		m.rs.Observe(ev)
		return m.addText(convert.ResponsesDeltaText(ev))
	default:
		if m.oa == nil {
			m.oa = convert.NewMeter(core.FormatOpenAI, false, 0)
		}
		m.oa.Observe(ev)
		return m.addText(convert.DeltaText(core.FormatOpenAI, ev))
	}
}

func (m *passMeter) eventStreamMessage(msg provider.EventStreamMessage) bool {
	if msg.Headers[":message-type"] != "event" {
		return true
	}
	typ := msg.Headers[":event-type"]
	if m.pc.action == "converse-stream" {
		switch typ {
		case "metadata":
			m.setUsage(convert.UsageFromBedrock(msg.Payload))
		case "contentBlockDelta":
			var d struct {
				Delta struct {
					Text string `json:"text"`
				} `json:"delta"`
			}
			if json.Unmarshal(msg.Payload, &d) == nil {
				return m.addText(d.Delta.Text)
			}
		}
		return true
	}
	if typ != "chunk" {
		return true
	}
	var chunk struct {
		Bytes string `json:"bytes"`
	}
	if json.Unmarshal(msg.Payload, &chunk) != nil {
		return true
	}
	data, err := base64.StdEncoding.DecodeString(chunk.Bytes)
	if err != nil {
		return true
	}
	var head struct {
		Type string `json:"type"`
	}
	_ = json.Unmarshal(data, &head)
	ev := core.StreamEvent{Event: head.Type, Data: data}
	if m.id == "" {
		m.id = streamEventID(data)
	}
	if m.an == nil {
		m.an = convert.NewMeter(core.FormatAnthropic, false, 0)
	}
	m.an.Observe(ev)
	return m.addText(convert.DeltaText(core.FormatAnthropic, ev))
}

// flush finishes metering: a buffered JSON document is parsed now.
func (m *passMeter) flush() {
	if m.kind != passKindJSON || m.overflow || m.buf.Len() == 0 {
		return
	}
	body := m.buf.Bytes()
	m.buf = bytes.Buffer{}
	m.id = responseID(body)
	switch {
	case m.anthropicWire():
		u, ok := convert.UsageFromAnthropic(body)
		if !ok && m.pc.vendor == provider.VendorBedrock { // non-Claude InvokeModel bodies (Titan, Cohere ...)
			u, ok = bedrockInvokeUsage(body, m.header)
		}
		m.setUsage(u, ok)
		m.addText(convert.ResponseText(core.FormatAnthropic, body))
	case m.pc.vendor == provider.VendorBedrock:
		m.setUsage(convert.UsageFromBedrock(body))
		m.addText(bedrockConverseText(body))
	case m.pc.vendor == provider.VendorGemini || m.pc.vendor == provider.VendorVertex:
		docs := []json.RawMessage{body}
		if trimmed := bytes.TrimSpace(body); len(trimmed) > 0 && trimmed[0] == '[' { // streamGenerateContent without alt=sse
			docs = nil
			_ = json.Unmarshal(trimmed, &docs)
		}
		for _, d := range docs {
			m.setUsage(convert.UsageFromGemini(d))
			m.addText(convert.GeminiResponseText(d))
		}
		if !m.has {
			m.setUsage(vertexPredictUsage(body))
		}
	default:
		u, ok := convert.UsageFromOpenAI(body)
		if !ok || u.PromptTokens == 0 && u.CompletionTokens == 0 {
			if ru, rok := convert.UsageFromResponses(body); rok {
				u, ok = ru, true
			}
		}
		m.setUsage(u, ok)
		if t := convert.ResponseText(core.FormatOpenAI, body); t != "" {
			m.addText(t)
		} else {
			m.addText(convert.ResponsesOutputText(body))
		}
	}
}

func (m *passMeter) usage() (core.Usage, bool) {
	switch {
	case m.has:
		return m.u, true
	case m.an != nil:
		return m.an.Usage()
	case m.rs != nil:
		return m.rs.Usage()
	case m.oa != nil:
		return m.oa.Usage()
	}
	return core.Usage{}, false
}

// bedrockInvokeUsage reads usage of a non-Anthropic InvokeModel response: Titan's inputTextTokenCount, else the
// X-Amzn-Bedrock-*-Token-Count response headers.
func bedrockInvokeUsage(body []byte, h http.Header) (core.Usage, bool) {
	var doc struct {
		InputTextTokenCount int64 `json:"inputTextTokenCount"`
	}
	_ = json.Unmarshal(body, &doc)
	in, _ := strconv.ParseInt(h.Get("X-Amzn-Bedrock-Input-Token-Count"), 10, 64)
	out, _ := strconv.ParseInt(h.Get("X-Amzn-Bedrock-Output-Token-Count"), 10, 64)
	if in == 0 {
		in = doc.InputTextTokenCount
	}
	if in <= 0 && out <= 0 {
		return core.Usage{}, false
	}
	return core.Usage{PromptTokens: max(in, 0), CompletionTokens: max(out, 0)}, true
}

func bedrockConverseText(body []byte) string {
	var doc struct {
		Output struct {
			Message struct {
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
			} `json:"message"`
		} `json:"output"`
	}
	if json.Unmarshal(body, &doc) != nil {
		return ""
	}
	var b strings.Builder
	for _, c := range doc.Output.Message.Content {
		b.WriteString(c.Text)
	}
	return b.String()
}

// vertexPredictUsage reads the token statistics of a Vertex AI :predict embeddings response.
func vertexPredictUsage(body []byte) (core.Usage, bool) {
	var doc struct {
		Predictions []struct {
			Embeddings struct {
				Statistics struct {
					TokenCount float64 `json:"token_count"`
				} `json:"statistics"`
			} `json:"embeddings"`
		} `json:"predictions"`
	}
	if json.Unmarshal(body, &doc) != nil {
		return core.Usage{}, false
	}
	var n int64
	for _, p := range doc.Predictions {
		n += int64(p.Embeddings.Statistics.TokenCount)
	}
	return core.Usage{PromptTokens: n}, n > 0
}

// ---------- input text mapping for guardrails ----------

// mapVendorInputTexts applies fn to the user-visible text fields of a vendor request body and returns the
// rewritten copy with the number of texts visited (the input is never mutated).
func mapVendorInputTexts(pc *passCall, fn func(string) string) (map[string]any, int) {
	body := pc.body
	wire := func(format string) (map[string]any, int) {
		return convert.MapInputTexts(body, format, func(_, text string) string { return fn(text) })
	}
	switch pc.vendor {
	case provider.VendorAnthropic:
		return wire(core.FormatAnthropic)
	case provider.VendorOpenAI, provider.VendorAzure:
		if _, isResponses := body["input"]; isResponses && body["messages"] == nil {
			if s, ok := body["input"].(string); ok { // embeddings / responses with a plain string
				nb := shallowCopy(body)
				nb["input"] = fn(s)
				return nb, 1
			}
			return convert.MapResponsesInputTexts(body, func(_, text string) string { return fn(text) })
		}
		return wire(core.FormatOpenAI)
	case provider.VendorVertex:
		if pc.publisher == "anthropic" {
			return wire(core.FormatAnthropic)
		}
	case provider.VendorBedrock:
		if strings.HasPrefix(pc.action, "invoke") && body["messages"] != nil && body["anthropic_version"] != nil {
			return wire(core.FormatAnthropic)
		}
	}
	// Gemini (contents[].parts[].text, systemInstruction.parts[].text) and Bedrock Converse
	// (messages[].content[].text, system[].text): every "text" string under those keys.
	n := 0
	out := shallowCopy(body)
	for _, key := range []string{"contents", "systemInstruction", "system_instruction", "messages", "system", "inputText"} {
		if v, ok := body[key]; ok {
			out[key] = mapTextFields(v, fn, &n, 0)
		}
	}
	return out, n
}

// mapTextFields rebuilds a JSON value with fn applied to every string stored under a "text" key (and to a bare
// string at the top), leaving everything else shared with the input.
func mapTextFields(v any, fn func(string) string, n *int, depth int) any {
	if depth > 16 {
		return v
	}
	switch t := v.(type) {
	case string:
		if depth == 0 {
			*n++
			return fn(t)
		}
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = mapTextFields(e, fn, n, depth+1)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, e := range t {
			if s, ok := e.(string); ok && k == "text" {
				*n++
				out[k] = fn(s)
				continue
			}
			switch k {
			case "parts", "content", "toolResult", "functionResponse", "response":
				out[k] = mapTextFields(e, fn, n, depth+1)
			default:
				out[k] = e
			}
		}
		return out
	}
	return v
}
