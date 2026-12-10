package server

import (
	"fmt"
	"net/http"
	"strings"

	"stllm/internal/core"
)

// Endpoint gating: a deployment that declares which endpoints it serves (model_info.supported_endpoints with
// enforce_supported_endpoints, or a non-chat model_info.mode; see config/endpoints.go) is never sent a request
// of another endpoint. The check runs in two places:
//
//   - gateEndpoint, right after model access was checked: when no deployment of the requested model group
//     serves the endpoint and no fallback group could take the request either, the caller gets LiteLLM's 400
//     ("/v1/chat/completions is not supported by model=<name>. Supported endpoints: /v1/embeddings") before
//     any budget is touched or any upstream is called;
//   - endpointServes inside the router filter (state.residencyFilter): deployments that do not serve the
//     endpoint are not candidates, so a mixed group routes to the ones that do, and a group with none falls
//     through to its fallbacks.

// gatedEndpoints maps the endpoint kinds that are gated to their normalized path and to the path shown in
// errors. Endpoint kinds that are not listed (files, batches, pass-through, count_tokens, MCP …) are not gated.
var gatedEndpoints = map[string][2]string{
	core.EndpointChat:            {"/chat/completions", "/v1/chat/completions"},
	core.EndpointCompletions:     {"/completions", "/v1/completions"},
	core.EndpointMessages:        {"/messages", "/v1/messages"},
	core.EndpointResponses:       {"/responses", "/v1/responses"},
	core.EndpointEmbeddings:      {"/embeddings", "/v1/embeddings"},
	core.EndpointImages:          {"/images/generations", "/v1/images/generations"},
	core.EndpointImageEdits:      {"/images/edits", "/v1/images/edits"},
	core.EndpointRerank:          {"/rerank", "/v1/rerank"},
	core.EndpointSpeech:          {"/audio/speech", "/v1/audio/speech"},
	core.EndpointTranscription:   {"/audio/transcriptions", "/v1/audio/transcriptions"},
	core.EndpointRealtime:        {"/realtime", "/v1/realtime"},
	core.EndpointGenerateContent: {"/generatecontent", "generateContent"},
}

// endpointServes reports whether a deployment may serve a gateway endpoint kind.
func endpointServes(d *core.Deployment, endpoint string) bool {
	if len(d.Endpoints) == 0 {
		return true
	}
	want, gated := gatedEndpoints[endpoint]
	if !gated {
		return true
	}
	for _, e := range d.Endpoints {
		if e == want[0] {
			return true
		}
		// Google's two generation methods are one endpoint kind here.
		if endpoint == core.EndpointGenerateContent && e == "/streamgeneratecontent" {
			return true
		}
	}
	return false
}

// groupServes reports whether a model group has a deployment that serves the endpoint.
func (a *App) groupServes(group, endpoint string) bool {
	for _, d := range a.router.GroupDeployments(group) {
		if !d.Blocked && endpointServes(d, endpoint) {
			return true
		}
	}
	return false
}

// gateEndpoint refuses a request whose model group cannot serve the called endpoint, unless a fallback group
// can: the caller's own fallbacks (only those it may call) or the configured ones. Returns false after writing
// the error.
func (st *state) gateEndpoint() bool {
	want, gated := gatedEndpoints[st.endpoint]
	if !gated {
		return true
	}
	deps := st.a.router.GroupDeployments(st.group)
	if len(deps) == 0 {
		return true // nothing declared anything: the router reports the missing deployment
	}
	restricted := false
	for _, d := range deps {
		if len(d.Endpoints) == 0 || endpointServes(d, st.endpoint) {
			if !d.Blocked {
				return true
			}
			continue
		}
		restricted = true
	}
	if !restricted {
		return true // every deployment is blocked, none is restricted: not this gate's refusal
	}
	if st.body != nil {
		for _, name := range perRequestFallbacks(st.body, "fallbacks") {
			group, ok := st.a.router.Resolve(name)
			if ok && group != st.group && st.a.groupServes(group, st.endpoint) &&
				(st.id == nil || st.id.IsMaster || st.a.auth.CheckModel(st.id, name, group) == nil) {
				return true
			}
		}
	}
	for _, group := range st.a.router.FallbackGroups(st.model) {
		if st.a.groupServes(group, st.endpoint) {
			return true
		}
	}
	seen := map[string]bool{}
	var shown []string
	for _, d := range deps {
		for _, e := range d.EndpointsShown {
			if !seen[e] {
				seen[e] = true
				shown = append(shown, e)
			}
		}
	}
	e := core.NewError(http.StatusBadRequest, core.CodeInvalidRequest, fmt.Sprintf(
		"模型 %s 不支持该接口 (%s is not supported by model=%s. Supported endpoints: %s)",
		truncate(st.model, 128), want[1], truncate(st.model, 128), strings.Join(shown, ", ")))
	e.Param = "model"
	st.fail(e)
	return false
}
