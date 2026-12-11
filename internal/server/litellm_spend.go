package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"stllm/internal/auth"
	"stllm/internal/core"
)

// LiteLLM call_type names for our endpoints.
var callTypes = map[string]string{
	core.EndpointChat: "acompletion", core.EndpointMessages: "anthropic_messages", core.EndpointCompletions: "atext_completion",
	core.EndpointEmbeddings: "aembedding", core.EndpointImages: "aimage_generation", core.EndpointRerank: "arerank",
	core.EndpointSpeech: "aspeech", core.EndpointTranscription: "atranscription", core.EndpointResponses: "aresponses",
	core.EndpointImageEdits: "aimage_edit",
}

// spendLogView renders one request record with both the native field names (used by the console) and the
// LiteLLM SpendLogs ones (api_key, spend, model, startTime ...), so tooling written for either works.
// "status" keeps the native values (success | failure | blocked | cancelled); metadata.status carries
// LiteLLM's binary success/failure.
//
// request_id follows LiteLLM: it is the id the client saw in the response body (chatcmpl-…, msg_…, resp_…;
// a cache hit has its own "<id>_cache_hit<n>"), falling back to the gateway's request id for rows without
// one (failures, endpoints whose responses carry no id). The gateway's own id — the X-Request-Id /
// x-litellm-call-id response header, and the key of exactly-once accounting — is always in
// gateway_request_id and litellm_call_id. /spend/logs?request_id= accepts either.
func spendLogView(l *core.SpendLog) map[string]any {
	var m map[string]any
	_ = remarshal(l, &m)
	callType := callTypes[l.Endpoint]
	if callType == "" {
		callType = l.Endpoint
	}
	if strings.HasPrefix(l.Endpoint, "passthrough:") { // vendor pass-through routes (passthrough.go); "endpoint" keeps the vendor
		callType = "pass_through_endpoint"
	}
	status := l.Status
	if status != "success" {
		status = "failure"
	}
	meta := map[string]any{
		"user_api_key": l.KeyHash, "user_api_key_alias": nilIfBlank(l.KeyAlias), "user_api_key_team_id": nilIfBlank(l.TeamID),
		"user_api_key_user_id": nilIfBlank(l.UserID), "status": status, "attempts": l.Attempts,
		"user_api_key_project_id": nilIfBlank(l.ProjectID), // LiteLLM keeps a row's project in its metadata
	}
	if l.Status != "success" {
		meta["error_information"] = map[string]any{
			"error_code": strconv.Itoa(l.HTTPStatus), "error_class": l.ErrorCode, "error_message": l.ErrorMessage,
		}
	}
	if l.CostBreakdown != nil { // where LiteLLM keeps it (metadata.cost_breakdown); also at the top level as cost_breakdown
		meta["cost_breakdown"] = l.CostBreakdown
	}
	if len(l.GuardrailInfo) > 0 { // LiteLLM's metadata.guardrail_information (and applied_guardrails: the names)
		meta["guardrail_information"] = l.GuardrailInfo
		meta["applied_guardrails"] = guardInfoNames(l.GuardrailInfo)
	}
	if l.Prompt != nil { // LiteLLM's metadata.prompt_management_metadata (without prompt_variables); see prompt_request.go
		meta["prompt_management_metadata"] = l.Prompt
	}
	tags := l.Tags
	if tags == nil {
		tags = []string{}
	}
	for k, v := range map[string]any{
		"api_key": l.KeyHash, "spend": l.Cost, "model": l.UpstreamModel, "model_id": l.DeploymentID, "model_group": l.ModelGroup,
		"custom_llm_provider": l.Provider, "call_type": callType, "startTime": l.StartTime, "endTime": l.EndTime,
		"user": l.UserID, "end_user": l.EndUser, "request_tags": tags, "requester_ip_address": l.ClientIP,
		"cache_hit": map[bool]string{true: "True", false: "False"}[l.CacheHit],
		"metadata":  meta, "litellm_call_id": l.RequestID, "gateway_request_id": l.RequestID,
	} {
		m[k] = v
	}
	if l.ResponseID != "" {
		m["request_id"] = l.ResponseID
	}
	delete(m, "auto_create_end_user")
	delete(m, "skip_user_spend")
	if l.UpstreamModel == "" {
		m["model"] = l.ModelGroup
	}
	if l.RequestBody != "" {
		var req any
		if json.Unmarshal([]byte(l.RequestBody), &req) == nil {
			m["proxy_server_request"] = req
			if obj, ok := req.(map[string]any); ok {
				m["messages"] = obj["messages"]
			}
		}
	}
	if l.ResponseBody != "" {
		m["response"] = l.ResponseBody
	}
	return m
}

func nilIfBlank(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func spendLogViews(logs []core.SpendLog) []any {
	out := make([]any, len(logs))
	for i := range logs {
		out[i] = spendLogView(&logs[i])
	}
	return out
}

// spendLogs serves GET /spend/logs.
// With limit/offset (the console's paging) it answers {"data": [...], "total": n}; without them it answers a
// bare JSON array like LiteLLM's /spend/logs, newest first, capped at 1000 rows.
func (a *App) spendLogs(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	f, err := a.logFilter(r)
	if err != nil {
		return err
	}
	q := r.URL.Query()
	paged := q.Has("limit") || q.Has("offset")
	if !paged {
		f.Page = core.Page{Limit: 1000}
	}
	logs, total, err := a.store.QueryLogs(r.Context(), f)
	if err != nil {
		return err
	}
	if paged {
		writeJSON(w, 200, map[string]any{"data": spendLogViews(logs), "total": total})
		return nil
	}
	writeJSON(w, 200, spendLogViews(logs))
	return nil
}

// spendLogsPage serves LiteLLM's paginated variants (/spend/logs/v2, /spend/logs/ui):
// {"data": [...], "total", "page", "page_size", "total_pages"}.
func (a *App) spendLogsPage(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	f, err := a.logFilter(r)
	if err != nil {
		return err
	}
	q := r.URL.Query()
	pg, _ := strconv.Atoi(q.Get("page"))
	size, _ := strconv.Atoi(q.Get("page_size"))
	if pg < 1 {
		pg = 1
	}
	if size < 1 {
		size = 50
	}
	if size > 100 {
		size = 100
	}
	f.Page = core.Page{Limit: size, Offset: (pg - 1) * size}
	logs, total, err := a.store.QueryLogs(r.Context(), f)
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{
		"data": spendLogViews(logs), "total": total, "page": pg, "page_size": size, "total_pages": (total + size - 1) / size,
	})
	return nil
}
