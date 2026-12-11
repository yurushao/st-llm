package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"stllm/internal/auth"
	"stllm/internal/core"
	"stllm/internal/guardrail"
	"stllm/internal/guardrail/rulelang"
)

// custom_code guardrails on the server side: what a rule may read about the request, and the test endpoint
// behind the console's rule editor.

// requestInfo collects the facts a custom_code rule may read (guardrail.RequestInfo). Called only when the
// selected set holds such a guardrail.
func (st *state) requestInfo() *guardrail.RequestInfo {
	ri := &guardrail.RequestInfo{Model: st.model, UserID: st.id.UserID, TeamID: st.id.TeamID, TeamAlias: st.id.TeamAlias,
		KeyAlias: st.id.KeyAlias, EndUserID: st.log.EndUser}
	if md, ok := st.body["metadata"].(map[string]any); ok {
		ri.Metadata = md
	}
	if st.body != nil {
		ri.Tools = guardrail.ExtractDeclaredTools(st.body).Refs
	}
	return ri
}

// replyCapable reports whether the endpoint can answer a guardrail block with a normal completion whose
// text is the guardrail's message (Verdict.Reply). Everywhere else such a block is an HTTP 400.
func replyCapable(endpoint string) bool {
	return endpoint == core.EndpointChat || endpoint == core.EndpointMessages || endpoint == core.EndpointResponses
}

const maxCustomCodeTestText = 256 << 10

// customCodeTest compiles a rule and runs it once over a sample (POST /guardrails/custom_code/test): the
// console's editor uses it to show compile errors with their position and what the rule decides, before
// anything is saved. Nothing is stored. Global administrators only — it runs (sandboxed, bounded) code.
func (a *App) customCodeTest(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxGuardrailBody))
	if err != nil {
		return core.ErrBadRequest("请求体过大或无法读取")
	}
	var req struct {
		Code      string         `json:"custom_code"`
		Text      string         `json:"text"`
		InputType string         `json:"input_type"`
		Role      string         `json:"role"`
		Model     string         `json:"model"`
		UserID    string         `json:"user_id"`
		TeamID    string         `json:"team_id"`
		Metadata  map[string]any `json:"metadata"`
		Tools     []string       `json:"tools"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return core.ErrBadRequest("请求体不是合法的 JSON 对象")
	}
	if req.Code == "" {
		return paramErr("custom_code", "缺少 custom_code")
	}
	if len(req.Text) > maxCustomCodeTestText {
		return paramErr("text", "text 过长")
	}
	switch req.InputType {
	case "":
		req.InputType = "request"
	case "request", "response":
	default:
		return paramErr("input_type", "input_type 必须是 request 或 response")
	}
	if req.Role == "" {
		req.Role = "user"
		if req.InputType == "response" {
			req.Role = "assistant"
		}
	}
	in := &rulelang.Input{Texts: []string{req.Text}, InputType: req.InputType, Model: req.Model, UserID: req.UserID, TeamID: req.TeamID,
		Metadata: req.Metadata, Messages: []rulelang.Message{{Role: req.Role, Content: req.Text}}}
	for _, t := range req.Tools {
		if len(in.Tools) < 64 {
			in.Tools = append(in.Tools, rulelang.Tool{Name: t, Type: "function"})
		}
	}
	trial, err := guardrail.TryCustomCode(r.Context(), req.Code, in)
	if err != nil {
		var ce *rulelang.CompileError
		out := map[string]any{"compiled": false, "error": truncate(err.Error(), 1000)}
		if errors.As(err, &ce) {
			out["line"], out["column"], out["message"] = ce.Line, ce.Col, truncate(ce.Msg, 1000)
		}
		writeJSON(w, 200, out)
		return nil
	}
	writeJSON(w, 200, map[string]any{"compiled": true, "result": trial})
	return nil
}
