package server

import (
	"encoding/json"
	"strings"

	"stllm/internal/core"
	"stllm/internal/guardrail"
	"stllm/internal/provider"
)

// fromRole adapts the text callback of applyInputGuardrails to the (role, text) callbacks of the
// request walkers, recording the role as the origin of the text being checked: a tool result or an
// attached document is judged differently from what the user typed (see guardrail.Origin).
func (st *state) fromRole(fn func(string) string) func(role, text string) string {
	return func(role, text string) string {
		if role == "document" {
			st.inOrigin = guardrail.OriginDocument
		} else {
			st.inOrigin = guardrail.OriginOfRole(role)
		}
		out := fn(text)
		st.inOrigin = guardrail.OriginUnknown
		return out
	}
}

// transcriptBlocked checks the text of a transcription against the guardrails that inspect content
// handed to a model by an outside source (output-stage guardrails and prompt_injection): a transcript
// is typically pasted into a prompt next, and speech is one way to smuggle instructions into it. It
// returns true after answering the request with an error; the upstream call is billed either way.
// Nothing is masked: only a block is enforced.
func (st *state) transcriptBlocked(resp *provider.Response, usage core.Usage, cost float64) bool {
	if !st.gr.selected { // normally selectGuards ran for the request (form fields); keep its full selection
		st.guards = st.a.guard.Load().Select(st.id.Guardrails)
	}
	if !st.guards.HasToolResultChecks() {
		return false
	}
	text := transcriptText(resp)
	if text == "" {
		return false
	}
	t0 := st.tr.now()
	_, v := st.guards.CheckToolResult(st.r.Context(), guardrail.OriginTranscript, text)
	st.tr.guard("output", t0, &v)
	st.noteVerdict(v)
	if !v.Blocked {
		return false
	}
	st.a.metrics.GuardrailEvent(v.Guardrail, "block")
	msg := v.Message
	if msg == "" {
		msg = "转写内容触发了内容安全策略, 已被拦截"
	}
	e := core.NewError(400, core.CodeContentPolicy, msg)
	writeErr(st.w, st.r, e, st.format)
	st.log.Status, st.log.HTTPStatus, st.log.ErrorCode, st.log.ErrorMessage = "blocked", e.Status, e.Code, e.Message
	st.finish(usage, cost, nil)
	return true
}

// transcriptText extracts the transcribed text of a transcription response: the "text" field of the
// JSON formats (json, verbose_json), or the whole body of the textual ones (text, srt, vtt).
func transcriptText(resp *provider.Response) string {
	if resp == nil || len(resp.Body) == 0 {
		return ""
	}
	if strings.Contains(strings.ToLower(resp.ContentType), "json") || resp.Body[0] == '{' {
		var out struct {
			Text string `json:"text"`
		}
		if json.Unmarshal(resp.Body, &out) == nil {
			return out.Text
		}
		return ""
	}
	return string(resp.Body)
}
