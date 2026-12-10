package server

import "stllm/internal/core"

// refuseRealtimeUnderToolGuard fails closed for callers governed by a tool_permission guardrail.
//
// Realtime sessions declare tools in session.update and receive function calls as server events (or, for WebRTC
// calls, on a channel the gateway only observes), and that traffic is not evaluated against tool-permission
// rules. Serving such a caller would silently bypass a security control, so the session is refused instead.
// Returns true after writing the error.
func (st *state) refuseRealtimeUnderToolGuard() bool {
	if !st.gr.selected && !st.selectGuards() {
		return true
	}
	if st.guards.HasToolAny() {
		st.fail(core.ErrForbidden(core.CodePermissionDenied,
			"当前密钥受工具权限护栏约束, 而 Realtime 会话中的工具声明与调用无法被该护栏检查, 因此拒绝建立会话 "+
				"(realtime sessions are not available to callers governed by a tool_permission guardrail)"))
		return true
	}
	return false
}
