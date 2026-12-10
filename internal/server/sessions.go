package server

import (
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"stllm/internal/auth"
	"stllm/internal/core"
)

// Sessions: a request may name the client session (conversation, agent run) it belongs to. The id is stored on
// its spend-log row so the calls of one session can be listed and totalled together. The gateway never invents
// one: a request without a session id has none.
//
// Sources, first match wins (the same ones LiteLLM reads, so clients written for it group identically):
//  1. the headers X-Stllm-Session-Id, X-Litellm-Session-Id, X-Litellm-Trace-Id;
//  2. the body: "litellm_session_id", metadata.session_id, litellm_metadata.session_id;
//  3. any "X-<vendor>-Session-Id" header (Claude Code sends X-Claude-Code-Session-Id), then X-Session-Id;
//     for Codex clients also its unprefixed session-id / thread-id headers;
//  4. Anthropic's metadata.user_id when it carries "…_session_<id>" (how Claude Code tags a conversation).
//
// A value is accepted only if it is 1 to 128 characters of [A-Za-z0-9_.:-] (it is stored, indexed and shown in
// the console); the vendor / unprefixed headers additionally need at least 8 characters, as in LiteLLM, so an
// unrelated short header value does not merge unrelated requests.

const maxSessionIDLen = 128

func validSessionID(s string, minLen int) bool {
	if len(s) < minLen || len(s) > maxSessionIDLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == ':') {
			return false
		}
	}
	return true
}

// requestSessionID extracts the session id of a data-plane request ("" = none). body may be nil.
func requestSessionID(r *http.Request, body map[string]any) string {
	h := r.Header
	for _, name := range [...]string{"X-Stllm-Session-Id", "X-Litellm-Session-Id", "X-Litellm-Trace-Id"} {
		if v := strings.TrimSpace(h.Get(name)); v != "" && validSessionID(v, 1) {
			return v
		}
	}
	if body != nil {
		if v, _ := body["litellm_session_id"].(string); validSessionID(v, 1) {
			return v
		}
		for _, field := range [...]string{"metadata", "litellm_metadata"} {
			if md, ok := body[field].(map[string]any); ok {
				if v, _ := md["session_id"].(string); validSessionID(v, 1) {
					return v
				}
			}
		}
	}
	// Vendor headers: the lexicographically first matching name, so the result does not depend on map order.
	var vendor []string
	for name := range h {
		if len(name) > len("X--Session-Id") && strings.HasPrefix(name, "X-") && strings.HasSuffix(name, "-Session-Id") &&
			name != "X-Stllm-Session-Id" && name != "X-Litellm-Session-Id" {
			vendor = append(vendor, name)
		}
	}
	sort.Strings(vendor)
	for _, name := range vendor {
		if v := strings.TrimSpace(h.Get(name)); validSessionID(v, 8) {
			return v
		}
	}
	if strings.Contains(strings.ToLower(r.UserAgent()), "codex") {
		for _, name := range [...]string{"Session-Id", "Session_id", "Thread-Id", "Conversation_id"} {
			if v := strings.TrimSpace(h.Get(name)); validSessionID(v, 8) {
				return v
			}
		}
	}
	if v := strings.TrimSpace(h.Get("X-Session-Id")); validSessionID(v, 8) {
		return v
	}
	if body != nil {
		if md, ok := body["metadata"].(map[string]any); ok {
			switch uid := md["user_id"].(type) {
			case string:
				if i := strings.LastIndex(uid, "_session_"); i >= 0 {
					if v := uid[i+len("_session_"):]; validSessionID(v, 8) {
						return v
					}
				}
			case map[string]any:
				if v, _ := uid["session_id"].(string); validSessionID(v, 8) {
					return v
				}
			}
		}
	}
	return ""
}

// sessionLogs serves LiteLLM's GET /spend/logs/session/ui?session_id=…: the paginated rows of one session,
// newest first, {"data", "total", "page", "page_size", "total_pages"}.
func (a *App) sessionLogs(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	sid := strings.TrimSpace(r.URL.Query().Get("session_id"))
	if sid == "" {
		return paramErr("session_id", "缺少参数 session_id (session_id is required)")
	}
	if !validSessionID(sid, 1) {
		return paramErr("session_id", "session_id 格式不正确")
	}
	forceQuery(r, "session_id", sid)
	return a.spendLogsPage(w, r, id)
}

// sessionList serves GET /spend/sessions: the sessions seen in a time range (default: the last 7 days), most
// recently active first, each with its request count, failures, tokens and cost. Filters as /spend/logs.
func (a *App) sessionList(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	ss, ok := a.store.(core.SessionStore)
	if !ok {
		return core.NewError(http.StatusNotImplemented, core.CodeInternal, "当前存储后端不支持会话视图")
	}
	f, err := a.logFilter(r)
	if err != nil {
		return err
	}
	if f.Start.IsZero() && f.End.IsZero() {
		f.Start = time.Now().AddDate(0, 0, -7)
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
	if !q.Has("page") && (q.Has("limit") || q.Has("offset")) {
		f.Page = page(r)
		size = f.Page.Limit
		pg = f.Page.Offset/size + 1
	} else {
		f.Page = core.Page{Limit: size, Offset: (pg - 1) * size}
	}
	rows, total, err := ss.Sessions(r.Context(), f)
	if err != nil {
		return err
	}
	if rows == nil {
		rows = []core.SessionRow{}
	}
	writeJSON(w, 200, map[string]any{
		"data": rows, "total": total, "page": pg, "page_size": size, "total_pages": (total + size - 1) / size, "currency": "CNY",
	})
	return nil
}
