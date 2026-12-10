package server

import (
	"net/http"
	"strconv"
	"strings"

	"stllm/internal/auth"
	"stllm/internal/core"
)

// LiteLLM's audit read API (GET /audit) served from the gateway's own audit log (also at /audit/logs in its
// native shape). LiteLLM addresses entries by table name and a created / updated / deleted action; the
// gateway records an action name per operation ("key.delete", "team.member_add", ...), mapped here.

var auditTables = map[string]string{
	"LiteLLM_VerificationToken": "key", "LiteLLM_TeamTable": "team", "LiteLLM_UserTable": "user",
	"LiteLLM_OrganizationTable": "organization", "LiteLLM_ProxyModelTable": "model", "LiteLLM_EndUserTable": "customer",
	"LiteLLM_BudgetTable": "budget", "LiteLLM_TagTable": "tag", "LiteLLM_ModelAccessGroup": "access_group",
}

func auditTableOf(targetType string) string {
	for table, t := range auditTables {
		if t == targetType {
			return table
		}
	}
	return targetType
}

// auditVerb classifies a gateway action name in LiteLLM's vocabulary.
func auditVerb(action string) string {
	_, op, _ := strings.Cut(action, ".")
	switch {
	case op == "new", op == "generate", op == "create":
		return "created"
	case op == "delete", strings.HasSuffix(op, "_delete") && !strings.HasPrefix(op, "member"):
		return "deleted"
	}
	return "updated"
}

func (a *App) litellmAudit(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	q := r.URL.Query()
	pg, _ := strconv.Atoi(q.Get("page"))
	size, _ := strconv.Atoi(q.Get("page_size"))
	if pg < 1 {
		pg = 1
	}
	if size < 1 {
		size = 10
	}
	size = min(size, 100)
	f := core.AuditFilter{TargetID: q.Get("object_id"), Actor: q.Get("changed_by"), Page: core.Page{Limit: size, Offset: (pg - 1) * size}}
	if t := q.Get("table_name"); t != "" {
		f.TargetType = auditTables[t]
		if f.TargetType == "" {
			f.TargetType = t
		}
	}
	var err error
	if f.Start, err = a.parseTime(q.Get("start_date"), false); err != nil {
		return err
	}
	if f.End, err = a.parseTime(q.Get("end_date"), true); err != nil {
		return err
	}
	verb := q.Get("action")
	if verb != "" {
		// The verb selects action names; without a table it cannot be turned into an index-friendly filter,
		// so the known target types are enumerated.
		types := []string{f.TargetType}
		if f.TargetType == "" {
			types = types[:0]
			for _, t := range auditTables {
				types = append(types, t)
			}
		}
		ops := map[string][]string{
			"created": {"new", "generate", "create"},
			"deleted": {"delete"},
			"updated": {"update", "block", "unblock", "regenerate", "reset_spend", "member_add", "member_update", "member_delete", "bulk_update"},
		}[verb]
		if ops == nil {
			return paramErr("action", "action 仅支持 created / updated / deleted")
		}
		for _, t := range types {
			for _, op := range ops {
				f.Actions = append(f.Actions, t+"."+op)
			}
		}
	}
	logs, total, err := a.store.QueryAudit(r.Context(), f)
	if err != nil {
		return err
	}
	view := func(l *core.AuditLog) map[string]any {
		out := map[string]any{
			"id": l.ID, "updated_at": l.Time, "changed_by": l.Actor, "changed_by_api_key": nil,
			"action": auditVerb(l.Action), "table_name": auditTableOf(l.TargetType), "object_id": l.TargetID,
			"before_value": nil, "updated_values": nil, "stllm_action": l.Action, "success": l.Success,
		}
		if auditVerb(l.Action) == "deleted" {
			out["before_value"] = l.Detail
		} else {
			out["updated_values"] = l.Detail
		}
		return out
	}
	rows := make([]any, 0, len(logs))
	for i := range logs {
		rows = append(rows, view(&logs[i]))
	}
	totalPages := (total + size - 1) / size
	writeJSON(w, 200, map[string]any{"audit_logs": rows, "total": total, "page": pg, "page_size": size, "total_pages": totalPages})
	return nil
}
