package server

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"stllm/internal/auth"
	"stllm/internal/config"
	"stllm/internal/core"
	"stllm/internal/preset"
	"stllm/internal/secure"
)

//go:embed web
var webFS embed.FS

func (a *App) registerUI(mux *routeMux) {
	serve := func(w http.ResponseWriter, r *http.Request) {
		if !a.adminIPs.Empty() && !a.adminIPs.Contains(clientIP(r)) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		b, err := webFS.ReadFile("web/index.html")
		if err != nil {
			http.Error(w, "ui not built", http.StatusNotFound)
			return
		}
		h := w.Header()
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Cache-Control", "no-cache")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		_, _ = w.Write(b)
	}
	mux.HandleFunc("GET /ui", serve)
	mux.HandleFunc("GET /ui/", serve)
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/ui/", http.StatusFound) })
}

func (a *App) registerAdmin(mux *routeMux) {
	rd := func(pattern string, h adminHandler) { mux.HandleFunc(pattern, a.admin(false, h)) }
	wr := func(pattern string, h adminHandler) { mux.HandleFunc(pattern, a.admin(true, h)) }

	// Routes a team administrator may also use (/key/generate|update|delete|regenerate|block|unblock|list,
	// /team/info|update, /spend/logs*, /spend/summary) are registered with delegation in registerIdentity.
	a.registerIdentity(mux, rd, wr)
	wr("POST /key/reset_spend", a.resetSpend("key"))
	wr("POST /key/{key}/reset_spend", a.resetSpend("key"))
	wr("POST /team/reset_spend", a.resetSpend("team"))
	wr("POST /user/reset_spend", a.resetSpend("user"))
	wr("POST /key/bulk_update", a.keyBulkUpdate)
	mux.HandleFunc("POST /key/health", a.keyHealth)
	mux.HandleFunc("GET /key/info", a.keyInfo) // self-service for ordinary keys

	a.registerProjects(mux)
	mux.HandleFunc("POST /team/new", a.delegated(true, a.teamNew, a.taTeamNew))
	mux.HandleFunc("POST /team/delete", a.delegated(true, a.teamDelete, a.taTeamDelete))
	wr("POST /organization/new", a.orgNew)
	wr("POST /organization/update", a.orgUpdate)
	wr("PATCH /organization/update", a.orgUpdate)
	wr("POST /organization/delete", a.orgDelete)
	wr("DELETE /organization/delete", a.orgDelete)
	mux.HandleFunc("GET /organization/info", a.delegated(false, a.orgInfo, a.taOrgRead(false)))
	mux.HandleFunc("GET /organization/list", a.delegated(false, a.orgList, a.taOrgRead(true)))
	wr("POST /organization/member_add", a.orgMembers("add"))
	wr("POST /organization/member_update", a.orgMembers("update"))
	wr("PATCH /organization/member_update", a.orgMembers("update"))
	wr("POST /organization/member_delete", a.orgMembers("delete"))
	wr("DELETE /organization/member_delete", a.orgMembers("delete"))
	wr("POST /team/block", a.teamBlock(true))
	wr("POST /team/unblock", a.teamBlock(false))
	mux.HandleFunc("GET /team/list", a.delegated(false, a.teamList, a.taTeamList))
	mux.HandleFunc("GET /auth/whoami", a.whoami)

	wr("POST /user/new", a.userNew)
	wr("POST /user/update", a.userUpdate)
	wr("POST /user/delete", a.userDelete)
	rd("GET /user/info", a.userInfo)
	rd("GET /user/list", a.userList)

	wr("POST /model/new", a.modelNew)
	wr("POST /model/update", a.modelUpdate)
	wr("POST /model/delete", a.modelDelete)
	wr("POST /model/block", a.modelBlock(true))
	wr("POST /model/unblock", a.modelBlock(false))
	rd("GET /model/info", a.modelInfo)
	rd("GET /v1/model/info", a.modelInfo)

	a.registerLiteLLMReports(rd)
	a.registerUsageReports(mux, rd)
	rd("GET /audit/logs", a.auditLogs)
	rd("GET /audit", a.litellmAudit)

	rd("GET /admin/status", a.adminStatus)
	rd("GET /openapi.json", a.openAPI)
	rd("GET /callbacks/list", a.callbacksList)
	rd("POST /cost/estimate", a.costEstimate)
	rd("GET /providers", a.providers)
	wr("POST /config/reload", a.configReload)
	rd("GET /health", a.healthProbe)
	a.registerRuntime(mux, rd, wr) // sessions, request queue, runtime router settings, credentials; see runtime_routes.go
	a.registerGuardrails(rd, wr)   // runtime guardrail registry; see guardrails_admin.go
	a.registerPrompts(mux, rd, wr) // prompt management; see prompts_admin.go
	a.registerPolicies(rd, wr)     // guardrail policies; see policies.go
	metrics := a.admin(false, func(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
		a.metrics.Handler().ServeHTTP(w, r)
		return nil
	})
	mux.HandleFunc("GET /metrics", metrics)
	mux.HandleFunc("GET /metrics/{$}", metrics) // LiteLLM serves its exposition at /metrics/; scrape configs written for it keep working
}

type adminHandler func(w http.ResponseWriter, r *http.Request, id *auth.Identity) error

// adminAuth enforces the management-plane controls: IP allow-list, brute-force throttle, role.
func (a *App) adminAuth(w http.ResponseWriter, r *http.Request, write bool) (*auth.Identity, bool) {
	id, ok := a.adminIdentity(w, r)
	if !ok {
		return nil, false
	}
	if !isGlobal(id, write) {
		writeErr(w, r, errNotAllowed(r), core.FormatOpenAI)
		return nil, false
	}
	return id, true
}

// adminIdentity authenticates a management request behind the IP allow-list and the brute-force throttle.
// It decides nothing about roles: callers must authorize the identity (adminAuth, or delegated in authz.go).
func (a *App) adminIdentity(w http.ResponseWriter, r *http.Request) (*auth.Identity, bool) {
	ip := clientIP(r)
	if !a.adminIPs.Empty() && !a.adminIPs.Contains(ip) {
		writeErr(w, r, core.ErrForbidden(core.CodePermissionDenied, "来源 IP 不允许访问管理接口"), core.FormatOpenAI)
		return nil, false
	}
	if !a.throttle.Allow(ip) {
		writeErr(w, r, core.ErrRateLimited("认证失败次数过多, 请稍后再试", 15*time.Minute), core.FormatOpenAI)
		return nil, false
	}
	id, err := a.auth.Authenticate(r.Context(), bearer(r), ip)
	if err != nil {
		e := core.AsError(err)
		if e.Status == http.StatusUnauthorized && e.Code != core.CodeTokenExpired { // an expired signed token is not a guess
			a.throttle.Fail(ip)
		}
		writeErr(w, r, e, core.FormatOpenAI)
		return nil, false
	}
	a.throttle.Success(ip)
	return id, true
}

func (a *App) admin(write bool, h adminHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := a.adminAuth(w, r, write)
		if !ok {
			return
		}
		if err := h(w, r, id); err != nil {
			e := core.AsError(translateStoreErr(err))
			if e.Status >= 500 {
				a.log.Error("admin request failed", "path", r.URL.Path, "request_id", reqID(r), "err", err.Error())
			}
			writeErr(w, r, e, core.FormatOpenAI)
		}
	}
}

func translateStoreErr(err error) error {
	if errors.Is(err, core.ErrStoreNotFound) {
		return core.ErrNotFound("对象不存在")
	}
	return err
}

func actor(id *auth.Identity) string {
	if strings.HasPrefix(id.KeyAlias, "user:") { // console user (password login), including owners
		return id.KeyAlias
	}
	if id.IsMaster {
		return "master"
	}
	if id.KeyAlias != "" {
		return id.KeyAlias
	}
	if len(id.KeyHash) >= 12 {
		return "key:" + id.KeyHash[:12]
	}
	return "key"
}

func (a *App) audit(r *http.Request, id *auth.Identity, action, targetType, targetID string, detail map[string]any) {
	entry := &core.AuditLog{
		ID: newID("aud-"), Time: time.Now(), Actor: actor(id), Action: action, TargetType: targetType, TargetID: targetID,
		Detail: detail, ClientIP: clientIP(r), Success: true,
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Second)
	defer cancel()
	if err := a.store.InsertAudit(ctx, entry); err != nil {
		a.log.Error("写入审计日志失败", "action", action, "target", targetID, "err", err)
	}
}

// ---------- request patch helpers ----------

type patch map[string]json.RawMessage

func readPatch(w http.ResponseWriter, r *http.Request) (patch, error) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		return nil, core.ErrBadRequest("读取请求体失败")
	}
	p := patch{}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return p, nil
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, core.ErrBadRequest("请求体不是合法的 JSON 对象")
	}
	return p, nil
}

func (p patch) has(k string) bool { _, ok := p[k]; return ok }

func (p patch) isNull(k string) bool { return string(p[k]) == "null" }

func pget[T any](p patch, k string, dst *T) error {
	raw, ok := p[k]
	if !ok {
		return nil
	}
	if string(raw) == "null" {
		var zero T
		*dst = zero
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		e := core.ErrBadRequest(fmt.Sprintf("参数 %s 类型不正确", k))
		e.Param = k
		return e
	}
	return nil
}

func (p patch) optFloat(k string, dst **float64) error {
	raw, ok := p[k]
	if !ok {
		return nil
	}
	if string(raw) == "null" {
		*dst = nil
		return nil
	}
	var f float64
	if err := json.Unmarshal(raw, &f); err != nil || f < 0 {
		e := core.ErrBadRequest(fmt.Sprintf("参数 %s 必须是非负数字或 null", k))
		e.Param = k
		return e
	}
	*dst = &f
	return nil
}

var idPattern = regexp.MustCompile(`^[A-Za-z0-9_.:@-]{1,128}$`)

func validID(kind, id string) error {
	if !idPattern.MatchString(id) {
		return core.ErrBadRequest(kind + " 只能包含字母、数字和 _ . : @ - , 且长度不超过 128")
	}
	return nil
}

// budgetWindow applies budget_duration: validates it and (re)starts the reset schedule.
func (a *App) budgetWindow(p patch, duration *string, resetAt **time.Time) error {
	if !p.has("budget_duration") {
		return nil
	}
	if err := pget(p, "budget_duration", duration); err != nil {
		return err
	}
	if *duration == "" {
		*resetAt = nil
		return nil
	}
	next, err := auth.NextReset(time.Now(), *duration, a.loc)
	if err != nil {
		return core.ErrBadRequest(err.Error())
	}
	*resetAt = &next
	return nil
}

func nonNeg(name string, vals ...int64) error {
	for _, v := range vals {
		if v < 0 {
			return core.ErrBadRequest(name + " 不能为负数")
		}
	}
	return nil
}

// ---------- keys ----------

func (a *App) applyKeyPatch(ctx context.Context, p patch, k *core.KeyRecord, id *auth.Identity) error {
	mcpKept := mcpKeepPerm(k.Metadata)               // gateway-owned metadata slot (MCP object_permission); see mcp_perms.go
	reserved := k.Metadata[auth.ReservedMetadataKey] // gateway-owned slot (router_settings); see autoroute.go
	for _, e := range []error{
		pget(p, "key_alias", &k.Alias), pget(p, "team_id", &k.TeamID), pget(p, "user_id", &k.UserID),
		pget(p, "models", &k.Models), pget(p, "rpm_limit", &k.RPM), pget(p, "tpm_limit", &k.TPM),
		pget(p, "max_parallel_requests", &k.MaxParallel), pget(p, "blocked", &k.Blocked), pget(p, "cn_only", &k.CNOnly),
		pget(p, "allowed_ips", &k.AllowedIPs), pget(p, "guardrails", &k.Guardrails), pget(p, "metadata", &k.Metadata),
		p.optFloat("max_budget", &k.MaxBudget), a.budgetWindow(p, &k.BudgetDuration, &k.BudgetResetAt),
	} {
		if e != nil {
			return e
		}
	}
	if err := a.mcpApplyPerm(p, &k.Metadata, mcpKept); err != nil {
		return err
	}
	if err := nonNeg("限流参数", k.RPM, k.TPM, int64(k.MaxParallel)); err != nil {
		return err
	}
	if err := applyKeyModelBudgets(p, k); err != nil {
		return err
	}
	if _, err := a.applyKeyExt(ctx, p, k); err != nil {
		return err
	}
	if err := applyKeyRouterSettings(p, k, reserved); err != nil {
		return err
	}
	if len(k.Alias) > 128 {
		return core.ErrBadRequest("key_alias 长度不能超过 128")
	}
	if p.has("role") {
		var role string
		if err := pget(p, "role", &role); err != nil {
			return err
		}
		switch role {
		case "", core.RoleUser:
			k.Role = core.RoleUser
		case core.RoleAdmin, core.RoleViewer:
			if !id.IsMaster {
				return core.ErrForbidden(core.CodePermissionDenied, "只有主密钥可以创建或修改管理角色的密钥")
			}
			k.Role = role
		default:
			return core.ErrBadRequest("role 仅支持 user / viewer / admin")
		}
	}
	if len(k.AllowedIPs) > 0 {
		if _, err := secure.ParseCIDRs(k.AllowedIPs); err != nil {
			return core.ErrBadRequest("allowed_ips 含有无效的 IP 或 CIDR")
		}
	}
	if p.has("duration") {
		var d string
		if err := pget(p, "duration", &d); err != nil {
			return err
		}
		if d == "" {
			k.ExpiresAt = nil
		} else {
			t, err := auth.AddSpan(time.Now(), d)
			if err != nil {
				return core.ErrBadRequest(err.Error())
			}
			k.ExpiresAt = &t
		}
	}
	if p.has("expires") {
		if p.isNull("expires") {
			k.ExpiresAt = nil
		} else {
			var t time.Time
			if err := pget(p, "expires", &t); err != nil {
				return core.ErrBadRequest("expires 必须是 RFC3339 时间")
			}
			k.ExpiresAt = &t
		}
	}
	if p.has("team_id") && k.TeamID != "" {
		if _, err := a.store.GetTeam(ctx, k.TeamID); err != nil {
			if errors.Is(err, core.ErrStoreNotFound) {
				return core.ErrBadRequest("team_id 不存在: " + k.TeamID)
			}
			return err
		}
	}
	if p.has("user_id") && k.UserID != "" {
		if err := validID("user_id", k.UserID); err != nil {
			return err
		}
	}
	return a.applyKeyProject(ctx, p, k)
}

func (a *App) keyGenerate(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	k := &core.KeyRecord{Role: core.RoleUser, CreatedAt: time.Now(), CreatedBy: actor(id)}
	if err := a.applyKeyPatch(r.Context(), p, k, id); err != nil {
		return err
	}
	guardCtl, err := applyGuardControls(id, "key", p, nil, &k.Metadata) // global administrators only
	if err != nil {
		return err
	}
	var plain string
	if err := pget(p, "key", &plain); err != nil {
		return err
	}
	if plain == "" {
		plain = secure.GenerateKey()
	} else if !strings.HasPrefix(plain, "sk-") || len(plain) < 20 || len(plain) > 200 {
		return core.ErrBadRequest("自定义 key 必须以 sk- 开头且长度在 20~200 之间")
	}
	if a.auth.IsMaster(plain) {
		return core.ErrBadRequest("自定义 key 不能与主密钥相同")
	}
	k.Hash, k.Prefix = a.suite.HashKey(plain), secure.MaskKey(plain)
	if err := a.saveWindows(r.Context(), core.ScopeKey, k.Hash, k.BudgetLimits, true); err != nil {
		return err
	}
	if err := a.store.CreateKey(r.Context(), k); err != nil {
		return err
	}
	a.auth.Invalidate("key", k.Hash)
	a.audit(r, id, "key.generate", "key", k.Hash, map[string]any{"alias": k.Alias, "team_id": k.TeamID, "user_id": k.UserID, "role": k.Role, "project_id": k.ProjectID})
	a.auditGuardControls(r, id, "key", k.Hash, guardCtl, k.Metadata)
	out := keyView(k)
	out["key"] = plain
	writeJSON(w, 200, out)
	return nil
}

var hexHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

// keyHashOf accepts either the plaintext key or its stored hash.
func (a *App) keyHashOf(s string) string {
	s = strings.TrimSpace(s)
	if hexHash.MatchString(s) || strings.HasPrefix(s, "jwt:") { // "jwt:…" is the pseudo key hash of a JWT/SSO subject
		return s
	}
	return a.suite.HashKey(s)
}

// updateKey applies one /key/update-style patch (shared by /key/update and /key/bulk_update).
func (a *App) updateKey(r *http.Request, id *auth.Identity, p patch) (*core.KeyRecord, error) {
	var ref string
	if err := pget(p, "key", &ref); err != nil || ref == "" {
		return nil, core.ErrBadRequest("缺少参数 key")
	}
	hash := a.keyHashOf(ref)
	k, err := a.store.GetKey(r.Context(), hash)
	if err != nil {
		return nil, err
	}
	if k.Role != core.RoleUser && k.Role != "" && !id.IsMaster {
		return nil, core.ErrForbidden(core.CodePermissionDenied, "只有主密钥可以修改管理角色的密钥")
	}
	metaBefore := shallowCopy(k.Metadata) // a snapshot: the patch is decoded into the same map
	if err := a.applyKeyPatch(r.Context(), p, k, id); err != nil {
		return nil, err
	}
	guardCtl, err := applyGuardControls(id, "key", p, metaBefore, &k.Metadata) // global administrators only
	if err != nil {
		return nil, err
	}
	if p.has("budget_limits") {
		if err := a.saveWindows(r.Context(), core.ScopeKey, hash, k.BudgetLimits, false); err != nil {
			return nil, err
		}
	}
	if err := a.store.UpdateKey(r.Context(), k); err != nil {
		return nil, err
	}
	a.auth.Invalidate("key", hash)
	fields := patch{}
	for f, v := range p {
		if f != "key" {
			fields[f] = v
		}
	}
	a.audit(r, id, "key.update", "key", hash, map[string]any{"fields": patchKeys(fields)})
	a.auditGuardControls(r, id, "key", hash, guardCtl, k.Metadata)
	return k, nil
}

func (a *App) keyUpdate(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	k, err := a.updateKey(r, id, p)
	if err != nil {
		return err
	}
	writeJSON(w, 200, keyView(k))
	return nil
}

func patchKeys(p patch) []string {
	out := make([]string, 0, len(p))
	for k := range p {
		out = append(out, k)
	}
	return out
}

func (a *App) keyDelete(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	var keys []string
	if err := pget(p, "keys", &keys); err != nil {
		return err
	}
	var single string
	_ = pget(p, "key", &single)
	if single != "" {
		keys = append(keys, single)
	}
	var aliases []string
	if err := pget(p, "key_aliases", &aliases); err != nil { // LiteLLM: delete by alias
		return err
	}
	for _, alias := range aliases {
		if alias == "" {
			continue
		}
		cand, _, lerr := a.store.ListKeys(r.Context(), core.KeyFilter{Search: alias, Page: core.Page{Limit: 1000}})
		if lerr != nil {
			return lerr
		}
		for i := range cand {
			if cand[i].Alias == alias {
				keys = append(keys, cand[i].Hash)
			}
		}
	}
	if len(keys) == 0 && len(aliases) == 0 {
		return core.ErrBadRequest("缺少参数 keys (或 key_aliases)")
	}
	deleted := []string{}
	for _, ref := range keys {
		hash := a.keyHashOf(ref)
		k, gerr := a.store.GetKey(r.Context(), hash)
		if gerr != nil {
			if errors.Is(gerr, core.ErrStoreNotFound) {
				continue
			}
			return gerr
		}
		if k.Role != core.RoleUser && k.Role != "" && !id.IsMaster {
			return core.ErrForbidden(core.CodePermissionDenied, "只有主密钥可以删除管理角色的密钥")
		}
		if derr := a.deleteKey(r.Context(), hash, actor(id)); derr != nil && !errors.Is(derr, core.ErrStoreNotFound) {
			return derr
		}
		a.auth.Invalidate("key", hash)
		a.audit(r, id, "key.delete", "key", hash, map[string]any{"alias": k.Alias})
		deleted = append(deleted, hash)
	}
	writeJSON(w, 200, map[string]any{"deleted_keys": deleted})
	return nil
}

// keyRegenerate rotates the secret of a key while keeping its settings and spend history.
func (a *App) keyRegenerate(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	var ref string
	if err := pget(p, "key", &ref); err != nil || ref == "" {
		return core.ErrBadRequest("缺少参数 key")
	}
	oldHash := a.keyHashOf(ref)
	k, err := a.store.GetKey(r.Context(), oldHash)
	if err != nil {
		return err
	}
	if k.Role != core.RoleUser && k.Role != "" && !id.IsMaster {
		return core.ErrForbidden(core.CodePermissionDenied, "只有主密钥可以轮换管理角色的密钥")
	}
	// grace_period (LiteLLM): keep the old secret valid for a while so clients can roll over without downtime.
	var grace string
	if err := pget(p, "grace_period", &grace); err != nil {
		return err
	}
	var graceUntil time.Time
	if grace != "" {
		if graceUntil, err = auth.AddSpan(time.Now(), grace); err != nil {
			return core.ErrBadRequest("grace_period: " + err.Error())
		}
		if graceUntil.Sub(time.Now()) > 30*24*time.Hour {
			return core.ErrBadRequest("grace_period 不能超过 30 天")
		}
	}
	plain := secure.GenerateKey()
	nk := *k
	nk.Hash, nk.Prefix, nk.CreatedAt, nk.CreatedBy, nk.LastUsedAt = a.suite.HashKey(plain), secure.MaskKey(plain), time.Now(), actor(id), nil
	if len(k.BudgetLimits) > 0 {
		// The rotated key continues the old key's budget windows (spend and reset times), like its main budget.
		bs, berr := a.budgets()
		if berr != nil {
			return berr
		}
		rows, lerr := bs.ListBudgetWindows(r.Context(), core.ScopeKey, oldHash)
		if lerr != nil {
			return lerr
		}
		carried := make([]core.BudgetWindow, 0, len(k.BudgetLimits))
		for _, c := range k.BudgetLimits {
			w := core.BudgetWindow{Duration: c.Duration, MaxBudget: c.MaxBudget}
			for _, row := range rows {
				if row.Duration == c.Duration {
					w.Spend, w.ResetAt = row.Spend, row.ResetAt
				}
			}
			if w.ResetAt == nil {
				if next, nerr := auth.NextReset(time.Now(), c.Duration, a.loc); nerr == nil {
					w.ResetAt = &next
				}
			}
			carried = append(carried, w)
		}
		if err := bs.SetBudgetWindows(r.Context(), core.ScopeKey, nk.Hash, carried, true); err != nil {
			return err
		}
	}
	if err := a.store.CreateKey(r.Context(), &nk); err != nil {
		return err
	}
	if graceUntil.IsZero() {
		if err := a.store.DeleteKey(r.Context(), oldHash); err != nil {
			return err
		}
	} else {
		// the old key lives on as its own record that expires at the end of the grace period (never later than it already would)
		if k.ExpiresAt == nil || graceUntil.Before(*k.ExpiresAt) {
			k.ExpiresAt = &graceUntil
		}
		if err := a.store.UpdateKey(r.Context(), k); err != nil {
			return err
		}
	}
	a.auth.Invalidate("key", oldHash)
	a.audit(r, id, "key.regenerate", "key", nk.Hash, map[string]any{"old": oldHash, "alias": nk.Alias, "grace_period": grace})
	out := keyView(&nk)
	out["key"] = plain
	writeJSON(w, 200, out)
	return nil
}

func (a *App) keyBlock(block bool) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
		p, err := readPatch(w, r)
		if err != nil {
			return err
		}
		var ref string
		if err := pget(p, "key", &ref); err != nil || ref == "" {
			return core.ErrBadRequest("缺少参数 key")
		}
		hash := a.keyHashOf(ref)
		k, err := a.store.GetKey(r.Context(), hash)
		if err != nil {
			return err
		}
		k.Blocked = block
		if err := a.store.UpdateKey(r.Context(), k); err != nil {
			return err
		}
		a.auth.Invalidate("key", hash)
		action := "key.unblock"
		if block {
			action = "key.block"
		}
		a.audit(r, id, action, "key", hash, nil)
		writeJSON(w, 200, keyView(k))
		return nil
	}
}

func page(r *http.Request) core.Page {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit == 0 {
		limit, _ = strconv.Atoi(q.Get("page_size"))
	}
	offset, _ := strconv.Atoi(q.Get("offset"))
	if pg, _ := strconv.Atoi(q.Get("page")); pg > 1 && offset == 0 && limit > 0 {
		offset = (pg - 1) * limit
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 1000 {
		limit = 1000
	}
	if offset < 0 {
		offset = 0
	}
	return core.Page{Limit: limit, Offset: offset}
}

// keyList answers with the native page ({"data", "total"}) plus LiteLLM's fields ("keys", "total_count",
// "current_page", "total_pages"). key_alias filters on the exact alias (LiteLLM); search is a substring match.
func (a *App) keyList(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	q := r.URL.Query()
	f := core.KeyFilter{TeamID: q.Get("team_id"), UserID: q.Get("user_id"), ProjectID: q.Get("project_id"), Search: q.Get("search"), Page: page(r)}
	alias := q.Get("key_alias")
	var keys []core.KeyRecord
	var total int
	var err error
	if alias == "" {
		keys, total, err = a.store.ListKeys(r.Context(), f)
	} else {
		// the store only offers substring search; narrow with it, then keep exact matches
		f.Search, f.Page = alias, core.Page{Limit: 1000}
		var cand []core.KeyRecord
		cand, _, err = a.store.ListKeys(r.Context(), f)
		for i := range cand {
			if cand[i].Alias == alias {
				keys = append(keys, cand[i])
			}
		}
		total = len(keys)
		f.Page = core.Page{Limit: max(total, 1)}
	}
	if err != nil {
		return err
	}
	data := keyViews(keys)
	pg, pages := pageMeta(f.Page, total)
	writeJSON(w, 200, map[string]any{
		"data": data, "total": total,
		"keys": data, "total_count": total, "current_page": pg, "total_pages": pages,
	})
	return nil
}

// keyInfo: admins may query any key; an ordinary key may only inspect itself.
func (a *App) keyInfo(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	id, aerr := a.authenticate(r)
	if aerr != nil {
		writeErr(w, r, aerr, core.FormatOpenAI)
		return
	}
	isAdmin := id.IsMaster || id.Role == core.RoleAdmin || id.Role == core.RoleViewer
	if isAdmin && !a.adminIPs.Empty() && !a.adminIPs.Contains(ip) {
		isAdmin = false
	}
	hash := id.KeyHash
	// teamScoped: a caller without global rights asking about another key. It is answered only when the key
	// (or its tombstone) belongs to a team the caller administers; every other outcome — unknown key, other
	// team, no team — is the same refusal, so the route cannot be used to probe for keys.
	teamScoped := false
	denied := core.ErrForbidden(core.CodePermissionDenied, "只能查询当前密钥自身或自己管理的团队的密钥 (not allowed to view this key)")
	if ref := r.URL.Query().Get("key"); ref != "" {
		h := a.keyHashOf(ref)
		if h != id.KeyHash && !isAdmin {
			if !a.adminIPs.Empty() && !a.adminIPs.Contains(ip) {
				writeErr(w, r, denied, core.FormatOpenAI)
				return
			}
			teamScoped = true
		}
		hash = h
	}
	if hash == "" {
		writeErr(w, r, core.ErrBadRequest("缺少参数 key"), core.FormatOpenAI)
		return
	}
	k, err := a.store.GetKey(r.Context(), hash)
	if err == nil && a.rollBudget(r.Context(), "key", hash, k.BudgetDuration, k.BudgetResetAt) {
		k, err = a.store.GetKey(r.Context(), hash)
	}
	if err != nil {
		if errors.Is(err, core.ErrStoreNotFound) && teamScoped {
			if ids, ierr := a.ids(); ierr == nil {
				if d, derr := ids.GetDeletedKey(r.Context(), hash); derr == nil && a.mayReadKey(r.Context(), id, d.Key.TeamID) {
					if gone, ok := a.deletedKeyInfo(r.Context(), hash); ok {
						writeJSON(w, 200, gone)
						return
					}
				}
			}
			writeErr(w, r, denied, core.FormatOpenAI)
			return
		}
		if errors.Is(err, core.ErrStoreNotFound) && isAdmin { // a deleted key stays readable for administrators
			if gone, ok := a.deletedKeyInfo(r.Context(), hash); ok {
				writeJSON(w, 200, gone)
				return
			}
		}
		if teamScoped {
			writeErr(w, r, denied, core.FormatOpenAI)
			return
		}
		writeErr(w, r, core.AsError(translateStoreErr(err)), core.FormatOpenAI)
		return
	}
	if teamScoped && !a.mayReadKey(r.Context(), id, k.TeamID) {
		writeErr(w, r, denied, core.FormatOpenAI)
		return
	}
	writeJSON(w, 200, map[string]any{"key": hash, "info": a.keyInfoView(r.Context(), k)})
}

// ---------- teams ----------

func (a *App) applyTeamPatch(p patch, t *core.TeamRecord) error {
	mcpKept := mcpKeepPerm(t.Metadata) // gateway-owned metadata slot (MCP object_permission); see mcp_perms.go
	for _, e := range []error{
		pget(p, "team_alias", &t.Alias), pget(p, "models", &t.Models), pget(p, "rpm_limit", &t.RPM), pget(p, "tpm_limit", &t.TPM),
		pget(p, "blocked", &t.Blocked), pget(p, "cn_only", &t.CNOnly), pget(p, "metadata", &t.Metadata),
		p.optFloat("max_budget", &t.MaxBudget), a.budgetWindow(p, &t.BudgetDuration, &t.BudgetResetAt),
		softBudget(p, &t.SoftBudget),
	} {
		if e != nil {
			return e
		}
	}
	if err := a.mcpApplyPerm(p, &t.Metadata, mcpKept); err != nil {
		return err
	}
	if _, err := parseBudgetLimits(p, &t.BudgetLimits); err != nil {
		return err
	}
	if p.has("model_aliases") {
		al, err := parseAliases(p, "model_aliases")
		if err != nil {
			return err
		}
		t.ModelAliases = al
	}
	return nonNeg("限流参数", t.RPM, t.TPM)
}

func (a *App) teamNew(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	t := &core.TeamRecord{CreatedAt: time.Now()}
	if err := pget(p, "team_id", &t.ID); err != nil {
		return err
	}
	if t.ID == "" {
		t.ID = newID("team-")
	}
	if err := validID("team_id", t.ID); err != nil {
		return err
	}
	if err := a.applyTeamPatch(p, t); err != nil {
		return err
	}
	guardCtl, err := applyGuardControls(id, "team", p, nil, &t.Metadata) // global administrators only
	if err != nil {
		return err
	}
	members, err := initialMembers(p)
	if err != nil {
		return err
	}
	if err := a.applyTeamOrg(r.Context(), p, t, id); err != nil {
		return err
	}
	if err := a.saveWindows(r.Context(), core.ScopeTeam, t.ID, t.BudgetLimits, true); err != nil {
		return err
	}
	if err := a.store.CreateTeam(r.Context(), t); err != nil {
		return err
	}
	if err := a.saveInitialMembers(r.Context(), t.ID, members); err != nil {
		return err
	}
	a.audit(r, id, "team.new", "team", t.ID, map[string]any{"alias": t.Alias, "members": len(members)})
	a.auditGuardControls(r, id, "team", t.ID, guardCtl, t.Metadata)
	writeJSON(w, 200, teamView(t))
	return nil
}

func (a *App) teamUpdate(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	var tid string
	if err := pget(p, "team_id", &tid); err != nil || tid == "" {
		return core.ErrBadRequest("缺少参数 team_id")
	}
	t, err := a.store.GetTeam(r.Context(), tid)
	if err != nil {
		return err
	}
	metaBefore := shallowCopy(t.Metadata) // a snapshot: the patch is decoded into the same map
	if err := a.applyTeamPatch(p, t); err != nil {
		return err
	}
	guardCtl, err := applyGuardControls(id, "team", p, metaBefore, &t.Metadata) // global administrators only
	if err != nil {
		return err
	}
	if err := a.applyTeamOrg(r.Context(), p, t, id); err != nil {
		return err
	}
	if p.has("budget_limits") {
		if err := a.saveWindows(r.Context(), core.ScopeTeam, tid, t.BudgetLimits, false); err != nil {
			return err
		}
	}
	if err := a.store.UpdateTeam(r.Context(), t); err != nil {
		return err
	}
	a.auth.Invalidate("team", tid)
	a.audit(r, id, "team.update", "team", tid, map[string]any{"fields": patchKeys(p)})
	a.auditGuardControls(r, id, "team", tid, guardCtl, t.Metadata)
	tv := teamView(t)
	tv["data"] = teamView(t) // LiteLLM nests the updated team under "data"
	writeJSON(w, 200, tv)
	return nil
}

func (a *App) teamDelete(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	var ids []string
	if err := pget(p, "team_ids", &ids); err != nil {
		return err
	}
	var single string
	_ = pget(p, "team_id", &single)
	if single != "" {
		ids = append(ids, single)
	}
	if len(ids) == 0 {
		return core.ErrBadRequest("缺少参数 team_ids")
	}
	// Deleting a team deletes its keys with it (LiteLLM's behaviour), in the same transaction, each leaving
	// a tombstone like an individually deleted key. Independently of that, authentication fails closed for
	// any key that still names a team which no longer exists.
	rs, _ := a.store.(core.ReportStore)
	deleted := []string{}
	deletedKeys := 0
	for _, tid := range ids {
		var keys []string
		var derr error
		if rs != nil {
			keys, derr = rs.DeleteTeamWithKeys(r.Context(), tid, actor(id))
		} else {
			derr = a.store.DeleteTeam(r.Context(), tid)
		}
		if derr != nil {
			if errors.Is(derr, core.ErrStoreNotFound) {
				continue
			}
			return derr
		}
		a.auth.Invalidate("team", tid)
		for _, h := range keys {
			a.auth.Invalidate("key", h)
			a.audit(r, id, "key.delete", "key", h, map[string]any{"reason": "team deleted", "team_id": tid})
		}
		a.audit(r, id, "team.delete", "team", tid, map[string]any{"deleted_keys": len(keys)})
		deleted = append(deleted, tid)
		deletedKeys += len(keys)
	}
	writeJSON(w, 200, map[string]any{"deleted_teams": deleted, "deleted_keys": deletedKeys})
	return nil
}

func (a *App) teamInfo(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	tid := r.URL.Query().Get("team_id")
	t, err := a.store.GetTeam(r.Context(), tid)
	if err == nil && a.rollBudget(r.Context(), "team", tid, t.BudgetDuration, t.BudgetResetAt) {
		t, err = a.store.GetTeam(r.Context(), tid)
	}
	if err != nil {
		return err
	}
	keys, _, err := a.store.ListKeys(r.Context(), core.KeyFilter{TeamID: tid, Page: core.Page{Limit: 1000}})
	if err != nil {
		return err
	}
	body, err := a.teamInfoBody(r.Context(), id, t, keys)
	if err != nil {
		return err
	}
	// What the team may call (names, modes, access groups only): team administrators have no access to
	// /model/info or /access_group/list, which also expose endpoints and prices.
	body["available_models"] = a.teamModels(t)
	writeJSON(w, 200, body)
	return nil
}

// teamList answers {"data", "total"} when paged with limit/offset (the console) and a bare JSON array of teams
// otherwise, which is LiteLLM's /team/list shape.
func (a *App) teamList(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	q := r.URL.Query()
	paged := q.Has("limit") || q.Has("offset")
	pg := page(r)
	if !paged {
		pg = core.Page{Limit: 1000}
	}
	teams, total, err := a.store.ListTeams(r.Context(), pg)
	if err != nil {
		return err
	}
	data := make([]any, len(teams))
	for i := range teams {
		data[i] = teamView(&teams[i])
	}
	if paged {
		writeJSON(w, 200, map[string]any{"data": data, "total": total})
		return nil
	}
	writeJSON(w, 200, data)
	return nil
}

// ---------- users ----------

func (a *App) applyUserPatch(p patch, u *core.UserRecord) error {
	for _, e := range []error{
		pget(p, "user_alias", &u.Alias), pget(p, "user_email", &u.Email), pget(p, "team_id", &u.TeamID),
		pget(p, "blocked", &u.Blocked), pget(p, "metadata", &u.Metadata),
		p.optFloat("max_budget", &u.MaxBudget), a.budgetWindow(p, &u.BudgetDuration, &u.BudgetResetAt),
		softBudget(p, &u.SoftBudget),
	} {
		if e != nil {
			return e
		}
	}
	_, err := parseBudgetLimits(p, &u.BudgetLimits)
	return err
}

// applyUserFields applies a create/update patch while keeping the gateway-owned metadata slot out of client reach.
func (a *App) applyUserFields(p patch, u *core.UserRecord, id *auth.Identity) error {
	reserved := u.Metadata[auth.ReservedMetadataKey]
	if err := a.applyUserPatch(p, u); err != nil {
		return err
	}
	if p.has("metadata") {
		delete(u.Metadata, auth.ReservedMetadataKey)
		if reserved != nil {
			if u.Metadata == nil {
				u.Metadata = map[string]any{}
			}
			u.Metadata[auth.ReservedMetadataKey] = reserved
		}
	}
	return applyUserRole(p, u, id)
}

func (a *App) userNew(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	u := &core.UserRecord{CreatedAt: time.Now()}
	if err := pget(p, "user_id", &u.ID); err != nil {
		return err
	}
	if u.ID == "" {
		u.ID = newID("user-")
	}
	if err := validID("user_id", u.ID); err != nil {
		return err
	}
	if err := a.applyUserFields(p, u, id); err != nil {
		return err
	}
	if err := a.saveWindows(r.Context(), core.ScopeUser, u.ID, u.BudgetLimits, true); err != nil {
		return err
	}
	if err := a.store.CreateUser(r.Context(), u); err != nil {
		return err
	}
	a.audit(r, id, "user.new", "user", u.ID, map[string]any{"alias": u.Alias, "user_role": auth.UserRoleOf(u)})
	writeJSON(w, 200, userView(u))
	return nil
}

func (a *App) userUpdate(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	var uid string
	if err := pget(p, "user_id", &uid); err != nil || uid == "" {
		return core.ErrBadRequest("缺少参数 user_id")
	}
	u, err := a.store.GetUser(r.Context(), uid)
	if err != nil {
		return err
	}
	if err := a.applyUserFields(p, u, id); err != nil {
		return err
	}
	if p.has("budget_limits") {
		if err := a.saveWindows(r.Context(), core.ScopeUser, uid, u.BudgetLimits, false); err != nil {
			return err
		}
	}
	if err := a.store.UpdateUser(r.Context(), u); err != nil {
		return err
	}
	a.auth.Invalidate("user", uid)
	a.audit(r, id, "user.update", "user", uid, map[string]any{"fields": patchKeys(p)})
	uv := userView(u)
	uv["data"] = userView(u) // LiteLLM nests the updated user under "data"
	writeJSON(w, 200, uv)
	return nil
}

func (a *App) userDelete(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	var ids []string
	if err := pget(p, "user_ids", &ids); err != nil {
		return err
	}
	var single string
	_ = pget(p, "user_id", &single)
	if single != "" {
		ids = append(ids, single)
	}
	if len(ids) == 0 {
		return core.ErrBadRequest("缺少参数 user_ids")
	}
	deleted := []string{}
	for _, uid := range ids {
		if _, gerr := a.store.GetUser(r.Context(), uid); gerr != nil {
			if errors.Is(gerr, core.ErrStoreNotFound) {
				continue
			}
			return gerr
		}
		// The user's keys go with the user (LiteLLM's behaviour), each leaving a tombstone and an audit
		// entry: a key must not outlive the budget and block flag of the person it belongs to.
		keys, _, lerr := a.store.ListKeys(r.Context(), core.KeyFilter{UserID: uid, Page: core.Page{Limit: 1000}})
		if lerr != nil {
			return lerr
		}
		for i := range keys {
			if derr := a.deleteKey(r.Context(), keys[i].Hash, actor(id)); derr != nil && !errors.Is(derr, core.ErrStoreNotFound) {
				return derr
			}
			a.auth.Invalidate("key", keys[i].Hash)
			a.audit(r, id, "key.delete", "key", keys[i].Hash, map[string]any{"reason": "user deleted", "user_id": uid})
		}
		if derr := a.store.DeleteUser(r.Context(), uid); derr != nil {
			if errors.Is(derr, core.ErrStoreNotFound) {
				continue
			}
			return derr
		}
		a.auth.Invalidate("user", uid)
		a.audit(r, id, "user.delete", "user", uid, map[string]any{"deleted_keys": len(keys)})
		deleted = append(deleted, uid)
	}
	// LiteLLM answers /user/delete with the number of deleted users (a bare JSON integer).
	writeJSON(w, 200, len(deleted))
	return nil
}

func (a *App) userInfo(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	uid := r.URL.Query().Get("user_id")
	u, err := a.store.GetUser(r.Context(), uid)
	if err == nil && a.rollBudget(r.Context(), "user", uid, u.BudgetDuration, u.BudgetResetAt) {
		u, err = a.store.GetUser(r.Context(), uid)
	}
	if err != nil {
		return err
	}
	keys, _, err := a.store.ListKeys(r.Context(), core.KeyFilter{UserID: uid, Page: core.Page{Limit: 1000}})
	if err != nil {
		return err
	}
	teams, memberships := a.userTeams(r.Context(), u)
	uv := userView(u)
	if len(u.BudgetLimits) > 0 {
		uv["budget_limits"] = a.windowState(r.Context(), core.ScopeUser, uid, u.BudgetLimits)
	}
	writeJSON(w, 200, map[string]any{"user_id": uid, "user_info": uv, "keys": keyViews(keys), "teams": teams, "team_memberships": memberships})
	return nil
}

// userList answers the native page ({"data", "total"}) plus LiteLLM's fields ("users", "page", "page_size",
// "total_pages"). user_ids (comma separated) selects specific users, like LiteLLM.
func (a *App) userList(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	pg := page(r)
	var data []any
	var total int
	if ids := strings.TrimSpace(r.URL.Query().Get("user_ids")); ids != "" {
		for _, uid := range strings.Split(ids, ",") {
			u, err := a.store.GetUser(r.Context(), strings.TrimSpace(uid))
			if errors.Is(err, core.ErrStoreNotFound) {
				continue
			}
			if err != nil {
				return err
			}
			data = append(data, userView(u))
		}
		total = len(data)
	} else {
		users, n, err := a.store.ListUsers(r.Context(), pg)
		if err != nil {
			return err
		}
		for i := range users {
			data = append(data, userView(&users[i]))
		}
		total = n
	}
	if data == nil {
		data = []any{}
	}
	cur, pages := pageMeta(pg, total)
	writeJSON(w, 200, map[string]any{"data": data, "total": total, "users": data, "page": cur, "page_size": pg.Limit, "total_pages": pages})
	return nil
}

// ---------- models ----------

type modelReq struct {
	ID            string         `json:"id"`
	ModelName     string         `json:"model_name"`
	Params        map[string]any `json:"params"`
	LitellmParams map[string]any `json:"litellm_params"`
	ModelInfo     map[string]any `json:"model_info"`
}

// normalize folds the LiteLLM request shape (litellm_params, model_info.id) into the native one.
func (m *modelReq) normalize() {
	if m.Params == nil {
		m.Params = m.LitellmParams
	}
	if m.ID == "" {
		m.ID, _ = m.ModelInfo["id"].(string)
	}
}

// saveModel validates a runtime-defined model, encrypts its credential and stores it.
func (a *App) saveModel(ctx context.Context, rec *core.ModelRecord, id *auth.Identity) error {
	if isAutoRouterRecord(rec) {
		return a.saveAutoRouter(ctx, rec)
	}
	cfg := a.cfg.Load()
	p, info, _, err := modelSpec(rec.Params, rec.Info)
	if err != nil {
		return core.ErrBadRequest(err.Error())
	}
	plainKey, err := a.suite.Decrypt(p.APIKey)
	if err != nil {
		return core.ErrBadRequest("api_key 无法解密")
	}
	// Environment references let the caller make the gateway send one of ITS secrets to an endpoint of the caller's
	// choosing, so only the master key may use them, and the gateway's own secrets are never eligible.
	rawBase, _ := rec.Params["api_base"].(string)
	for _, ref := range []string{plainKey, rawBase} {
		if name, isRef := strings.CutPrefix(ref, "os.environ/"); isRef {
			if !id.IsMaster {
				return core.ErrForbidden(core.CodePermissionDenied, "只有主密钥可以在模型配置中引用环境变量 (os.environ/...)")
			}
			if !envRefAllowed(name) {
				return core.ErrBadRequest("不允许引用该环境变量: " + name)
			}
			// A reference to a variable that is not set would silently become an empty credential (or
			// endpoint) and every call through the model would fail at the provider: refuse it here.
			if _, set := os.LookupEnv(name); !set {
				return core.ErrBadRequest("环境变量未设置: " + name + " (environment variable is not set)")
			}
		}
	}
	p.APIKey = envRefValue(plainKey)
	if serr := a.checkSecretRefWrite(ctx, plainKey, id, "模型配置"); serr != nil { // vault/... references: same rules as os.environ/
		return serr
	} else if a.isSecretRef(plainKey) {
		if p.APIKey, err = a.resolveSecretRef(ctx, plainKey); err != nil {
			return core.ErrBadRequest("密钥引用无法解析")
		}
	}
	cloudSecrets, cerr := a.openCloudParams(&p, id) // vertex_credentials / aws_*: decrypted here, sealed again below (cloud_params.go)
	if cerr != nil {
		return cerr
	}
	d, err := config.BuildDeployment(rec.ModelName, p, info, &cfg.Router, cfg.General.USDToCNY)
	if err != nil {
		return core.ErrBadRequest(err.Error())
	}
	if cerr := checkCloudDeployment(d); cerr != nil {
		return cerr
	}
	if d.CredentialName != "" {
		// The credential must exist now (checked against the store, not the cached snapshot).
		if a.loadRuntime(ctx).creds[d.CredentialName] == nil {
			return core.ErrBadRequest("凭据不存在: " + truncate(d.CredentialName, 64) + " (credential not found)")
		}
	}
	// Admin-supplied URLs are an SSRF vector: loopback/link-local/metadata targets must come from the config file.
	if !cfg.General.AllowLoopbackModelEndpoints {
		if d.APIBase != "" || d.CredentialName == "" { // with a credential the endpoint may come from it (checked on its own write)
			if err := modelGuard.CheckURL(d.APIBase); err != nil {
				return core.ErrBadRequest("api_base 不被允许: " + err.Error())
			}
		}
		if d.Proxy != "" && !strings.HasPrefix(d.Proxy, "socks5") {
			if err := modelGuard.CheckURL(d.Proxy); err != nil {
				return core.ErrBadRequest("proxy 不被允许: " + err.Error())
			}
		}
	}
	if plainKey != "" {
		// "os.environ/NAME" references are stored as references (encrypted like any other value), never resolved.
		enc, eerr := a.suite.Encrypt(plainKey)
		if eerr != nil {
			return eerr
		}
		rec.Params["api_key"] = enc
	}
	if err := a.sealCloudParams(rec.Params, cloudSecrets); err != nil {
		return err
	}
	rec.UpdatedAt = time.Now()
	if err := a.store.UpsertModel(ctx, rec); err != nil {
		return err
	}
	a.dbModelsMu.Lock()
	a.dbModelSig = ""
	a.dbModelsMu.Unlock()
	return a.syncDBModels(ctx)
}

// modelView is the response of /model/new and /model/update: native fields plus the LiteLLM ones
// (model_id, litellm_params, model_info.id). Credentials are never echoed.
func modelView(rec *core.ModelRecord) map[string]any {
	lp := map[string]any{}
	for k, v := range rec.Params {
		if k != "api_key" && !isSecretCloudParam(k) {
			lp[k] = v
		}
	}
	info := shallowCopy(rec.Info)
	info["id"], info["db_model"] = rec.ID, true
	return map[string]any{"id": rec.ID, "model_id": rec.ID, "model_name": rec.ModelName, "litellm_params": lp, "model_info": info}
}

func (a *App) modelNew(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	var req modelReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		return core.ErrBadRequest("请求体不是合法的 JSON 对象")
	}
	req.normalize()
	if req.Params == nil {
		return core.ErrBadRequest("缺少参数 params (或 litellm_params)")
	}
	if req.ID == "" {
		req.ID = newID("m-")
	} else {
		if err := validID("model id", req.ID); err != nil {
			return err
		}
		if _, err := a.findDBModel(r.Context(), req.ID); err == nil {
			return core.NewError(http.StatusConflict, core.CodeConflict, "模型 id 已存在: "+req.ID)
		}
	}
	rec := &core.ModelRecord{ID: req.ID, ModelName: req.ModelName, Params: req.Params, Info: req.ModelInfo, CreatedAt: time.Now()}
	if err := a.saveModel(r.Context(), rec, id); err != nil {
		return err
	}
	a.audit(r, id, "model.new", "model", rec.ID, map[string]any{"model_name": rec.ModelName, "model": rec.Params["model"]})
	writeJSON(w, 200, modelView(rec))
	return nil
}

func (a *App) findDBModel(ctx context.Context, id string) (*core.ModelRecord, error) {
	recs, err := a.store.ListModels(ctx)
	if err != nil {
		return nil, err
	}
	for i := range recs {
		if recs[i].ID == id {
			return &recs[i], nil
		}
	}
	return nil, core.ErrNotFound("模型不存在, 或该模型由配置文件定义 (配置文件中的模型请修改文件后重载)")
}

func (a *App) modelUpdate(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	var req modelReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		return core.ErrBadRequest("请求体不是合法的 JSON 对象")
	}
	req.normalize()
	rec, err := a.findDBModel(r.Context(), req.ID)
	if err != nil {
		return err
	}
	if req.ModelName != "" {
		rec.ModelName = req.ModelName
	}
	if rec.Params == nil {
		rec.Params = map[string]any{}
	}
	for k, v := range req.Params { // merge: omitted/null fields (notably api_key) keep their stored value
		if v == nil || (k == "api_key" && v == "") {
			continue
		}
		rec.Params[k] = v
	}
	// Switching between a stored credential and an own key: the model carries one or the other, and one
	// spelling of the reference.
	_, a1 := req.Params["credential_name"]
	_, a2 := req.Params["litellm_credential_name"]
	if a1 != a2 {
		if a1 {
			delete(rec.Params, "litellm_credential_name")
		} else {
			delete(rec.Params, "credential_name")
		}
	}
	if credentialNameOf(req.Params) != "" {
		delete(rec.Params, "api_key")
	}
	if req.ModelInfo != nil {
		if rec.Info == nil {
			rec.Info = map[string]any{}
		}
		for k, v := range req.ModelInfo {
			if k == "id" || v == nil {
				continue
			}
			rec.Info[k] = v
		}
	}
	if err := a.saveModel(r.Context(), rec, id); err != nil {
		return err
	}
	a.audit(r, id, "model.update", "model", rec.ID, map[string]any{"model_name": rec.ModelName})
	writeJSON(w, 200, modelView(rec))
	return nil
}

func (a *App) modelDelete(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	p, err := readPatch(w, r)
	if err != nil {
		return err
	}
	var mid string
	if err := pget(p, "id", &mid); err != nil || mid == "" {
		return core.ErrBadRequest("缺少参数 id")
	}
	if _, err := a.findDBModel(r.Context(), mid); err != nil {
		return err
	}
	if err := a.store.DeleteModel(r.Context(), mid); err != nil {
		return err
	}
	a.dbModelsMu.Lock()
	a.dbModelSig = ""
	a.dbModelsMu.Unlock()
	if err := a.syncDBModels(r.Context()); err != nil {
		return err
	}
	a.audit(r, id, "model.delete", "model", mid, nil)
	writeJSON(w, 200, map[string]any{"deleted": mid, "message": "Model: " + mid + " deleted successfully"})
	return nil
}

// modelBlock serves /model/block and /model/unblock: a blocked deployment stays configured and listed but
// the router never selects it (its model group keeps being served by the remaining deployments). Only
// models managed through the API can be blocked; for config-file models edit the file.
func (a *App) modelBlock(block bool) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
		p, err := readPatch(w, r)
		if err != nil {
			return err
		}
		var mid string
		if err := pget(p, "model_id", &mid); err != nil {
			return err
		}
		if mid == "" {
			_ = pget(p, "id", &mid)
		}
		if mid == "" {
			return core.ErrBadRequest("缺少参数 model_id")
		}
		rec, err := a.findDBModel(r.Context(), mid)
		if err != nil {
			return err
		}
		if rec.Info == nil {
			rec.Info = map[string]any{}
		}
		rec.Info["blocked"] = block
		rec.UpdatedAt = time.Now()
		if err := a.store.UpsertModel(r.Context(), rec); err != nil {
			return err
		}
		a.dbModelsMu.Lock()
		a.dbModelSig = ""
		a.dbModelsMu.Unlock()
		if err := a.syncDBModels(r.Context()); err != nil {
			return err
		}
		action := "model.unblock"
		if block {
			action = "model.block"
		}
		a.audit(r, id, action, "model", mid, map[string]any{"model_name": rec.ModelName})
		writeJSON(w, 200, map[string]any{"model_id": mid, "blocked": block})
		return nil
	}
}

func (a *App) modelInfo(w http.ResponseWriter, _ *http.Request, _ *auth.Identity) error {
	status := map[string]any{}
	for _, s := range a.router.Status() {
		status[s.ID] = s
	}
	usd := a.cfg.Load().General.USDToCNY
	data := []any{}
	for _, g := range a.router.Groups() {
		for _, d := range a.router.GroupDeployments(g) {
			var stored map[string]any
			if m := a.dbModel(d.ID); m != nil {
				stored = m.rec.Params
			}
			info := map[string]any{
				"id": d.ID, "mode": d.Mode, "provider": d.Provider, "format": d.Format, "region": d.Region, "source": d.Source,
				"input_cost_per_mtok": d.Pricing.InputPerMTok, "output_cost_per_mtok": d.Pricing.OutputPerMTok,
				"cache_read_cost_per_mtok": d.Pricing.CacheReadPerMTok, "currency": d.Pricing.Currency,
				"max_input_tokens": d.MaxInputTok, "max_output_tokens": d.MaxOutputTok, "tags": d.Tags,
				"access_groups": append([]string{}, d.AccessGroups...),
				// LiteLLM names: prices per token in USD, provider as litellm_provider
				"db_model": d.Source == "db", "litellm_provider": d.Provider, "blocked": d.Blocked,
				"input_cost_per_token": perTokenUSD(d.Pricing, d.Pricing.InputPerMTok, usd), "output_cost_per_token": perTokenUSD(d.Pricing, d.Pricing.OutputPerMTok, usd),
			}
			data = append(data, map[string]any{
				"model_name": d.ModelName,
				"params": map[string]any{
					"model": d.Provider + "/" + d.UpstreamModel, "api_base": d.APIBase, "api_key": deploymentKeyView(d), "credential_name": d.CredentialName,
					"api_version": d.APIVersion, "rpm": d.RPM, "tpm": d.TPM, "weight": d.Weight, "order": d.Order,
					"max_parallel_requests": d.MaxParallel, "timeout": d.Timeout.String(), "proxy": secure.Redact(d.Proxy),
				},
				"litellm_params": litellmParamsView(d, stored),
				"model_info":     info,
				"status":         status[d.ID],
			})
		}
	}
	data = append(data, a.autoRouterInfos()...)
	writeJSON(w, 200, map[string]any{"data": data})
	return nil
}

// deploymentKeyView is the masked api_key shown for a deployment. A key that comes from the credential store
// is not shown at all, not even masked: the store's contract is that a secret is never returned.
func deploymentKeyView(d *core.Deployment) string {
	if d.CredentialName != "" {
		return ""
	}
	return secure.MaskKey(d.APIKey)
}

// perTokenUSD converts a per-million-token price into LiteLLM's per-token USD figure.
func perTokenUSD(p core.Pricing, perMTok, usdToCNY float64) float64 {
	v := perMTok / 1e6
	if !strings.EqualFold(p.Currency, "USD") && usdToCNY > 0 {
		v /= usdToCNY
	}
	return v
}

// ---------- spend / audit ----------

func (a *App) parseTime(s string, endOfDay bool) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	if t, err := time.ParseInLocation("2006-01-02 15:04:05", s, time.UTC); err == nil { // LiteLLM's /spend/logs/v2 form (UTC)
		return t, nil
	}
	t, err := time.ParseInLocation("2006-01-02", s, a.loc)
	if err != nil {
		return time.Time{}, core.ErrBadRequest("时间格式应为 YYYY-MM-DD 或 RFC3339: " + s)
	}
	if endOfDay {
		t = t.AddDate(0, 0, 1)
	}
	return t, nil
}

func (a *App) logFilter(r *http.Request) (core.LogFilter, error) {
	q := r.URL.Query()
	f := core.LogFilter{
		TeamID: q.Get("team_id"), UserID: q.Get("user_id"), ModelGroup: q.Get("model"),
		Status: q.Get("status"), RequestID: q.Get("request_id"), Page: page(r),
		EndUser: firstNonBlank(q.Get("end_user"), q.Get("customer_id")),
		Tag:     firstNonBlank(q.Get("tag"), q.Get("request_tag")),
	}
	f.ProjectID = q.Get("project_id")
	if k := q.Get("api_key"); k != "" {
		f.KeyHash = a.keyHashOf(k)
	}
	if f.ModelGroup == "" {
		f.ModelGroup = q.Get("model_group")
	}
	var err error
	if f.Start, err = a.parseTime(q.Get("start_date"), false); err != nil {
		return f, err
	}
	if f.End, err = a.parseTime(q.Get("end_date"), true); err != nil {
		return f, err
	}
	f.SessionID = q.Get("session_id")
	// endpoint=a,b: only rows of these endpoint kinds (the console's MCP filter of the call log).
	for _, e := range strings.Split(q.Get("endpoint"), ",") {
		if e = strings.TrimSpace(e); e != "" && len(e) <= 64 && len(f.Endpoints) < 16 {
			f.Endpoints = append(f.Endpoints, e)
		}
	}
	return f, nil
}

func (a *App) spendSummary(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	f, err := a.logFilter(r)
	if err != nil {
		return err
	}
	groupBy := r.URL.Query().Get("group_by")
	switch groupBy {
	case "", "day", "model", "key", "team", "user", "provider", "project":
	default:
		return core.ErrBadRequest("group_by 仅支持 day / model / key / team / user / provider / project")
	}
	rows, err := a.store.Summary(r.Context(), f, groupBy)
	if err != nil {
		return err
	}
	if rows == nil {
		rows = []core.SummaryRow{}
	}
	writeJSON(w, 200, map[string]any{"group_by": groupBy, "currency": "CNY", "data": rows})
	return nil
}

func (a *App) auditLogs(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	q := r.URL.Query()
	f := core.AuditFilter{Actor: q.Get("actor"), Action: q.Get("action"), Page: page(r)}
	var err error
	if f.Start, err = a.parseTime(q.Get("start_date"), false); err != nil {
		return err
	}
	if f.End, err = a.parseTime(q.Get("end_date"), true); err != nil {
		return err
	}
	logs, total, err := a.store.QueryAudit(r.Context(), f)
	if err != nil {
		return err
	}
	if logs == nil {
		logs = []core.AuditLog{}
	}
	writeJSON(w, 200, map[string]any{"data": logs, "total": total})
	return nil
}

// ---------- system ----------

func (a *App) adminStatus(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	cfg := a.cfg.Load()
	eff := a.effectiveRouter(cfg, a.runtimeSnap()) // file configuration with the runtime router settings applied
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	out := map[string]any{
		"version": Version, "uptime_seconds": int(time.Since(a.started).Seconds()),
		"role":        map[bool]string{true: "master", false: id.Role}[id.IsMaster],
		"identity":    a.callerIdentity(ctx, r, id),
		"db_ok":       a.store.Ping(ctx) == nil,
		"deployments": a.router.Status(),
		"recorder":    a.recorder.Stats(),
		"guardrails":  a.guard.Load().Names(),
		"settings": map[string]any{
			"routing_strategy": eff.Strategy, "num_retries": eff.NumRetries,
			"cache_enabled": cfg.Cache.Enabled, "cache_backend": cfg.Cache.Backend, "cache_scope": cfg.Cache.Scope,
			"rate_limit_backend": cfg.RateLimit.Backend, "data_residency": cfg.General.DataResidency,
			"store_prompts": cfg.General.StorePrompts, "crypto": cfg.General.Crypto, "timezone": cfg.Server.Timezone,
			"log_retention_days": cfg.General.LogRetentionDays, "alert_channels": len(cfg.Alerting.Channels),
			"fallbacks": eff.Fallbacks, "model_aliases": cfg.Router.ModelAliases,
			"jwt_auth_enabled": cfg.JWTAuth.On(), "sso_enabled": ((cfg.JWTAuth.On() && cfg.JWTAuth.SSO.Enabled) || cfg.JWTAuth.ProvidersOn()) && !cfg.Server.DisableUI,
		},
	}
	if a.cache != nil {
		out["cache"] = a.cache.Stats()
	}
	// redis and MCP upstream health for the console's health strip; see status_health.go
	a.statusHealth(ctx, out)
	for k, v := range out["identity"].(map[string]any) { // the whoami fields, also at the top level
		if _, taken := out[k]; !taken {
			out[k] = v
		}
	}
	writeJSON(w, 200, out)
	return nil
}

func (a *App) providers(w http.ResponseWriter, _ *http.Request, _ *auth.Identity) error {
	data := []any{}
	for _, p := range preset.All() {
		data = append(data, providerEntry(p)) // providers_matrix.go
	}
	writeJSON(w, 200, map[string]any{"data": data})
	return nil
}

func (a *App) configReload(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	if err := a.Reload(r.Context()); err != nil {
		return core.ErrBadRequest("重载失败: " + err.Error())
	}
	a.audit(r, id, "config.reload", "config", "", nil)
	writeJSON(w, 200, map[string]any{"status": "ok", "models": len(a.router.Groups())})
	return nil
}

func (a *App) healthProbe(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	// ?model=<name> probes one model group only (LiteLLM: /health?model=).
	group := ""
	if model := r.URL.Query().Get("model"); model != "" {
		g, ok := a.router.Resolve(model)
		if !ok {
			return paramErr("model", "模型 "+truncate(model, 128)+" 不存在或未配置")
		}
		group = g
	}
	results := a.runHealthChecksFor(ctx, false, group)
	healthy, unhealthy := 0, 0
	for _, res := range results {
		switch {
		case res.Skipped:
		case res.Healthy:
			healthy++
		default:
			unhealthy++
		}
	}
	writeJSON(w, 200, map[string]any{"healthy_count": healthy, "unhealthy_count": unhealthy, "results": results})
	return nil
}

// resetSpend zeroes the current budget-window spend of a key, team or user (lifetime totals are kept).
func (a *App) resetSpend(entity string) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
		p, err := readPatch(w, r)
		if err != nil {
			return err
		}
		var ref string
		_ = pget(p, entity, &ref)
		if ref == "" {
			_ = pget(p, entity+"_id", &ref)
		}
		if ref == "" {
			ref = r.PathValue("key")
		}
		if ref == "" {
			return core.ErrBadRequest("缺少参数 " + entity)
		}
		target := ref
		if entity == "key" {
			target = a.keyHashOf(ref)
		}
		// reset_to (LiteLLM's /key/{key}/reset_spend): the value the window spend is set to, between 0 and the
		// current spend. Default 0.
		var resetTo *float64
		if err := pget(p, "reset_to", &resetTo); err != nil {
			return err
		}
		var previous float64
		switch entity {
		case "key":
			k, gerr := a.store.GetKey(r.Context(), target)
			if gerr != nil {
				return gerr
			}
			previous = k.Spend
		case "team":
			t, gerr := a.store.GetTeam(r.Context(), target)
			if gerr != nil {
				return gerr
			}
			previous = t.Spend
		case "user":
			u, gerr := a.store.GetUser(r.Context(), target)
			if gerr != nil {
				return gerr
			}
			previous = u.Spend
		}
		spend := 0.0
		if resetTo != nil {
			if math.IsNaN(*resetTo) || *resetTo < 0 || *resetTo > previous {
				return core.ErrBadRequest("reset_to 必须在 0 与当前消费之间 (reset_to must be >= 0 and <= current spend)")
			}
			spend = *resetTo
		}
		if err := a.store.SetSpend(r.Context(), entity, target, spend); err != nil {
			return err
		}
		a.auth.Invalidate(entity, target)
		a.audit(r, id, entity+".reset_spend", entity, target, map[string]any{"previous_spend": previous, "spend": spend})
		writeJSON(w, 200, map[string]any{"status": "ok", entity: target, "spend": spend, "previous_spend": previous})
		return nil
	}
}
