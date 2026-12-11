package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"stllm/internal/auth"
	"stllm/internal/config"
	"stllm/internal/core"
	"stllm/internal/policy"
)

// Guardrail policies (LiteLLM: the policy engine behind /policies). A policy bundles guardrails (add /
// remove), may inherit from another policy and may be limited to some models; an attachment binds a policy to
// requests (every request, teams, keys, models, tags). internal/policy holds the semantics; this file is the
// registry and its management API, policy_request.go the enforcement on requests.
//
//	GET    /policies/list[?version_status=]            every policy version (configuration file and database)
//	POST   /policies                                   create (version 1, in force at once: "production")
//	GET    /policies/{policy_id}                       one version
//	PUT    /policies/{policy_id}                       change a draft version (only drafts are editable)
//	DELETE /policies/{policy_id}                       delete one version
//	GET    /policies/{policy_id}/resolved-guardrails   the guardrails of that version with inheritance applied
//	PUT    /policies/{policy_id}/status                draft -> published -> production, production -> published
//	GET    /policies/name/{name}/versions              versions of a policy, newest first
//	POST   /policies/name/{name}/versions              new draft, cloned from the version in force or source_policy_id
//	DELETE /policies/name/{name}/all-versions          delete the policy
//	GET    /policies/compare?version_a=&version_b=     field differences of two versions
//	GET    /policies/attachments/list                  attachments
//	POST   /policies/attachments                       attach a policy to a scope
//	GET    /policies/attachments/{attachment_id}
//	DELETE /policies/attachments/{attachment_id}
//	POST   /policies/resolve                           which policies and guardrails apply to a team / key / model / tags, and why
//
// Versions (LiteLLM's model): each policy name has numbered versions with a status. Exactly the version with
// status "production" is in force; "draft" versions can be edited, "published" ones are frozen candidates.
// Promoting a published version to production demotes the previous production version to published. A
// request may name a version by id ("policies": ["policy_<policy_id>"]) to try a draft or published version
// on its own traffic — that can only add guardrails to the request.
//
// Authorization: every route is for global administrators (reads: global viewers too). Team administrators
// have no access, and which policies apply to a key or team by name (metadata.policies) is a guardrail
// control only a global administrator may change (guardControlKeys). Nothing here can switch a guardrail off
// for a request: policies only ever add to what the configuration, the key, the team and the request select
// (see internal/policy). Removing a policy, a version in force or an attachment does take protection away,
// which is why every write is in the audit log.
//
// Integrity: a policy may only add guardrails and name a parent that exist; a policy that others inherit
// from, or that is still attached, cannot lose its version in force; a guardrail a policy adds cannot be
// deleted through /guardrails (policyRefs). What can still go missing out of band — a guardrail removed from
// the configuration file, a database guardrail that no longer compiles — fails closed on the request
// (policy_request.go).
//
// Storage and replicas: one document per policy version (kind "policy") and per attachment (kind
// "policyattach") in stllm_docs. The replica that takes a write applies it at once; the others on their next
// sync tick (10 seconds). The compiled engine is immutable and swapped as a whole, so its per-request cache
// can never outlive the data it was computed from.
//
// Not implemented (LiteLLM): guardrail pipelines (`pipeline`, /policies/test-pipeline), policy templates and
// AI suggestions (/policy/templates*, /policies/usage*), /policies/attachments/estimate-impact.

const (
	docPolicy         = "policy"
	docPolicyAttach   = "policyattach"
	maxPolicyVersions = 1000 // documents of kind "policy"
	maxPolicyPerName  = 100
	maxPolicyAttach   = 1000
	maxPolicyBody     = 256 << 10
	maxPolicyList     = 64 // guardrails per add / remove list, patterns per scope dimension

	policyDraft      = "draft"
	policyPublished  = "published"
	policyProduction = "production"
)

type policyDoc struct {
	ID              string          `json:"policy_id"`
	Name            string          `json:"policy_name"`
	Version         int             `json:"version_number"`
	Status          string          `json:"version_status"`
	ParentVersionID *string         `json:"parent_version_id"`
	PublishedAt     *time.Time      `json:"published_at"`
	ProductionAt    *time.Time      `json:"production_at"`
	Inherit         *string         `json:"inherit"`
	Description     *string         `json:"description"`
	Add             []string        `json:"guardrails_add"`
	Remove          []string        `json:"guardrails_remove"`
	Condition       json.RawMessage `json:"condition"` // null or {"model": "<pattern>" | ["<pattern>", ...]}
	CreatedAt       time.Time       `json:"created_at"`
	UpdatedAt       time.Time       `json:"updated_at"`
	CreatedBy       string          `json:"created_by"`
	UpdatedBy       string          `json:"updated_by"`
}

func (d *policyDoc) docID() string { return d.Name + "#v" + strconv.Itoa(d.Version) }

func (d *policyDoc) models() []string {
	m, _ := parsePolicyCondition(d.Condition)
	return m
}

func (d *policyDoc) inherit() string {
	if d.Inherit == nil {
		return ""
	}
	return *d.Inherit
}

func (d *policyDoc) policy() policy.Policy {
	desc := ""
	if d.Description != nil {
		desc = *d.Description
	}
	return policy.Policy{ID: d.ID, Name: d.Name, Inherit: d.inherit(), Description: desc, Add: d.Add, Remove: d.Remove,
		Models: d.models(), Source: "db"}
}

type attachmentDoc struct {
	ID        string    `json:"attachment_id"`
	Policy    string    `json:"policy_name"`
	Scope     *string   `json:"scope"`
	Teams     []string  `json:"teams"`
	Keys      []string  `json:"keys"`
	Models    []string  `json:"models"`
	Tags      []string  `json:"tags"`
	Priority  *int      `json:"priority"`
	Default   bool      `json:"default"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	CreatedBy string    `json:"created_by"`
	UpdatedBy string    `json:"updated_by"`
}

func (d *attachmentDoc) attachment() policy.Attachment {
	scope := ""
	if d.Scope != nil {
		scope = *d.Scope
	}
	return policy.Attachment{ID: d.ID, Policy: d.Policy, Scope: scope, Teams: d.Teams, Keys: d.Keys, Models: d.Models,
		Tags: d.Tags, Priority: d.Priority, Default: d.Default, Source: "db"}
}

// policyState is the compiled policy state of this replica.
type policyState struct {
	mu     sync.Mutex
	sig    string
	loaded bool
	// eng is nil while no policy and no attachment exists: the request path then pays one atomic load.
	eng atomic.Pointer[policy.Engine]
	// all is the engine even when empty (management routes).
	all atomic.Pointer[policy.Engine]
}

// parsePolicyCondition reads a stored or submitted condition: nil = no condition.
func parsePolicyCondition(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, errors.New("condition 必须是对象")
	}
	for k := range obj {
		if k != "model" {
			return nil, errors.New("condition 仅支持 model (unsupported condition field: " + truncate(k, 64) + ")")
		}
	}
	m, ok := obj["model"]
	if !ok || string(m) == "null" {
		return nil, nil
	}
	var one string
	if json.Unmarshal(m, &one) == nil {
		if one == "" {
			return nil, errors.New("condition.model 不能为空字符串")
		}
		return []string{one}, nil
	}
	var list []string
	if err := json.Unmarshal(m, &list); err != nil {
		return nil, errors.New("condition.model 必须是字符串或字符串数组")
	}
	if len(list) == 0 || len(list) > maxPolicyList {
		return nil, fmt.Errorf("condition.model 需要 1 到 %d 个模式", maxPolicyList)
	}
	for _, p := range list {
		if p == "" {
			return nil, errors.New("condition.model 不能包含空字符串")
		}
	}
	return list, nil
}

func configPolicyID(name string) string { return "config-policy-" + shortHash(name) }

func configAttachmentID(i int, a *config.PolicyAttachment) string {
	return "config-attachment-" + shortHash(fmt.Sprintf("%d|%s|%s", i, a.Policy, a.Scope))
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

func configPolicies(cfg *config.Config) (ps []policy.Policy, as []policy.Attachment) {
	names := sortedKeys(cfg.Policies)
	for _, n := range names {
		c := cfg.Policies[n]
		p := policy.Policy{ID: configPolicyID(n), Name: n, Inherit: c.Inherit, Description: c.Description,
			Add: c.Guardrails.Add, Remove: c.Guardrails.Remove, Source: "config"}
		if c.Condition != nil {
			p.Models = c.Condition.Model
		}
		ps = append(ps, p)
	}
	for i := range cfg.PolicyBinds {
		c := &cfg.PolicyBinds[i]
		as = append(as, policy.Attachment{ID: configAttachmentID(i, c), Policy: c.Policy, Scope: c.Scope, Teams: c.Teams,
			Keys: c.Keys, Models: c.Models, Tags: c.Tags, Priority: c.Priority, Default: c.Default, Source: "config"})
	}
	return ps, as
}

func (a *App) listPolicyDocs(ctx context.Context) ([]*policyDoc, [][]byte, error) {
	bs, err := a.budgets()
	if err != nil {
		return nil, nil, err
	}
	raws, err := bs.ListDocs(ctx, docPolicy)
	if err != nil {
		return nil, nil, err
	}
	out := make([]*policyDoc, 0, len(raws))
	for _, raw := range raws {
		var d policyDoc
		if json.Unmarshal(raw, &d) == nil && d.Name != "" && d.ID != "" {
			out = append(out, &d)
		}
	}
	return out, raws, nil
}

func (a *App) listAttachmentDocs(ctx context.Context) ([]*attachmentDoc, [][]byte, error) {
	bs, err := a.budgets()
	if err != nil {
		return nil, nil, err
	}
	raws, err := bs.ListDocs(ctx, docPolicyAttach)
	if err != nil {
		return nil, nil, err
	}
	out := make([]*attachmentDoc, 0, len(raws))
	for _, raw := range raws {
		var d attachmentDoc
		if json.Unmarshal(raw, &d) == nil && d.ID != "" && d.Policy != "" {
			out = append(out, &d)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, raws, nil
}

// inForce picks, per policy name, the version that is in force: status production; should two versions of
// one name both say production (a promotion interrupted between its two writes), the one promoted last.
func inForce(docs []*policyDoc) map[string]*policyDoc {
	out := map[string]*policyDoc{}
	for _, d := range docs {
		if d.Status != policyProduction {
			continue
		}
		cur := out[d.Name]
		if cur == nil || later(d, cur) {
			out[d.Name] = d
		}
	}
	return out
}

func later(a, b *policyDoc) bool {
	var at, bt time.Time
	if a.ProductionAt != nil {
		at = *a.ProductionAt
	}
	if b.ProductionAt != nil {
		bt = *b.ProductionAt
	}
	if !at.Equal(bt) {
		return at.After(bt)
	}
	return a.Version > b.Version
}

// syncPolicies loads policies and attachments (configuration file and database) and rebuilds the engine when
// they changed. On a store error the engine in force stays.
func (a *App) syncPolicies(ctx context.Context) error {
	cfg := a.cfg.Load()
	cps, cas := configPolicies(cfg)
	var docs []*policyDoc
	var atts []*attachmentDoc
	h := sha256.New()
	if _, ok := a.store.(core.BudgetStore); ok {
		var praws, araws [][]byte
		var err error
		if docs, praws, err = a.listPolicyDocs(ctx); err != nil {
			return err
		}
		if atts, araws, err = a.listAttachmentDocs(ctx); err != nil {
			return err
		}
		for _, raws := range [][][]byte{praws, araws} {
			for _, raw := range raws {
				h.Write(raw)
				h.Write([]byte{0})
			}
			h.Write([]byte{1})
		}
	}
	cj, _ := json.Marshal([]any{cps, cas})
	h.Write(cj)
	sig := hex.EncodeToString(h.Sum(nil)[:12])

	st := &a.pol
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.loaded && sig == st.sig {
		return nil
	}
	production, others := cps, []policy.Policy(nil)
	owned := make(map[string]bool, len(cps))
	for i := range cps {
		owned[cps[i].Name] = true
	}
	live := inForce(docs)
	for _, d := range docs {
		switch {
		case owned[d.Name]: // the file gained a policy of this name after the database one was created
			if live[d.Name] == d {
				a.log.Warn("数据库中的策略与配置文件中的策略同名, 已忽略数据库中的定义", "policy", d.Name)
			}
			others = append(others, d.policy())
		case live[d.Name] == d:
			production = append(production, d.policy())
		default:
			others = append(others, d.policy())
		}
	}
	all := cas
	for _, d := range atts {
		all = append(all, d.attachment())
	}
	eng := policy.Build(production, others, all)
	for _, w := range eng.Warnings() {
		a.log.Warn("护栏策略: " + w)
	}
	st.all.Store(eng)
	if eng.Empty() {
		st.eng.Store(nil)
	} else {
		st.eng.Store(eng)
	}
	st.sig, st.loaded = sig, true
	return nil
}

// policyEngine returns the engine for management routes (never nil after the first sync).
func (a *App) policyEngine() *policy.Engine { return a.pol.all.Load() }

// policyRefs lists the policies that add a guardrail: such a guardrail cannot be deleted from the registry.
func (a *App) policyRefs(guardrailName string) []string {
	return a.policyEngine().References(guardrailName)
}

// ---------- views ----------

func (d *policyDoc) view(latest map[string]int) map[string]any {
	var cond any
	if len(d.Condition) > 0 && string(d.Condition) != "null" {
		cond = d.Condition
	}
	return map[string]any{
		"policy_id": d.ID, "policy_name": d.Name, "version_number": d.Version, "version_status": d.Status,
		"parent_version_id": d.ParentVersionID, "is_latest": latest[d.Name] == d.Version,
		"published_at": d.PublishedAt, "production_at": d.ProductionAt, "inherit": d.Inherit, "description": d.Description,
		"guardrails_add": nonNil(d.Add), "guardrails_remove": nonNil(d.Remove), "condition": cond, "pipeline": nil,
		"created_at": d.CreatedAt, "updated_at": d.UpdatedAt, "created_by": d.CreatedBy, "updated_by": d.UpdatedBy,
		"definition_location": "db",
	}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func configPolicyView(p *policy.Policy) map[string]any {
	var cond any
	switch len(p.Models) {
	case 0:
	case 1:
		cond = map[string]any{"model": p.Models[0]}
	default:
		cond = map[string]any{"model": p.Models}
	}
	var inherit, desc any
	if p.Inherit != "" {
		inherit = p.Inherit
	}
	if p.Description != "" {
		desc = p.Description
	}
	return map[string]any{
		"policy_id": p.ID, "policy_name": p.Name, "version_number": 1, "version_status": policyProduction,
		"parent_version_id": nil, "is_latest": true, "published_at": nil, "production_at": nil,
		"inherit": inherit, "description": desc, "guardrails_add": nonNil(p.Add), "guardrails_remove": nonNil(p.Remove),
		"condition": cond, "pipeline": nil, "created_at": nil, "updated_at": nil, "created_by": nil, "updated_by": nil,
		"definition_location": "config",
	}
}

func latestVersions(docs []*policyDoc) map[string]int {
	out := map[string]int{}
	for _, d := range docs {
		if d.Version > out[d.Name] {
			out[d.Name] = d.Version
		}
	}
	return out
}

func attachmentView(p *policy.Attachment, d *attachmentDoc) map[string]any {
	var scope any
	if p.Scope != "" {
		scope = p.Scope
	}
	v := map[string]any{
		"attachment_id": p.ID, "policy_name": p.Policy, "scope": scope, "teams": nonNil(p.Teams), "keys": nonNil(p.Keys),
		"models": nonNil(p.Models), "tags": nonNil(p.Tags), "priority": p.Priority, "default": p.Default,
		"created_at": nil, "updated_at": nil, "created_by": nil, "updated_by": nil, "definition_location": p.Source,
	}
	if d != nil {
		v["created_at"], v["updated_at"], v["created_by"], v["updated_by"] = d.CreatedAt, d.UpdatedAt, d.CreatedBy, d.UpdatedBy
	}
	return v
}

// ---------- request parsing ----------

func validPolicyName(name string) bool {
	return validGuardrailName(name) && !strings.HasPrefix(name, policyVersionPrefix) // "policy_<id>" names a version in requests
}

func cleanNames(field string, in []string, valid func(string) bool) ([]string, error) {
	if len(in) > maxPolicyList {
		return nil, paramErr(field, fmt.Sprintf("%s 最多 %d 项", field, maxPolicyList))
	}
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, n := range in {
		if !valid(n) {
			return nil, paramErr(field, field+" 包含无效的名称 (invalid entry): "+truncate(strconv.Quote(n), 80))
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out, nil
}

func validPattern(p string) bool {
	if p == "" || len(p) > 255 || strings.TrimSpace(p) != p {
		return false
	}
	for _, c := range p {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

// policyFields are the body fields of a policy create / update. Unknown fields are refused: a field that is
// silently dropped (LiteLLM's `pipeline`, say) would leave the administrator believing in a control that
// does not exist.
var policyFields = map[string]bool{"policy_name": true, "inherit": true, "description": true, "guardrails_add": true,
	"guardrails_remove": true, "condition": true, "pipeline": true}

func readPolicyBody(w http.ResponseWriter, r *http.Request, known map[string]bool) (patch, error) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxPolicyBody))
	if err != nil {
		return nil, core.ErrBadRequest("请求体过大或无法读取")
	}
	p := patch{}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return p, nil
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, core.ErrBadRequest("请求体不是合法的 JSON 对象")
	}
	for k := range p {
		if !known[k] {
			return nil, paramErr(k, "不支持的字段 (unknown field): "+truncate(k, 64))
		}
	}
	return p, nil
}

// applyPolicyPatch validates the policy fields of p and writes them into d. eng supplies the policies in
// force (parent existence, cycles); guardrails must exist in the guardrail engine.
func (a *App) applyPolicyPatch(d *policyDoc, p patch, eng *policy.Engine) error {
	if p.has("pipeline") && !p.isNull("pipeline") {
		return paramErr("pipeline", "stllm 未实现策略管道 (guardrail pipelines are not supported); 护栏按引擎的固定顺序执行")
	}
	if p.has("inherit") {
		var inh *string
		if err := pget(p, "inherit", &inh); err != nil {
			return err
		}
		if inh != nil && *inh == "" {
			inh = nil
		}
		if inh != nil {
			if *inh == d.Name {
				return paramErr("inherit", "策略不能继承自身 (a policy cannot inherit from itself)")
			}
			if !eng.Has(*inh) {
				return paramErr("inherit", "父策略不存在或没有生效版本 (parent policy not found): "+truncate(*inh, 128))
			}
			if eng.WouldCycle(d.Name, *inh) {
				return paramErr("inherit", "继承关系成环 (circular inheritance): "+truncate(*inh, 128))
			}
		}
		d.Inherit = inh
	}
	if p.has("description") {
		var desc *string
		if err := pget(p, "description", &desc); err != nil {
			return err
		}
		if desc != nil && len(*desc) > 2000 {
			return paramErr("description", "description 不能超过 2000 字节")
		}
		d.Description = desc
	}
	guards := a.guard.Load()
	for _, f := range [...]struct {
		field string
		dst   *[]string
		must  bool
	}{{"guardrails_add", &d.Add, true}, {"guardrails_remove", &d.Remove, false}} {
		if !p.has(f.field) {
			continue
		}
		var list []string
		if err := pget(p, f.field, &list); err != nil {
			return err
		}
		list, err := cleanNames(f.field, list, validGuardrailName)
		if err != nil {
			return err
		}
		if f.must {
			for _, g := range list {
				if !guards.Has(g) {
					return paramErr(f.field, "护栏不存在 (Guardrail not found): "+truncate(g, 128))
				}
			}
		}
		*f.dst = list
	}
	if p.has("condition") {
		models, err := parsePolicyCondition(p["condition"])
		if err != nil {
			return paramErr("condition", err.Error())
		}
		for _, m := range models {
			if len(m) > 255 {
				return paramErr("condition.model", "condition.model 的模式不能超过 255 字节")
			}
			if _, cerr := policy.CompileModelPattern(m); cerr != nil {
				// LiteLLM would fall back to comparing literally; a pattern written for Python's regex engine
				// would then silently stop matching, so it is refused instead.
				return paramErr("condition.model", "condition.model 不是合法的 RE2 正则表达式 (not a valid RE2 regular expression): "+truncate(m, 80))
			}
		}
		if models == nil {
			d.Condition = nil
		} else {
			d.Condition = append(json.RawMessage(nil), p["condition"]...)
		}
	}
	return nil
}

func (a *App) putPolicyDoc(ctx context.Context, d *policyDoc, create bool) error {
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	body, err := json.Marshal(d)
	if err != nil {
		return err
	}
	return bs.PutDoc(ctx, docPolicy, d.docID(), body, create)
}

func policyNotFound(ref string) *core.Error {
	return core.ErrNotFound("策略不存在 (Policy not found): " + truncate(ref, 128))
}

func (a *App) findPolicyDoc(ctx context.Context, id string) (*policyDoc, []*policyDoc, error) {
	docs, _, err := a.listPolicyDocs(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, d := range docs {
		if d.ID == id {
			return d, docs, nil
		}
	}
	return nil, docs, nil
}

func (a *App) configOwnsPolicy(name string) bool {
	_, ok := a.cfg.Load().Policies[name]
	return ok
}

func policyFileOwned(name string) *core.Error {
	return core.NewError(http.StatusConflict, core.CodeConflict,
		"策略 "+truncate(name, 64)+" 由配置文件定义, 请修改配置文件后重载 (policy is defined in the configuration file)")
}

func policyAuditDetail(d *policyDoc) map[string]any {
	return map[string]any{"policy_id": d.ID, "version_number": d.Version, "version_status": d.Status, "inherit": d.Inherit,
		"guardrails_add": d.Add, "guardrails_remove": d.Remove, "condition": d.Condition}
}

// ---------- handlers ----------

func (a *App) registerPolicies(rd, wr func(pattern string, h adminHandler)) {
	rd("GET /policies/list", a.policyList)
	wr("POST /policies", a.policyCreate)
	rd("GET /policies/compare", a.policyCompare)
	rd("GET /policies/{id}", a.policyGet)
	wr("PUT /policies/{id}", a.policyUpdate)
	wr("DELETE /policies/{id}", a.policyDelete)
	// Three-segment GETs are dispatched by hand: /policies/{id}/resolved-guardrails and
	// /policies/attachments/{id} would otherwise be ambiguous patterns.
	rd("GET /policies/{a}/{b}", func(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
		first, second := r.PathValue("a"), r.PathValue("b")
		switch {
		case first == "attachments" && second == "list":
			return a.attachmentList(w, r, id)
		case first == "attachments":
			return a.attachmentGet(w, r, second)
		case second == "resolved-guardrails":
			return a.policyResolved(w, r, first)
		}
		return core.ErrNotFound("not found")
	})
	wr("PUT /policies/{id}/status", a.policyStatus)
	rd("GET /policies/name/{name}/versions", a.policyVersions)
	wr("POST /policies/name/{name}/versions", a.policyNewVersion)
	wr("DELETE /policies/name/{name}/all-versions", a.policyDeleteAll)
	wr("POST /policies/attachments", a.attachmentCreate)
	wr("DELETE /policies/attachments/{id}", a.attachmentDelete)
	rd("POST /policies/resolve", a.policyResolve)
}

func (a *App) policyList(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	status := r.URL.Query().Get("version_status")
	if status != "" && status != policyDraft && status != policyPublished && status != policyProduction {
		return paramErr("version_status", "version_status 必须是 draft、published 或 production")
	}
	docs, _, err := a.listPolicyDocs(r.Context())
	if err != nil {
		return err
	}
	out := []any{}
	if status == "" || status == policyProduction {
		cps, _ := configPolicies(a.cfg.Load())
		for i := range cps {
			out = append(out, configPolicyView(&cps[i]))
		}
	}
	sort.SliceStable(docs, func(i, j int) bool {
		if docs[i].Name != docs[j].Name {
			return docs[i].Name < docs[j].Name
		}
		return docs[i].Version > docs[j].Version
	})
	latest := latestVersions(docs)
	live := inForce(docs)
	guards := a.guard.Load()
	for _, d := range docs {
		if status != "" && d.Status != status {
			continue
		}
		v := d.view(latest)
		v["in_force"] = live[d.Name] == d && !a.configOwnsPolicy(d.Name)
		var missing []string
		for _, g := range d.Add {
			if !guards.Has(g) {
				missing = append(missing, g)
			}
		}
		if len(missing) > 0 {
			v["missing_guardrails"] = missing // requests this version applies to are refused until they exist again
		}
		out = append(out, v)
	}
	writeJSON(w, 200, map[string]any{"policies": out, "total_count": len(out), "warnings": nonNil(a.policyEngine().Warnings())})
	return nil
}

func (a *App) policyCreate(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	p, err := readPolicyBody(w, r, policyFields)
	if err != nil {
		return err
	}
	var name string
	if err := pget(p, "policy_name", &name); err != nil {
		return err
	}
	if !validPolicyName(name) {
		return paramErr("policy_name", fmt.Sprintf("policy_name 不能为空, 不超过 %d 字节, 不能以 policy_ 开头, 不能包含控制字符、斜杠或逗号", maxGuardrailName))
	}
	if a.configOwnsPolicy(name) {
		return policyFileOwned(name)
	}
	if err := a.syncPolicies(r.Context()); err != nil {
		return err
	}
	docs, _, err := a.listPolicyDocs(r.Context())
	if err != nil {
		return err
	}
	if len(docs) >= maxPolicyVersions {
		return core.ErrBadRequest(fmt.Sprintf("策略版本数量已达上限 %d", maxPolicyVersions))
	}
	for _, d := range docs {
		if d.Name == name {
			return core.NewError(http.StatusConflict, core.CodeConflict, "策略已存在 (policy already exists): "+truncate(name, 64)+
				"; 请通过 POST /policies/name/{name}/versions 创建新版本")
		}
	}
	now := time.Now().UTC()
	d := &policyDoc{ID: newID(""), Name: name, Version: 1, Status: policyProduction, ProductionAt: &now,
		CreatedAt: now, UpdatedAt: now, CreatedBy: actor(id), UpdatedBy: actor(id)}
	if err := a.applyPolicyPatch(d, p, a.policyEngine()); err != nil {
		return err
	}
	if err := a.putPolicyDoc(r.Context(), d, true); err != nil {
		var ce *core.Error
		if errors.As(err, &ce) && ce.Status == http.StatusConflict {
			return core.NewError(http.StatusConflict, core.CodeConflict, "策略已存在 (policy already exists): "+truncate(name, 64))
		}
		return err
	}
	a.audit(r, id, "policy.new", "policy", d.Name, policyAuditDetail(d))
	if err := a.syncPolicies(r.Context()); err != nil {
		return err
	}
	writeJSON(w, 200, d.view(map[string]int{d.Name: 1}))
	return nil
}

func (a *App) policyGet(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	ref := r.PathValue("id")
	d, docs, err := a.findPolicyDoc(r.Context(), ref)
	if err != nil {
		return err
	}
	if d != nil {
		writeJSON(w, 200, d.view(latestVersions(docs)))
		return nil
	}
	cps, _ := configPolicies(a.cfg.Load())
	for i := range cps {
		if cps[i].ID == ref {
			writeJSON(w, 200, configPolicyView(&cps[i]))
			return nil
		}
	}
	return policyNotFound(ref)
}

// writablePolicy loads the database version a write addresses, after bringing this replica up to date.
func (a *App) writablePolicy(r *http.Request) (*policyDoc, []*policyDoc, error) {
	if err := a.syncPolicies(r.Context()); err != nil {
		return nil, nil, err
	}
	ref := r.PathValue("id")
	d, docs, err := a.findPolicyDoc(r.Context(), ref)
	if err != nil {
		return nil, nil, err
	}
	if d == nil {
		cps, _ := configPolicies(a.cfg.Load())
		for i := range cps {
			if cps[i].ID == ref {
				return nil, nil, policyFileOwned(cps[i].Name)
			}
		}
		return nil, nil, policyNotFound(ref)
	}
	return d, docs, nil
}

func (a *App) policyUpdate(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	d, docs, err := a.writablePolicy(r)
	if err != nil {
		return err
	}
	if d.Status != policyDraft {
		return core.ErrBadRequest("只有草稿版本可以修改 (Only draft versions can be updated. This policy has status '" + d.Status +
			"'); 请先通过 POST /policies/name/{name}/versions 创建草稿")
	}
	p, err := readPolicyBody(w, r, policyFields)
	if err != nil {
		return err
	}
	if p.has("policy_name") && !p.isNull("policy_name") {
		var name string
		if err := pget(p, "policy_name", &name); err != nil {
			return err
		}
		if name != d.Name {
			return paramErr("policy_name", "策略不能改名 (renaming a policy is not supported): 附件与继承关系按名称引用")
		}
	}
	if err := a.applyPolicyPatch(d, p, a.policyEngine()); err != nil {
		return err
	}
	d.UpdatedAt, d.UpdatedBy = time.Now().UTC(), actor(id)
	if err := a.putPolicyDoc(r.Context(), d, false); err != nil {
		return err
	}
	a.audit(r, id, "policy.update", "policy", d.Name, policyAuditDetail(d))
	if err := a.syncPolicies(r.Context()); err != nil {
		return err
	}
	writeJSON(w, 200, d.view(latestVersions(docs)))
	return nil
}

// dependents lists what stops a policy from losing its version in force: children and attachments.
func (a *App) policyDependents(ctx context.Context, name string) (string, error) {
	var parts []string
	if kids := a.policyEngine().Children(name); len(kids) > 0 {
		parts = append(parts, "inherited by "+strings.Join(kids, ", "))
	}
	atts, _, err := a.listAttachmentDocs(ctx)
	if err != nil {
		return "", err
	}
	n := 0
	for _, at := range atts {
		if at.Policy == name {
			n++
		}
	}
	for _, c := range a.cfg.Load().PolicyBinds {
		if c.Policy == name {
			n++
		}
	}
	if n > 0 {
		parts = append(parts, strconv.Itoa(n)+" attachment(s)")
	}
	return truncate(strings.Join(parts, "; "), 400), nil
}

func policyInUse(name, deps string) *core.Error {
	return core.NewError(http.StatusConflict, core.CodeConflict, "策略 "+truncate(name, 64)+
		" 仍在使用, 不能撤下其生效版本; 请先删除附件或解除继承 (policy is still in use: "+deps+")")
}

func (a *App) policyDelete(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	d, docs, err := a.writablePolicy(r)
	if err != nil {
		return err
	}
	if inForce(docs)[d.Name] == d {
		deps, err := a.policyDependents(r.Context(), d.Name)
		if err != nil {
			return err
		}
		if deps != "" {
			return policyInUse(d.Name, deps)
		}
	}
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	if err := bs.DeleteDoc(r.Context(), docPolicy, d.docID()); err != nil && !errors.Is(err, core.ErrStoreNotFound) {
		return err
	}
	a.audit(r, id, "policy.delete", "policy", d.Name, policyAuditDetail(d))
	if err := a.syncPolicies(r.Context()); err != nil {
		return err
	}
	out := map[string]any{"message": "Policy " + d.ID + " deleted successfully", "policy_id": d.ID, "policy_name": d.Name}
	if d.Status == policyProduction {
		out["warning"] = "Production version was deleted. Promote another version to production if this policy should remain active."
	}
	writeJSON(w, 200, out)
	return nil
}

func (a *App) policyDeleteAll(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	name := r.PathValue("name")
	if a.configOwnsPolicy(name) {
		return policyFileOwned(name)
	}
	if err := a.syncPolicies(r.Context()); err != nil {
		return err
	}
	docs, _, err := a.listPolicyDocs(r.Context())
	if err != nil {
		return err
	}
	var mine []*policyDoc
	for _, d := range docs {
		if d.Name == name {
			mine = append(mine, d)
		}
	}
	if len(mine) == 0 {
		return policyNotFound(name)
	}
	deps, err := a.policyDependents(r.Context(), name)
	if err != nil {
		return err
	}
	if deps != "" {
		return policyInUse(name, deps)
	}
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	ids := make([]string, 0, len(mine))
	for _, d := range mine {
		if err := bs.DeleteDoc(r.Context(), docPolicy, d.docID()); err != nil && !errors.Is(err, core.ErrStoreNotFound) {
			return err
		}
		ids = append(ids, d.ID)
	}
	a.audit(r, id, "policy.delete_all", "policy", name, map[string]any{"versions": len(mine), "policy_ids": ids})
	if err := a.syncPolicies(r.Context()); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"message": fmt.Sprintf("All versions of policy '%s' deleted successfully", name), "deleted_count": len(mine)})
	return nil
}

func (a *App) policyVersions(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	name := r.PathValue("name")
	docs, _, err := a.listPolicyDocs(r.Context())
	if err != nil {
		return err
	}
	latest := latestVersions(docs)
	out := []any{}
	sort.SliceStable(docs, func(i, j int) bool { return docs[i].Version > docs[j].Version })
	for _, d := range docs {
		if d.Name == name {
			out = append(out, d.view(latest))
		}
	}
	if len(out) == 0 {
		cps, _ := configPolicies(a.cfg.Load())
		for i := range cps {
			if cps[i].Name == name {
				out = append(out, configPolicyView(&cps[i]))
			}
		}
	}
	if len(out) == 0 {
		return policyNotFound(name)
	}
	writeJSON(w, 200, map[string]any{"policy_name": name, "versions": out, "total_count": len(out)})
	return nil
}

func (a *App) policyNewVersion(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	name := r.PathValue("name")
	if a.configOwnsPolicy(name) {
		return policyFileOwned(name)
	}
	p, err := readPolicyBody(w, r, map[string]bool{"source_policy_id": true})
	if err != nil {
		return err
	}
	var source *string
	if err := pget(p, "source_policy_id", &source); err != nil {
		return err
	}
	docs, _, err := a.listPolicyDocs(r.Context())
	if err != nil {
		return err
	}
	if len(docs) >= maxPolicyVersions {
		return core.ErrBadRequest(fmt.Sprintf("策略版本数量已达上限 %d", maxPolicyVersions))
	}
	var src *policyDoc
	next, count := 0, 0
	for _, d := range docs {
		if d.Name != name {
			continue
		}
		count++
		if d.Version > next {
			next = d.Version
		}
		if source != nil && d.ID == *source {
			src = d
		}
	}
	if count == 0 {
		return policyNotFound(name)
	}
	if count >= maxPolicyPerName {
		return core.ErrBadRequest(fmt.Sprintf("每个策略最多 %d 个版本, 请先删除旧版本", maxPolicyPerName))
	}
	if source == nil {
		if src = inForce(docs)[name]; src == nil {
			return core.ErrBadRequest("策略没有生效版本, 请指定 source_policy_id (No production version found for policy '" + truncate(name, 64) + "')")
		}
	} else if src == nil {
		return paramErr("source_policy_id", "source_policy_id 不是该策略的版本 (not a version of this policy)")
	}
	now := time.Now().UTC()
	d := &policyDoc{ID: newID(""), Name: name, Version: next + 1, Status: policyDraft, ParentVersionID: &src.ID,
		Inherit: src.Inherit, Description: src.Description, Add: src.Add, Remove: src.Remove, Condition: src.Condition,
		CreatedAt: now, UpdatedAt: now, CreatedBy: actor(id), UpdatedBy: actor(id)}
	if err := a.putPolicyDoc(r.Context(), d, true); err != nil {
		var ce *core.Error
		if errors.As(err, &ce) && ce.Status == http.StatusConflict { // another replica took this version number
			return core.NewError(http.StatusConflict, core.CodeConflict, "版本号冲突, 请重试 (version number taken concurrently; retry)")
		}
		return err
	}
	a.audit(r, id, "policy.version.new", "policy", d.Name, policyAuditDetail(d))
	if err := a.syncPolicies(r.Context()); err != nil {
		return err
	}
	writeJSON(w, 200, d.view(map[string]int{name: d.Version}))
	return nil
}

func (a *App) policyStatus(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	d, docs, err := a.writablePolicy(r)
	if err != nil {
		return err
	}
	p, err := readPolicyBody(w, r, map[string]bool{"version_status": true})
	if err != nil {
		return err
	}
	var next string
	if err := pget(p, "version_status", &next); err != nil {
		return err
	}
	if next != policyPublished && next != policyProduction {
		return paramErr("version_status", "version_status 只能改为 published 或 production (Invalid status. Use 'published' or 'production'.)")
	}
	now := time.Now().UTC()
	from := d.Status
	live := inForce(docs)[d.Name]
	var demoted *policyDoc
	switch {
	case next == policyPublished && from == policyDraft:
		d.PublishedAt = &now
	case next == policyPublished && from == policyProduction:
		// Taking the version in force out of force: nothing replaces it.
		if live == d {
			deps, derr := a.policyDependents(r.Context(), d.Name)
			if derr != nil {
				return derr
			}
			if deps != "" {
				return policyInUse(d.Name, deps)
			}
		}
	case next == policyPublished:
		return core.ErrBadRequest("该版本已是 published (Only draft versions can be published. Current status: '" + from + "'.)")
	case from == policyDraft:
		return core.ErrBadRequest("草稿不能直接上线, 请先发布 (Cannot promote draft directly to production. Publish the version first.)")
	case from == policyProduction:
		return core.ErrBadRequest("该版本已是 production (Only published versions can be promoted to production. Current: 'production'.)")
	default: // published -> production
		// What was valid when the draft was written must still hold now that it takes effect.
		eng, guards := a.policyEngine(), a.guard.Load()
		if inh := d.inherit(); inh != "" && (!eng.Has(inh) || eng.WouldCycle(d.Name, inh)) {
			return paramErr("inherit", "父策略不存在或继承成环, 不能上线 (parent policy missing or circular): "+truncate(inh, 128))
		}
		for _, g := range d.Add {
			if !guards.Has(g) {
				return paramErr("guardrails_add", "护栏不存在, 不能上线 (Guardrail not found): "+truncate(g, 128))
			}
		}
		d.ProductionAt = &now
		if live != nil && live != d {
			demoted = live
		}
	}
	d.Status, d.UpdatedAt, d.UpdatedBy = next, now, actor(id)
	// The promoted version is written first: between the two writes the policy has two production versions
	// and the later production_at wins (inForce), so the policy is never without a version in force.
	if err := a.putPolicyDoc(r.Context(), d, false); err != nil {
		return err
	}
	if demoted != nil {
		demoted.Status, demoted.UpdatedAt, demoted.UpdatedBy = policyPublished, now, actor(id)
		if err := a.putPolicyDoc(r.Context(), demoted, false); err != nil {
			return err
		}
	}
	detail := policyAuditDetail(d)
	detail["from"] = from
	if demoted != nil {
		detail["demoted_policy_id"] = demoted.ID
	}
	a.audit(r, id, "policy.status", "policy", d.Name, detail)
	if err := a.syncPolicies(r.Context()); err != nil {
		return err
	}
	writeJSON(w, 200, d.view(latestVersions(docs)))
	return nil
}

func (a *App) policyCompare(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	q := r.URL.Query()
	docs, _, err := a.listPolicyDocs(r.Context())
	if err != nil {
		return err
	}
	find := func(id string) *policyDoc {
		for _, d := range docs {
			if d.ID == id {
				return d
			}
		}
		return nil
	}
	va, vb := find(q.Get("version_a")), find(q.Get("version_b"))
	if va == nil || vb == nil {
		return core.ErrNotFound("策略版本不存在 (Policy version not found)")
	}
	latest := latestVersions(docs)
	ma, mb := va.view(latest), vb.view(latest)
	diffs := map[string]any{}
	for _, f := range [...]string{"inherit", "description", "guardrails_add", "guardrails_remove", "condition", "version_status"} {
		ja, _ := json.Marshal(ma[f])
		jb, _ := json.Marshal(mb[f])
		if string(ja) != string(jb) {
			diffs[f] = map[string]any{"version_a": ma[f], "version_b": mb[f]}
		}
	}
	writeJSON(w, 200, map[string]any{"version_a": ma, "version_b": mb, "field_diffs": diffs})
	return nil
}

func (a *App) policyResolved(w http.ResponseWriter, _ *http.Request, ref string) error {
	ap, ok := a.policyEngine().ResolveID(ref)
	if !ok {
		return policyNotFound(ref)
	}
	writeJSON(w, 200, map[string]any{"policy_id": ref, "policy_name": ap.Policy, "resolved_guardrails": nonNil(ap.Guardrails),
		"inheritance_chain": ap.Chain, "chain_truncated": ap.Truncated})
	return nil
}

// ---------- attachments ----------

var attachmentFields = map[string]bool{"policy_name": true, "scope": true, "teams": true, "keys": true, "models": true,
	"tags": true, "priority": true, "default": true}

func (a *App) attachmentList(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	docs, _, err := a.listAttachmentDocs(r.Context())
	if err != nil {
		return err
	}
	out := []any{}
	_, cas := configPolicies(a.cfg.Load())
	for i := range cas {
		out = append(out, attachmentView(&cas[i], nil))
	}
	for _, d := range docs {
		at := d.attachment()
		out = append(out, attachmentView(&at, d))
	}
	writeJSON(w, 200, map[string]any{"attachments": out, "total_count": len(out)})
	return nil
}

func (a *App) attachmentGet(w http.ResponseWriter, r *http.Request, ref string) error {
	docs, _, err := a.listAttachmentDocs(r.Context())
	if err != nil {
		return err
	}
	for _, d := range docs {
		if d.ID == ref {
			at := d.attachment()
			writeJSON(w, 200, attachmentView(&at, d))
			return nil
		}
	}
	_, cas := configPolicies(a.cfg.Load())
	for i := range cas {
		if cas[i].ID == ref {
			writeJSON(w, 200, attachmentView(&cas[i], nil))
			return nil
		}
	}
	return core.ErrNotFound("策略附件不存在 (Attachment not found): " + truncate(ref, 128))
}

func (a *App) attachmentCreate(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	p, err := readPolicyBody(w, r, attachmentFields)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	d := &attachmentDoc{ID: newID(""), CreatedAt: now, UpdatedAt: now, CreatedBy: actor(id), UpdatedBy: actor(id)}
	if err := pget(p, "policy_name", &d.Policy); err != nil {
		return err
	}
	if err := a.syncPolicies(r.Context()); err != nil {
		return err
	}
	if d.Policy == "" || !a.policyEngine().Has(d.Policy) {
		return core.ErrNotFound("策略不存在或没有生效版本 (Policy '" + truncate(d.Policy, 128) + "' not found. Create the policy first.)")
	}
	if err := pget(p, "scope", &d.Scope); err != nil {
		return err
	}
	if d.Scope != nil && *d.Scope == "" {
		d.Scope = nil
	}
	if d.Scope != nil && *d.Scope != "*" {
		return paramErr("scope", `scope 只能是 "*" (全部请求); 其他范围请使用 teams / keys / models / tags`)
	}
	for _, f := range [...]struct {
		field string
		dst   *[]string
	}{{"teams", &d.Teams}, {"keys", &d.Keys}, {"models", &d.Models}, {"tags", &d.Tags}} {
		var list []string
		if err := pget(p, f.field, &list); err != nil {
			return err
		}
		if *f.dst, err = cleanNames(f.field, list, validPattern); err != nil {
			return err
		}
	}
	if err := pget(p, "priority", &d.Priority); err != nil {
		return err
	}
	if d.Priority != nil && (*d.Priority < -2147483648 || *d.Priority > 2147483647) {
		return paramErr("priority", "priority 超出 32 位整数范围")
	}
	if err := pget(p, "default", &d.Default); err != nil {
		return err
	}
	scoped := len(d.Teams)+len(d.Keys)+len(d.Models)+len(d.Tags) > 0
	switch {
	case d.Scope != nil && scoped:
		return paramErr("scope", `scope "*" 不能与 teams / keys / models / tags 同时使用`)
	case d.Scope == nil && !scoped:
		// LiteLLM treats an attachment without any scope as matching everything; a forgotten field should
		// not silently become "every request", so the global scope has to be asked for.
		return paramErr("scope", `附件需要范围: scope "*" 或 teams / keys / models / tags 至少一项 (an attachment needs a scope)`)
	}
	docs, _, err := a.listAttachmentDocs(r.Context())
	if err != nil {
		return err
	}
	if len(docs) >= maxPolicyAttach {
		return core.ErrBadRequest(fmt.Sprintf("策略附件数量已达上限 %d", maxPolicyAttach))
	}
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	body, err := json.Marshal(d)
	if err != nil {
		return err
	}
	if err := bs.PutDoc(r.Context(), docPolicyAttach, d.ID, body, true); err != nil {
		return err
	}
	at := d.attachment()
	a.audit(r, id, "policy.attachment.new", "policy_attachment", d.ID, map[string]any{"policy_name": d.Policy, "scope": d.Scope,
		"teams": d.Teams, "keys": d.Keys, "models": d.Models, "tags": d.Tags, "priority": d.Priority, "default": d.Default})
	if err := a.syncPolicies(r.Context()); err != nil {
		return err
	}
	writeJSON(w, 200, attachmentView(&at, d))
	return nil
}

func (a *App) attachmentDelete(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
	ref := r.PathValue("id")
	docs, _, err := a.listAttachmentDocs(r.Context())
	if err != nil {
		return err
	}
	var d *attachmentDoc
	for _, c := range docs {
		if c.ID == ref {
			d = c
		}
	}
	if d == nil {
		_, cas := configPolicies(a.cfg.Load())
		for i := range cas {
			if cas[i].ID == ref {
				return core.NewError(http.StatusConflict, core.CodeConflict, "该附件由配置文件定义, 请修改配置文件后重载 (attachment is defined in the configuration file)")
			}
		}
		return core.ErrNotFound("策略附件不存在 (Attachment with ID " + truncate(ref, 128) + " not found)")
	}
	bs, err := a.budgets()
	if err != nil {
		return err
	}
	if err := bs.DeleteDoc(r.Context(), docPolicyAttach, d.ID); err != nil && !errors.Is(err, core.ErrStoreNotFound) {
		return err
	}
	a.audit(r, id, "policy.attachment.delete", "policy_attachment", d.ID, map[string]any{"policy_name": d.Policy, "scope": d.Scope,
		"teams": d.Teams, "keys": d.Keys, "models": d.Models, "tags": d.Tags})
	if err := a.syncPolicies(r.Context()); err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"message": "Attachment " + d.ID + " deleted successfully"})
	return nil
}
