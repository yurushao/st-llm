package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"sort"
	"strconv"
	"strings"

	"stllm/internal/core"
	"stllm/internal/provider"
)

// Anthropic Skills API (what LiteLLM proxies at /v1/skills): skills are folders of instructions and files that
// Claude loads inside a code-execution container when a Messages request lists them in container.skills.
//
//	POST   /v1/skills                               multipart: display_title, files[] (each part keeps its path)
//	GET    /v1/skills                               the caller's custom skills; ?source=anthropic lists Anthropic's
//	GET    /v1/skills/{skill_id}                    one (an Anthropic skill id — pptx, xlsx, docx, pdf — is public)
//	DELETE /v1/skills/{skill_id}
//	POST   /v1/skills/{skill_id}/versions           multipart: files[]
//	GET    /v1/skills/{skill_id}/versions
//	GET    /v1/skills/{skill_id}/versions/{version}
//	DELETE /v1/skills/{skill_id}/versions/{version}
//
// Upstream: an Anthropic-format deployment on Anthropic's own API (not Claude on Vertex AI / Bedrock, which have
// no Skills API), chosen like the other model-less APIs: `model` (query, X-Stllm-Model / X-Litellm-Model header,
// form field) or the first Anthropic deployment the caller may use. The skill is created in that deployment's
// account; the caller must be allowed to use the model.
//
// Tenant isolation. Custom skills live in a provider account all tenants of a deployment share, so the gateway
// records each skill it created (ownership index, kind "skill"; team, else key; the master key sees all) and
// answers "not found" for any other custom skill id. A Messages request (/v1/messages, and the /anthropic
// pass-through) whose container.skills names a custom skill is accepted only when every custom skill is the
// caller's, and is then served by the deployment holding them (same provider account); Anthropic's skills
// (type "anthropic") are limited to the documented ids (anthropicSkills). The code_execution tool such a
// request declares is subject to the tool_permission guardrail like any other tool (by name "code_execution"
// and by type), and block_code_execution inspects the request text as usual.

const kindSkill = "skill"

// anthropicSkills are the Anthropic-provided skill ids (Agent Skills documentation: pptx, xlsx, docx, pdf).
var anthropicSkills = map[string]bool{"pptx": true, "xlsx": true, "docx": true, "pdf": true}

func init() { kindLabels[kindSkill] = "skill" }

func skillsFormat(d *core.Deployment) bool {
	return d.Format == core.FormatAnthropic && d.Cloud == nil && !d.Blocked
}

// pickSkillDeployment resolves the Anthropic deployment a model-less Skills call goes to. Returns false after
// writing the error.
func (a *App) pickSkillDeployment(st *state, model string) (*core.Deployment, bool) {
	pick := func(group string) *core.Deployment {
		for _, d := range a.router.GroupDeployments(group) {
			if skillsFormat(d) && st.regionAdmits(d) {
				return d
			}
		}
		return nil
	}
	if model == "" {
		groups := a.router.Groups()
		sort.Strings(groups)
		for _, g := range groups {
			if a.auth.CheckModel(st.id, g, g) == nil && pick(g) != nil {
				model = g
				break
			}
		}
		if model == "" {
			st.fail(core.ErrBadRequest("没有可用的 Anthropic 部署提供 Skills API (no Anthropic deployment available to this key)"))
			return nil, false
		}
	}
	if target, isAlias := st.id.ResolveAlias(model); isAlias {
		model = target
	}
	group, ok := a.router.Resolve(model)
	if !ok {
		st.fail(errUnknownModel(model))
		return nil, false
	}
	if err := a.auth.CheckModel(st.id, model, group); err != nil {
		st.fail(core.AsError(err))
		return nil, false
	}
	dep := pick(group)
	if dep == nil {
		st.fail(core.ErrBadRequest(fmt.Sprintf("模型 %s 没有 Anthropic 官方 API 的部署, 不能使用 Skills API", truncate(model, 128))))
		return nil, false
	}
	st.model, st.group, st.log.ModelGroup = model, group, group
	a.noteDeployment(st, dep)
	return dep, true
}

// skillDeployment returns the deployment holding a recorded skill.
func (a *App) skillDeployment(o *ownedObject) *core.Deployment {
	if d := a.findDeployment(o.DepID); d != nil {
		return d
	}
	for _, d := range a.router.GroupDeployments(o.Group) {
		if skillsFormat(d) && d.Provider == o.Provider && d.APIBase == o.APIBase {
			return d
		}
	}
	return nil
}

func skillNotFound(id string) *core.Error {
	e := core.ErrNotFound(fmt.Sprintf("skill not found: %s", truncate(id, 128)))
	e.Type = "not_found_error"
	return e
}

// ownedSkill loads the caller's skill named by the path; ok=false after the error.
func (a *App) ownedSkill(st *state) (*ownedObject, *core.Deployment, bool) {
	o := a.lookup(st.id, kindSkill, st.r.PathValue("skill_id"))
	if o == nil {
		st.fail(skillNotFound(st.r.PathValue("skill_id")))
		return nil, nil, false
	}
	dep := a.skillDeployment(o)
	if dep == nil {
		st.fail(core.NewError(http.StatusServiceUnavailable, core.CodeNoDeployment, "保存该技能的部署已不存在"))
		return nil, nil, false
	}
	if !st.regionAdmits(dep) {
		st.fail(core.ErrForbidden(core.CodeDataResidency, "数据驻留策略不允许访问该部署上的对象"))
		return nil, nil, false
	}
	st.model, st.group, st.log.ModelGroup = o.Model, o.Group, o.Group
	a.noteDeployment(st, dep)
	st.log.Tags = appendTag(st.log.Tags, "skill:"+o.ID)
	return o, dep, true
}

// skillHeader passes the caller's anthropic-beta / anthropic-version through (the Skills API is GA; clients that
// still send skills-2025-10-02 keep working).
func skillHeader(r *http.Request) http.Header {
	h := http.Header{}
	for _, k := range []string{"Anthropic-Beta", "Anthropic-Version"} {
		if v := r.Header.Get(k); v != "" && len(v) < 512 {
			h.Set(k, v)
		}
	}
	return h
}

func (a *App) registerSkills(mux *routeMux) {
	for _, p := range []string{"/v1/skills", "/skills"} {
		mux.HandleFunc("POST "+p, a.skillCreate)
		mux.HandleFunc("GET "+p, a.skillList)
		mux.HandleFunc("GET "+p+"/{skill_id}", a.skillGet)
		mux.HandleFunc("DELETE "+p+"/{skill_id}", a.skillSub(http.MethodDelete, "", "skill.delete"))
		mux.HandleFunc("POST "+p+"/{skill_id}/versions", a.skillSub(http.MethodPost, "/versions", "skill.version.create"))
		mux.HandleFunc("GET "+p+"/{skill_id}/versions", a.skillSub(http.MethodGet, "/versions", ""))
		mux.HandleFunc("GET "+p+"/{skill_id}/versions/{version}", a.skillSub(http.MethodGet, "/versions/{version}", ""))
		mux.HandleFunc("DELETE "+p+"/{skill_id}/versions/{version}", a.skillSub(http.MethodDelete, "/versions/{version}", "skill.version.delete"))
	}
}

func skillTargetModel(r *http.Request) string {
	return strings.TrimSpace(firstNonBlank(r.URL.Query().Get("model"), firstNonBlank(r.Header.Get("X-Stllm-Model"), r.Header.Get("X-Litellm-Model"))))
}

// skillPart is one part of a Skills upload.
type skillPart struct {
	name, filename, contentType string
	data                        []byte
}

const maxSkillUpload = 32 << 20

// readSkillForm reads a Skills multipart upload keeping each file part's full filename: a skill's files carry
// their path inside the skill directory ("my-skill/SKILL.md"), which mime/multipart's FileName (and so
// ParseMultipartForm) would cut to the base name. The gateway's own fields (model, custom_llm_provider) are
// taken out. ok=false after the error.
func (st *state) readSkillForm() ([]skillPart, map[string]string, bool) {
	limit := min(int64(st.cfg.Server.MaxUploadMB)<<20, maxSkillUpload)
	st.r.Body = http.MaxBytesReader(st.w, st.r.Body, limit)
	mr, err := st.r.MultipartReader()
	if err != nil {
		st.fail(core.ErrBadRequest("请求体不是合法的 multipart/form-data"))
		return nil, nil, false
	}
	var parts []skillPart
	fields := map[string]string{}
	for {
		p, perr := mr.NextRawPart()
		if perr == io.EOF {
			break
		}
		if perr != nil {
			st.fail(core.ErrBadRequest("上传内容无法解析或超过上限"))
			return nil, nil, false
		}
		_, params, _ := mime.ParseMediaType(p.Header.Get("Content-Disposition"))
		data, rerr := io.ReadAll(p)
		if rerr != nil {
			st.fail(core.NewError(http.StatusRequestEntityTooLarge, core.CodeBodyTooLarge, fmt.Sprintf("上传内容超过上限 %d MB", limit>>20)))
			return nil, nil, false
		}
		name, filename := params["name"], params["filename"]
		if filename == "" {
			if name == "model" || name == "custom_llm_provider" {
				fields[name] = string(data)
				continue
			}
			fields[name] = string(data)
		}
		if strings.Contains(filename, "..") || strings.HasPrefix(filename, "/") || strings.ContainsAny(filename, "\\\x00") {
			st.fail(paramErr("files", "文件路径无效: "+truncate(filename, 128)))
			return nil, nil, false
		}
		parts = append(parts, skillPart{name: name, filename: filename, contentType: p.Header.Get("Content-Type"), data: data})
	}
	st.body = map[string]any{"model": fields["model"]}
	return parts, fields, true
}

func encodeSkillForm(parts []skillPart) ([]byte, string) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for _, p := range parts {
		if p.filename == "" {
			_ = mw.WriteField(p.name, string(p.data))
			continue
		}
		hdr := textproto.MIMEHeader{}
		hdr.Set("Content-Disposition", mime.FormatMediaType("form-data", map[string]string{"name": p.name, "filename": p.filename}))
		hdr.Set("Content-Type", firstNonBlank(p.contentType, "application/octet-stream"))
		w, _ := mw.CreatePart(hdr)
		_, _ = w.Write(p.data)
	}
	_ = mw.Close()
	return buf.Bytes(), mw.FormDataContentType()
}

func (a *App) skillCreate(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointSkills, core.FormatAnthropic)
	if !st.authenticate() || !st.canOwn() {
		return
	}
	parts, fields, ok := st.readSkillForm()
	if !ok {
		return
	}
	dep, ok := a.pickSkillDeployment(st, firstNonBlank(skillTargetModel(r), fields["model"]))
	if !ok || !st.rateLimit() {
		return
	}
	body, ct := encodeSkillForm(parts)
	resp, ok := st.call(dep, provider.Call{Endpoint: core.EndpointSkills, Body: body, ContentType: ct, Header: skillHeader(r)})
	if !ok {
		return
	}
	id := objectID(resp.Body)
	if id == "" {
		st.fail(badUpstreamObject("skill"))
		return
	}
	rec, ok := st.adopt(kindSkill, dep, id, resp.Body, objMeta{Name: truncate(fields["display_title"], 200)}, nil)
	if !ok {
		return
	}
	a.audit(r, st.id, "skill.create", kindSkill, id, map[string]any{"model": st.model, "deployment_id": dep.ID, "owner": rec.Owner})
	writeRaw(w, http.StatusOK, "", resp.Body)
	st.finish(core.Usage{}, 0, nil)
}

func (a *App) skillList(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointSkills, core.FormatAnthropic)
	if !st.authenticate() {
		return
	}
	q := r.URL.Query()
	if q.Get("source") == "anthropic" { // Anthropic's own skills: public, listed by the provider
		dep, ok := a.pickSkillDeployment(st, skillTargetModel(r))
		if !ok || !st.rateLimit() {
			return
		}
		resp, ok := st.call(dep, provider.Call{Endpoint: core.EndpointSkills, Method: http.MethodGet, Query: passQuery(r, "limit", "page", "source"), Header: skillHeader(r)})
		if !ok {
			return
		}
		writeRaw(w, http.StatusOK, "", resp.Body)
		st.finish(core.Usage{}, 0, nil)
		return
	}
	if !st.rateLimit() {
		return
	}
	owner, ok := objOwner(st.id)
	if !ok {
		st.fail(core.ErrForbidden(core.CodePermissionDenied, "当前身份无法拥有对象"))
		return
	}
	if st.id.IsMaster {
		owner = ""
	}
	objs := a.ext.objects.List(kindSkill, owner)
	for i, j := 0, len(objs)-1; i < j; i, j = i+1, j-1 { // newest first
		objs[i], objs[j] = objs[j], objs[i]
	}
	if page := q.Get("page"); page != "" { // the page token is the id of the last skill of the previous page
		for i, o := range objs {
			if o.ID == page {
				objs = objs[i+1:]
				break
			}
		}
	}
	limit := 20
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 {
		limit = min(n, 100)
	}
	hasMore := len(objs) > limit
	if hasMore {
		objs = objs[:limit]
	}
	data := make([]json.RawMessage, 0, len(objs))
	for _, o := range objs {
		if len(o.Object) > 0 {
			data = append(data, o.Object)
		}
	}
	var next any
	if hasMore {
		next = objs[len(objs)-1].ID
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": data, "has_more": hasMore, "next_page": next})
	st.finish(core.Usage{}, 0, nil)
}

func (a *App) skillGet(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointSkills, core.FormatAnthropic)
	if !st.authenticate() {
		return
	}
	raw := r.PathValue("skill_id")
	if anthropicSkills[raw] { // public Anthropic skill
		dep, ok := a.pickSkillDeployment(st, skillTargetModel(r))
		if !ok || !st.rateLimit() {
			return
		}
		resp, ok := st.call(dep, provider.Call{Endpoint: core.EndpointSkills, Method: http.MethodGet, Path: "/" + raw, Header: skillHeader(r)})
		if !ok {
			return
		}
		writeRaw(w, http.StatusOK, "", resp.Body)
		st.finish(core.Usage{}, 0, nil)
		return
	}
	o, dep, ok := a.ownedSkill(st)
	if !ok || !st.rateLimit() {
		return
	}
	resp, ok := st.call(dep, provider.Call{Endpoint: core.EndpointSkills, Method: http.MethodGet, Path: "/" + o.ID, Header: skillHeader(r)})
	if !ok {
		return
	}
	a.refresh(o, resp.Body)
	writeRaw(w, http.StatusOK, "", resp.Body)
	st.finish(core.Usage{}, 0, nil)
}

// skillSub handles DELETE of a skill and its versions sub-resource.
func (a *App) skillSub(method, path, audit string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		st := a.newState(w, r, core.EndpointSkills, core.FormatAnthropic)
		if !st.authenticate() {
			return
		}
		multipartBody := method == http.MethodPost
		var parts []skillPart
		if multipartBody {
			var ok bool
			if parts, _, ok = st.readSkillForm(); !ok {
				return
			}
		}
		o, dep, ok := a.ownedSkill(st)
		if !ok {
			return
		}
		sub, valid := subPath(r, path)
		if !valid {
			st.fail(core.ErrNotFound("version not found"))
			return
		}
		if !st.rateLimit() {
			return
		}
		call := provider.Call{Endpoint: core.EndpointSkills, Method: method, Path: "/" + o.ID + sub, Header: skillHeader(r)}
		if method == http.MethodGet {
			call.Query = passQuery(r, "limit", "page")
		}
		if multipartBody {
			call.Body, call.ContentType = encodeSkillForm(parts)
		}
		resp, err := a.upstream.Do(r.Context(), dep, call)
		if err != nil {
			e := core.AsError(err)
			if method == http.MethodDelete && path == "" && e.Status == http.StatusNotFound {
				_ = a.ext.objects.Delete(kindSkill, o.ID)
			}
			st.fail(e)
			return
		}
		if method == http.MethodDelete && path == "" {
			if derr := a.ext.objects.Delete(kindSkill, o.ID); derr != nil {
				a.log.Error("删除技能归属记录失败", "id", o.ID, "err", derr)
			}
		}
		if audit != "" {
			a.audit(r, st.id, audit, kindSkill, o.ID, map[string]any{"path": truncate(sub, 200), "deployment_id": dep.ID, "owner": o.Owner})
		}
		writeRaw(w, http.StatusOK, "", resp.Body)
		st.finish(core.Usage{}, 0, nil)
	}
}

// ---------- container.skills in Messages requests ----------

// skillRefs checks the skills a Messages request lists in container.skills: Anthropic skills must be documented
// ids, custom skills must be the caller's and live on one provider account. It returns that account's
// deployment (nil: no custom skill). ok=false after the error was written.
func (st *state) skillRefs(body map[string]any) (*core.Deployment, bool) {
	c, _ := body["container"].(map[string]any)
	if c == nil {
		return nil, true
	}
	list, _ := c["skills"].([]any)
	if len(list) > 20 {
		st.fail(paramErr("container.skills", "container.skills 至多 20 项"))
		return nil, false
	}
	var pin *core.Deployment
	for i, v := range list {
		sk, _ := v.(map[string]any)
		typ, _ := sk["type"].(string)
		id, _ := sk["skill_id"].(string)
		param := fmt.Sprintf("container.skills[%d]", i)
		switch typ {
		case "anthropic":
			if !anthropicSkills[id] {
				st.fail(paramErr(param, "不支持的 Anthropic 技能: "+truncate(id, 64)+" (可用: docx, pdf, pptx, xlsx)"))
				return nil, false
			}
		case "custom":
			o := st.a.lookup(st.id, kindSkill, id)
			if o == nil {
				st.fail(paramErr(param, "skill not found: "+truncate(id, 128)+" (不存在或无权访问)"))
				return nil, false
			}
			d := st.a.skillDeployment(o)
			if d == nil {
				st.fail(core.NewError(http.StatusServiceUnavailable, core.CodeNoDeployment, "保存该技能的部署已不存在"))
				return nil, false
			}
			if pin != nil && !(d.ID == pin.ID || sameAccount(d, pin)) {
				st.fail(paramErr(param, "同一请求引用的自定义技能必须位于同一个厂商账号"))
				return nil, false
			}
			pin = d
			st.log.Tags = appendTag(st.log.Tags, "skill:"+o.ID)
		default:
			st.fail(paramErr(param, "container.skills[].type 必须是 anthropic 或 custom"))
			return nil, false
		}
	}
	if pin != nil && st.group != "" && !st.a.groupHolds(st.group, pin) {
		st.fail(paramErr("container.skills", "自定义技能所在的厂商账号不提供模型 "+truncate(st.model, 128)+" (the skills live on another provider account)"))
		return nil, false
	}
	return pin, true
}

// onAccount restricts routing to the provider account of pin (nil: no restriction).
func onAccount(pin *core.Deployment) func(*core.Deployment) bool {
	if pin == nil {
		return nil
	}
	return func(d *core.Deployment) bool { return d.ID == pin.ID || sameAccount(d, pin) }
}
