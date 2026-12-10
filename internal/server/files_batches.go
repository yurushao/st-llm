package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"stllm/internal/auth"
	"stllm/internal/convert"
	"stllm/internal/core"
	"stllm/internal/observe"
	"stllm/internal/preset"
	"stllm/internal/provider"
	"stllm/internal/router"
)

// OpenAI Files (/v1/files) and Batches (/v1/batches).
//
// Target. Neither API carries a model in its path, so an upload names its target the LiteLLM way: a `model` form
// field / query parameter / X-Stllm-Model header, `target_model_names` (exactly one name), or `custom_llm_provider`
// (first accessible model group served by that provider); otherwise general.default_batch_model. The resolved model
// goes through the usual key/team model access, budget and data-residency checks. Everything after the upload
// (retrieve, content, delete, batch create/retrieve/cancel) is pinned to the deployment that received the file.
//
// Tenant isolation. Upstream objects live in a provider account shared by all tenants of a deployment, so the
// gateway keeps an ownership index (objectStore) and answers 404 for any id it did not hand out to the caller's
// scope: the key's team when it has one, else the key itself. The master key sees everything. Lists are served
// from the index, never from the upstream listing.
//
// Batch model access. A batch input file smuggles one request per line, each with its own `model`. Uploads with
// purpose=batch are therefore validated and rewritten while they stream through: every line must name the model
// the file was uploaded for (it is rewritten to the deployment's upstream model id) and a batch can only be
// created from a file that passed this check.
//
// Billing. Tokens are consumed asynchronously upstream. When a retrieved batch has reached a terminal state and
// the upstream reports `usage`, the gateway writes one spend-log row (endpoint "batches", request id
// "batch-<id>") priced with the deployment's pricing and charged to the batch creator, exactly once.

const (
	maxFormFieldBytes = 64 << 10
	maxBatchLineBytes = 16 << 20
	maxBatchModels    = 64
)

// objOwner is the tenant scope of files and batches: the team when the key belongs to one, else the key.
func objOwner(id *auth.Identity) (string, bool) {
	switch {
	case id.IsMaster:
		return "master", true
	case id.TeamID != "":
		return "team:" + id.TeamID, true
	case id.KeyHash != "":
		return "key:" + id.KeyHash, true
	case id.UserID != "":
		return "user:" + id.UserID, true
	}
	return "", false
}

func mayAccess(id *auth.Identity, o *ownedObject) bool {
	if id.IsMaster {
		return true
	}
	if owner, ok := objOwner(id); ok && owner == o.Owner {
		return true
	}
	// The creating key keeps access to its own objects even if it later moved between teams.
	return id.KeyHash != "" && id.KeyHash == o.KeyHash
}

func objectNotFound(kind, id string) *core.Error {
	msg := fmt.Sprintf("No such File object: %s", truncate(id, 128))
	if kind == kindBatch {
		msg = fmt.Sprintf("No batch found with id '%s'.", truncate(id, 128))
	}
	e := core.ErrNotFound(msg)
	e.Type, e.Param = "invalid_request_error", "id"
	return e
}

// owned loads the object named by the {id} path value and enforces tenant isolation. An object that exists but
// belongs to someone else is indistinguishable from one that does not exist.
func (a *App) owned(st *state, kind string) (*ownedObject, *core.Deployment, bool) {
	raw := st.r.PathValue("id")
	id, valid := resourceID(raw)
	var o *ownedObject
	if valid {
		if got, ok := a.ext.objects.Get(kind, id); ok && mayAccess(st.id, got) {
			o = got
		}
	}
	if o == nil {
		st.fail(objectNotFound(kind, raw))
		return nil, nil, false
	}
	st.model, st.group = o.Model, o.Group
	st.log.ModelGroup = o.Group
	dep := a.objectDeployment(o)
	if dep == nil {
		e := core.NewError(http.StatusServiceUnavailable, core.CodeNoDeployment, "保存该对象的部署已不存在, 无法访问")
		st.fail(e)
		return nil, nil, false
	}
	if !st.residencyFilter(nil)(dep) {
		st.fail(core.ErrForbidden(core.CodeDataResidency, "数据驻留策略不允许访问境外部署上的对象"))
		return nil, nil, false
	}
	a.noteDeployment(st, dep)
	return o, dep, true
}

// objectDeployment finds the deployment holding an object: by id, else (after a credential rotation changed the
// id) the deployment of the same group, provider and endpoint.
func (a *App) objectDeployment(o *ownedObject) *core.Deployment {
	if d := a.findDeployment(o.DepID); d != nil {
		return d
	}
	for _, d := range a.router.GroupDeployments(o.Group) {
		if d.Provider == o.Provider && d.APIBase == o.APIBase && d.Format != core.FormatAnthropic {
			return d
		}
	}
	return nil
}

func (a *App) noteDeployment(st *state, dep *core.Deployment) {
	st.log.DeploymentID, st.log.Provider = dep.ID, dep.Provider
	h := st.w.Header()
	h.Set("X-Stllm-Model-Group", st.log.ModelGroup)
	h.Set("X-Stllm-Deployment-Id", dep.ID)
	h.Set("X-Litellm-Call-Id", st.log.RequestID)
}

func providerMatches(dep *core.Deployment, want string) bool {
	if want == "" {
		return true
	}
	if strings.EqualFold(dep.Provider, want) {
		return true
	}
	p, ok := preset.Lookup(want)
	return ok && p.Name == dep.Provider
}

func (a *App) pickFileDeployment(st *state, group, providerName string) *core.Deployment {
	ok := st.residencyFilter(nil)
	for _, d := range a.router.GroupDeployments(group) {
		if d.Format != core.FormatAnthropic && ok(d) && providerMatches(d, providerName) {
			return d
		}
	}
	return nil
}

// bindFileTarget resolves the target model of an upload and runs the access, budget and residency checks.
func (a *App) bindFileTarget(st *state, model, targets, providerName string) (*core.Deployment, bool) {
	bad := func(param, msg string) (*core.Deployment, bool) {
		e := core.ErrBadRequest(msg)
		e.Param = param
		st.fail(e)
		return nil, false
	}
	if model == "" && targets != "" {
		var names []string
		for _, n := range strings.Split(targets, ",") {
			if n = strings.TrimSpace(n); n != "" {
				names = append(names, n)
			}
		}
		if len(names) > 1 {
			return bad("target_model_names", "target_model_names 仅支持一个模型 (only one target model is supported per upload)")
		}
		if len(names) == 1 {
			model = names[0]
		}
	}
	if model == "" && providerName == "" {
		model = st.cfg.General.DefaultBatchModel
	}
	if model == "" && providerName != "" {
		for _, g := range a.router.Groups() {
			if a.auth.CheckModel(st.id, g, g) == nil && a.pickFileDeployment(st, g, providerName) != nil {
				model = g
				break
			}
		}
		if model == "" {
			return bad("custom_llm_provider", fmt.Sprintf("没有可用的 %s 部署支持 Files/Batches 接口", truncate(providerName, 64)))
		}
	}
	if model == "" {
		return bad("model", "请通过 model、target_model_names 或 custom_llm_provider 指定目标模型, 或配置 general.default_batch_model "+
			"(target_model_names is required)")
	}
	st.model = model
	st.log.ModelGroup = truncate(model, 128)
	group, ok := a.router.Resolve(model)
	if !ok {
		e := core.NewError(http.StatusBadRequest, core.CodeModelNotFound,
			fmt.Sprintf("模型 %s 不存在或未配置 (Invalid model name passed in model=%s)", truncate(model, 128), truncate(model, 128)))
		e.Param = "model"
		st.fail(e)
		return nil, false
	}
	st.group, st.log.ModelGroup = group, group
	if a.auth.SelectTeamForModel(st.id, model, group) {
		st.log.TeamID = st.id.TeamID
	}
	if err := a.auth.CheckModel(st.id, model, group); err != nil {
		st.fail(core.AsError(err))
		return nil, false
	}
	if err := a.auth.CheckBudget(st.r.Context(), st.id); err != nil {
		st.fail(budgetError(err))
		return nil, false
	}
	dep := a.pickFileDeployment(st, group, providerName)
	if dep == nil {
		st.fail(core.NewError(http.StatusBadRequest, core.CodeNoDeployment,
			fmt.Sprintf("模型 %s 没有支持 Files/Batches 接口且符合数据驻留策略的部署", truncate(model, 128))))
		return nil, false
	}
	a.noteDeployment(st, dep)
	return dep, true
}

// upstreamModelFor returns the upstream model id a deployment uses for a public model name.
func (a *App) upstreamModelFor(ctx context.Context, dep *core.Deployment, name string) (string, error) {
	if !strings.HasSuffix(dep.UpstreamModel, "*") {
		return dep.UpstreamModel, nil
	}
	// Wildcard deployment: let the router apply its own substitution rule, without calling anything.
	var up string
	lease, err := a.router.Execute(ctx, router.Request{Model: name, DisableFallbacks: true,
		Filter: func(d *core.Deployment) bool { return d.ID == dep.ID }},
		func(_ context.Context, _ *core.Deployment, upModel string) error { up = upModel; return nil })
	if err != nil {
		return "", err
	}
	lease.Done(0, nil)
	return up, nil
}

// batchModelResolver maps the model named by a batch input line to the upstream model id, enforcing that the line
// targets the model group the file was uploaded for and that the caller may use that name.
func (a *App) batchModelResolver(st *state, group string, dep *core.Deployment) func(string) (string, error) {
	seen := map[string]string{}
	return func(name string) (string, error) {
		if up, ok := seen[name]; ok {
			return up, nil
		}
		if len(seen) >= maxBatchModels {
			return "", core.ErrBadRequest("批任务输入文件中的模型种类过多")
		}
		var up string
		g, ok := a.router.Resolve(name)
		switch {
		case ok && g == group:
			if err := a.auth.CheckModel(st.id, name, g); err != nil {
				return "", err
			}
			var err error
			if up, err = a.upstreamModelFor(st.r.Context(), dep, name); err != nil {
				return "", err
			}
		case name == dep.UpstreamModel && !strings.HasSuffix(name, "*"):
			up = name
		default:
			return "", core.ErrBadRequest(fmt.Sprintf("模型 %s 不属于本次上传的目标模型 %s (every batch line must use the model the file was uploaded for)",
				truncate(name, 128), truncate(st.model, 128)))
		}
		seen[name] = up
		return up, nil
	}
}

// batchRewriter streams a batch input file (JSON lines), validating each line and rewriting body.model to the
// upstream model id. Memory use is bounded by one line.
type batchRewriter struct {
	src     *bufio.Reader
	resolve func(model string) (string, error)
	out     bytes.Buffer
	line    int
	err     error
}

func newBatchRewriter(src io.Reader, resolve func(string) (string, error)) *batchRewriter {
	return &batchRewriter{src: bufio.NewReaderSize(src, 64<<10), resolve: resolve}
}

func (b *batchRewriter) Read(p []byte) (int, error) {
	for b.out.Len() == 0 {
		if b.err != nil {
			return 0, b.err
		}
		b.fill()
	}
	return b.out.Read(p)
}

func (b *batchRewriter) lineErr(msg string) *core.Error {
	return core.ErrBadRequest(fmt.Sprintf("批任务输入文件第 %d 行无效: %s (invalid batch input line %d)", b.line, msg, b.line))
}

func (b *batchRewriter) fill() {
	var line []byte
	for {
		chunk, err := b.src.ReadSlice('\n')
		line = append(line, chunk...)
		if len(line) > maxBatchLineBytes {
			b.line++
			b.err = b.lineErr("单行超过 16 MB")
			return
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			b.err = err // io.EOF or a read error from the client; the partial last line is still processed below
		}
		break
	}
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return
	}
	b.line++
	var top map[string]json.RawMessage
	if json.Unmarshal(trimmed, &top) != nil {
		b.err = b.lineErr("不是合法的 JSON 对象")
		return
	}
	var body map[string]json.RawMessage
	if json.Unmarshal(top["body"], &body) != nil || body == nil {
		b.err = b.lineErr("缺少 body 对象")
		return
	}
	var model string
	if json.Unmarshal(body["model"], &model) != nil || model == "" {
		b.err = b.lineErr("body.model 必须是非空字符串")
		return
	}
	up, err := b.resolve(model)
	if err != nil {
		ce := core.AsError(err)
		wrapped := *ce
		wrapped.Message = fmt.Sprintf("批任务输入文件第 %d 行: %s", b.line, ce.Message)
		b.err = &wrapped
		return
	}
	if up != model {
		body["model"], _ = json.Marshal(up)
		top["body"], _ = json.Marshal(body)
		if trimmed, err = json.Marshal(top); err != nil {
			b.err = b.lineErr("无法重新编码")
			return
		}
	}
	b.out.Write(trimmed)
	b.out.WriteByte('\n')
}

type formField struct{ name, value string }

var errUpstreamDone = errors.New("upstream call finished")

// uploadErr maps a failure while reading the client's multipart body to a client error.
func uploadErr(st *state, err error) *core.Error {
	var ce *core.Error
	if errors.As(err, &ce) {
		return ce
	}
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		return core.NewError(http.StatusRequestEntityTooLarge, core.CodeBodyTooLarge,
			fmt.Sprintf("上传文件超过上限 %d MB", st.cfg.Server.MaxUploadMB))
	}
	return core.ErrBadRequest("请求体不是合法的 multipart/form-data")
}

func readFormField(part *multipart.Part) (string, error) {
	raw, err := io.ReadAll(io.LimitReader(part, maxFormFieldBytes+1))
	if err != nil {
		return "", err
	}
	if len(raw) > maxFormFieldBytes {
		return "", core.ErrBadRequest(fmt.Sprintf("表单字段 %s 过长", truncate(part.FormName(), 64)))
	}
	return string(raw), nil
}

// handleFileUpload streams POST /v1/files to the upstream. The file is never held in memory: it is piped straight
// through when the target is known before the file part arrives, and spooled to a temp file on disk otherwise.
func (a *App) handleFileUpload(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointFiles, core.FormatOpenAI)
	if !st.authenticate() {
		return
	}
	if _, ok := objOwner(st.id); !ok {
		st.fail(core.ErrForbidden(core.CodePermissionDenied, "当前身份无法拥有文件"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, int64(st.cfg.Server.MaxUploadMB)<<20)
	mr, err := r.MultipartReader()
	if err != nil {
		st.fail(core.ErrBadRequest("请求体不是合法的 multipart/form-data"))
		return
	}
	q := r.URL.Query()
	model := firstNonBlank(q.Get("model"), r.Header.Get("X-Stllm-Model"))
	targets, providerName := q.Get("target_model_names"), q.Get("custom_llm_provider")
	explicit := model != "" || targets != "" || providerName != ""
	var fields []formField
	purpose := ""
	// take consumes one non-file part: routing fields are kept for the gateway, the rest is forwarded.
	take := func(part *multipart.Part) error {
		val, ferr := readFormField(part)
		if ferr != nil {
			return ferr
		}
		switch part.FormName() {
		case "model":
			model, explicit = firstNonBlank(model, val), true
		case "target_model_names":
			targets, explicit = firstNonBlank(targets, val), true
		case "custom_llm_provider":
			providerName, explicit = firstNonBlank(providerName, val), true
		case "":
		default:
			if part.FormName() == "purpose" {
				purpose = strings.TrimSpace(val)
			}
			fields = append(fields, formField{part.FormName(), val})
		}
		return nil
	}

	var filePart *multipart.Part
	for filePart == nil {
		part, perr := mr.NextPart()
		if perr == io.EOF {
			e := core.ErrBadRequest("缺少必填的 file 字段")
			e.Param = "file"
			st.fail(e)
			return
		}
		if perr != nil {
			st.fail(uploadErr(st, perr))
			return
		}
		if part.FormName() == "file" {
			filePart = part
			break
		}
		if ferr := take(part); ferr != nil {
			st.fail(uploadErr(st, ferr))
			return
		}
	}
	filename := filePart.FileName()
	fileCT := filePart.Header.Get("Content-Type")

	// Direct streaming needs every decision input before the first file byte. Clients that put the file first
	// (or name no target) get the file spooled to disk while the remaining fields are read.
	direct := explicit && purpose != ""
	var source io.Reader = filePart
	if !direct {
		dir := filepath.Join(a.ext.dataDir, "uploads")
		if merr := os.MkdirAll(dir, 0o700); merr != nil {
			st.fail(core.ErrInternal("无法创建上传暂存目录", merr))
			return
		}
		tmp, terr := os.CreateTemp(dir, "upload-*")
		if terr != nil {
			st.fail(core.ErrInternal("无法创建上传暂存文件", terr))
			return
		}
		defer func() {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}()
		if _, cerr := io.Copy(tmp, filePart); cerr != nil {
			st.fail(uploadErr(st, cerr))
			return
		}
		for {
			part, perr := mr.NextPart()
			if perr == io.EOF {
				break
			}
			if perr == nil && part.FormName() == "file" {
				perr = core.ErrBadRequest("一次上传只能包含一个 file 字段")
			}
			if perr == nil {
				perr = take(part)
			}
			if perr != nil {
				st.fail(uploadErr(st, perr))
				return
			}
		}
		if _, serr := tmp.Seek(0, io.SeekStart); serr != nil {
			st.fail(core.ErrInternal("上传暂存文件不可读", serr))
			return
		}
		source = tmp
	}
	if purpose == "" {
		e := core.ErrBadRequest("缺少必填的 purpose 字段")
		e.Param = "purpose"
		st.fail(e)
		return
	}
	dep, ok := a.bindFileTarget(st, strings.TrimSpace(model), strings.TrimSpace(targets), strings.TrimSpace(providerName))
	if !ok {
		return
	}
	if !st.rateLimit() {
		return
	}
	owner, _ := objOwner(st.id) // after bindFileTarget: a JWT caller's team is bound by now

	checked := false
	if purpose == "batch" {
		source = newBatchRewriter(source, a.batchModelResolver(st, st.group, dep))
		checked = true
	}
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	done := make(chan struct{})
	var bodyErr error
	go func() {
		defer close(done)
		bodyErr = func() error {
			for _, f := range fields {
				if werr := mw.WriteField(f.name, f.value); werr != nil {
					return werr
				}
			}
			hdr := textproto.MIMEHeader{}
			hdr.Set("Content-Disposition", mime.FormatMediaType("form-data", map[string]string{"name": "file", "filename": firstNonBlank(filename, "upload")}))
			hdr.Set("Content-Type", firstNonBlank(fileCT, "application/octet-stream"))
			fw, werr := mw.CreatePart(hdr)
			if werr != nil {
				return werr
			}
			if _, werr = io.Copy(fw, source); werr != nil {
				return werr
			}
			if direct { // fields that follow the file in the client's body
				for {
					part, perr := mr.NextPart()
					if perr == io.EOF {
						break
					}
					if perr != nil {
						return perr
					}
					switch part.FormName() {
					case "file":
						return core.ErrBadRequest("一次上传只能包含一个 file 字段")
					case "model", "target_model_names", "custom_llm_provider", "":
						continue // the target was fixed before the file started
					}
					val, ferr := readFormField(part)
					if ferr != nil {
						return ferr
					}
					if werr := mw.WriteField(part.FormName(), val); werr != nil {
						return werr
					}
				}
			}
			return mw.Close()
		}()
		_ = pw.CloseWithError(bodyErr) // nil closes cleanly (EOF)
	}()

	resp, derr := a.upstream.Do(r.Context(), dep, provider.Call{
		Endpoint: core.EndpointFiles, BodyReader: pr, ContentType: mw.FormDataContentType(),
	})
	_ = pr.CloseWithError(errUpstreamDone)
	select {
	case <-done:
	default:
		// The upstream answered before the client finished sending: stop reading the client instead of
		// draining a possibly huge body, then wait for the copier to notice.
		_ = http.NewResponseController(w).SetReadDeadline(time.Now())
		w.Header().Set("Connection", "close")
		<-done
	}
	if derr != nil {
		if bodyErr != nil && !errors.Is(bodyErr, errUpstreamDone) {
			st.fail(uploadErr(st, bodyErr)) // the client's body was the problem, not the upstream
			return
		}
		st.fail(core.AsError(derr))
		return
	}
	var obj struct {
		ID       string `json:"id"`
		Purpose  string `json:"purpose"`
		Filename string `json:"filename"`
		Bytes    int64  `json:"bytes"`
	}
	if json.Unmarshal(resp.Body, &obj) != nil || obj.ID == "" {
		e := core.NewError(http.StatusBadGateway, core.CodeUpstreamError, "上游返回了无法解析的文件对象")
		e.Upstream = true
		st.fail(e)
		return
	}
	rec := &ownedObject{
		Kind: kindFile, ID: obj.ID, Owner: owner, KeyHash: st.id.KeyHash, KeyAlias: st.id.KeyAlias, TeamID: st.id.TeamID, UserID: st.id.UserID,
		DepID: dep.ID, Group: st.group, Model: st.model, Provider: dep.Provider, APIBase: dep.APIBase,
		Purpose: firstNonBlank(obj.Purpose, purpose), Checked: checked, Created: time.Now().Unix(), Object: resp.Body,
	}
	if perr := a.ext.objects.Put(rec); perr != nil {
		// Without an ownership record nobody could ever reach the file: remove it rather than leak it upstream.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
		_, _ = a.upstream.Do(ctx, dep, provider.Call{Endpoint: core.EndpointFiles, Method: http.MethodDelete, Path: "/" + obj.ID})
		cancel()
		st.fail(core.ErrInternal("无法保存文件归属记录", perr))
		return
	}
	a.audit(r, st.id, "file.upload", kindFile, obj.ID, map[string]any{
		"filename": truncate(obj.Filename, 200), "bytes": obj.Bytes, "purpose": rec.Purpose, "model": st.model,
		"deployment_id": dep.ID, "owner": owner,
	})
	st.log.Tags = append(st.log.Tags, "file:"+obj.ID)
	writeRaw(w, http.StatusOK, "", resp.Body)
	st.finish(core.Usage{}, 0, nil)
}

func firstNonBlank(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

// forwardObject calls the upstream for one owned object and writes the JSON answer. It returns the body on success.
func (a *App) forwardObject(st *state, dep *core.Deployment, endpoint, method, path string) ([]byte, bool) {
	resp, err := a.upstream.Do(st.r.Context(), dep, provider.Call{Endpoint: endpoint, Method: method, Path: path})
	if err != nil {
		st.fail(core.AsError(err))
		return nil, false
	}
	return resp.Body, true
}

func (a *App) handleFileGet(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointFiles, core.FormatOpenAI)
	if !st.authenticate() {
		return
	}
	o, dep, ok := a.owned(st, kindFile)
	if !ok || !st.rateLimit() {
		return
	}
	body, ok := a.forwardObject(st, dep, core.EndpointFiles, http.MethodGet, "/"+o.ID)
	if !ok {
		return
	}
	if !bytes.Equal(body, o.Object) {
		o.Object = body
		_ = a.ext.objects.Put(o)
	}
	writeRaw(w, http.StatusOK, "", body)
	st.finish(core.Usage{}, 0, nil)
}

func (a *App) handleFileDelete(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointFiles, core.FormatOpenAI)
	if !st.authenticate() {
		return
	}
	o, dep, ok := a.owned(st, kindFile)
	if !ok || !st.rateLimit() {
		return
	}
	resp, err := a.upstream.Do(r.Context(), dep, provider.Call{Endpoint: core.EndpointFiles, Method: http.MethodDelete, Path: "/" + o.ID})
	if err != nil {
		e := core.AsError(err)
		if e.Status == http.StatusNotFound { // already gone upstream: forget it here as well
			_ = a.ext.objects.Delete(kindFile, o.ID)
		}
		st.fail(e)
		return
	}
	if derr := a.ext.objects.Delete(kindFile, o.ID); derr != nil {
		a.log.Error("删除文件归属记录失败", "file", o.ID, "err", derr)
	}
	a.audit(r, st.id, "file.delete", kindFile, o.ID, map[string]any{"model": o.Model, "deployment_id": dep.ID, "owner": o.Owner})
	st.log.Tags = append(st.log.Tags, "file:"+o.ID)
	writeRaw(w, http.StatusOK, "", resp.Body)
	st.finish(core.Usage{}, 0, nil)
}

// handleFileContent streams a file's content without buffering it.
func (a *App) handleFileContent(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointFiles, core.FormatOpenAI)
	if !st.authenticate() {
		return
	}
	o, dep, ok := a.owned(st, kindFile)
	if !ok || !st.rateLimit() {
		return
	}
	resp, err := a.upstream.Do(r.Context(), dep, provider.Call{
		Endpoint: core.EndpointFiles, Method: http.MethodGet, Path: "/" + o.ID + "/content", RawBody: true,
	})
	if err != nil {
		st.fail(core.AsError(err))
		return
	}
	defer resp.Raw.Close()
	h := w.Header()
	h.Set("Content-Type", firstNonBlank(resp.ContentType, "application/octet-stream"))
	if cl := resp.Header.Get("Content-Length"); cl != "" && resp.Header.Get("Content-Encoding") == "" {
		h.Set("Content-Length", cl)
	}
	// The content is tenant data fetched with a shared credential: never let a browser sniff and render it.
	h.Set("Content-Disposition", "attachment")
	w.WriteHeader(http.StatusOK)
	st.log.Tags = append(st.log.Tags, "file:"+o.ID)
	if _, cerr := io.Copy(w, resp.Raw); cerr != nil {
		e := &core.Error{Status: 499, Code: core.CodeInvalidRequest, Message: "文件内容传输中断", Cause: cerr}
		st.finishErr(e)
		return
	}
	st.finish(core.Usage{}, 0, nil)
}

// handleObjectList lists the caller's files or batches from the ownership index.
func (a *App) handleObjectList(kind string) http.HandlerFunc {
	endpoint := core.EndpointFiles
	if kind == kindBatch {
		endpoint = core.EndpointBatches
	}
	return func(w http.ResponseWriter, r *http.Request) {
		st := a.newState(w, r, endpoint, core.FormatOpenAI)
		if !st.authenticate() || !st.rateLimit() {
			return
		}
		owner, ok := objOwner(st.id)
		if !ok {
			st.fail(core.ErrForbidden(core.CodePermissionDenied, "当前身份无法拥有文件或批任务"))
			return
		}
		if st.id.IsMaster {
			owner = ""
		}
		q := r.URL.Query()
		objs := a.ext.objects.List(kind, owner)
		if purpose := q.Get("purpose"); purpose != "" && kind == kindFile {
			kept := objs[:0]
			for _, o := range objs {
				if o.Purpose == purpose {
					kept = append(kept, o)
				}
			}
			objs = kept
		}
		if q.Get("order") != "asc" { // newest first by default
			for i, j := 0, len(objs)-1; i < j; i, j = i+1, j-1 {
				objs[i], objs[j] = objs[j], objs[i]
			}
		}
		if after := q.Get("after"); after != "" {
			for i, o := range objs {
				if o.ID == after {
					objs = objs[i+1:]
					break
				}
			}
		}
		limit, maxLimit := 10000, 10000
		if kind == kindBatch {
			limit, maxLimit = 20, 100
		}
		if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 {
			limit = min(n, maxLimit)
		}
		hasMore := len(objs) > limit
		if hasMore {
			objs = objs[:limit]
		}
		if kind == kindBatch {
			a.refreshBatches(st, objs)
		}
		data := make([]json.RawMessage, 0, len(objs))
		for _, o := range objs {
			if len(o.Object) > 0 {
				data = append(data, o.Object)
			}
		}
		out := map[string]any{"object": "list", "data": data, "has_more": hasMore}
		if len(objs) > 0 {
			out["first_id"], out["last_id"] = objs[0].ID, objs[len(objs)-1].ID
		}
		writeJSON(w, http.StatusOK, out)
		st.finish(core.Usage{}, 0, nil)
	}
}

// refreshBatches re-reads a page of batches from their deployments (a stored snapshot would show a stale status).
// A batch whose deployment cannot be reached keeps its last known representation.
func (a *App) refreshBatches(st *state, objs []*ownedObject) {
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for _, o := range objs {
		dep := a.objectDeployment(o)
		if dep == nil || !st.residencyFilter(nil)(dep) {
			continue
		}
		wg.Add(1)
		go func(o *ownedObject, dep *core.Deployment) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ctx, cancel := context.WithTimeout(st.r.Context(), 20*time.Second)
			defer cancel()
			resp, err := a.upstream.Do(ctx, dep, provider.Call{Endpoint: core.EndpointBatches, Method: http.MethodGet, Path: "/" + o.ID})
			if err == nil {
				a.observeBatch(st.id, o, dep, resp.Body)
			}
		}(o, dep)
	}
	wg.Wait()
}

// ---------- batches ----------

func (a *App) handleBatchCreate(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointBatches, core.FormatOpenAI)
	if !st.authenticate() || !st.readJSON() {
		return
	}
	inputID, _ := st.body["input_file_id"].(string)
	var file *ownedObject
	if id, valid := resourceID(inputID); valid {
		if got, ok := a.ext.objects.Get(kindFile, id); ok && mayAccess(st.id, got) {
			file = got
		}
	}
	if file == nil {
		e := core.ErrBadRequest(fmt.Sprintf("input_file_id %s 不存在或无权访问 (No such File object)", truncate(inputID, 128)))
		e.Param = "input_file_id"
		st.fail(e)
		return
	}
	if file.Purpose != "batch" || !file.Checked {
		e := core.ErrBadRequest("input_file_id 必须是通过本网关以 purpose=batch 上传的文件")
		e.Param = "input_file_id"
		st.fail(e)
		return
	}
	// The batch runs on the deployment holding the file, under the model the file was uploaded for.
	st.model, st.group = file.Model, file.Group
	st.log.ModelGroup = file.Group
	if a.auth.SelectTeamForModel(st.id, file.Model, file.Group) {
		st.log.TeamID = st.id.TeamID
	}
	if err := a.auth.CheckModel(st.id, file.Model, file.Group); err != nil {
		st.fail(core.AsError(err))
		return
	}
	if err := a.auth.CheckBudget(r.Context(), st.id); err != nil {
		st.fail(budgetError(err))
		return
	}
	dep := a.objectDeployment(file)
	if dep == nil {
		st.fail(core.NewError(http.StatusServiceUnavailable, core.CodeNoDeployment, "保存输入文件的部署已不存在"))
		return
	}
	if !st.residencyFilter(nil)(dep) {
		st.fail(core.ErrForbidden(core.CodeDataResidency, "数据驻留策略不允许使用境外部署"))
		return
	}
	a.noteDeployment(st, dep)
	if !st.rateLimit() {
		return
	}
	owner, _ := objOwner(st.id)
	out := shallowCopy(st.body)
	for _, f := range gatewayFields {
		delete(out, f)
	}
	for _, f := range []string{"model", "target_model_names", "custom_llm_provider"} {
		delete(out, f)
	}
	raw, err := json.Marshal(out)
	if err != nil {
		st.fail(core.ErrBadRequest("请求体无法序列化"))
		return
	}
	resp, derr := a.upstream.Do(r.Context(), dep, provider.Call{Endpoint: core.EndpointBatches, Body: raw})
	if derr != nil {
		st.fail(core.AsError(derr))
		return
	}
	var obj struct {
		ID string `json:"id"`
	}
	if json.Unmarshal(resp.Body, &obj) != nil || obj.ID == "" {
		e := core.NewError(http.StatusBadGateway, core.CodeUpstreamError, "上游返回了无法解析的批任务对象")
		e.Upstream = true
		st.fail(e)
		return
	}
	rec := &ownedObject{
		Kind: kindBatch, ID: obj.ID, Owner: owner, KeyHash: st.id.KeyHash, KeyAlias: st.id.KeyAlias, TeamID: st.id.TeamID, UserID: st.id.UserID,
		DepID: dep.ID, Group: file.Group, Model: file.Model, Provider: dep.Provider, APIBase: dep.APIBase,
		Created: time.Now().Unix(), Object: resp.Body,
	}
	if perr := a.ext.objects.Put(rec); perr != nil {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
		_, _ = a.upstream.Do(ctx, dep, provider.Call{Endpoint: core.EndpointBatches, Path: "/" + obj.ID + "/cancel"})
		cancel()
		st.fail(core.ErrInternal("无法保存批任务归属记录", perr))
		return
	}
	a.audit(r, st.id, "batch.create", kindBatch, obj.ID, map[string]any{
		"input_file_id": file.ID, "endpoint": st.body["endpoint"], "model": file.Model, "deployment_id": dep.ID, "owner": owner,
	})
	st.log.Tags = append(st.log.Tags, "batch:"+obj.ID)
	writeRaw(w, http.StatusOK, "", resp.Body)
	st.finish(core.Usage{}, 0, nil)
}

func (a *App) handleBatchGet(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointBatches, core.FormatOpenAI)
	if !st.authenticate() {
		return
	}
	o, dep, ok := a.owned(st, kindBatch)
	if !ok || !st.rateLimit() {
		return
	}
	body, ok := a.forwardObject(st, dep, core.EndpointBatches, http.MethodGet, "/"+o.ID)
	if !ok {
		return
	}
	a.observeBatch(st.id, o, dep, body)
	st.log.Tags = append(st.log.Tags, "batch:"+o.ID)
	writeRaw(w, http.StatusOK, "", body)
	st.finish(core.Usage{}, 0, nil)
}

func (a *App) handleBatchCancel(w http.ResponseWriter, r *http.Request) {
	st := a.newState(w, r, core.EndpointBatches, core.FormatOpenAI)
	if !st.authenticate() {
		return
	}
	o, dep, ok := a.owned(st, kindBatch)
	if !ok || !st.rateLimit() {
		return
	}
	body, ok := a.forwardObject(st, dep, core.EndpointBatches, http.MethodPost, "/"+o.ID+"/cancel")
	if !ok {
		return
	}
	a.observeBatch(st.id, o, dep, body)
	a.audit(r, st.id, "batch.cancel", kindBatch, o.ID, map[string]any{"model": o.Model, "deployment_id": dep.ID, "owner": o.Owner})
	st.log.Tags = append(st.log.Tags, "batch:"+o.ID)
	writeRaw(w, http.StatusOK, "", body)
	st.finish(core.Usage{}, 0, nil)
}

func batchTerminal(status string) bool {
	switch status {
	case "completed", "failed", "expired", "cancelled":
		return true
	}
	return false
}

// observeBatch records what a fresh upstream batch object tells the gateway: the new snapshot, ownership of the
// result files the upstream created, and (once, at a terminal state) the tokens the batch consumed.
func (a *App) observeBatch(caller *auth.Identity, o *ownedObject, dep *core.Deployment, body []byte) {
	var b struct {
		Status       string `json:"status"`
		OutputFileID string `json:"output_file_id"`
		ErrorFileID  string `json:"error_file_id"`
		Model        string `json:"model"`
	}
	if json.Unmarshal(body, &b) != nil {
		return
	}
	if !bytes.Equal(body, o.Object) {
		o.Object = body
		// Put never touches the Billed flag of an existing record, so a flag set concurrently (here or on
		// another replica) survives this snapshot update.
		if err := a.ext.objects.Put(o); err != nil {
			a.log.Error("更新批任务归属记录失败", "batch", o.ID, "err", err)
		}
	}
	for _, fid := range []string{b.OutputFileID, b.ErrorFileID} {
		if _, valid := resourceID(fid); !valid {
			continue
		}
		if _, exists := a.ext.objects.Get(kindFile, fid); exists {
			continue
		}
		snap, _ := json.Marshal(map[string]any{"id": fid, "object": "file", "purpose": "batch_output", "created_at": time.Now().Unix(),
			"bytes": 0, "filename": "batch_" + o.ID + "_output.jsonl"})
		if err := a.ext.objects.Put(&ownedObject{
			Kind: kindFile, ID: fid, Owner: o.Owner, KeyHash: o.KeyHash, KeyAlias: o.KeyAlias, TeamID: o.TeamID, UserID: o.UserID,
			DepID: dep.ID, Group: o.Group, Model: o.Model, Provider: dep.Provider, APIBase: dep.APIBase,
			Purpose: "batch_output", Created: time.Now().Unix(), Object: snap,
		}); err != nil {
			a.log.Error("登记批任务结果文件失败", "batch", o.ID, "file", fid, "err", err)
		}
	}
	if !batchTerminal(b.Status) {
		return
	}
	usage, hasUsage := convert.UsageFromResponses(body) // a batch's usage object has the Responses shape
	if !hasUsage || usage.Total() == 0 {
		if b.Status == "completed" {
			if flipped, _ := a.ext.objects.MarkBilled(kindBatch, o.ID); flipped {
				a.log.Warn("批任务已完成但上游未返回 usage, 其 token 消耗未计入账单", "batch", o.ID, "deployment", dep.ID)
			}
		}
		return
	}
	flipped, err := a.ext.objects.MarkBilled(kindBatch, o.ID)
	if err != nil || !flipped { // at most once: the flag is durable before the spend is recorded
		return
	}
	cfg := a.cfg.Load()
	cost := observe.Cost(dep.Pricing, usage, cfg.General.USDToCNY)
	now := time.Now()
	l := core.SpendLog{
		RequestID: "batch-" + o.ID, StartTime: now, EndTime: now, Day: now.In(a.loc).Format("2006-01-02"),
		KeyHash: o.KeyHash, KeyAlias: o.KeyAlias, TeamID: o.TeamID, UserID: o.UserID,
		Endpoint: core.EndpointBatches, ModelGroup: o.Group, DeploymentID: dep.ID, Provider: dep.Provider,
		UpstreamModel: firstNonBlank(b.Model, dep.UpstreamModel),
		PromptTokens:  usage.PromptTokens, CompletionTokens: usage.CompletionTokens, CacheReadTokens: usage.CacheReadTokens,
		TotalTokens: usage.Total(), Cost: cost, Status: "success", HTTPStatus: http.StatusOK, Attempts: 1,
		Tags: []string{"batch:" + o.ID, "batch_reconciliation"},
		// Same rule as live requests: a team key does not charge its owner's personal spend unless configured
		// to (identities asserted by an identity provider always do).
		SkipUserSpend: o.TeamID != "" && o.UserID != "" && !cfg.General.UserBudgetAppliesToTeamKeys && !strings.HasPrefix(o.KeyHash, "jwt:"),
	}
	if caller != nil && !caller.IsMaster && caller.KeyHash != "" && caller.KeyHash == o.KeyHash {
		a.auth.AddSpend(caller, cost) // in-memory budget counters; other replicas / keys catch up from the store
	}
	if o.TeamID != "" { // the batch is charged to the organization of the team that submitted it
		lctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		if t, terr := a.auth.LookupTeam(lctx, o.TeamID); terr == nil && t.OrgID != "" {
			l.Charges = []core.Charge{{Kind: core.ScopeOrg, ID: t.OrgID}}
		}
		cancel()
	}
	if o.KeyHash != "" { // and to the project of the key that submitted it
		lctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		a.attributeKeyProject(lctx, &l)
		cancel()
	}
	a.metrics.ObserveRequest(&l)
	a.recorder.Record(&l)
}
