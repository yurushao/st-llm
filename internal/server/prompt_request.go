package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"stllm/internal/auth"
	"stllm/internal/core"
	"stllm/internal/prompt"
)

// Stored prompts on the data plane (LiteLLM: prompt_id on a request).
//
// A request to /v1/chat/completions, /v1/messages or /v1/responses may name a stored prompt:
//
//	prompt_id           the prompt ("name", or "name.vN" for version N)
//	prompt_variables    object: the values of the template's variables
//	prompt_version      a version number (integer, or a string of digits)
//	prompt_environment  the environment to resolve in (default: production, else staging, else development,
//	                    else the alphabetically first the prompt exists in); without prompt_version its latest version
//	prompt_label        accepted and ignored, as LiteLLM's built-in registry does
//
// The five fields are consumed here and never reach an upstream. The prompt is rendered and merged into the
// request BEFORE the model is resolved, so everything that follows — model access of the key and team,
// budgets, rate limits, guardrails, routing, the cache key, the request log — sees the expanded request:
//
//	messages   /v1/chat/completions: the prompt's messages, then the request's messages.
//	           /v1/messages: the prompt's system (and developer) messages go to the top-level "system", ahead
//	           of the request's own system prompt; its user / assistant messages go ahead of the request's
//	           messages. Nothing is merged or reordered to make roles alternate.
//	           /v1/responses: the prompt's messages become {"role", "content"} input items ahead of the
//	           request's input (a string input becomes one user item). "instructions" is left alone.
//	model      the prompt's model replaces the request's, unless the prompt says ignore_prompt_manager_model.
//	           A key that may not use that model is refused by the ordinary model check.
//	parameters the prompt's parameters replace the request's of the same name, unless the prompt says
//	           ignore_prompt_manager_optional_params.
//
// On every other endpoint that reads a JSON body through this hook, prompt_id is refused with a 400.
//
// A request without prompt_id costs one map lookup here.

const (
	promptFieldID      = "prompt_id"
	promptFieldVars    = "prompt_variables"
	promptFieldVersion = "prompt_version"
	promptFieldEnv     = "prompt_environment"
	promptFieldLabel   = "prompt_label"
)

// expandPrompt replaces a reference to a stored prompt by the prompt. It returns false after writing the
// error. Call it right after the body was read, before resolveModel.
func (st *state) expandPrompt() bool {
	v, ok := st.body[promptFieldID]
	if !ok {
		return true
	}
	return st.expandPromptRef(v)
}

// promptFields are the prompt fields of a request.
type promptFields struct {
	id      string // as sent
	base    string
	version int
	env     string
	label   string
	vars    map[string]any
}

// parsePromptFields reads the prompt fields of a body. id is "" when the body names no prompt.
func parsePromptFields(body map[string]any) (*promptFields, *core.Error) {
	pf := &promptFields{}
	if v := body[promptFieldID]; v != nil {
		s, ok := v.(string)
		if !ok || s == "" || len(s) > maxPromptID+16 {
			return nil, paramErr(promptFieldID, "prompt_id 必须是非空字符串 (prompt_id must be a non-empty string)")
		}
		pf.id = s
		pf.base, pf.version = splitPromptRef(s)
	}
	if v := body[promptFieldVersion]; v != nil {
		n := 0
		switch t := v.(type) {
		case json.Number:
			i, err := strconv.Atoi(t.String())
			if err != nil {
				i = -1
			}
			n = i
		case float64:
			n = -1
			if t == float64(int(t)) {
				n = int(t)
			}
		case string:
			i, err := strconv.Atoi(t)
			if err != nil || len(t) > 9 || t[0] == '+' || t[0] == '-' {
				i = -1
			}
			n = i
		default:
			n = -1
		}
		if n < 1 || n > 999999999 {
			return nil, paramErr(promptFieldVersion, "prompt_version 必须是正整数 (prompt_version must be a positive integer)")
		}
		if pf.version != 0 && pf.version != n {
			return nil, paramErr(promptFieldVersion, "prompt_version 与 prompt_id 中的版本后缀不一致 (prompt_version contradicts the version in prompt_id)")
		}
		pf.version = n
	}
	if v := body[promptFieldEnv]; v != nil {
		s, ok := v.(string)
		if !ok || !validPromptEnv(s) {
			return nil, paramErr(promptFieldEnv, "prompt_environment 无效 (prompt_environment must be an environment name)")
		}
		pf.env = s
	}
	if v := body[promptFieldLabel]; v != nil {
		s, ok := v.(string)
		if !ok || len(s) > 128 {
			return nil, paramErr(promptFieldLabel, "prompt_label 必须是字符串 (prompt_label must be a string)")
		}
		pf.label = s
	}
	if v := body[promptFieldVars]; v != nil {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, paramErr(promptFieldVars, "prompt_variables 必须是对象 (prompt_variables must be an object)")
		}
		pf.vars = m
	}
	return pf, nil
}

// ---------- who may use a prompt ----------
//
// LiteLLM stores the prompts of a key in its metadata ("prompts": [...]) and uses the list only to filter
// /prompts/list; any key can use any prompt on the data plane. Here the list is enforced:
//
//   - a global administrator (master key, admin role) may use every prompt;
//   - a key whose metadata has "prompts", or whose team's metadata has it, may use only the prompts listed —
//     by both lists when both exist. An entry is a prompt id (every version) or "id.vN" (that version);
//   - a key without any list may use every prompt that is not restricted (prompt_info.restricted), which is
//     LiteLLM's behaviour for unrestricted prompts; a restricted prompt is usable only through a list.
//
// Only a global administrator can change metadata.prompts of a key or team (the same protection as the
// guardrail controls: see guardControlKeys). A value that is not an array of strings grants nothing.
//
// What a caller is told: a prompt outside the caller's lists is a 403 whether or not it exists; a restricted
// prompt asked for by a caller without lists is the same 404 as a prompt that does not exist.

// foldPromptList finishes a key / team create or update with respect to the prompt allow-list, before the
// change is authorized: LiteLLM's top-level "prompts" field is folded into the metadata (null removes the
// list), and a list that is being set must be an array of prompt ids ("name" or "name.vN").
func foldPromptList(p patch, old map[string]any, meta *map[string]any) error {
	if p.has(promptMetaList) {
		next := shallowCopy(*meta)
		if p.isNull(promptMetaList) {
			delete(next, promptMetaList)
		} else {
			var list []any
			if err := json.Unmarshal(p[promptMetaList], &list); err != nil {
				return paramErr(promptMetaList, "prompts 必须是提示词 id 的数组 (prompts must be an array of prompt ids)")
			}
			if list == nil {
				list = []any{}
			}
			next[promptMetaList] = list
		}
		*meta = next
	}
	v, has := (*meta)[promptMetaList]
	if !has || v == nil {
		return nil
	}
	if ov, had := old[promptMetaList]; had {
		ob, _ := json.Marshal(ov)
		nb, _ := json.Marshal(v)
		if string(ob) == string(nb) {
			return nil // unchanged: whatever is stored stays (and keeps granting nothing if it is malformed)
		}
	}
	bad := paramErr("metadata."+promptMetaList, "metadata.prompts 必须是提示词 id 的数组, 至多 500 项 (metadata.prompts must be an array of prompt ids)")
	var list []any
	switch t := v.(type) {
	case []any:
		list = t
	case []string:
		for _, s := range t {
			list = append(list, s)
		}
	default:
		return bad
	}
	if len(list) > maxPrompts {
		return bad
	}
	for _, e := range list {
		s, ok := e.(string)
		if base, _ := splitPromptRef(s); !ok || !validPromptID(base) {
			return bad
		}
	}
	return nil
}

type promptAccess int

const (
	promptAllowed promptAccess = iota
	promptForbidden
	promptHidden
)

// promptAllowList reads metadata.prompts. has is false when the metadata sets no list.
func promptAllowList(meta map[string]any) (list []any, has bool) {
	v, ok := meta[promptMetaList]
	if !ok || v == nil {
		return nil, false
	}
	list, _ = v.([]any) // anything but an array: a list that grants nothing
	return list, true
}

// promptInList reports whether a list grants the prompt: version 0 asks whether it mentions the prompt at all.
func promptInList(list []any, base string, version int) bool {
	for _, e := range list {
		s, ok := e.(string)
		if !ok {
			continue
		}
		if s == base {
			return true
		}
		if b, n := splitPromptRef(s); b == base && n != 0 && (version == 0 || n == version) {
			return true
		}
	}
	return false
}

func promptAccessOf(id *auth.Identity, base string, version int, restricted bool) promptAccess {
	if id.IsMaster || id.Role == core.RoleAdmin {
		return promptAllowed
	}
	keyList, hasKey := promptAllowList(id.Metadata)
	teamList, hasTeam := promptAllowList(id.TeamMetadata)
	if (hasKey && !promptInList(keyList, base, version)) || (hasTeam && !promptInList(teamList, base, version)) {
		return promptForbidden
	}
	if !hasKey && !hasTeam && restricted {
		return promptHidden
	}
	return promptAllowed
}

// promptGrant decides whether the caller may use a version of a stored prompt.
func promptGrant(id *auth.Identity, e *promptEntry, v *promptVer) promptAccess {
	return promptAccessOf(id, e.id, v.doc.Version, e.restricted)
}

// promptListed reports whether the caller may use at least some version of the prompt.
func promptListed(id *auth.Identity, e *promptEntry) bool {
	return promptAccessOf(id, e.id, 0, e.restricted) == promptAllowed
}

func promptForbiddenErr(ref string) *core.Error {
	e := core.ErrForbidden(core.CodePermissionDenied, "当前密钥无权使用该提示词: "+truncate(ref, 160)+" (this key is not allowed to use prompt "+truncate(ref, 160)+")")
	e.Param = promptFieldID
	return e
}

// promptError maps an error of the prompt package to what the client is told. Variable values never appear
// in these errors: the package's errors name variables only.
func promptError(err error) *core.Error {
	var pe *prompt.Error
	if errors.As(err, &pe) {
		e := core.ErrBadRequest("提示词渲染失败 (prompt error): " + truncate(pe.Msg, 300))
		e.Param = promptFieldVars
		switch pe.Kind {
		case prompt.ErrMissing:
			e = core.ErrBadRequest("缺少提示词变量 " + truncate(pe.Var, 128) + " (missing prompt variable: " + truncate(pe.Var, 128) + ")")
			e.Param = promptFieldVars + "." + truncate(pe.Var, 128)
		case prompt.ErrType:
			if pe.Var != "" {
				e.Param = promptFieldVars + "." + truncate(pe.Var, 128)
			}
		}
		return e
	}
	var se *prompt.SourceError
	if errors.As(err, &se) {
		// Fail closed: without its prompt the request is not sent anywhere.
		if se.Timeout {
			return core.NewError(http.StatusGatewayTimeout, "prompt_source_timeout", "外部提示词源超时 (external prompt source): "+truncate(se.Msg, 300))
		}
		return core.NewError(http.StatusBadGateway, "prompt_source_error", "外部提示词源不可用 (external prompt source): "+truncate(se.Msg, 300))
	}
	return core.ErrInternal("提示词处理失败", err)
}

// render obtains the version's prompt (from its template, or from its external source) and renders it.
func (v *promptVer) render(ctx context.Context, pf *promptFields) (*prompt.Spec, []prompt.Message, *core.Error) {
	if v.src == nil {
		return nil, nil, core.NewError(http.StatusInternalServerError, core.CodeInternal,
			"存储的提示词无法加载, 请联系管理员 (the stored prompt cannot be loaded on this gateway)")
	}
	spec, err := v.src.Get(ctx, prompt.Ref{ID: pf.base, Version: pf.version, Environment: pf.env, Label: pf.label})
	if err != nil {
		return nil, nil, promptError(err)
	}
	msgs, err := spec.Render(pf.vars)
	if err != nil {
		return nil, nil, promptError(err)
	}
	return spec, msgs, nil
}

// cloneJSON copies a JSON value: a stored prompt's parameters are shared by every request that uses it.
func cloneJSON(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, c := range t {
			out[k] = cloneJSON(c)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, c := range t {
			out[i] = cloneJSON(c)
		}
		return out
	}
	return v
}

func (st *state) expandPromptRef(idValue any) bool {
	body := st.body
	if idValue == nil { // "prompt_id": null names no prompt; the gateway's fields still never go upstream
		for _, k := range [...]string{promptFieldID, promptFieldVars, promptFieldVersion, promptFieldEnv, promptFieldLabel} {
			delete(body, k)
		}
		return true
	}
	switch st.endpoint {
	case core.EndpointChat, core.EndpointMessages, core.EndpointResponses:
	default:
		st.fail(paramErr(promptFieldID, "该接口不支持 prompt_id; 请在 /v1/chat/completions、/v1/messages 或 /v1/responses 上使用 (prompt_id is not supported on this endpoint)"))
		return false
	}
	pf, perr := parsePromptFields(body)
	// Consumed whatever happens next: the fields (and the variable values) are not part of the request
	// that is logged, guarded or forwarded.
	for _, k := range [...]string{promptFieldID, promptFieldVars, promptFieldVersion, promptFieldEnv, promptFieldLabel} {
		delete(body, k)
	}
	if perr != nil {
		st.fail(perr)
		return false
	}
	// A caller with an allow-list learns nothing about prompts outside it.
	if promptAccessOf(st.id, pf.base, pf.version, false) == promptForbidden {
		st.fail(promptForbiddenErr(pf.id))
		return false
	}
	e := st.a.promptReg().byID[pf.base]
	var v *promptVer
	if e != nil {
		v = e.resolve(pf.env, pf.version)
	}
	if v == nil {
		st.fail(promptNotFound(pf.id))
		return false
	}
	switch promptGrant(st.id, e, v) {
	case promptForbidden:
		st.fail(promptForbiddenErr(pf.id))
		return false
	case promptHidden:
		st.fail(promptNotFound(pf.id))
		return false
	}
	// From here on the request is attributed to the prompt, also when it fails.
	st.log.Prompt = &core.PromptUse{PromptID: e.id, Version: v.doc.Version, Environment: v.doc.Env, Integration: v.integration}
	spec, msgs, rerr := v.render(st.r.Context(), pf)
	if rerr != nil {
		st.fail(rerr)
		return false
	}
	if merr := mergePromptMessages(body, st.endpoint, msgs); merr != nil {
		st.fail(merr)
		return false
	}
	if spec.Model != "" && !v.ignoreModel {
		body["model"] = spec.Model
	}
	if !v.ignoreParams {
		for k, pv := range spec.Params {
			body[k] = cloneJSON(pv)
		}
	}
	return true
}

func promptMessageItems(msgs []prompt.Message) []any {
	out := make([]any, len(msgs))
	for i, m := range msgs {
		out[i] = map[string]any{"role": m.Role, "content": m.Content}
	}
	return out
}

// mergePromptMessages puts the rendered messages in front of the request's own conversation.
func mergePromptMessages(body map[string]any, endpoint string, msgs []prompt.Message) *core.Error {
	switch endpoint {
	case core.EndpointResponses:
		items := promptMessageItems(msgs)
		switch in := body["input"].(type) {
		case nil:
		case string:
			items = append(items, map[string]any{"role": "user", "content": in})
		case []any:
			items = append(items, in...)
		default:
			return paramErr("input", "input 必须是字符串或数组 (input must be a string or an array)")
		}
		if len(items) > 0 {
			body["input"] = items
		}
	case core.EndpointMessages:
		system, rest := "", make([]prompt.Message, 0, len(msgs))
		for _, m := range msgs {
			if m.Role == "system" || m.Role == "developer" {
				if system != "" {
					system += "\n\n"
				}
				system += m.Content
				continue
			}
			rest = append(rest, m)
		}
		if system != "" {
			switch cur := body["system"].(type) {
			case nil:
				body["system"] = system
			case string:
				if cur != "" {
					system += "\n\n" + cur
				}
				body["system"] = system
			case []any:
				body["system"] = append([]any{map[string]any{"type": "text", "text": system}}, cur...)
			default:
				return paramErr("system", "system 必须是字符串或内容块数组 (system must be a string or an array of blocks)")
			}
		}
		return prependMessages(body, rest)
	default:
		return prependMessages(body, msgs)
	}
	return nil
}

func prependMessages(body map[string]any, msgs []prompt.Message) *core.Error {
	var own []any
	if cur, has := body["messages"]; has && cur != nil {
		list, ok := cur.([]any)
		if !ok {
			return paramErr("messages", "messages 必须是数组 (messages must be an array)")
		}
		own = list
	}
	if len(msgs) == 0 {
		return nil
	}
	body["messages"] = append(promptMessageItems(msgs), own...)
	return nil
}
