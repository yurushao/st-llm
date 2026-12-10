package convert

import (
	"fmt"
	"strings"

	"stllm/internal/core"
)

// This file bridges the OpenAI Responses API (/v1/responses) to Chat Completions: request translation,
// non-stream response translation and the text/usage helpers the gateway needs for native passthrough.
// Like the rest of the package it is pure and never mutates its inputs.

// ResponsesError is a client error found while translating a Responses request. Param names the offending field.
type ResponsesError struct {
	Param   string
	Message string
}

func (e *ResponsesError) Error() string { return e.Message }

func respErr(param, format string, args ...any) *ResponsesError {
	return &ResponsesError{Param: param, Message: fmt.Sprintf(format, args...)}
}

// ResponsesInputItems normalizes the `input` of a Responses request into an item list: a string becomes one user
// message, a list is deep-copied. Anything else yields nil.
func ResponsesInputItems(input any) []any {
	switch t := input.(type) {
	case string:
		if t == "" {
			return nil
		}
		return []any{map[string]any{"type": "message", "role": "user",
			"content": []any{map[string]any{"type": "input_text", "text": t}}}}
	case []any:
		return deepCopy(t).([]any)
	}
	return nil
}

// ResponsesToChatRequest translates a Responses API request into an OpenAI Chat Completions request.
// history holds the items of earlier turns (previous_response_id resolved by the caller) and is prepended to the
// request's own input. Hosted tools and stateful features a chat upstream cannot serve are rejected with a
// *ResponsesError. stream is copied as is; store / previous_response_id / include / truncation / service_tier and
// other Responses-only knobs are dropped (the caller owns their semantics).
func ResponsesToChatRequest(body map[string]any, history []any) (map[string]any, error) {
	if body == nil {
		return nil, respErr("", "request body must be a JSON object")
	}
	if b, _ := body["background"].(bool); b {
		return nil, respErr("background", "background responses are not supported for this model (it is served through the Chat Completions bridge)")
	}
	for _, f := range []string{"conversation", "prompt"} {
		if v, ok := body[f]; ok && v != nil {
			return nil, respErr(f, "'%s' is not supported for this model (it is served through the Chat Completions bridge)", f)
		}
	}
	out := map[string]any{}
	if m := str(body["model"]); m != "" {
		out["model"] = m
	}

	var msgs []any
	switch ins := body["instructions"].(type) {
	case nil:
	case string:
		if ins != "" {
			msgs = append(msgs, map[string]any{"role": "system", "content": ins})
		}
	default:
		return nil, respErr("instructions", "'instructions' must be a string")
	}

	var items []any
	items = append(items, history...)
	switch in := body["input"].(type) {
	case nil:
	case string:
		if in != "" {
			items = append(items, map[string]any{"role": "user", "content": in})
		}
	case []any:
		items = append(items, in...)
	default:
		return nil, respErr("input", "'input' must be a string or an array of input items")
	}
	if len(items) == 0 {
		return nil, respErr("input", "'input' is required")
	}
	var err error
	if msgs, err = responsesItemsToMessages(msgs, items); err != nil {
		return nil, err
	}
	if len(msgs) == 0 {
		return nil, respErr("input", "'input' contains no message the model could answer")
	}
	out["messages"] = msgs

	allowed, choice, err := responsesToolChoice(body["tool_choice"])
	if err != nil {
		return nil, err
	}
	var tools []any
	for i, rt := range asSlice(body["tools"]) {
		t := asMap(rt)
		if t == nil {
			return nil, respErr(fmt.Sprintf("tools[%d]", i), "tools[%d] must be an object", i)
		}
		typ := str(t["type"])
		if typ != "function" {
			return nil, respErr(fmt.Sprintf("tools[%d].type", i),
				"tool type '%s' is not supported for this model: it is served through the Chat Completions bridge, which only supports function tools", typ)
		}
		name := str(t["name"])
		if name == "" {
			return nil, respErr(fmt.Sprintf("tools[%d].name", i), "tools[%d].name is required", i)
		}
		if allowed != nil && !allowed[name] {
			continue
		}
		fn := map[string]any{"name": name}
		if d := str(t["description"]); d != "" {
			fn["description"] = d
		}
		if p := asMap(t["parameters"]); p != nil {
			fn["parameters"] = p
		}
		if s, ok := t["strict"].(bool); ok && s {
			fn["strict"] = true
		}
		tools = append(tools, map[string]any{"type": "function", "function": fn})
	}
	if len(tools) > 0 {
		out["tools"] = tools
		if choice != nil {
			out["tool_choice"] = choice
		}
		if p, ok := body["parallel_tool_calls"].(bool); ok {
			out["parallel_tool_calls"] = p
		}
	} else if choice == "none" {
		// nothing to forbid
	} else if m := asMap(choice); m != nil || choice == "required" {
		return nil, respErr("tool_choice", "'tool_choice' requires a matching entry in 'tools'")
	}

	if v, ok := body["max_output_tokens"]; ok && v != nil {
		n, ok := toInt(v)
		if !ok || n <= 0 {
			return nil, respErr("max_output_tokens", "'max_output_tokens' must be a positive integer")
		}
		out["max_tokens"] = n
	}
	for _, f := range []string{"temperature", "top_p"} {
		if v, ok := body[f]; ok && v != nil {
			if _, isNum := toFloat(v); !isNum {
				return nil, respErr(f, "'%s' must be a number", f)
			}
			out[f] = v
		}
	}
	if u := str(body["user"]); u != "" {
		out["user"] = u
	}
	if md := asMap(body["metadata"]); len(md) > 0 {
		out["metadata"] = md
	}
	if s, ok := body["stream"].(bool); ok && s {
		out["stream"] = true
	}
	if effort := str(asMap(body["reasoning"])["effort"]); effort != "" {
		out["reasoning_effort"] = effort
	}
	if format := asMap(asMap(body["text"])["format"]); format != nil {
		switch typ := str(format["type"]); typ {
		case "", "text":
		case "json_object":
			out["response_format"] = map[string]any{"type": "json_object"}
		case "json_schema":
			js := map[string]any{}
			for _, k := range []string{"name", "schema", "strict", "description"} {
				if v, ok := format[k]; ok && v != nil {
					js[k] = v
				}
			}
			if str(js["name"]) == "" {
				return nil, respErr("text.format.name", "'text.format.name' is required for json_schema")
			}
			out["response_format"] = map[string]any{"type": "json_schema", "json_schema": js}
		default:
			return nil, respErr("text.format.type", "unsupported text.format.type '%s'", typ)
		}
	}
	return out, nil
}

// responsesToolChoice maps tool_choice. allowed is non-nil for {"type":"allowed_tools"}: the tool list is then
// filtered to those names.
func responsesToolChoice(v any) (allowed map[string]bool, choice any, err error) {
	switch t := v.(type) {
	case nil:
		return nil, nil, nil
	case string:
		switch t {
		case "auto", "none", "required":
			return nil, t, nil
		}
		return nil, nil, respErr("tool_choice", "unsupported tool_choice '%s'", t)
	case map[string]any:
		switch typ := str(t["type"]); typ {
		case "function":
			name := str(t["name"])
			if name == "" {
				return nil, nil, respErr("tool_choice.name", "'tool_choice.name' is required")
			}
			return nil, map[string]any{"type": "function", "function": map[string]any{"name": name}}, nil
		case "allowed_tools":
			allowed = map[string]bool{}
			for _, rt := range asSlice(t["tools"]) {
				at := asMap(rt)
				if str(at["type"]) != "function" || str(at["name"]) == "" {
					return nil, nil, respErr("tool_choice.tools", "allowed_tools only supports function tools for this model")
				}
				allowed[str(at["name"])] = true
			}
			mode := str(t["mode"])
			if mode != "required" {
				mode = "auto"
			}
			return allowed, mode, nil
		default:
			return nil, nil, respErr("tool_choice.type", "tool_choice type '%s' is not supported for this model (Chat Completions bridge supports function tools only)", typ)
		}
	}
	return nil, nil, respErr("tool_choice", "'tool_choice' must be a string or an object")
}

func chatRole(role string) (string, bool) {
	switch role {
	case "user", "assistant":
		return role, true
	case "system", "developer":
		return "system", true
	}
	return "", false
}

// responsesItemsToMessages appends the chat messages equivalent to a Responses item list.
// Consecutive function_call items fold into the preceding assistant message, as Chat Completions requires.
func responsesItemsToMessages(msgs []any, items []any) ([]any, error) {
	// callsOpen is true while the last message is an assistant message that may still take tool_calls.
	callsOpen := false
	for i, ri := range items {
		it := asMap(ri)
		if it == nil {
			return nil, respErr(fmt.Sprintf("input[%d]", i), "input[%d] must be an object", i)
		}
		typ := str(it["type"])
		if typ == "" && it["role"] != nil {
			typ = "message"
		}
		switch typ {
		case "message":
			role, ok := chatRole(str(it["role"]))
			if !ok {
				return nil, respErr(fmt.Sprintf("input[%d].role", i), "input[%d].role '%s' is not supported", i, str(it["role"]))
			}
			content, err := responsesContentToChat(it["content"], fmt.Sprintf("input[%d].content", i))
			if err != nil {
				return nil, err
			}
			if content == nil {
				continue // empty message: nothing to send
			}
			if role != "user" {
				// Vendors widely require string content outside user turns.
				if parts, isParts := content.([]any); isParts {
					content = partsText(parts)
				}
			}
			msgs = append(msgs, map[string]any{"role": role, "content": content})
			callsOpen = role == "assistant"
		case "function_call":
			callID := str(it["call_id"])
			if callID == "" {
				callID = str(it["id"])
			}
			name := str(it["name"])
			if callID == "" || name == "" {
				return nil, respErr(fmt.Sprintf("input[%d]", i), "input[%d]: function_call requires call_id and name", i)
			}
			args := "{}"
			switch a := it["arguments"].(type) {
			case string:
				if a != "" {
					args = a
				}
			case nil:
			default:
				args = string(toJSON(a))
			}
			call := map[string]any{"id": callID, "type": "function", "function": map[string]any{"name": name, "arguments": args}}
			if callsOpen {
				last := msgs[len(msgs)-1].(map[string]any)
				tc, _ := last["tool_calls"].([]any)
				last["tool_calls"] = append(tc, call)
			} else {
				msgs = append(msgs, map[string]any{"role": "assistant", "content": nil, "tool_calls": []any{call}})
				callsOpen = true
			}
		case "function_call_output":
			callID := str(it["call_id"])
			if callID == "" {
				return nil, respErr(fmt.Sprintf("input[%d].call_id", i), "input[%d]: function_call_output requires call_id", i)
			}
			var text string
			switch o := it["output"].(type) {
			case string:
				text = o
			case []any:
				text = partsText(responsesPartsLenient(o))
			case nil:
			default:
				text = string(toJSON(o))
			}
			msgs = append(msgs, map[string]any{"role": "tool", "tool_call_id": callID, "content": text})
			callsOpen = false
		case "reasoning":
			// Reasoning of earlier turns cannot be replayed to a chat upstream (and must not be for DeepSeek-style
			// reasoning_content): dropped.
		case "item_reference":
			return nil, respErr(fmt.Sprintf("input[%d]", i), "item_reference inputs are not supported for this model (Chat Completions bridge); resend the item itself")
		default:
			return nil, respErr(fmt.Sprintf("input[%d].type", i),
				"input item type '%s' is not supported for this model: it is served through the Chat Completions bridge (supported: message, function_call, function_call_output, reasoning)", typ)
		}
	}
	return msgs, nil
}

// responsesContentToChat converts Responses message content into chat content: a string when it is text only,
// otherwise an array of chat content parts. nil means "no content".
func responsesContentToChat(content any, param string) (any, error) {
	switch c := content.(type) {
	case nil:
		return nil, nil
	case string:
		if c == "" {
			return nil, nil
		}
		return c, nil
	case []any:
		var parts []any
		textOnly := true
		for j, rp := range c {
			p := asMap(rp)
			if p == nil {
				return nil, respErr(fmt.Sprintf("%s[%d]", param, j), "%s[%d] must be an object", param, j)
			}
			switch typ := str(p["type"]); typ {
			case "input_text", "output_text", "text", "summary_text":
				if t := str(p["text"]); t != "" {
					parts = append(parts, map[string]any{"type": "text", "text": t})
				}
			case "refusal":
				if t := str(p["refusal"]); t != "" {
					parts = append(parts, map[string]any{"type": "text", "text": t})
				}
			case "input_image":
				url := str(p["image_url"])
				if url == "" {
					return nil, respErr(fmt.Sprintf("%s[%d]", param, j), "input_image by file_id is not supported for this model (Chat Completions bridge); pass image_url")
				}
				img := map[string]any{"url": url}
				if d := str(p["detail"]); d != "" {
					img["detail"] = d
				}
				parts = append(parts, map[string]any{"type": "image_url", "image_url": img})
				textOnly = false
			case "input_file":
				file := map[string]any{}
				switch {
				case str(p["file_data"]) != "":
					file["file_data"] = str(p["file_data"])
				case str(p["file_id"]) != "":
					file["file_id"] = str(p["file_id"])
				default:
					return nil, respErr(fmt.Sprintf("%s[%d]", param, j), "input_file by file_url is not supported for this model (Chat Completions bridge); pass file_data")
				}
				if n := str(p["filename"]); n != "" {
					file["filename"] = n
				}
				parts = append(parts, map[string]any{"type": "file", "file": file})
				textOnly = false
			default:
				return nil, respErr(fmt.Sprintf("%s[%d].type", param, j), "content part type '%s' is not supported for this model (Chat Completions bridge)", typ)
			}
		}
		if len(parts) == 0 {
			return nil, nil
		}
		if textOnly {
			return partsText(parts), nil
		}
		return parts, nil
	}
	return nil, respErr(param, "%s must be a string or an array of content parts", param)
}

// responsesPartsLenient extracts the text parts of a function_call_output array, serializing anything else.
func responsesPartsLenient(list []any) []any {
	var parts []any
	for _, rp := range list {
		p := asMap(rp)
		switch str(p["type"]) {
		case "input_text", "output_text", "text":
			parts = append(parts, map[string]any{"type": "text", "text": str(p["text"])})
		default:
			if rp != nil {
				parts = append(parts, map[string]any{"type": "text", "text": string(toJSON(rp))})
			}
		}
	}
	return parts
}

// partsText joins the text parts of a chat content array with newlines.
func partsText(parts []any) string {
	var sb strings.Builder
	for _, rp := range parts {
		p := asMap(rp)
		if str(p["type"]) != "text" {
			continue
		}
		if sb.Len() > 0 {
			sb.WriteByte('\n')
		}
		sb.WriteString(str(p["text"]))
	}
	return sb.String()
}

// ---- response translation ----

// ResponsesContext carries what the bridge needs to build Response objects for one request.
type ResponsesContext struct {
	ID        string         // response id ("resp_..."); generated when empty
	CreatedAt int64          // unix seconds
	Model     string         // model name reported to the client
	Request   map[string]any // the client's Responses request (echoed fields); never mutated
	Store     bool           // value echoed as "store"
}

// NewResponseID returns a fresh response id.
func NewResponseID() string { return "resp_" + randHex(24) }

func newItemID(prefix string) string { return prefix + randHex(24) }

// skeleton builds the Response object without output/usage/status-dependent fields.
func (rc *ResponsesContext) skeleton(status string) map[string]any {
	req := rc.Request
	if rc.ID == "" {
		rc.ID = NewResponseID()
	}
	orNil := func(k string) any {
		if v, ok := req[k]; ok {
			return v
		}
		return nil
	}
	tools := []any{}
	if t := asSlice(req["tools"]); len(t) > 0 {
		tools = t
	}
	var toolChoice any = "auto"
	if v, ok := req["tool_choice"]; ok && v != nil {
		toolChoice = v
	}
	text := map[string]any{"format": map[string]any{"type": "text"}}
	if t := asMap(req["text"]); t != nil && asMap(t["format"]) != nil {
		text = t
	}
	reasoning := map[string]any{"effort": nil, "summary": nil}
	if r := asMap(req["reasoning"]); r != nil {
		reasoning = map[string]any{"effort": r["effort"], "summary": r["summary"]}
	}
	parallel := true
	if p, ok := req["parallel_tool_calls"].(bool); ok {
		parallel = p
	}
	metadata := map[string]any{}
	if md := asMap(req["metadata"]); md != nil {
		metadata = md
	}
	truncation := "disabled"
	if t := str(req["truncation"]); t != "" {
		truncation = t
	}
	var instructions any
	if s, ok := req["instructions"].(string); ok {
		instructions = s
	}
	return map[string]any{
		"id": rc.ID, "object": "response", "created_at": rc.CreatedAt, "status": status, "background": false,
		"error": nil, "incomplete_details": nil, "instructions": instructions,
		"max_output_tokens": orNil("max_output_tokens"), "model": rc.Model, "output": []any{},
		"parallel_tool_calls": parallel, "previous_response_id": orNil("previous_response_id"),
		"reasoning": reasoning, "store": rc.Store, "temperature": orNil("temperature"), "text": text,
		"tool_choice": toolChoice, "tools": tools, "top_p": orNil("top_p"), "truncation": truncation,
		"usage": nil, "user": orNil("user"), "metadata": metadata,
	}
}

// ResponsesUsage renders normalized usage as a Responses usage object.
func ResponsesUsage(u core.Usage) map[string]any {
	return map[string]any{
		"input_tokens":          u.PromptTokens,
		"input_tokens_details":  map[string]any{"cached_tokens": u.CacheReadTokens},
		"output_tokens":         u.CompletionTokens,
		"output_tokens_details": map[string]any{"reasoning_tokens": u.ReasoningTokens},
		"total_tokens":          u.PromptTokens + u.CompletionTokens,
	}
}

// finishToResponses maps a chat finish_reason to a Responses status and incomplete reason.
func finishToResponses(finish string) (status string, incomplete any) {
	switch finish {
	case "length", "max_tokens":
		return "incomplete", map[string]any{"reason": "max_output_tokens"}
	case "content_filter":
		return "incomplete", map[string]any{"reason": "content_filter"}
	}
	return "completed", nil
}

func messageItem(id, status, text, refusal string) map[string]any {
	content := []any{}
	if text != "" {
		content = append(content, map[string]any{"type": "output_text", "text": text, "annotations": []any{}, "logprobs": []any{}})
	}
	if refusal != "" {
		content = append(content, map[string]any{"type": "refusal", "refusal": refusal})
	}
	return map[string]any{"id": id, "type": "message", "status": status, "role": "assistant", "content": content}
}

func reasoningItem(id, text string) map[string]any {
	summary := []any{}
	if text != "" {
		summary = append(summary, map[string]any{"type": "summary_text", "text": text})
	}
	return map[string]any{"id": id, "type": "reasoning", "summary": summary}
}

func functionCallItem(id, status, callID, name, args string) map[string]any {
	return map[string]any{"id": id, "type": "function_call", "status": status, "call_id": callID, "name": name, "arguments": args}
}

// ChatToResponses translates an OpenAI chat.completion body into a Response object (first choice only).
// usage is the gateway's normalized usage for the call.
func ChatToResponses(chat []byte, rc *ResponsesContext, usage core.Usage) (map[string]any, error) {
	m, err := decodeObject(chat)
	if err != nil {
		return nil, badUpstream("upstream returned an unparseable chat completion", err)
	}
	choices := asSlice(m["choices"])
	if len(choices) == 0 {
		return nil, badUpstream("upstream chat completion has no choices", nil)
	}
	choice := asMap(choices[0])
	msg := asMap(choice["message"])
	if rc.Model == "" {
		rc.Model = str(m["model"])
	}
	status, incomplete := finishToResponses(str(choice["finish_reason"]))
	out := rc.skeleton(status)
	out["incomplete_details"] = incomplete

	output := []any{}
	if r := oaReasoning(msg); r != "" {
		output = append(output, reasoningItem(newItemID("rs_"), r))
	}
	text := ""
	switch c := msg["content"].(type) {
	case string:
		text = c
	case []any:
		text = oaMessageText(map[string]any{"content": c})
	}
	if refusal := str(msg["refusal"]); text != "" || refusal != "" {
		output = append(output, messageItem(newItemID("msg_"), status, text, refusal))
	}
	for _, rc2 := range asSlice(msg["tool_calls"]) {
		tc := asMap(rc2)
		fn := asMap(tc["function"])
		name := str(fn["name"])
		if name == "" {
			continue
		}
		args := "{}"
		switch a := fn["arguments"].(type) {
		case string:
			if a != "" {
				args = a
			}
		case nil:
		default:
			args = string(toJSON(a))
		}
		callID := str(tc["id"])
		if callID == "" {
			callID = "call_" + randHex(12)
		}
		output = append(output, functionCallItem(newItemID("fc_"), "completed", callID, name, args))
	}
	out["output"] = output
	out["usage"] = ResponsesUsage(usage)
	return out, nil
}

// ---- helpers for native passthrough, guardrails and estimation ----

type respUsageIn struct {
	InputTokens  num `json:"input_tokens"`
	OutputTokens num `json:"output_tokens"`
	TotalTokens  num `json:"total_tokens"`
	InputDetails *struct {
		CachedTokens num `json:"cached_tokens"`
	} `json:"input_tokens_details"`
	OutputDetails *struct {
		ReasoningTokens num `json:"reasoning_tokens"`
	} `json:"output_tokens_details"`
}

func (u *respUsageIn) toCore() core.Usage {
	out := core.Usage{PromptTokens: int64(u.InputTokens), CompletionTokens: int64(u.OutputTokens)}
	if out.PromptTokens < 0 {
		out.PromptTokens = 0
	}
	if out.CompletionTokens < 0 {
		out.CompletionTokens = 0
	}
	if u.InputDetails != nil && u.InputDetails.CachedTokens > 0 {
		out.CacheReadTokens = int64(u.InputDetails.CachedTokens)
	}
	if u.OutputDetails != nil && u.OutputDetails.ReasoningTokens > 0 {
		out.ReasoningTokens = int64(u.OutputDetails.ReasoningTokens)
	}
	return out
}

// UsageFromResponses extracts usage from a Response object. ok is false when it carries none.
func UsageFromResponses(resp []byte) (core.Usage, bool) {
	var body struct {
		Usage *respUsageIn `json:"usage"`
	}
	if err := lenientUnmarshal(resp, &body); err != nil || body.Usage == nil {
		return core.Usage{}, false
	}
	return body.Usage.toCore(), true
}

// walkResponsesOutput visits the visible output text (output_text parts) of a Response object.
func walkResponsesOutput(m map[string]any, fn func(string) string) int {
	changed := 0
	for _, ri := range asSlice(m["output"]) {
		it := asMap(ri)
		if str(it["type"]) != "message" {
			continue
		}
		for _, rp := range asSlice(it["content"]) {
			p := asMap(rp)
			if str(p["type"]) != "output_text" {
				continue
			}
			if s, ok := p["text"].(string); ok && s != "" {
				if n := fn(s); n != s {
					p["text"] = n
					changed++
				}
			}
		}
	}
	return changed
}

// ResponsesOutputText returns the visible output text of a Response object (reasoning and tool calls excluded).
func ResponsesOutputText(resp []byte) string {
	m, err := decodeObject(resp)
	if err != nil {
		return ""
	}
	var sb strings.Builder
	walkResponsesOutput(m, func(s string) string {
		if sb.Len() > 0 {
			sb.WriteByte('\n')
		}
		sb.WriteString(s)
		return s
	})
	return sb.String()
}

// MapResponsesOutputTexts rewrites the visible output text of a Response object (output masking). It returns the
// original bytes when nothing changed.
func MapResponsesOutputTexts(resp []byte, fn func(string) string) ([]byte, int, error) {
	m, err := decodeObject(resp)
	if err != nil {
		return nil, 0, core.ErrInternal("响应体无法解析", err)
	}
	n := walkResponsesOutput(m, fn)
	if n == 0 {
		return resp, 0, nil
	}
	return toJSON(m), n, nil
}

// walkResponsesInput visits the input text of a Responses request in place: instructions, string input, message
// content (string or input_text/output_text parts) and function_call_output strings.
func walkResponsesInput(body map[string]any, fn func(role, text string) string) int {
	changed := 0
	visit := func(holder map[string]any, key, role string) {
		s, ok := holder[key].(string)
		if !ok || s == "" {
			return
		}
		if n := fn(role, s); n != s {
			holder[key] = n
			changed++
		}
	}
	visit(body, "instructions", "system")
	if _, ok := body["input"].(string); ok {
		visit(body, "input", "user")
		return changed
	}
	for _, ri := range asSlice(body["input"]) {
		it := asMap(ri)
		if it == nil {
			continue
		}
		typ := str(it["type"])
		switch {
		case typ == "message" || (typ == "" && it["role"] != nil):
			role := str(it["role"])
			if role == "developer" {
				role = "system"
			}
			if _, ok := it["content"].(string); ok {
				visit(it, "content", role)
				continue
			}
			for _, rp := range asSlice(it["content"]) {
				p := asMap(rp)
				switch str(p["type"]) {
				case "input_text", "output_text", "text":
					visit(p, "text", role)
				}
			}
		case typ == "function_call_output":
			if _, ok := it["output"].(string); ok {
				visit(it, "output", "tool")
				continue
			}
			for _, rp := range asSlice(it["output"]) {
				if p := asMap(rp); str(p["type"]) == "input_text" {
					visit(p, "text", "tool")
				}
			}
		}
	}
	return changed
}

// MapResponsesInputTexts is MapInputTexts for Responses API request bodies.
func MapResponsesInputTexts(body map[string]any, fn func(role, text string) string) (map[string]any, int) {
	if body == nil {
		return body, 0
	}
	cp := make(map[string]any, len(body))
	for k, v := range body {
		if k == "input" {
			cp[k] = deepCopy(v)
		} else {
			cp[k] = v
		}
	}
	n := walkResponsesInput(cp, fn) + walkInlineFiles(cp, "", fn)
	if n == 0 {
		return body, 0
	}
	return cp, n
}

// EstimateResponsesTokens estimates the prompt tokens of a Responses request that could not be translated to a
// chat request (hosted tools etc.): text, tool schemas and a flat cost per image.
func EstimateResponsesTokens(body map[string]any) int64 {
	if body == nil {
		return 0
	}
	total := int64(tokensPerRequest)
	walkResponsesInput(body, func(_, text string) string { // fn returns its input: nothing is mutated
		total += EstimateTokens(text) + tokensPerMessage
		return text
	})
	for _, ri := range asSlice(body["input"]) {
		it := asMap(ri)
		for _, rp := range asSlice(it["content"]) {
			if str(asMap(rp)["type"]) == "input_image" {
				total += tokensPerImage
			}
		}
		if str(it["type"]) == "function_call" {
			total += EstimateTokens(str(it["name"])) + EstimateTokens(str(it["arguments"]))
		}
	}
	if tools := asSlice(body["tools"]); len(tools) > 0 {
		total += EstimateTokens(string(toJSON(tools)))
	}
	return total
}
