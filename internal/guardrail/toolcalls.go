package guardrail

import (
	"bytes"
	"encoding/json"
	"strings"
)

// ToolCalls is the tool calls of one non-streamed response, with enough position information to remove
// refused calls again.
type ToolCalls struct {
	Refs  []ToolRef
	sites []callSite // parallel to Refs
}

type callSite struct {
	shape  string // "chat" | "chat_legacy" | "anthropic" | "responses" | "gemini"
	outer  int    // choice / candidate index; content or output index for anthropic / responses
	inner  int    // tool_calls index / part index
	callID string
}

func rawArgs(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "<unserialisable>"
	}
	return string(b)
}

// isToolCallItem reports whether a Responses output item type is a tool call (a call the model made, as
// opposed to a message, reasoning, or the output of a call).
func isToolCallItem(typ string) bool {
	return strings.HasSuffix(typ, "_call") || typ == "mcp_approval_request"
}

// responsesCallRef builds the ref of a Responses output item of a tool-call type.
func responsesCallRef(item map[string]any) ToolRef {
	typ := strField(item, "type")
	ref := ToolRef{IsCall: true}
	switch typ {
	case "function_call":
		ref.Name, ref.Type, ref.Args = strField(item, "name"), "function", rawArgs(item["arguments"])
		if ns := strField(item, "namespace"); ns != "" && ref.Name != "" {
			ref.Alt = []string{ref.Name}
			ref.Name = ns + "." + ref.Name
		}
	case "custom_tool_call":
		ref.Name, ref.Type, ref.Args = strField(item, "name"), "custom", rawArgs(item["input"])
	case "mcp_call", "mcp_approval_request":
		ref.Name, ref.Type, ref.Args = strField(item, "name"), "mcp", rawArgs(item["arguments"])
		if label := strField(item, "server_label"); label != "" {
			if ref.Name != "" { // "<server>-<tool>"; a rule for the server covers its tools, as it does when declared
				ref.Name, ref.Alt, ref.DenyAlt = label+"-"+ref.Name, []string{label}, []string{ref.Name}
			} else {
				ref.Name = label
			}
		}
	default:
		ref.Type = strings.TrimSuffix(typ, "_call")
		ref.Args = rawArgs(item["action"])
	}
	if ref.Name == "" && (typ == "function_call" || typ == "custom_tool_call") {
		ref.Unknown = true // a function call without a name cannot be judged
	}
	return ref
}

// anthropicCallRef builds the ref of an Anthropic content block of a tool-use type; ok is false for other
// blocks.
func anthropicCallRef(block map[string]any) (ToolRef, bool) {
	typ := strField(block, "type")
	if !strings.HasSuffix(typ, "tool_use") {
		return ToolRef{}, false
	}
	ref := ToolRef{IsCall: true, Name: strField(block, "name"), Type: "function", Args: rawArgs(block["input"])}
	switch typ {
	case "server_tool_use":
		ref.Type = "server_tool_use"
	case "mcp_tool_use":
		ref.Type = "mcp"
		if server := strField(block, "server_name"); server != "" && ref.Name != "" {
			ref.Name, ref.Alt, ref.DenyAlt = server+"-"+ref.Name, []string{server}, []string{ref.Name}
		}
	case "tool_use":
	default:
		ref.Type = typ
	}
	if ref.Name == "" {
		ref.Unknown = true
	}
	return ref, true
}

func chatCallRef(call map[string]any) ToolRef {
	ref := ToolRef{IsCall: true, Type: strField(call, "type")}
	if fn := mapField(call, "function"); fn != nil {
		ref.Name, ref.Args = strField(fn, "name"), rawArgs(fn["arguments"])
		if ref.Type == "" {
			ref.Type = "function"
		}
	}
	if cu := mapField(call, "custom"); cu != nil {
		if n := strField(cu, "name"); n != "" {
			if ref.Name != "" && ref.Name != n {
				ref.Alt = nil
				ref.Unknown = true // two different names in one call
			}
			ref.Name, ref.Args = n, rawArgs(cu["input"])
		}
		if ref.Type == "" {
			ref.Type = "custom"
		}
	}
	if ref.Name == "" {
		ref.Unknown = true
	}
	return ref
}

// ExtractToolCalls lists the tool calls of a decoded response body of any supported API.
func ExtractToolCalls(resp map[string]any) *ToolCalls {
	c := &ToolCalls{}
	for ci, ch := range listField(resp, "choices") {
		cm, _ := ch.(map[string]any)
		msg := mapField(cm, "message")
		if msg == nil {
			msg = mapField(cm, "delta")
		}
		for ti, tc := range listField(msg, "tool_calls") {
			tm, ok := tc.(map[string]any)
			if !ok {
				c.add(ToolRef{IsCall: true, Unknown: true}, callSite{shape: "chat", outer: ci, inner: ti})
				continue
			}
			c.add(chatCallRef(tm), callSite{shape: "chat", outer: ci, inner: ti, callID: strField(tm, "id")})
		}
		if fc := mapField(msg, "function_call"); fc != nil {
			ref := ToolRef{IsCall: true, Name: strField(fc, "name"), Type: "function", Args: rawArgs(fc["arguments"])}
			ref.Unknown = ref.Name == ""
			c.add(ref, callSite{shape: "chat_legacy", outer: ci})
		}
	}
	if strField(resp, "type") == "message" || resp["stop_reason"] != nil || resp["role"] == "assistant" {
		for bi, b := range listField(resp, "content") {
			bm, _ := b.(map[string]any)
			if ref, ok := anthropicCallRef(bm); ok {
				c.add(ref, callSite{shape: "anthropic", outer: bi, callID: strField(bm, "id")})
			}
		}
	}
	for oi, it := range listField(resp, "output") {
		im, _ := it.(map[string]any)
		if isToolCallItem(strField(im, "type")) {
			c.add(responsesCallRef(im), callSite{shape: "responses", outer: oi, callID: strField(im, "call_id")})
		}
	}
	for ci, cand := range listField(resp, "candidates") {
		cm, _ := cand.(map[string]any)
		for pi, part := range listField(mapField(cm, "content"), "parts") {
			pm, _ := part.(map[string]any)
			fc := mapField(pm, "functionCall")
			if fc == nil {
				fc = mapField(pm, "function_call")
			}
			if fc == nil {
				continue
			}
			ref := ToolRef{IsCall: true, Name: strField(fc, "name"), Type: "function", Args: rawArgs(fc["args"])}
			ref.Unknown = ref.Name == ""
			c.add(ref, callSite{shape: "gemini", outer: ci, inner: pi})
		}
	}
	return c
}

func (c *ToolCalls) add(ref ToolRef, site callSite) {
	c.Refs = append(c.Refs, ref)
	c.sites = append(c.sites, site)
}

// DenialNotice is the text that replaces a refused tool call (on_disallowed_action: rewrite).
func DenialNotice(d ToolDenial) string {
	msg := "Permission denied: " + d.Message
	if d.RuleID != "" {
		msg += " (Rule: " + echoName(d.RuleID) + ")"
	}
	return msg
}

// Strip removes the refused calls from resp in place (on_disallowed_action: rewrite): each is replaced by a
// "Permission denied: ..." text, and a finish reason that announced tool calls is corrected when none is
// left.
func (c *ToolCalls) Strip(resp map[string]any, v *ToolVerdict) {
	if v.Allowed() {
		return
	}
	denied := func(shape string, outer, inner int) (ToolDenial, bool) {
		for _, d := range v.Denied {
			if d.Index < 0 || d.Index >= len(c.sites) {
				continue
			}
			s := c.sites[d.Index]
			if s.shape == shape && s.outer == outer && (inner < 0 || s.inner == inner) {
				return d, true
			}
		}
		return ToolDenial{}, false
	}
	for ci, ch := range listField(resp, "choices") {
		cm, _ := ch.(map[string]any)
		msg := mapField(cm, "message")
		if msg == nil {
			continue
		}
		var notes []string
		if calls := listField(msg, "tool_calls"); len(calls) > 0 {
			kept := make([]any, 0, len(calls))
			for ti, tc := range calls {
				if d, no := denied("chat", ci, ti); no {
					notes = append(notes, DenialNotice(d))
					continue
				}
				kept = append(kept, tc)
			}
			if len(kept) == 0 {
				delete(msg, "tool_calls")
			} else {
				msg["tool_calls"] = kept
			}
		}
		if d, no := denied("chat_legacy", ci, -1); no {
			notes = append(notes, DenialNotice(d))
			delete(msg, "function_call")
		}
		if len(notes) == 0 {
			continue
		}
		text := strings.Join(notes, "\n")
		if cur, _ := msg["content"].(string); cur != "" {
			text = cur + "\n\n" + text
		}
		msg["content"] = text
		_, hasCalls := msg["tool_calls"]
		_, hasLegacy := msg["function_call"]
		if fr := strField(cm, "finish_reason"); !hasCalls && !hasLegacy && (fr == "tool_calls" || fr == "function_call") {
			cm["finish_reason"] = "stop"
		}
	}
	if content := listField(resp, "content"); len(content) > 0 {
		var notes []string
		kept := make([]any, 0, len(content))
		toolLeft := false
		for bi, b := range content {
			if d, no := denied("anthropic", bi, -1); no {
				notes = append(notes, DenialNotice(d))
				continue
			}
			kept = append(kept, b)
			if bm, _ := b.(map[string]any); strField(bm, "type") == "tool_use" {
				toolLeft = true
			}
		}
		if len(notes) > 0 {
			resp["content"] = append(kept, map[string]any{"type": "text", "text": strings.Join(notes, "\n")})
			if !toolLeft && resp["stop_reason"] == "tool_use" {
				resp["stop_reason"] = "end_turn"
			}
		}
	}
	if output := listField(resp, "output"); len(output) > 0 {
		var notes []string
		kept := make([]any, 0, len(output))
		for oi, it := range output {
			if d, no := denied("responses", oi, -1); no {
				notes = append(notes, DenialNotice(d))
				continue
			}
			kept = append(kept, it)
		}
		if len(notes) > 0 {
			resp["output"] = append(kept, map[string]any{
				"type": "message", "role": "assistant", "status": "completed", "id": "msg_guardrail_notice",
				"content": []any{map[string]any{"type": "output_text", "text": strings.Join(notes, "\n"), "annotations": []any{}}},
			})
		}
	}
	for ci, cand := range listField(resp, "candidates") {
		cm, _ := cand.(map[string]any)
		content := mapField(cm, "content")
		parts := listField(content, "parts")
		var notes []string
		kept := make([]any, 0, len(parts))
		for pi, part := range parts {
			if d, no := denied("gemini", ci, pi); no {
				notes = append(notes, DenialNotice(d))
				continue
			}
			kept = append(kept, part)
		}
		if len(notes) > 0 {
			content["parts"] = append(kept, map[string]any{"text": strings.Join(notes, "\n")})
		}
	}
}

// CheckResponseBody judges the tool calls of a non-streamed response body against the output-stage
// tool_permission guardrails of s. It returns the body to deliver (rewritten when calls were removed) and
// the verdict; when the verdict says Block the body must not be delivered. A body that is not a JSON
// object cannot be judged and is refused.
func (s *Set) CheckResponseBody(body []byte) ([]byte, ToolVerdict) {
	if !s.HasToolOutput() {
		return body, ToolVerdict{}
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var resp map[string]any
	if err := dec.Decode(&resp); err != nil || resp == nil {
		return body, unverifiable(s.toolOut, "Response could not be verified for tool permissions")
	}
	calls := ExtractToolCalls(resp)
	if len(calls.Refs) == 0 {
		return body, ToolVerdict{Applied: guardNames(s.toolOut)}
	}
	v := s.CheckToolCalls(calls.Refs)
	if v.Allowed() || v.Block {
		return body, v
	}
	calls.Strip(resp, &v)
	out, err := json.Marshal(resp)
	if err != nil {
		v.Block = true
		return body, v
	}
	return out, v
}

func guardNames(gs []*guard) []string {
	out := make([]string, len(gs))
	for i, g := range gs {
		out[i] = g.name
	}
	return out
}

// unverifiable is the verdict for content the guardrails could not inspect: refused as a whole.
func unverifiable(gs []*guard, msg string) ToolVerdict {
	v := ToolVerdict{Block: true, Applied: guardNames(gs)}
	name := ""
	if len(gs) > 0 {
		name = gs[0].name
	}
	v.Denied = []ToolDenial{{Index: -1, Guardrail: name, Tool: "unknown_tool", Message: msg}}
	return v
}
