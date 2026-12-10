package guardrail

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strings"
	"time"

	"stllm/internal/core"
)

// ToolGate enforces the output-stage tool_permission guardrails on a streamed response.
//
// A tool call arrives in pieces — the name (possibly itself split), then the arguments — and a client may
// act on it as soon as it has the pieces. The gate therefore lets ordinary events (text, reasoning) through
// as they come, and from the first event that carries any part of a tool call it holds everything back
// until the upstream stream has ended. Only then are the complete calls judged:
//
//   - all allowed: the held events are released unchanged, in order;
//   - refused, on_disallowed_action block: nothing that was held is released and Recv returns a
//     *ToolDeniedError — the client never receives a fragment of any tool call of that response;
//   - refused, on_disallowed_action rewrite: the refused calls are cut out of the held events and a
//     "Permission denied: ..." text takes their place (chat completions and Anthropic messages; a Responses
//     or Gemini stream is refused as with block, see below).
//
// The price is latency on tool-call arguments only: they reach the client when the response is complete
// rather than as they are generated. (LiteLLM buffers the entire stream, text included.)
//
// What is judged is what is delivered: when a call's name arrived in more than one fragment (split, or
// resent with every chunk — clients disagree on whether fragments are concatenated, or the first or the
// last one wins), the released events are rewritten so that the judged name is carried once, by the
// call's first fragment.
//
// Fail closed: an event that mentions a tool call but cannot be decoded, held events beyond the size cap
// and an upstream failure in the middle of a tool call all end in a refusal or in the upstream error —
// never in a release of unverified tool calls. The gate trusts the upstream to speak standard JSON for
// its API (exact key names); it defends against what a model can influence — names and arguments.
//
// The gate recognises the stream formats by content: chat completion chunks (choices[].delta.tool_calls,
// the legacy delta.function_call), Anthropic events (content_block_start of a *tool_use block), Responses
// events (output items of a tool-call type, including those inside the final response object) and Gemini
// chunks (candidates[].content.parts[].functionCall).
type ToolGate struct {
	src core.Stream
	set *Set

	holding   bool
	held      []core.StreamEvent
	heldBytes int
	queue     []core.StreamEvent
	qi        int
	end       error // returned once the queue is drained
	overflow  bool
	garbled   bool

	chat      map[[2]int]*streamCall // (choice, tool index); index -1 = legacy function_call
	chatOrder [][2]int
	anth      map[int]*streamCall // content block index
	anthOrder []int
	resp      []ToolRef        // judged as they are (complete items)
	respAdded map[int]*ToolRef // items announced but not (yet) completed
	gemini    []ToolRef
	otherFmt  bool // a Responses or Gemini tool call was seen: rewrite is not supported there

	// OnVerdict, when set, is called once with the verdict of the stream's tool calls (not called for a
	// stream without tool calls).
	OnVerdict func(v *ToolVerdict, started time.Time)
}

type streamCall struct {
	name, args, typ string
	startArgs       string // Anthropic: a non-empty input object in content_block_start
	frags           int    // non-empty name fragments received
	altNames        []string
}

// Limits on what the gate holds back for one response.
const (
	toolGateMaxBytes  = 8 << 20
	toolGateMaxEvents = 50000
)

// ToolDeniedError is returned by ToolGate.Recv when the response's tool calls were refused.
type ToolDeniedError struct{ Verdict ToolVerdict }

func (e *ToolDeniedError) Error() string { return e.Verdict.Error() }

// NewToolGate wraps src. With no output-stage tool_permission guardrail in s it returns src itself.
func NewToolGate(src core.Stream, s *Set) core.Stream {
	if !s.HasToolOutput() {
		return src
	}
	return &ToolGate{src: src, set: s}
}

// Gate is NewToolGate returning the concrete type (nil when s has no output-stage tool_permission guardrail).
func Gate(src core.Stream, s *Set) *ToolGate {
	if !s.HasToolOutput() {
		return nil
	}
	return &ToolGate{src: src, set: s}
}

func (g *ToolGate) Close() error { return g.src.Close() }

var toolMarkers = [][]byte{
	[]byte("tool_calls"), []byte("function_call"), []byte("tool_use"), []byte(`_call"`), []byte("functionCall"),
	[]byte("mcp_approval_request"), []byte(`\u`),
}

// mayCarryTool is the cheap test that lets plain text deltas through without decoding them: an event whose
// bytes contain none of the markers has no key or type naming a tool call (a JSON string can only spell
// those differently with a \u escape, which is a marker itself).
func mayCarryTool(data []byte) bool {
	for _, m := range toolMarkers {
		if bytes.Contains(data, m) {
			return true
		}
	}
	return false
}

func (g *ToolGate) Recv() (core.StreamEvent, error) {
	for {
		if g.qi < len(g.queue) {
			ev := g.queue[g.qi]
			g.queue[g.qi] = core.StreamEvent{}
			g.qi++
			return ev, nil
		}
		if g.end != nil {
			return core.StreamEvent{}, g.end
		}
		ev, err := g.src.Recv()
		if err != nil {
			if !g.holding {
				g.end = err
				continue
			}
			if !errors.Is(err, io.EOF) {
				// The upstream failed in the middle of a tool call: the fragments are worthless and unverified.
				g.held, g.end = nil, err
				continue
			}
			g.resolve()
			continue
		}
		if !g.holding {
			if !mayCarryTool(ev.Data) || !g.observe(ev) {
				return ev, nil
			}
			g.holding = true
		} else {
			g.observe(ev) // every held event: argument fragments carry no marker of their own
		}
		if g.overflow {
			continue // keep draining the upstream (usage is still metered), keep nothing
		}
		g.held = append(g.held, ev)
		g.heldBytes += len(ev.Data) + len(ev.Event)
		if g.heldBytes > toolGateMaxBytes || len(g.held) > toolGateMaxEvents {
			g.overflow, g.held = true, nil
		}
	}
}

// observe decodes an event and records the tool-call fragments it carries. It reports whether the event
// belongs to a tool call (or cannot be told apart from one).
func (g *ToolGate) observe(ev core.StreamEvent) bool {
	data := bytes.TrimSpace(ev.Data)
	if len(data) == 0 || bytes.Equal(data, []byte("[DONE]")) {
		return false
	}
	if data[0] != '{' {
		// Not an event object. If it mentions a tool call it is held and the stream refused; otherwise it
		// is whatever the upstream meant it to be (a keep-alive, a comment).
		if mayCarryTool(data) {
			g.garbled = true
			return true
		}
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil || m == nil {
		g.garbled = true // it mentions a tool call and cannot be read: hold, and refuse at the end
		return true
	}
	found := false

	// chat completion chunk
	for _, ch := range listField(m, "choices") {
		cm, _ := ch.(map[string]any)
		ci := intField(cm, "index")
		for _, holder := range [...]string{"delta", "message"} {
			d := mapField(cm, holder)
			if d == nil {
				continue
			}
			if holder == "message" && (d["tool_calls"] != nil || d["function_call"] != nil) {
				g.garbled, found = true, true // a whole message inside a stream chunk: not a shape this gate rewrites
				continue
			}
			if raw, present := d["tool_calls"]; present && raw != nil {
				list, isList := raw.([]any)
				if !isList {
					g.garbled, found = true, true
				}
				for pos, tc := range list {
					found = true
					tm, ok := tc.(map[string]any)
					if !ok {
						g.garbled = true
						continue
					}
					ti := pos
					if _, has := tm["index"]; has {
						ti = intField(tm, "index")
					}
					if ti < 0 {
						g.garbled = true
						continue
					}
					c := g.chatCall(ci, ti)
					if t := strField(tm, "type"); t != "" {
						c.typ = t
					}
					if fn := mapField(tm, "function"); fn != nil {
						c.addName(strField(fn, "name"))
						c.args += rawArgs(fn["arguments"])
					}
					if cu := mapField(tm, "custom"); cu != nil {
						c.addName(strField(cu, "name"))
						c.args += rawArgs(cu["input"])
						if c.typ == "" {
							c.typ = "custom"
						}
					}
				}
			}
			if raw, present := d["function_call"]; present && raw != nil {
				found = true
				fc, ok := raw.(map[string]any)
				if !ok {
					g.garbled = true
					continue
				}
				c := g.chatCall(ci, -1)
				c.typ = "function"
				c.addName(strField(fc, "name"))
				c.args += rawArgs(fc["arguments"])
			}
		}
	}

	// Anthropic
	switch strField(m, "type") {
	case "content_block_start":
		cb := mapField(m, "content_block")
		if ref, ok := anthropicCallRef(cb); ok {
			found = true
			idx := intField(m, "index")
			c := &streamCall{name: ref.Name, typ: ref.Type, altNames: ref.Alt}
			if in := mapField(cb, "input"); len(in) > 0 {
				c.startArgs = rawArgs(in)
			}
			if g.anth == nil {
				g.anth = map[int]*streamCall{}
			}
			if _, dup := g.anth[idx]; dup {
				g.garbled = true // two tool blocks under one index
			} else {
				g.anthOrder = append(g.anthOrder, idx)
			}
			g.anth[idx] = c
		}
	case "content_block_delta":
		if d := mapField(m, "delta"); strField(d, "type") == "input_json_delta" {
			found = true
			if c := g.anth[intField(m, "index")]; c != nil {
				c.args += strField(d, "partial_json")
			} else {
				g.garbled = true // arguments for a block that never started
			}
		}
	}

	// Responses
	if t := strField(m, "type"); strings.HasPrefix(t, "response.") {
		if item := mapField(m, "item"); item != nil && isToolCallItem(strField(item, "type")) {
			found, g.otherFmt = true, true
			idx := intField(m, "output_index")
			if t == "response.output_item.done" {
				g.resp = append(g.resp, responsesCallRef(item))
				delete(g.respAdded, idx)
			} else {
				if g.respAdded == nil {
					g.respAdded = map[int]*ToolRef{}
				}
				ref := responsesCallRef(item)
				g.respAdded[idx] = &ref
			}
		}
		if strings.Contains(t, "_call") || strings.Contains(t, "mcp_") { // response.function_call_arguments.delta, ...
			found, g.otherFmt = true, true
			if c := g.respAdded[intField(m, "output_index")]; c != nil && strings.HasSuffix(t, ".delta") {
				c.Args += strField(m, "delta")
			}
		}
		if r := mapField(m, "response"); r != nil {
			for _, it := range listField(r, "output") {
				if im, _ := it.(map[string]any); isToolCallItem(strField(im, "type")) {
					found, g.otherFmt = true, true
					g.resp = append(g.resp, responsesCallRef(im))
				}
			}
		}
	}

	// Gemini
	if cands := listField(m, "candidates"); len(cands) > 0 {
		calls := ExtractToolCalls(map[string]any{"candidates": cands})
		if len(calls.Refs) > 0 {
			found, g.otherFmt = true, true
			g.gemini = append(g.gemini, calls.Refs...)
		}
	}
	return found
}

func intField(m map[string]any, k string) int {
	switch t := m[k].(type) {
	case json.Number:
		if n, err := t.Int64(); err == nil && n >= -1 && n < 1<<20 {
			return int(n)
		}
		return -2
	case float64:
		return int(t)
	}
	return 0
}

func (g *ToolGate) chatCall(choice, tool int) *streamCall {
	if g.chat == nil {
		g.chat = map[[2]int]*streamCall{}
	}
	k := [2]int{choice, tool}
	c := g.chat[k]
	if c == nil {
		c = &streamCall{}
		g.chat[k] = c
		g.chatOrder = append(g.chatOrder, k)
	}
	return c
}

func (c *streamCall) addName(frag string) {
	if frag == "" {
		return
	}
	c.frags++
	if frag == c.name {
		return // the provider resent the whole name
	}
	c.name += frag
}

func (c *streamCall) ref() ToolRef {
	ref := ToolRef{IsCall: true, Name: c.name, Type: c.typ, Args: c.args, Alt: c.altNames}
	if ref.Type == "" {
		ref.Type = "function"
	}
	if c.startArgs != "" {
		if c.args != "" {
			ref.Args = "<ambiguous arguments>" // an input object in the block start and argument deltas
		} else {
			ref.Args = c.startArgs
		}
	}
	if c.name == "" {
		ref.Unknown = true
	}
	return ref
}

// resolve judges the held tool calls at the end of the stream and fills the queue.
func (g *ToolGate) resolve() {
	started := time.Now()
	g.end = io.EOF
	var refs []ToolRef
	type origin struct {
		chat [2]int
		anth int
		kind byte // 'c' chat, 'a' anthropic, 'o' other
	}
	var origins []origin
	for _, k := range g.chatOrder {
		refs = append(refs, g.chat[k].ref())
		origins = append(origins, origin{chat: k, kind: 'c'})
	}
	for _, idx := range g.anthOrder {
		refs = append(refs, g.anth[idx].ref())
		origins = append(origins, origin{anth: idx, kind: 'a'})
	}
	for _, r := range g.resp {
		refs = append(refs, r)
		origins = append(origins, origin{kind: 'o'})
	}
	added := make([]int, 0, len(g.respAdded))
	for idx := range g.respAdded {
		added = append(added, idx)
	}
	sort.Ints(added)
	for _, idx := range added {
		refs = append(refs, *g.respAdded[idx])
		origins = append(origins, origin{kind: 'o'})
	}
	for _, r := range g.gemini {
		refs = append(refs, r)
		origins = append(origins, origin{kind: 'o'})
	}

	var v ToolVerdict
	switch {
	case g.overflow:
		v = unverifiable(g.set.toolOut, "Streamed tool calls are too large to verify for tool permissions")
	case g.garbled:
		v = unverifiable(g.set.toolOut, "Streamed response could not be verified for tool permissions")
	case len(refs) == 0:
		// Held on suspicion only (an event that named a tool-call key without carrying a call).
		g.queue, g.held = g.held, nil
		return
	default:
		v = g.set.CheckToolCalls(refs)
	}
	if g.OnVerdict != nil {
		g.OnVerdict(&v, started)
	}
	if v.Allowed() {
		for _, k := range g.chatOrder {
			if g.chat[k].frags > 1 { // deliver the judged name in one piece
				out, ok := g.rewrite(nil, nil)
				if !ok {
					v = unverifiable(g.set.toolOut, "Streamed response could not be verified for tool permissions")
					g.held, g.end = nil, &ToolDeniedError{Verdict: v}
					return
				}
				g.queue, g.held = out, nil
				return
			}
		}
		g.queue, g.held = g.held, nil
		return
	}
	if !v.Block && !g.otherFmt {
		deniedChat := map[[2]int]ToolDenial{}
		deniedAnth := map[int]ToolDenial{}
		for _, d := range v.Denied {
			if d.Index < 0 || d.Index >= len(origins) {
				continue
			}
			switch o := origins[d.Index]; o.kind {
			case 'c':
				deniedChat[o.chat] = d
			case 'a':
				deniedAnth[o.anth] = d
			}
		}
		if out, ok := g.rewrite(deniedChat, deniedAnth); ok {
			g.queue, g.held = out, nil
			return
		}
	}
	v.Block = true
	g.held = nil
	g.end = &ToolDeniedError{Verdict: v}
}

// rewrite cuts the refused calls out of the held chat-completion / Anthropic events.
func (g *ToolGate) rewrite(deniedChat map[[2]int]ToolDenial, deniedAnth map[int]ToolDenial) ([]core.StreamEvent, bool) {
	// New tool indexes per choice, so the calls that stay are numbered 0..n-1 again.
	renumber := map[[2]int]int{}
	left := map[int]int{}
	byIndex := append([][2]int(nil), g.chatOrder...)
	sort.Slice(byIndex, func(i, j int) bool {
		if byIndex[i][0] != byIndex[j][0] {
			return byIndex[i][0] < byIndex[j][0]
		}
		return byIndex[i][1] < byIndex[j][1]
	})
	for _, k := range byIndex {
		if _, no := deniedChat[k]; no || k[1] < 0 {
			continue
		}
		renumber[k] = left[k[0]]
		left[k[0]]++
	}
	legacyLeft := map[int]bool{}
	for _, k := range g.chatOrder {
		if _, no := deniedChat[k]; !no && k[1] < 0 {
			legacyLeft[k[0]] = true
		}
	}
	chatNotes := map[int][]string{}
	for _, k := range g.chatOrder {
		if d, no := deniedChat[k]; no {
			chatNotes[k[0]] = append(chatNotes[k[0]], DenialNotice(d))
		}
	}
	anthToolLeft := false
	for _, idx := range g.anthOrder {
		if _, no := deniedAnth[idx]; !no && g.anth[idx].typ == "function" {
			anthToolLeft = true
		}
	}
	noted := map[int]bool{}
	named := map[[2]int]bool{}
	var template map[string]any
	out := make([]core.StreamEvent, 0, len(g.held)+2)
	emit := func(event string, m map[string]any) bool {
		b, err := json.Marshal(m)
		if err != nil {
			return false
		}
		out = append(out, core.StreamEvent{Event: event, Data: b})
		return true
	}
	noteChunk := func(choice int) bool {
		if noted[choice] || len(chatNotes[choice]) == 0 || template == nil {
			return true
		}
		noted[choice] = true
		chunk := shallow(template)
		delete(chunk, "usage")
		chunk["choices"] = []any{map[string]any{"index": choice, "finish_reason": nil,
			"delta": map[string]any{"content": strings.Join(chatNotes[choice], "\n")}}}
		return emit("", chunk)
	}
	for _, ev := range g.held {
		if !mayCarryTool(ev.Data) && !bytes.Contains(ev.Data, []byte("finish_reason")) && !bytes.Contains(ev.Data, []byte("stop_reason")) &&
			!bytes.Contains(ev.Data, []byte("content_block")) {
			out = append(out, ev)
			continue
		}
		dec := json.NewDecoder(bytes.NewReader(ev.Data))
		dec.UseNumber()
		var m map[string]any
		if err := dec.Decode(&m); err != nil || m == nil {
			out = append(out, ev)
			continue
		}
		changed := false
		if choices := listField(m, "choices"); len(choices) > 0 {
			if template == nil {
				template = m
			}
			keptChoices := make([]any, 0, len(choices))
			for _, ch := range choices {
				cm, _ := ch.(map[string]any)
				ci := intField(cm, "index")
				d := mapField(cm, "delta")
				touched := false
				if calls := listField(d, "tool_calls"); len(calls) > 0 {
					kept := make([]any, 0, len(calls))
					for pos, tc := range calls {
						tm, _ := tc.(map[string]any)
						ti := pos
						if _, has := tm["index"]; has {
							ti = intField(tm, "index")
						}
						k := [2]int{ci, ti}
						if _, no := deniedChat[k]; no {
							touched = true
							continue
						}
						if nn, ok := renumber[k]; ok && nn != ti {
							tm["index"] = nn
							touched = true
						}
						if c := g.chat[k]; c != nil && c.frags > 1 {
							for _, holder := range [...]string{"function", "custom"} {
								fn := mapField(tm, holder)
								if _, has := fn["name"]; !has {
									continue
								}
								if !named[k] && strField(fn, "name") != "" {
									fn["name"], named[k] = c.name, true
								} else {
									delete(fn, "name")
								}
								touched = true
							}
						}
						kept = append(kept, tm)
					}
					if len(kept) == 0 {
						delete(d, "tool_calls")
					} else {
						d["tool_calls"] = kept
					}
				}
				if fc, has := d["function_call"]; has {
					k := [2]int{ci, -1}
					if _, no := deniedChat[k]; no {
						delete(d, "function_call")
						touched = true
					} else if c := g.chat[k]; c != nil && c.frags > 1 {
						if fm, _ := fc.(map[string]any); fm != nil {
							if _, hasName := fm["name"]; hasName {
								if !named[k] && strField(fm, "name") != "" {
									fm["name"], named[k] = c.name, true
								} else {
									delete(fm, "name")
								}
								touched = true
							}
						}
					}
				}
				fr := strField(cm, "finish_reason")
				if fr != "" {
					if !noteChunk(ci) {
						return nil, false
					}
					if (fr == "tool_calls" || fr == "function_call") && left[ci] == 0 && !legacyLeft[ci] {
						cm["finish_reason"] = "stop"
						touched = true
					}
				}
				changed = changed || touched
				if touched && fr == "" && len(d) == 0 {
					continue // nothing left in this choice's delta
				}
				keptChoices = append(keptChoices, cm)
			}
			if changed {
				if len(keptChoices) == 0 && m["usage"] == nil {
					continue
				}
				m["choices"] = keptChoices
			}
		}
		switch strField(m, "type") {
		case "content_block_start":
			if _, no := deniedAnth[intField(m, "index")]; no {
				m["content_block"] = map[string]any{"type": "text", "text": ""}
				changed = true
			}
		case "content_block_delta":
			if _, no := deniedAnth[intField(m, "index")]; no {
				continue
			}
		case "content_block_stop":
			if d, no := deniedAnth[intField(m, "index")]; no {
				if !emit("content_block_delta", map[string]any{"type": "content_block_delta", "index": m["index"],
					"delta": map[string]any{"type": "text_delta", "text": DenialNotice(d)}}) {
					return nil, false
				}
			}
		case "message_delta":
			if d := mapField(m, "delta"); len(deniedAnth) > 0 && !anthToolLeft && strField(d, "stop_reason") == "tool_use" {
				d["stop_reason"] = "end_turn"
				changed = true
			}
		}
		if !changed {
			out = append(out, ev)
			continue
		}
		if !emit(ev.Event, m) {
			return nil, false
		}
	}
	// A chat stream that ended without a finish chunk still gets its notices.
	choices := make([]int, 0, len(chatNotes))
	for ci := range chatNotes {
		choices = append(choices, ci)
	}
	sort.Ints(choices)
	for _, ci := range choices {
		if !noteChunk(ci) {
			return nil, false
		}
	}
	return out, true
}
