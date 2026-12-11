package rulelang

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// Limits bounds one compilation and one run. A zero (or negative) field means "use the default".
type Limits struct {
	// MaxSteps bounds evaluator steps. Every statement, every expression node and every loop iteration is
	// one step; primitives that scan text add one step per KiB scanned (regex calls: per 256 bytes).
	MaxSteps int
	// Timeout is the wall-clock budget of one Run, checked every 1024 steps and before every regex call.
	// The context passed to Run is honoured at the same points.
	Timeout time.Duration
	// MaxAlloc bounds the bytes the program may allocate in new strings, lists, tuples and dicts. The
	// count is cumulative for the run (nothing is ever subtracted) and is charged before the allocation.
	MaxAlloc int
	// MaxSourceSize bounds the program source in bytes.
	MaxSourceSize int
	// MaxInputBytes bounds the total bytes of all strings in Input (texts, messages, tools, tool calls,
	// identifiers); Run returns ErrInputTooLarge beyond it. Metadata is charged to MaxAlloc instead.
	MaxInputBytes int
	// MaxRegexSize bounds the length in bytes of a regex pattern. Independently of it a compiled pattern
	// may not exceed 5000 RE2 instructions and a repetition count may not exceed 1000.
	MaxRegexSize int
	// MaxDepth bounds the nesting of blocks and expressions in the source, the nesting of values handled
	// by a run (repr, ==, JSON, results) and the depth of helper-function calls. At most 512.
	MaxDepth int
}

// DefaultLimits returns the limits used for zero fields.
func DefaultLimits() Limits {
	return Limits{
		MaxSteps:      200_000,
		Timeout:       100 * time.Millisecond,
		MaxAlloc:      4 << 20,
		MaxSourceSize: 64 << 10,
		MaxInputBytes: 1 << 20,
		MaxRegexSize:  1024,
		MaxDepth:      64,
	}
}

const (
	maxRegexInst  = 5000 // compiled RE2 program size cap (instructions)
	maxRegexCache = 64   // dynamic patterns cached per run
	maxDepthCap   = 512
)

func (l Limits) normalised() Limits {
	d := DefaultLimits()
	if l.MaxSteps <= 0 {
		l.MaxSteps = d.MaxSteps
	}
	if l.Timeout <= 0 {
		l.Timeout = d.Timeout
	}
	if l.MaxAlloc <= 0 {
		l.MaxAlloc = d.MaxAlloc
	}
	if l.MaxSourceSize <= 0 {
		l.MaxSourceSize = d.MaxSourceSize
	}
	if l.MaxInputBytes <= 0 {
		l.MaxInputBytes = d.MaxInputBytes
	}
	if l.MaxRegexSize <= 0 {
		l.MaxRegexSize = d.MaxRegexSize
	}
	if l.MaxDepth <= 0 {
		l.MaxDepth = d.MaxDepth
	}
	l.MaxDepth = min(l.MaxDepth, maxDepthCap)
	return l
}

// Limit errors returned by Run. They are returned as is (errors.Is works).
var (
	ErrStepLimit     = errors.New("rulelang: step limit exceeded")
	ErrTimeout       = errors.New("rulelang: execution timed out")
	ErrMemoryLimit   = errors.New("rulelang: memory limit exceeded")
	ErrInputTooLarge = errors.New("rulelang: input too large")
)

// CompileError is the error type of Compile. Line and Col are 1-based; Col counts code points.
type CompileError struct {
	Line, Col int
	Msg       string
}

func (e *CompileError) Error() string { return fmt.Sprintf("line %d:%d: %s", e.Line, e.Col, e.Msg) }

// RuntimeError is a program error raised during Run (the counterpart of an uncaught Python exception).
// Line is the 1-based source line, 0 when the error is not attributable to a line (bad Input, bad result).
type RuntimeError struct {
	Line int
	Msg  string
}

func (e *RuntimeError) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("line %d: %s", e.Line, e.Msg)
	}
	return e.Msg
}

// recoveredPanics counts panics converted into errors at the Compile / Run boundary. A non-zero value is
// a bug in this package; tests and fuzzers assert it stays zero.
var recoveredPanics atomic.Int64

// Program is a compiled program. It is immutable and safe for concurrent Run calls.
type Program struct {
	lim      Limits
	funcs    []*funcDef
	entry    *funcDef
	init     []stmt // module-level assignments, executed at the start of every run
	nglobals int
	prewarm  map[reKey]*compiledRe // literal strings usable as dynamic patterns, compiled once
}

// Compile parses and checks src. Every construct outside the language is reported as a *CompileError;
// literal regex patterns are compiled (and refused if RE2 cannot express them) here.
func Compile(src string, lim Limits) (p *Program, err error) { return compile(src, lim, true) }

// compile is Compile; static false (tests only) treats every regex pattern as dynamic.
func compile(src string, lim Limits, static bool) (p *Program, err error) {
	lim = lim.normalised()
	defer func() {
		if r := recover(); r != nil {
			if b, ok := r.(bailout); ok {
				p, err = nil, b.err
				return
			}
			recoveredPanics.Add(1)
			p, err = nil, &CompileError{Line: 1, Col: 1, Msg: fmt.Sprintf("internal error: %v", r)}
		}
	}()
	if len(src) > lim.MaxSourceSize {
		return nil, &CompileError{Line: 1, Col: 1, Msg: fmt.Sprintf("source is %d bytes, limit is %d", len(src), lim.MaxSourceSize)}
	}
	if !utf8.ValidString(src) {
		return nil, &CompileError{Line: 1, Col: 1, Msg: "source is not valid UTF-8"}
	}
	if strings.Contains(src, "\r") {
		src = strings.ReplaceAll(strings.ReplaceAll(src, "\r\n", "\n"), "\r", "\n")
	}
	toks := lex(src, lim)
	ps := &parser{toks: toks, lim: lim}
	mod := ps.parseModule()
	return check(mod, lim, static), nil
}

// Tool is a tool declared in the request (inputs["tools"]).
type Tool struct{ Name, Type, Description string }

// ToolCall is a tool call (inputs["tool_calls"]); the program sees the OpenAI shape
// {"id", "type": "function", "function": {"name", "arguments"}}.
type ToolCall struct{ ID, Name, Arguments string }

// Message is one chat message (inputs["structured_messages"]): {"role", "content"}.
type Message struct{ Role, Content string }

// Input is what one run sees. Strings that are not valid UTF-8 are repaired (U+FFFD) before the
// program sees them, because the language's strings are sequences of code points.
type Input struct {
	Texts     []string   // inputs["texts"]
	Tools     []Tool     // inputs["tools"]
	ToolCalls []ToolCall // inputs["tool_calls"]
	Messages  []Message  // inputs["structured_messages"]
	Model     string     // inputs["model"] and request_data["model"]
	InputType string     // third argument: "request" | "response"
	// request_data["user_id"], ["team_id"], ["end_user_id"], ["key_alias"], ["team_alias"]; "" is None.
	UserID, TeamID, EndUserID, KeyAlias, TeamAlias string
	// Metadata is request_data["metadata"]: nil, bool, string, json.Number, float64 (always a float),
	// any Go integer type (an int), []any, []string, map[string]any (iterated in sorted key order).
	Metadata map[string]any
}

// Action is the decision of a run.
type Action int

const (
	Allow Action = iota
	Block
	Flag
	Modify
)

func (a Action) String() string {
	switch a {
	case Allow:
		return "allow"
	case Block:
		return "block"
	case Flag:
		return "flag"
	case Modify:
		return "modify"
	}
	return "unknown"
}

// Result is the outcome of one run.
type Result struct {
	Action Action
	Reason string // Block, Flag
	// DetectionInfo is block's detection_info or flag's metadata as plain Go values: nil, bool, int64,
	// float64, string, []any, map[string]any. Nil when absent or empty.
	DetectionInfo map[string]any
	// Texts are the replacement texts of a Modify; always exactly len(Input.Texts) strings.
	Texts []string
	Steps int
}

// Default reasons, as in LiteLLM's _process_result.
const (
	defaultBlockReason = "Blocked by custom code guardrail"
	defaultFlagReason  = "Flagged by custom code guardrail"
)

// Run executes apply_guardrail(inputs, request_data, input_type). The error is one of the Err* limit
// errors, ctx.Err(), or a *RuntimeError. Result.Steps is set even when an error is returned.
func (p *Program) Run(ctx context.Context, in *Input) (res Result, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if in == nil {
		in = &Input{}
	}
	m := &machine{p: p, lim: p.lim, ctx: ctx, done: ctx.Done()}
	defer func() {
		if r := recover(); r != nil {
			recoveredPanics.Add(1)
			res, err = Result{Steps: m.steps}, &RuntimeError{Msg: fmt.Sprintf("internal error: %v", r)}
		}
	}()
	m.deadline = time.Now().Add(p.lim.Timeout)
	m.nextCheck = min(1024, p.lim.MaxSteps+1)
	if err := ctx.Err(); err != nil {
		return res, err
	}
	inputs, reqData, err := m.buildInput(in)
	if err != nil {
		return res, err
	}
	m.globals = make([]Value, p.nglobals)
	for i := range m.globals {
		m.globals[i] = unsetV
	}
	out, err := m.runEntry(inputs, reqData, in.InputType)
	res.Steps = m.steps
	if err != nil {
		return res, err
	}
	err = m.toResult(out, in, &res)
	res.Steps = m.steps
	if err != nil {
		return Result{Steps: m.steps}, err
	}
	return res, nil
}

func (m *machine) runEntry(inputs, reqData Value, inputType string) (Value, error) {
	gfr := &frame{slots: m.globals}
	if _, err := m.execBlock(m.p.init, gfr); err != nil {
		return nil, err
	}
	fr := &frame{slots: make([]Value, m.p.entry.nslots)}
	for i := range fr.slots {
		fr.slots[i] = unsetV
	}
	fr.slots[0], fr.slots[1], fr.slots[2] = inputs, reqData, inputType
	if _, err := m.execBlock(m.p.entry.body, fr); err != nil {
		return nil, err
	}
	return m.retval, nil
}

// ---- Input conversion ----

func validText(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	return strings.ToValidUTF8(s, "�")
}

func strOrNone(s string) Value {
	if s == "" {
		return nil
	}
	return validText(s)
}

func (m *machine) buildInput(in *Input) (inputs, reqData Value, err error) {
	total := len(in.Model) + len(in.InputType) + len(in.UserID) + len(in.TeamID) + len(in.EndUserID) + len(in.KeyAlias) + len(in.TeamAlias)
	for _, s := range in.Texts {
		total += len(s)
	}
	for _, t := range in.Tools {
		total += len(t.Name) + len(t.Type) + len(t.Description)
	}
	for _, t := range in.ToolCalls {
		total += len(t.ID) + len(t.Name) + len(t.Arguments)
	}
	for _, t := range in.Messages {
		total += len(t.Role) + len(t.Content)
	}
	if total > m.lim.MaxInputBytes || total < 0 {
		return nil, nil, ErrInputTooLarge
	}
	n := len(in.Texts) + 4*len(in.Tools) + 6*len(in.ToolCalls) + 3*len(in.Messages) + 16
	if err := m.alloc(n * szElem * 2); err != nil {
		return nil, nil, err
	}
	texts := &List{items: make([]Value, len(in.Texts)), frozen: true}
	for i, s := range in.Texts {
		texts.items[i] = validText(s)
	}
	tools := &List{items: make([]Value, len(in.Tools)), frozen: true}
	for i, t := range in.Tools {
		typ := t.Type
		if typ == "" {
			typ = "function"
		}
		fn := newDict(2)
		fn.put("name", validText(t.Name))
		fn.put("description", validText(t.Description))
		fn.frozen = true
		d := newDict(4)
		d.put("type", validText(typ))
		d.put("name", validText(t.Name))
		d.put("description", validText(t.Description))
		d.put("function", fn)
		d.frozen = true
		tools.items[i] = d
	}
	calls := &List{items: make([]Value, len(in.ToolCalls)), frozen: true}
	for i, t := range in.ToolCalls {
		fn := newDict(2)
		fn.put("name", validText(t.Name))
		fn.put("arguments", validText(t.Arguments))
		fn.frozen = true
		d := newDict(3)
		d.put("id", validText(t.ID))
		d.put("type", "function")
		d.put("function", fn)
		d.frozen = true
		calls.items[i] = d
	}
	msgs := &List{items: make([]Value, len(in.Messages)), frozen: true}
	for i, t := range in.Messages {
		d := newDict(2)
		d.put("role", validText(t.Role))
		d.put("content", validText(t.Content))
		d.frozen = true
		msgs.items[i] = d
	}
	id := newDict(6)
	id.put("texts", texts)
	id.put("images", &List{frozen: true})
	id.put("tools", tools)
	id.put("tool_calls", calls)
	id.put("structured_messages", msgs)
	id.put("model", strOrNone(in.Model))
	id.frozen = true

	meta, err := m.fromGo(in.Metadata, 0)
	if err != nil {
		return nil, nil, err
	}
	if meta == nil {
		d := newDict(0)
		d.frozen = true
		meta = d
	}
	rd := newDict(7)
	rd.put("model", strOrNone(in.Model))
	rd.put("user_id", strOrNone(in.UserID))
	rd.put("team_id", strOrNone(in.TeamID))
	rd.put("end_user_id", strOrNone(in.EndUserID))
	rd.put("key_alias", strOrNone(in.KeyAlias))
	rd.put("team_alias", strOrNone(in.TeamAlias))
	rd.put("metadata", meta)
	rd.frozen = true
	return id, rd, nil
}

// fromGo converts a JSON-like Go value into a frozen program value, charging MaxAlloc.
func (m *machine) fromGo(v any, depth int) (Value, error) {
	if depth > m.lim.MaxDepth {
		return nil, &RuntimeError{Msg: "metadata is nested too deeply"}
	}
	if err := m.tick(); err != nil {
		return nil, err
	}
	switch x := v.(type) {
	case nil:
		return nil, nil
	case bool:
		return x, nil
	case string:
		if err := m.alloc(szStr + len(x)); err != nil {
			return nil, err
		}
		return validText(x), nil
	case float64:
		return x, nil
	case float32:
		return float64(x), nil
	case int:
		return int64(x), nil
	case int64:
		return x, nil
	case int32:
		return int64(x), nil
	case int16:
		return int64(x), nil
	case int8:
		return int64(x), nil
	case uint8:
		return int64(x), nil
	case uint16:
		return int64(x), nil
	case uint32:
		return int64(x), nil
	case uint:
		if uint64(x) > math.MaxInt64 {
			return nil, &RuntimeError{Msg: "metadata integer out of int64 range"}
		}
		return int64(x), nil
	case uint64:
		if x > math.MaxInt64 {
			return nil, &RuntimeError{Msg: "metadata integer out of int64 range"}
		}
		return int64(x), nil
	case json.Number:
		s := string(x)
		if v, ok, err := parseJSONNumber(s); ok {
			return v, err
		}
		return nil, &RuntimeError{Msg: "metadata contains an invalid json.Number"}
	case []any:
		if err := m.alloc(szList + len(x)*szElem); err != nil {
			return nil, err
		}
		l := &List{items: make([]Value, len(x)), frozen: true}
		for i, e := range x {
			ev, err := m.fromGo(e, depth+1)
			if err != nil {
				return nil, err
			}
			l.items[i] = ev
		}
		return l, nil
	case []string:
		if err := m.alloc(szList + len(x)*szElem); err != nil {
			return nil, err
		}
		l := &List{items: make([]Value, len(x)), frozen: true}
		for i, e := range x {
			if err := m.alloc(szStr + len(e)); err != nil {
				return nil, err
			}
			l.items[i] = validText(e)
		}
		return l, nil
	case map[string]any:
		if x == nil {
			d := newDict(0)
			d.frozen = true
			return d, nil
		}
		if err := m.alloc(szDict + len(x)*szEntry); err != nil {
			return nil, err
		}
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		d := newDict(len(x))
		for _, k := range keys {
			if err := m.alloc(szStr + len(k)); err != nil {
				return nil, err
			}
			ev, err := m.fromGo(x[k], depth+1)
			if err != nil {
				return nil, err
			}
			d.put(validText(k), ev)
		}
		d.frozen = true
		return d, nil
	}
	return nil, &RuntimeError{Msg: fmt.Sprintf("metadata contains an unsupported Go type %T", v)}
}

// ---- Result conversion (LiteLLM _process_result) ----

func (m *machine) toResult(out Value, in *Input, res *Result) error {
	d, ok := out.(*Dict)
	if !ok {
		return nil // non-dict result: allow
	}
	action, _ := d.getStr("action")
	av, has := d.lookup("action")
	if !has {
		return nil
	}
	if _, isStr := av.(string); !isStr {
		return nil // unknown action: allow
	}
	switch action {
	case "block":
		res.Action = Block
		reason, err := m.reasonOf(d, defaultBlockReason)
		if err != nil {
			return err
		}
		res.Reason = reason
		info, _ := d.lookup("detection_info")
		res.DetectionInfo, err = m.infoMap(info, "detection_info")
		return err
	case "flag":
		res.Action = Flag
		reason, err := m.reasonOf(d, defaultFlagReason)
		if err != nil {
			return err
		}
		res.Reason = reason
		info, _ := d.lookup("metadata")
		res.DetectionInfo, err = m.infoMap(info, "metadata")
		return err
	case "modify":
		for _, k := range [...]string{"images", "tool_calls"} {
			if v, ok := d.lookup(k); ok && v != nil {
				return &RuntimeError{Msg: "modify(" + k + "=...) is not supported: stllm custom code can only modify texts"}
			}
		}
		tv, ok := d.lookup("texts")
		if !ok || tv == nil {
			return nil // nothing to modify: allow
		}
		var items []Value
		switch t := tv.(type) {
		case *List:
			items = t.items
		case *Tuple:
			items = t.items
		default:
			return &RuntimeError{Msg: "modify(texts=...) must be a list of strings, got " + typeName(tv)}
		}
		if len(items) != len(in.Texts) {
			return &RuntimeError{Msg: fmt.Sprintf("modify(texts=...) returned %d texts for %d input texts", len(items), len(in.Texts))}
		}
		texts := make([]string, len(items))
		for i, it := range items {
			s, ok := it.(string)
			if !ok {
				return &RuntimeError{Msg: fmt.Sprintf("modify(texts=...) element %d is %s, not str", i, typeName(it))}
			}
			texts[i] = s
		}
		res.Action, res.Texts = Modify, texts
	}
	return nil
}

func (m *machine) reasonOf(d *Dict, def string) (string, error) {
	v, ok := d.lookup("reason")
	if !ok || v == nil {
		return def, nil
	}
	if s, ok := v.(string); ok {
		return s, nil
	}
	return m.str(v)
}

func (m *machine) infoMap(v Value, what string) (map[string]any, error) {
	if v == nil {
		return nil, nil
	}
	d, ok := v.(*Dict)
	if !ok {
		if !truthy(v) {
			return nil, nil
		}
		return nil, &RuntimeError{Msg: what + " must be a dict or None, got " + typeName(v)}
	}
	if len(d.keys) == 0 {
		return nil, nil
	}
	g, err := m.toGo(d, 0)
	if err != nil {
		return nil, err
	}
	return g.(map[string]any), nil
}

// toGo converts a program value to plain Go values. Dict keys become strings the way json.dumps
// renders them; tuples become []any.
func (m *machine) toGo(v Value, depth int) (any, error) {
	if depth > m.lim.MaxDepth {
		return nil, &RuntimeError{Msg: "result value is nested too deeply (or is cyclic)"}
	}
	if err := m.tick(); err != nil {
		return nil, err
	}
	switch x := v.(type) {
	case nil, bool, int64, float64, string:
		return x, nil
	case *List:
		return m.toGoSlice(x.items, depth)
	case *Tuple:
		return m.toGoSlice(x.items, depth)
	case *Dict:
		if err := m.alloc(szDict + len(x.keys)*szEntry); err != nil {
			return nil, err
		}
		out := make(map[string]any, len(x.keys))
		for i, k := range x.keys {
			ks, ok := jsonKey(k)
			if !ok {
				return nil, &RuntimeError{Msg: "result dict has a key of type " + typeName(k)}
			}
			ev, err := m.toGo(x.vals[i], depth+1)
			if err != nil {
				return nil, err
			}
			out[ks] = ev
		}
		return out, nil
	}
	return nil, &RuntimeError{Msg: "result contains a value of type " + typeName(v)}
}

func (m *machine) toGoSlice(items []Value, depth int) (any, error) {
	if err := m.alloc(szList + len(items)*szElem); err != nil {
		return nil, err
	}
	out := make([]any, len(items))
	for i, e := range items {
		ev, err := m.toGo(e, depth+1)
		if err != nil {
			return nil, err
		}
		out[i] = ev
	}
	return out, nil
}
