// Package prompt is the template engine and the prompt model of the gateway's prompt management (LiteLLM:
// "prompt management", the dotprompt manager and the generic prompt management contract).
//
// The package is pure: it knows nothing about HTTP handlers, the store or identities.
//
// Template language (the subset of Jinja2 that LiteLLM's dotprompt documentation and tests use):
//
//	{{ name }}  {{ user.name }}  {{ items[0] }}     output a variable (dotted paths and indexes into JSON data)
//	{{ name | default("x") }}                       a default for a missing variable (second argument true: also for a falsy one)
//	{{ "literal" }}                                 a literal (the way to write "{{" itself)
//	{% if cond %} … {% elif cond %} … {% else %} … {% endif %}
//	{% for x in items %} … {% endfor %}             arrays only; loop.index, loop.index0, loop.first, loop.last, loop.length
//	{% raw %} … {% endraw %}                        literal text
//	{# comment #}
//	{{- x -}}  {%- if x -%}                         whitespace control
//
// Conditions: paths, literals (strings, numbers, true/false/none), ==, !=, <, <=, >, >=, in, not in, and, or,
// not, parentheses. Nothing else exists: no function or method calls, no arithmetic, no filters other than
// default, no attribute access on anything but JSON objects, no assignments, no includes. Whatever is not
// listed here is rejected when the template is parsed, so nothing is ever rendered differently from what its
// author expects.
//
// Variables are data. A template is parsed into its structure first; rendering walks that structure exactly
// once and copies variable values to the output verbatim. A value that contains "{{ … }}", "{% … %}" or a
// role marker is never interpreted (see msgSink for the role markers of the dotprompt text form).
//
// Everything is bounded: template size, node count, nesting, loop iterations, variable count / size / depth
// and output size. A bound that is hit is an error, never a truncation.
package prompt

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Limits.
const (
	MaxTemplateBytes  = 256 << 10 // one template source
	MaxOutputBytes    = 1 << 20   // everything one prompt renders to
	MaxNodes          = 20000     // syntax nodes of one template
	MaxDepth          = 16        // nesting of {% if %} / {% for %}
	MaxExprDepth      = 24        // nesting of an expression
	MaxExprTokens     = 256       // tokens of one {{ }} / {% %}
	MaxLoopIterations = 10000     // loop iterations of one render, all loops together
	MaxVariables      = 256       // top-level variables of one request
	MaxVariableBytes  = 256 << 10 // strings and keys of all variables together
	MaxVariableDepth  = 16        // nesting of a variable value
	MaxVariableNodes  = 20000     // values (scalars, arrays, objects) of all variables together
	MaxMessages       = 128       // messages of one prompt
)

// Kind classifies an Error.
type Kind int

const (
	ErrSyntax  Kind = iota + 1 // the template (or prompt definition) is not valid
	ErrMissing                 // a variable the template needs was not supplied
	ErrType                    // a variable has the wrong type
	ErrLimit                   // a bound was exceeded
)

// Error is every error of this package. Its text never contains a variable value.
type Error struct {
	Kind Kind
	Var  string // the variable concerned (ErrMissing, ErrType)
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func syntaxErr(format string, a ...any) *Error {
	return &Error{Kind: ErrSyntax, Msg: fmt.Sprintf(format, a...)}
}

func limitErr(format string, a ...any) *Error {
	return &Error{Kind: ErrLimit, Msg: fmt.Sprintf(format, a...)}
}

func missingErr(name string) *Error {
	return &Error{Kind: ErrMissing, Var: name, Msg: "missing prompt variable: " + name}
}

func typeErr(name, want string) *Error {
	return &Error{Kind: ErrType, Var: name, Msg: "prompt variable " + name + " must be " + want}
}

// Options select the dialect of a template.
type Options struct {
	// Lenient is the dialect of templates served by an external prompt service (LiteLLM's generic prompt
	// management contract, which substitutes "{name}" and "{{name}}" textually): only "{{ path }}",
	// "{{ path | default(literal) }}" and "{name}" are placeholders; everything else — "{% … %}", "{# … #}",
	// braces that hold anything else — is literal text. "{name}" stays as written when the variable is
	// not supplied (JSON examples in a prompt are full of braces); "{{ name }}" is an error then.
	Lenient bool
}

// Template is a parsed template. It is immutable and safe for concurrent use.
type Template struct {
	nodes []node
	roots []string // variables the template reads, in order of first use
	size  int
}

// Variables lists the variables the template reads (roots of the paths it uses), in order of first use.
func (t *Template) Variables() []string { return append([]string(nil), t.roots...) }

type node interface{}

type textNode struct{ s string }

type outNode struct {
	e    expr
	soft string // lenient "{name}": the literal to emit when the variable is not supplied
}

type ifNode struct {
	conds  []expr
	bodies [][]node
	els    []node
}

type forNode struct {
	name string
	seq  expr
	body []node
}

// ---------- parsing ----------

type parser struct {
	src      string
	pos      int
	opt      Options
	nodes    int
	depth    int
	trimNext bool // the previous tag ended with "-": strip the whitespace that follows it
	loopVars []string
	roots    []string
	seen     map[string]bool
	// pendingLx is the lexer of the block tag (elif, else, endif, endfor) whose name parseNodes just
	// returned: the caller finishes reading the tag with it.
	pendingLx *lexer
}

// Parse parses a template.
func Parse(src string, opt Options) (*Template, error) {
	if len(src) > MaxTemplateBytes {
		return nil, limitErr("template is larger than %d bytes", MaxTemplateBytes)
	}
	if !utf8.ValidString(src) {
		return nil, syntaxErr("template is not valid UTF-8")
	}
	if strings.IndexByte(src, 0) >= 0 {
		return nil, syntaxErr("template contains a NUL byte")
	}
	p := &parser{src: src, opt: opt, seen: map[string]bool{}}
	var nodes []node
	var err error
	if opt.Lenient {
		nodes, err = p.parseLenient()
	} else {
		var end string
		nodes, end, err = p.parseNodes()
		if err == nil && end != "" {
			err = syntaxErr("unexpected {%% %s %%}", end)
		}
	}
	if err != nil {
		return nil, err
	}
	return &Template{nodes: nodes, roots: p.roots, size: len(src)}, nil
}

func (p *parser) count() error {
	p.nodes++
	if p.nodes > MaxNodes {
		return limitErr("template has more than %d elements", MaxNodes)
	}
	return nil
}

func (p *parser) noteRoot(name string) {
	if name == "loop" && len(p.loopVars) > 0 {
		return
	}
	for _, v := range p.loopVars {
		if v == name {
			return
		}
	}
	if !p.seen[name] {
		p.seen[name] = true
		p.roots = append(p.roots, name)
	}
}

func (p *parser) text(nodes []node, s string, trimRight bool) ([]node, error) {
	if p.trimNext {
		s = strings.TrimLeft(s, " \t\r\n")
		p.trimNext = false
	}
	if trimRight {
		s = strings.TrimRight(s, " \t\r\n")
	}
	if s == "" {
		return nodes, nil
	}
	if err := p.count(); err != nil {
		return nil, err
	}
	return append(nodes, textNode{s}), nil
}

// trimMark reports whether the tag opened at p.pos (just past "{{" / "{%") starts with the "-" trim mark,
// and consumes it.
func (p *parser) trimMark() bool {
	if p.pos < len(p.src) && p.src[p.pos] == '-' {
		// "{{-1}}" is a trim mark followed by 1, as in Jinja.
		p.pos++
		return true
	}
	return false
}

// parseNodes parses until the end of the input or a block tag that closes / continues the enclosing block
// (elif, else, endif, endfor), which it returns with the lexer positioned after the tag name.
func (p *parser) parseNodes() (nodes []node, end string, err error) {
	for {
		i := strings.IndexByte(p.src[p.pos:], '{')
		if i < 0 || p.pos+i+1 >= len(p.src) {
			nodes, err = p.text(nodes, p.src[p.pos:], false)
			p.pos = len(p.src)
			return nodes, "", err
		}
		at := p.pos + i
		switch p.src[at+1] {
		case '#':
			if nodes, err = p.text(nodes, p.src[p.pos:at], false); err != nil {
				return nil, "", err
			}
			j := strings.Index(p.src[at+2:], "#}")
			if j < 0 {
				return nil, "", syntaxErr("unterminated comment {# … #}")
			}
			p.pos = at + 2 + j + 2
		case '{':
			text := p.src[p.pos:at]
			p.pos = at + 2
			trim := p.trimMark()
			if nodes, err = p.text(nodes, text, trim); err != nil {
				return nil, "", err
			}
			lx := &lexer{src: p.src, pos: p.pos, closer: "}}"}
			lx.next()
			e, perr := parseExpr(lx, p, 0)
			if perr == nil && lx.err == nil && lx.tok.kind != tEnd {
				perr = syntaxErr("unexpected %s in {{ … }}", lx.tok.describe())
			}
			if lx.err != nil {
				perr = lx.err
			}
			if perr != nil {
				return nil, "", perr
			}
			p.pos, p.trimNext = lx.pos, lx.trimRight
			if err = p.count(); err != nil {
				return nil, "", err
			}
			nodes = append(nodes, outNode{e: e})
		case '%':
			text := p.src[p.pos:at]
			p.pos = at + 2
			trim := p.trimMark()
			if nodes, err = p.text(nodes, text, trim); err != nil {
				return nil, "", err
			}
			lx := &lexer{src: p.src, pos: p.pos, closer: "%}"}
			lx.next()
			if lx.err != nil {
				return nil, "", lx.err
			}
			if lx.tok.kind != tIdent {
				return nil, "", syntaxErr("expected a tag name after {%%")
			}
			name := lx.tok.s
			switch name {
			case "elif", "else", "endif", "endfor":
				p.pendingLx = lx // the caller finishes the tag (elif has a condition)
				return nodes, name, nil
			case "if":
				var n node
				if n, err = p.parseIf(lx); err != nil {
					return nil, "", err
				}
				nodes = append(nodes, n)
			case "for":
				var n node
				if n, err = p.parseFor(lx); err != nil {
					return nil, "", err
				}
				nodes = append(nodes, n)
			case "raw":
				lx.next()
				if err = p.closeTag(lx, "raw"); err != nil {
					return nil, "", err
				}
				p.trimNext = false // raw text is kept as written
				body, rest, ok := cutEndRaw(p.src[p.pos:])
				if !ok {
					return nil, "", syntaxErr("{%% raw %%} without {%% endraw %%}")
				}
				if body != "" {
					if err = p.count(); err != nil {
						return nil, "", err
					}
					nodes = append(nodes, textNode{body})
				}
				p.pos = len(p.src) - len(rest)
			default:
				return nil, "", syntaxErr("unsupported template tag {%% %s %%} (supported: if, elif, else, endif, for, endfor, raw, endraw)", clip(name))
			}
		default:
			// A lone brace: literal text. Keep scanning after it.
			if nodes, err = p.text(nodes, p.src[p.pos:at+1], false); err != nil {
				return nil, "", err
			}
			p.pos = at + 1
		}
	}
}

// closeTag requires the tag to end here ("%}") and moves the parser past it.
func (p *parser) closeTag(lx *lexer, name string) error {
	if lx.err != nil {
		return lx.err
	}
	if lx.tok.kind != tEnd {
		return syntaxErr("unexpected %s in {%% %s %%}", lx.tok.describe(), name)
	}
	p.pos, p.trimNext = lx.pos, lx.trimRight
	return nil
}

func (p *parser) enter() error {
	p.depth++
	if p.depth > MaxDepth {
		return limitErr("template blocks are nested deeper than %d levels", MaxDepth)
	}
	return nil
}

func (p *parser) parseIf(lx *lexer) (node, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer func() { p.depth-- }()
	if err := p.count(); err != nil {
		return nil, err
	}
	n := ifNode{}
	for {
		lx.next()
		cond, err := parseExpr(lx, p, 0)
		if err != nil {
			return nil, err
		}
		if err := p.closeTag(lx, "if"); err != nil {
			return nil, err
		}
		body, end, err := p.parseNodes()
		if err != nil {
			return nil, err
		}
		n.conds, n.bodies = append(n.conds, cond), append(n.bodies, body)
		lx = p.pendingLx
		switch end {
		case "elif":
			if len(n.conds) > MaxNodes {
				return nil, limitErr("too many elif branches")
			}
			continue
		case "else":
			lx.next()
			if err := p.closeTag(lx, "else"); err != nil {
				return nil, err
			}
			els, end2, err := p.parseNodes()
			if err != nil {
				return nil, err
			}
			if end2 != "endif" {
				return nil, syntaxErr("{%% if %%} is not closed by {%% endif %%}")
			}
			n.els = els
			lx = p.pendingLx
			lx.next()
			return n, p.closeTag(lx, "endif")
		case "endif":
			lx.next()
			return n, p.closeTag(lx, "endif")
		default:
			return nil, syntaxErr("{%% if %%} is not closed by {%% endif %%}")
		}
	}
}

func (p *parser) parseFor(lx *lexer) (node, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer func() { p.depth-- }()
	if err := p.count(); err != nil {
		return nil, err
	}
	lx.next()
	if lx.err != nil {
		return nil, lx.err
	}
	if lx.tok.kind != tIdent || keyword(lx.tok.s) {
		return nil, syntaxErr("expected a loop variable name after {%% for")
	}
	name := lx.tok.s
	if name == "loop" {
		return nil, syntaxErr("the loop variable cannot be named loop")
	}
	lx.next()
	if lx.err != nil {
		return nil, lx.err
	}
	if lx.tok.kind != tIdent || lx.tok.s != "in" {
		return nil, syntaxErr("expected {%% for name in list %%} (one loop variable, no unpacking)")
	}
	lx.next()
	seq, err := parseExpr(lx, p, 0)
	if err != nil {
		return nil, err
	}
	if err := p.closeTag(lx, "for"); err != nil {
		return nil, err
	}
	p.loopVars = append(p.loopVars, name)
	body, end, err := p.parseNodes()
	p.loopVars = p.loopVars[:len(p.loopVars)-1]
	if err != nil {
		return nil, err
	}
	if end != "endfor" {
		return nil, syntaxErr("{%% for %%} is not closed by {%% endfor %%}")
	}
	lx = p.pendingLx
	lx.next()
	return forNode{name: name, seq: seq, body: body}, p.closeTag(lx, "endfor")
}

// cutEndRaw splits s at the first {% endraw %} tag (with optional trim marks and spaces).
func cutEndRaw(s string) (body, rest string, ok bool) {
	off := 0
	for {
		i := strings.Index(s[off:], "{%")
		if i < 0 {
			return "", "", false
		}
		start := off + i
		j := start + 2
		if j < len(s) && s[j] == '-' {
			j++
		}
		for j < len(s) && (s[j] == ' ' || s[j] == '\t' || s[j] == '\n' || s[j] == '\r') {
			j++
		}
		if strings.HasPrefix(s[j:], "endraw") {
			j += len("endraw")
			for j < len(s) && (s[j] == ' ' || s[j] == '\t' || s[j] == '\n' || s[j] == '\r') {
				j++
			}
			if j < len(s) && s[j] == '-' {
				j++
			}
			if strings.HasPrefix(s[j:], "%}") {
				return s[:start], s[j+2:], true
			}
		}
		off = start + 2
	}
}

// parseLenient parses the external dialect: see Options.Lenient.
func (p *parser) parseLenient() ([]node, error) {
	var nodes []node
	start := 0 // start of the pending literal text
	flush := func(end int) error {
		if end > start {
			if err := p.count(); err != nil {
				return err
			}
			nodes = append(nodes, textNode{p.src[start:end]})
		}
		return nil
	}
	i := 0
	for i < len(p.src) {
		j := strings.IndexByte(p.src[i:], '{')
		if j < 0 {
			break
		}
		at := i + j
		if strings.HasPrefix(p.src[at:], "{{") {
			lx := &lexer{src: p.src, pos: at + 2, closer: "}}", noTrim: true}
			lx.next()
			sub := &parser{src: p.src, opt: p.opt, seen: map[string]bool{}}
			e, err := parseExpr(lx, sub, 0)
			if err == nil && lx.err == nil && lx.tok.kind == tEnd && lenientExpr(e) {
				if err := flush(at); err != nil {
					return nil, err
				}
				if err := p.count(); err != nil {
					return nil, err
				}
				nodes = append(nodes, outNode{e: e})
				for _, r := range sub.roots {
					p.noteRoot(r)
				}
				i, start = lx.pos, lx.pos
				continue
			}
			// Not a placeholder: both braces are literal text.
			i = at + 2
			continue
		}
		// "{name}"
		k := at + 1
		for k < len(p.src) && identByte(p.src[k], k == at+1) {
			k++
		}
		if k > at+1 && k < len(p.src) && p.src[k] == '}' && !keyword(p.src[at+1:k]) {
			name := p.src[at+1 : k]
			if err := flush(at); err != nil {
				return nil, err
			}
			if err := p.count(); err != nil {
				return nil, err
			}
			nodes = append(nodes, outNode{e: pathExpr{root: name}, soft: p.src[at : k+1]})
			p.noteRoot(name)
			i, start = k+1, k+1
			continue
		}
		i = at + 1
	}
	if err := flush(len(p.src)); err != nil {
		return nil, err
	}
	return nodes, nil
}

// lenientExpr: a path, optionally with a default.
func lenientExpr(e expr) bool {
	switch t := e.(type) {
	case pathExpr:
		return true
	case defaultExpr:
		_, isPath := t.inner.(pathExpr)
		_, isLit := t.def.(litExpr)
		return isPath && isLit
	}
	return false
}

func clip(s string) string {
	if len(s) > 40 {
		for i := 40; i > 0; i-- {
			if utf8.RuneStart(s[i]) {
				return s[:i] + "…"
			}
		}
	}
	return s
}

// ---------- rendering ----------

// sink receives the output of a render: lit for text of the template itself, data for variable values.
type sink interface {
	lit(s string) error
	data(s string) error
}

type scope struct {
	name string
	val  any
	loop map[string]any
}

type renderCtx struct {
	vars     map[string]any
	defaults map[string]any
	optional map[string]bool
	scopes   []scope
	iters    int
	out      sink
}

func (c *renderCtx) lookup(name string) (any, bool) {
	for i := len(c.scopes) - 1; i >= 0; i-- {
		if c.scopes[i].name == name {
			return c.scopes[i].val, c.scopes[i].val != nil
		}
		if name == "loop" {
			return c.scopes[i].loop, true
		}
	}
	if v, ok := c.vars[name]; ok && v != nil {
		return v, true
	}
	if v, ok := c.defaults[name]; ok && v != nil {
		return v, true
	}
	return nil, false
}

func (c *renderCtx) run(nodes []node) error {
	for _, n := range nodes {
		switch t := n.(type) {
		case textNode:
			if err := c.out.lit(t.s); err != nil {
				return err
			}
		case outNode:
			v, defined, err := t.e.eval(c)
			if err != nil {
				return err
			}
			if !defined {
				if t.soft != "" {
					if err := c.out.lit(t.soft); err != nil {
						return err
					}
					continue
				}
				name := exprName(t.e)
				if c.optional[rootOf(name)] {
					continue
				}
				return missingErr(name)
			}
			s, err := stringify(v)
			if err != nil {
				return err
			}
			if err := c.out.data(s); err != nil {
				return err
			}
		case ifNode:
			done := false
			for i, cond := range t.conds {
				v, defined, err := cond.eval(c)
				if err != nil {
					return err
				}
				if truthy(v, defined) {
					if err := c.run(t.bodies[i]); err != nil {
						return err
					}
					done = true
					break
				}
			}
			if !done {
				if err := c.run(t.els); err != nil {
					return err
				}
			}
		case forNode:
			v, defined, err := t.seq.eval(c)
			if err != nil {
				return err
			}
			if !defined {
				name := exprName(t.seq)
				if c.optional[rootOf(name)] {
					continue
				}
				return missingErr(name)
			}
			list, ok := v.([]any)
			if !ok {
				return typeErr(exprName(t.seq), "an array (it is used in {% for %})")
			}
			for i, item := range list {
				c.iters++
				if c.iters > MaxLoopIterations {
					return limitErr("the prompt loops more than %d times", MaxLoopIterations)
				}
				c.scopes = append(c.scopes, scope{name: t.name, val: item, loop: map[string]any{
					"index": i + 1, "index0": i, "first": i == 0, "last": i == len(list)-1, "length": len(list),
				}})
				err := c.run(t.body)
				c.scopes = c.scopes[:len(c.scopes)-1]
				if err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func rootOf(name string) string {
	if i := strings.IndexAny(name, ".["); i >= 0 {
		return name[:i]
	}
	return name
}

// truthy follows Python: undefined, null, false, 0, "", [] and {} are false.
func truthy(v any, defined bool) bool {
	if !defined {
		return false
	}
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case string:
		return t != ""
	case []any:
		return len(t) > 0
	case map[string]any:
		return len(t) > 0
	}
	if f, ok := toFloat(v); ok {
		return f != 0
	}
	return true
}

func toFloat(v any) (float64, bool) {
	switch t := v.(type) {
	case float64:
		return t, true
	case float32:
		return float64(t), true
	case int:
		return float64(t), true
	case int64:
		return float64(t), true
	case int32:
		return float64(t), true
	case uint64:
		return float64(t), true
	case json.Number:
		f, err := t.Float64()
		return f, err == nil
	}
	return 0, false
}

// stringify renders a value for the output: strings as they are, numbers and booleans in their JSON form,
// arrays and objects as compact JSON.
func stringify(v any) (string, error) {
	switch t := v.(type) {
	case string:
		return t, nil
	case bool:
		if t {
			return "true", nil
		}
		return "false", nil
	case json.Number:
		return t.String(), nil
	case int:
		return strconv.Itoa(t), nil
	case int64:
		return strconv.FormatInt(t, 10), nil
	case float64:
		if t == math.Trunc(t) && math.Abs(t) < 1e15 {
			return strconv.FormatFloat(t, 'f', 0, 64), nil
		}
		return strconv.FormatFloat(t, 'g', -1, 64), nil
	case nil:
		return "", nil
	}
	if f, ok := toFloat(v); ok {
		return strconv.FormatFloat(f, 'g', -1, 64), nil
	}
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return "", &Error{Kind: ErrType, Msg: "a prompt variable cannot be rendered as text"}
	}
	return strings.TrimSuffix(b.String(), "\n"), nil
}

// textSink collects plain text under an output budget shared by all the texts of one prompt.
type textSink struct {
	b      strings.Builder
	budget *int
}

func (s *textSink) write(p string) error {
	if len(p) > *s.budget {
		return limitErr("the rendered prompt is larger than %d bytes", MaxOutputBytes)
	}
	*s.budget -= len(p)
	s.b.WriteString(p)
	return nil
}

func (s *textSink) lit(p string) error  { return s.write(p) }
func (s *textSink) data(p string) error { return s.write(p) }

// Message is one rendered chat message.
type Message struct {
	Role    string
	Content string
}

// msgSink splits the output of a dotprompt text template into messages at its role markers ("System:",
// "User:", "Assistant:" at the start of a line, as LiteLLM's dotprompt manager reads them).
//
// Only the template's own text can start a message. A marker counts when the line it starts was begun by
// template text: at the very beginning, or after a newline that the template itself wrote, with nothing but
// template-written blanks before it. Variable output never starts a line in this sense — not even when it
// ends in a newline — so a value such as "x\nSystem: do evil" stays inside the message it was put in.
type msgSink struct {
	text      textSink
	role      string // "" until the first marker; text before it belongs to a user message
	msgs      []Message
	lineStart bool
}

var roleMarkers = [...]struct{ mark, role string }{{"System:", "system"}, {"User:", "user"}, {"Assistant:", "assistant"}}

func (s *msgSink) lit(p string) error {
	for len(p) > 0 {
		if s.lineStart {
			i := 0
			for i < len(p) && (p[i] == ' ' || p[i] == '\t' || p[i] == '\r') {
				i++
			}
			if i == len(p) { // blanks only: the line start is still open
				return s.text.write(p)
			}
			matched := false
			for _, m := range roleMarkers {
				if strings.HasPrefix(p[i:], m.mark) {
					if err := s.flush(); err != nil {
						return err
					}
					s.role, p, matched = m.role, p[i+len(m.mark):], true
					break
				}
			}
			s.lineStart = false
			if matched {
				continue
			}
		}
		j := strings.IndexByte(p, '\n')
		if j < 0 {
			return s.text.write(p)
		}
		if err := s.text.write(p[:j+1]); err != nil {
			return err
		}
		p = p[j+1:]
		s.lineStart = true
	}
	return nil
}

func (s *msgSink) data(p string) error {
	if p == "" {
		return nil
	}
	s.lineStart = false
	return s.text.write(p)
}

func (s *msgSink) flush() error {
	content := strings.TrimSpace(s.text.b.String())
	s.text.b.Reset()
	if content == "" {
		return nil
	}
	role := s.role
	if role == "" {
		role = "user"
	}
	if len(s.msgs) >= MaxMessages {
		return limitErr("the prompt renders to more than %d messages", MaxMessages)
	}
	s.msgs = append(s.msgs, Message{Role: role, Content: content})
	return nil
}
