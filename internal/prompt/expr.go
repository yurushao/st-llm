package prompt

import (
	"strconv"
	"strings"
)

// ---------- lexer of {{ … }} and {% … %} ----------

type tokKind uint8

const (
	tEnd   tokKind = iota // the closing delimiter
	tIdent                // a name or keyword
	tNum
	tStr
	tOp
)

type token struct {
	kind tokKind
	s    string // identifier, operator, or the string value
	num  float64
	raw  string // the number as written
}

func (t token) describe() string {
	switch t.kind {
	case tEnd:
		return "end of tag"
	case tStr:
		return "a string"
	case tNum:
		return "number " + clip(t.raw)
	}
	return "'" + clip(t.s) + "'"
}

type lexer struct {
	src       string
	pos       int
	closer    string // "}}" or "%}"
	noTrim    bool   // "-" before the closer is not a trim mark (lenient dialect)
	tok       token
	trimRight bool // the tag ended with "-" + closer
	err       *Error
	n         int
	prevValue bool // the previous token ended a value (so "-" cannot start a negative number)
}

func identByte(c byte, first bool) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (!first && c >= '0' && c <= '9')
}

func (l *lexer) fail(format string, a ...any) {
	if l.err == nil {
		l.err = syntaxErr(format, a...)
	}
	l.tok = token{kind: tEnd}
}

// next reads the next token into l.tok. After an error every token is tEnd and l.err is set.
func (l *lexer) next() {
	if l.err != nil {
		return
	}
	l.n++
	if l.n > MaxExprTokens {
		l.fail("an expression has more than %d tokens", MaxExprTokens)
		return
	}
	for l.pos < len(l.src) && (l.src[l.pos] == ' ' || l.src[l.pos] == '\t' || l.src[l.pos] == '\n' || l.src[l.pos] == '\r') {
		l.pos++
	}
	if l.pos >= len(l.src) {
		l.fail("unterminated tag: missing %s", l.closer)
		return
	}
	rest := l.src[l.pos:]
	if strings.HasPrefix(rest, l.closer) {
		l.pos += len(l.closer)
		l.tok = token{kind: tEnd}
		return
	}
	c := rest[0]
	if c == '-' && !l.noTrim && strings.HasPrefix(rest[1:], l.closer) {
		l.pos += 1 + len(l.closer)
		l.trimRight = true
		l.tok = token{kind: tEnd}
		return
	}
	wasValue := l.prevValue
	l.prevValue = false
	switch {
	case identByte(c, true):
		i := 1
		for i < len(rest) && identByte(rest[i], false) {
			i++
		}
		l.pos += i
		l.tok = token{kind: tIdent, s: rest[:i]}
		l.prevValue = true
	case c >= '0' && c <= '9', c == '-' && !wasValue && len(rest) > 1 && rest[1] >= '0' && rest[1] <= '9':
		i := 1
		for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
			i++
		}
		if i+1 < len(rest) && rest[i] == '.' && rest[i+1] >= '0' && rest[i+1] <= '9' {
			i++
			for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
				i++
			}
		}
		if i > 40 {
			l.fail("a number is too long")
			return
		}
		f, err := strconv.ParseFloat(rest[:i], 64)
		if err != nil {
			l.fail("invalid number")
			return
		}
		l.pos += i
		l.tok = token{kind: tNum, num: f, raw: rest[:i]}
		l.prevValue = true
	case c == '"' || c == '\'':
		var b strings.Builder
		i := 1
		for {
			if i >= len(rest) {
				l.fail("unterminated string in a tag")
				return
			}
			ch := rest[i]
			if ch == c {
				break
			}
			if ch == '\\' {
				if i+1 >= len(rest) {
					l.fail("unterminated string in a tag")
					return
				}
				switch rest[i+1] {
				case 'n':
					b.WriteByte('\n')
				case 't':
					b.WriteByte('\t')
				case 'r':
					b.WriteByte('\r')
				case '\\', '\'', '"':
					b.WriteByte(rest[i+1])
				default:
					l.fail("unsupported escape in a string (supported: \\n \\t \\r \\\\ \\' \\\")")
					return
				}
				i += 2
				continue
			}
			b.WriteByte(ch)
			i++
		}
		l.pos += i + 1
		l.tok = token{kind: tStr, s: b.String()}
		l.prevValue = true
	default:
		for _, op := range [...]string{"==", "!=", "<=", ">=", "<", ">", "(", ")", "[", "]", ".", ",", "|"} {
			if strings.HasPrefix(rest, op) {
				l.pos += len(op)
				l.tok = token{kind: tOp, s: op}
				l.prevValue = op == ")" || op == "]"
				return
			}
		}
		l.fail("unsupported syntax in a tag near %q (no arithmetic, calls or assignments)", clip(rest[:1]))
	}
}

func keyword(s string) bool {
	switch s {
	case "and", "or", "not", "in", "is", "if", "else", "true", "false", "none", "True", "False", "None":
		return true
	}
	return false
}

// ---------- expressions ----------

type expr interface {
	// eval returns the value; defined is false for a variable that was not supplied (or is null).
	eval(c *renderCtx) (v any, defined bool, err error)
}

type litExpr struct{ v any }

type seg struct {
	key   string
	index int
	isIdx bool
}

type pathExpr struct {
	root string
	segs []seg
}

type defaultExpr struct {
	inner   expr
	def     expr
	boolean bool // also replaces a falsy value
}

type notExpr struct{ e expr }

type binExpr struct {
	op   string // and, or, ==, !=, <, <=, >, >=, in, not in
	l, r expr
}

func (e litExpr) eval(*renderCtx) (any, bool, error) { return e.v, e.v != nil, nil }

func (e pathExpr) eval(c *renderCtx) (any, bool, error) {
	v, ok := c.lookup(e.root)
	if !ok {
		return nil, false, nil
	}
	for _, s := range e.segs {
		switch t := v.(type) {
		case map[string]any:
			if s.isIdx {
				return nil, false, nil
			}
			v, ok = t[s.key]
			if !ok {
				return nil, false, nil
			}
		case []any:
			if !s.isIdx {
				return nil, false, nil
			}
			i := s.index
			if i < 0 {
				i += len(t)
			}
			if i < 0 || i >= len(t) {
				return nil, false, nil
			}
			v = t[i]
		default:
			return nil, false, nil
		}
	}
	return v, v != nil, nil
}

func (e defaultExpr) eval(c *renderCtx) (any, bool, error) {
	v, defined, err := e.inner.eval(c)
	if err != nil {
		return nil, false, err
	}
	if !defined || (e.boolean && !truthy(v, true)) {
		return e.def.eval(c)
	}
	return v, true, nil
}

func (e notExpr) eval(c *renderCtx) (any, bool, error) {
	v, defined, err := e.e.eval(c)
	if err != nil {
		return nil, false, err
	}
	return !truthy(v, defined), true, nil
}

func (e binExpr) eval(c *renderCtx) (any, bool, error) {
	l, ld, err := e.l.eval(c)
	if err != nil {
		return nil, false, err
	}
	switch e.op {
	case "and":
		if !truthy(l, ld) {
			return false, true, nil
		}
		r, rd, err := e.r.eval(c)
		return truthy(r, rd), true, err
	case "or":
		if truthy(l, ld) {
			return true, true, nil
		}
		r, rd, err := e.r.eval(c)
		return truthy(r, rd), true, err
	}
	r, rd, err := e.r.eval(c)
	if err != nil {
		return nil, false, err
	}
	switch e.op {
	case "==":
		return ld == rd && (!ld || equal(l, r)), true, nil
	case "!=":
		return !(ld == rd && (!ld || equal(l, r))), true, nil
	case "in", "not in":
		found := false
		if ld && rd {
			switch t := r.(type) {
			case string:
				if s, ok := l.(string); ok {
					found = strings.Contains(t, s)
				}
			case []any:
				for _, item := range t {
					if item != nil && equal(l, item) {
						found = true
						break
					}
				}
			case map[string]any:
				if s, ok := l.(string); ok {
					_, found = t[s]
				}
			}
		}
		return found == (e.op == "in"), true, nil
	}
	// ordering: two numbers or two strings; anything else (including a missing variable) compares false
	if !ld || !rd {
		return false, true, nil
	}
	cmp, ok := 0, false
	if lf, lok := toFloat(l); lok {
		if rf, rok := toFloat(r); rok {
			ok = true
			switch {
			case lf < rf:
				cmp = -1
			case lf > rf:
				cmp = 1
			}
		}
	} else if ls, lok := l.(string); lok {
		if rs, rok := r.(string); rok {
			ok, cmp = true, strings.Compare(ls, rs)
		}
	}
	if !ok {
		return false, true, nil
	}
	switch e.op {
	case "<":
		return cmp < 0, true, nil
	case "<=":
		return cmp <= 0, true, nil
	case ">":
		return cmp > 0, true, nil
	}
	return cmp >= 0, true, nil
}

// equal compares two scalars; arrays and objects are never equal to anything.
func equal(a, b any) bool {
	if af, ok := toFloat(a); ok {
		bf, ok := toFloat(b)
		return ok && af == bf
	}
	switch t := a.(type) {
	case string:
		s, ok := b.(string)
		return ok && s == t
	case bool:
		s, ok := b.(bool)
		return ok && s == t
	}
	return false
}

// exprName names the variable an expression reads, for error messages ("user.name", "items[0]").
func exprName(e expr) string {
	switch t := e.(type) {
	case pathExpr:
		var b strings.Builder
		b.WriteString(t.root)
		for _, s := range t.segs {
			if s.isIdx {
				b.WriteByte('[')
				b.WriteString(strconv.Itoa(s.index))
				b.WriteByte(']')
			} else {
				b.WriteByte('.')
				b.WriteString(s.key)
			}
		}
		return clip(b.String())
	case defaultExpr:
		return exprName(t.inner)
	}
	return "(expression)"
}

// ---------- expression parser ----------

func (l *lexer) isOp(s string) bool    { return l.tok.kind == tOp && l.tok.s == s }
func (l *lexer) isIdent(s string) bool { return l.tok.kind == tIdent && l.tok.s == s }

func parseExpr(l *lexer, p *parser, depth int) (expr, error) {
	if depth > MaxExprDepth {
		return nil, limitErr("an expression is nested deeper than %d levels", MaxExprDepth)
	}
	left, err := parseAnd(l, p, depth)
	if err != nil {
		return nil, err
	}
	for l.isIdent("or") {
		l.next()
		right, err := parseAnd(l, p, depth)
		if err != nil {
			return nil, err
		}
		left = binExpr{op: "or", l: left, r: right}
	}
	if l.err != nil {
		return nil, l.err
	}
	return left, nil
}

func parseAnd(l *lexer, p *parser, depth int) (expr, error) {
	left, err := parseNot(l, p, depth)
	if err != nil {
		return nil, err
	}
	for l.isIdent("and") {
		l.next()
		right, err := parseNot(l, p, depth)
		if err != nil {
			return nil, err
		}
		left = binExpr{op: "and", l: left, r: right}
	}
	return left, nil
}

func parseNot(l *lexer, p *parser, depth int) (expr, error) {
	if l.isIdent("not") {
		if depth > MaxExprDepth {
			return nil, limitErr("an expression is nested deeper than %d levels", MaxExprDepth)
		}
		l.next()
		e, err := parseNot(l, p, depth+1)
		if err != nil {
			return nil, err
		}
		return notExpr{e}, nil
	}
	return parseCmp(l, p, depth)
}

func parseCmp(l *lexer, p *parser, depth int) (expr, error) {
	left, err := parsePrimary(l, p, depth)
	if err != nil {
		return nil, err
	}
	op := ""
	switch {
	case l.tok.kind == tOp && (l.tok.s == "==" || l.tok.s == "!=" || l.tok.s == "<" || l.tok.s == "<=" || l.tok.s == ">" || l.tok.s == ">="):
		op = l.tok.s
	case l.isIdent("in"):
		op = "in"
	case l.isIdent("not"):
		l.next()
		if !l.isIdent("in") {
			return nil, l.orErr(syntaxErr("expected 'in' after 'not'"))
		}
		op = "not in"
	case l.isIdent("is"):
		return nil, syntaxErr("'is' tests are not supported; compare with ==, or use the variable itself as the condition")
	case l.isIdent("if"):
		return nil, syntaxErr("inline 'x if cond else y' is not supported; use {%% if %%}")
	}
	if op == "" {
		return left, nil
	}
	l.next()
	right, err := parsePrimary(l, p, depth)
	if err != nil {
		return nil, err
	}
	return binExpr{op: op, l: left, r: right}, nil
}

func (l *lexer) orErr(e *Error) error {
	if l.err != nil {
		return l.err
	}
	return e
}

func parsePrimary(l *lexer, p *parser, depth int) (expr, error) {
	if l.err != nil {
		return nil, l.err
	}
	var e expr
	isPath := false
	switch l.tok.kind {
	case tStr:
		e = litExpr{l.tok.s}
		l.next()
	case tNum:
		e = litExpr{l.tok.num}
		l.next()
	case tIdent:
		switch l.tok.s {
		case "true", "True":
			e = litExpr{true}
			l.next()
		case "false", "False":
			e = litExpr{false}
			l.next()
		case "none", "None":
			e = litExpr{nil}
			l.next()
		default:
			if keyword(l.tok.s) {
				return nil, syntaxErr("unexpected '%s' in an expression", l.tok.s)
			}
			pe := pathExpr{root: l.tok.s}
			l.next()
			for {
				if l.isOp(".") {
					l.next()
					if l.tok.kind != tIdent {
						return nil, l.orErr(syntaxErr("expected a field name after '.'"))
					}
					pe.segs = append(pe.segs, seg{key: l.tok.s})
					l.next()
				} else if l.isOp("[") {
					l.next()
					switch {
					case l.tok.kind == tStr:
						pe.segs = append(pe.segs, seg{key: l.tok.s})
					case l.tok.kind == tNum && l.tok.num == float64(int(l.tok.num)) && l.tok.num > -1e6 && l.tok.num < 1e6:
						pe.segs = append(pe.segs, seg{index: int(l.tok.num), isIdx: true})
					default:
						return nil, l.orErr(syntaxErr("an index must be a whole number or a quoted field name"))
					}
					l.next()
					if !l.isOp("]") {
						return nil, l.orErr(syntaxErr("expected ']'"))
					}
					l.next()
				} else {
					break
				}
				if len(pe.segs) > MaxVariableDepth {
					return nil, limitErr("a variable path is deeper than %d levels", MaxVariableDepth)
				}
			}
			if l.isOp("(") {
				return nil, syntaxErr("function and method calls are not supported in prompt templates")
			}
			p.noteRoot(pe.root)
			e, isPath = pe, true
		}
	case tOp:
		if l.tok.s != "(" {
			return nil, syntaxErr("unexpected %s in an expression", l.tok.describe())
		}
		l.next()
		inner, err := parseExpr(l, p, depth+1)
		if err != nil {
			return nil, err
		}
		if !l.isOp(")") {
			return nil, l.orErr(syntaxErr("expected ')'"))
		}
		l.next()
		e = inner
	default:
		return nil, l.orErr(syntaxErr("an expression is missing"))
	}
	if !isPath && (l.isOp(".") || l.isOp("[")) {
		return nil, syntaxErr("fields and indexes can only be read from variables")
	}
	for l.isOp("|") {
		l.next()
		if l.tok.kind != tIdent {
			return nil, l.orErr(syntaxErr("expected a filter name after '|'"))
		}
		name := l.tok.s
		if name != "default" && name != "d" {
			return nil, syntaxErr("unsupported filter '%s' (the only filter is default)", clip(name))
		}
		l.next()
		if !l.isOp("(") {
			return nil, l.orErr(syntaxErr("default needs a value: default(\"text\")"))
		}
		l.next()
		var def litExpr
		switch {
		case l.tok.kind == tStr:
			def = litExpr{l.tok.s}
		case l.tok.kind == tNum:
			def = litExpr{l.tok.num}
		case l.isIdent("true"), l.isIdent("True"):
			def = litExpr{true}
		case l.isIdent("false"), l.isIdent("False"):
			def = litExpr{false}
		default:
			return nil, l.orErr(syntaxErr("the value of default must be a literal (a string, a number, true or false)"))
		}
		l.next()
		d := defaultExpr{inner: e, def: def}
		if l.isOp(",") {
			l.next()
			switch {
			case l.isIdent("true"), l.isIdent("True"):
				d.boolean = true
			case l.isIdent("false"), l.isIdent("False"):
			default:
				return nil, l.orErr(syntaxErr("the second argument of default must be true or false"))
			}
			l.next()
		}
		if !l.isOp(")") {
			return nil, l.orErr(syntaxErr("expected ')' after default(...)"))
		}
		l.next()
		e = d
	}
	if l.err != nil {
		return nil, l.err
	}
	return e, nil
}
