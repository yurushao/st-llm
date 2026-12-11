package rulelang

import (
	"strings"
	"unicode/utf8"
)

type parser struct {
	toks  []token
	i     int
	lim   Limits
	depth int
	inFn  bool
}

func (p *parser) tok() *token { return &p.toks[p.i] }

func (p *parser) next() *token {
	t := &p.toks[p.i]
	if p.i < len(p.toks)-1 {
		p.i++
	}
	return t
}

func (p *parser) failAt(t *token, format string, args ...any) { fail(t.line, t.col, format, args...) }

func tpos(t *token) pos { return pos{int32(t.line), int32(t.col)} }

func (p *parser) isOp(s string) bool { t := p.tok(); return t.kind == tOp && t.s == s }
func (p *parser) isKw(s string) bool { t := p.tok(); return t.kind == tKeyword && t.s == s }

func (p *parser) acceptOp(s string) bool {
	if p.isOp(s) {
		p.next()
		return true
	}
	return false
}

func (p *parser) acceptKw(s string) bool {
	if p.isKw(s) {
		p.next()
		return true
	}
	return false
}

func describe(t *token) string {
	switch t.kind {
	case tEOF:
		return "end of input"
	case tNewline:
		return "end of line"
	case tIndent:
		return "indent"
	case tDedent:
		return "dedent"
	case tString, tFString:
		return "string literal"
	case tInt, tFloat:
		return "number"
	}
	return "'" + t.s + "'"
}

func (p *parser) expectOp(s string) *token {
	if !p.isOp(s) {
		p.failAt(p.tok(), "expected '%s', found %s", s, describe(p.tok()))
	}
	return p.next()
}

func (p *parser) enter(t *token) {
	p.depth++
	if p.depth > p.lim.MaxDepth {
		p.failAt(t, "code is nested too deeply (limit %d)", p.lim.MaxDepth)
	}
}

func (p *parser) leave() { p.depth-- }

func checkIdent(t *token, what string) {
	if strings.HasPrefix(t.s, "_") && t.s != "_" {
		fail(t.line, t.col, "%s '%s' is not allowed: names starting with '_' are reserved", what, t.s)
	}
}

func (p *parser) expectName(what string) *token {
	t := p.tok()
	if t.kind != tName {
		p.failAt(t, "expected %s, found %s", what, describe(t))
	}
	checkIdent(t, what)
	return p.next()
}

// unsupported statement keywords and what to say about them.
var stmtRejects = map[string]string{
	"while":    "'while' loops are not supported (use 'for ... in range(n)')",
	"import":   "'import' is not supported: there are no modules",
	"from":     "'import' is not supported: there are no modules",
	"class":    "'class' definitions are not supported",
	"try":      "'try' statements are not supported",
	"with":     "'with' statements are not supported",
	"global":   "'global' is not supported",
	"nonlocal": "'nonlocal' is not supported",
	"del":      "'del' is not supported",
	"raise":    "'raise' is not supported (return block(...) instead)",
	"assert":   "'assert' is not supported",
	"yield":    "'yield' is not supported",
	"lambda":   "'lambda' is not supported",
	"await":    "'await' is not supported: stllm custom code has no network access and runs synchronously",
	"except":   "'try' statements are not supported",
	"finally":  "'try' statements are not supported",
}

func (p *parser) parseModule() *module {
	m := &module{}
	for {
		t := p.tok()
		switch {
		case t.kind == tEOF:
			return m
		case t.kind == tNewline:
			p.next()
		case t.kind == tIndent:
			p.failAt(t, "unexpected indent")
		case t.kind == tOp && t.s == "@":
			p.failAt(t, "decorators are not supported")
		case t.kind == tKeyword && (t.s == "def" || t.s == "async"):
			m.funcs = append(m.funcs, p.parseDef())
		default:
			m.stmts = p.parseStmt(m.stmts)
		}
	}
}

func (p *parser) parseDef() *funcDef {
	t := p.next()
	if t.s == "async" {
		if !p.isKw("def") {
			p.failAt(p.tok(), "'async' is only supported in 'async def'")
		}
		p.next()
	}
	nt := p.expectName("function name")
	fn := &funcDef{pos: tpos(t), name: nt.s}
	p.expectOp("(")
	seen := map[string]bool{}
	for !p.isOp(")") {
		pt := p.tok()
		if pt.kind == tOp && (pt.s == "*" || pt.s == "**" || pt.s == "/") {
			p.failAt(pt, "star-args and positional-only/keyword-only markers are not supported in function definitions")
		}
		pn := p.expectName("parameter name")
		if seen[pn.s] {
			p.failAt(pn, "duplicate parameter '%s'", pn.s)
		}
		seen[pn.s] = true
		fn.params = append(fn.params, pn.s)
		if p.acceptOp(":") {
			p.skipAnnotation(",", ")", "=")
		}
		if p.isOp("=") {
			p.failAt(p.tok(), "default parameter values are not supported")
		}
		if !p.acceptOp(",") {
			break
		}
	}
	p.expectOp(")")
	if p.acceptOp("->") {
		p.skipAnnotation(":")
	}
	p.expectOp(":")
	p.inFn = true
	fn.body = p.parseBlock(t)
	p.inFn = false
	return fn
}

// skipAnnotation discards a type annotation (annotations are never evaluated): tokens up to one of
// stops outside brackets.
func (p *parser) skipAnnotation(stops ...string) {
	depth := 0
	start := p.tok()
	for n := 0; ; n++ {
		t := p.tok()
		if t.kind == tEOF || t.kind == tNewline || t.kind == tIndent || t.kind == tDedent {
			p.failAt(t, "unexpected %s in annotation", describe(t))
		}
		if t.kind == tOp {
			if depth == 0 {
				for _, s := range stops {
					if t.s == s {
						if n == 0 {
							p.failAt(start, "expected an annotation")
						}
						return
					}
				}
			}
			switch t.s {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				depth--
			}
		}
		p.next()
	}
}

// parseBlock parses the suite after ':'.
func (p *parser) parseBlock(head *token) []stmt {
	p.enter(head)
	defer p.leave()
	var body []stmt
	if p.tok().kind != tNewline {
		return p.parseSimpleLine(body)
	}
	p.next()
	if p.tok().kind != tIndent {
		p.failAt(p.tok(), "expected an indented block")
	}
	p.next()
	for p.tok().kind != tDedent && p.tok().kind != tEOF {
		if p.tok().kind == tNewline {
			p.next()
			continue
		}
		body = p.parseStmt(body)
	}
	p.next()
	return body
}

func (p *parser) parseStmt(out []stmt) []stmt {
	t := p.tok()
	if t.kind == tIndent {
		p.failAt(t, "unexpected indent")
	}
	if t.kind == tOp && t.s == "@" {
		p.failAt(t, "decorators are not supported")
	}
	if t.kind == tKeyword {
		switch t.s {
		case "if":
			return append(out, p.parseIf())
		case "for":
			return append(out, p.parseFor())
		case "def":
			p.failAt(t, "nested function definitions are not supported")
		case "async":
			nt := &p.toks[min(p.i+1, len(p.toks)-1)]
			if nt.kind == tKeyword && nt.s == "def" {
				p.failAt(t, "nested function definitions are not supported")
			}
			p.failAt(t, "'async for' / 'async with' are not supported")
		case "else", "elif":
			p.failAt(t, "'%s' without a matching 'if'", t.s)
		}
	}
	return p.parseSimpleLine(out)
}

// parseSimpleLine parses `simple (';' simple)* [';'] NEWLINE`.
func (p *parser) parseSimpleLine(out []stmt) []stmt {
	for {
		out = append(out, p.parseSimple())
		if p.acceptOp(";") {
			if p.tok().kind == tNewline || p.tok().kind == tEOF {
				break
			}
			continue
		}
		break
	}
	t := p.tok()
	if t.kind != tNewline && t.kind != tEOF {
		if t.kind == tKeyword {
			if msg, ok := stmtRejects[t.s]; ok {
				p.failAt(t, "%s", msg)
			}
		}
		p.failAt(t, "unexpected %s", describe(t))
	}
	p.next()
	return out
}

var augOps = map[string]binOp{"+=": opAdd, "-=": opSub, "*=": opMul, "/=": opDiv, "//=": opFloorDiv, "%=": opMod, "**=": opPow}

func (p *parser) parseSimple() stmt {
	t := p.tok()
	if t.kind == tKeyword {
		switch t.s {
		case "pass":
			p.next()
			return &passStmt{tpos(t)}
		case "break":
			p.next()
			return &breakStmt{tpos(t)}
		case "continue":
			p.next()
			return &continueStmt{tpos(t)}
		case "return":
			p.next()
			if !p.inFn {
				p.failAt(t, "'return' outside function")
			}
			r := &returnStmt{pos: tpos(t)}
			if nt := p.tok(); nt.kind != tNewline && nt.kind != tEOF && !(nt.kind == tOp && nt.s == ";") {
				r.x = p.parseTestList()
			}
			return r
		case "if", "for", "def", "async":
			p.failAt(t, "compound statement '%s' is not allowed here", t.s)
		}
		if msg, ok := stmtRejects[t.s]; ok {
			p.failAt(t, "%s", msg)
		}
	}
	x := p.parseTestList()
	nt := p.tok()
	if nt.kind == tOp {
		switch nt.s {
		case "=":
			p.next()
			tg := p.toTarget(x, true)
			v := p.parseTestList()
			if p.isOp("=") {
				p.failAt(p.tok(), "chained assignment (a = b = c) is not supported")
			}
			return &assignStmt{pos: tpos(t), target: tg, value: v}
		case ":":
			p.failAt(nt, "annotated assignments are not supported")
		case ":=":
			p.failAt(nt, "assignment expressions (':=') are not supported")
		case "&=", "|=", "^=", ">>=", "<<=", "@=":
			p.failAt(nt, "operator '%s' is not supported", nt.s)
		}
		if op, ok := augOps[nt.s]; ok {
			p.next()
			tg := p.toTarget(x, true)
			if _, isTuple := tg.(*tupleTarget); isTuple {
				p.failAt(nt, "augmented assignment to a tuple is not possible")
			}
			return &augStmt{pos: tpos(t), target: tg, op: op, value: p.parseTestList()}
		}
	}
	return &exprStmt{pos: tpos(t), x: x}
}

// toTarget converts a parsed expression into an assignment target.
func (p *parser) toTarget(x expr, allowIndex bool) target {
	switch e := x.(type) {
	case *nameExpr:
		return e
	case *tupleExpr:
		tt := &tupleTarget{pos: e.pos}
		for _, el := range e.elts {
			tt.elts = append(tt.elts, p.toTarget(el, allowIndex))
		}
		return tt
	case *listExpr:
		tt := &tupleTarget{pos: e.pos}
		for _, el := range e.elts {
			tt.elts = append(tt.elts, p.toTarget(el, allowIndex))
		}
		return tt
	case *indexExpr:
		if allowIndex {
			return e
		}
	case *sliceExpr:
		fail(int(e.line), int(e.col), "slice assignment is not supported")
	case *constExpr:
		fail(int(e.line), int(e.col), "cannot assign to a literal")
	}
	ps := x.at()
	fail(int(ps.line), int(ps.col), "cannot assign to this expression (only names and subscripts are assignable)")
	return nil
}

func (p *parser) parseIf() stmt {
	t := p.next()
	s := &ifStmt{pos: tpos(t)}
	for {
		cond := p.parseNamedTest()
		p.expectOp(":")
		s.conds = append(s.conds, cond)
		s.bodies = append(s.bodies, p.parseBlock(t))
		if p.isKw("elif") {
			t = p.next()
			continue
		}
		if p.isKw("else") {
			et := p.next()
			p.expectOp(":")
			s.els = p.parseBlock(et)
		}
		return s
	}
}

func (p *parser) parseNamedTest() expr {
	x := p.parseTest()
	if p.isOp(":=") {
		p.failAt(p.tok(), "assignment expressions (':=') are not supported")
	}
	return x
}

func (p *parser) parseFor() stmt {
	t := p.next()
	s := &forStmt{pos: tpos(t)}
	s.target = p.parseTargetList()
	if !p.acceptKw("in") {
		p.failAt(p.tok(), "expected 'in', found %s", describe(p.tok()))
	}
	s.iter = p.parseTestList()
	p.expectOp(":")
	s.body = p.parseBlock(t)
	if p.isKw("else") {
		p.failAt(p.tok(), "'for ... else' is not supported")
	}
	return s
}

// parseTargetList parses the target of a for loop or comprehension: NAME | targets separated by commas,
// optionally parenthesised.
func (p *parser) parseTargetList() target {
	first := p.parseTarget()
	if !p.isOp(",") {
		return first
	}
	tt := &tupleTarget{pos: first.at(), elts: []target{first}}
	for p.acceptOp(",") {
		if p.isKw("in") {
			break
		}
		tt.elts = append(tt.elts, p.parseTarget())
	}
	return tt
}

func (p *parser) parseTarget() target {
	t := p.tok()
	if t.kind == tOp && (t.s == "(" || t.s == "[") {
		p.enter(t)
		defer p.leave()
		p.next()
		closer := map[string]string{"(": ")", "[": "]"}[t.s]
		tt := &tupleTarget{pos: tpos(t)}
		single := true
		for !p.isOp(closer) {
			tt.elts = append(tt.elts, p.parseTarget())
			if !p.acceptOp(",") {
				break
			}
			single = false
		}
		p.expectOp(closer)
		if single && len(tt.elts) == 1 && t.s == "(" {
			return tt.elts[0]
		}
		return tt
	}
	if t.kind == tOp && t.s == "*" {
		p.failAt(t, "starred assignment targets are not supported")
	}
	nt := p.expectName("loop variable name")
	if p.isOp(".") || p.isOp("[") {
		p.failAt(p.tok(), "loop targets must be plain names")
	}
	return &nameExpr{pos: tpos(nt), name: nt.s}
}

// ---- expressions ----

// parseTestList parses `test (',' test)* [',']`; a comma makes a tuple.
func (p *parser) parseTestList() expr {
	t := p.tok()
	first := p.parseTestOrStar()
	if !p.isOp(",") {
		return first
	}
	tu := &tupleExpr{pos: tpos(t), elts: []expr{first}}
	for p.acceptOp(",") {
		nt := p.tok()
		if nt.kind == tNewline || nt.kind == tEOF || nt.kind == tOp && (nt.s == "=" || nt.s == ")" || nt.s == "]" || nt.s == "}" || nt.s == ";" || nt.s == ":") {
			break
		}
		tu.elts = append(tu.elts, p.parseTestOrStar())
	}
	return tu
}

func (p *parser) parseTestOrStar() expr {
	if t := p.tok(); t.kind == tOp && (t.s == "*" || t.s == "**") {
		p.failAt(t, "star-expressions (unpacking with '*') are not supported")
	}
	return p.parseTest()
}

func (p *parser) parseTest() expr {
	t := p.tok()
	p.enter(t)
	defer p.leave()
	if t.kind == tKeyword && t.s == "lambda" {
		p.failAt(t, "%s", stmtRejects["lambda"])
	}
	x := p.parseOr()
	if p.isKw("if") {
		p.next()
		cond := p.parseOr()
		if !p.acceptKw("else") {
			p.failAt(p.tok(), "expected 'else' in conditional expression, found %s", describe(p.tok()))
		}
		els := p.parseTest()
		return &condExpr{pos: tpos(t), cond: cond, then: x, els: els}
	}
	return x
}

func (p *parser) parseOr() expr {
	t := p.tok()
	x := p.parseAnd()
	if !p.isKw("or") {
		return x
	}
	b := &boolExpr{pos: tpos(t), xs: []expr{x}}
	for p.acceptKw("or") {
		b.xs = append(b.xs, p.parseAnd())
	}
	return b
}

func (p *parser) parseAnd() expr {
	t := p.tok()
	x := p.parseNot()
	if !p.isKw("and") {
		return x
	}
	b := &boolExpr{pos: tpos(t), and: true, xs: []expr{x}}
	for p.acceptKw("and") {
		b.xs = append(b.xs, p.parseNot())
	}
	return b
}

func (p *parser) parseNot() expr {
	t := p.tok()
	if t.kind == tKeyword && t.s == "not" {
		p.enter(t)
		defer p.leave()
		p.next()
		return &unaryExpr{pos: tpos(t), op: "not", x: p.parseNot()}
	}
	return p.parseComparison()
}

var cmpOps = map[string]cmpOp{"==": cmpEq, "!=": cmpNe, "<": cmpLt, "<=": cmpLe, ">": cmpGt, ">=": cmpGe}

func (p *parser) parseComparison() expr {
	t := p.tok()
	x := p.parseArith()
	var c *cmpExpr
	for {
		nt := p.tok()
		var op cmpOp
		switch {
		case nt.kind == tOp:
			o, ok := cmpOps[nt.s]
			if !ok {
				switch nt.s {
				case "|", "&", "^", "<<", ">>", "~", "@":
					p.failAt(nt, "operator '%s' is not supported", nt.s)
				}
				if c != nil {
					return c
				}
				return x
			}
			op = o
			p.next()
		case nt.kind == tKeyword && nt.s == "in":
			op = cmpIn
			p.next()
		case nt.kind == tKeyword && nt.s == "not":
			p.next()
			if !p.acceptKw("in") {
				p.failAt(p.tok(), "expected 'in' after 'not', found %s", describe(p.tok()))
			}
			op = cmpNotIn
		case nt.kind == tKeyword && nt.s == "is":
			p.next()
			op = cmpIs
			if p.acceptKw("not") {
				op = cmpIsNot
			}
		default:
			if c != nil {
				return c
			}
			return x
		}
		if c == nil {
			c = &cmpExpr{pos: tpos(t), first: x}
		}
		c.ops = append(c.ops, op)
		c.rest = append(c.rest, p.parseArith())
	}
}

func (p *parser) parseArith() expr {
	t := p.tok()
	x := p.parseTerm()
	var c *chainExpr
	for {
		nt := p.tok()
		if nt.kind != tOp || nt.s != "+" && nt.s != "-" {
			break
		}
		p.next()
		if c == nil {
			c = &chainExpr{pos: tpos(t), first: x}
		}
		op := opAdd
		if nt.s == "-" {
			op = opSub
		}
		c.ops = append(c.ops, op)
		c.rest = append(c.rest, p.parseTerm())
	}
	if c != nil {
		return c
	}
	return x
}

var termOps = map[string]binOp{"*": opMul, "/": opDiv, "//": opFloorDiv, "%": opMod}

func (p *parser) parseTerm() expr {
	t := p.tok()
	x := p.parseFactor()
	var c *chainExpr
	for {
		nt := p.tok()
		if nt.kind != tOp {
			break
		}
		op, ok := termOps[nt.s]
		if !ok {
			break
		}
		p.next()
		if c == nil {
			c = &chainExpr{pos: tpos(t), first: x}
		}
		c.ops = append(c.ops, op)
		c.rest = append(c.rest, p.parseFactor())
	}
	if c != nil {
		return c
	}
	return x
}

func (p *parser) parseFactor() expr {
	t := p.tok()
	if t.kind == tOp {
		switch t.s {
		case "-", "+":
			p.enter(t)
			defer p.leave()
			p.next()
			x := p.parseFactor()
			if c, ok := x.(*constExpr); ok && t.s == "-" {
				// Fold negative numeric literals (also makes -9223372036854775808 unreachable, as in int64).
				switch v := c.v.(type) {
				case int64:
					return &constExpr{pos: tpos(t), v: -v}
				case float64:
					return &constExpr{pos: tpos(t), v: -v}
				}
			}
			return &unaryExpr{pos: tpos(t), op: t.s, x: x}
		case "~":
			p.failAt(t, "operator '~' is not supported")
		}
	}
	return p.parsePower()
}

func (p *parser) parsePower() expr {
	t := p.tok()
	x := p.parsePrimary()
	if p.isOp("**") {
		p.enter(p.tok())
		defer p.leave()
		p.next()
		y := p.parseFactor()
		return &powExpr{pos: tpos(t), x: x, y: y}
	}
	return x
}

func (p *parser) parsePrimary() expr {
	t := p.tok()
	if t.kind == tKeyword && t.s == "await" {
		p.failAt(t, "%s", stmtRejects["await"])
	}
	x := p.parseAtom()
	trailers := 0
	for {
		nt := p.tok()
		if nt.kind != tOp {
			return x
		}
		switch nt.s {
		case "(":
			n, ok := x.(*nameExpr)
			if !ok {
				p.failAt(nt, "only named functions and whitelisted methods can be called")
			}
			p.next()
			x = &callExpr{pos: n.pos, name: n.name, args: p.parseArgs()}
		case ".":
			p.next()
			at := p.tok()
			if at.kind != tName {
				p.failAt(at, "expected a method name after '.', found %s", describe(at))
			}
			if strings.HasPrefix(at.s, "_") {
				p.failAt(at, "access to attribute '%s' is not allowed: names starting with '_' are reserved", at.s)
			}
			p.next()
			if !p.isOp("(") {
				p.failAt(at, "attribute access '.%s' is not supported (only calls of whitelisted methods are)", at.s)
			}
			p.next()
			x = &methodExpr{pos: tpos(at), recv: x, name: at.s, args: p.parseArgs()}
		case "[":
			p.next()
			x = p.parseSubscript(x, nt)
		default:
			return x
		}
		trailers++
		if p.depth+trailers > p.lim.MaxDepth {
			p.failAt(nt, "code is nested too deeply (limit %d)", p.lim.MaxDepth)
		}
	}
}

func (p *parser) parseSubscript(x expr, open *token) expr {
	var lo, hi, step expr
	isSlice := false
	if !p.isOp(":") {
		lo = p.parseTest()
	}
	if p.acceptOp(":") {
		isSlice = true
		if !p.isOp(":") && !p.isOp("]") {
			hi = p.parseTest()
		}
		if p.acceptOp(":") {
			if !p.isOp("]") {
				step = p.parseTest()
			}
		}
	}
	if p.isOp(",") {
		p.failAt(p.tok(), "tuple subscripts are not supported")
	}
	p.expectOp("]")
	if isSlice {
		return &sliceExpr{pos: tpos(open), x: x, lo: lo, hi: hi, step: step}
	}
	return &indexExpr{pos: tpos(open), x: x, idx: lo}
}

// parseArgs parses call arguments after '(' through ')'.
func (p *parser) parseArgs() []callArg {
	var args []callArg
	kw := false
	for !p.isOp(")") {
		t := p.tok()
		if t.kind == tOp && (t.s == "*" || t.s == "**") {
			p.failAt(t, "star-args ('*args' / '**kwargs') are not supported")
		}
		if t.kind == tName && p.toks[min(p.i+1, len(p.toks)-1)].kind == tOp && p.toks[min(p.i+1, len(p.toks)-1)].s == "=" {
			checkIdent(t, "keyword argument")
			p.next()
			p.next()
			for _, a := range args {
				if a.name == t.s {
					p.failAt(t, "keyword argument '%s' repeated", t.s)
				}
			}
			args = append(args, callArg{name: t.s, x: p.parseTest(), pos: tpos(t)})
			kw = true
		} else {
			if kw {
				p.failAt(t, "positional argument follows keyword argument")
			}
			x := p.parseTest()
			if p.isKw("for") || p.isKw("async") {
				if len(args) > 0 {
					p.failAt(p.tok(), "a generator expression must be the only argument")
				}
				g := p.parseComp(t, compGen, x, nil)
				if !p.isOp(")") {
					p.failAt(p.tok(), "a generator expression must be the only argument")
				}
				args = append(args, callArg{x: g, pos: tpos(t)})
				break
			}
			if p.isOp(":=") {
				p.failAt(p.tok(), "assignment expressions (':=') are not supported")
			}
			args = append(args, callArg{x: x, pos: tpos(t)})
		}
		if !p.acceptOp(",") {
			break
		}
	}
	p.expectOp(")")
	return args
}

// parseComp parses the `for ... in ... [if ...]` clauses of a comprehension whose element is parsed.
func (p *parser) parseComp(t *token, kind uint8, elt, val expr) expr {
	c := &compExpr{pos: tpos(t), kind: kind, elt: elt, val: val}
	for {
		ft := p.tok()
		if ft.kind == tKeyword && ft.s == "async" {
			p.failAt(ft, "asynchronous comprehensions are not supported")
		}
		if !p.acceptKw("for") {
			break
		}
		cl := compClause{target: p.parseTargetList()}
		if !p.acceptKw("in") {
			p.failAt(p.tok(), "expected 'in', found %s", describe(p.tok()))
		}
		cl.iter = p.parseOr()
		for p.acceptKw("if") {
			cl.conds = append(cl.conds, p.parseOr())
		}
		c.clauses = append(c.clauses, cl)
		if len(c.clauses) > 8 {
			p.failAt(ft, "too many 'for' clauses in a comprehension")
		}
	}
	return c
}

func (p *parser) parseAtom() expr {
	t := p.tok()
	switch t.kind {
	case tName:
		checkIdent(t, "name")
		p.next()
		return &nameExpr{pos: tpos(t), name: t.s}
	case tInt:
		p.next()
		return &constExpr{pos: tpos(t), v: t.i}
	case tFloat:
		p.next()
		return &constExpr{pos: tpos(t), v: t.f}
	case tString, tFString:
		return p.parseStrings()
	case tKeyword:
		switch t.s {
		case "True":
			p.next()
			return &constExpr{pos: tpos(t), v: true}
		case "False":
			p.next()
			return &constExpr{pos: tpos(t), v: false}
		case "None":
			p.next()
			return &constExpr{pos: tpos(t), v: nil}
		}
		if msg, ok := stmtRejects[t.s]; ok {
			p.failAt(t, "%s", msg)
		}
		p.failAt(t, "unexpected keyword '%s'", t.s)
	case tOp:
		switch t.s {
		case "(":
			p.next()
			if p.acceptOp(")") {
				return &tupleExpr{pos: tpos(t)}
			}
			if p.isKw("yield") {
				p.failAt(p.tok(), "%s", stmtRejects["yield"])
			}
			x := p.parseTestOrStar()
			if p.isKw("for") || p.isKw("async") {
				p.failAt(p.tok(), "generator expressions are only supported as the sole argument of a call (e.g. any(x for x in xs)); use a list comprehension")
			}
			if p.isOp(":=") {
				p.failAt(p.tok(), "assignment expressions (':=') are not supported")
			}
			if p.isOp(",") {
				tu := &tupleExpr{pos: tpos(t), elts: []expr{x}}
				for p.acceptOp(",") {
					if p.isOp(")") {
						break
					}
					tu.elts = append(tu.elts, p.parseTestOrStar())
				}
				x = tu
			}
			p.expectOp(")")
			return x
		case "[":
			p.next()
			l := &listExpr{pos: tpos(t)}
			if p.acceptOp("]") {
				return l
			}
			first := p.parseTestOrStar()
			if p.isKw("for") || p.isKw("async") {
				c := p.parseComp(t, compList, first, nil)
				p.expectOp("]")
				return c
			}
			l.elts = append(l.elts, first)
			for p.acceptOp(",") {
				if p.isOp("]") {
					break
				}
				l.elts = append(l.elts, p.parseTestOrStar())
			}
			p.expectOp("]")
			return l
		case "{":
			p.next()
			d := &dictExpr{pos: tpos(t)}
			if p.acceptOp("}") {
				return d
			}
			for {
				if p.isOp("**") {
					p.failAt(p.tok(), "dict unpacking ('**') is not supported")
				}
				k := p.parseTestOrStar()
				if !p.isOp(":") {
					p.failAt(t, "set literals and set comprehensions are not supported")
				}
				p.next()
				v := p.parseTest()
				if len(d.keys) == 0 && (p.isKw("for") || p.isKw("async")) {
					c := p.parseComp(t, compDict, k, v)
					p.expectOp("}")
					return c
				}
				d.keys = append(d.keys, k)
				d.vals = append(d.vals, v)
				if !p.acceptOp(",") || p.isOp("}") {
					break
				}
			}
			p.expectOp("}")
			return d
		case "...":
			p.failAt(t, "'...' is not supported")
		}
	}
	p.failAt(t, "unexpected %s", describe(t))
	return nil
}

// parseStrings parses one or more adjacent string literals (implicit concatenation), f-strings included.
func (p *parser) parseStrings() expr {
	t := p.tok()
	var parts []fstrPart
	isF := false
	for p.tok().kind == tString || p.tok().kind == tFString {
		st := p.next()
		if st.kind == tString {
			parts = append(parts, fstrPart{lit: st.s})
			continue
		}
		isF = true
		parts = p.parseFString(st, parts)
	}
	if !isF {
		if len(parts) == 1 {
			return &constExpr{pos: tpos(t), v: parts[0].lit}
		}
		var b strings.Builder
		for _, pt := range parts {
			b.WriteString(pt.lit)
		}
		return &constExpr{pos: tpos(t), v: b.String()}
	}
	// Merge adjacent literal parts.
	var merged []fstrPart
	for _, pt := range parts {
		if pt.x == nil && len(merged) > 0 && merged[len(merged)-1].x == nil {
			merged[len(merged)-1].lit += pt.lit
			continue
		}
		if pt.x == nil && pt.lit == "" {
			continue
		}
		merged = append(merged, pt)
	}
	return &fstrExpr{pos: tpos(t), parts: merged}
}

// parseFString splits the body of an f-string into literal parts and replacement fields.
func (p *parser) parseFString(st *token, parts []fstrPart) []fstrPart {
	p.enter(st)
	defer p.leave()
	body := st.s
	lit := func(s string) {
		v, msg := unescape(s, st.raw)
		if msg != "" {
			p.failAt(st, "%s", msg)
		}
		parts = append(parts, fstrPart{lit: v})
	}
	start := 0
	for i := 0; i < len(body); {
		switch body[i] {
		case '{':
			if i+1 < len(body) && body[i+1] == '{' {
				lit(body[start : i+1])
				i += 2
				start = i
				continue
			}
			lit(body[start:i])
			end, exprEnd, conv := scanField(body, i+1)
			if end < 0 {
				p.failAt(st, "f-string: %s", conv)
			}
			src := body[i+1 : exprEnd]
			if strings.TrimSpace(src) == "" {
				p.failAt(st, "f-string: empty expression not allowed")
			}
			// Position of the field: exact for single-line f-strings.
			line, col := st.line, int(st.i)+utf8.RuneCountInString(body[:i+1])
			if nl := strings.Count(body[:i+1], "\n"); nl > 0 {
				line += nl
				col = utf8.RuneCountInString(body[strings.LastIndexByte(body[:i+1], '\n')+1:i+1]) + 1
			}
			sub := &parser{toks: lexExpr(src, line, col), lim: p.lim, depth: p.depth, inFn: p.inFn}
			x := sub.parseTestList()
			if sub.tok().kind != tEOF {
				sub.failAt(sub.tok(), "f-string: unexpected %s", describe(sub.tok()))
			}
			parts = append(parts, fstrPart{x: x, repr: conv == "r"})
			i = end + 1
			start = i
		case '}':
			if i+1 < len(body) && body[i+1] == '}' {
				lit(body[start : i+1])
				i += 2
				start = i
				continue
			}
			p.failAt(st, "f-string: single '}' is not allowed")
		default:
			i++
		}
	}
	lit(body[start:])
	return parts
}

// scanField scans a replacement field starting after '{'. It returns the index of the closing '}', the
// end of the expression text and the conversion ("", "r" or "s"); end < 0 reports an error in conv.
func scanField(body string, i int) (end, exprEnd int, conv string) {
	depth := 0
	j := i
	for j < len(body) {
		c := body[j]
		switch {
		case c == '\'' || c == '"':
			// Skip a nested string literal.
			q := c
			triple := strings.HasPrefix(body[j:], string([]byte{q, q, q}))
			k := j + 1
			if triple {
				k = j + 3
			}
			for {
				if k >= len(body) {
					return -1, 0, "unterminated string in expression"
				}
				if body[k] == '\\' {
					k += 2
					continue
				}
				if body[k] == q && (!triple || strings.HasPrefix(body[k:], string([]byte{q, q, q}))) {
					break
				}
				k++
			}
			if triple {
				k += 2
			}
			j = k + 1
			continue
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']':
			depth--
		case c == '}':
			if depth == 0 {
				return j, j, ""
			}
			depth--
		case c == '!' && depth == 0 && !(j+1 < len(body) && body[j+1] == '='):
			exprEnd = j
			k := j + 1
			if k+1 < len(body) && (body[k] == 'r' || body[k] == 's') && body[k+1] == '}' {
				return k + 1, exprEnd, string(body[k])
			}
			if k+1 < len(body) && body[k] == 'a' {
				return -1, 0, "conversion '!a' is not supported"
			}
			if k+1 < len(body) && (body[k] == 'r' || body[k] == 's') && body[k+1] == ':' {
				return -1, 0, "format specifications are not supported"
			}
			return -1, 0, "invalid conversion character (expected '!r' or '!s')"
		case c == ':' && depth == 0:
			return -1, 0, "format specifications are not supported (use str() and string operations)"
		case c == '=' && depth == 0:
			// `{x=}` debug specifier: '=' directly before the end, not part of ==, !=, <=, >=.
			prev := byte(0)
			if j > i {
				prev = body[j-1]
			}
			rest := strings.TrimLeft(body[j+1:], " ")
			if prev != '=' && prev != '!' && prev != '<' && prev != '>' && (strings.HasPrefix(rest, "}") || strings.HasPrefix(rest, "!") || strings.HasPrefix(rest, ":")) {
				return -1, 0, "the '=' debug specifier is not supported"
			}
		case c == '\\':
			return -1, 0, "backslash is not allowed in an f-string expression"
		}
		j++
	}
	return -1, 0, "expecting '}'"
}
