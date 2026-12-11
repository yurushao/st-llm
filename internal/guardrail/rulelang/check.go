package rulelang

import (
	"sort"
	"strings"
)

type varInfo struct {
	slot  int
	binds int     // number of binding sites
	str   *string // the string literal assigned, when binds == 1 and the site is `name = "literal"`
}

type scope struct {
	fn    *funcDef // nil at module level
	vars  map[string]*varInfo
	comps []map[string]int
	nslot int
	loops int
	// module level: names assigned so far
	defined map[string]bool
}

type checker struct {
	lim     Limits
	static  bool // compile literal regex patterns now
	funcs   map[string]*funcDef
	globals *scope
	cur     *funcDef
	iterCtx expr // the expression about to be iterated (where enumerate() is allowed)
	// regex prewarming
	candidates []string
	candSeen   map[string]bool
	combos     map[reKey]bool
}

func failPos(p pos, format string, args ...any) { fail(int(p.line), int(p.col), format, args...) }

func check(mod *module, lim Limits, static bool) *Program {
	c := &checker{lim: lim, static: static, funcs: map[string]*funcDef{}, candSeen: map[string]bool{}, combos: map[reKey]bool{}}
	prog := &Program{lim: lim}
	for i, fn := range mod.funcs {
		if _, dup := c.funcs[fn.name]; dup {
			failPos(fn.pos, "function '%s' is defined more than once", fn.name)
		}
		if _, isBuiltin := builtins[fn.name]; isBuiltin {
			failPos(fn.pos, "function name '%s' conflicts with a built-in function", fn.name)
		}
		if msg := rejectedName(fn.name); msg != "" {
			failPos(fn.pos, "function name '%s' is reserved", fn.name)
		}
		fn.index = i
		c.funcs[fn.name] = fn
	}
	entry := c.funcs["apply_guardrail"]
	if entry == nil {
		fail(1, 1, "custom code must define 'apply_guardrail(inputs, request_data, input_type)'")
	}
	if len(entry.params) != 3 {
		failPos(entry.pos, "apply_guardrail must take exactly 3 parameters (inputs, request_data, input_type), found %d", len(entry.params))
	}

	// Module level: constant assignments only.
	g := &scope{vars: map[string]*varInfo{}, defined: map[string]bool{}}
	c.globals = g
	for _, s := range mod.stmts {
		switch st := s.(type) {
		case *assignStmt:
			n, ok := st.target.(*nameExpr)
			if !ok {
				failPos(st.pos, "only simple assignments (NAME = value) are allowed at module level")
			}
			if _, isFn := c.funcs[n.name]; isFn {
				failPos(n.pos, "'%s' is both a function and a variable", n.name)
			}
			declare(g, n.name, st.value)
		case *exprStmt:
			if k, ok := st.x.(*constExpr); ok {
				if _, isStr := k.v.(string); isStr {
					continue // docstring
				}
			}
			failPos(st.pos, "only function definitions and simple assignments are allowed at module level")
		case *passStmt:
		default:
			failPos(s.at(), "only function definitions and simple assignments are allowed at module level")
		}
	}
	for _, s := range mod.stmts {
		st, ok := s.(*assignStmt)
		if !ok {
			continue
		}
		c.expr(st.value, g)
		n := st.target.(*nameExpr)
		n.kind, n.slot = nameGlobal, g.vars[n.name].slot
		g.defined[n.name] = true
		prog.init = append(prog.init, st)
	}

	for _, fn := range mod.funcs {
		c.cur = fn
		sc := &scope{fn: fn, vars: map[string]*varInfo{}}
		for _, p := range fn.params {
			declare(sc, p, nil)
			sc.vars[p].binds = 2 // parameters are never constants
		}
		collect(fn.body, sc)
		c.block(fn.body, sc)
		fn.nslots = sc.nslot
	}
	c.cur = nil
	c.checkRecursion(mod.funcs)

	prog.funcs = mod.funcs
	prog.entry = entry
	prog.nglobals = g.nslot
	prog.prewarm = c.prewarmRegexes()
	return prog
}

func declare(sc *scope, name string, value expr) {
	v := sc.vars[name]
	if v == nil {
		v = &varInfo{slot: sc.nslot}
		sc.nslot++
		sc.vars[name] = v
	}
	v.binds++
	v.str = nil
	if v.binds == 1 && value != nil {
		if k, ok := value.(*constExpr); ok {
			if s, isStr := k.v.(string); isStr {
				v.str = &s
			}
		}
	}
}

func declareTarget(sc *scope, t target, value expr) {
	switch x := t.(type) {
	case *nameExpr:
		declare(sc, x.name, value)
	case *tupleTarget:
		for _, e := range x.elts {
			declareTarget(sc, e, nil)
		}
	}
}

// collect declares every name bound anywhere in the function body (Python's local-variable rule).
func collect(body []stmt, sc *scope) {
	for _, s := range body {
		switch st := s.(type) {
		case *assignStmt:
			declareTarget(sc, st.target, st.value)
		case *augStmt:
			if n, ok := st.target.(*nameExpr); ok {
				declare(sc, n.name, nil)
				sc.vars[n.name].binds++
			}
		case *forStmt:
			declareTarget(sc, st.target, nil)
			markLoopVars(sc, st.target)
			collect(st.body, sc)
		case *ifStmt:
			for _, b := range st.bodies {
				collect(b, sc)
			}
			collect(st.els, sc)
		}
	}
}

func markLoopVars(sc *scope, t target) {
	switch x := t.(type) {
	case *nameExpr:
		sc.vars[x.name].binds++
	case *tupleTarget:
		for _, e := range x.elts {
			markLoopVars(sc, e)
		}
	}
}

func (c *checker) block(body []stmt, sc *scope) {
	for _, s := range body {
		c.stmt(s, sc)
	}
}

func (c *checker) stmt(s stmt, sc *scope) {
	switch st := s.(type) {
	case *assignStmt:
		c.expr(st.value, sc)
		c.target(st.target, sc)
	case *augStmt:
		c.expr(st.value, sc)
		c.target(st.target, sc)
	case *exprStmt:
		c.expr(st.x, sc)
	case *ifStmt:
		for i, cond := range st.conds {
			c.expr(cond, sc)
			c.block(st.bodies[i], sc)
		}
		c.block(st.els, sc)
	case *forStmt:
		c.iterCtx = st.iter
		c.expr(st.iter, sc)
		c.target(st.target, sc)
		sc.loops++
		c.block(st.body, sc)
		sc.loops--
	case *returnStmt:
		if st.x != nil {
			c.expr(st.x, sc)
		}
	case *breakStmt:
		if sc.loops == 0 {
			failPos(st.pos, "'break' outside loop")
		}
	case *continueStmt:
		if sc.loops == 0 {
			failPos(st.pos, "'continue' outside loop")
		}
	case *passStmt:
	}
}

func (c *checker) target(t target, sc *scope) {
	switch x := t.(type) {
	case *nameExpr:
		for i := len(sc.comps) - 1; i >= 0; i-- {
			if slot, ok := sc.comps[i][x.name]; ok {
				x.kind, x.slot = scopeKind(sc), slot
				return
			}
		}
		v := sc.vars[x.name]
		if v == nil {
			failPos(x.pos, "internal: undeclared target '%s'", x.name)
		}
		x.kind, x.slot = scopeKind(sc), v.slot
	case *tupleTarget:
		for _, e := range x.elts {
			c.target(e, sc)
		}
	case *indexExpr:
		c.expr(x.x, sc)
		c.expr(x.idx, sc)
	}
}

func scopeKind(sc *scope) uint8 {
	if sc.fn == nil {
		return nameGlobal
	}
	return nameLocal
}

// lookupVar resolves a variable reference; ok is false when name is not a variable in scope.
func (c *checker) lookupVar(name string, sc *scope) (kind uint8, slot int, info *varInfo, ok bool) {
	for i := len(sc.comps) - 1; i >= 0; i-- {
		if s, found := sc.comps[i][name]; found {
			return scopeKind(sc), s, nil, true
		}
	}
	if sc.fn != nil {
		if v := sc.vars[name]; v != nil {
			return nameLocal, v.slot, v, true
		}
		if v := c.globals.vars[name]; v != nil {
			return nameGlobal, v.slot, v, true
		}
		return 0, 0, nil, false
	}
	if v := sc.vars[name]; v != nil {
		return nameGlobal, v.slot, v, true
	}
	return 0, 0, nil, false
}

var rejectedNames = map[string]string{
	"http_request": "stllm custom code has no network access (http_request is not available)",
	"http_get":     "stllm custom code has no network access (http_get is not available)",
	"http_post":    "stllm custom code has no network access (http_post is not available)",
	"set":          "sets are not supported (set is not available)",
	"frozenset":    "sets are not supported (frozenset is not available)",
}

func rejectedName(name string) string { return rejectedNames[name] }

func (c *checker) expr(e expr, sc *scope) {
	switch x := e.(type) {
	case *constExpr:
	case *nameExpr:
		kind, slot, _, ok := c.lookupVar(x.name, sc)
		if !ok {
			if _, isFn := c.funcs[x.name]; isFn {
				failPos(x.pos, "function '%s' can only be called; functions are not values", x.name)
			}
			if bi, isBi := builtins[x.name]; isBi {
				if bi.unsupported != "" {
					failPos(x.pos, "%s", bi.unsupported)
				}
				failPos(x.pos, "function '%s' can only be called; functions are not values", x.name)
			}
			if msg := rejectedName(x.name); msg != "" {
				failPos(x.pos, "%s", msg)
			}
			failPos(x.pos, "unknown name '%s'", x.name)
		}
		if sc.fn == nil && !sc.defined[x.name] {
			if _, isComp := compVar(sc, x.name); !isComp {
				failPos(x.pos, "name '%s' is used before it is assigned", x.name)
			}
		}
		x.kind, x.slot = kind, slot
	case *listExpr:
		c.exprs(x.elts, sc)
		c.noteCandidates(x.elts)
	case *tupleExpr:
		c.exprs(x.elts, sc)
		c.noteCandidates(x.elts)
	case *dictExpr:
		for i := range x.keys {
			c.expr(x.keys[i], sc)
			c.expr(x.vals[i], sc)
		}
		c.noteCandidates(x.vals)
		c.noteCandidates(x.keys)
	case *unaryExpr:
		c.expr(x.x, sc)
	case *chainExpr:
		c.expr(x.first, sc)
		c.exprs(x.rest, sc)
		if x.ops[0] == opMod {
			if k, ok := x.first.(*constExpr); ok {
				if _, isStr := k.v.(string); isStr {
					failPos(x.pos, "'%%' string formatting is not supported (use f-strings or str())")
				}
			}
			if _, ok := x.first.(*fstrExpr); ok {
				failPos(x.pos, "'%%' string formatting is not supported (use f-strings or str())")
			}
		}
	case *powExpr:
		c.expr(x.x, sc)
		c.expr(x.y, sc)
	case *boolExpr:
		c.exprs(x.xs, sc)
	case *cmpExpr:
		c.expr(x.first, sc)
		c.exprs(x.rest, sc)
		left := x.first
		for i, op := range x.ops {
			if op == cmpIs || op == cmpIsNot {
				if !isSingleton(left) && !isSingleton(x.rest[i]) {
					failPos(x.rest[i].at(), "'is' is only supported for comparing with None, True or False (use == otherwise)")
				}
			}
			left = x.rest[i]
		}
	case *condExpr:
		c.expr(x.cond, sc)
		c.expr(x.then, sc)
		c.expr(x.els, sc)
	case *indexExpr:
		c.expr(x.x, sc)
		c.expr(x.idx, sc)
	case *sliceExpr:
		c.expr(x.x, sc)
		for _, s := range []expr{x.lo, x.hi, x.step} {
			if s != nil {
				c.expr(s, sc)
			}
		}
	case *fstrExpr:
		for _, p := range x.parts {
			if p.x != nil {
				c.expr(p.x, sc)
			}
		}
	case *compExpr:
		c.comp(x, sc)
	case *callExpr:
		c.call(x, sc)
	case *methodExpr:
		c.expr(x.recv, sc)
		m := methods[x.name]
		if m == nil {
			if x.name == "format" {
				failPos(x.pos, "method '.format()' is not supported (use f-strings or str() with +)")
			}
			failPos(x.pos, "unknown method '.%s()'; supported methods: %s", x.name, methodList())
		}
		x.m = m
		bindArgs(x.pos, "method '."+x.name+"()'", &m.sig, x.args)
		if m.gen && len(x.args) == 1 {
			c.iterCtx = x.args[0].x
		}
		c.args(x.args, sc, m.gen)
	default:
		failPos(e.at(), "internal: unhandled expression")
	}
}

func compVar(sc *scope, name string) (int, bool) {
	for i := len(sc.comps) - 1; i >= 0; i-- {
		if s, ok := sc.comps[i][name]; ok {
			return s, true
		}
	}
	return 0, false
}

func isSingleton(e expr) bool {
	k, ok := e.(*constExpr)
	if !ok {
		return false
	}
	switch k.v.(type) {
	case nil, bool:
		return true
	}
	return false
}

func (c *checker) exprs(es []expr, sc *scope) {
	for _, e := range es {
		c.expr(e, sc)
	}
}

// args resolves call arguments; a generator expression is only accepted when gen is set.
func (c *checker) args(args []callArg, sc *scope, gen bool) {
	for _, a := range args {
		if g, ok := a.x.(*compExpr); ok && g.kind == compGen && !gen {
			failPos(g.pos, "a generator expression is not supported here (supported in any, all, sum, min, max, list, tuple, sorted and str.join); use a list comprehension")
		}
		c.expr(a.x, sc)
	}
}

func (c *checker) comp(x *compExpr, sc *scope) {
	pushed := 0
	for i := range x.clauses {
		cl := &x.clauses[i]
		c.iterCtx = cl.iter
		c.expr(cl.iter, sc)
		m := map[string]int{}
		c.declareComp(cl.target, sc, m)
		sc.comps = append(sc.comps, m)
		pushed++
		c.target(cl.target, sc)
		c.exprs(cl.conds, sc)
	}
	c.expr(x.elt, sc)
	if x.val != nil {
		c.expr(x.val, sc)
	}
	sc.comps = sc.comps[:len(sc.comps)-pushed]
}

func (c *checker) declareComp(t target, sc *scope, m map[string]int) {
	switch x := t.(type) {
	case *nameExpr:
		if _, ok := m[x.name]; !ok {
			m[x.name] = sc.nslot
			sc.nslot++
		}
	case *tupleTarget:
		for _, e := range x.elts {
			c.declareComp(e, sc, m)
		}
	}
}

func (c *checker) call(x *callExpr, sc *scope) {
	if _, _, _, isVar := c.lookupVar(x.name, sc); isVar {
		failPos(x.pos, "'%s' is a variable in this program, not a function; values cannot be called", x.name)
	}
	if fn, ok := c.funcs[x.name]; ok {
		if sc.fn == nil {
			failPos(x.pos, "functions cannot be called at module level")
		}
		sig := &signature{nreq: len(fn.params)}
		for _, p := range fn.params {
			sig.params = append(sig.params, param{name: p})
		}
		bindArgs(x.pos, "function '"+x.name+"'", sig, x.args)
		c.args(x.args, sc, false)
		x.fn = fn
		x.nargs = len(fn.params)
		c.cur.calls = append(c.cur.calls, x)
		return
	}
	bi, ok := builtins[x.name]
	if !ok {
		if msg := rejectedName(x.name); msg != "" {
			failPos(x.pos, "%s", msg)
		}
		failPos(x.pos, "unknown function '%s'", x.name)
	}
	if bi.unsupported != "" {
		failPos(x.pos, "%s", bi.unsupported)
	}
	x.bi = bi
	if bi.name == "dict" && len(x.args) > 0 && x.args[0].name != "" {
		// dict(a=1, b=2): keyword form, handled by the evaluator as a literal.
		c.args(x.args, sc, false)
		x.nargs = -1
		return
	}
	if bi.name == "enumerate" && c.iterCtx != expr(x) {
		failPos(x.pos, "enumerate() is only supported directly as the iterable of a for loop or comprehension, or as the sole argument of list(), tuple(), dict(), sorted() and similar")
	}
	if bi.gen && len(x.args) >= 1 && x.args[0].name == "" {
		c.iterCtx = x.args[0].x
	}
	if bi.variadic {
		for _, a := range x.args {
			if a.name != "" {
				failPos(a.pos, "%s() does not accept keyword argument '%s' in stllm", x.name, a.name)
			}
		}
		if len(x.args) < bi.sig.nreq {
			failPos(x.pos, "%s() expects at least %d argument(s)", x.name, bi.sig.nreq)
		}
		for i := range x.args {
			x.args[i].param = i
		}
		x.nargs = len(x.args)
	} else {
		bindArgs(x.pos, x.name+"()", &bi.sig, x.args)
		x.nargs = len(bi.sig.params)
	}
	c.args(x.args, sc, bi.gen)
	if bi.re != nil {
		c.staticRegex(x, sc)
	}
	if bi.name == "modify" {
		for _, a := range x.args {
			pn := bi.sig.params[a.param].name
			if pn == "images" || pn == "tool_calls" {
				if k, ok := a.x.(*constExpr); !ok || k.v != nil {
					failPos(a.pos, "modify(%s=...) is not supported: stllm custom code can only modify texts", pn)
				}
			}
		}
	}
}

// bindArgs matches call arguments to parameters at compile time (Python's binding rules).
func bindArgs(p pos, what string, sig *signature, args []callArg) {
	used := make([]bool, len(sig.params))
	npos := 0
	for i := range args {
		a := &args[i]
		if a.name == "" {
			if npos >= len(sig.params) || sig.params[npos].mode == kwOnly {
				n := 0
				for _, sp := range sig.params {
					if sp.mode != kwOnly {
						n++
					}
				}
				failPos(a.pos, "%s takes at most %d positional argument(s)", what, n)
			}
			a.param = npos
			used[npos] = true
			npos++
			continue
		}
		found := -1
		for j, sp := range sig.params {
			if sp.name == a.name && sp.mode != posOnly {
				found = j
			}
		}
		if found < 0 {
			failPos(a.pos, "%s got an unexpected keyword argument '%s'", what, a.name)
		}
		if used[found] {
			failPos(a.pos, "%s got multiple values for argument '%s'", what, a.name)
		}
		a.param = found
		used[found] = true
	}
	for j := 0; j < sig.nreq; j++ {
		if !used[j] {
			failPos(p, "%s is missing required argument '%s'", what, sig.params[j].name)
		}
	}
}

// staticStr reports the compile-time string value of e: a string literal, or a name bound exactly once
// to a string literal.
func (c *checker) staticStr(e expr, sc *scope) (string, bool) {
	switch x := e.(type) {
	case *constExpr:
		s, ok := x.v.(string)
		return s, ok
	case *nameExpr:
		_, _, info, ok := c.lookupVar(x.name, sc)
		if ok && info != nil && info.binds == 1 && info.str != nil {
			return *info.str, true
		}
	}
	return "", false
}

func (c *checker) staticRegex(x *callExpr, sc *scope) {
	spec := x.bi.re
	var patArg, flagArg, replArg *callArg
	for i := range x.args {
		switch x.args[i].param {
		case spec.pattern:
			patArg = &x.args[i]
		case spec.flags:
			flagArg = &x.args[i]
		case spec.repl:
			replArg = &x.args[i]
		}
	}
	flags := int64(0)
	if flagArg != nil {
		k, ok := flagArg.x.(*constExpr)
		if !ok {
			return // fully dynamic
		}
		f, isInt := k.v.(int64)
		if !isInt {
			if b, isBool := k.v.(bool); isBool {
				if b {
					f = 1
				}
			} else {
				return // a runtime type error
			}
		}
		flags = f
		if msg := checkReFlags(flags); msg != "" && c.static {
			failPos(flagArg.pos, "%s", msg)
		}
	}
	if patArg == nil {
		return
	}
	pat, ok := c.staticStr(patArg.x, sc)
	if !ok || !c.static {
		c.combos[reKey{flags: flags, mode: spec.mode}] = true
		return
	}
	re, rerr := compileRegex(pat, flags, spec.mode, c.lim)
	if rerr != nil {
		failPos(patArg.pos, "%s(): %s", x.name, rerr.msg)
	}
	if spec.noEmpty && re.nullable {
		failPos(patArg.pos, "%s(): %s", x.name, errEmptyMatch)
	}
	x.re = re
	if replArg != nil {
		if repl, ok := c.staticStr(replArg.x, sc); ok {
			tpl, msg := parseTemplate(repl, re)
			if msg != "" {
				failPos(replArg.pos, "%s(): invalid replacement: %s", x.name, msg)
			}
			x.tpl, x.isTpl = tpl, true
		}
	}
}

func (c *checker) noteCandidates(es []expr) {
	for _, e := range es {
		k, ok := e.(*constExpr)
		if !ok {
			continue
		}
		s, isStr := k.v.(string)
		if !isStr || s == "" || len(s) > c.lim.MaxRegexSize || c.candSeen[s] || len(c.candidates) >= 256 {
			continue
		}
		c.candSeen[s] = true
		c.candidates = append(c.candidates, s)
	}
}

// prewarmRegexes compiles string literals found in list/tuple/dict literals for the (flags, mode)
// combinations used by regex calls with a non-literal pattern, so that the common
// `for p in PATTERNS: regex_match(text, p)` does not compile patterns on every run. Failures are
// ignored here: a pattern that does not compile is diagnosed when (and if) it is used.
func (c *checker) prewarmRegexes() map[reKey]*compiledRe {
	if len(c.combos) == 0 || len(c.candidates) == 0 {
		return nil
	}
	combos := make([]reKey, 0, len(c.combos))
	for k := range c.combos {
		combos = append(combos, k)
	}
	sort.Slice(combos, func(i, j int) bool {
		if combos[i].flags != combos[j].flags {
			return combos[i].flags < combos[j].flags
		}
		return combos[i].mode < combos[j].mode
	})
	out := map[reKey]*compiledRe{}
	for _, k := range combos {
		for _, s := range c.candidates {
			if len(out) >= 512 {
				return out
			}
			if re, err := compileRegex(s, k.flags, k.mode, c.lim); err == nil {
				out[reKey{pat: s, flags: k.flags, mode: k.mode}] = re
			}
		}
	}
	return out
}

// checkRecursion rejects direct and indirect recursion among helper functions.
func (c *checker) checkRecursion(funcs []*funcDef) {
	const (
		white = iota
		grey
		black
	)
	state := make([]uint8, len(funcs))
	var path []string
	var visit func(fn *funcDef)
	visit = func(fn *funcDef) {
		state[fn.index] = grey
		path = append(path, fn.name)
		for _, call := range fn.calls {
			switch state[call.fn.index] {
			case grey:
				cycle := append(append([]string{}, path[indexOf(path, call.fn.name):]...), call.fn.name)
				failPos(call.pos, "recursion is not supported: %s", strings.Join(cycle, " -> "))
			case white:
				visit(call.fn)
			}
		}
		path = path[:len(path)-1]
		state[fn.index] = black
	}
	for _, fn := range funcs {
		if state[fn.index] == white {
			visit(fn)
		}
	}
}

func indexOf(xs []string, s string) int {
	for i, x := range xs {
		if x == s {
			return i
		}
	}
	return 0
}
