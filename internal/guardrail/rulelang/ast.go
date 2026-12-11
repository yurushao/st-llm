package rulelang

type pos struct{ line, col int32 }

type expr interface{ at() pos }

func (p pos) at() pos { return p }

type (
	constExpr struct {
		pos
		v Value
	}
	nameExpr struct {
		pos
		name string
		kind uint8 // nameLocal | nameGlobal
		slot int
	}
	listExpr struct {
		pos
		elts []expr
	}
	tupleExpr struct {
		pos
		elts []expr
	}
	dictExpr struct {
		pos
		keys, vals []expr
	}
	unaryExpr struct {
		pos
		op string // "-", "+", "not"
		x  expr
	}
	// chainExpr is a left-associative chain of binary operators of one precedence level
	// (x op y op z ...), kept flat so that long chains do not nest.
	chainExpr struct {
		pos
		first expr
		ops   []binOp
		rest  []expr
	}
	powExpr struct {
		pos
		x, y expr
	}
	// boolExpr is `a and b and ...` or `a or b or ...`.
	boolExpr struct {
		pos
		and bool
		xs  []expr
	}
	cmpExpr struct {
		pos
		first expr
		ops   []cmpOp
		rest  []expr
	}
	condExpr struct {
		pos
		cond, then, els expr
	}
	indexExpr struct {
		pos
		x, idx expr
	}
	sliceExpr struct {
		pos
		x, lo, hi, step expr // lo/hi/step may be nil
	}
	callArg struct {
		name  string // keyword name, "" for positional
		x     expr
		param int // resolved parameter index
		pos   pos
	}
	callExpr struct {
		pos
		name string
		args []callArg
		// resolved:
		bi    *builtin
		fn    *funcDef
		nargs int         // slots to pass
		re    *compiledRe // statically compiled pattern (regex primitives)
		tpl   []tplPart   // statically parsed replacement (regex_replace)
		isTpl bool
	}
	methodExpr struct {
		pos
		recv expr
		name string
		args []callArg
		m    *method
	}
	fstrPart struct {
		lit  string
		x    expr // nil for a literal part
		repr bool
	}
	fstrExpr struct {
		pos
		parts []fstrPart
	}
	compClause struct {
		target target
		iter   expr
		conds  []expr
	}
	compExpr struct {
		pos
		kind    uint8 // compList | compDict | compGen
		elt     expr
		val     expr // dict value
		clauses []compClause
	}
)

const (
	nameLocal uint8 = iota
	nameGlobal
)

const (
	compList uint8 = iota
	compDict
	compGen
)

type binOp uint8

const (
	opAdd binOp = iota
	opSub
	opMul
	opDiv
	opFloorDiv
	opMod
	opPow
)

var binOpNames = [...]string{"+", "-", "*", "/", "//", "%", "**"}

type cmpOp uint8

const (
	cmpEq cmpOp = iota
	cmpNe
	cmpLt
	cmpLe
	cmpGt
	cmpGe
	cmpIn
	cmpNotIn
	cmpIs
	cmpIsNot
)

var cmpOpNames = [...]string{"==", "!=", "<", "<=", ">", ">=", "in", "not in", "is", "is not"}

// target is an assignment target: *nameExpr, *tupleTarget or *indexExpr.
type target interface{ at() pos }

type tupleTarget struct {
	pos
	elts []target
}

type stmt interface{ at() pos }

type (
	assignStmt struct {
		pos
		target target
		value  expr
	}
	augStmt struct {
		pos
		target target // *nameExpr or *indexExpr
		op     binOp
		value  expr
	}
	exprStmt struct {
		pos
		x expr
	}
	ifStmt struct {
		pos
		conds  []expr
		bodies [][]stmt
		els    []stmt
	}
	forStmt struct {
		pos
		target target
		iter   expr
		body   []stmt
	}
	returnStmt struct {
		pos
		x expr // may be nil
	}
	breakStmt    struct{ pos }
	continueStmt struct{ pos }
	passStmt     struct{ pos }
)

type funcDef struct {
	pos
	name   string
	params []string
	body   []stmt
	nslots int
	index  int
	calls  []*callExpr // calls to user functions made by the body (call-graph check)
}

type module struct {
	funcs []*funcDef
	stmts []stmt // module-level statements other than defs, in order
}
