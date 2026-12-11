package rulelang

import (
	"context"
	"math"
	"math/big"
	"strings"
	"time"
	"unicode/utf8"
)

type frame struct{ slots []Value }

type machine struct {
	p         *Program
	lim       Limits
	ctx       context.Context
	done      <-chan struct{}
	deadline  time.Time
	steps     int
	nextCheck int
	used      int // bytes charged to MaxAlloc
	globals   []Value
	retval    Value
	depth     int // helper-function call depth
	stack     []Value
	reCache   map[reKey]reCacheEntry
}

type ctrl uint8

const (
	ctrlNone ctrl = iota
	ctrlBreak
	ctrlContinue
	ctrlReturn
)

// tick counts one evaluator step.
func (m *machine) tick() error {
	m.steps++
	if m.steps >= m.nextCheck {
		return m.slowTick()
	}
	return nil
}

func (m *machine) slowTick() error {
	if m.steps > m.lim.MaxSteps {
		return ErrStepLimit
	}
	if err := m.checkTime(); err != nil {
		return err
	}
	m.nextCheck = min(m.steps+1024, m.lim.MaxSteps+1)
	return nil
}

func (m *machine) checkTime() error {
	select {
	case <-m.done:
		return m.ctx.Err()
	default:
	}
	if time.Now().After(m.deadline) {
		return ErrTimeout
	}
	return nil
}

// work charges the scan of n bytes: one step per KiB.
func (m *machine) work(n int) error {
	m.steps += n >> 10
	if m.steps >= m.nextCheck {
		return m.slowTick()
	}
	return nil
}

// alloc charges n bytes to MaxAlloc; it must be called before the allocation is made.
func (m *machine) alloc(n int) error {
	if n < 0 || n > m.lim.MaxAlloc-m.used {
		m.used = m.lim.MaxAlloc
		return ErrMemoryLimit
	}
	m.used += n
	return nil
}

func rtErr(msg string) error { return &RuntimeError{Msg: msg} }

func withLine(err error, p pos) error {
	if re, ok := err.(*RuntimeError); ok && re.Line == 0 {
		// errDepth and friends are shared values: never mutate, always copy.
		return &RuntimeError{Line: int(p.line), Msg: re.Msg}
	}
	return err
}

// ---- statements ----

func (m *machine) execBlock(body []stmt, fr *frame) (ctrl, error) {
	for _, s := range body {
		c, err := m.exec(s, fr)
		if err != nil || c != ctrlNone {
			return c, err
		}
	}
	return ctrlNone, nil
}

func (m *machine) exec(s stmt, fr *frame) (ctrl, error) {
	if err := m.tick(); err != nil {
		return ctrlNone, err
	}
	switch st := s.(type) {
	case *exprStmt:
		_, err := m.eval(st.x, fr)
		return ctrlNone, err
	case *assignStmt:
		v, err := m.eval(st.value, fr)
		if err != nil {
			return ctrlNone, err
		}
		if err := m.assign(st.target, v, fr); err != nil {
			return ctrlNone, withLine(err, st.pos)
		}
		return ctrlNone, nil
	case *augStmt:
		return ctrlNone, withLine(m.execAug(st, fr), st.pos)
	case *ifStmt:
		for i, cond := range st.conds {
			v, err := m.eval(cond, fr)
			if err != nil {
				return ctrlNone, err
			}
			if truthy(v) {
				return m.execBlock(st.bodies[i], fr)
			}
		}
		return m.execBlock(st.els, fr)
	case *forStmt:
		it, err := m.eval(st.iter, fr)
		if err != nil {
			return ctrlNone, err
		}
		result := ctrlNone
		err = m.iterateInto(it, st.target, fr, func() (bool, error) {
			c, err := m.execBlock(st.body, fr)
			if err != nil {
				return true, err
			}
			switch c {
			case ctrlBreak:
				return true, nil
			case ctrlReturn:
				result = ctrlReturn
				return true, nil
			}
			return false, nil
		})
		if err != nil {
			return ctrlNone, withLine(err, st.pos)
		}
		return result, nil
	case *returnStmt:
		m.retval = nil
		if st.x != nil {
			v, err := m.eval(st.x, fr)
			if err != nil {
				return ctrlNone, err
			}
			m.retval = v
		}
		return ctrlReturn, nil
	case *breakStmt:
		return ctrlBreak, nil
	case *continueStmt:
		return ctrlContinue, nil
	case *passStmt:
		return ctrlNone, nil
	}
	return ctrlNone, rtErr("internal: unknown statement")
}

func (m *machine) slotOf(n *nameExpr, fr *frame) *Value {
	if n.kind == nameGlobal {
		return &m.globals[n.slot]
	}
	return &fr.slots[n.slot]
}

func (m *machine) assign(t target, v Value, fr *frame) error {
	switch x := t.(type) {
	case *nameExpr:
		*m.slotOf(x, fr) = v
		return nil
	case *indexExpr:
		c, err := m.eval(x.x, fr)
		if err != nil {
			return err
		}
		k, err := m.eval(x.idx, fr)
		if err != nil {
			return err
		}
		return m.setItem(c, k, v)
	case *tupleTarget:
		n := len(x.elts)
		var items []Value
		switch s := v.(type) {
		case *List:
			items = s.items
		case *Tuple:
			items = s.items
		default:
			if !iterable(v) {
				return rtErr("cannot unpack non-iterable " + typeName(v) + " object")
			}
			if err := m.alloc((n + 1) * szElem); err != nil {
				return err
			}
			err := m.iterate(v, func(e Value) (bool, error) {
				items = append(items, e)
				return len(items) > n, nil
			})
			if err != nil {
				return err
			}
		}
		if len(items) < n {
			return rtErr("not enough values to unpack (expected " + itoa(n) + ", got " + itoa(len(items)) + ")")
		}
		if len(items) > n {
			return rtErr("too many values to unpack (expected " + itoa(n) + ")")
		}
		// Copy first: the targets may alias the sequence being unpacked.
		if n > 0 {
			cp := make([]Value, n)
			copy(cp, items)
			items = cp
		}
		for i, e := range x.elts {
			if err := m.assign(e, items[i], fr); err != nil {
				return err
			}
		}
		return nil
	}
	return rtErr("internal: bad assignment target")
}

func (m *machine) setItem(c, k, v Value) error {
	switch x := c.(type) {
	case *List:
		if x.frozen {
			return rtErr("cannot modify a list that belongs to the guardrail input (copy it with list(...) first)")
		}
		i, ok := asIndex(k)
		if !ok {
			return rtErr("list indices must be integers, not " + typeName(k))
		}
		if i < 0 {
			i += int64(len(x.items))
		}
		if i < 0 || i >= int64(len(x.items)) {
			return rtErr("list assignment index out of range")
		}
		x.items[i] = v
		return nil
	case *Dict:
		if x.frozen {
			return rtErr("cannot modify a dict that belongs to the guardrail input (copy it with dict(...) first)")
		}
		return m.dictSet(x, k, v)
	}
	return rtErr("'" + typeName(c) + "' object does not support item assignment")
}

func (m *machine) dictSet(d *Dict, k, v Value) error {
	hk, err := m.hashKey(k)
	if err != nil {
		return err
	}
	if d.find(hk) < 0 {
		if err := m.alloc(szEntry); err != nil {
			return err
		}
	}
	d.set(hk, k, v)
	return nil
}

func (m *machine) execAug(st *augStmt, fr *frame) error {
	switch t := st.target.(type) {
	case *nameExpr:
		slot := m.slotOf(t, fr)
		cur := *slot
		if _, unset := cur.(unsetT); unset {
			return rtErr("local variable '" + t.name + "' referenced before assignment")
		}
		rhs, err := m.eval(st.value, fr)
		if err != nil {
			return err
		}
		v, err := m.augOp(st.op, cur, rhs)
		if err != nil {
			return err
		}
		*m.slotOf(t, fr) = v
		return nil
	case *indexExpr:
		c, err := m.eval(t.x, fr)
		if err != nil {
			return err
		}
		k, err := m.eval(t.idx, fr)
		if err != nil {
			return err
		}
		cur, err := m.getItem(c, k)
		if err != nil {
			return err
		}
		rhs, err := m.eval(st.value, fr)
		if err != nil {
			return err
		}
		v, err := m.augOp(st.op, cur, rhs)
		if err != nil {
			return err
		}
		return m.setItem(c, k, v)
	}
	return rtErr("internal: bad augmented assignment target")
}

// augOp implements `cur op= rhs`; lists are updated in place, as in Python.
func (m *machine) augOp(op binOp, cur, rhs Value) (Value, error) {
	if l, ok := cur.(*List); ok {
		switch op {
		case opAdd:
			if !iterable(rhs) {
				return nil, rtErr("'" + typeName(rhs) + "' object is not iterable")
			}
			if err := m.listExtend(l, rhs); err != nil {
				return nil, err
			}
			return l, nil
		case opMul:
			n, ok := asIndex(rhs)
			if !ok {
				return nil, rtErr("can't multiply sequence by non-int of type '" + typeName(rhs) + "'")
			}
			if l.frozen {
				return nil, rtErr("cannot modify a list that belongs to the guardrail input (copy it with list(...) first)")
			}
			items, err := m.repeatItems(l.items, n)
			if err != nil {
				return nil, err
			}
			l.items = items
			return l, nil
		}
	}
	return m.binary(op, cur, rhs)
}

// ---- expressions ----

func (m *machine) eval(e expr, fr *frame) (Value, error) {
	m.steps++
	if m.steps >= m.nextCheck {
		if err := m.slowTick(); err != nil {
			return nil, err
		}
	}
	switch x := e.(type) {
	case *constExpr:
		return x.v, nil
	case *nameExpr:
		var v Value
		if x.kind == nameGlobal {
			v = m.globals[x.slot]
		} else {
			v = fr.slots[x.slot]
		}
		if _, unset := v.(unsetT); unset {
			return nil, &RuntimeError{Line: int(x.line), Msg: "local variable '" + x.name + "' referenced before assignment"}
		}
		return v, nil
	}
	v, err := m.eval1(e, fr)
	if err != nil {
		return nil, withLine(err, e.at())
	}
	return v, nil
}

func (m *machine) eval1(e expr, fr *frame) (Value, error) {
	switch x := e.(type) {
	case *callExpr:
		return m.call(x, fr)
	case *methodExpr:
		return m.callMethod(x, fr)
	case *cmpExpr:
		return m.evalCmp(x, fr)
	case *boolExpr:
		var v Value
		for _, sub := range x.xs {
			var err error
			v, err = m.eval(sub, fr)
			if err != nil {
				return nil, err
			}
			if truthy(v) != x.and {
				return v, nil
			}
		}
		return v, nil
	case *unaryExpr:
		v, err := m.eval(x.x, fr)
		if err != nil {
			return nil, err
		}
		return m.unary(x.op, v)
	case *chainExpr:
		v, err := m.eval(x.first, fr)
		if err != nil {
			return nil, err
		}
		for i, op := range x.ops {
			r, err := m.eval(x.rest[i], fr)
			if err != nil {
				return nil, err
			}
			v, err = m.binary(op, v, r)
			if err != nil {
				return nil, err
			}
		}
		return v, nil
	case *powExpr:
		a, err := m.eval(x.x, fr)
		if err != nil {
			return nil, err
		}
		b, err := m.eval(x.y, fr)
		if err != nil {
			return nil, err
		}
		return m.binary(opPow, a, b)
	case *condExpr:
		c, err := m.eval(x.cond, fr)
		if err != nil {
			return nil, err
		}
		if truthy(c) {
			return m.eval(x.then, fr)
		}
		return m.eval(x.els, fr)
	case *indexExpr:
		c, err := m.eval(x.x, fr)
		if err != nil {
			return nil, err
		}
		k, err := m.eval(x.idx, fr)
		if err != nil {
			return nil, err
		}
		return m.getItem(c, k)
	case *sliceExpr:
		return m.evalSlice(x, fr)
	case *listExpr:
		if err := m.alloc(szList + len(x.elts)*szElem); err != nil {
			return nil, err
		}
		items := make([]Value, len(x.elts))
		for i, sub := range x.elts {
			v, err := m.eval(sub, fr)
			if err != nil {
				return nil, err
			}
			items[i] = v
		}
		return &List{items: items}, nil
	case *tupleExpr:
		if err := m.alloc(szList + len(x.elts)*szElem); err != nil {
			return nil, err
		}
		items := make([]Value, len(x.elts))
		for i, sub := range x.elts {
			v, err := m.eval(sub, fr)
			if err != nil {
				return nil, err
			}
			items[i] = v
		}
		return &Tuple{items: items}, nil
	case *dictExpr:
		if err := m.alloc(szDict); err != nil {
			return nil, err
		}
		d := newDict(len(x.keys))
		for i := range x.keys {
			k, err := m.eval(x.keys[i], fr)
			if err != nil {
				return nil, err
			}
			v, err := m.eval(x.vals[i], fr)
			if err != nil {
				return nil, err
			}
			if err := m.dictSet(d, k, v); err != nil {
				return nil, err
			}
		}
		return d, nil
	case *fstrExpr:
		o := &outBuf{m: m}
		if err := m.alloc(szStr); err != nil {
			return nil, err
		}
		for _, p := range x.parts {
			if p.x == nil {
				if err := o.str(p.lit); err != nil {
					return nil, err
				}
				continue
			}
			v, err := m.eval(p.x, fr)
			if err != nil {
				return nil, err
			}
			var s string
			if p.repr {
				s, err = m.repr(v)
			} else {
				s, err = m.str(v)
			}
			if err != nil {
				return nil, err
			}
			if err := o.str(s); err != nil {
				return nil, err
			}
		}
		return o.b.String(), nil
	case *compExpr:
		return m.evalComp(x, fr)
	}
	return nil, rtErr("internal: unknown expression")
}

func (m *machine) evalComp(x *compExpr, fr *frame) (Value, error) {
	switch x.kind {
	case compGen:
		return &genValue{c: x, fr: fr}, nil
	case compDict:
		if err := m.alloc(szDict); err != nil {
			return nil, err
		}
		d := newDict(0)
		_, err := m.runComp(x, fr, 0, func() (bool, error) {
			k, err := m.eval(x.elt, fr)
			if err != nil {
				return true, err
			}
			v, err := m.eval(x.val, fr)
			if err != nil {
				return true, err
			}
			return false, m.dictSet(d, k, v)
		})
		if err != nil {
			return nil, err
		}
		return d, nil
	}
	if err := m.alloc(szList); err != nil {
		return nil, err
	}
	l := &List{}
	_, err := m.runComp(x, fr, 0, func() (bool, error) {
		v, err := m.eval(x.elt, fr)
		if err != nil {
			return true, err
		}
		if err := m.alloc(szElem); err != nil {
			return true, err
		}
		l.items = append(l.items, v)
		return false, nil
	})
	if err != nil {
		return nil, err
	}
	return l, nil
}

// runComp runs clause k of a comprehension, calling emit for every combination that passes the filters.
func (m *machine) runComp(x *compExpr, fr *frame, k int, emit func() (bool, error)) (bool, error) {
	if k == len(x.clauses) {
		return emit()
	}
	cl := &x.clauses[k]
	it, err := m.eval(cl.iter, fr)
	if err != nil {
		return true, err
	}
	stopped := false
	err = m.iterateInto(it, cl.target, fr, func() (bool, error) {
		for _, cond := range cl.conds {
			c, err := m.eval(cond, fr)
			if err != nil {
				return true, err
			}
			if !truthy(c) {
				return false, nil
			}
		}
		stop, err := m.runComp(x, fr, k+1, emit)
		if stop {
			stopped = true
		}
		return stop, err
	})
	if err != nil {
		return true, withLine(err, x.pos)
	}
	return stopped, nil
}

func (m *machine) evalCmp(x *cmpExpr, fr *frame) (Value, error) {
	left, err := m.eval(x.first, fr)
	if err != nil {
		return nil, err
	}
	for i, op := range x.ops {
		right, err := m.eval(x.rest[i], fr)
		if err != nil {
			return nil, err
		}
		ok, err := m.cmp(op, left, right)
		if err != nil {
			return nil, err
		}
		if !ok {
			return false, nil
		}
		left = right
	}
	return true, nil
}

func (m *machine) cmp(op cmpOp, a, b Value) (bool, error) {
	switch op {
	case cmpEq:
		return m.equal(a, b, 0)
	case cmpNe:
		eq, err := m.equal(a, b, 0)
		return !eq, err
	case cmpIn:
		return m.contains(b, a)
	case cmpNotIn:
		in, err := m.contains(b, a)
		return !in, err
	case cmpIs, cmpIsNot:
		same := false
		switch y := b.(type) {
		case nil:
			same = a == nil
		case bool:
			x, ok := a.(bool)
			same = ok && x == y
		}
		return same == (op == cmpIs), nil
	}
	c, err := m.compare(a, b, cmpOpNames[op], 0)
	if err != nil {
		return false, err
	}
	switch op {
	case cmpLt:
		return c == -1, nil
	case cmpLe:
		return c == -1 || c == 0, nil
	case cmpGt:
		return c == 1, nil
	default:
		return c == 1 || c == 0, nil
	}
}

// contains implements `item in container`.
func (m *machine) contains(container, item Value) (bool, error) {
	switch c := container.(type) {
	case string:
		s, ok := item.(string)
		if !ok {
			return false, rtErr("'in <string>' requires string as left operand, not " + typeName(item))
		}
		if err := m.work(len(c)); err != nil {
			return false, err
		}
		i, err := m.subIndex(c, s)
		return i >= 0, err
	case *Dict:
		hk, err := m.hashKey(item)
		if err != nil {
			return false, err
		}
		return c.find(hk) >= 0, nil
	case *List:
		return m.containsSeq(c.items, item)
	case *Tuple:
		return m.containsSeq(c.items, item)
	case *Range:
		i, _, isInt, ok := asNum(item)
		if !ok {
			return false, nil
		}
		if !isInt {
			f := item.(float64)
			if f != math.Trunc(f) || math.IsInf(f, 0) || f >= 9.2e18 || f <= -9.2e18 {
				return false, nil
			}
			i = int64(f)
		}
		if c.n == 0 {
			return false, nil
		}
		last := c.start + (c.n-1)*c.step
		if c.step > 0 {
			return i >= c.start && i <= last && (i-c.start)%c.step == 0, nil
		}
		return i <= c.start && i >= last && (c.start-i)%(-c.step) == 0, nil
	case *dictView:
		if c.kind == viewKeys {
			return m.contains(c.d, item)
		}
		items, err := m.viewItems(c)
		if err != nil {
			return false, err
		}
		return m.containsSeq(items, item)
	}
	return false, rtErr("argument of type '" + typeName(container) + "' is not iterable")
}

func (m *machine) containsSeq(items []Value, item Value) (bool, error) {
	for _, e := range items {
		if err := m.tick(); err != nil {
			return false, err
		}
		if bothNaN(e, item) {
			return false, errNaNIdentity
		}
		eq, err := m.equal(e, item, 0)
		if err != nil {
			return false, err
		}
		if eq {
			return true, nil
		}
	}
	return false, nil
}

// iterateInto iterates v, assigning every element to target before calling fn. `for i, x in
// enumerate(xs)` and `for k, v in d.items()` bind the pair directly, without building a tuple per element.
func (m *machine) iterateInto(v Value, target target, fr *frame, fn func() (bool, error)) error {
	if tt, ok := target.(*tupleTarget); ok && len(tt.elts) == 2 {
		pair := func(a, b Value) (bool, error) {
			if err := m.assign(tt.elts[0], a, fr); err != nil {
				return true, err
			}
			if err := m.assign(tt.elts[1], b, fr); err != nil {
				return true, err
			}
			return fn()
		}
		switch x := v.(type) {
		case *enumValue:
			i := x.start
			return m.iterate(x.it, func(e Value) (bool, error) {
				cur := i
				if i == math.MaxInt64 {
					return true, errOverflow
				}
				i++
				return pair(cur, e)
			})
		case *dictView:
			if x.kind == viewItems {
				d := x.d
				n := len(d.keys)
				for i := 0; i < n; i++ {
					if err := m.tick(); err != nil {
						return err
					}
					stop, err := pair(d.keys[i], d.vals[i])
					if err != nil || stop {
						return err
					}
					if len(d.keys) != n {
						return rtErr("dictionary changed size during iteration")
					}
				}
				return nil
			}
		}
	}
	return m.iterate(v, func(e Value) (bool, error) {
		if err := m.assign(target, e, fr); err != nil {
			return true, err
		}
		return fn()
	})
}

func iterable(v Value) bool {
	switch v.(type) {
	case string, *List, *Tuple, *Dict, *Range, *dictView, *genValue, *enumValue:
		return true
	}
	return false
}

// iterate calls fn for every element of v until fn reports stop. Lists are iterated live (elements
// appended during the loop are visited, as in Python); a dict that changes size raises.
func (m *machine) iterate(v Value, fn func(Value) (bool, error)) error {
	switch x := v.(type) {
	case *List:
		for i := 0; i < len(x.items); i++ {
			if err := m.tick(); err != nil {
				return err
			}
			stop, err := fn(x.items[i])
			if err != nil || stop {
				return err
			}
		}
		return nil
	case *Tuple:
		for _, e := range x.items {
			if err := m.tick(); err != nil {
				return err
			}
			stop, err := fn(e)
			if err != nil || stop {
				return err
			}
		}
		return nil
	case string:
		for i := 0; i < len(x); {
			size := 1
			if x[i] >= utf8.RuneSelf {
				_, size = utf8.DecodeRuneInString(x[i:])
			}
			if err := m.tick(); err != nil {
				return err
			}
			stop, err := fn(x[i : i+size])
			if err != nil || stop {
				return err
			}
			i += size
		}
		return nil
	case *Dict:
		return m.iterDict(x, viewKeys, fn)
	case *dictView:
		return m.iterDict(x.d, x.kind, fn)
	case *Range:
		cur := x.start
		for i := int64(0); i < x.n; i++ {
			if err := m.tick(); err != nil {
				return err
			}
			stop, err := fn(cur)
			if err != nil || stop {
				return err
			}
			cur += x.step
		}
		return nil
	case *enumValue:
		i := x.start
		return m.iterate(x.it, func(e Value) (bool, error) {
			if err := m.alloc(szList + 2*szElem); err != nil {
				return true, err
			}
			t := &Tuple{items: []Value{i, e}}
			if i == math.MaxInt64 {
				return true, errOverflow
			}
			i++
			return fn(t)
		})
	case *genValue:
		_, err := m.runComp(x.c, x.fr, 0, func() (bool, error) {
			e, err := m.eval(x.c.elt, x.fr)
			if err != nil {
				return true, err
			}
			return fn(e)
		})
		return err
	}
	return rtErr("'" + typeName(v) + "' object is not iterable")
}

func (m *machine) iterDict(d *Dict, kind uint8, fn func(Value) (bool, error)) error {
	n := len(d.keys)
	for i := 0; i < n; i++ {
		if err := m.tick(); err != nil {
			return err
		}
		var e Value
		switch kind {
		case viewKeys:
			e = d.keys[i]
		case viewValues:
			e = d.vals[i]
		default:
			if err := m.alloc(szList + 2*szElem); err != nil {
				return err
			}
			e = &Tuple{items: []Value{d.keys[i], d.vals[i]}}
		}
		stop, err := fn(e)
		if err != nil || stop {
			return err
		}
		if len(d.keys) != n {
			return rtErr("dictionary changed size during iteration")
		}
	}
	return nil
}

// ---- operators ----

func (m *machine) unary(op string, v Value) (Value, error) {
	if op == "not" {
		return !truthy(v), nil
	}
	i, f, isInt, ok := asNum(v)
	if !ok {
		return nil, rtErr("bad operand type for unary " + op + ": '" + typeName(v) + "'")
	}
	if op == "+" {
		if isInt {
			return i, nil
		}
		return f, nil
	}
	if isInt {
		if i == math.MinInt64 {
			return nil, errOverflow
		}
		return -i, nil
	}
	return -f, nil
}

var errOverflow = &RuntimeError{Msg: "integer overflow (stllm integers are 64-bit)"}

func unsupportedOp(op binOp, a, b Value) error {
	return rtErr("unsupported operand type(s) for " + binOpNames[op] + ": '" + typeName(a) + "' and '" + typeName(b) + "'")
}

func (m *machine) binary(op binOp, a, b Value) (Value, error) {
	ai, af, aInt, aNum := asNum(a)
	bi, bf, bInt, bNum := asNum(b)
	if aNum && bNum {
		if aInt && bInt {
			return intOp(op, ai, bi)
		}
		return floatOp(op, af, bf)
	}
	switch op {
	case opAdd:
		switch x := a.(type) {
		case string:
			if y, ok := b.(string); ok {
				if x == "" {
					return y, nil
				}
				if y == "" {
					return x, nil
				}
				if err := m.alloc(szStr + len(x) + len(y)); err != nil {
					return nil, err
				}
				return x + y, nil
			}
			return nil, rtErr("can only concatenate str (not \"" + typeName(b) + "\") to str")
		case *List:
			if y, ok := b.(*List); ok {
				if err := m.alloc(szList + (len(x.items)+len(y.items))*szElem); err != nil {
					return nil, err
				}
				items := make([]Value, 0, len(x.items)+len(y.items))
				return &List{items: append(append(items, x.items...), y.items...)}, nil
			}
			return nil, rtErr("can only concatenate list (not \"" + typeName(b) + "\") to list")
		case *Tuple:
			if y, ok := b.(*Tuple); ok {
				if err := m.alloc(szList + (len(x.items)+len(y.items))*szElem); err != nil {
					return nil, err
				}
				items := make([]Value, 0, len(x.items)+len(y.items))
				return &Tuple{items: append(append(items, x.items...), y.items...)}, nil
			}
			return nil, rtErr("can only concatenate tuple (not \"" + typeName(b) + "\") to tuple")
		}
	case opMul:
		seq, n := a, b
		if aNum {
			seq, n = b, a
		}
		cnt, ok := asIndex(n)
		if !ok {
			break
		}
		switch x := seq.(type) {
		case string:
			if cnt <= 0 || x == "" {
				return "", nil
			}
			if cnt == 1 {
				return x, nil
			}
			if cnt > int64(m.lim.MaxAlloc) || int64(len(x))*cnt > int64(m.lim.MaxAlloc) {
				return nil, ErrMemoryLimit
			}
			if err := m.alloc(szStr + len(x)*int(cnt)); err != nil {
				return nil, err
			}
			return strings.Repeat(x, int(cnt)), nil
		case *List:
			items, err := m.repeatItems(x.items, cnt)
			if err != nil {
				return nil, err
			}
			return &List{items: items}, nil
		case *Tuple:
			items, err := m.repeatItems(x.items, cnt)
			if err != nil {
				return nil, err
			}
			return &Tuple{items: items}, nil
		}
	case opMod:
		if _, ok := a.(string); ok {
			return nil, rtErr("'%' string formatting is not supported (use f-strings or str())")
		}
	}
	return nil, unsupportedOp(op, a, b)
}

func (m *machine) repeatItems(items []Value, n int64) ([]Value, error) {
	if n <= 0 || len(items) == 0 {
		if err := m.alloc(szList); err != nil {
			return nil, err
		}
		return []Value{}, nil
	}
	if n > int64(m.lim.MaxAlloc) || int64(len(items))*n > int64(m.lim.MaxAlloc) {
		return nil, ErrMemoryLimit
	}
	total := len(items) * int(n)
	if err := m.alloc(szList + total*szElem); err != nil {
		return nil, err
	}
	out := make([]Value, 0, total)
	for i := int64(0); i < n; i++ {
		out = append(out, items...)
	}
	return out, nil
}

func addOverflow(a, b int64) (int64, bool) {
	c := a + b
	return c, (c > a) == (b > 0) || b == 0
}

func mulOverflow(a, b int64) (int64, bool) {
	if a == 0 || b == 0 {
		return 0, true
	}
	c := a * b
	if (c < 0) != ((a < 0) != (b < 0)) || c/b != a || a == -1 && b == math.MinInt64 || b == -1 && a == math.MinInt64 {
		return 0, false
	}
	return c, true
}

func intOp(op binOp, a, b int64) (Value, error) {
	switch op {
	case opAdd:
		c, ok := addOverflow(a, b)
		if !ok {
			return nil, errOverflow
		}
		return c, nil
	case opSub:
		c := a - b
		if (c < a) != (b > 0) && b != 0 {
			return nil, errOverflow
		}
		return c, nil
	case opMul:
		c, ok := mulOverflow(a, b)
		if !ok {
			return nil, errOverflow
		}
		return c, nil
	case opDiv:
		if b == 0 {
			return nil, rtErr("division by zero")
		}
		const exact = 1 << 53
		if a >= -exact && a <= exact && b >= -exact && b <= exact {
			return float64(a) / float64(b), nil
		}
		f, _ := new(big.Rat).SetFrac(big.NewInt(a), big.NewInt(b)).Float64()
		return f, nil
	case opFloorDiv:
		if b == 0 {
			return nil, rtErr("integer division or modulo by zero")
		}
		if a == math.MinInt64 && b == -1 {
			return nil, errOverflow
		}
		q := a / b
		if (a%b != 0) && ((a < 0) != (b < 0)) {
			q--
		}
		return q, nil
	case opMod:
		if b == 0 {
			return nil, rtErr("integer division or modulo by zero")
		}
		if b == -1 {
			return int64(0), nil
		}
		r := a % b
		if r != 0 && ((r < 0) != (b < 0)) {
			r += b
		}
		return r, nil
	case opPow:
		if b < 0 {
			if a == 0 {
				return nil, rtErr("zero to a negative power")
			}
			return floatPow(float64(a), float64(b))
		}
		result := int64(1)
		base := a
		for e := b; e > 0; e >>= 1 {
			if e&1 == 1 {
				var ok bool
				if result, ok = mulOverflow(result, base); !ok {
					return nil, errOverflow
				}
			}
			if e > 1 {
				var ok bool
				if base, ok = mulOverflow(base, base); !ok {
					return nil, errOverflow
				}
			}
		}
		return result, nil
	}
	return nil, rtErr("internal: unknown operator")
}

func floatOp(op binOp, a, b float64) (Value, error) {
	switch op {
	case opAdd:
		return a + b, nil
	case opSub:
		return a - b, nil
	case opMul:
		return a * b, nil
	case opDiv:
		if b == 0 {
			return nil, rtErr("float division by zero")
		}
		return a / b, nil
	case opFloorDiv, opMod:
		if b == 0 {
			if op == opMod {
				return nil, rtErr("float modulo by zero")
			}
			return nil, rtErr("float floor division by zero")
		}
		// CPython float_divmod.
		mod := math.Mod(a, b)
		div := (a - mod) / b
		if mod != 0 {
			if (b < 0) != (mod < 0) {
				mod += b
				div -= 1.0
			}
		} else {
			mod = math.Copysign(0, b)
		}
		var floordiv float64
		if div != 0 {
			floordiv = math.Floor(div)
			if div-floordiv > 0.5 {
				floordiv += 1.0
			}
		} else {
			floordiv = math.Copysign(0, a/b)
		}
		if op == opMod {
			return mod, nil
		}
		return floordiv, nil
	case opPow:
		return floatPow(a, b)
	}
	return nil, rtErr("internal: unknown operator")
}

// floatPow implements float ** float for real results. CPython calls the C library's pow(); Go's
// math.Pow is less accurate (1e-7 ** 3 is off by several ulps), so integral exponents are computed with
// extended precision and rounded once, 0.5 is math.Sqrt, and other fractional exponents are refused.
func floatPow(a, b float64) (Value, error) {
	switch {
	case b == 0:
		return 1.0, nil
	case math.IsNaN(a):
		return a, nil
	case math.IsNaN(b):
		if a == 1 {
			return 1.0, nil
		}
		return b, nil
	case a == 0 && b < 0:
		return nil, rtErr("0.0 cannot be raised to a negative power")
	case a < 0 && !math.IsInf(a, 0) && !math.IsInf(b, 0) && b != math.Floor(b):
		return nil, rtErr("negative number cannot be raised to a fractional power (complex numbers are not supported)")
	case math.IsInf(a, 0) || math.IsInf(b, 0) || a == 0 || a == 1 || a == -1:
		return math.Pow(a, b), nil // exact special cases (C99 Annex F)
	case b != math.Floor(b):
		if a < 0 {
			return nil, rtErr("negative number cannot be raised to a fractional power (complex numbers are not supported)")
		}
		if b == 0.5 {
			return math.Sqrt(a), nil
		}
		return nil, rtErr("fractional exponents other than 0.5 are not supported in stllm")
	}
	// Integral exponent: square-and-multiply at 4096 bits, one final rounding.
	const prec = 4096
	n := new(big.Int)
	new(big.Float).SetFloat64(math.Abs(b)).Int(n)
	base := new(big.Float).SetPrec(prec).SetFloat64(a)
	res := new(big.Float).SetPrec(prec).SetInt64(1)
	for i := 0; i < n.BitLen(); i++ {
		if n.Bit(i) == 1 {
			res.Mul(res, base)
		}
		if i+1 < n.BitLen() {
			if base.IsInf() {
				continue
			}
			base.Mul(base, base)
		}
	}
	if b < 0 {
		if res.Sign() == 0 {
			return nil, rtErr("(34, 'Numerical result out of range')")
		}
		if res.IsInf() {
			res.SetInt64(0)
		} else {
			res.Quo(new(big.Float).SetPrec(prec).SetInt64(1), res)
		}
	}
	r, _ := res.Float64()
	if math.IsInf(r, 0) {
		return nil, rtErr("(34, 'Numerical result out of range')")
	}
	if r == 0 && a < 0 && n.Bit(0) == 1 {
		r = math.Copysign(0, -1)
	}
	return r, nil
}

// asIndex views v as an integer index (bool counts, as in Python).
func asIndex(v Value) (int64, bool) {
	switch x := v.(type) {
	case int64:
		return x, true
	case bool:
		if x {
			return 1, true
		}
		return 0, true
	}
	return 0, false
}

func (m *machine) getItem(c, k Value) (Value, error) {
	switch x := c.(type) {
	case *Dict:
		hk, err := m.hashKey(k)
		if err != nil {
			return nil, err
		}
		if i := x.find(hk); i >= 0 {
			return x.vals[i], nil
		}
		r, err := m.repr(k)
		if err != nil {
			return nil, err
		}
		return nil, rtErr("KeyError: " + truncate(r, 80))
	case *List:
		return seqIndex(x.items, k, "list")
	case *Tuple:
		return seqIndex(x.items, k, "tuple")
	case string:
		i, ok := asIndex(k)
		if !ok {
			return nil, rtErr("string indices must be integers, not '" + typeName(k) + "'")
		}
		return m.strIndex(x, i)
	case *Range:
		i, ok := asIndex(k)
		if !ok {
			return nil, rtErr("range indices must be integers, not " + typeName(k))
		}
		if i < 0 {
			i += x.n
		}
		if i < 0 || i >= x.n {
			return nil, rtErr("range object index out of range")
		}
		return x.start + i*x.step, nil
	}
	return nil, rtErr("'" + typeName(c) + "' object is not subscriptable")
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "..."
}

func seqIndex(items []Value, k Value, what string) (Value, error) {
	i, ok := asIndex(k)
	if !ok {
		return nil, rtErr(what + " indices must be integers, not " + typeName(k))
	}
	if i < 0 {
		i += int64(len(items))
	}
	if i < 0 || i >= int64(len(items)) {
		return nil, rtErr(what + " index out of range")
	}
	return items[i], nil
}

// strIndex returns the code point at index i; the scan is charged for the bytes walked.
func (m *machine) strIndex(s string, i int64) (Value, error) {
	if i >= 0 {
		if i >= int64(len(s)) {
			return nil, rtErr("string index out of range")
		}
		off := 0
		for n := i; n > 0 && off < len(s); n-- {
			if s[off] < utf8.RuneSelf {
				off++
			} else {
				_, size := utf8.DecodeRuneInString(s[off:])
				off += size
			}
		}
		if err := m.work(off); err != nil {
			return nil, err
		}
		if off >= len(s) {
			return nil, rtErr("string index out of range")
		}
		_, size := utf8.DecodeRuneInString(s[off:])
		return s[off : off+size], nil
	}
	if -i > int64(len(s)) {
		return nil, rtErr("string index out of range")
	}
	end := len(s)
	for n := -i; ; n-- {
		if end == 0 {
			return nil, rtErr("string index out of range")
		}
		_, size := utf8.DecodeLastRuneInString(s[:end])
		if n == 1 {
			if err := m.work(len(s) - end); err != nil {
				return nil, err
			}
			return s[end-size : end], nil
		}
		end -= size
	}
}

// sliceIndices implements slice.indices(n) for optional lo/hi/step.
func sliceIndices(lo, hi, step Value, n int64) (start, stop, st int64, err error) {
	st = 1
	if step != nil {
		v, ok := asIndex(step)
		if !ok {
			return 0, 0, 0, rtErr("slice indices must be integers or None")
		}
		if v == 0 {
			return 0, 0, 0, rtErr("slice step cannot be zero")
		}
		st = v
	}
	clamp := func(v Value, def int64) (int64, error) {
		if v == nil {
			return def, nil
		}
		i, ok := asIndex(v)
		if !ok {
			return 0, rtErr("slice indices must be integers or None")
		}
		if i < 0 {
			i += n
			if i < 0 {
				if st < 0 {
					return -1, nil
				}
				return 0, nil
			}
		} else if i >= n {
			if st < 0 {
				return n - 1, nil
			}
			return n, nil
		}
		return i, nil
	}
	if st > 0 {
		if start, err = clamp(lo, 0); err != nil {
			return
		}
		stop, err = clamp(hi, n)
	} else {
		if start, err = clamp(lo, n-1); err != nil {
			return
		}
		stop, err = clamp(hi, -1)
	}
	return
}

// simpleBounds recognises s[a:b] with non-negative (or omitted) integer bounds and no step; b is -1
// when omitted.
func simpleBounds(lo, hi, step Value) (a, b int64, ok bool) {
	if step != nil {
		if st, isInt := step.(int64); !isInt || st != 1 {
			return 0, 0, false
		}
	}
	b = -1
	if lo != nil {
		v, isInt := lo.(int64)
		if !isInt || v < 0 {
			return 0, 0, false
		}
		a = v
	}
	if hi != nil {
		v, isInt := hi.(int64)
		if !isInt || v < 0 {
			return 0, 0, false
		}
		b = v
	}
	return a, b, true
}

func sliceLen(start, stop, step int64) int64 {
	if step > 0 && start < stop {
		return (stop-start-1)/step + 1
	}
	if step < 0 && start > stop {
		return (start-stop-1)/(-step) + 1
	}
	return 0
}

func (m *machine) evalSlice(x *sliceExpr, fr *frame) (Value, error) {
	c, err := m.eval(x.x, fr)
	if err != nil {
		return nil, err
	}
	var lo, hi, step Value
	if x.lo != nil {
		if lo, err = m.eval(x.lo, fr); err != nil {
			return nil, err
		}
	}
	if x.hi != nil {
		if hi, err = m.eval(x.hi, fr); err != nil {
			return nil, err
		}
	}
	if x.step != nil {
		if step, err = m.eval(x.step, fr); err != nil {
			return nil, err
		}
	}
	switch s := c.(type) {
	case string:
		if a, b, ok := simpleBounds(lo, hi, step); ok {
			// Non-negative bounds, step 1: walk forward only as far as needed.
			if b >= 0 && b <= a {
				return "", nil
			}
			ao := runeOffset(s, a)
			bo := len(s)
			if b >= 0 {
				bo = ao + runeOffset(s[ao:], b-a)
			}
			if err := m.work(bo); err != nil {
				return nil, err
			}
			return s[ao:bo], nil
		}
		if err := m.work(len(s)); err != nil {
			return nil, err
		}
		n := int64(utf8.RuneCountInString(s))
		start, stop, st, err := sliceIndices(lo, hi, step, n)
		if err != nil {
			return nil, err
		}
		cnt := sliceLen(start, stop, st)
		if cnt == 0 {
			return "", nil
		}
		if st == 1 {
			a := runeOffset(s, start)
			b := a + runeOffset(s[a:], stop-start)
			return s[a:b], nil
		}
		if err := m.alloc(szStr + len(s)); err != nil {
			return nil, err
		}
		if int64(len(s)) == n { // ASCII
			out := make([]byte, 0, cnt)
			for i := start; cnt > 0; i, cnt = i+st, cnt-1 {
				out = append(out, s[i])
			}
			return string(out), nil
		}
		if err := m.alloc(4 * len(s)); err != nil {
			return nil, err
		}
		rs := []rune(s)
		out := make([]rune, 0, cnt)
		for i := start; cnt > 0; i, cnt = i+st, cnt-1 {
			out = append(out, rs[i])
		}
		return string(out), nil
	case *List:
		items, err := m.sliceItems(s.items, lo, hi, step)
		if err != nil {
			return nil, err
		}
		return &List{items: items}, nil
	case *Tuple:
		items, err := m.sliceItems(s.items, lo, hi, step)
		if err != nil {
			return nil, err
		}
		return &Tuple{items: items}, nil
	case *Range:
		return nil, rtErr("slicing a range is not supported in stllm (use list(range(...))[a:b])")
	}
	return nil, rtErr("'" + typeName(c) + "' object is not subscriptable")
}

func (m *machine) sliceItems(items []Value, lo, hi, step Value) ([]Value, error) {
	start, stop, st, err := sliceIndices(lo, hi, step, int64(len(items)))
	if err != nil {
		return nil, err
	}
	cnt := sliceLen(start, stop, st)
	if err := m.alloc(szList + int(cnt)*szElem); err != nil {
		return nil, err
	}
	out := make([]Value, 0, cnt)
	for i := start; cnt > 0; i, cnt = i+st, cnt-1 {
		out = append(out, items[i])
	}
	return out, nil
}

// ---- calls ----

func (m *machine) call(x *callExpr, fr *frame) (Value, error) {
	if x.nargs < 0 { // dict(a=1, ...)
		if err := m.alloc(szDict); err != nil {
			return nil, err
		}
		d := newDict(len(x.args))
		for _, a := range x.args {
			v, err := m.eval(a.x, fr)
			if err != nil {
				return nil, err
			}
			if err := m.dictSet(d, a.name, v); err != nil {
				return nil, err
			}
		}
		return d, nil
	}
	base := len(m.stack)
	for i := 0; i < x.nargs; i++ {
		m.stack = append(m.stack, missingV)
	}
	defer func() {
		clear(m.stack[base:])
		m.stack = m.stack[:base]
	}()
	for i := range x.args {
		a := &x.args[i]
		v, err := m.eval(a.x, fr)
		if err != nil {
			return nil, err
		}
		m.stack[base+a.param] = v
	}
	if x.fn != nil {
		if m.depth >= m.lim.MaxDepth {
			return nil, rtErr("function calls are nested too deeply")
		}
		if err := m.alloc(szList + x.fn.nslots*szElem); err != nil {
			return nil, err
		}
		nf := &frame{slots: make([]Value, x.fn.nslots)}
		copy(nf.slots, m.stack[base:base+x.nargs])
		for i := x.nargs; i < len(nf.slots); i++ {
			nf.slots[i] = unsetV
		}
		m.depth++
		m.retval = nil
		_, err := m.execBlock(x.fn.body, nf)
		m.depth--
		if err != nil {
			return nil, err
		}
		v := m.retval
		m.retval = nil
		return v, nil
	}
	return x.bi.fn(m, x, m.stack[base:base+x.nargs:base+x.nargs])
}

func (m *machine) callMethod(x *methodExpr, fr *frame) (Value, error) {
	recv, err := m.eval(x.recv, fr)
	if err != nil {
		return nil, err
	}
	n := len(x.m.sig.params)
	base := len(m.stack)
	for i := 0; i < n; i++ {
		m.stack = append(m.stack, missingV)
	}
	defer func() {
		clear(m.stack[base:])
		m.stack = m.stack[:base]
	}()
	for i := range x.args {
		a := &x.args[i]
		v, err := m.eval(a.x, fr)
		if err != nil {
			return nil, err
		}
		m.stack[base+a.param] = v
	}
	return x.m.fn(m, recv, m.stack[base:base+n:base+n])
}
