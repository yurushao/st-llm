package rulelang

import (
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	posOrKw uint8 = iota
	posOnly
	kwOnly
)

type param struct {
	name string
	mode uint8
}

type signature struct {
	params []param
	nreq   int
}

// sig builds a signature: "name" (required), "name?" (optional), "name/" or "name/?" (positional
// only), "*name?" (keyword only).
func sig(specs ...string) signature {
	var s signature
	for _, sp := range specs {
		p := param{}
		opt := strings.HasSuffix(sp, "?")
		sp = strings.TrimSuffix(sp, "?")
		if strings.HasSuffix(sp, "/") {
			p.mode = posOnly
			sp = strings.TrimSuffix(sp, "/")
		}
		if strings.HasPrefix(sp, "*") {
			p.mode = kwOnly
			sp = sp[1:]
		}
		p.name = sp
		s.params = append(s.params, p)
		if !opt {
			s.nreq = len(s.params)
		}
	}
	return s
}

type builtinFn func(m *machine, x *callExpr, a []Value) (Value, error)

type builtin struct {
	name        string
	sig         signature
	variadic    bool // any number of positional arguments (at least sig.nreq), no keywords
	gen         bool // accepts a generator expression as its sole argument
	re          *reSpec
	unsupported string // compile error when called
	fn          builtinFn
}

var builtins = map[string]*builtin{}

func def(name string, s signature, fn builtinFn) *builtin {
	b := &builtin{name: name, sig: s, fn: fn}
	builtins[name] = b
	return b
}

type methodFn func(m *machine, recv Value, a []Value) (Value, error)

type method struct {
	name string
	sig  signature
	gen  bool
	fn   methodFn
}

var methods = map[string]*method{}

func defMethod(name string, s signature, fn methodFn) *method {
	mt := &method{name: name, sig: s, fn: fn}
	methods[name] = mt
	return mt
}

func methodList() string {
	names := make([]string, 0, len(methods))
	for n := range methods {
		names = append(names, n)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

func itoa(n int) string { return strconv.Itoa(n) }

func typeErr(fn, want string, got Value) error {
	return rtErr(fn + ": expected " + want + ", got " + typeName(got))
}

// enumValue is the lazy result of enumerate(); it only exists as the operand of an iteration.
type enumValue struct {
	it    Value
	start int64
}

func init() {
	def("len", sig("obj/"), func(m *machine, _ *callExpr, a []Value) (Value, error) {
		n, err := m.length(a[0])
		return n, err
	})
	def("str", sig("object/?"), func(m *machine, _ *callExpr, a []Value) (Value, error) {
		if isMissing(a[0]) {
			return "", nil
		}
		return m.str(a[0])
	})
	def("repr", sig("obj/"), func(m *machine, _ *callExpr, a []Value) (Value, error) { return m.repr(a[0]) })
	def("bool", sig("x/?"), func(m *machine, _ *callExpr, a []Value) (Value, error) {
		return !isMissing(a[0]) && truthy(a[0]), nil
	})
	def("int", sig("x/?"), func(m *machine, _ *callExpr, a []Value) (Value, error) { return toInt(a[0]) })
	def("float", sig("x/?"), func(m *machine, _ *callExpr, a []Value) (Value, error) { return toFloat(a[0]) })
	def("abs", sig("x/"), func(m *machine, _ *callExpr, a []Value) (Value, error) {
		i, f, isInt, ok := asNum(a[0])
		if !ok {
			return nil, rtErr("bad operand type for abs(): '" + typeName(a[0]) + "'")
		}
		if isInt {
			if i == math.MinInt64 {
				return nil, errOverflow
			}
			if i < 0 {
				i = -i
			}
			return i, nil
		}
		return math.Abs(f), nil
	})
	def("min", sig("arg/"), func(m *machine, _ *callExpr, a []Value) (Value, error) { return m.minMax(a, "min", -1) }).variadic = true
	def("max", sig("arg/"), func(m *machine, _ *callExpr, a []Value) (Value, error) { return m.minMax(a, "max", 1) }).variadic = true
	def("sum", sig("iterable/", "start?"), func(m *machine, _ *callExpr, a []Value) (Value, error) { return m.sum(a[0], a[1]) })
	def("any", sig("iterable/"), func(m *machine, _ *callExpr, a []Value) (Value, error) {
		found := false
		err := m.iterate(a[0], func(v Value) (bool, error) {
			found = truthy(v)
			return found, nil
		})
		return found, err
	})
	def("all", sig("iterable/"), func(m *machine, _ *callExpr, a []Value) (Value, error) {
		ok := true
		err := m.iterate(a[0], func(v Value) (bool, error) {
			ok = truthy(v)
			return !ok, nil
		})
		return ok, err
	})
	def("sorted", sig("iterable/", "*reverse?"), func(m *machine, _ *callExpr, a []Value) (Value, error) {
		items, err := m.collect(a[0])
		if err != nil {
			return nil, err
		}
		reverse := !isMissing(a[1]) && truthy(a[1])
		var serr error
		slices.SortStableFunc(items, func(x, y Value) int {
			if serr != nil {
				return 0
			}
			if serr = m.tick(); serr != nil {
				return 0
			}
			c, err := m.compare(x, y, "<", 0)
			if err != nil {
				serr = err
				return 0
			}
			if c == 2 {
				serr = rtErr("sorted(): values containing NaN cannot be sorted in stllm")
				return 0
			}
			if reverse {
				return -c
			}
			return c
		})
		if serr != nil {
			return nil, serr
		}
		return &List{items: items}, nil
	})
	def("range", sig("start/", "stop/?", "step/?"), func(m *machine, _ *callExpr, a []Value) (Value, error) {
		var v [3]int64
		v[2] = 1
		for i, x := range a {
			if isMissing(x) {
				continue
			}
			n, ok := asIndex(x)
			if !ok {
				return nil, rtErr("'" + typeName(x) + "' object cannot be interpreted as an integer")
			}
			v[i] = n
		}
		if isMissing(a[1]) {
			v[0], v[1] = 0, v[0]
		}
		return newRange(v[0], v[1], v[2])
	})
	def("enumerate", sig("iterable", "start?"), func(m *machine, _ *callExpr, a []Value) (Value, error) {
		start := int64(0)
		if !isMissing(a[1]) {
			n, ok := asIndex(a[1])
			if !ok {
				return nil, rtErr("'" + typeName(a[1]) + "' object cannot be interpreted as an integer")
			}
			start = n
		}
		if !iterable(a[0]) {
			return nil, rtErr("'" + typeName(a[0]) + "' object is not iterable")
		}
		return &enumValue{it: a[0], start: start}, nil
	})
	def("list", sig("iterable/?"), func(m *machine, _ *callExpr, a []Value) (Value, error) {
		if isMissing(a[0]) {
			if err := m.alloc(szList); err != nil {
				return nil, err
			}
			return &List{}, nil
		}
		items, err := m.collect(a[0])
		if err != nil {
			return nil, err
		}
		return &List{items: items}, nil
	})
	def("tuple", sig("iterable/?"), func(m *machine, _ *callExpr, a []Value) (Value, error) {
		if isMissing(a[0]) {
			return &Tuple{}, nil
		}
		if t, ok := a[0].(*Tuple); ok {
			return t, nil
		}
		items, err := m.collect(a[0])
		if err != nil {
			return nil, err
		}
		return &Tuple{items: items}, nil
	})
	def("dict", sig("mapping/?"), func(m *machine, _ *callExpr, a []Value) (Value, error) {
		if err := m.alloc(szDict); err != nil {
			return nil, err
		}
		d := newDict(0)
		if isMissing(a[0]) {
			return d, nil
		}
		if src, ok := a[0].(*Dict); ok {
			if err := m.alloc(len(src.keys) * szEntry); err != nil {
				return nil, err
			}
			for i, k := range src.keys {
				d.set(src.hk[i], k, src.vals[i])
			}
			return d, nil
		}
		i := 0
		err := m.iterate(a[0], func(e Value) (bool, error) {
			var pair []Value
			switch p := e.(type) {
			case *List:
				pair = p.items
			case *Tuple:
				pair = p.items
			default:
				if !iterable(e) {
					return true, rtErr("cannot convert dictionary update sequence element #" + itoa(i) + " to a sequence")
				}
				var err error
				if pair, err = m.collect(e); err != nil {
					return true, err
				}
			}
			if len(pair) != 2 {
				return true, rtErr("dictionary update sequence element #" + itoa(i) + " has length " + itoa(len(pair)) + "; 2 is required")
			}
			i++
			return false, m.dictSet(d, pair[0], pair[1])
		})
		return d, err
	})
	def("round", sig("number", "ndigits?"), func(m *machine, _ *callExpr, a []Value) (Value, error) {
		i, f, isInt, ok := asNum(a[0])
		if !ok {
			return nil, rtErr("type " + typeName(a[0]) + " doesn't define __round__ method")
		}
		nd := int64(-1)
		if !isMissing(a[1]) && a[1] != nil {
			n, ok := asIndex(a[1])
			if !ok {
				return nil, rtErr("'" + typeName(a[1]) + "' object cannot be interpreted as an integer")
			}
			if n < 0 {
				return nil, rtErr("round() with negative ndigits is not supported in stllm")
			}
			nd = n
		}
		if isInt {
			return i, nil
		}
		if nd < 0 {
			if math.IsNaN(f) {
				return nil, rtErr("cannot convert float NaN to integer")
			}
			if math.IsInf(f, 0) {
				return nil, rtErr("cannot convert float infinity to integer")
			}
			r := math.RoundToEven(f)
			if r >= 9.223372036854775808e18 || r < -9.223372036854775808e18 {
				return nil, errOverflow
			}
			return int64(r), nil
		}
		if math.IsNaN(f) || math.IsInf(f, 0) || nd > 323 {
			return f, nil
		}
		r, err := strconv.ParseFloat(strconv.FormatFloat(f, 'f', int(nd), 64), 64)
		if err != nil {
			return nil, rtErr("rounded value too large to represent")
		}
		return r, nil
	})
	for _, n := range []string{"any", "all", "sum", "min", "max", "list", "tuple", "sorted", "dict"} {
		builtins[n].gen = true
	}

	// ---- methods ----
	strRecv := func(name string, recv Value) (string, error) {
		s, ok := recv.(string)
		if !ok {
			return "", rtErr("'" + typeName(recv) + "' object has no method '" + name + "' (it is a str method)")
		}
		return s, nil
	}
	defMethod("lower", sig(), func(m *machine, recv Value, a []Value) (Value, error) {
		s, err := strRecv("lower", recv)
		if err != nil {
			return nil, err
		}
		return m.lower(s)
	})
	defMethod("upper", sig(), func(m *machine, recv Value, a []Value) (Value, error) {
		s, err := strRecv("upper", recv)
		if err != nil {
			return nil, err
		}
		return m.upper(s)
	})
	for name, lr := range map[string][2]bool{"strip": {true, true}, "lstrip": {true, false}, "rstrip": {false, true}} {
		defMethod(name, sig("chars/?"), func(m *machine, recv Value, a []Value) (Value, error) {
			s, err := strRecv(name, recv)
			if err != nil {
				return nil, err
			}
			if err := m.work(len(s)); err != nil {
				return nil, err
			}
			if isMissing(a[0]) || a[0] == nil {
				return pyStrip(s, lr[0], lr[1]), nil
			}
			chars, ok := a[0].(string)
			if !ok {
				return nil, rtErr(name + " arg must be None or str")
			}
			if err := m.work(len(chars)); err != nil {
				return nil, err
			}
			if err := m.alloc(8 * len(chars)); err != nil { // the character set
				return nil, err
			}
			return trimSet(s, chars, lr[0], lr[1]), nil
		})
	}
	for name, prefix := range map[string]bool{"startswith": true, "endswith": false} {
		defMethod(name, sig("affix/"), func(m *machine, recv Value, a []Value) (Value, error) {
			s, err := strRecv(name, recv)
			if err != nil {
				return nil, err
			}
			test := func(v Value) (bool, error) {
				p, ok := v.(string)
				if !ok {
					return false, rtErr(name + " first arg must be str or a tuple of str, not " + typeName(v))
				}
				if len(p) >= 1024 {
					if err := m.work(min(len(p), len(s))); err != nil {
						return false, err
					}
				}
				if prefix {
					return strings.HasPrefix(s, p), nil
				}
				return strings.HasSuffix(s, p), nil
			}
			if t, ok := a[0].(*Tuple); ok {
				for _, e := range t.items {
					if err := m.tick(); err != nil {
						return nil, err
					}
					ok, err := test(e)
					if err != nil || ok {
						return ok, err
					}
				}
				return false, nil
			}
			return test(a[0])
		})
	}
	defMethod("split", sig("sep?", "maxsplit?"), func(m *machine, recv Value, a []Value) (Value, error) {
		s, err := strRecv("split", recv)
		if err != nil {
			return nil, err
		}
		maxsplit := int64(-1)
		if !isMissing(a[1]) {
			n, ok := asIndex(a[1])
			if !ok {
				return nil, rtErr("'" + typeName(a[1]) + "' object cannot be interpreted as an integer")
			}
			maxsplit = n
		}
		if err := m.work(len(s)); err != nil {
			return nil, err
		}
		var parts []string
		if isMissing(a[0]) || a[0] == nil {
			n := countFields(s)
			if err := m.alloc(szList + n*szElem*2); err != nil {
				return nil, err
			}
			parts = pyFields(s, maxsplit)
		} else {
			sep, ok := a[0].(string)
			if !ok {
				return nil, rtErr("must be str or None, not " + typeName(a[0]))
			}
			if sep == "" {
				return nil, rtErr("empty separator")
			}
			if len(sep) > shortNeedle && len(sep) <= len(s) {
				pos, err := m.subPositions(s, sep, int(min(maxsplit, int64(len(s)))))
				if err != nil {
					return nil, err
				}
				if err := m.alloc(szList + (len(pos)+1)*szElem*2); err != nil {
					return nil, err
				}
				from := 0
				for _, p := range pos {
					parts = append(parts, s[from:p])
					from = p + len(sep)
				}
				parts = append(parts, s[from:])
			} else {
				n := strings.Count(s, sep) + 1
				if maxsplit >= 0 && int64(n) > maxsplit+1 {
					n = int(maxsplit) + 1
				}
				if err := m.alloc(szList + n*szElem*2); err != nil {
					return nil, err
				}
				parts = strings.SplitN(s, sep, n)
			}
		}
		items := make([]Value, len(parts))
		for i, p := range parts {
			items[i] = p
		}
		return &List{items: items}, nil
	})
	defMethod("join", sig("iterable/"), func(m *machine, recv Value, a []Value) (Value, error) {
		sep, err := strRecv("join", recv)
		if err != nil {
			return nil, err
		}
		var parts []string
		total := 0
		err = m.iterate(a[0], func(v Value) (bool, error) {
			s, ok := v.(string)
			if !ok {
				return true, rtErr("sequence item " + itoa(len(parts)) + ": expected str instance, " + typeName(v) + " found")
			}
			if err := m.alloc(szElem + len(s) + len(sep)); err != nil {
				return true, err
			}
			total += len(s)
			parts = append(parts, s)
			return false, nil
		})
		if err != nil {
			return nil, err
		}
		if len(parts) == 1 {
			return parts[0], nil
		}
		return strings.Join(parts, sep), nil
	}).gen = true
	defMethod("replace", sig("old/", "new/", "count?"), func(m *machine, recv Value, a []Value) (Value, error) {
		s, err := strRecv("replace", recv)
		if err != nil {
			return nil, err
		}
		old, ok1 := a[0].(string)
		nw, ok2 := a[1].(string)
		if !ok1 || !ok2 {
			return nil, rtErr("replace() arguments must be str")
		}
		count := int64(-1)
		if !isMissing(a[2]) {
			n, ok := asIndex(a[2])
			if !ok {
				return nil, rtErr("'" + typeName(a[2]) + "' object cannot be interpreted as an integer")
			}
			count = n
		}
		return m.replace(s, old, nw, count)
	})
	for name, isCount := range map[string]bool{"find": false, "count": true} {
		defMethod(name, sig("sub/", "start/?", "end/?"), func(m *machine, recv Value, a []Value) (Value, error) {
			s, err := strRecv(name, recv)
			if err != nil {
				return nil, err
			}
			sub, ok := a[0].(string)
			if !ok {
				return nil, rtErr("must be str, not " + typeName(a[0]))
			}
			if err := m.work(len(s)); err != nil {
				return nil, err
			}
			base := int64(0)
			if !isMissing(a[1]) || !isMissing(a[2]) {
				var lo, hi Value
				if !isMissing(a[1]) {
					lo = a[1]
				}
				if !isMissing(a[2]) {
					hi = a[2]
				}
				n := int64(utf8.RuneCountInString(s))
				start, stop, _, err := sliceIndices(lo, hi, nil, n)
				if err != nil {
					return nil, err
				}
				if raw, isInt := asIndex(lo); lo != nil && isInt && raw > n || start > stop {
					if isCount {
						return int64(0), nil
					}
					return int64(-1), nil
				}
				ao := runeOffset(s, start)
				s = s[ao : ao+runeOffset(s[ao:], stop-start)]
				base = start
			}
			if isCount {
				n, err := m.subCount(s, sub)
				return int64(n), err
			}
			i, err := m.subIndex(s, sub)
			if err != nil {
				return nil, err
			}
			if i < 0 {
				return int64(-1), nil
			}
			return base + int64(utf8.RuneCountInString(s[:i])), nil
		})
	}
	defMethod("isdigit", sig(), func(m *machine, recv Value, a []Value) (Value, error) {
		s, err := strRecv("isdigit", recv)
		if err != nil {
			return nil, err
		}
		if err := m.work(len(s)); err != nil {
			return nil, err
		}
		if s == "" {
			return false, nil
		}
		for _, r := range s {
			if !(r >= '0' && r <= '9') && (r < 0x80 || !inRanges(pyDigitRanges, r)) {
				return false, nil
			}
		}
		return true, nil
	})
	listRecv := func(name string, recv Value) (*List, error) {
		l, ok := recv.(*List)
		if !ok {
			return nil, rtErr("'" + typeName(recv) + "' object has no method '" + name + "' (it is a list method)")
		}
		return l, nil
	}
	defMethod("append", sig("object/"), func(m *machine, recv Value, a []Value) (Value, error) {
		l, err := listRecv("append", recv)
		if err != nil {
			return nil, err
		}
		if l.frozen {
			return nil, rtErr("cannot modify a list that belongs to the guardrail input (copy it with list(...) first)")
		}
		if err := m.alloc(szElem); err != nil {
			return nil, err
		}
		l.items = append(l.items, a[0])
		return nil, nil
	})
	defMethod("extend", sig("iterable/"), func(m *machine, recv Value, a []Value) (Value, error) {
		l, err := listRecv("extend", recv)
		if err != nil {
			return nil, err
		}
		return nil, m.listExtend(l, a[0])
	}).gen = true
	dictRecv := func(name string, recv Value) (*Dict, error) {
		d, ok := recv.(*Dict)
		if !ok {
			return nil, rtErr("'" + typeName(recv) + "' object has no method '" + name + "' (it is a dict method)")
		}
		return d, nil
	}
	defMethod("get", sig("key/", "default/?"), func(m *machine, recv Value, a []Value) (Value, error) {
		d, err := dictRecv("get", recv)
		if err != nil {
			return nil, err
		}
		hk, err := m.hashKey(a[0])
		if err != nil {
			return nil, err
		}
		if i := d.find(hk); i >= 0 {
			return d.vals[i], nil
		}
		if isMissing(a[1]) {
			return nil, nil
		}
		return a[1], nil
	})
	for name, kind := range map[string]uint8{"keys": viewKeys, "values": viewValues, "items": viewItems} {
		defMethod(name, sig(), func(m *machine, recv Value, a []Value) (Value, error) {
			d, err := dictRecv(name, recv)
			if err != nil {
				return nil, err
			}
			return &dictView{d: d, kind: kind}, nil
		})
	}
}

// sum implements sum(iterable, start) the way CPython 3.14 does: plain addition, except that once the
// running total is a float, numbers are added with Neumaier compensation (so sum([0.1] * 10) == 1.0).
// CPython 3.12 and 3.13 compensate float items only; older versions do not compensate at all.
func (m *machine) sum(it, start Value) (Value, error) {
	var acc Value = int64(0)
	if !isMissing(start) {
		acc = start
	}
	if _, isStr := acc.(string); isStr {
		return nil, rtErr("sum() can't sum strings [use ''.join(seq) instead]")
	}
	const (
		phaseInt = iota
		phaseFloat
		phaseGeneric
	)
	phase := phaseGeneric
	var f, c float64
	switch x := acc.(type) {
	case int64:
		phase = phaseInt
	case float64:
		phase, f = phaseFloat, x
	}
	err := m.iterate(it, func(v Value) (bool, error) {
		if phase == phaseFloat {
			x, isNum := 0.0, true
			switch n := v.(type) {
			case float64:
				x = n
			case int64:
				x = float64(n)
			case bool:
				if n {
					x = 1
				}
			default:
				isNum = false
			}
			if isNum {
				t := f + x
				if math.Abs(f) >= math.Abs(x) {
					c += (f - t) + x
				} else {
					c += (x - t) + f
				}
				f = t
				return false, nil
			}
			if c != 0 && !math.IsInf(c, 0) && !math.IsNaN(c) {
				f += c
			}
			acc, phase = f, phaseGeneric
		}
		var err error
		acc, err = m.binary(opAdd, acc, v)
		if err != nil {
			return true, err
		}
		if phase == phaseInt {
			switch v.(type) {
			case int64, bool:
			default:
				phase = phaseGeneric
				if x, isFloat := acc.(float64); isFloat {
					phase, f, c = phaseFloat, x, 0
				}
			}
		}
		return false, nil
	})
	if err != nil {
		return nil, err
	}
	if phase == phaseFloat {
		if c != 0 && !math.IsInf(c, 0) && !math.IsNaN(c) {
			f += c
		}
		return f, nil
	}
	return acc, nil
}

func (m *machine) length(v Value) (int64, error) {
	switch x := v.(type) {
	case string:
		if err := m.work(len(x)); err != nil {
			return 0, err
		}
		return int64(utf8.RuneCountInString(x)), nil
	case *List:
		return int64(len(x.items)), nil
	case *Tuple:
		return int64(len(x.items)), nil
	case *Dict:
		return int64(len(x.keys)), nil
	case *Range:
		return x.n, nil
	case *dictView:
		return int64(len(x.d.keys)), nil
	}
	return 0, rtErr("object of type '" + typeName(v) + "' has no len()")
}

// collect materialises an iterable into a fresh slice.
func (m *machine) collect(v Value) ([]Value, error) {
	switch x := v.(type) {
	case *List:
		if err := m.alloc(szList + len(x.items)*szElem); err != nil {
			return nil, err
		}
		return slices.Clone(x.items), nil
	case *Tuple:
		if err := m.alloc(szList + len(x.items)*szElem); err != nil {
			return nil, err
		}
		return slices.Clone(x.items), nil
	case *Range:
		if x.n > int64(m.lim.MaxAlloc) {
			return nil, ErrMemoryLimit
		}
		if err := m.alloc(szList + int(x.n)*szElem); err != nil {
			return nil, err
		}
	}
	if err := m.alloc(szList); err != nil {
		return nil, err
	}
	_, prepaid := v.(*Range)
	var out []Value
	err := m.iterate(v, func(e Value) (bool, error) {
		if !prepaid {
			if err := m.alloc(szElem); err != nil {
				return true, err
			}
		}
		out = append(out, e)
		return false, nil
	})
	if out == nil {
		out = []Value{}
	}
	return out, err
}

func (m *machine) listExtend(l *List, v Value) error {
	if l.frozen {
		return rtErr("cannot modify a list that belongs to the guardrail input (copy it with list(...) first)")
	}
	var src []Value
	switch x := v.(type) {
	case *List:
		src = x.items
	case *Tuple:
		src = x.items
	default:
		return m.iterate(v, func(e Value) (bool, error) {
			if err := m.alloc(szElem); err != nil {
				return true, err
			}
			l.items = append(l.items, e)
			return false, nil
		})
	}
	if err := m.alloc(len(src) * szElem); err != nil {
		return err
	}
	l.items = append(l.items, src[:len(src):len(src)]...)
	return nil
}

func newRange(start, stop, step int64) (Value, error) {
	if step == 0 {
		return nil, rtErr("range() arg 3 must not be zero")
	}
	var n uint64
	if step > 0 && start < stop {
		n = (uint64(stop)-uint64(start)-1)/uint64(step) + 1
	} else if step < 0 && start > stop {
		n = (uint64(start)-uint64(stop)-1)/(uint64(^step)+1) + 1
	}
	if n > math.MaxInt64 {
		return nil, errOverflow
	}
	return &Range{start: start, stop: stop, step: step, n: int64(n)}, nil
}

func (m *machine) minMax(a []Value, name string, want int) (Value, error) {
	var best Value
	have := false
	op := "<"
	if want > 0 {
		op = ">"
	}
	visit := func(v Value) (bool, error) {
		if !have {
			best, have = v, true
			return false, nil
		}
		c, err := m.compare(v, best, op, 0)
		if err != nil {
			return true, err
		}
		if c == want {
			best = v
		}
		return false, nil
	}
	if len(a) == 1 {
		if err := m.iterate(a[0], visit); err != nil {
			return nil, err
		}
		if !have {
			return nil, rtErr(name + "() iterable argument is empty")
		}
		return best, nil
	}
	for _, v := range a {
		if err := m.tick(); err != nil {
			return nil, err
		}
		if _, err := visit(v); err != nil {
			return nil, err
		}
	}
	return best, nil
}

func (m *machine) lower(s string) (Value, error) {
	if err := m.work(len(s)); err != nil {
		return nil, err
	}
	if !needsCase(s, false) {
		return s, nil
	}
	if err := m.alloc(szStr + len(s)); err != nil {
		return nil, err
	}
	out := pyLower(s)
	if len(out) > len(s) {
		if err := m.alloc(len(out) - len(s)); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (m *machine) upper(s string) (Value, error) {
	if err := m.work(len(s)); err != nil {
		return nil, err
	}
	if !needsCase(s, true) {
		return s, nil
	}
	if err := m.alloc(szStr + len(s)); err != nil {
		return nil, err
	}
	out := pyUpper(s)
	if len(out) > len(s) {
		if err := m.alloc(len(out) - len(s)); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (m *machine) replace(s, old, nw string, count int64) (Value, error) {
	if err := m.work(len(s)); err != nil {
		return nil, err
	}
	if count == 0 || old == nw {
		return s, nil
	}
	limit := -1
	if count > 0 && count < int64(len(s))+2 {
		limit = int(count)
	}
	var pos []int
	n := 0
	if len(old) > shortNeedle && len(old) <= len(s) {
		var err error
		if pos, err = m.subPositions(s, old, limit); err != nil {
			return nil, err
		}
		n = len(pos)
	} else {
		n = strings.Count(s, old)
		if limit >= 0 && n > limit {
			n = limit
		}
	}
	if n == 0 {
		return s, nil
	}
	total := int64(len(s)) + int64(n)*int64(len(nw)-len(old))
	if total > int64(m.lim.MaxAlloc) {
		return nil, ErrMemoryLimit
	}
	if err := m.alloc(szStr + int(total)); err != nil {
		return nil, err
	}
	if pos == nil {
		return strings.Replace(s, old, nw, n), nil
	}
	var b strings.Builder
	b.Grow(int(total))
	from := 0
	for _, p := range pos {
		b.WriteString(s[from:p])
		b.WriteString(nw)
		from = p + len(old)
	}
	b.WriteString(s[from:])
	return b.String(), nil
}

// toInt implements int(x).
func toInt(v Value) (Value, error) {
	switch x := v.(type) {
	case missingT:
		return int64(0), nil
	case bool:
		if x {
			return int64(1), nil
		}
		return int64(0), nil
	case int64:
		return x, nil
	case float64:
		if math.IsNaN(x) {
			return nil, rtErr("cannot convert float NaN to integer")
		}
		if math.IsInf(x, 0) {
			return nil, rtErr("cannot convert float infinity to integer")
		}
		t := math.Trunc(x)
		if t >= 9.223372036854775808e18 || t < -9.223372036854775808e18 {
			return nil, errOverflow
		}
		return int64(t), nil
	case string:
		t := strings.TrimFunc(x, isPySpace)
		digits := t
		if digits != "" && (digits[0] == '+' || digits[0] == '-') {
			digits = digits[1:]
		}
		ok := digits != ""
		for i := 0; i < len(digits) && ok; i++ {
			c := digits[i]
			if c == '_' {
				ok = i > 0 && i < len(digits)-1 && digits[i-1] != '_'
			} else if c >= utf8.RuneSelf {
				return nil, rtErr("int(): non-ASCII digits are not supported in stllm: " + truncate(pyStrRepr(x), 60))
			} else if !isDigit(c) {
				ok = false
			}
		}
		if !ok {
			return nil, rtErr("invalid literal for int() with base 10: " + truncate(pyStrRepr(x), 60))
		}
		n, err := strconv.ParseInt(strings.ReplaceAll(t, "_", ""), 10, 64)
		if err != nil {
			return nil, errOverflow
		}
		return n, nil
	}
	return nil, rtErr("int() argument must be a string or a real number, not '" + typeName(v) + "'")
}

// toFloat implements float(x).
func toFloat(v Value) (Value, error) {
	switch x := v.(type) {
	case missingT:
		return 0.0, nil
	case bool:
		if x {
			return 1.0, nil
		}
		return 0.0, nil
	case int64:
		return float64(x), nil
	case float64:
		return x, nil
	case string:
		t := strings.TrimFunc(x, isPySpace)
		if f, ok := parsePyFloat(t); ok {
			return f, nil
		}
		if !isASCII(t) {
			return nil, rtErr("float(): non-ASCII digits are not supported in stllm: " + truncate(pyStrRepr(x), 60))
		}
		return nil, rtErr("could not convert string to float: " + truncate(pyStrRepr(x), 60))
	}
	return nil, rtErr("float() argument must be a string or a real number, not '" + typeName(v) + "'")
}

// parsePyFloat parses the float() string grammar (already stripped).
func parsePyFloat(t string) (float64, bool) {
	body := t
	if body != "" && (body[0] == '+' || body[0] == '-') {
		body = body[1:]
	}
	switch strings.ToLower(body) {
	case "inf", "infinity", "nan":
		f, err := strconv.ParseFloat(t, 64)
		return f, err == nil
	}
	// digits with single underscores between digits; [.digits]; [e[+-]digits]
	i := 0
	digits := func() int {
		n := 0
		for i < len(body) {
			if isDigit(body[i]) {
				i++
				n++
			} else if body[i] == '_' && n > 0 && i+1 < len(body) && isDigit(body[i+1]) {
				i++
			} else {
				break
			}
		}
		return n
	}
	nInt := digits()
	nFrac := 0
	if i < len(body) && body[i] == '.' {
		i++
		nFrac = digits()
	}
	if nInt+nFrac == 0 {
		return 0, false
	}
	if i < len(body) && (body[i] == 'e' || body[i] == 'E') {
		i++
		if i < len(body) && (body[i] == '+' || body[i] == '-') {
			i++
		}
		if digits() == 0 {
			return 0, false
		}
	}
	if i != len(body) {
		return 0, false
	}
	f, err := strconv.ParseFloat(strings.ReplaceAll(t, "_", ""), 64)
	if err != nil && !math.IsInf(f, 0) {
		return 0, false
	}
	return f, true
}
