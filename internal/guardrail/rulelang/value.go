package rulelang

import (
	"math"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Value is a program value: nil (None), bool, int64, float64, string (valid UTF-8), *List, *Tuple,
// *Dict, *Range, *dictView.
type Value = any

type List struct {
	items  []Value
	frozen bool // host-provided input: the program may not mutate it
}

type Tuple struct{ items []Value }

// Dict is an insertion-ordered dictionary.
type Dict struct {
	keys, vals []Value
	hk         []dictKey
	idx        map[dictKey]int // nil while small
	frozen     bool
}

// Range is range(start, stop, step) with n elements.
type Range struct{ start, stop, step, n int64 }

type dictView struct {
	d    *Dict
	kind uint8 // viewKeys | viewValues | viewItems
}

const (
	viewKeys uint8 = iota
	viewValues
	viewItems
)

// genValue is a generator expression passed as the sole argument of a call.
type genValue struct {
	c  *compExpr
	fr *frame
}

type unsetT struct{}
type missingT struct{}

var (
	unsetV   Value = unsetT{}   // unbound variable
	missingV Value = missingT{} // absent optional argument
)

func isMissing(v Value) bool { _, ok := v.(missingT); return ok }

// Approximate allocation sizes in bytes.
const (
	szStr   = 16
	szElem  = 16
	szList  = 32
	szDict  = 64
	szEntry = 56
)

const smallDict = 8

type dictKey struct {
	k uint8 // 1 str, 2 int (bool, integral float), 3 float, 4 None
	s string
	n int64
	f float64
}

func hashKey(v Value) (dictKey, string) {
	switch x := v.(type) {
	case string:
		return dictKey{k: 1, s: x}, ""
	case bool:
		if x {
			return dictKey{k: 2, n: 1}, ""
		}
		return dictKey{k: 2}, ""
	case int64:
		return dictKey{k: 2, n: x}, ""
	case float64:
		if math.IsNaN(x) {
			return dictKey{}, "NaN cannot be used as a dict key in stllm"
		}
		if x == math.Trunc(x) && x >= -9.223372036854775808e18 && x < 9.223372036854775808e18 {
			return dictKey{k: 2, n: int64(x)}, ""
		}
		return dictKey{k: 3, f: x}, ""
	case nil:
		return dictKey{k: 4}, ""
	case *Tuple:
		return dictKey{}, "tuple dict keys are not supported in stllm"
	}
	return dictKey{}, "unhashable type: '" + typeName(v) + "'"
}

// hashKey is hashKey with the cost of hashing and comparing a string key charged.
func (m *machine) hashKey(v Value) (dictKey, error) {
	hk, msg := hashKey(v)
	if msg != "" {
		return hk, rtErr(msg)
	}
	if len(hk.s) >= 1024 {
		if err := m.work(2 * len(hk.s)); err != nil {
			return hk, err
		}
	}
	return hk, nil
}

func newDict(n int) *Dict {
	return &Dict{keys: make([]Value, 0, n), vals: make([]Value, 0, n), hk: make([]dictKey, 0, n)}
}

func (d *Dict) find(k dictKey) int {
	if d.idx != nil {
		if i, ok := d.idx[k]; ok {
			return i
		}
		return -1
	}
	for i := range d.hk {
		if d.hk[i] == k {
			return i
		}
	}
	return -1
}

// set inserts or replaces; it reports whether a new entry was added.
func (d *Dict) set(hk dictKey, k, v Value) bool {
	if i := d.find(hk); i >= 0 {
		d.vals[i] = v
		return false
	}
	d.keys = append(d.keys, k)
	d.vals = append(d.vals, v)
	d.hk = append(d.hk, hk)
	if d.idx != nil {
		d.idx[hk] = len(d.keys) - 1
	} else if len(d.keys) > smallDict {
		d.idx = make(map[dictKey]int, 2*len(d.keys))
		for i, h := range d.hk {
			d.idx[h] = i
		}
	}
	return true
}

// put sets a string key (host-side construction).
func (d *Dict) put(k string, v Value) { d.set(dictKey{k: 1, s: k}, k, v) }

func (d *Dict) lookup(k string) (Value, bool) {
	if i := d.find(dictKey{k: 1, s: k}); i >= 0 {
		return d.vals[i], true
	}
	return nil, false
}

func (d *Dict) getStr(k string) (string, bool) {
	v, ok := d.lookup(k)
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

func typeName(v Value) string {
	switch x := v.(type) {
	case nil:
		return "NoneType"
	case bool:
		return "bool"
	case int64:
		return "int"
	case float64:
		return "float"
	case string:
		return "str"
	case *List:
		return "list"
	case *Tuple:
		return "tuple"
	case *Dict:
		return "dict"
	case *Range:
		return "range"
	case *dictView:
		return [...]string{"dict_keys", "dict_values", "dict_items"}[x.kind]
	case *genValue:
		return "generator"
	case *enumValue:
		return "enumerate"
	}
	return "object"
}

func truthy(v Value) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case int64:
		return x != 0
	case float64:
		return x != 0
	case string:
		return x != ""
	case *List:
		return len(x.items) > 0
	case *Tuple:
		return len(x.items) > 0
	case *Dict:
		return len(x.keys) > 0
	case *Range:
		return x.n > 0
	case *dictView:
		return len(x.d.keys) > 0
	}
	return true
}

// asNum views bool/int/float as a number. isInt reports an integer (bool included).
func asNum(v Value) (i int64, f float64, isInt, ok bool) {
	switch x := v.(type) {
	case bool:
		if x {
			return 1, 1, true, true
		}
		return 0, 0, true, true
	case int64:
		return x, float64(x), true, true
	case float64:
		return 0, x, false, true
	}
	return 0, 0, false, false
}

// cmpIntFloat compares an int64 with a float64 exactly. 2 means unordered (NaN).
func cmpIntFloat(i int64, f float64) int {
	switch {
	case math.IsNaN(f):
		return 2
	case f >= 9.223372036854775808e18:
		return -1
	case f < -9.223372036854775808e18:
		return 1
	}
	t := math.Trunc(f)
	ti := int64(t)
	switch {
	case i < ti:
		return -1
	case i > ti:
		return 1
	case f > t:
		return -1
	case f < t:
		return 1
	}
	return 0
}

// cmpNum compares two numbers; 2 means unordered.
func cmpNum(ai int64, af float64, aInt bool, bi int64, bf float64, bInt bool) int {
	switch {
	case aInt && bInt:
		switch {
		case ai < bi:
			return -1
		case ai > bi:
			return 1
		}
		return 0
	case aInt:
		return cmpIntFloat(ai, bf)
	case bInt:
		c := cmpIntFloat(bi, af)
		if c == 2 {
			return 2
		}
		return -c
	}
	switch {
	case af < bf:
		return -1
	case af > bf:
		return 1
	case af == bf:
		return 0
	}
	return 2
}

var errDepth = &RuntimeError{Msg: "value is nested too deeply (or is cyclic)"}

// equal implements ==.
func (m *machine) equal(a, b Value, depth int) (bool, error) {
	if ai, af, aInt, ok := asNum(a); ok {
		bi, bf, bInt, ok := asNum(b)
		if !ok {
			return false, nil
		}
		return cmpNum(ai, af, aInt, bi, bf, bInt) == 0, nil
	}
	switch x := a.(type) {
	case nil:
		return b == nil, nil
	case string:
		y, ok := b.(string)
		if !ok || len(x) != len(y) {
			return false, nil
		}
		if len(x) >= 1024 {
			if err := m.work(len(x)); err != nil {
				return false, err
			}
		}
		return x == y, nil
	case *List:
		y, ok := b.(*List)
		if !ok {
			return false, nil
		}
		return m.equalSeq(x.items, y.items, depth)
	case *Tuple:
		y, ok := b.(*Tuple)
		if !ok {
			return false, nil
		}
		return m.equalSeq(x.items, y.items, depth)
	case *Dict:
		y, ok := b.(*Dict)
		if !ok {
			return false, nil
		}
		if x == y {
			return true, nil
		}
		if len(x.keys) != len(y.keys) {
			return false, nil
		}
		if depth >= m.lim.MaxDepth {
			return false, errDepth
		}
		for i, hk := range x.hk {
			j := y.find(hk)
			if j < 0 {
				return false, nil
			}
			if err := m.tick(); err != nil {
				return false, err
			}
			if bothNaN(x.vals[i], y.vals[j]) {
				return false, errNaNIdentity
			}
			eq, err := m.equal(x.vals[i], y.vals[j], depth+1)
			if err != nil || !eq {
				return false, err
			}
		}
		return true, nil
	case *Range:
		y, ok := b.(*Range)
		if !ok {
			return false, nil
		}
		if x.n != y.n {
			return false, nil
		}
		return x.n == 0 || x.start == y.start && (x.n == 1 || x.step == y.step), nil
	case *dictView:
		if y, ok := b.(*dictView); ok && x.d == y.d && x.kind == y.kind {
			return true, nil
		}
		return false, &RuntimeError{Msg: "comparing dict views with == is not supported in stllm (use list(...) or sorted(...))"}
	}
	if _, ok := b.(*dictView); ok {
		return false, &RuntimeError{Msg: "comparing dict views with == is not supported in stllm (use list(...) or sorted(...))"}
	}
	return false, nil
}

func (m *machine) equalSeq(x, y []Value, depth int) (bool, error) {
	if len(x) != len(y) {
		return false, nil
	}
	if len(x) == 0 {
		return true, nil
	}
	if depth >= m.lim.MaxDepth {
		return false, errDepth
	}
	for i := range x {
		if err := m.tick(); err != nil {
			return false, err
		}
		if bothNaN(x[i], y[i]) {
			return false, errNaNIdentity
		}
		eq, err := m.equal(x[i], y[i], depth+1)
		if err != nil || !eq {
			return false, err
		}
	}
	return true, nil
}

// Python compares container elements with `is` before ==, so a NaN is "equal" to itself inside a list
// but not to another NaN. Floats have no identity here: the one ambiguous case is refused.
var errNaNIdentity = &RuntimeError{Msg: "comparing NaN with NaN inside a container is not supported in stllm"}

func bothNaN(a, b Value) bool {
	x, ok := a.(float64)
	if !ok || x == x {
		return false
	}
	y, ok := b.(float64)
	return ok && y != y
}

// compare orders a and b for <, <=, >, >=: -1, 0, 1, or 2 when unordered (NaN involved).
func (m *machine) compare(a, b Value, op string, depth int) (int, error) {
	if ai, af, aInt, ok := asNum(a); ok {
		if bi, bf, bInt, ok := asNum(b); ok {
			return cmpNum(ai, af, aInt, bi, bf, bInt), nil
		}
	}
	switch x := a.(type) {
	case string:
		if y, ok := b.(string); ok {
			if err := m.work(min(len(x), len(y))); err != nil {
				return 0, err
			}
			return strings.Compare(x, y), nil
		}
	case *List:
		if y, ok := b.(*List); ok {
			return m.compareSeq(x.items, y.items, op, depth)
		}
	case *Tuple:
		if y, ok := b.(*Tuple); ok {
			return m.compareSeq(x.items, y.items, op, depth)
		}
	}
	return 0, &RuntimeError{Msg: "'" + op + "' not supported between instances of '" + typeName(a) + "' and '" + typeName(b) + "'"}
}

func (m *machine) compareSeq(x, y []Value, op string, depth int) (int, error) {
	if depth >= m.lim.MaxDepth {
		return 0, errDepth
	}
	for i := 0; i < len(x) && i < len(y); i++ {
		if err := m.tick(); err != nil {
			return 0, err
		}
		eq, err := m.equal(x[i], y[i], depth+1)
		if err != nil {
			return 0, err
		}
		if !eq {
			return m.compare(x[i], y[i], op, depth+1)
		}
	}
	switch {
	case len(x) < len(y):
		return -1, nil
	case len(x) > len(y):
		return 1, nil
	}
	return 0, nil
}

// ---- str() / repr() ----

// pyFloatRepr formats f like Python's repr(float).
func pyFloatRepr(f float64) string {
	switch {
	case math.IsNaN(f):
		return "nan"
	case math.IsInf(f, 1):
		return "inf"
	case math.IsInf(f, -1):
		return "-inf"
	}
	e := strconv.FormatFloat(f, 'e', -1, 64)
	exp, _ := strconv.Atoi(e[strings.IndexByte(e, 'e')+1:])
	if exp < -4 || exp >= 16 {
		return e
	}
	s := strconv.FormatFloat(f, 'f', -1, 64)
	if !strings.ContainsRune(s, '.') {
		s += ".0"
	}
	return s
}

// pyStrRepr formats s like Python's repr(str).
func pyStrRepr(s string) string {
	quote := byte('\'')
	if strings.IndexByte(s, '\'') >= 0 && strings.IndexByte(s, '"') < 0 {
		quote = '"'
	}
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte(quote)
	const hex = "0123456789abcdef"
	for _, r := range s {
		switch {
		case r == rune(quote) || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < ' ' || r == 0x7f:
			b.WriteString(`\x`)
			b.WriteByte(hex[r>>4])
			b.WriteByte(hex[r&15])
		case r < 0x7f:
			b.WriteByte(byte(r))
		case unicode.IsPrint(r):
			b.WriteRune(r)
		case r < 0x100:
			b.WriteString(`\x`)
			b.WriteByte(hex[r>>4])
			b.WriteByte(hex[r&15])
		case r < 0x10000:
			b.WriteString(`\u`)
			for sh := 12; sh >= 0; sh -= 4 {
				b.WriteByte(hex[(r>>sh)&15])
			}
		default:
			b.WriteString(`\U`)
			for sh := 28; sh >= 0; sh -= 4 {
				b.WriteByte(hex[(r>>sh)&15])
			}
		}
	}
	b.WriteByte(quote)
	return b.String()
}

// outBuf is a string builder that charges MaxAlloc before it grows.
type outBuf struct {
	m *machine
	b strings.Builder
}

func (o *outBuf) str(s string) error {
	if err := o.m.alloc(len(s)); err != nil {
		return err
	}
	o.b.WriteString(s)
	return nil
}

// str implements str(v).
func (m *machine) str(v Value) (string, error) {
	switch x := v.(type) {
	case string:
		return x, nil
	case nil:
		return "None", nil
	case bool:
		if x {
			return "True", nil
		}
		return "False", nil
	}
	return m.repr(v)
}

// repr implements repr(v).
func (m *machine) repr(v Value) (string, error) {
	switch x := v.(type) {
	case nil:
		return "None", nil
	case bool:
		if x {
			return "True", nil
		}
		return "False", nil
	case int64:
		if err := m.alloc(szStr + 20); err != nil {
			return "", err
		}
		return strconv.FormatInt(x, 10), nil
	case float64:
		if err := m.alloc(szStr + 24); err != nil {
			return "", err
		}
		return pyFloatRepr(x), nil
	}
	o := &outBuf{m: m}
	if err := m.alloc(szStr); err != nil {
		return "", err
	}
	if err := m.reprTo(o, v, 0); err != nil {
		return "", err
	}
	return o.b.String(), nil
}

func (m *machine) reprTo(o *outBuf, v Value, depth int) error {
	if err := m.tick(); err != nil {
		return err
	}
	switch x := v.(type) {
	case nil:
		return o.str("None")
	case bool:
		if x {
			return o.str("True")
		}
		return o.str("False")
	case int64:
		return o.str(strconv.FormatInt(x, 10))
	case float64:
		return o.str(pyFloatRepr(x))
	case string:
		if err := m.alloc(len(x) + 2); err != nil { // the escaped copy, charged again when appended
			return err
		}
		if err := m.work(len(x)); err != nil {
			return err
		}
		return o.str(pyStrRepr(x))
	case *List:
		return m.reprSeq(o, x.items, "[", "]", false, depth)
	case *Tuple:
		return m.reprSeq(o, x.items, "(", ")", len(x.items) == 1, depth)
	case *Dict:
		if depth >= m.lim.MaxDepth {
			return errDepth
		}
		if err := o.str("{"); err != nil {
			return err
		}
		for i, k := range x.keys {
			if i > 0 {
				if err := o.str(", "); err != nil {
					return err
				}
			}
			if err := m.reprTo(o, k, depth+1); err != nil {
				return err
			}
			if err := o.str(": "); err != nil {
				return err
			}
			if err := m.reprTo(o, x.vals[i], depth+1); err != nil {
				return err
			}
		}
		return o.str("}")
	case *Range:
		s := "range(" + strconv.FormatInt(x.start, 10) + ", " + strconv.FormatInt(x.stop, 10)
		if x.step != 1 {
			s += ", " + strconv.FormatInt(x.step, 10)
		}
		return o.str(s + ")")
	case *dictView:
		if err := o.str(typeName(x) + "("); err != nil {
			return err
		}
		items, err := m.viewItems(x)
		if err != nil {
			return err
		}
		if err := m.reprSeq(o, items, "[", "]", false, depth); err != nil {
			return err
		}
		return o.str(")")
	}
	return &RuntimeError{Msg: "cannot convert " + typeName(v) + " to a string"}
}

func (m *machine) reprSeq(o *outBuf, items []Value, open, close string, trailingComma bool, depth int) error {
	if depth >= m.lim.MaxDepth {
		return errDepth
	}
	if err := o.str(open); err != nil {
		return err
	}
	for i, e := range items {
		if i > 0 {
			if err := o.str(", "); err != nil {
				return err
			}
		}
		if err := m.reprTo(o, e, depth+1); err != nil {
			return err
		}
	}
	if trailingComma {
		if err := o.str(","); err != nil {
			return err
		}
	}
	return o.str(close)
}

// viewItems materialises a dict view.
func (m *machine) viewItems(x *dictView) ([]Value, error) {
	d := x.d
	switch x.kind {
	case viewKeys:
		return d.keys, nil
	case viewValues:
		return d.vals, nil
	}
	if err := m.alloc(szList + len(d.keys)*(szElem+szList+2*szElem)); err != nil {
		return nil, err
	}
	out := make([]Value, len(d.keys))
	for i := range d.keys {
		out[i] = &Tuple{items: []Value{d.keys[i], d.vals[i]}}
	}
	return out, nil
}

// ---- Python string helpers ----

func isPySpace(r rune) bool {
	if r < 0x80 {
		return r == ' ' || r >= 0x09 && r <= 0x0d || r >= 0x1c && r <= 0x1f
	}
	return inRanges(pySpaceRanges, r)
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// pyLower implements str.lower(), including the final-sigma rule. changed is false when s is returned.
func pyLower(s string) string {
	i := 0
	for ; i < len(s); i++ {
		c := s[i]
		if c >= utf8.RuneSelf || c >= 'A' && c <= 'Z' {
			break
		}
	}
	if i == len(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 8)
	b.WriteString(s[:i])
	for j := i; j < len(s); {
		c := s[j]
		if c < utf8.RuneSelf {
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			b.WriteByte(c)
			j++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[j:])
		switch {
		case r == 0x3A3:
			if finalSigma(s, j, j+size) {
				b.WriteRune(0x3C2)
			} else {
				b.WriteRune(0x3C3)
			}
		case r == 0x130:
			b.WriteString(pyLowerSpecial[r])
		default:
			b.WriteRune(unicode.ToLower(r))
		}
		j += size
	}
	return b.String()
}

func isCaseIgnorable(r rune) bool { return inRanges(pyCaseIgnorableRanges, r) }
func isCasedNI(r rune) bool       { return inRanges(pyCasedRanges, r) }

// finalSigma applies CPython's rule for U+03A3 at s[start:end]: preceded by a cased letter and not
// followed by one, skipping case-ignorable characters.
func finalSigma(s string, start, end int) bool {
	j := start
	var r rune
	found := false
	for j > 0 {
		var size int
		r, size = utf8.DecodeLastRuneInString(s[:j])
		j -= size
		if !isCaseIgnorable(r) {
			found = true
			break
		}
	}
	if !found || !isCasedNI(r) {
		return false
	}
	for j = end; j < len(s); {
		r2, size := utf8.DecodeRuneInString(s[j:])
		j += size
		if !isCaseIgnorable(r2) {
			return !isCasedNI(r2)
		}
	}
	return true
}

// pyUpper implements str.upper().
func pyUpper(s string) string {
	i := 0
	for ; i < len(s); i++ {
		c := s[i]
		if c >= utf8.RuneSelf || c >= 'a' && c <= 'z' {
			break
		}
	}
	if i == len(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 8)
	b.WriteString(s[:i])
	for j := i; j < len(s); {
		c := s[j]
		if c < utf8.RuneSelf {
			if c >= 'a' && c <= 'z' {
				c -= 'a' - 'A'
			}
			b.WriteByte(c)
			j++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[j:])
		if sp, ok := pyUpperSpecial[r]; ok {
			b.WriteString(sp)
		} else {
			b.WriteRune(unicode.ToUpper(r))
		}
		j += size
	}
	return b.String()
}

func pyStrip(s string, left, right bool) string {
	if left {
		s = strings.TrimLeftFunc(s, isPySpace)
	}
	if right {
		s = strings.TrimRightFunc(s, isPySpace)
	}
	return s
}

// pyFields implements str.split() without separator, at most maxsplit splits (-1: unlimited).
func pyFields(s string, maxsplit int64) []string {
	var out []string
	i := 0
	for {
		for i < len(s) {
			r, size := utf8.DecodeRuneInString(s[i:])
			if !isPySpace(r) {
				break
			}
			i += size
		}
		if i >= len(s) {
			return out
		}
		if maxsplit >= 0 && int64(len(out)) >= maxsplit {
			return append(out, s[i:])
		}
		j := i
		for j < len(s) {
			r, size := utf8.DecodeRuneInString(s[j:])
			if isPySpace(r) {
				break
			}
			j += size
		}
		out = append(out, s[i:j])
		i = j
	}
}

// countFields returns len(s.split()).
func countFields(s string) int {
	n := 0
	in := false
	for _, r := range s {
		if isPySpace(r) {
			in = false
		} else if !in {
			in = true
			n++
		}
	}
	return n
}

// runeOffset converts a code-point index (0 <= i) into a byte offset, clamped to len(s).
func runeOffset(s string, i int64) int {
	if i <= 0 {
		return 0
	}
	if i >= int64(len(s)) {
		return len(s)
	}
	off := 0
	for off < len(s) && i > 0 {
		c := s[off]
		if c < utf8.RuneSelf {
			off++
		} else {
			_, size := utf8.DecodeRuneInString(s[off:])
			off += size
		}
		i--
	}
	return off
}

// needsCase reports whether str.lower() (upper false) or str.upper() (upper true) would change s.
func needsCase(s string, upper bool) bool {
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			if upper && c >= 'a' && c <= 'z' || !upper && c >= 'A' && c <= 'Z' {
				return true
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if upper {
			if _, special := pyUpperSpecial[r]; special || unicode.ToUpper(r) != r {
				return true
			}
		} else if r == 0x3A3 || r == 0x130 || unicode.ToLower(r) != r {
			return true
		}
		i += size
	}
	return false
}
