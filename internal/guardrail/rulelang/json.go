package rulelang

import (
	"math"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// ---- json_parse: Python's json.loads ----

type jsonParser struct {
	m *machine
	s string
	i int
}

var errJSONDepth = &RuntimeError{Msg: "json_parse(): document is nested too deeply"}

// jsonParse returns None for what json.loads rejects (LiteLLM's json_parse swallows the error).
func (m *machine) jsonParse(s string) (Value, error) {
	if err := m.work(len(s)); err != nil {
		return nil, err
	}
	p := &jsonParser{m: m, s: s}
	p.ws()
	v, ok, err := p.value(0)
	if err != nil || !ok {
		return nil, err
	}
	p.ws()
	if p.i != len(p.s) {
		return nil, nil // extra data
	}
	return v, nil
}

func (p *jsonParser) ws() {
	for p.i < len(p.s) {
		switch p.s[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		default:
			return
		}
	}
}

func (p *jsonParser) lit(word string, v Value) (Value, bool, error) {
	if strings.HasPrefix(p.s[p.i:], word) {
		p.i += len(word)
		return v, true, nil
	}
	return nil, false, nil
}

func (p *jsonParser) value(depth int) (Value, bool, error) {
	if err := p.m.tick(); err != nil {
		return nil, false, err
	}
	if p.i >= len(p.s) {
		return nil, false, nil
	}
	switch c := p.s[p.i]; c {
	case '"':
		return p.str()
	case '{':
		if depth >= p.m.lim.MaxDepth {
			return nil, false, errJSONDepth
		}
		if err := p.m.alloc(szDict); err != nil {
			return nil, false, err
		}
		p.i++
		d := newDict(0)
		p.ws()
		if p.i < len(p.s) && p.s[p.i] == '}' {
			p.i++
			return d, true, nil
		}
		for {
			p.ws()
			if p.i >= len(p.s) || p.s[p.i] != '"' {
				return nil, false, nil
			}
			k, ok, err := p.str()
			if err != nil || !ok {
				return nil, false, err
			}
			p.ws()
			if p.i >= len(p.s) || p.s[p.i] != ':' {
				return nil, false, nil
			}
			p.i++
			p.ws()
			v, ok, err := p.value(depth + 1)
			if err != nil || !ok {
				return nil, false, err
			}
			if err := p.m.dictSet(d, k, v); err != nil {
				return nil, false, err
			}
			p.ws()
			if p.i >= len(p.s) {
				return nil, false, nil
			}
			if p.s[p.i] == ',' {
				p.i++
				continue
			}
			if p.s[p.i] == '}' {
				p.i++
				return d, true, nil
			}
			return nil, false, nil
		}
	case '[':
		if depth >= p.m.lim.MaxDepth {
			return nil, false, errJSONDepth
		}
		if err := p.m.alloc(szList); err != nil {
			return nil, false, err
		}
		p.i++
		l := &List{items: []Value{}}
		p.ws()
		if p.i < len(p.s) && p.s[p.i] == ']' {
			p.i++
			return l, true, nil
		}
		for {
			p.ws()
			v, ok, err := p.value(depth + 1)
			if err != nil || !ok {
				return nil, false, err
			}
			if err := p.m.alloc(szElem); err != nil {
				return nil, false, err
			}
			l.items = append(l.items, v)
			p.ws()
			if p.i >= len(p.s) {
				return nil, false, nil
			}
			if p.s[p.i] == ',' {
				p.i++
				continue
			}
			if p.s[p.i] == ']' {
				p.i++
				return l, true, nil
			}
			return nil, false, nil
		}
	case 't':
		return p.lit("true", true)
	case 'f':
		return p.lit("false", false)
	case 'n':
		return p.lit("null", nil)
	case 'N':
		return p.lit("NaN", math.NaN())
	case 'I':
		return p.lit("Infinity", math.Inf(1))
	default:
		if c == '-' && strings.HasPrefix(p.s[p.i:], "-Infinity") {
			p.i += len("-Infinity")
			return math.Inf(-1), true, nil
		}
		if c == '-' || isDigit(c) {
			return p.number()
		}
	}
	return nil, false, nil
}

// number scans (-?(?:0|[1-9]\d*))(\.\d+)?([eE][-+]?\d+)?
func (p *jsonParser) number() (Value, bool, error) {
	start := p.i
	n := scanJSONNumber(p.s[p.i:])
	if n == 0 {
		return nil, false, nil
	}
	p.i += n
	v, ok, err := parseJSONNumber(p.s[start:p.i])
	return v, ok, err
}

// scanJSONNumber returns the length of the JSON number at the start of s (0: none).
func scanJSONNumber(s string) int {
	i := 0
	if i < len(s) && s[i] == '-' {
		i++
	}
	if i >= len(s) || !isDigit(s[i]) {
		return 0
	}
	if s[i] == '0' {
		i++
	} else {
		for i < len(s) && isDigit(s[i]) {
			i++
		}
	}
	if i+1 < len(s) && s[i] == '.' && isDigit(s[i+1]) {
		i += 2
		for i < len(s) && isDigit(s[i]) {
			i++
		}
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		j := i + 1
		if j < len(s) && (s[j] == '+' || s[j] == '-') {
			j++
		}
		if j < len(s) && isDigit(s[j]) {
			for j < len(s) && isDigit(s[j]) {
				j++
			}
			i = j
		}
	}
	return i
}

// parseJSONNumber converts a complete JSON number: an int when it has no fraction or exponent.
func parseJSONNumber(s string) (Value, bool, error) {
	if n := scanJSONNumber(s); n == 0 || n != len(s) {
		return nil, false, nil
	}
	if !strings.ContainsAny(s, ".eE") {
		v, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return nil, true, &RuntimeError{Msg: "JSON integer does not fit in 64 bits (stllm integers are int64)"}
		}
		return v, true, nil
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil && !math.IsInf(f, 0) {
		return nil, false, nil
	}
	return f, true, nil
}

func (p *jsonParser) str() (Value, bool, error) {
	p.i++ // opening quote
	start := p.i
	// Fast path: no escapes.
	for p.i < len(p.s) {
		c := p.s[p.i]
		if c == '"' {
			s := p.s[start:p.i]
			p.i++
			return s, true, nil
		}
		if c == '\\' {
			break
		}
		if c < 0x20 {
			return nil, false, nil
		}
		p.i++
	}
	if p.i >= len(p.s) {
		return nil, false, nil
	}
	// Bound the allocation by the bytes that remain in this string.
	end := p.i
	for end < len(p.s) && p.s[end] != '"' {
		if p.s[end] == '\\' {
			end++
		}
		end++
	}
	if end >= len(p.s) {
		return nil, false, nil
	}
	if err := p.m.alloc(szStr + end - start); err != nil {
		return nil, false, err
	}
	var b strings.Builder
	b.Grow(end - start)
	b.WriteString(p.s[start:p.i])
	for p.i < len(p.s) {
		c := p.s[p.i]
		switch {
		case c == '"':
			p.i++
			return b.String(), true, nil
		case c < 0x20:
			return nil, false, nil
		case c != '\\':
			b.WriteByte(c)
			p.i++
		default:
			p.i++
			if p.i >= len(p.s) {
				return nil, false, nil
			}
			e := p.s[p.i]
			p.i++
			switch e {
			case '"', '\\', '/':
				b.WriteByte(e)
			case 'b':
				b.WriteByte(8)
			case 'f':
				b.WriteByte(12)
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'u':
				r, ok := p.hex4()
				if !ok {
					return nil, false, nil
				}
				if utf16.IsSurrogate(r) {
					// A high surrogate followed by \uDC00-\uDFFF is one code point; a lone surrogate
					// cannot exist in a UTF-8 string and becomes U+FFFD.
					r2 := rune(utf8.RuneError)
					if r < 0xDC00 && strings.HasPrefix(p.s[p.i:], `\u`) {
						save := p.i
						p.i += 2
						lo, ok := p.hex4()
						if ok && lo >= 0xDC00 && lo <= 0xDFFF {
							r2 = utf16.DecodeRune(r, lo)
						} else {
							p.i = save
						}
					}
					r = r2
				}
				b.WriteRune(r)
			default:
				return nil, false, nil
			}
		}
	}
	return nil, false, nil
}

func (p *jsonParser) hex4() (rune, bool) {
	if p.i+4 > len(p.s) {
		return 0, false
	}
	v := 0
	for k := 0; k < 4; k++ {
		h := hexVal(p.s[p.i+k])
		if h < 0 {
			return 0, false
		}
		v = v*16 + h
	}
	p.i += 4
	return rune(v), true
}

// ---- json_stringify: Python's json.dumps with default arguments ----

// jsonKey renders a dict key the way json.dumps does; ok is false for unsupported key types.
func jsonKey(k Value) (string, bool) {
	switch x := k.(type) {
	case string:
		return x, true
	case nil:
		return "null", true
	case bool:
		if x {
			return "true", true
		}
		return "false", true
	case int64:
		return strconv.FormatInt(x, 10), true
	case float64:
		return jsonFloat(x), true
	}
	return "", false
}

func jsonFloat(f float64) string {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	}
	return pyFloatRepr(f)
}

// jsonQuote renders a string with ensure_ascii=True.
func jsonQuote(s string) string {
	const hex = "0123456789abcdef"
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	u := func(v rune) {
		b.WriteString(`\u`)
		for sh := 12; sh >= 0; sh -= 4 {
			b.WriteByte(hex[(v>>sh)&15])
		}
	}
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r >= ' ' && r <= '~':
			b.WriteByte(byte(r))
		case r < 0x10000:
			u(r)
		default:
			hi, lo := utf16.EncodeRune(r)
			u(hi)
			u(lo)
		}
	}
	b.WriteByte('"')
	return b.String()
}

type jsonFail struct{}

func (jsonFail) Error() string { return "not JSON serializable" }

// jsonStringify returns "" for what json.dumps raises TypeError/ValueError on (unsupported types,
// circular references), as LiteLLM's json_stringify does.
func (m *machine) jsonStringify(v Value) (Value, error) {
	o := &outBuf{m: m}
	if err := m.alloc(szStr); err != nil {
		return nil, err
	}
	var path []any
	if err := m.jsonTo(o, v, &path); err != nil {
		if _, soft := err.(jsonFail); soft {
			return "", nil
		}
		return nil, err
	}
	return o.b.String(), nil
}

func (m *machine) jsonTo(o *outBuf, v Value, path *[]any) error {
	if err := m.tick(); err != nil {
		return err
	}
	enter := func(c any) error {
		for _, p := range *path {
			if p == c {
				return jsonFail{} // circular reference
			}
		}
		if len(*path) >= m.lim.MaxDepth {
			return &RuntimeError{Msg: "json_stringify(): value is nested too deeply"}
		}
		*path = append(*path, c)
		return nil
	}
	seq := func(c any, items []Value) error {
		if len(items) == 0 {
			return o.str("[]")
		}
		if err := enter(c); err != nil {
			return err
		}
		if err := o.str("["); err != nil {
			return err
		}
		for i, e := range items {
			if i > 0 {
				if err := o.str(", "); err != nil {
					return err
				}
			}
			if err := m.jsonTo(o, e, path); err != nil {
				return err
			}
		}
		*path = (*path)[:len(*path)-1]
		return o.str("]")
	}
	switch x := v.(type) {
	case nil:
		return o.str("null")
	case bool:
		if x {
			return o.str("true")
		}
		return o.str("false")
	case int64:
		return o.str(strconv.FormatInt(x, 10))
	case float64:
		return o.str(jsonFloat(x))
	case string:
		if err := m.work(len(x)); err != nil {
			return err
		}
		if err := m.alloc(6 * len(x)); err != nil { // worst case of the escaped copy
			return err
		}
		return o.str(jsonQuote(x))
	case *List:
		return seq(x, x.items)
	case *Tuple:
		return seq(x, x.items)
	case *Dict:
		if len(x.keys) == 0 {
			return o.str("{}")
		}
		if err := enter(x); err != nil {
			return err
		}
		if err := o.str("{"); err != nil {
			return err
		}
		for i, k := range x.keys {
			ks, ok := jsonKey(k)
			if !ok {
				return jsonFail{}
			}
			if i > 0 {
				if err := o.str(", "); err != nil {
					return err
				}
			}
			if err := m.alloc(6 * len(ks)); err != nil {
				return err
			}
			if err := o.str(jsonQuote(ks)); err != nil {
				return err
			}
			if err := o.str(": "); err != nil {
				return err
			}
			if err := m.jsonTo(o, x.vals[i], path); err != nil {
				return err
			}
		}
		*path = (*path)[:len(*path)-1]
		return o.str("}")
	}
	return jsonFail{}
}

// ---- json_schema_valid ----

// Supported keywords. LiteLLM validates with the jsonschema package (Draft 2020-12 by default); this
// implements the keywords below with that semantics and refuses every other keyword, so a schema is
// never validated more loosely than LiteLLM would.
var schemaAnnotations = map[string]bool{"title": true, "description": true, "default": true, "examples": true, "$comment": true}

var schemaTypes = map[string]bool{"object": true, "array": true, "string": true, "number": true, "integer": true, "boolean": true, "null": true}

type schemaInvalid struct{}

func (schemaInvalid) Error() string { return "invalid schema" }

func (m *machine) jsonSchemaValid(obj, schema Value) (Value, error) {
	if err := m.checkSchema(schema, 0); err != nil {
		if _, bad := err.(schemaInvalid); bad {
			return false, nil // jsonschema raises SchemaError; LiteLLM returns False
		}
		return nil, err
	}
	return m.schemaMatch(obj, schema, 0)
}

func schemaStrList(v Value) ([]string, bool) {
	l, ok := v.(*List)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(l.items))
	seen := map[string]bool{}
	for _, e := range l.items {
		s, ok := e.(string)
		if !ok || seen[s] {
			return nil, false
		}
		seen[s] = true
		out = append(out, s)
	}
	return out, true
}

// checkSchema validates the schema itself (the metaschema check jsonschema runs first).
func (m *machine) checkSchema(schema Value, depth int) error {
	if depth > m.lim.MaxDepth {
		return &RuntimeError{Msg: "json_schema_valid(): schema is nested too deeply"}
	}
	if err := m.tick(); err != nil {
		return err
	}
	d, ok := schema.(*Dict)
	if !ok {
		if _, isBool := schema.(bool); isBool {
			return nil
		}
		return schemaInvalid{}
	}
	for i, k := range d.keys {
		ks, ok := k.(string)
		if !ok {
			return &RuntimeError{Msg: "json_schema_valid(): schema keys must be strings"}
		}
		v := d.vals[i]
		switch ks {
		case "type":
			if s, ok := v.(string); ok {
				if !schemaTypes[s] {
					return schemaInvalid{}
				}
				continue
			}
			names, ok := schemaStrList(v)
			if !ok {
				return schemaInvalid{}
			}
			for _, n := range names {
				if !schemaTypes[n] {
					return schemaInvalid{}
				}
			}
		case "required":
			if _, ok := schemaStrList(v); !ok {
				return schemaInvalid{}
			}
		case "properties":
			pd, ok := v.(*Dict)
			if !ok {
				return schemaInvalid{}
			}
			for j, pk := range pd.keys {
				if _, ok := pk.(string); !ok {
					return &RuntimeError{Msg: "json_schema_valid(): property names must be strings"}
				}
				if err := m.checkSchema(pd.vals[j], depth+1); err != nil {
					return err
				}
			}
		case "items", "additionalProperties":
			if err := m.checkSchema(v, depth+1); err != nil {
				return err
			}
		case "enum":
			if _, ok := v.(*List); !ok {
				return schemaInvalid{}
			}
		case "title", "description", "$comment":
			if _, ok := v.(string); !ok {
				return schemaInvalid{}
			}
		case "examples":
			if _, ok := v.(*List); !ok {
				return schemaInvalid{}
			}
		case "default":
		default:
			return &RuntimeError{Msg: "json_schema_valid(): schema keyword " + truncate(pyStrRepr(ks), 60) +
				" is not supported in stllm (supported: type, required, properties, items, additionalProperties, enum)"}
		}
	}
	return nil
}

func schemaTypeOK(name string, v Value) bool {
	switch name {
	case "object":
		_, ok := v.(*Dict)
		return ok
	case "array":
		_, ok := v.(*List)
		return ok
	case "string":
		_, ok := v.(string)
		return ok
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "null":
		return v == nil
	case "number":
		switch v.(type) {
		case int64, float64:
			return true
		}
	case "integer":
		switch x := v.(type) {
		case int64:
			return true
		case float64:
			return x == math.Trunc(x) && !math.IsInf(x, 0)
		}
	}
	return false
}

func (m *machine) schemaMatch(obj, schema Value, depth int) (bool, error) {
	if depth > m.lim.MaxDepth {
		return false, &RuntimeError{Msg: "json_schema_valid(): value is nested too deeply"}
	}
	if err := m.tick(); err != nil {
		return false, err
	}
	if b, ok := schema.(bool); ok {
		return b, nil
	}
	d := schema.(*Dict)
	if t, ok := d.lookup("type"); ok {
		match := false
		if s, isStr := t.(string); isStr {
			match = schemaTypeOK(s, obj)
		} else {
			for _, e := range t.(*List).items {
				if schemaTypeOK(e.(string), obj) {
					match = true
					break
				}
			}
		}
		if !match {
			return false, nil
		}
	}
	if en, ok := d.lookup("enum"); ok {
		found := false
		for _, e := range en.(*List).items {
			eq, err := m.jsonEqual(obj, e, 0)
			if err != nil {
				return false, err
			}
			if eq {
				found = true
				break
			}
		}
		if !found {
			return false, nil
		}
	}
	switch x := obj.(type) {
	case *Dict:
		if req, ok := d.lookup("required"); ok {
			for _, e := range req.(*List).items {
				if _, has := x.lookup(e.(string)); !has {
					return false, nil
				}
			}
		}
		var props *Dict
		if pv, ok := d.lookup("properties"); ok {
			props = pv.(*Dict)
			for i, pk := range props.keys {
				if v, has := x.lookup(pk.(string)); has {
					ok, err := m.schemaMatch(v, props.vals[i], depth+1)
					if err != nil || !ok {
						return false, err
					}
				}
			}
		}
		if ap, ok := d.lookup("additionalProperties"); ok {
			for i, k := range x.keys {
				if ks, isStr := k.(string); isStr && props != nil {
					if _, declared := props.lookup(ks); declared {
						continue
					}
				}
				ok, err := m.schemaMatch(x.vals[i], ap, depth+1)
				if err != nil || !ok {
					return false, err
				}
			}
		}
	case *List:
		if it, ok := d.lookup("items"); ok {
			for _, e := range x.items {
				ok, err := m.schemaMatch(e, it, depth+1)
				if err != nil || !ok {
					return false, err
				}
			}
		}
	}
	return true, nil
}

// jsonEqual is jsonschema's equality for enum: like ==, except that booleans equal only booleans.
func (m *machine) jsonEqual(a, b Value, depth int) (bool, error) {
	if depth > m.lim.MaxDepth {
		return false, errDepth
	}
	if err := m.tick(); err != nil {
		return false, err
	}
	_, aBool := a.(bool)
	_, bBool := b.(bool)
	if aBool != bBool {
		return false, nil
	}
	switch x := a.(type) {
	case *List:
		y, ok := b.(*List)
		if !ok || len(x.items) != len(y.items) {
			return false, nil
		}
		for i := range x.items {
			eq, err := m.jsonEqual(x.items[i], y.items[i], depth+1)
			if err != nil || !eq {
				return false, err
			}
		}
		return true, nil
	case *Dict:
		y, ok := b.(*Dict)
		if !ok || len(x.keys) != len(y.keys) {
			return false, nil
		}
		for i, hk := range x.hk {
			j := y.find(hk)
			if j < 0 {
				return false, nil
			}
			eq, err := m.jsonEqual(x.vals[i], y.vals[j], depth+1)
			if err != nil || !eq {
				return false, err
			}
		}
		return true, nil
	}
	return m.equal(a, b, depth)
}
