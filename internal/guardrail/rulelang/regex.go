package rulelang

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Regular expressions are written in Python `re` syntax and executed by Go's regexp (RE2). The pattern
// is translated rather than passed through, because the two dialects disagree silently in places
// (\d \w \s are Unicode-aware in Python, `[[:alpha:]]` and `{,n}` mean different things, `$` matches
// before a trailing newline in Python, \Z vs \z, ...). What RE2 cannot express is refused.

type reMode uint8

const (
	reSearch reMode = iota // regex_match: re.search, result used as a bool
	reFull                 // regex_match_all: re.fullmatch
	reIter                 // regex_replace / regex_find_all: successive matches
)

type reKey struct {
	pat   string
	flags int64
	mode  reMode
}

type reSpec struct {
	pattern, flags, repl int // parameter indexes; repl is -1 when absent
	mode                 reMode
	noEmpty              bool // the pattern must not be able to match the empty string
}

type compiledRe struct {
	re       *regexp.Regexp
	nullable bool
	minLen   int // lower bound of a match length in bytes, at least 1 unless nullable
	cost     int // step multiplier: 1 + RE2 instructions / 128
	// alt is set for reIter patterns containing a non-multiline `$`: the same pattern with `$` also
	// matching (and consuming) a newline that ends the text. See dollarAmbiguous.
	alt *regexp.Regexp
}

// reError reports why a pattern cannot be used. invalid: the pattern is not valid Python `re` syntax
// either (LiteLLM's primitives swallow re.error and return a fallback value); otherwise the pattern is
// valid Python that RE2 cannot express, or it exceeds a limit.
type reError struct {
	invalid bool
	msg     string
}

const errEmptyMatch = "the pattern can match the empty string; Python and RE2 disagree on empty matches, so such patterns are not supported here (use + instead of *, or anchor the pattern on something)"

// Python re flag bits.
const (
	reI = 2
	reM = 8
	reS = 16
	reU = 32
)

func checkReFlags(flags int64) string {
	if flags&^(reI|reM|reS|reU) != 0 {
		return fmt.Sprintf("regex flags value %d is not supported (supported bits: 2 IGNORECASE, 8 MULTILINE, 16 DOTALL, 32 UNICODE)", flags)
	}
	return ""
}

func invalidRe(format string, args ...any) *reError {
	return &reError{invalid: true, msg: "invalid regular expression: " + fmt.Sprintf(format, args...)}
}

func unsupportedRe(format string, args ...any) *reError {
	return &reError{msg: "regular expression not supported by RE2: " + fmt.Sprintf(format, args...)}
}

const (
	clsDigit = `\p{Nd}`
	clsWord  = `\p{L}\p{N}_`
	// str.isspace(): \t-\r, \x1c-\x1f, space, NEL, NBSP and the Unicode space separators.
	clsSpace = `\x{9}-\x{d}\x{1c}-\x{20}\x{85}\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}`
)

type reTrans struct {
	p         string
	i         int
	out       strings.Builder
	canRepeat bool
	multi     bool      // MULTILINE in effect
	icase     bool      // IGNORECASE in effect
	stack     []reFlags // flags saved per open group
	mode      reMode
	names     map[string]bool
	dollar    bool // a non-multiline `$` was translated
}

type reFlags struct{ multi, icase bool }

func (t *reTrans) eof() bool { return t.i >= len(t.p) }

func (t *reTrans) push() { t.stack = append(t.stack, reFlags{t.multi, t.icase}) }

// Python's IGNORECASE equates i, I, U+0130 and U+0131; Unicode simple case folding (RE2) only i and I.
func isTurkicI(r rune) bool { return r == 'i' || r == 'I' || r == 0x130 || r == 0x131 }

const turkicI = `iI\x{130}\x{131}`

func (t *reTrans) lit(r rune) {
	if t.icase && isTurkicI(r) {
		t.out.WriteString("[" + turkicI + "]")
		return
	}
	if r >= utf8.RuneSelf || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
		t.out.WriteRune(r)
		return
	}
	fmt.Fprintf(&t.out, `\x{%x}`, r)
}

// hex reads exactly n hex digits.
func (t *reTrans) hex(n int, esc string) (rune, *reError) {
	if t.i+n > len(t.p) {
		return 0, invalidRe("incomplete escape %s", esc)
	}
	v := 0
	for k := 0; k < n; k++ {
		h := hexVal(t.p[t.i+k])
		if h < 0 {
			return 0, invalidRe("incomplete escape %s", esc)
		}
		v = v*16 + h
	}
	t.i += n
	if v > 0x10FFFF {
		return 0, invalidRe("bad escape %s", esc)
	}
	if v >= 0xD800 && v <= 0xDFFF {
		return 0, unsupportedRe("surrogate code point in escape %s", esc)
	}
	return rune(v), nil
}

// charEscape handles the escapes that denote a single character in and outside classes. The letter has
// been consumed. ok is false when c is not such an escape.
func (t *reTrans) charEscape(c byte) (r rune, ok bool, err *reError) {
	switch c {
	case 'a':
		return 7, true, nil
	case 'f':
		return 12, true, nil
	case 'n':
		return '\n', true, nil
	case 'r':
		return '\r', true, nil
	case 't':
		return '\t', true, nil
	case 'v':
		return 11, true, nil
	case 'x':
		r, err = t.hex(2, `\x`)
		return r, true, err
	case 'u':
		r, err = t.hex(4, `\u`)
		return r, true, err
	case 'U':
		r, err = t.hex(8, `\U`)
		return r, true, err
	case 'N':
		return 0, true, unsupportedRe(`named character escapes \N{...}`)
	}
	return 0, false, nil
}

// octal reads the remaining digits of an octal escape whose first digit d has been consumed.
func (t *reTrans) octal(d byte, max int) (rune, *reError) {
	v := int(d - '0')
	for n := 1; n < max && !t.eof() && t.p[t.i] >= '0' && t.p[t.i] <= '7'; n++ {
		v = v*8 + int(t.p[t.i]-'0')
		t.i++
	}
	if v > 0o377 {
		return 0, invalidRe("octal escape value outside of range 0-0o377")
	}
	return rune(v), nil
}

func isOct(c byte) bool { return c >= '0' && c <= '7' }

func translateRegex(pat string, flags int64, mode reMode) (prefix, body string, dollar bool, rerr *reError) {
	t := &reTrans{p: pat, mode: mode, names: map[string]bool{}}
	fi, fm, fs := flags&reI != 0, flags&reM != 0, flags&reS != 0
	// Leading global inline flags.
	for strings.HasPrefix(t.p[t.i:], "(?") {
		j := t.i + 2
		for j < len(t.p) && strings.IndexByte("aiLmsux", t.p[j]) >= 0 {
			j++
		}
		if j == t.i+2 || j >= len(t.p) || t.p[j] != ')' {
			break
		}
		for _, c := range t.p[t.i+2 : j] {
			switch c {
			case 'i':
				fi = true
			case 'm':
				fm = true
			case 's':
				fs = true
			case 'u':
			case 'L':
				return "", "", false, invalidRe("bad inline flags: cannot use 'L' flag with a str pattern")
			case 'a':
				return "", "", false, unsupportedRe("the ASCII flag (?a)")
			case 'x':
				return "", "", false, unsupportedRe("the VERBOSE flag (?x)")
			}
		}
		t.i = j + 1
	}
	t.multi, t.icase = fm, fi
	if err := t.run(); err != nil {
		return "", "", false, err
	}
	if fi || fm || fs {
		prefix = "(?"
		if fi {
			prefix += "i"
		}
		if fm {
			prefix += "m"
		}
		if fs {
			prefix += "s"
		}
		prefix += ")"
	}
	return prefix, t.out.String(), t.dollar, nil
}

func (t *reTrans) run() *reError {
	for !t.eof() {
		r, size := utf8.DecodeRuneInString(t.p[t.i:])
		t.i += size
		switch r {
		case '\\':
			if err := t.escape(); err != nil {
				return err
			}
		case '[':
			if err := t.class(); err != nil {
				return err
			}
			t.canRepeat = true
		case '(':
			if strings.HasPrefix(t.p[t.i:], "?#") {
				// A comment is not an atom: skip it and leave canRepeat alone.
				end := strings.IndexByte(t.p[t.i:], ')')
				if end < 0 {
					return invalidRe("missing ), unterminated comment")
				}
				t.i += end + 1
				continue
			}
			if err := t.group(); err != nil {
				return err
			}
			t.canRepeat = false
		case ')':
			if len(t.stack) == 0 {
				return invalidRe("unbalanced parenthesis")
			}
			t.multi, t.icase = t.stack[len(t.stack)-1].multi, t.stack[len(t.stack)-1].icase
			t.stack = t.stack[:len(t.stack)-1]
			t.out.WriteByte(')')
			t.canRepeat = true
		case '|':
			t.out.WriteByte('|')
			t.canRepeat = false
		case '*', '+', '?':
			if !t.canRepeat {
				return invalidRe("nothing to repeat or multiple repeat at position %d", t.i-1)
			}
			t.out.WriteRune(r)
			if err := t.quantSuffix(); err != nil {
				return err
			}
		case '{':
			if err := t.brace(); err != nil {
				return err
			}
		case '^':
			t.out.WriteByte('^')
			t.canRepeat = false
		case '$':
			switch {
			case t.multi:
				t.out.WriteByte('$')
			case t.mode == reSearch:
				// Python's `$` also matches just before a newline that ends the text.
				t.out.WriteString(`(?:\n?\z)`)
				t.dollar = true
			default:
				t.out.WriteString(`\z`)
				t.dollar = true
			}
			t.canRepeat = false
		case '.':
			t.out.WriteByte('.')
			t.canRepeat = true
		default:
			t.lit(r)
			t.canRepeat = true
		}
	}
	if len(t.stack) > 0 {
		return invalidRe("missing ), unterminated subpattern")
	}
	return nil
}

// quantSuffix handles what may follow a quantifier: `?` (lazy) or `+` (possessive, unsupported).
func (t *reTrans) quantSuffix() *reError {
	t.canRepeat = false
	if t.eof() {
		return nil
	}
	switch t.p[t.i] {
	case '?':
		t.out.WriteByte('?')
		t.i++
	case '+':
		return unsupportedRe("possessive quantifiers")
	}
	return nil
}

func (t *reTrans) brace() *reError {
	// After '{'. Python: `{m}`, `{m,}`, `{,n}`, `{m,n}`, `{,}`; anything else is a literal '{'.
	j := t.i
	if j < len(t.p) && t.p[j] == '}' {
		t.lit('{')
		t.canRepeat = true
		return nil
	}
	lo, hi := "", ""
	for j < len(t.p) && isDigit(t.p[j]) {
		lo += string(t.p[j])
		j++
	}
	comma := false
	if j < len(t.p) && t.p[j] == ',' {
		comma = true
		j++
		for j < len(t.p) && isDigit(t.p[j]) {
			hi += string(t.p[j])
			j++
		}
	} else {
		hi = lo
	}
	if j >= len(t.p) || t.p[j] != '}' {
		t.lit('{')
		t.canRepeat = true
		return nil
	}
	t.i = j + 1
	if !t.canRepeat {
		return invalidRe("nothing to repeat or multiple repeat at position %d", t.i-1)
	}
	parse := func(s string) (int, *reError) {
		if s == "" {
			return -1, nil
		}
		if len(s) > 9 {
			return 0, unsupportedRe("repetition count %s exceeds 1000", s)
		}
		n, _ := strconv.Atoi(s)
		if n > 1000 {
			return 0, unsupportedRe("repetition count %d exceeds 1000", n)
		}
		return n, nil
	}
	min, err := parse(lo)
	if err != nil {
		return err
	}
	max, err := parse(hi)
	if err != nil {
		return err
	}
	if min < 0 {
		min = 0
	}
	if max >= 0 && max < min {
		return invalidRe("min repeat greater than max repeat")
	}
	switch {
	case !comma:
		fmt.Fprintf(&t.out, "{%d}", min)
	case max < 0:
		fmt.Fprintf(&t.out, "{%d,}", min)
	default:
		fmt.Fprintf(&t.out, "{%d,%d}", min, max)
	}
	return t.quantSuffix()
}

func (t *reTrans) escape() *reError {
	if t.eof() {
		return invalidRe("bad escape (end of pattern)")
	}
	r, size := utf8.DecodeRuneInString(t.p[t.i:])
	t.i += size
	t.canRepeat = true
	if r >= utf8.RuneSelf {
		t.lit(r)
		return nil
	}
	c := byte(r)
	switch c {
	case 'd':
		t.out.WriteString(clsDigit)
	case 'D':
		t.out.WriteString(`\P{Nd}`)
	case 'w':
		t.out.WriteString("[" + clsWord + "]")
	case 'W':
		t.out.WriteString("[^" + clsWord + "]")
	case 's':
		t.out.WriteString("[" + clsSpace + "]")
	case 'S':
		t.out.WriteString("[^" + clsSpace + "]")
	case 'b':
		t.out.WriteString(`\b`)
		t.canRepeat = false
	case 'B':
		t.out.WriteString(`\B`)
		t.canRepeat = false
	case 'A':
		t.out.WriteString(`\A`)
		t.canRepeat = false
	case 'Z', 'z':
		t.out.WriteString(`\z`)
		t.canRepeat = false
	case '0':
		v, err := t.octal(c, 3)
		if err != nil {
			return err
		}
		t.lit(v)
	case '1', '2', '3', '4', '5', '6', '7', '8', '9':
		// Three octal digits are a character; anything else is a backreference.
		if isOct(c) && t.i+1 < len(t.p) && isOct(t.p[t.i]) && isOct(t.p[t.i+1]) {
			v, err := t.octal(c, 3)
			if err != nil {
				return err
			}
			t.lit(v)
			return nil
		}
		return unsupportedRe(`backreferences (\%c)`, c)
	default:
		v, ok, err := t.charEscape(c)
		if err != nil {
			return err
		}
		if ok {
			t.lit(v)
			return nil
		}
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			return invalidRe(`bad escape \%c`, c)
		}
		t.lit(r)
	}
	return nil
}

func (t *reTrans) group() *reError {
	// After '('.
	if !strings.HasPrefix(t.p[t.i:], "?") {
		t.out.WriteByte('(')
		t.push()
		return nil
	}
	t.i++
	if t.eof() {
		return invalidRe("unexpected end of pattern")
	}
	c := t.p[t.i]
	switch c {
	case ':':
		t.i++
		t.out.WriteString("(?:")
		t.push()
		return nil
	case 'P':
		t.i++
		if t.eof() {
			return invalidRe("unexpected end of pattern")
		}
		switch t.p[t.i] {
		case '<':
			t.i++
			end := strings.IndexByte(t.p[t.i:], '>')
			if end < 0 {
				return invalidRe("missing >, unterminated name")
			}
			name := t.p[t.i : t.i+end]
			t.i += end + 1
			if name == "" {
				return invalidRe("missing group name")
			}
			for k := 0; k < len(name); k++ {
				ch := name[k]
				if ch >= utf8.RuneSelf {
					return unsupportedRe("non-ASCII group name %q", name)
				}
				if !isIdentChar(ch) || k == 0 && isDigit(ch) {
					return invalidRe("bad character in group name %q", name)
				}
			}
			if t.names[name] {
				return invalidRe("redefinition of group name %q", name)
			}
			t.names[name] = true
			t.out.WriteString("(?P<" + name + ">")
			t.push()
			return nil
		case '=':
			return unsupportedRe("backreferences ((?P=name))")
		}
		return invalidRe("unknown extension ?P%c", t.p[t.i])
	case '=', '!':
		return unsupportedRe("lookahead assertions ((?%c...))", c)
	case '<':
		if t.i+1 < len(t.p) && (t.p[t.i+1] == '=' || t.p[t.i+1] == '!') {
			return unsupportedRe("lookbehind assertions ((?<%c...))", t.p[t.i+1])
		}
		return invalidRe("unknown extension ?<")
	case '>':
		return unsupportedRe("atomic groups ((?>...))")
	case '(':
		return unsupportedRe("conditional groups ((?(id)...))")
	}
	// Scoped inline flags: (?flags:...) or (?flags-flags:...).
	on, off := "", ""
	j := t.i
	for j < len(t.p) && strings.IndexByte("aiLmsux", t.p[j]) >= 0 {
		on += string(t.p[j])
		j++
	}
	neg := false
	if j < len(t.p) && t.p[j] == '-' {
		neg = true
		j++
		for j < len(t.p) && strings.IndexByte("imsx", t.p[j]) >= 0 {
			off += string(t.p[j])
			j++
		}
	}
	if j >= len(t.p) {
		return invalidRe("missing -, : or )")
	}
	if t.p[j] == ')' {
		if on == "" && !neg {
			return invalidRe("unknown extension ?)")
		}
		return invalidRe("global flags not at the start of the expression")
	}
	if t.p[j] != ':' || on == "" && off == "" {
		if on == "" && !neg {
			return invalidRe("unknown extension ?%c", t.p[j])
		}
		return invalidRe("bad inline flags")
	}
	if strings.ContainsAny(on, "L") {
		return invalidRe("bad inline flags: cannot use 'L' flag with a str pattern")
	}
	if strings.ContainsAny(on, "a") {
		return unsupportedRe("the ASCII flag (?a:...)")
	}
	if strings.ContainsAny(on+off, "x") {
		return unsupportedRe("the VERBOSE flag (?x:...)")
	}
	for _, f := range off {
		if strings.ContainsRune(on, f) {
			return invalidRe("bad inline flags: flag turned on and off")
		}
	}
	t.i = j + 1
	t.push()
	if strings.Contains(on, "m") {
		t.multi = true
	}
	if strings.Contains(off, "m") {
		t.multi = false
	}
	if strings.Contains(on, "i") {
		t.icase = true
	}
	if strings.Contains(off, "i") {
		t.icase = false
	}
	keep := func(s string) string {
		out := ""
		for _, f := range "ims" {
			if strings.ContainsRune(s, f) {
				out += string(f)
			}
		}
		return out
	}
	on, off = keep(on), keep(off)
	t.out.WriteString("(?" + on)
	if off != "" {
		t.out.WriteString("-" + off)
	}
	t.out.WriteString(":")
	return nil
}

type clsRange struct{ lo, hi rune }

// class translates a bracket expression; '[' has been consumed.
func (t *reTrans) class() *reError {
	negate := false
	if !t.eof() && t.p[t.i] == '^' {
		negate = true
		t.i++
	}
	var ranges []clsRange
	var short []byte // d D w W s S
	first := true
	// item reads one class member: a literal (kind 0) or a shorthand letter.
	item := func() (r rune, shorthand byte, err *reError) {
		r, size := utf8.DecodeRuneInString(t.p[t.i:])
		t.i += size
		if r != '\\' {
			return r, 0, nil
		}
		if t.eof() {
			return 0, 0, invalidRe("bad escape (end of pattern)")
		}
		e, size := utf8.DecodeRuneInString(t.p[t.i:])
		t.i += size
		if e >= utf8.RuneSelf {
			return e, 0, nil
		}
		c := byte(e)
		switch c {
		case 'd', 'D', 'w', 'W', 's', 'S':
			return 0, c, nil
		case 'b':
			return 8, 0, nil
		case '0', '1', '2', '3', '4', '5', '6', '7':
			v, err := t.octal(c, 3)
			return v, 0, err
		case '8', '9':
			return 0, 0, invalidRe(`bad escape \%c`, c)
		}
		v, ok, err := t.charEscape(c)
		if err != nil {
			return 0, 0, err
		}
		if ok {
			return v, 0, nil
		}
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			return 0, 0, invalidRe(`bad escape \%c`, c)
		}
		return e, 0, nil
	}
	for {
		if t.eof() {
			return invalidRe("unterminated character set")
		}
		if t.p[t.i] == ']' && !first {
			t.i++
			break
		}
		first = false
		lo, sh, err := item()
		if err != nil {
			return err
		}
		if !t.eof() && t.p[t.i] == '-' && t.i+1 < len(t.p) && t.p[t.i+1] != ']' {
			t.i++
			if sh != 0 {
				return invalidRe(`bad character range \%c-...`, sh)
			}
			hi, sh2, err := item()
			if err != nil {
				return err
			}
			if sh2 != 0 {
				return invalidRe(`bad character range ...-\%c`, sh2)
			}
			if hi < lo {
				return invalidRe("bad character range %c-%c", lo, hi)
			}
			ranges = append(ranges, clsRange{lo, hi})
			continue
		}
		if sh != 0 {
			short = append(short, sh)
		} else {
			ranges = append(ranges, clsRange{lo, lo})
		}
	}
	var pos strings.Builder
	if t.icase {
		for _, r := range ranges {
			if r.lo <= 'i' && 'i' <= r.hi || r.lo <= 'I' && 'I' <= r.hi || r.lo <= 0x130 && 0x130 <= r.hi || r.lo <= 0x131 && 0x131 <= r.hi {
				pos.WriteString(turkicI)
				break
			}
		}
	}
	for _, r := range ranges {
		if r.lo == r.hi {
			fmt.Fprintf(&pos, `\x{%x}`, r.lo)
		} else {
			fmt.Fprintf(&pos, `\x{%x}-\x{%x}`, r.lo, r.hi)
		}
	}
	notWord, notSpace := false, false
	for _, sh := range short {
		switch sh {
		case 'd':
			pos.WriteString(clsDigit)
		case 'D':
			pos.WriteString(`\P{Nd}`)
		case 'w':
			pos.WriteString(clsWord)
		case 's':
			pos.WriteString(clsSpace)
		case 'W':
			notWord = true
		case 'S':
			notSpace = true
		}
	}
	p := pos.String()
	switch {
	case !notWord && !notSpace:
		if negate {
			t.out.WriteString("[^" + p + "]")
		} else {
			t.out.WriteString("[" + p + "]")
		}
	case !negate:
		// A union with a complemented shorthand has no bracket form in RE2: use an alternation.
		alts := []string{}
		if p != "" {
			alts = append(alts, "["+p+"]")
		}
		if notWord {
			alts = append(alts, "[^"+clsWord+"]")
		}
		if notSpace {
			alts = append(alts, "[^"+clsSpace+"]")
		}
		t.out.WriteString("(?:" + strings.Join(alts, "|") + ")")
	case p == "" && notWord && !notSpace:
		t.out.WriteString("[" + clsWord + "]")
	case p == "" && notSpace && !notWord:
		t.out.WriteString("[" + clsSpace + "]")
	default:
		return unsupportedRe(`a negated character class containing \W or \S together with other members`)
	}
	return nil
}

// compileRegex translates and compiles a Python pattern under the limits.
func compileRegex(pat string, flags int64, mode reMode, lim Limits) (*compiledRe, *reError) {
	if len(pat) > lim.MaxRegexSize {
		return nil, &reError{msg: fmt.Sprintf("regular expression is %d bytes long, limit is %d", len(pat), lim.MaxRegexSize)}
	}
	if msg := checkReFlags(flags); msg != "" {
		return nil, &reError{msg: msg}
	}
	if !utf8.ValidString(pat) {
		return nil, invalidRe("pattern is not valid UTF-8")
	}
	prefix, body, dollar, rerr := translateRegex(pat, flags, mode)
	if rerr != nil {
		return nil, rerr
	}
	tree, err := syntax.Parse(prefix+body, syntax.Perl)
	if err != nil {
		return nil, classifySyntaxErr(err)
	}
	if dollar && endTailUnsafe(tree) {
		// Python's `$` also holds just before a newline that ends the text; what follows it could then
		// consume that newline, which the translation cannot reproduce.
		return nil, unsupportedRe("'$' followed by more pattern (use \\Z for the very end, or (?m))")
	}
	if mode == reIter && loopsEmptyCapture(tree) {
		return nil, unsupportedRe("a repeated group that can match the empty string and contains a capturing group (Python and RE2 report different group contents)")
	}
	nullable := canMatchEmpty(tree)
	minLen := max(1, minMatchLen(tree))
	expr := prefix + body
	if mode == reFull {
		expr = prefix + `\A(?:` + body + `)\z`
		if tree, err = syntax.Parse(expr, syntax.Perl); err != nil {
			return nil, classifySyntaxErr(err)
		}
	}
	if n := estimateInst(tree); n > maxRegexInst {
		return nil, &reError{msg: fmt.Sprintf("regular expression is too large (about %d RE2 instructions, limit %d)", n, maxRegexInst)}
	}
	prog, err := syntax.Compile(tree.Simplify())
	if err != nil {
		return nil, unsupportedRe("%v", err)
	}
	if len(prog.Inst) > maxRegexInst {
		return nil, &reError{msg: fmt.Sprintf("regular expression is too large (%d RE2 instructions, limit %d)", len(prog.Inst), maxRegexInst)}
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil, classifySyntaxErr(err)
	}
	out := &compiledRe{re: re, nullable: nullable, minLen: minLen, cost: 1 + len(prog.Inst)/128}
	if dollar && mode == reIter {
		p2, b2, _, rerr := translateRegex(pat, flags, reSearch)
		if rerr != nil {
			return nil, rerr
		}
		if out.alt, err = regexp.Compile(p2 + b2); err != nil {
			return nil, classifySyntaxErr(err)
		}
	}
	return out, nil
}

func classifySyntaxErr(err error) *reError {
	se, ok := err.(*syntax.Error)
	if !ok {
		return unsupportedRe("%v", err)
	}
	switch se.Code {
	case syntax.ErrMissingParen, syntax.ErrUnexpectedParen, syntax.ErrMissingBracket, syntax.ErrMissingRepeatArgument,
		syntax.ErrInvalidRepeatOp, syntax.ErrTrailingBackslash, syntax.ErrInvalidCharRange, syntax.ErrInvalidNamedCapture:
		return invalidRe("%s", se.Code)
	case syntax.ErrInvalidRepeatSize, syntax.ErrLarge, syntax.ErrNestingDepth:
		return &reError{msg: "regular expression exceeds RE2 limits: " + se.Code.String()}
	}
	return unsupportedRe("%s", se.Code)
}

// canMatchEmpty reports (conservatively) whether re can match the empty string.
func canMatchEmpty(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpNoMatch, syntax.OpCharClass, syntax.OpAnyCharNotNL, syntax.OpAnyChar:
		return false
	case syntax.OpLiteral:
		return len(re.Rune) == 0
	case syntax.OpCapture, syntax.OpPlus:
		return canMatchEmpty(re.Sub[0])
	case syntax.OpRepeat:
		return re.Min == 0 || canMatchEmpty(re.Sub[0])
	case syntax.OpConcat:
		for _, s := range re.Sub {
			if !canMatchEmpty(s) {
				return false
			}
		}
		return true
	case syntax.OpAlternate:
		for _, s := range re.Sub {
			if canMatchEmpty(s) {
				return true
			}
		}
		return false
	}
	// OpEmptyMatch, OpStar, OpQuest and the zero-width assertions.
	return true
}

// estimateInst bounds the size of the compiled program from the parse tree, so that a pattern such as
// (a{1000}){1000} is refused before it is expanded.
func estimateInst(re *syntax.Regexp) int {
	const cap = 1 << 30
	n := 1
	switch re.Op {
	case syntax.OpLiteral:
		n = len(re.Rune) + 1
	case syntax.OpRepeat:
		times := max(re.Min, re.Max, 1)
		if re.Max < 0 {
			times = re.Min + 1
		}
		return min(cap, times*(estimateInst(re.Sub[0])+1))
	}
	for _, s := range re.Sub {
		n = min(cap, n+estimateInst(s))
	}
	return n
}

// canConsume reports whether re can match a non-empty string.
func canConsume(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpCharClass, syntax.OpAnyCharNotNL, syntax.OpAnyChar:
		return true
	case syntax.OpLiteral:
		return len(re.Rune) > 0
	}
	for _, s := range re.Sub {
		if canConsume(s) {
			return true
		}
	}
	return false
}

func hasEndText(re *syntax.Regexp) bool {
	if re.Op == syntax.OpEndText {
		return true
	}
	for _, s := range re.Sub {
		if hasEndText(s) {
			return true
		}
	}
	return false
}

// isEmptyOnly reports whether re is built from empty matches only (no characters, no assertions).
func isEmptyOnly(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpEmptyMatch:
		return true
	case syntax.OpLiteral:
		return len(re.Rune) == 0
	case syntax.OpCapture, syntax.OpConcat, syntax.OpAlternate, syntax.OpStar, syntax.OpPlus, syntax.OpQuest, syntax.OpRepeat:
		for _, s := range re.Sub {
			if !isEmptyOnly(s) {
				return false
			}
		}
		return true
	}
	return false
}

func hasCapture(re *syntax.Regexp) bool {
	if re.Op == syntax.OpCapture {
		return true
	}
	for _, s := range re.Sub {
		if hasCapture(s) {
			return true
		}
	}
	return false
}

// loopsEmptyCapture reports a repetition whose body contains a capturing group and can match the empty
// string, e.g. (x*)* or (a|)+: a backtracking engine and RE2 then report different group contents.
func loopsEmptyCapture(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpStar, syntax.OpPlus:
		if hasCapture(re.Sub[0]) && canMatchEmpty(re.Sub[0]) {
			return true
		}
	case syntax.OpRepeat:
		if re.Max != 1 && hasCapture(re.Sub[0]) && canMatchEmpty(re.Sub[0]) {
			return true
		}
	}
	for _, s := range re.Sub {
		if loopsEmptyCapture(s) {
			return true
		}
	}
	return false
}

// endTailUnsafe reports whether anything but an empty match may follow an end-of-text assertion: a
// later element of a concatenation, or another iteration of a repetition.
func endTailUnsafe(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpConcat:
		seen := false
		for _, s := range re.Sub {
			if seen && !isEmptyOnly(s) {
				return true
			}
			if hasEndText(s) {
				seen = true
			}
		}
	case syntax.OpStar, syntax.OpPlus:
		if hasEndText(re.Sub[0]) && canConsume(re.Sub[0]) {
			return true
		}
	case syntax.OpRepeat:
		if re.Max != 1 && hasEndText(re.Sub[0]) && canConsume(re.Sub[0]) {
			return true
		}
	}
	for _, s := range re.Sub {
		if endTailUnsafe(s) {
			return true
		}
	}
	return false
}

// minMatchLen returns a lower bound, in bytes, of the length of a match of re.
func minMatchLen(re *syntax.Regexp) int {
	const cap = 1 << 20
	switch re.Op {
	case syntax.OpCharClass, syntax.OpAnyCharNotNL, syntax.OpAnyChar:
		return 1
	case syntax.OpLiteral:
		return len(re.Rune)
	case syntax.OpCapture, syntax.OpPlus:
		return minMatchLen(re.Sub[0])
	case syntax.OpRepeat:
		return min(cap, re.Min*minMatchLen(re.Sub[0]))
	case syntax.OpConcat:
		n := 0
		for _, s := range re.Sub {
			n = min(cap, n+minMatchLen(s))
		}
		return n
	case syntax.OpAlternate:
		n := cap
		for _, s := range re.Sub {
			n = min(n, minMatchLen(s))
		}
		return n
	}
	return 0
}

// ---- replacement templates (re.sub) ----

type tplPart struct {
	lit   string
	group int // -1 for a literal
}

// errUnknownGroup prefixes the one template error that Python raises as IndexError instead of re.error
// (so LiteLLM's regex_replace raises instead of returning the text).
const errUnknownGroup = "unknown group name "

// parseTemplate parses a Python replacement template; msg is non-empty for what re raises on.
func parseTemplate(repl string, re *compiledRe) (parts []tplPart, msg string) {
	if !strings.Contains(repl, "\\") {
		return []tplPart{{lit: repl, group: -1}}, ""
	}
	ngroups := re.re.NumSubexp()
	var lit strings.Builder
	flush := func() {
		if lit.Len() > 0 {
			parts = append(parts, tplPart{lit: lit.String(), group: -1})
			lit.Reset()
		}
	}
	for i := 0; i < len(repl); i++ {
		c := repl[i]
		if c != '\\' {
			lit.WriteByte(c)
			continue
		}
		i++
		if i >= len(repl) {
			return nil, "bad escape (end of pattern)"
		}
		e := repl[i]
		switch {
		case e == 'g':
			if i+1 >= len(repl) || repl[i+1] != '<' {
				return nil, "missing <"
			}
			end := strings.IndexByte(repl[i+2:], '>')
			if end < 0 {
				return nil, "missing >, unterminated name"
			}
			name := repl[i+2 : i+2+end]
			i += 2 + end
			if name == "" {
				return nil, "missing group name"
			}
			idx := -1
			if isDigit(name[0]) {
				n := 0
				for k := 0; k < len(name); k++ {
					if !isDigit(name[k]) || n > ngroups {
						return nil, "bad character in group name " + strconv.Quote(name)
					}
					n = n*10 + int(name[k]-'0')
				}
				if n > ngroups {
					return nil, "invalid group reference " + name
				}
				idx = n
			} else {
				for k := 0; k < len(name); k++ {
					if !isIdentChar(name[k]) {
						return nil, "bad character in group name " + strconv.Quote(name)
					}
				}
				idx = re.re.SubexpIndex(name)
				if idx < 0 {
					return nil, errUnknownGroup + strconv.Quote(name)
				}
			}
			flush()
			parts = append(parts, tplPart{group: idx})
		case e == '0':
			v := 0
			n := 0
			for i+1 < len(repl) && n < 2 && isOct(repl[i+1]) {
				i++
				v = v*8 + int(repl[i]-'0')
				n++
			}
			lit.WriteRune(rune(v))
		case isDigit(e):
			idx := int(e - '0')
			if i+1 < len(repl) && isDigit(repl[i+1]) {
				if isOct(e) && isOct(repl[i+1]) && i+2 < len(repl) && isOct(repl[i+2]) {
					v := int(e-'0')*64 + int(repl[i+1]-'0')*8 + int(repl[i+2]-'0')
					if v > 0o377 {
						return nil, "octal escape value outside of range 0-0o377"
					}
					i += 2
					lit.WriteRune(rune(v))
					continue
				}
				idx = idx*10 + int(repl[i+1]-'0')
				i++
			}
			if idx > ngroups {
				return nil, "invalid group reference " + strconv.Itoa(idx)
			}
			flush()
			parts = append(parts, tplPart{group: idx})
		case e == 'a':
			lit.WriteByte(7)
		case e == 'b':
			lit.WriteByte(8)
		case e == 'f':
			lit.WriteByte(12)
		case e == 'n':
			lit.WriteByte('\n')
		case e == 'r':
			lit.WriteByte('\r')
		case e == 't':
			lit.WriteByte('\t')
		case e == 'v':
			lit.WriteByte(11)
		case e == '\\':
			lit.WriteByte('\\')
		case e >= 'a' && e <= 'z' || e >= 'A' && e <= 'Z':
			return nil, "bad escape \\" + string(e)
		default:
			lit.WriteByte('\\')
			lit.WriteByte(e)
		}
	}
	flush()
	return parts, ""
}
