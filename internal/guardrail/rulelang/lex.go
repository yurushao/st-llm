package rulelang

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode/utf8"
)

type tokKind uint8

const (
	tEOF tokKind = iota
	tNewline
	tIndent
	tDedent
	tName
	tKeyword
	tInt
	tFloat
	tString  // s = decoded value
	tFString // s = undecoded body, raw = r-prefix
	tOp
)

type token struct {
	kind      tokKind
	line, col int
	s         string
	i         int64
	f         float64
	raw       bool
}

// bailout is the panic value used to abandon compilation with a *CompileError; Compile recovers it.
type bailout struct{ err *CompileError }

func fail(line, col int, format string, args ...any) {
	panic(bailout{&CompileError{Line: line, Col: col, Msg: fmt.Sprintf(format, args...)}})
}

var keywords = map[string]bool{
	"False": true, "None": true, "True": true, "and": true, "as": true, "assert": true, "async": true,
	"await": true, "break": true, "class": true, "continue": true, "def": true, "del": true, "elif": true,
	"else": true, "except": true, "finally": true, "for": true, "from": true, "global": true, "if": true,
	"import": true, "in": true, "is": true, "lambda": true, "nonlocal": true, "not": true, "or": true,
	"pass": true, "raise": true, "return": true, "try": true, "while": true, "with": true, "yield": true,
}

// Longest first.
var operators = []string{
	"**=", "//=", ">>=", "<<=", "...",
	"!=", "==", "<=", ">=", "+=", "-=", "*=", "/=", "%=", "**", "//", "->", ":=", "<<", ">>", "&=", "|=", "^=", "@=",
	"+", "-", "*", "/", "%", "<", ">", "=", "(", ")", "[", "]", "{", "}", ",", ":", ".", ";", "@", "&", "|", "^", "~",
}

type lexer struct {
	src       string
	i         int
	line      int
	lineStart int
	toks      []token
	opens     []token // unclosed brackets
	indents   []string
	// exprMode: lexing the expression part of an f-string (no indentation, newlines ignored).
	exprMode          bool
	baseLine, baseCol int
	// column cache: colN code points in src[colLine:colAt]
	colLine, colAt, colN int
}

// col returns the 1-based column (in code points) of the current offset. The count is kept
// incrementally so that a very long line is not rescanned for every token.
func (lx *lexer) col() int {
	if lx.colLine != lx.lineStart || lx.colAt > lx.i {
		lx.colLine, lx.colAt, lx.colN = lx.lineStart, lx.lineStart, 0
	}
	if lx.lineStart > lx.i {
		return 1
	}
	lx.colN += utf8.RuneCountInString(lx.src[lx.colAt:lx.i])
	lx.colAt = lx.i
	return lx.colN + 1
}

func (lx *lexer) pos() (int, int) {
	if lx.exprMode {
		if lx.line == 1 {
			return lx.baseLine, lx.baseCol + lx.col() - 1
		}
		return lx.baseLine + lx.line - 1, lx.col()
	}
	return lx.line, lx.col()
}

func (lx *lexer) fail(format string, args ...any) {
	l, c := lx.pos()
	fail(l, c, format, args...)
}

func (lx *lexer) emit(k tokKind, s string) *token {
	l, c := lx.pos()
	lx.toks = append(lx.toks, token{kind: k, line: l, col: c, s: s})
	return &lx.toks[len(lx.toks)-1]
}

func isIdentStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
func isDigit(c byte) bool     { return c >= '0' && c <= '9' }
func isIdentChar(c byte) bool { return isIdentStart(c) || isDigit(c) }

func lex(src string, lim Limits) []token {
	lx := &lexer{src: src, line: 1, indents: []string{""}}
	src = strings.TrimPrefix(src, "\ufeff")
	lx.src = src
	lx.run()
	return lx.toks
}

// lexExpr tokenises the expression part of an f-string replacement field.
func lexExpr(src string, line, col int) []token {
	lx := &lexer{src: src, line: 1, exprMode: true, baseLine: line, baseCol: col}
	lx.run()
	return lx.toks
}

func (lx *lexer) run() {
	src := lx.src
	atLineStart := !lx.exprMode
	for {
		if atLineStart && len(lx.opens) == 0 {
			// Indentation.
			j := lx.i
			for j < len(src) && (src[j] == ' ' || src[j] == '\t' || src[j] == '\f') {
				j++
			}
			if j >= len(src) {
				lx.i = j
				break
			}
			if src[j] == '\n' {
				lx.i = j + 1
				lx.line++
				lx.lineStart = lx.i
				continue
			}
			if src[j] == '#' {
				for j < len(src) && src[j] != '\n' {
					j++
				}
				lx.i = j
				continue
			}
			ws := strings.ReplaceAll(src[lx.i:j], "\f", "")
			lx.i = j
			top := lx.indents[len(lx.indents)-1]
			switch {
			case ws == top:
			case strings.HasPrefix(ws, top):
				lx.indents = append(lx.indents, ws)
				lx.emit(tIndent, "")
			default:
				for len(lx.indents) > 1 && len(lx.indents[len(lx.indents)-1]) > len(ws) && strings.HasPrefix(lx.indents[len(lx.indents)-1], ws) {
					lx.indents = lx.indents[:len(lx.indents)-1]
					lx.emit(tDedent, "")
				}
				if top := lx.indents[len(lx.indents)-1]; top != ws {
					if !strings.HasPrefix(ws, top) && !strings.HasPrefix(top, ws) {
						lx.fail("inconsistent use of tabs and spaces in indentation")
					}
					lx.fail("unindent does not match any outer indentation level")
				}
			}
			atLineStart = false
		}
		for lx.i < len(src) && (src[lx.i] == ' ' || src[lx.i] == '\t' || src[lx.i] == '\f') {
			lx.i++
		}
		if lx.i >= len(src) {
			break
		}
		c := src[lx.i]
		switch {
		case c == '\n':
			if len(lx.opens) == 0 && !lx.exprMode {
				if n := len(lx.toks); n > 0 && lx.toks[n-1].kind != tNewline {
					lx.emit(tNewline, "")
				}
				atLineStart = true
			}
			lx.i++
			lx.line++
			lx.lineStart = lx.i
		case c == '#':
			if lx.exprMode {
				lx.fail("'#' is not allowed in an f-string expression")
			}
			for lx.i < len(src) && src[lx.i] != '\n' {
				lx.i++
			}
		case c == '\\':
			if lx.i+1 < len(src) && src[lx.i+1] == '\n' {
				lx.i += 2
				lx.line++
				lx.lineStart = lx.i
				continue
			}
			lx.fail("unexpected character after line continuation character")
		case isIdentStart(c):
			j := lx.i
			for j < len(src) && isIdentChar(src[j]) {
				j++
			}
			word := src[lx.i:j]
			if j < len(src) && (src[j] == '"' || src[j] == '\'') && len(word) <= 2 {
				if lx.stringPrefix(word, j) {
					continue
				}
			}
			if j < len(src) && src[j] >= utf8.RuneSelf {
				lx.fail("non-ASCII identifiers are not supported")
			}
			if keywords[word] {
				lx.emit(tKeyword, word)
			} else {
				lx.emit(tName, word)
			}
			lx.i = j
		case isDigit(c) || c == '.' && lx.i+1 < len(src) && isDigit(src[lx.i+1]):
			lx.number()
		case c == '"' || c == '\'':
			lx.str(lx.i, false, false)
		case c >= utf8.RuneSelf:
			r, _ := utf8.DecodeRuneInString(src[lx.i:])
			lx.fail("invalid character %q (non-ASCII identifiers are not supported)", r)
		case c < ' ' || c == 0x7f:
			lx.fail("invalid control character 0x%02x", c)
		default:
			lx.op()
		}
	}
	if lx.exprMode {
		if len(lx.opens) > 0 {
			o := lx.opens[len(lx.opens)-1]
			fail(o.line, o.col, "'%s' was never closed", o.s)
		}
		lx.emit(tEOF, "")
		return
	}
	if len(lx.opens) > 0 {
		o := lx.opens[len(lx.opens)-1]
		fail(o.line, o.col, "'%s' was never closed", o.s)
	}
	if n := len(lx.toks); n > 0 && lx.toks[n-1].kind != tNewline {
		lx.emit(tNewline, "")
	}
	for len(lx.indents) > 1 {
		lx.indents = lx.indents[:len(lx.indents)-1]
		lx.emit(tDedent, "")
	}
	lx.emit(tEOF, "")
}

func (lx *lexer) op() {
	rest := lx.src[lx.i:]
	for _, o := range operators {
		if strings.HasPrefix(rest, o) {
			t := lx.emit(tOp, o)
			switch o {
			case "(", "[", "{":
				lx.opens = append(lx.opens, *t)
			case ")", "]", "}":
				want := map[string]string{")": "(", "]": "[", "}": "{"}[o]
				if n := len(lx.opens); n == 0 || lx.opens[n-1].s != want {
					lx.fail("unmatched '%s'", o)
				}
				lx.opens = lx.opens[:len(lx.opens)-1]
			}
			lx.i += len(o)
			return
		}
	}
	lx.fail("invalid character %q", rest[0])
}

// stringPrefix handles a string literal with prefix word ending at j. It reports false when word is
// not a string prefix.
func (lx *lexer) stringPrefix(word string, j int) bool {
	raw, fstr := false, false
	switch strings.ToLower(word) {
	case "r":
		raw = true
	case "u":
	case "f":
		fstr = true
	case "rf", "fr":
		raw, fstr = true, true
	case "b", "br", "rb":
		lx.fail("bytes literals are not supported")
	default:
		return false
	}
	lx.str(j, raw, fstr)
	return true
}

// str scans a string literal whose opening quote is at byte q.
func (lx *lexer) str(q int, raw, fstr bool) {
	src := lx.src
	line, col := lx.pos()
	quote := src[q]
	triple := strings.HasPrefix(src[q:], string([]byte{quote, quote, quote}))
	start := q + 1
	if triple {
		start = q + 3
	}
	j := start
	for {
		if j >= len(src) {
			fail(line, col, "unterminated string literal")
		}
		c := src[j]
		if c == '\\' {
			if j+1 < len(src) && src[j+1] == '\n' {
				lx.line++
				lx.lineStart = j + 2
			}
			j += 2
			continue
		}
		if c == '\n' {
			if !triple {
				fail(line, col, "unterminated string literal")
			}
			lx.line++
			lx.lineStart = j + 1
			j++
			continue
		}
		if c == quote {
			if !triple {
				break
			}
			if strings.HasPrefix(src[j:], string([]byte{quote, quote, quote})) {
				break
			}
		}
		j++
	}
	if j > len(src) {
		fail(line, col, "unterminated string literal")
	}
	body := src[start:j]
	end := j + 1
	if triple {
		end = j + 3
	}
	tok := token{line: line, col: col, raw: raw}
	if fstr {
		tok.kind, tok.s = tFString, body
		// Remember where the body starts so that replacement fields get usable positions.
		tok.i = int64(col + start - lx.i)
	} else {
		tok.kind = tString
		v, err := unescape(body, raw)
		if err != "" {
			fail(line, col, "%s", err)
		}
		tok.s = v
	}
	lx.toks = append(lx.toks, tok)
	lx.i = end
}

func hexVal(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// unescape decodes the body of a (non-bytes) string literal the way Python does: unknown escapes keep
// their backslash.
func unescape(body string, raw bool) (string, string) {
	if raw || !strings.Contains(body, "\\") {
		return body, ""
	}
	var b strings.Builder
	b.Grow(len(body))
	for i := 0; i < len(body); i++ {
		c := body[i]
		if c != '\\' {
			b.WriteByte(c)
			continue
		}
		i++
		if i >= len(body) {
			b.WriteByte('\\')
			break
		}
		switch e := body[i]; e {
		case '\n':
		case '\\', '\'', '"':
			b.WriteByte(e)
		case 'a':
			b.WriteByte(7)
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
		case 'v':
			b.WriteByte(11)
		case '0', '1', '2', '3', '4', '5', '6', '7':
			v := 0
			n := 0
			for n < 3 && i < len(body) && body[i] >= '0' && body[i] <= '7' {
				v = v*8 + int(body[i]-'0')
				i++
				n++
			}
			i--
			b.WriteRune(rune(v))
		case 'x', 'u', 'U':
			n := map[byte]int{'x': 2, 'u': 4, 'U': 8}[e]
			if i+n >= len(body) {
				return "", fmt.Sprintf("truncated \\%c escape in string literal", e)
			}
			v := 0
			for k := 1; k <= n; k++ {
				h := hexVal(body[i+k])
				if h < 0 {
					return "", fmt.Sprintf("invalid \\%c escape in string literal", e)
				}
				v = v*16 + h
			}
			if v > 0x10FFFF {
				return "", "illegal Unicode character in string literal"
			}
			if v >= 0xD800 && v <= 0xDFFF {
				return "", "surrogate code points in string literals are not supported"
			}
			b.WriteRune(rune(v))
			i += n
		case 'N':
			return "", "\\N{...} escapes are not supported"
		default:
			b.WriteByte('\\')
			b.WriteByte(e)
		}
	}
	return b.String(), ""
}

func (lx *lexer) number() {
	src := lx.src
	start := lx.i
	j := start
	digits := func(ok func(byte) bool) bool {
		// digit (_? digit)*
		if j >= len(src) || !ok(src[j]) {
			return false
		}
		for j < len(src) {
			if ok(src[j]) {
				j++
			} else if src[j] == '_' && j+1 < len(src) && ok(src[j+1]) {
				j += 2
			} else {
				break
			}
		}
		return true
	}
	t := token{kind: tInt}
	t.line, t.col = lx.pos()
	finish := func() {
		if j < len(src) && (isIdentChar(src[j]) || src[j] >= utf8.RuneSelf) {
			if src[j] == 'j' || src[j] == 'J' {
				lx.fail("complex numbers are not supported")
			}
			lx.fail("invalid number literal")
		}
		lx.toks = append(lx.toks, t)
		lx.i = j
	}
	if src[j] == '0' && j+1 < len(src) && strings.IndexByte("xXoObB", src[j+1]) >= 0 {
		base := 16
		ok := func(c byte) bool { return hexVal(c) >= 0 }
		switch src[j+1] {
		case 'o', 'O':
			base, ok = 8, func(c byte) bool { return c >= '0' && c <= '7' }
		case 'b', 'B':
			base, ok = 2, func(c byte) bool { return c == '0' || c == '1' }
		}
		j += 2
		if j < len(src) && src[j] == '_' {
			j++
		}
		ds := j
		if !digits(ok) {
			lx.fail("invalid number literal")
		}
		v, err := strconv.ParseUint(strings.ReplaceAll(src[ds:j], "_", ""), base, 64)
		if err != nil || v > math.MaxInt64 {
			lx.fail("integer literal does not fit in 64 bits (stllm integers are int64)")
		}
		t.i = int64(v)
		finish()
		return
	}
	isFloat := false
	isDec := func(c byte) bool { return isDigit(c) }
	digits(isDec)
	if j < len(src) && src[j] == '.' {
		isFloat = true
		j++
		digits(isDec)
	}
	if j < len(src) && (src[j] == 'e' || src[j] == 'E') {
		k := j
		j++
		if j < len(src) && (src[j] == '+' || src[j] == '-') {
			j++
		}
		if digits(isDec) {
			isFloat = true
		} else {
			j = k
		}
	}
	text := strings.ReplaceAll(src[start:j], "_", "")
	if isFloat {
		f, err := strconv.ParseFloat(text, 64)
		if err != nil && !math.IsInf(f, 0) {
			lx.fail("invalid number literal")
		}
		t.kind, t.f = tFloat, f
		finish()
		return
	}
	if len(text) > 1 && text[0] == '0' && strings.Trim(text, "0") != "" {
		lx.fail("leading zeros in decimal integer literals are not permitted")
	}
	v, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		lx.fail("integer literal does not fit in 64 bits (stllm integers are int64)")
	}
	t.i = v
	finish()
}
