package guardrail

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Decode-before-inspect (先解码再检测): content that hides a payload behind an encoding — Base64, Base32,
// hex, percent-encoding, \uXXXX escapes — reaches the model intact (models read all of these) while a
// guardrail scanning the raw text sees nothing. A guardrail with `decode` set also scans the decoded
// views of the text.
//
// Two kinds of view:
//
//   - run views (base64, base32, hex): one maximal encoded run [start,end) of the text decodes to the
//     view. Accepted only when the result is valid, mostly printable UTF-8, so that images, hashes, keys
//     and other binary blobs are not scanned as text.
//   - whole-text views (url, unicode_escape): the entire text with the escapes resolved; start = end = -1.
//
// Bounds (a request must not buy unbounded work): at most decodeMaxRuns candidate runs per text, runs of
// at most decodeMaxRun bytes, decodeMaxOut decoded bytes in total, and decodeMaxDepth nested layers
// (base64 of base64). What exceeds a bound is simply not decoded.

type decodeSet uint8

const (
	decBase64 decodeSet = 1 << iota
	decBase32
	decHex
	decURL
	decUnicodeEscape
)

var decodeNames = []struct {
	name string
	bit  decodeSet
}{
	{"base64", decBase64}, {"base32", decBase32}, {"hex", decHex}, {"url", decURL}, {"unicode_escape", decUnicodeEscape},
}

const (
	decodeMaxRuns  = 16
	decodeMaxRun   = 256 << 10
	decodeMaxOut   = 512 << 10
	decodeMaxDepth = 2
	decodeMinText  = 8 // decoded results shorter than this carry no instruction worth scanning
)

// parseDecode turns the configured names into a set. "all" selects every encoding.
func parseDecode(names []string) (decodeSet, error) {
	var set decodeSet
next:
	for _, n := range names {
		n = strings.ToLower(strings.TrimSpace(n))
		if n == "none" || n == "" {
			continue
		}
		if n == "all" {
			for _, d := range decodeNames {
				set |= d.bit
			}
			continue
		}
		for _, d := range decodeNames {
			if n == d.name {
				set |= d.bit
				continue next
			}
		}
		return 0, fmt.Errorf("不支持的 decode 编码 %q（可选 base64、base32、hex、url、unicode_escape、all、none）", n)
	}
	return set, nil
}

// decodedView is one decoded rendering of (part of) a text.
type decodedView struct {
	kind       string // e.g. "base64", "url", "base64+hex" for nested layers
	start, end int    // the (outermost) encoded run in the ORIGINAL text; -1, -1 under a whole-text view
	text       string
}

var (
	reHex    = regexp.MustCompile(`(?:(?:\\x|0x|%)?[0-9A-Fa-f]{2}[ :,]?){12,}`)
	rePct    = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)
	reUniEsc = regexp.MustCompile(`\\u\{?[0-9A-Fa-f]{4,6}\}?|&#x?[0-9A-Fa-f]{2,6};`)
)

// decodedViews returns the decoded views of text for the encodings in set, nested layers included.
func decodedViews(text string, set decodeSet) []decodedView {
	if set == 0 || len(text) < decodeMinText {
		return nil
	}
	budget := decodeMaxOut
	var out []decodedView
	type item struct {
		text, kind string
		depth      int
		top        bool
		start, end int // the outermost run this text was decoded from
	}
	queue := []item{{text: text, top: true}}
	for len(queue) > 0 {
		it := queue[0]
		queue = queue[1:]
		for _, v := range decodeOnce(it.text, set, &budget) {
			if it.kind != "" {
				v.kind = it.kind + "+" + v.kind
			}
			if !it.top {
				v.start, v.end = it.start, it.end
			}
			out = append(out, v)
			if it.depth+1 < decodeMaxDepth {
				queue = append(queue, item{text: v.text, kind: v.kind, depth: it.depth + 1, start: v.start, end: v.end})
			}
		}
	}
	return out
}

// decodeOnce decodes one layer.
func decodeOnce(text string, set decodeSet, budget *int) []decodedView {
	var out []decodedView
	take := func(kind string, start, end int, dec string) {
		if len(dec) < decodeMinText || len(dec) > *budget || !looksLikeText(dec) {
			return
		}
		*budget -= len(dec)
		out = append(out, decodedView{kind: kind, start: start, end: end, text: dec})
	}
	runs := 0
	scan := func(locs [][]int, kind string, dec func(string) (string, bool)) {
		for _, loc := range locs {
			if runs >= decodeMaxRuns {
				return
			}
			if loc[1]-loc[0] > decodeMaxRun {
				continue
			}
			runs++
			if d, ok := dec(text[loc[0]:loc[1]]); ok {
				take(kind, loc[0], loc[1], d)
			}
		}
	}
	if set&decHex != 0 {
		scan(reHex.FindAllStringIndex(text, decodeMaxRuns), "hex", decodeHexRun)
	}
	if set&decBase64 != 0 {
		scan(encodedRuns(text, &base64Chars, 16, 2), "base64", decodeBase64Run)
	}
	if set&decBase32 != 0 {
		scan(encodedRuns(text, &base32Chars, 16, 6), "base32", decodeBase32Run)
	}
	if set&decURL != 0 && strings.Count(text, "%") >= 3 && len(rePct.FindAllStringIndex(text, 3)) == 3 {
		if d, err := url.PathUnescape(text); err == nil && d != text {
			take("url", -1, -1, d)
		} else if err != nil {
			// A stray '%' makes PathUnescape fail on the whole text: resolve the valid escapes only.
			if d := rePct.ReplaceAllStringFunc(text, func(m string) string {
				b, _ := hex.DecodeString(m[1:])
				return string(b)
			}); d != text {
				take("url", -1, -1, strings.ToValidUTF8(d, ""))
			}
		}
	}
	if set&decUnicodeEscape != 0 && (strings.Contains(text, `\u`) || strings.Contains(text, "&#")) && len(reUniEsc.FindAllStringIndex(text, 3)) == 3 {
		if d := reUniEsc.ReplaceAllStringFunc(text, unescapeRune); d != text {
			take("unicode_escape", -1, -1, d)
		}
	}
	return out
}

var base64Chars, base32Chars = charTable("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/_-"),
	charTable("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")

func charTable(chars string) (t [256]bool) {
	for i := 0; i < len(chars); i++ {
		t[chars[i]] = true
	}
	return t
}

// encodedRuns returns up to decodeMaxRuns maximal runs of at least minLen alphabet bytes, each extended
// over at most maxPad trailing '=' (a hand-written scan: this runs over every checked text).
func encodedRuns(text string, alphabet *[256]bool, minLen, maxPad int) [][]int {
	var out [][]int
	for i := 0; i < len(text); {
		if !alphabet[text[i]] {
			i++
			continue
		}
		j := i + 1
		for j < len(text) && alphabet[text[j]] {
			j++
		}
		if j-i >= minLen {
			end := j
			for end < len(text) && end-j < maxPad && text[end] == '=' {
				end++
			}
			if out = append(out, []int{i, end}); len(out) == decodeMaxRuns {
				return out
			}
		}
		i = j
	}
	return out
}

func decodeBase64Run(s string) (string, bool) {
	// A run that is a plain word or identifier (no digit, no upper/lower mix) is not worth a decode attempt.
	if !mixedAlphabet(s) {
		return "", false
	}
	trimmed := strings.TrimRight(s, "=")
	enc := base64.RawStdEncoding
	if strings.ContainsAny(trimmed, "-_") {
		if strings.ContainsAny(trimmed, "+/") {
			return "", false
		}
		enc = base64.RawURLEncoding
	}
	// A run cut out of surrounding text may carry up to 3 stray leading/trailing characters; the exact
	// run is tried first, then with the tail trimmed to a whole number of quanta.
	for _, cand := range []string{trimmed, trimmed[:len(trimmed)-len(trimmed)%4]} {
		if len(cand) < 16 || len(cand)%4 == 1 {
			continue
		}
		if b, err := enc.DecodeString(cand); err == nil {
			return string(b), true
		}
	}
	return "", false
}

func decodeBase32Run(s string) (string, bool) {
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimRight(s, "="))
	if err != nil {
		return "", false
	}
	return string(b), true
}

func decodeHexRun(s string) (string, bool) {
	var sb strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' || c == '%' || c == ' ' || c == ':' || c == ',':
		case c == 'x' && i > 0 && (s[i-1] == '\\' || s[i-1] == '0'):
			if s[i-1] == '0' { // "0x": the '0' already written is a prefix, not a digit
				str := sb.String()
				sb.Reset()
				sb.WriteString(str[:len(str)-1])
			}
		default:
			sb.WriteByte(c)
		}
	}
	h := sb.String()
	if len(h)%2 != 0 {
		return "", false
	}
	b, err := hex.DecodeString(h)
	if err != nil {
		return "", false
	}
	return string(b), true
}

func unescapeRune(m string) string {
	var digits string
	base := 16
	switch {
	case strings.HasPrefix(m, `\u`):
		digits = strings.Trim(m[2:], "{}")
	case strings.HasPrefix(m, "&#x"), strings.HasPrefix(m, "&#X"):
		digits = m[3 : len(m)-1]
	default: // &#NNN;
		digits, base = m[2:len(m)-1], 10
	}
	n, err := strconv.ParseUint(digits, base, 32)
	if err != nil || n > unicode.MaxRune || !utf8.ValidRune(rune(n)) {
		return m
	}
	return string(rune(n))
}

// mixedAlphabet reports whether s looks like an encoding rather than a word: it holds a digit, or both
// upper- and lower-case letters.
func mixedAlphabet(s string) bool {
	var up, low, dig bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= '0' && c <= '9':
			dig = true
		case c >= 'A' && c <= 'Z':
			up = true
		case c >= 'a' && c <= 'z':
			low = true
		}
	}
	return dig || (up && low)
}

// looksLikeText reports whether decoded bytes are human-readable text: valid UTF-8 with at least 90%
// printable runes and some letters. This is what separates an encoded instruction from an image or a key.
func looksLikeText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	var total, printable, letters int
	for _, r := range s {
		total++
		if unicode.IsPrint(r) || r == '\n' || r == '\t' || r == '\r' {
			printable++
		}
		if unicode.IsLetter(r) {
			letters++
		}
	}
	return total > 0 && printable*10 >= total*9 && letters*4 >= total
}
