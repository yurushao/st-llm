package guardrail

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Keyword matching: an Aho-Corasick automaton over normalised runes.
//
// Normalisation (applied identically to keywords at build time and to text at match time):
//
//  1. Deleted outright: zero-width characters U+200B, U+200C, U+200D, U+2060, U+FEFF and the soft
//     hyphen U+00AD.
//  2. Width folding: fullwidth ASCII variants U+FF01–U+FF5E → U+0021–U+007E; ideographic space
//     U+3000 → U+0020.
//  3. Case folding: ASCII A–Z → a–z (also after width folding); other runes below U+2E80 (Latin-1,
//     Greek, Cyrillic, …) through unicode.ToLower. Runes from U+2E80 up are left untouched.
//  4. Separator noise: a run of 1..maxSkip separator runes — space, tab, '*', '-', '_', '.', '|'
//     (after steps 2–3, so "＊" and "　" count) — is skipped when it sits directly between two Han
//     characters (U+3400–U+4DBF, U+4E00–U+9FFF, U+F900–U+FAFF, U+20000–U+323AF). So "敏 感*词"
//     matches the keyword "敏感词", while "a b", "敏感 word" and runs longer than maxSkip are matched
//     literally. Separators trailing the last Han character of a keyword are dropped.
//
// Not handled: Traditional/Simplified conversion, pinyin, homoglyphs, characters split into radicals,
// and noise characters outside the separator set.
//
// Offsets: the matcher walks the original text and remembers the original byte offset of every
// normalised rune it feeds, so a match maps back to the exact original span — including any deleted
// or skipped characters inside it — which is what the mask action replaces with "***".

const (
	maxKeywordRunes = 256 // also the size of the offset ring; must be a power of two
	maxSkip         = 8   // longest separator run skipped between two Han characters
	kwMask          = "***"
)

func isSepRune(r rune) bool {
	switch r {
	case ' ', '\t', '*', '-', '_', '.', '|':
		return true
	}
	return false
}

func isHan(r rune) bool {
	return (r >= 0x4E00 && r <= 0x9FFF) || (r >= 0x3400 && r <= 0x4DBF) ||
		(r >= 0xF900 && r <= 0xFAFF) || (r >= 0x20000 && r <= 0x323AF)
}

// foldRune applies normalisation steps 1–3 to a non-ASCII rune; -1 means "delete".
func foldRune(r rune) rune {
	switch {
	case r >= 0x2E80:
		switch {
		case r >= 0xFF01 && r <= 0xFF5E:
			r -= 0xFEE0
			if r >= 'A' && r <= 'Z' {
				r += 'a' - 'A'
			}
		case r == 0x3000:
			return ' '
		case r == 0xFEFF:
			return -1
		}
		return r
	case r >= 0x200B && r <= 0x200D, r == 0x2060, r == 0x00AD:
		return -1
	}
	return unicode.ToLower(r)
}

// normalizeKeyword returns the normalised rune sequence of a keyword (steps 1–4 above).
func normalizeKeyword(s string) []rune {
	s = strings.TrimSpace(s)
	out := make([]rune, 0, utf8.RuneCountInString(s))
	var pend []rune
	lastHan := false
	for _, r := range s {
		if r < 0x80 {
			if r >= 'A' && r <= 'Z' {
				r += 'a' - 'A'
			}
		} else if r = foldRune(r); r < 0 {
			continue
		}
		if isSepRune(r) && lastHan && len(pend) < maxSkip {
			pend = append(pend, r)
			continue
		}
		han := isHan(r)
		if len(pend) > 0 {
			if !han {
				out = append(out, pend...)
			}
			pend = pend[:0]
		}
		out = append(out, r)
		lastHan = han
	}
	return out
}

// automaton is an immutable Aho-Corasick automaton. Transitions live in one open-addressing hash
// table keyed by (state, rune); failure and dictionary-suffix links are dense arrays.
type automaton struct {
	keys  []uint64 // (state << 32 | rune); a slot is empty when vals[i] == 0 (no edge leads to the root)
	vals  []int32
	shift uint8
	edges int

	fail []int32 // failure link per state
	out  []int32 // word index + 1 when a keyword ends at the state, else 0
	dict []int32 // nearest proper-suffix state with out != 0, else 0

	words []string // normalised keywords, for reporting
	wlen  []uint16 // length in runes

	rootASCII [128]int32   // root transitions for ASCII
	startBits [1024]uint64 // bitset over the BMP: runes that can start a keyword
}

const hashMul = 0x9E3779B97F4A7C15

func (a *automaton) get(state int32, r rune) int32 {
	key := uint64(state)<<32 | uint64(uint32(r))
	mask := uint64(len(a.vals) - 1)
	for i := (key * hashMul) >> a.shift; ; i = (i + 1) & mask {
		v := a.vals[i]
		if v == 0 {
			return 0
		}
		if a.keys[i] == key {
			return v
		}
	}
}

func (a *automaton) put(state int32, r rune, next int32) {
	if (a.edges+1)*2 > len(a.vals) {
		a.grow()
	}
	a.insert(uint64(state)<<32|uint64(uint32(r)), next)
	a.edges++
}

func (a *automaton) insert(key uint64, v int32) {
	mask := uint64(len(a.vals) - 1)
	i := (key * hashMul) >> a.shift
	for a.vals[i] != 0 {
		i = (i + 1) & mask
	}
	a.keys[i], a.vals[i] = key, v
}

func (a *automaton) grow() {
	oldK, oldV := a.keys, a.vals
	n := max(1024, len(oldV)*2)
	a.keys, a.vals = make([]uint64, n), make([]int32, n)
	a.shift = 64
	for m := n; m > 1; m >>= 1 {
		a.shift--
	}
	for i, v := range oldV {
		if v != 0 {
			a.insert(oldK[i], v)
		}
	}
}

// buildAutomaton compiles the keywords. Empty (after normalisation) and duplicate keywords are
// dropped; a keyword longer than maxKeywordRunes is an error.
func buildAutomaton(keywords []string) (*automaton, error) {
	a := &automaton{}
	a.grow()
	// Per-node build-time data; index 0 is the root.
	parent := []int32{0}
	via := []rune{0}
	depth := []uint16{0}
	a.out = []int32{0}
	maxDepth := 0
	for _, kw := range keywords {
		rs := normalizeKeyword(kw)
		if len(rs) == 0 {
			continue
		}
		if len(rs) > maxKeywordRunes {
			return nil, fmt.Errorf("关键词过长（超过 %d 个字符）: %q…", maxKeywordRunes, string(rs[:16]))
		}
		var st int32
		for d, r := range rs {
			nx := a.get(st, r)
			if nx == 0 {
				nx = int32(len(parent))
				parent = append(parent, st)
				via = append(via, r)
				depth = append(depth, uint16(d+1))
				a.out = append(a.out, 0)
				a.put(st, r, nx)
			}
			st = nx
		}
		if a.out[st] == 0 {
			a.words = append(a.words, string(rs))
			a.wlen = append(a.wlen, uint16(len(rs)))
			a.out[st] = int32(len(a.words))
		}
		maxDepth = max(maxDepth, len(rs))
	}
	n := len(parent)
	// Order nodes by depth (counting sort) so every node's parent and failure target are done first.
	count := make([]int32, maxDepth+2)
	for _, d := range depth {
		count[d+1]++
	}
	for d := 1; d < len(count); d++ {
		count[d] += count[d-1]
	}
	order := make([]int32, n)
	for v, d := range depth {
		order[count[d]] = int32(v)
		count[d]++
	}
	a.fail = make([]int32, n)
	a.dict = make([]int32, n)
	for _, v := range order[1:] {
		p, r := parent[v], via[v]
		if p == 0 {
			if r < 128 {
				a.rootASCII[r] = v
			}
			if r < 0x10000 {
				a.startBits[r>>6] |= 1 << (r & 63)
			}
			continue
		}
		f := a.fail[p]
		for {
			if nx := a.get(f, r); nx != 0 {
				f = nx
				break
			}
			if f == 0 {
				break
			}
			f = a.fail[f]
		}
		a.fail[v] = f
		if a.out[f] != 0 {
			a.dict[v] = f
		} else {
			a.dict[v] = a.dict[f]
		}
	}
	return a, nil
}

func (a *automaton) step(state int32, r rune) int32 {
	for {
		if state == 0 {
			if r < 128 {
				return a.rootASCII[r]
			}
			if r < 0x10000 && a.startBits[r>>6]&(1<<(r&63)) == 0 {
				return 0
			}
			return a.get(0, r)
		}
		if nx := a.get(state, r); nx != 0 {
			return nx
		}
		state = a.fail[state]
	}
}

// kwMatcher is the resumable matching state: it can be fed a text in one piece or in chunks (chunks
// must be cut at rune boundaries). The zero value plus an automaton is ready to use.
type kwMatcher struct {
	a       *automaton
	state   int32
	lastHan bool
	npend   int
	n       int // normalised runes fed so far
	pendR   [maxSkip]rune
	pendS   [maxSkip]int
	pendE   [maxSkip]int
	ring    [maxKeywordRunes]int // original start offset of recently fed runes, indexed by n
}

// feedRune advances the automaton by one normalised rune that occupies the original bytes
// [start, end) and appends a span for every keyword ending here.
func (m *kwMatcher) feedRune(r rune, start, end int, out []span) []span {
	a := m.a
	st := a.step(m.state, r)
	m.state = st
	m.n++
	if st == 0 {
		return out
	}
	// Every rune of a pending match leaves the automaton in a non-root state, so recording offsets
	// only here is enough to recover the start of any match.
	m.ring[m.n&(maxKeywordRunes-1)] = start
	if a.out[st] == 0 {
		st = a.dict[st]
	}
	for ; st != 0; st = a.dict[st] {
		w := int(a.out[st]) - 1
		out = append(out, span{m.ring[(m.n-int(a.wlen[w])+1)&(maxKeywordRunes-1)], end, w})
	}
	return out
}

// feed scans s, whose first byte has absolute offset base, and appends matches (ordered by end
// offset) to out. It returns early once len(out) >= limit.
func (m *kwMatcher) feed(s string, base int, out []span, limit int) []span {
	for i := 0; i < len(s); {
		start := base + i
		var r rune
		if c := s[i]; c < 0x80 {
			r = rune(c)
			if c >= 'A' && c <= 'Z' {
				r += 'a' - 'A'
			}
			i++
		} else {
			var w int
			r, w = utf8.DecodeRuneInString(s[i:])
			i += w
			if r = foldRune(r); r < 0 {
				continue
			}
		}
		if r < 0x80 && isSepRune(r) && m.lastHan && m.npend < maxSkip {
			m.pendR[m.npend], m.pendS[m.npend], m.pendE[m.npend] = r, start, base+i
			m.npend++
			continue
		}
		han := isHan(r)
		if m.npend > 0 {
			if !han {
				for k := 0; k < m.npend; k++ {
					out = m.feedRune(m.pendR[k], m.pendS[k], m.pendE[k], out)
				}
			}
			m.npend = 0
		}
		out = m.feedRune(r, start, base+i, out)
		m.lastHan = han
		if len(out) >= limit {
			break
		}
	}
	return out
}

// mergeSpans sorts spans by start and merges overlapping ones into their union (ids are dropped to
// that of the first). Used by the keyword mask action.
func mergeSpans(sp []span) []span {
	if len(sp) < 2 {
		return sp
	}
	sortSpans(sp)
	out := sp[:1]
	for _, m := range sp[1:] {
		k := &out[len(out)-1]
		if m.start < k.end {
			k.end = max(k.end, m.end)
			continue
		}
		out = append(out, m)
	}
	return out
}

// loadKeywordFile reads one keyword per line: UTF-8 (a BOM is tolerated), surrounding whitespace
// trimmed, blank lines and lines starting with '#' skipped.
func loadKeywordFile(path string, dst []string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return dst, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	first := true
	for sc.Scan() {
		line := sc.Text()
		if first {
			line = strings.TrimPrefix(line, "\xEF\xBB\xBF")
			first = false
		}
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		if !utf8.ValidString(line) {
			return dst, fmt.Errorf("文件不是合法的 UTF-8 编码")
		}
		dst = append(dst, line)
	}
	return dst, sc.Err()
}
