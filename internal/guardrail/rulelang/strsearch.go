package rulelang

import (
	"strings"
	"unicode/utf8"
)

// Substring search with a hard linear bound. strings.Index is linear only in expectation for long
// needles (its Rabin-Karp fallback degrades to O(n*m) on inputs built to collide), and a program must not
// be able to spend unbounded time inside one primitive. Needles of up to shortNeedle bytes use the
// standard library (at most 64 comparisons per position); longer ones use Knuth-Morris-Pratt.
const shortNeedle = 64

// kmpTable returns the failure table of sub, charged to MaxAlloc (4 bytes per needle byte).
func (m *machine) kmpTable(sub string) ([]int32, error) {
	if err := m.alloc(4 * len(sub)); err != nil {
		return nil, err
	}
	if err := m.work(len(sub)); err != nil {
		return nil, err
	}
	lps := make([]int32, len(sub))
	k := int32(0)
	for i := 1; i < len(sub); i++ {
		for k > 0 && sub[i] != sub[k] {
			k = lps[k-1]
		}
		if sub[i] == sub[k] {
			k++
		}
		lps[i] = k
	}
	return lps, nil
}

// kmpIndex returns the first index of sub in s at or after from, or -1.
func kmpIndex(s, sub string, lps []int32, from int) int {
	k := int32(0)
	n := int32(len(sub))
	for i := from; i < len(s); i++ {
		c := s[i]
		for k > 0 && c != sub[k] {
			k = lps[k-1]
		}
		if c == sub[k] {
			k++
		}
		if k == n {
			return i - len(sub) + 1
		}
	}
	return -1
}

// subIndex is strings.Index with a linear bound. The scan of s is charged by the caller.
func (m *machine) subIndex(s, sub string) (int, error) {
	if len(sub) <= shortNeedle || len(sub) > len(s) {
		return strings.Index(s, sub), nil
	}
	lps, err := m.kmpTable(sub)
	if err != nil {
		return 0, err
	}
	return kmpIndex(s, sub, lps, 0), nil
}

// subPositions returns the start offsets of the non-overlapping occurrences of sub (non-empty, longer
// than shortNeedle) in s, at most max of them (max < 0: all). The offsets are charged to MaxAlloc.
func (m *machine) subPositions(s, sub string, max int) ([]int, error) {
	lps, err := m.kmpTable(sub)
	if err != nil {
		return nil, err
	}
	var out []int
	for from := 0; max < 0 || len(out) < max; {
		i := kmpIndex(s, sub, lps, from)
		if i < 0 {
			break
		}
		if err := m.alloc(8); err != nil {
			return nil, err
		}
		out = append(out, i)
		from = i + len(sub)
	}
	return out, nil
}

// subCount is strings.Count with a linear bound.
func (m *machine) subCount(s, sub string) (int, error) {
	if len(sub) <= shortNeedle || len(sub) > len(s) {
		return strings.Count(s, sub), nil
	}
	pos, err := m.subPositions(s, sub, -1)
	return len(pos), err
}

// trimSet implements str.strip(chars) for an explicit character set in linear time.
func trimSet(s, chars string, left, right bool) string {
	var ascii [128]bool
	var wide map[rune]bool
	for _, r := range chars {
		if r < utf8.RuneSelf {
			ascii[r] = true
		} else {
			if wide == nil {
				wide = map[rune]bool{}
			}
			wide[r] = true
		}
	}
	in := func(r rune) bool {
		if r < utf8.RuneSelf {
			return ascii[r]
		}
		return wide[r]
	}
	if left {
		s = strings.TrimLeftFunc(s, in)
	}
	if right {
		s = strings.TrimRightFunc(s, in)
	}
	return s
}
