// Package vectordb holds the self-hosted vector database backends of gateway-managed vector stores
// (OpenSearch / Elasticsearch kNN, Milvus REST v2, pgvector) and the text chunker used at ingestion.
//
// Every document written carries the tenant scope and the store id as first-class fields, and every query and
// delete is built with a mandatory filter on both: the filter values come from the gateway, never from the
// client, and a client filter (OpenAI attribute filters) can only narrow the result further.
package vectordb

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"stllm/internal/convert"
)

// Chunking defaults (OpenAI's static chunking strategy defaults).
const (
	DefaultChunkTokens   = 800
	DefaultOverlapTokens = 400
	MinChunkTokens       = 100
	MaxChunkTokens       = 4096
)

// Chunk is one piece of a document.
type Chunk struct {
	Index  int
	Text   string
	Tokens int64 // estimated with the gateway's estimator (convert.EstimateTokens)
}

// weight is the token cost of one rune in quarter tokens, the rule of convert.EstimateTokens: a CJK rune is
// one token, anything else a quarter token per UTF-8 byte.
func weight(r rune, size int) int {
	if convert.IsCJK(r) {
		return 4
	}
	return size
}

// ChunkText splits text into chunks of at most maxTokens estimated tokens, consecutive chunks sharing about
// overlapTokens tokens. Cuts happen only between runes (UTF-8 / CJK safe) and prefer, in this order, a
// paragraph break, a line break, the end of a sentence (Chinese or Latin punctuation) and whitespace found in
// the last third of the window; a window without any of them is cut at the token limit. Chunks are trimmed;
// empty ones are dropped. Invalid UTF-8 is replaced with U+FFFD first.
func ChunkText(text string, maxTokens, overlapTokens int) []Chunk {
	if maxTokens <= 0 {
		maxTokens = DefaultChunkTokens
	}
	if overlapTokens < 0 {
		overlapTokens = 0
	}
	if overlapTokens > maxTokens/2 {
		overlapTokens = maxTokens / 2
	}
	if !utf8.ValidString(text) {
		text = strings.ToValidUTF8(text, "�")
	}
	text = strings.ReplaceAll(text, "\r\n", "\n")
	// Per-rune byte offsets and cumulative weights.
	n := utf8.RuneCountInString(text)
	offs := make([]int, 0, n+1)
	cum := make([]int, 0, n+1)
	runes := make([]rune, 0, n)
	w := 0
	for i, r := range text {
		offs = append(offs, i)
		cum = append(cum, w)
		runes = append(runes, r)
		w += weight(r, utf8.RuneLen(r))
	}
	offs = append(offs, len(text))
	cum = append(cum, w)

	limit := maxTokens * 4
	overlap := overlapTokens * 4
	var out []Chunk
	start := 0
	for start < n {
		// hard end: the last rune index such that cum[end]-cum[start] <= limit
		end := start
		for end < n && cum[end+1]-cum[start] <= limit {
			end++
		}
		if end == start { // a single rune heavier than the limit (cannot happen with limit >= 4)
			end = start + 1
		}
		if end < n {
			end = bestCut(runes, start, end)
		}
		piece := strings.TrimSpace(text[offs[start]:offs[end]])
		if piece != "" {
			out = append(out, Chunk{Index: len(out), Text: piece, Tokens: convert.EstimateTokens(piece)})
		}
		if end >= n {
			break
		}
		// next start: back off by the overlap, preferring a whitespace / punctuation boundary, always moving forward
		next := end
		if overlap > 0 {
			target := end
			for target > start+1 && cum[end]-cum[target-1] <= overlap {
				target--
			}
			next = alignStart(runes, target, end)
		}
		if next <= start {
			next = end
		}
		start = next
	}
	return out
}

// bestCut returns the cut position (exclusive rune index) in (start, end]: the latest preferred boundary in the
// last third of the window, else end.
func bestCut(runes []rune, start, end int) int {
	floor := start + (end-start)*2/3
	if floor <= start {
		floor = start + 1
	}
	for _, class := range []func(i int) bool{
		func(i int) bool { return i >= 2 && runes[i-1] == '\n' && runes[i-2] == '\n' },
		func(i int) bool { return runes[i-1] == '\n' },
		func(i int) bool { return isSentenceEnd(runes[i-1]) },
		func(i int) bool { return unicode.IsSpace(runes[i-1]) },
	} {
		for i := end; i > floor; i-- {
			if class(i) {
				return i
			}
		}
	}
	return end
}

// alignStart moves a chunk start forward to just after a boundary (whitespace or sentence end) when one is
// within reach before limit, so an overlapping chunk does not begin mid-word.
func alignStart(runes []rune, target, limit int) int {
	for i := target; i < limit && i-target < 64; i++ {
		if i > 0 && (unicode.IsSpace(runes[i-1]) || isSentenceEnd(runes[i-1])) {
			return i
		}
		if convert.IsCJK(runes[i]) { // CJK text has no spaces: any rune boundary is a word boundary
			return i
		}
	}
	return target
}

func isSentenceEnd(r rune) bool {
	switch r {
	case '.', '!', '?', ';', '。', '！', '？', '；', '…':
		return true
	}
	return false
}
