package cache

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"math"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"
)

// Semantic cache index.
//
// The semantic cache does not store responses of its own: it is an index from (partition, prompt embedding)
// to the key of an entry in the exact response cache. A lookup finds the nearest stored embedding inside the
// caller's partition and, when its cosine similarity reaches the threshold, returns that exact-cache key; the
// response itself is then read from the exact cache (so TTLs, size caps and the redis backend are shared, and
// an index entry whose response has expired is simply a miss).
//
// Isolation rests on the partition: it is a hash over the cache scope (key / team / global), the endpoint, the
// model group and the whole request except the text of the final user message (system prompt, earlier turns,
// sampling parameters, ...). Only the final user message is compared by similarity; everything else must be
// identical. An index entry can therefore never be reached from another tenant's scope, another model group or
// another conversation context.

// SemanticIndex maps prompt embeddings to exact-cache keys. Implementations never fail a request: errors are
// misses or skipped writes.
type SemanticIndex interface {
	// Nearest returns the exact-cache key of the stored vector most similar to vec within partition, and the
	// cosine similarity, when that similarity is >= threshold.
	Nearest(ctx context.Context, partition string, vec []float32, threshold float64) (key string, similarity float64, ok bool)
	// Add stores vec → key in partition for ttl.
	Add(ctx context.Context, partition string, vec []float32, key string, ttl time.Duration)
	// Remove drops an entry whose response is gone (best effort).
	Remove(ctx context.Context, partition string, key string)
	Stats() SemanticStats
	Close() error
}

// SemanticStats is a snapshot of index counters.
type SemanticStats struct {
	Lookups, Hits, Adds, Evictions int64
	Entries                        int
}

// SemanticRequest describes how a chat request takes part in the semantic cache.
type SemanticRequest struct {
	Partition string // hash of everything that must match exactly
	Prompt    string // the text compared by similarity (the final user message)
}

// SemanticEligible decides whether a chat-shaped request (OpenAI or Anthropic messages) may use the semantic
// cache and splits it into the exact-match partition and the prompt to embed. It refuses requests with tools
// or function calling, with non-text content (images, audio, documents, tool results), without a non-empty
// final user message, or whose prompt exceeds maxPromptChars.
func SemanticEligible(scope, endpoint, modelGroup string, body map[string]any, maxPromptChars int) (SemanticRequest, bool) {
	for _, k := range []string{"tools", "functions", "tool_choice", "function_call"} {
		if v, present := body[k]; present && v != nil {
			return SemanticRequest{}, false
		}
	}
	msgs, ok := body["messages"].([]any)
	if !ok || len(msgs) == 0 {
		return SemanticRequest{}, false
	}
	for _, m := range msgs {
		mm, ok := m.(map[string]any)
		if !ok {
			return SemanticRequest{}, false
		}
		if role, _ := mm["role"].(string); role == "tool" || role == "function" {
			return SemanticRequest{}, false
		}
		if mm["tool_calls"] != nil || mm["function_call"] != nil {
			return SemanticRequest{}, false
		}
		if _, textOnly := messageText(mm["content"]); !textOnly {
			return SemanticRequest{}, false
		}
	}
	last, _ := msgs[len(msgs)-1].(map[string]any)
	if role, _ := last["role"].(string); role != "user" {
		return SemanticRequest{}, false
	}
	prompt, _ := messageText(last["content"])
	prompt = strings.TrimSpace(prompt)
	if prompt == "" || (maxPromptChars > 0 && len(prompt) > maxPromptChars) {
		return SemanticRequest{}, false
	}
	// Partition: the request with the final user message's content blanked out. RequestKey canonicalises the
	// body (sorted keys, volatile fields skipped), so equal contexts hash equally.
	rest := make(map[string]any, len(body))
	for k, v := range body {
		rest[k] = v
	}
	head := make([]any, len(msgs))
	copy(head, msgs)
	blank := make(map[string]any, len(last))
	for k, v := range last {
		blank[k] = v
	}
	blank["content"] = "\x00semantic-prompt\x00"
	head[len(head)-1] = blank
	rest["messages"] = head
	return SemanticRequest{Partition: "sem1:" + RequestKey(scope, endpoint, modelGroup, rest), Prompt: prompt}, true
}

// messageText returns the text of a message content (a string or an array of text parts). textOnly is false
// when the content carries anything but text.
func messageText(content any) (text string, textOnly bool) {
	switch c := content.(type) {
	case nil:
		return "", true
	case string:
		return c, true
	case []any:
		var b strings.Builder
		for _, p := range c {
			pm, ok := p.(map[string]any)
			if !ok {
				return "", false
			}
			if typ, _ := pm["type"].(string); typ != "text" {
				return "", false
			}
			if pm["cache_control"] != nil && len(pm) > 3 {
				return "", false
			}
			t, _ := pm["text"].(string)
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(t)
		}
		return b.String(), true
	}
	return "", false
}

// SemanticOptIn reads the per-request switch `cache: {"semantic": true|false}`; def applies when absent.
func SemanticOptIn(body map[string]any, def bool) bool {
	if c, ok := body["cache"].(map[string]any); ok {
		if v, ok := c["semantic"].(bool); ok {
			return v
		}
	}
	return def
}

// SemanticThreshold returns the similarity threshold for a request: the configured one, or a stricter
// (higher) one the request asks for with `cache: {"similarity_threshold": x}`. A request can never loosen it.
func SemanticThreshold(body map[string]any, configured float64) float64 {
	if c, ok := body["cache"].(map[string]any); ok {
		if v, isNum := toFloat(c["similarity_threshold"]); isNum && v > configured && v <= 1 {
			return v
		}
	}
	return configured
}

// normalize returns vec scaled to unit length (nil for an empty, zero or non-finite vector), so cosine
// similarity is a dot product.
func normalize(vec []float32) []float32 {
	var sum float64
	for _, v := range vec {
		f := float64(v)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return nil
		}
		sum += f * f
	}
	if sum == 0 || len(vec) == 0 {
		return nil
	}
	inv := float32(1 / math.Sqrt(sum))
	out := make([]float32, len(vec))
	for i, v := range vec {
		out[i] = v * inv
	}
	return out
}

func dot(a, b []float32) float64 {
	if len(a) != len(b) {
		return -1 // vectors of another embedding model / dimension never match
	}
	var s float32
	for i := range a {
		s += a[i] * b[i]
	}
	return float64(s)
}

// ---- memory backend ----

// MemorySemantic is an in-process index: brute-force cosine over the newest maxScan entries of the
// partition. Total entries are capped at maxEntries (the oldest entry overall is evicted first). At the
// documented default sizes (maxScan 1000, 1536-dimension vectors) one lookup costs about 1.5M multiply-adds,
// measured at roughly 1.5 ms on an Apple M3 Pro (BenchmarkMemorySemanticNearest); the scan runs outside the
// index lock. Raise maxScan with care.
type MemorySemantic struct {
	mu         sync.Mutex
	parts      map[string][]*semEntry // newest last
	fifo       []*semEntry            // insertion order across partitions, for eviction
	head       int
	n          int
	maxEntries int
	maxScan    int
	now        func() time.Time

	lookups, hits, adds, evictions atomic.Int64
}

// semEntry is immutable after creation except dead, which is only touched under MemorySemantic.mu.
type semEntry struct {
	part    string
	vec     []float32
	key     string
	expires time.Time
	dead    bool
}

// NewMemorySemantic returns an index holding at most maxEntries vectors, comparing at most maxScan per lookup.
func NewMemorySemantic(maxEntries, maxScan int) *MemorySemantic {
	if maxEntries <= 0 {
		maxEntries = 10000
	}
	if maxScan <= 0 {
		maxScan = 1000
	}
	return &MemorySemantic{parts: map[string][]*semEntry{}, maxEntries: maxEntries, maxScan: maxScan, now: time.Now}
}

func (m *MemorySemantic) Nearest(_ context.Context, partition string, vec []float32, threshold float64) (string, float64, bool) {
	m.lookups.Add(1)
	q := normalize(vec)
	if q == nil {
		return "", 0, false
	}
	now := m.now()
	// Snapshot the newest candidates under the lock and compare outside it: entries are immutable once
	// stored, so concurrent lookups do not serialize on the scan.
	m.mu.Lock()
	list := m.parts[partition]
	if len(list) > m.maxScan {
		list = list[len(list)-m.maxScan:]
	}
	cands := make([]*semEntry, len(list))
	copy(cands, list)
	m.mu.Unlock()
	best, bestSim := "", -2.0
	for i := len(cands) - 1; i >= 0; i-- {
		e := cands[i]
		if !now.Before(e.expires) {
			continue
		}
		if s := dot(q, e.vec); s > bestSim {
			best, bestSim = e.key, s
		}
	}
	if best == "" || bestSim < threshold {
		return "", bestSim, false
	}
	m.hits.Add(1)
	return best, math.Min(bestSim, 1), true
}

func (m *MemorySemantic) Add(_ context.Context, partition string, vec []float32, key string, ttl time.Duration) {
	v := normalize(vec)
	if v == nil || ttl <= 0 || key == "" {
		return
	}
	e := &semEntry{part: partition, vec: v, key: key, expires: m.now().Add(ttl)}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, old := range m.parts[partition] { // one entry per exact key: replace it (entries are immutable)
		if old.key == key && !old.dead {
			m.kill(old)
			break
		}
	}
	for m.n >= m.maxEntries {
		m.evictOldest()
	}
	m.parts[partition] = append(m.parts[partition], e)
	m.fifo = append(m.fifo, e)
	m.n++
	m.adds.Add(1)
}

// evictOldest removes the oldest live entry (callers hold mu).
func (m *MemorySemantic) evictOldest() {
	for m.head < len(m.fifo) {
		e := m.fifo[m.head]
		m.fifo[m.head] = nil
		m.head++
		if e.dead {
			continue
		}
		m.kill(e)
		m.evictions.Add(1)
		break
	}
	if m.head > 1024 && m.head*2 > len(m.fifo) { // compact the queue
		m.fifo = append([]*semEntry(nil), m.fifo[m.head:]...)
		m.head = 0
	}
}

func (m *MemorySemantic) kill(e *semEntry) {
	e.dead = true
	m.n--
	list := m.parts[e.part]
	for i, x := range list {
		if x == e {
			list = append(list[:i], list[i+1:]...)
			break
		}
	}
	if len(list) == 0 {
		delete(m.parts, e.part)
	} else {
		m.parts[e.part] = list
	}
}

func (m *MemorySemantic) Remove(_ context.Context, partition string, key string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.parts[partition] {
		if e.key == key && !e.dead {
			m.kill(e)
			return
		}
	}
}

func (m *MemorySemantic) Stats() SemanticStats {
	m.mu.Lock()
	n := m.n
	m.mu.Unlock()
	return SemanticStats{Lookups: m.lookups.Load(), Hits: m.hits.Load(), Adds: m.adds.Load(), Evictions: m.evictions.Load(), Entries: n}
}

func (m *MemorySemantic) Close() error { return nil }

// ---- redis backend ----

// RedisSemantic keeps each partition as a redis LIST of records (newest first, trimmed to maxScan) and
// compares vectors in the gateway: a lookup is one LRANGE of at most maxScan records. It needs no redis
// module, so it works on any redis (including managed services without vector search); the price is that a
// lookup transfers the partition's vectors (maxScan x dimension x 4 bytes at most). Redis' native vector
// commands (RediSearch FT.SEARCH KNN, Redis 8 vector sets) are detected and reported by VectorCommands but
// not used.
//
// A record is JSON {"k": exact-cache key, "e": expiry unix-ms, "v": base64 little-endian float32 vector}.
// The list expires as a whole ttl after its last write; expired records inside a live list are skipped.
type RedisSemantic struct {
	rdb     redis.UniversalClient
	prefix  string
	maxScan int
	timeout time.Duration
	log     *slog.Logger

	lookups, hits, adds atomic.Int64
}

// NewRedisSemantic returns a redis-backed index. prefix namespaces the keys (e.g. "stllm:sem:").
func NewRedisSemantic(rdb redis.UniversalClient, prefix string, maxScan int, logger *slog.Logger) *RedisSemantic {
	if maxScan <= 0 {
		maxScan = 1000
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &RedisSemantic{rdb: rdb, prefix: prefix, maxScan: maxScan, timeout: 500 * time.Millisecond, log: logger}
}

// VectorCommands reports which native vector features the redis server offers: "vectorset" (Redis 8 VADD /
// VSIM), "search" (RediSearch FT.SEARCH), both or none. It is informational (logged at startup).
func VectorCommands(ctx context.Context, rdb redis.UniversalClient) []string {
	var out []string
	for name, cmd := range map[string]string{"vectorset": "vsim", "search": "ft.search"} {
		res, err := rdb.Do(ctx, "COMMAND", "INFO", cmd).Slice()
		if err == nil && len(res) == 1 && res[0] != nil {
			out = append(out, name)
		}
	}
	return out
}

type semRecord struct {
	Key string `json:"k"`
	Exp int64  `json:"e"`
	Vec []byte `json:"v"`
}

func (r *RedisSemantic) listKey(partition string) string {
	sum := sha256.Sum256([]byte(partition))
	return r.prefix + hex.EncodeToString(sum[:16])
}

func encodeVec(v []float32) []byte {
	b := make([]byte, 4*len(v))
	for i, f := range v {
		binary.LittleEndian.PutUint32(b[4*i:], math.Float32bits(f))
	}
	return b
}

func decodeVec(b []byte) []float32 {
	if len(b)%4 != 0 {
		return nil
	}
	v := make([]float32, len(b)/4)
	for i := range v {
		v[i] = math.Float32frombits(binary.LittleEndian.Uint32(b[4*i:]))
	}
	return v
}

func (r *RedisSemantic) Nearest(ctx context.Context, partition string, vec []float32, threshold float64) (string, float64, bool) {
	r.lookups.Add(1)
	q := normalize(vec)
	if q == nil {
		return "", 0, false
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	raws, err := r.rdb.LRange(ctx, r.listKey(partition), 0, int64(r.maxScan-1)).Result()
	if err != nil {
		if err != redis.Nil {
			r.log.Debug("semantic cache lookup failed", "error", err.Error())
		}
		return "", 0, false
	}
	nowMs := time.Now().UnixMilli()
	best, bestSim := "", -2.0
	for _, raw := range raws {
		var rec semRecord
		if json.Unmarshal([]byte(raw), &rec) != nil || rec.Exp <= nowMs || rec.Key == "" {
			continue
		}
		if s := dot(q, decodeVec(rec.Vec)); s > bestSim {
			best, bestSim = rec.Key, s
		}
	}
	if best == "" || bestSim < threshold {
		return "", bestSim, false
	}
	r.hits.Add(1)
	return best, math.Min(bestSim, 1), true
}

func (r *RedisSemantic) Add(ctx context.Context, partition string, vec []float32, key string, ttl time.Duration) {
	v := normalize(vec)
	if v == nil || ttl <= 0 || key == "" {
		return
	}
	raw, err := json.Marshal(semRecord{Key: key, Exp: time.Now().Add(ttl).UnixMilli(), Vec: encodeVec(v)})
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	lk := r.listKey(partition)
	pipe := r.rdb.Pipeline()
	pipe.LPush(ctx, lk, raw)
	pipe.LTrim(ctx, lk, 0, int64(r.maxScan-1))
	pipe.PExpire(ctx, lk, ttl)
	if _, err := pipe.Exec(ctx); err != nil {
		r.log.Debug("semantic cache write failed", "error", err.Error())
		return
	}
	r.adds.Add(1)
}

// Remove is a no-op: stale records age out (LTRIM / expiry) and are skipped when their response is gone.
func (r *RedisSemantic) Remove(context.Context, string, string) {}

func (r *RedisSemantic) Stats() SemanticStats {
	return SemanticStats{Lookups: r.lookups.Load(), Hits: r.hits.Load(), Adds: r.adds.Load()}
}

func (r *RedisSemantic) Close() error { return nil }
