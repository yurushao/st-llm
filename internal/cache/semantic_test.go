package cache

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func chat(msgs ...any) map[string]any {
	return map[string]any{"model": "m", "messages": msgs, "temperature": 0.2}
}
func msg(role string, content any) map[string]any {
	return map[string]any{"role": role, "content": content}
}

func TestSemanticEligible(t *testing.T) {
	base := chat(msg("system", "you are helpful"), msg("user", "what is the capital of France?"))
	a, ok := SemanticEligible("key:1", "chat", "g", base, 8000)
	if !ok || a.Prompt != "what is the capital of France?" {
		t.Fatalf("eligible: %+v %v", a, ok)
	}
	same := chat(msg("system", "you are helpful"), msg("user", "capital of France?"))
	same["stream"] = true // volatile fields do not split the partition
	same["user"] = "u1"
	b, _ := SemanticEligible("key:1", "chat", "g", same, 8000)
	if a.Partition != b.Partition {
		t.Fatal("same context with a different final prompt must share the partition")
	}
	differ := map[string]map[string]any{
		"scope":       base,
		"system":      chat(msg("system", "you are terse"), msg("user", "what is the capital of France?")),
		"history":     chat(msg("system", "you are helpful"), msg("user", "hi"), msg("assistant", "hello"), msg("user", "what is the capital of France?")),
		"temperature": {"model": "m", "messages": base["messages"], "temperature": 0.9},
		"max_tokens":  {"model": "m", "messages": base["messages"], "temperature": 0.2, "max_tokens": 5},
		"model":       {"model": "other", "messages": base["messages"], "temperature": 0.2},
		"resp_format": {"model": "m", "messages": base["messages"], "temperature": 0.2, "response_format": map[string]any{"type": "json_object"}},
	}
	for name, body := range differ {
		scope, group := "key:1", "g"
		if name == "scope" {
			scope = "key:2"
		}
		c, ok := SemanticEligible(scope, "chat", group, body, 8000)
		if !ok {
			t.Fatalf("%s: must be eligible", name)
		}
		if c.Partition == a.Partition {
			t.Errorf("%s: partition must differ", name)
		}
	}
	if c, _ := SemanticEligible("key:1", "chat", "g2", base, 8000); c.Partition == a.Partition {
		t.Error("model group must split the partition")
	}
	if c, _ := SemanticEligible("key:1", "messages", "g", base, 8000); c.Partition == a.Partition {
		t.Error("endpoint must split the partition")
	}

	ineligible := map[string]map[string]any{
		"tools":         {"messages": base["messages"], "tools": []any{map[string]any{"type": "function"}}},
		"functions":     {"messages": base["messages"], "functions": []any{map[string]any{}}},
		"tool_choice":   {"messages": base["messages"], "tool_choice": "auto"},
		"image":         chat(msg("user", []any{map[string]any{"type": "text", "text": "what is this"}, map[string]any{"type": "image_url", "image_url": map[string]any{"url": "x"}}})),
		"image_early":   chat(msg("user", []any{map[string]any{"type": "image", "source": map[string]any{}}}), msg("assistant", "a cat"), msg("user", "sure?")),
		"tool_role":     chat(msg("user", "q"), map[string]any{"role": "tool", "content": "r", "tool_call_id": "1"}, msg("user", "and?")),
		"tool_calls":    chat(msg("user", "q"), map[string]any{"role": "assistant", "tool_calls": []any{map[string]any{}}}, msg("user", "and?")),
		"last_not_user": chat(msg("user", "q"), msg("assistant", "prefill")),
		"empty":         chat(msg("user", "   ")),
		"no_messages":   {"prompt": "x"},
		"too_long":      chat(msg("user", string(make([]byte, 9000)))),
	}
	for name, body := range ineligible {
		if _, ok := SemanticEligible("key:1", "chat", "g", body, 8000); ok {
			t.Errorf("%s: must not be eligible", name)
		}
	}
	// text parts are fine
	if r, ok := SemanticEligible("s", "messages", "g", chat(msg("user", []any{map[string]any{"type": "text", "text": "hello"}, map[string]any{"type": "text", "text": "world"}})), 0); !ok || r.Prompt != "hello\nworld" {
		t.Fatalf("text parts: %+v %v", r, ok)
	}
}

func TestSemanticOptInAndThreshold(t *testing.T) {
	if SemanticOptIn(map[string]any{}, false) || !SemanticOptIn(map[string]any{}, true) {
		t.Fatal("default")
	}
	if !SemanticOptIn(map[string]any{"cache": map[string]any{"semantic": true}}, false) ||
		SemanticOptIn(map[string]any{"cache": map[string]any{"semantic": false}}, true) {
		t.Fatal("per-request switch")
	}
	if got := SemanticThreshold(map[string]any{"cache": map[string]any{"similarity_threshold": 0.5}}, 0.9); got != 0.9 {
		t.Fatalf("a request must not loosen the threshold: %v", got)
	}
	if got := SemanticThreshold(map[string]any{"cache": map[string]any{"similarity_threshold": 0.99}}, 0.9); got != 0.99 {
		t.Fatalf("a request may tighten the threshold: %v", got)
	}
	if got := SemanticThreshold(map[string]any{"cache": map[string]any{"similarity_threshold": 1.5}}, 0.9); got != 0.9 {
		t.Fatalf("out of range: %v", got)
	}
}

func unit(deg float64) []float32 { // 2-D vector at an angle: cosine between two is cos(delta)
	r := deg * math.Pi / 180
	return []float32{float32(math.Cos(r)), float32(math.Sin(r))}
}

func testIndex(t *testing.T, ix SemanticIndex) {
	ctx := context.Background()
	ix.Add(ctx, "p1", unit(0), "k0", time.Minute)
	ix.Add(ctx, "p1", unit(30), "k30", time.Minute)
	ix.Add(ctx, "p2", unit(10), "other-partition", time.Minute)

	// 8 degrees from k0: cos = 0.9903
	key, sim, ok := ix.Nearest(ctx, "p1", unit(8), 0.99)
	if !ok || key != "k0" || math.Abs(sim-math.Cos(8*math.Pi/180)) > 1e-4 {
		t.Fatalf("nearest: %q %v %v", key, sim, ok)
	}
	if _, _, ok := ix.Nearest(ctx, "p1", unit(8), 0.995); ok {
		t.Fatal("below threshold must miss")
	}
	// picks the nearest, not the newest
	if key, _, ok := ix.Nearest(ctx, "p1", unit(26), 0.9); !ok || key != "k30" {
		t.Fatalf("nearest of two: %q %v", key, ok)
	}
	// partitions are isolated even for an identical vector
	if key, _, ok := ix.Nearest(ctx, "p3", unit(10), 0.1); ok {
		t.Fatalf("unknown partition returned %q", key)
	}
	if key, _, ok := ix.Nearest(ctx, "p1", unit(10), 0.99999); ok {
		t.Fatalf("p1 must not see p2's entry, got %q", key)
	}
	// vector magnitude does not matter; other dimensions / broken vectors never match
	if key, _, ok := ix.Nearest(ctx, "p1", []float32{5, 0}, 0.999); !ok || key != "k0" {
		t.Fatal("cosine must ignore magnitude")
	}
	for _, bad := range [][]float32{nil, {0, 0}, {1, 0, 0}, {float32(math.NaN()), 1}} {
		if _, _, ok := ix.Nearest(ctx, "p1", bad, 0.0001); ok {
			t.Fatalf("vector %v must not match", bad)
		}
	}
	ix.Add(ctx, "p1", nil, "bad", time.Minute)
	ix.Add(ctx, "p1", unit(90), "no-ttl", 0)
	if _, _, ok := ix.Nearest(ctx, "p1", unit(90), 0.99); ok {
		t.Fatal("ttl <= 0 must store nothing")
	}
}

func TestMemorySemantic(t *testing.T) {
	m := NewMemorySemantic(100, 100)
	testIndex(t, m)
	ctx := context.Background()

	// expiry
	now := time.Now()
	m.now = func() time.Time { return now }
	m.Add(ctx, "exp", unit(0), "short", time.Second)
	now = now.Add(2 * time.Second)
	if _, _, ok := m.Nearest(ctx, "exp", unit(0), 0.9); ok {
		t.Fatal("expired entry served")
	}
	// Remove
	m.Add(ctx, "rm", unit(0), "gone", time.Minute)
	m.Remove(ctx, "rm", "gone")
	if _, _, ok := m.Nearest(ctx, "rm", unit(0), 0.9); ok {
		t.Fatal("removed entry served")
	}
	// re-adding the same exact key refreshes instead of duplicating
	before := m.Stats().Entries
	m.Add(ctx, "p1", unit(1), "k0", time.Minute)
	if m.Stats().Entries != before {
		t.Fatal("duplicate key added twice")
	}
}

func TestMemorySemanticBounds(t *testing.T) {
	m := NewMemorySemantic(50, 10)
	ctx := context.Background()
	for i := 0; i < 500; i++ {
		m.Add(ctx, "p"+string(rune('a'+i%7)), unit(float64(i%360)), "k"+time.Duration(i).String(), time.Minute)
	}
	st := m.Stats()
	if st.Entries != 50 || st.Evictions != 450 {
		t.Fatalf("stats %+v", st)
	}
	total := 0
	for _, l := range m.parts {
		total += len(l)
	}
	if total != 50 || len(m.fifo)-m.head > 2000 {
		t.Fatalf("internal state not bounded: %d entries, fifo %d", total, len(m.fifo)-m.head)
	}
	// only the newest maxScan entries of a partition are compared
	m2 := NewMemorySemantic(1000, 10)
	m2.Add(ctx, "p", unit(0), "old", time.Minute)
	for i := 0; i < 10; i++ {
		m2.Add(ctx, "p", unit(90+float64(i)), "n"+time.Duration(i).String(), time.Minute)
	}
	if _, _, ok := m2.Nearest(ctx, "p", unit(0), 0.99); ok {
		t.Fatal("entry beyond max_scan must not be compared")
	}
}

func TestRedisSemantic(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb.Close()
	r := NewRedisSemantic(rdb, "stllm:sem:", 5, nil)
	testIndex(t, r)
	ctx := context.Background()

	// the list is trimmed to max_scan and expires with the ttl
	for i := 0; i < 20; i++ {
		r.Add(ctx, "trim", unit(float64(i)), "k"+time.Duration(i).String(), time.Minute)
	}
	if n, _ := rdb.LLen(ctx, r.listKey("trim")).Result(); n != 5 {
		t.Fatalf("list length %d, want 5", n)
	}
	if ttl := mr.TTL(r.listKey("trim")); ttl <= 0 || ttl > time.Minute {
		t.Fatalf("list ttl %v", ttl)
	}
	mr.FastForward(2 * time.Minute)
	if _, _, ok := r.Nearest(ctx, "trim", unit(19), 0.9); ok {
		t.Fatal("expired list served")
	}
	// a second replica (another client on the same redis) sees the entries
	r.Add(ctx, "shared", unit(45), "from-a", time.Minute)
	rdb2 := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer rdb2.Close()
	if key, _, ok := NewRedisSemantic(rdb2, "stllm:sem:", 5, nil).Nearest(ctx, "shared", unit(45), 0.99); !ok || key != "from-a" {
		t.Fatalf("cross-replica lookup: %q %v", key, ok)
	}
	// redis down: a miss, never an error or a hang
	mr.Close()
	t0 := time.Now()
	if _, _, ok := r.Nearest(ctx, "shared", unit(45), 0.5); ok || time.Since(t0) > 3*time.Second {
		t.Fatal("redis failure must be a fast miss")
	}
	r.Add(ctx, "shared", unit(1), "x", time.Minute) // must not panic
}

// BenchmarkMemorySemanticNearest measures one lookup at the documented default bound: 1000 candidates of
// 1536 dimensions in one partition.
func BenchmarkMemorySemanticNearest(b *testing.B) {
	m := NewMemorySemantic(10000, 1000)
	ctx := context.Background()
	vec := func(seed int) []float32 {
		v := make([]float32, 1536)
		for i := range v {
			v[i] = float32((i*31+seed*17)%97) - 48
		}
		return v
	}
	for i := 0; i < 1000; i++ {
		m.Add(ctx, "p", vec(i), "k"+time.Duration(i).String(), time.Hour)
	}
	q := vec(5000)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m.Nearest(ctx, "p", q, 0.99)
	}
}
