package vectordb

import (
	"context"
	"fmt"
	"math"
	"os"
	"strings"
	"testing"
	"time"
)

// The backend suite runs against the in-process Memory backend always, and against real servers when the
// environment names them:
//
//	STLLM_TEST_OPENSEARCH_URL=http://127.0.0.1:14920
//	STLLM_TEST_ES_URL=http://127.0.0.1:14921              [STLLM_TEST_ES_USER / STLLM_TEST_ES_PASSWORD | STLLM_TEST_ES_API_KEY]
//	STLLM_TEST_MILVUS_URL=http://127.0.0.1:14919          [STLLM_TEST_MILVUS_TOKEN]
//	STLLM_TEST_PGVECTOR_URL=postgres://vec@127.0.0.1:14932/vecdb?sslmode=disable STLLM_TEST_PGVECTOR_PASSWORD=...

const suiteDims = 8

// vec returns a unit-ish vector pointing mostly along axis i.
func vec(i int, noise float32) []float32 {
	v := make([]float32, suiteDims)
	v[i%suiteDims] = 1
	v[(i+1)%suiteDims] = noise
	return v
}

func suiteIndex(prefix string) string {
	return fmt.Sprintf("%s_%d", prefix, time.Now().UnixNano()%1_000_000_000)
}

func runSuite(t *testing.T, mk func(index string, dims int) Backend, index string) {
	ctx := context.Background()
	b := mk(index, suiteDims)
	defer b.Close()
	if err := b.Ping(ctx); err != nil {
		t.Fatalf("ping: %v", err)
	}
	if err := b.Ensure(ctx); err != nil {
		t.Fatalf("ensure: %v", err)
	}
	if err := b.Ensure(ctx); err != nil { // idempotent
		t.Fatalf("ensure again: %v", err)
	}
	docs := []Doc{
		{Scope: "team:a", StoreID: "vs_1", FileID: "file-a1", Filename: "手册.txt", Chunk: 0, Text: "退货政策: 七天无理由退货", Attributes: map[string]any{"lang": "zh", "year": 2024.0, "public": true}, Vector: vec(0, 0.1)},
		{Scope: "team:a", StoreID: "vs_1", FileID: "file-a1", Filename: "手册.txt", Chunk: 1, Text: "保修政策: 整机保修一年", Attributes: map[string]any{"lang": "zh", "year": 2024.0, "public": true}, Vector: vec(1, 0.1)},
		{Scope: "team:a", StoreID: "vs_1", FileID: "file-a2", Filename: "guide.md", Chunk: 0, Text: "Warranty: one year \"quoted\" \\ back", Attributes: map[string]any{"lang": "en", "year": 2022.0}, Vector: vec(1, 0.3)},
		{Scope: "team:a", StoreID: "vs_2", FileID: "file-a3", Filename: "other.txt", Chunk: 0, Text: "another store of the same tenant", Vector: vec(1, 0)},
		{Scope: "team:b", StoreID: "vs_1", FileID: "file-b1", Filename: "secret.txt", Chunk: 0, Text: "B 的机密: 保修", Attributes: map[string]any{"lang": "zh"}, Vector: vec(1, 0)},
	}
	if err := b.Upsert(ctx, docs); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if err := b.Upsert(ctx, docs[:1]); err != nil { // re-ingest overwrites (same ids)
		t.Fatalf("upsert again: %v", err)
	}
	search := func(scope, store string, v []float32, f *Filter, k int) []Hit {
		t.Helper()
		hits, err := b.Search(ctx, Query{Scope: scope, StoreID: store, Vector: v, TopK: k, Filter: f})
		if err != nil {
			t.Fatalf("search: %v", err)
		}
		return hits
	}
	// tenant + store isolation: team:a / vs_1 sees exactly its three chunks, best match first
	hits := search("team:a", "vs_1", vec(1, 0), nil, 10)
	if len(hits) != 3 {
		t.Fatalf("hits: %+v", hits)
	}
	for _, h := range hits {
		if strings.HasPrefix(h.FileID, "file-b") || h.FileID == "file-a3" {
			t.Fatalf("foreign document leaked: %+v", h)
		}
	}
	if hits[0].Text != "保修政策: 整机保修一年" || hits[0].Score < 0.98 || hits[0].Score > 1.0001 || hits[0].Filename != "手册.txt" || hits[0].Chunk != 1 {
		t.Fatalf("best hit: %+v", hits[0])
	}
	if hits[0].Attributes["lang"] != "zh" {
		t.Fatalf("attributes: %+v", hits[0].Attributes)
	}
	// expected cosine for vec(1,0.3) vs vec(1,0): 1/sqrt(1.09)
	if want := 1 / math.Sqrt(1.09); math.Abs(hits[1].Score-want) > 0.01 || !strings.Contains(hits[1].Text, `"quoted" \ back`) {
		t.Fatalf("second hit: %+v want score %.4f", hits[1], want)
	}
	if h := search("team:b", "vs_1", vec(1, 0), nil, 10); len(h) != 1 || h[0].FileID != "file-b1" {
		t.Fatalf("team b: %+v", h)
	}
	if h := search("team:c", "vs_1", vec(1, 0), nil, 10); len(h) != 0 {
		t.Fatalf("unknown tenant: %+v", h)
	}
	// top-k
	if h := search("team:a", "vs_1", vec(1, 0), nil, 1); len(h) != 1 {
		t.Fatalf("k=1: %+v", h)
	}
	// filters
	mustF := func(js map[string]any) *Filter {
		f, err := ParseFilter(js)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	cases := []struct {
		name string
		f    map[string]any
		want []string // file_id:chunk
	}{
		{"eq string", map[string]any{"type": "eq", "key": "lang", "value": "en"}, []string{"file-a2:0"}},
		{"ne string", map[string]any{"type": "ne", "key": "lang", "value": "en"}, []string{"file-a1:0", "file-a1:1"}},
		{"gte number", map[string]any{"type": "gte", "key": "year", "value": 2023.0}, []string{"file-a1:0", "file-a1:1"}},
		{"lt number", map[string]any{"type": "lt", "key": "year", "value": 2023.0}, []string{"file-a2:0"}},
		{"eq bool", map[string]any{"type": "eq", "key": "public", "value": true}, []string{"file-a1:0", "file-a1:1"}},
		{"in", map[string]any{"type": "in", "key": "lang", "value": []any{"en", "fr"}}, []string{"file-a2:0"}},
		{"nin", map[string]any{"type": "nin", "key": "lang", "value": []any{"en", "fr"}}, []string{"file-a1:0", "file-a1:1"}},
		{"and", map[string]any{"type": "and", "filters": []any{
			map[string]any{"type": "eq", "key": "lang", "value": "zh"}, map[string]any{"type": "gt", "key": "year", "value": 2000.0}}}, []string{"file-a1:0", "file-a1:1"}},
		{"or", map[string]any{"type": "or", "filters": []any{
			map[string]any{"type": "eq", "key": "lang", "value": "en"}, map[string]any{"type": "eq", "key": "public", "value": true}}}, []string{"file-a1:0", "file-a1:1", "file-a2:0"}},
		{"injection attempt is a literal", map[string]any{"type": "eq", "key": "lang", "value": `zh" or scope != "x`}, nil},
	}
	for _, c := range cases {
		got := map[string]bool{}
		for _, h := range search("team:a", "vs_1", vec(1, 0), mustF(c.f), 10) {
			got[fmt.Sprintf("%s:%d", h.FileID, h.Chunk)] = true
		}
		if len(got) != len(c.want) {
			t.Fatalf("%s: got %v want %v", c.name, got, c.want)
		}
		for _, w := range c.want {
			if !got[w] {
				t.Fatalf("%s: got %v want %v", c.name, got, c.want)
			}
		}
	}
	// score threshold
	if h, _ := b.Search(ctx, Query{Scope: "team:a", StoreID: "vs_1", Vector: vec(1, 0), TopK: 10, MinScore: 0.99}); len(h) != 1 {
		t.Fatalf("min score: %+v", h)
	}
	// delete one file, then the store; other scopes untouched
	if err := b.Delete(ctx, "team:a", "vs_1", "file-a2"); err != nil {
		t.Fatalf("delete file: %v", err)
	}
	if h := search("team:a", "vs_1", vec(1, 0), nil, 10); len(h) != 2 {
		t.Fatalf("after file delete: %+v", h)
	}
	if err := b.Delete(ctx, "team:a", "vs_1", ""); err != nil {
		t.Fatalf("delete store: %v", err)
	}
	if h := search("team:a", "vs_1", vec(1, 0), nil, 10); len(h) != 0 {
		t.Fatalf("after store delete: %+v", h)
	}
	if h := search("team:b", "vs_1", vec(1, 0), nil, 10); len(h) != 1 {
		t.Fatalf("other tenant after delete: %+v", h)
	}
	if h := search("team:a", "vs_2", vec(1, 0), nil, 10); len(h) != 1 {
		t.Fatalf("other store after delete: %+v", h)
	}
	if _, err := b.Search(ctx, Query{Scope: "", StoreID: "vs_1", Vector: vec(1, 0), TopK: 1}); err == nil {
		t.Fatal("a search without scope must fail")
	}
	if err := b.Delete(ctx, "", "vs_1", ""); err == nil {
		t.Fatal("a delete without scope must fail")
	}
	// wrong dimension
	if err := b.Upsert(ctx, []Doc{{Scope: "team:a", StoreID: "vs_9", FileID: "f", Vector: make([]float32, suiteDims+1)}}); err == nil {
		t.Fatal("wrong dimension accepted")
	}
	// the same index opened with another dimension is refused by Ensure (real backends only)
	if b.Kind() != "memory" {
		other := mk(index, suiteDims+2)
		defer other.Close()
		if err := other.Ensure(ctx); err == nil || !strings.Contains(err.Error(), "维度") {
			t.Fatalf("dimension mismatch not detected: %v", err)
		}
	}
}

func TestSuiteMemory(t *testing.T) {
	runSuite(t, func(_ string, dims int) Backend { return NewMemory(dims) }, "mem")
}

func realBackend(t *testing.T, kind, urlEnv string, fill func(*Config)) {
	u := os.Getenv(urlEnv)
	if u == "" {
		t.Skip(urlEnv + " not set")
	}
	index := suiteIndex("stllm_it_" + kind)
	runSuite(t, func(index string, dims int) Backend {
		cfg := Config{Kind: kind, URL: u, Index: index, Dimensions: dims}
		if fill != nil {
			fill(&cfg)
		}
		b, err := New(cfg)
		if err != nil {
			t.Fatalf("new: %v", err)
		}
		return b
	}, index)
}

func TestSuiteOpenSearch(t *testing.T) {
	realBackend(t, KindOpenSearch, "STLLM_TEST_OPENSEARCH_URL", nil)
}

func TestSuiteElasticsearch(t *testing.T) {
	realBackend(t, KindElasticsearch, "STLLM_TEST_ES_URL", func(c *Config) {
		c.Username, c.Password = os.Getenv("STLLM_TEST_ES_USER"), os.Getenv("STLLM_TEST_ES_PASSWORD")
		if k := os.Getenv("STLLM_TEST_ES_API_KEY"); k != "" { // the encoded key from POST /_security/api_key
			c.Username, c.Password, c.APIKey = "", "", k
		}
	})
}

func TestSuiteMilvus(t *testing.T) {
	realBackend(t, KindMilvus, "STLLM_TEST_MILVUS_URL", func(c *Config) { c.APIKey = os.Getenv("STLLM_TEST_MILVUS_TOKEN") })
}

func TestSuitePgvector(t *testing.T) {
	realBackend(t, KindPgvector, "STLLM_TEST_PGVECTOR_URL", func(c *Config) { c.Password = os.Getenv("STLLM_TEST_PGVECTOR_PASSWORD") })
}
