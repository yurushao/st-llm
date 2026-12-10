package server

import (
	"fmt"
	"strings"
	"testing"

	"stllm/internal/config"
)

func parseTestConfig(t *testing.T, extra string) (*config.Config, error) {
	t.Helper()
	return config.Parse([]byte(fmt.Sprintf(baseConfig, "http://127.0.0.1:9", t.TempDir()) + extra))
}

const semanticCfg = `
cache:
  enabled: true
  scope: key
  semantic:
    enabled: true
    embedding_model: embed
    similarity_threshold: 0.9
`

func semBody(model, text string, kv ...any) map[string]any {
	b := chatBody(model, text, kv...)
	if _, set := b["cache"]; !set {
		b["cache"] = map[string]any{"semantic": true}
	}
	return b
}

func TestSemanticCache(t *testing.T) {
	h := newHarness(t, semanticCfg)
	key, hash := h.genKey(map[string]any{"key_alias": "sem"})
	other, _ := h.genKey(nil)
	const q1 = "what is the capital of France"
	const q2 = "what is the capital of France please"  // mock embedding cosine with q1: 6/sqrt(6*7) = 0.926
	const q3 = "what is the capital of Spain today ok" // shares 5 of 6 / 8 words: 5/sqrt(6*8) = 0.72

	// Without the per-request opt-in nothing semantic happens (config default_on is false).
	h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", q1))
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", q2)); r.Header.Get("X-Stllm-Cache") != "MISS" || h.mock.Hits("embed-key") != 0 {
		t.Fatalf("semantic cache used without opt-in: %q, %d embedding calls", r.Header.Get("X-Stllm-Cache"), h.mock.Hits("embed-key"))
	}

	// Opt-in: first request is a miss and gets indexed; a similar prompt is served from it.
	r1 := h.do("POST", "/v1/chat/completions", key, semBody("chat-ok", q1, "temperature", 0))
	if r1.Header.Get("X-Stllm-Cache") != "MISS" || r1.Header.Get("X-Stllm-Cache-Type") != "" {
		t.Fatalf("first request: %v", r1.Header)
	}
	chatHits := h.mock.Hits("good-key")
	r2 := h.do("POST", "/v1/chat/completions", key, semBody("chat-ok", q2, "temperature", 0))
	if r2.Header.Get("X-Stllm-Cache") != "HIT" || r2.Header.Get("X-Stllm-Cache-Type") != "semantic" || content(t, r2) != "echo: "+q1 {
		t.Fatalf("semantic hit expected: %v %s", r2.Header, r2.Body)
	}
	if sim := r2.Header.Get("X-Stllm-Cache-Similarity"); sim != "0.9258" {
		t.Fatalf("X-Stllm-Cache-Similarity = %q, want 0.9258", sim)
	}
	if h.mock.Hits("good-key") != chatHits {
		t.Fatal("a semantic hit must not call the chat upstream")
	}
	// A streamed request can be answered from the semantic cache too.
	rs := h.do("POST", "/v1/chat/completions", key, semBody("chat-ok", q2, "temperature", 0, "stream", true))
	if rs.Header.Get("X-Stllm-Cache-Type") != "semantic" || !strings.Contains(string(rs.Body), "capital of France") || !strings.Contains(string(rs.Body), "[DONE]") {
		t.Fatalf("semantic stream hit: %v %s", rs.Header, rs.Body)
	}

	// Below the threshold: miss.
	if r := h.do("POST", "/v1/chat/completions", key, semBody("chat-ok", q3, "temperature", 0)); r.Header.Get("X-Stllm-Cache") != "MISS" || content(t, r) != "echo: "+q3 {
		t.Fatalf("below-threshold prompt must miss: %v %s", r.Header, r.Body)
	}
	// A request can tighten the threshold but not loosen it.
	if r := h.do("POST", "/v1/chat/completions", key, semBody("chat-ok", q2+" ", "temperature", 0, "cache", map[string]any{"semantic": true, "similarity_threshold": 0.99})); r.Header.Get("X-Stllm-Cache") != "MISS" {
		t.Fatalf("stricter per-request threshold ignored: %v", r.Header)
	}
	if r := h.do("POST", "/v1/chat/completions", key, semBody("chat-ok", "what is the capital of Spain right now", "temperature", 0, "cache", map[string]any{"semantic": true, "similarity_threshold": 0.1})); r.Header.Get("X-Stllm-Cache-Type") == "semantic" && r.Header.Get("X-Stllm-Cache-Similarity") < "0.9" {
		t.Fatalf("a request loosened the threshold: %v", r.Header)
	}

	// Tenant isolation: another key asking the similar prompt never gets this key's answer (it has no entry of
	// its own yet, so anything but a miss would be a cross-tenant hit) — and the upstream is really called.
	before := h.mock.Hits("good-key")
	if r := h.do("POST", "/v1/chat/completions", other, semBody("chat-ok", q2, "temperature", 0)); r.Header.Get("X-Stllm-Cache") != "MISS" ||
		r.Header.Get("X-Stllm-Cache-Type") != "" || content(t, r) != "echo: "+q2 || h.mock.Hits("good-key") != before+1 {
		t.Fatalf("semantic cache leaked across keys: %v %s", r.Header, r.Body)
	}
	// Different sampling parameters, system prompt or model group: different partition → miss.
	for name, b := range map[string]map[string]any{
		"temperature": semBody("chat-ok", q2, "temperature", 0.7),
		"max_tokens":  semBody("chat-ok", q2, "temperature", 0, "max_tokens", 7),
		"model":       semBody("lb", q2, "temperature", 0),
		"system": {"model": "chat-ok", "temperature": 0, "cache": map[string]any{"semantic": true}, "messages": []any{
			map[string]any{"role": "system", "content": "answer in French"}, map[string]any{"role": "user", "content": q2}}},
	} {
		if r := h.do("POST", "/v1/chat/completions", key, b); r.Header.Get("X-Stllm-Cache") != "MISS" {
			t.Errorf("%s: must not hit across partitions: %v", name, r.Header)
		}
	}
	// Tools and images never use the semantic cache (no embedding call at all).
	emb := h.mock.Hits("embed-key")
	tools := semBody("chat-ok", q2, "temperature", 0, "tools", []any{map[string]any{"type": "function", "function": map[string]any{"name": "f", "parameters": map[string]any{"type": "object"}}}})
	img := map[string]any{"model": "chat-ok", "temperature": 0, "cache": map[string]any{"semantic": true}, "messages": []any{map[string]any{"role": "user", "content": []any{
		map[string]any{"type": "text", "text": q2}, map[string]any{"type": "image_url", "image_url": map[string]any{"url": "data:image/png;base64,AAAA"}}}}}}
	for name, b := range map[string]map[string]any{"tools": tools, "image": img} {
		if r := h.do("POST", "/v1/chat/completions", key, b); r.Header.Get("X-Stllm-Cache-Type") == "semantic" {
			t.Errorf("%s request served from the semantic cache", name)
		}
	}
	if h.mock.Hits("embed-key") != emb {
		t.Fatal("tools / image requests must not be embedded")
	}
	// Opt-out and no-cache.
	if r := h.do("POST", "/v1/chat/completions", key, semBody("chat-ok", q2, "temperature", 0, "cache", map[string]any{"semantic": true, "no-cache": true})); r.Header.Get("X-Stllm-Cache") != "MISS" {
		t.Fatalf("no-cache ignored: %v", r.Header)
	}

	// The spend log records the hit with its similarity, and the embedding call as its own billed row.
	eventually(t, "semantic hit in the spend log", func() bool {
		data, _ := h.do("GET", "/spend/logs?limit=200&api_key="+hash, masterKey, nil).JSON(t)["data"].([]any)
		var hit, emb bool
		for _, d := range data {
			row := d.(map[string]any)
			ri, _ := row["route_info"].(string)
			if strings.Contains(ri, "cache=semantic;similarity=0.9258") && strings.EqualFold(fmt.Sprint(row["cache_hit"]), "true") {
				hit = true
			}
			if row["endpoint"] == "embeddings" && strings.Contains(ri, "auto=semantic-cache") {
				emb = true
			}
		}
		return hit && emb
	})
	if !strings.Contains(string(h.do("GET", "/metrics", masterKey, nil).Body), `stllm_semantic_cache_lookups_total{result="hit"}`) {
		t.Fatal("semantic cache metric missing")
	}
}

func TestSemanticCacheEmbeddingFailureIsPlainMiss(t *testing.T) {
	h := newHarness(t, `  - model_name: embed-down
    params: { model: custom/mock-embed, api_base: http://127.0.0.1:1/v1, api_key: x }
    model_info: { mode: embedding }
cache:
  enabled: true
  semantic: { enabled: true, embedding_model: embed-down, default_on: true }
`)
	key, _ := h.genKey(nil)
	for i := 0; i < 2; i++ {
		r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "hello there general", "temperature", 0, "user", string(rune('a'+i))))
		if r.Status != 200 || content(t, r) != "echo: hello there general" {
			t.Fatalf("request with a failing embedding model: %d %s", r.Status, r.Body)
		}
		if i == 1 && r.Header.Get("X-Stllm-Cache") != "HIT" { // the exact cache still works
			t.Fatalf("exact cache broken by semantic failure: %v", r.Header)
		}
	}
	if !strings.Contains(string(h.do("GET", "/metrics", masterKey, nil).Body), `stllm_semantic_cache_lookups_total{result="error"}`) {
		t.Fatal("embedding failure not counted")
	}
}

func TestSemanticCacheConfigValidation(t *testing.T) {
	for _, bad := range []string{
		"\ncache: { semantic: { enabled: true, embedding_model: embed } }\n",                                           // cache itself off
		"\ncache: { enabled: true, semantic: { enabled: true } }\n",                                                    // no embedding model
		"\ncache: { enabled: true, semantic: { enabled: true, embedding_model: embed, similarity_threshold: 1.5 } }\n", // threshold
		"\ncache: { enabled: true, semantic: { enabled: true, embedding_model: embed, backend: qdrant } }\n",
	} {
		func() {
			defer func() { _ = recover() }()
			if _, err := parseTestConfig(t, bad); err == nil {
				t.Errorf("config must be rejected: %s", bad)
			}
		}()
	}
}
