package server

import (
	"math"
	"strings"
	"testing"

	"stllm/internal/mockllm"
)

func (h *harness) addVendorModel(name string, params, info map[string]any) {
	h.t.Helper()
	r := h.do("POST", "/model/new", masterKey, map[string]any{"model_name": name, "litellm_params": params, "model_info": info})
	if r.Status != 200 {
		h.t.Fatalf("model/new %s: %d %s", name, r.Status, r.Body)
	}
}

// Rerank through the gateway: one Cohere-shaped answer whatever the provider's dialect, usage and cost from
// what the provider billed (tokens, or search units), on /v1/rerank and /v2/rerank.
func TestRerankNormalisedAcrossProviders(t *testing.T) {
	h := newTunedHarness(t, "", "", "")
	up := h.up.URL
	h.addVendorModel("rr-cohere", map[string]any{"model": "cohere/rerank-v3.5", "api_base": up + "/cohere/v2", "api_key": mockllm.VendorKey},
		map[string]any{"mode": "rerank", "cost_per_1k_search_units": 14.0})
	h.addVendorModel("rr-cohere-usd", map[string]any{"model": "cohere/rerank-v3.5", "api_base": up + "/cohere/v2", "api_key": mockllm.VendorKey},
		map[string]any{"mode": "rerank", "input_cost_per_query": 0.002}) // LiteLLM's field: USD per query
	h.addVendorModel("rr-voyage", map[string]any{"model": "voyage/rerank-2.5", "api_base": up + "/voyage/v1", "api_key": mockllm.VendorKey},
		map[string]any{"mode": "rerank", "input_cost_per_mtok": 1000.0})
	h.addVendorModel("rr-dashscope", map[string]any{"model": "dashscope/gte-rerank-v2", "api_base": up + "/dashscope/compatible-mode/v1", "api_key": mockllm.VendorKey},
		map[string]any{"mode": "rerank", "input_cost_per_mtok": 1000.0})
	h.addVendorModel("rr-tei", map[string]any{"model": "tei/bge-reranker", "api_base": up + "/tei", "api_key": "unused-key-0000000"},
		map[string]any{"mode": "rerank", "cost_per_1k_search_units": 10.0})
	key, hash := h.genKey(nil)
	body := func(model string) map[string]any {
		return map[string]any{"model": model, "query": "capital France", "top_n": 2, "return_documents": true,
			"documents": []any{"the capital of France is Paris", "bananas are yellow", "Paris is a city in France"}}
	}
	usdToCNY := h.app.cfg.Load().General.USDToCNY
	for _, tc := range []struct {
		model, path string
		wantCost    func(usage map[string]any) float64
	}{
		{"rr-cohere", "/v2/rerank", func(map[string]any) float64 { return 14.0 / 1000 }},
		{"rr-cohere-usd", "/v1/rerank", func(map[string]any) float64 { return 0.002 * usdToCNY }},
		{"rr-voyage", "/v1/rerank", func(u map[string]any) float64 { return num(u["prompt_tokens"]) * 1000 / 1e6 }},
		{"rr-dashscope", "/rerank", func(u map[string]any) float64 { return num(u["prompt_tokens"]) * 1000 / 1e6 }},
		{"rr-tei", "/v1/rerank", func(map[string]any) float64 { return 10.0 / 1000 }}, // no usage reported: 1 unit per 100 documents
	} {
		r := h.do("POST", tc.path, key, body(tc.model))
		if r.Status != 200 {
			t.Fatalf("%s: %d %s", tc.model, r.Status, r.Body)
		}
		out := r.JSON(t)
		results, _ := out["results"].([]any)
		if len(results) != 2 || num(results[0].(map[string]any)["index"]) != 0 || num(results[1].(map[string]any)["index"]) != 2 {
			t.Fatalf("%s: results %s", tc.model, r.Body)
		}
		if doc, _ := results[0].(map[string]any)["document"].(map[string]any); doc == nil || doc["text"] != "the capital of France is Paris" {
			t.Fatalf("%s: documents %s", tc.model, r.Body)
		}
		usage, _ := out["usage"].(map[string]any)
		want := tc.wantCost(usage)
		if want <= 0 {
			t.Fatalf("%s: no billable usage in %s", tc.model, r.Body)
		}
		var row map[string]any
		eventually(t, tc.model+" spend row", func() bool {
			for _, rw := range h.spendRows(hash) {
				if rw["model_group"] == tc.model || rw["model"] == tc.model {
					row = rw
					return true
				}
			}
			return false
		})
		got := num(row["spend"])
		if got == 0 {
			got = num(row["cost"])
		}
		if math.Abs(got-want) > 1e-9 {
			t.Fatalf("%s: cost %v, want %v (row %v)", tc.model, got, want, row)
		}
	}
	// A rerank deployment does not serve chat, and a chat adapter without a rerank API refuses rerank locally.
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("rr-cohere", "x")); r.Status != 400 {
		t.Fatalf("chat on a rerank deployment: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/rerank", key, map[string]any{"model": "rr-voyage", "query": "q"}); r.Status != 400 {
		t.Fatalf("invalid rerank request: %d %s", r.Status, r.Body)
	}
}

// Providers with their own API behind the gateway's clients: OpenAI and Anthropic callers reach Cohere v2 and
// DashScope native deployments through the adapters, streaming included, with usage and cost recorded.
func TestNativeAdaptersBehindGatewayClients(t *testing.T) {
	h := newTunedHarness(t, "", "", "")
	up := h.up.URL
	price := map[string]any{"input_cost_per_mtok": 2.0, "output_cost_per_mtok": 8.0}
	h.addVendorModel("cohere-chat", map[string]any{"model": "cohere/command-a", "api_base": up + "/cohere/v2", "api_key": mockllm.VendorKey}, price)
	h.addVendorModel("qwen-native", map[string]any{"model": "dashscope_native/qwen-plus", "api_base": up + "/dashscope/api/v1", "api_key": mockllm.VendorKey}, price)
	h.addVendorModel("cohere-embed", map[string]any{"model": "cohere/embed-v4", "api_base": up + "/cohere/v2", "api_key": mockllm.VendorKey},
		map[string]any{"mode": "embedding", "input_cost_per_mtok": 1.0})
	key, hash := h.genKey(nil)

	for model, want := range map[string]string{"cohere-chat": "Cohere says: 你好", "qwen-native": "DashScope(qwen-plus): 你好"} {
		r := h.do("POST", "/v1/chat/completions", key, chatBody(model, "你好"))
		if r.Status != 200 || !strings.Contains(string(r.Body), want) {
			t.Fatalf("%s chat: %d %s", model, r.Status, r.Body)
		}
		if u, _ := r.JSON(t)["usage"].(map[string]any); num(u["completion_tokens"]) <= 0 {
			t.Fatalf("%s usage: %s", model, r.Body)
		}
		r = h.do("POST", "/v1/chat/completions", key, chatBody(model, "你好", "stream", true))
		if r.Status != 200 || !strings.Contains(strings.ReplaceAll(sseText(string(r.Body)), "", ""), want) || !strings.Contains(string(r.Body), "[DONE]") {
			t.Fatalf("%s stream: %d %s", model, r.Status, r.Body)
		}
		// An Anthropic client (Claude Code) on the same deployment.
		r = h.do("POST", "/v1/messages", key, map[string]any{"model": model, "max_tokens": 100, "messages": []any{map[string]any{"role": "user", "content": "你好"}}})
		if r.Status != 200 || !strings.Contains(string(r.Body), want) || r.JSON(t)["type"] != "message" {
			t.Fatalf("%s messages: %d %s", model, r.Status, r.Body)
		}
	}
	r := h.do("POST", "/v1/embeddings", key, map[string]any{"model": "cohere-embed", "input": []any{"a", "b"}})
	if r.Status != 200 || len(r.JSON(t)["data"].([]any)) != 2 {
		t.Fatalf("embeddings: %d %s", r.Status, r.Body)
	}
	eventually(t, "spend rows", func() bool {
		rows := h.spendRows(hash)
		if len(rows) != 7 {
			return false
		}
		for _, rw := range rows {
			if rw["status"] != "success" {
				t.Fatalf("row not successful: %v", rw)
			}
			cost := num(rw["spend"])
			if cost == 0 {
				cost = num(rw["cost"])
			}
			if cost <= 0 {
				t.Fatalf("row without cost: %v", rw)
			}
		}
		return true
	})
	// An upstream 429 in the provider's own error shape is a 429 for the client, with the provider's message.
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("cohere-chat", "TRIGGER_429")); r.Status != 429 || !strings.Contains(string(r.Body), "rate limited") {
		t.Fatalf("429: %d %s", r.Status, r.Body)
	}
}

// sseText concatenates the content deltas of an OpenAI SSE body.
func sseText(body string) string {
	var out strings.Builder
	for _, line := range strings.Split(body, "\n") {
		data, ok := strings.CutPrefix(line, "data: ")
		if !ok || data == "[DONE]" {
			continue
		}
		i := strings.Index(data, `"content":"`)
		if i < 0 {
			continue
		}
		rest := data[i+len(`"content":"`):]
		if j := strings.Index(rest, `"`); j >= 0 {
			out.WriteString(rest[:j])
		}
	}
	return out.String()
}

func TestProvidersMatrixEndpoint(t *testing.T) {
	h := newTunedHarness(t, "", "", "")
	r := h.do("GET", "/providers", masterKey, nil)
	if r.Status != 200 {
		t.Fatalf("%d %s", r.Status, r.Body)
	}
	byName := map[string]map[string]any{}
	for _, d := range r.JSON(t)["data"].([]any) {
		m := d.(map[string]any)
		byName[m["name"].(string)] = m
	}
	if len(byName) < 80 {
		t.Fatalf("only %d providers", len(byName))
	}
	co := byName["cohere"]
	if co["wire"] != "cohere" || co["format"] != "openai" || co["rerank_dialect"] != "cohere" || co["evidence"] != "docs" || !strings.HasPrefix(co["docs"].(string), "https://docs.cohere.com/") {
		t.Fatalf("cohere: %v", co)
	}
	eps := strings.Join(toStrings(co["endpoints"]), ",")
	if !strings.Contains(eps, "chat") || !strings.Contains(eps, "embeddings") || !strings.Contains(eps, "rerank") || strings.Contains(eps, "images") {
		t.Fatalf("cohere endpoints: %s", eps)
	}
	if wx := byName["watsonx"]; wx["needs_api_base"] != true || wx["wire"] != "watsonx" || strings.Contains(strings.Join(toStrings(wx["endpoints"]), ","), "rerank") {
		t.Fatalf("watsonx: %v", wx)
	}
	if sm := byName["sagemaker"]; sm["needs_api_base"] != false || sm["api_base_derived"] != true {
		t.Fatalf("sagemaker: %v", sm)
	}
	if an := byName["anthropic"]; an["wire"] != "anthropic" || !strings.Contains(strings.Join(toStrings(an["endpoints"]), ","), "messages") {
		t.Fatalf("anthropic: %v", an)
	}
	if ds := byName["deepseek"]; ds["rerank_dialect"] != "generic" || ds["api_base"] != "https://api.deepseek.com" {
		t.Fatalf("deepseek: %v", ds)
	}
	// Viewer-level read, never unauthenticated.
	if r := h.do("GET", "/providers", "", nil); r.Status != 401 {
		t.Fatalf("unauthenticated: %d", r.Status)
	}
}

func toStrings(v any) []string {
	var out []string
	for _, e := range v.([]any) {
		out = append(out, e.(string))
	}
	return out
}
