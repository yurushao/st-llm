package provider

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"stllm/internal/core"
	"stllm/internal/mockllm"
)

func vendorStack(t *testing.T) (*Client, *mockllm.Server, string) {
	t.Helper()
	mock := mockllm.New()
	srv := httptest.NewServer(mock.Handler())
	t.Cleanup(srv.Close)
	c := New(Options{})
	t.Cleanup(c.Close)
	return c, mock, srv.URL
}

func vdep(provider, base string) *core.Deployment {
	return &core.Deployment{ID: "d-" + provider, Provider: provider, Format: core.FormatOpenAI, APIBase: base, APIKey: mockllm.VendorKey, UpstreamModel: "m"}
}

func jsonBody(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func decode(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("not JSON: %v: %s", err, b)
	}
	return m
}

var rerankDocs = []any{"the capital of France is Paris", "bananas are yellow", "Paris is a city in France", "capital gains tax"}

// Every dialect: the provider's strict fake accepts the request the gateway writes, and the answer comes back
// in one shape with the same ranking, top_n, documents and usage.
func TestRerankAllDialects(t *testing.T) {
	c, mock, base := vendorStack(t)
	cases := []struct {
		provider, apiBase, lastPath string
		tokens, units               bool
	}{
		{"cohere", "/cohere/v2", "/cohere/v2/rerank", false, true},
		{"jina_ai", "/jina/v1", "/jina/v1/rerank", true, false},
		{"voyage", "/voyage/v1", "/voyage/v1/rerank", true, false},
		{"siliconflow", "/siliconflow/v1", "/siliconflow/v1/rerank", true, false},
		{"qianfan", "/qianfan/v2", "/qianfan/v2/rerank", true, false},
		{"together", "/together/v1", "/together/v1/rerank", true, false},
		{"zhipu", "/zhipu/api/paas/v4", "/zhipu/api/paas/v4/rerank", true, false},
		{"tei", "/tei/v1", "/tei/rerank", false, false},
		{"dashscope", "/dashscope/compatible-mode/v1", "/dashscope/api/v1/services/rerank/text-rerank/text-rerank", true, false},
		{"dashscope_native", "/dashscope/api/v1", "/dashscope/api/v1/services/rerank/text-rerank/text-rerank", true, false},
		{"custom", "/v1", "/rerank", true, false}, // generic dialect against the OpenAI-compatible mock
	}
	for _, tc := range cases {
		t.Run(tc.provider, func(t *testing.T) {
			dep := vdep(tc.provider, base+tc.apiBase)
			req := map[string]any{"model": "client-name", "query": "capital France", "documents": rerankDocs, "top_n": 2,
				"return_documents": true, "rank_fields": []any{"text"}, "unknown_client_field": 1}
			resp, err := c.Do(context.Background(), dep, Call{Endpoint: core.EndpointRerank, Model: "upstream-rerank", Body: jsonBody(t, req)})
			if err != nil {
				t.Fatalf("rerank: %v", err)
			}
			out := decode(t, resp.Body)
			results, _ := out["results"].([]any)
			if len(results) != 2 {
				t.Fatalf("results: %s", resp.Body)
			}
			if tc.provider != "custom" { // the generic mock scores by position
				first, second := results[0].(map[string]any), results[1].(map[string]any)
				if first["index"].(float64) != 0 || second["index"].(float64) != 2 {
					t.Fatalf("ranking: %s", resp.Body)
				}
				if first["relevance_score"].(float64) < second["relevance_score"].(float64) {
					t.Fatalf("not sorted: %s", resp.Body)
				}
				if doc, _ := first["document"].(map[string]any); doc == nil || doc["text"] != rerankDocs[0] {
					t.Fatalf("document not attached: %s", resp.Body)
				}
			}
			if out["object"] != "rerank" || out["model"] != "upstream-rerank" || out["id"] == "" {
				t.Fatalf("envelope: %s", resp.Body)
			}
			usage, _ := out["usage"].(map[string]any)
			if tc.tokens && (usage == nil || usage["prompt_tokens"].(float64) <= 0) {
				t.Fatalf("no token usage: %s", resp.Body)
			}
			if tc.units && (usage == nil || usage["search_units"].(float64) != 1) {
				t.Fatalf("no search units: %s", resp.Body)
			}
			if !tc.tokens && !tc.units && usage != nil {
				t.Fatalf("invented usage: %s", resp.Body)
			}
			sent := mock.LastBody(tc.lastPath)
			if sent == nil {
				t.Fatalf("the fake saw no request on %s", tc.lastPath)
			}
			if tc.provider != "custom" {
				if _, leaked := sent["unknown_client_field"]; leaked {
					t.Fatalf("unknown field forwarded: %v", sent)
				}
			}
			if m, ok := sent["model"]; ok && m != "upstream-rerank" {
				t.Fatalf("model sent upstream: %v", m)
			}
		})
	}
}

func TestRerankErrorsAndValidation(t *testing.T) {
	c, _, base := vendorStack(t)
	ctx := context.Background()
	// Invalid client requests never reach the provider.
	for _, body := range []string{`{}`, `{"query":"q"}`, `{"query":"q","documents":[]}`, `{"query":"q","documents":[1]}`,
		`{"query":"q","documents":["a"],"top_n":-1}`, `{"query":"q","documents":["a"],"return_documents":"yes"}`, `not json`} {
		_, err := c.Do(ctx, vdep("cohere", base+"/cohere/v2"), Call{Endpoint: core.EndpointRerank, Body: []byte(body)})
		if ce := asCore(t, err); ce.Status != 400 {
			t.Errorf("%s: %+v", body, ce)
		}
	}
	// Each provider's 401 shape is classified as an authentication error and never echoes the key.
	for provider, path := range map[string]string{"cohere": "/cohere/v2", "jina_ai": "/jina/v1", "voyage": "/voyage/v1",
		"siliconflow": "/siliconflow/v1", "qianfan": "/qianfan/v2", "together": "/together/v1", "dashscope": "/dashscope/compatible-mode/v1"} {
		dep := vdep(provider, base+path)
		dep.APIKey = "wrong-key-000000"
		_, err := c.Do(ctx, dep, Call{Endpoint: core.EndpointRerank, Body: []byte(`{"query":"q","documents":["a"]}`)})
		ce := asCore(t, err)
		if ce.Status != 401 || ce.Code != core.CodeInvalidAPIKey || !ce.Upstream || strings.Contains(ce.Message, "wrong-key") {
			t.Errorf("%s: %+v", provider, ce)
		}
	}
	// Object documents: rank_fields, then "text", then the JSON text.
	dep := vdep("voyage", base+"/voyage/v1")
	resp, err := c.Do(ctx, dep, Call{Endpoint: core.EndpointRerank, Body: jsonBody(t, map[string]any{"query": "alpha", "return_documents": true,
		"rank_fields": []any{"title"}, "documents": []any{map[string]any{"title": "alpha doc", "text": "ignored"}, map[string]any{"text": "beta"}, "gamma"}})})
	if err != nil {
		t.Fatal(err)
	}
	first := decode(t, resp.Body)["results"].([]any)[0].(map[string]any)
	if first["index"].(float64) != 0 || first["document"].(map[string]any)["text"] != "alpha doc" {
		t.Fatalf("object documents: %s", resp.Body)
	}
}

func chatReq(t *testing.T, text string, extra map[string]any) []byte {
	body := map[string]any{"model": "x", "messages": []any{map[string]any{"role": "system", "content": "be brief"}, map[string]any{"role": "user", "content": text}}}
	for k, v := range extra {
		body[k] = v
	}
	return jsonBody(t, body)
}

func collectChat(t *testing.T, s core.Stream) (content string, calls map[int]string, finish string, usage map[string]any, err error) {
	t.Helper()
	defer s.Close()
	calls = map[int]string{}
	for {
		ev, rerr := s.Recv()
		if rerr != nil {
			if !errors.Is(rerr, io.EOF) {
				err = rerr
			}
			return
		}
		var ch struct {
			Object  string `json:"object"`
			Choices []struct {
				Delta struct {
					Content   string `json:"content"`
					ToolCalls []struct {
						Index    int    `json:"index"`
						ID       string `json:"id"`
						Function struct {
							Name      string `json:"name"`
							Arguments string `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls"`
				} `json:"delta"`
				FinishReason *string `json:"finish_reason"`
			} `json:"choices"`
			Usage map[string]any `json:"usage"`
		}
		if jerr := json.Unmarshal(ev.Data, &ch); jerr != nil || ch.Object != "chat.completion.chunk" {
			t.Fatalf("bad chunk %s", ev.Data)
		}
		if ch.Usage != nil {
			usage = ch.Usage
		}
		for _, c := range ch.Choices {
			content += c.Delta.Content
			for _, tc := range c.Delta.ToolCalls {
				calls[tc.Index] += tc.ID + "|" + tc.Function.Name + "|" + tc.Function.Arguments + ";"
			}
			if c.FinishReason != nil {
				finish = *c.FinishReason
			}
		}
	}
}

var weatherTool = []any{map[string]any{"type": "function", "function": map[string]any{"name": "get_weather", "description": "weather",
	"parameters": map[string]any{"type": "object", "properties": map[string]any{"city": map[string]any{"type": "string"}}}}}}

func TestCohereAdapter(t *testing.T) {
	c, mock, base := vendorStack(t)
	ctx := context.Background()
	dep := vdep("cohere", base+"/cohere/v2")

	resp, err := c.Do(ctx, dep, Call{Endpoint: core.EndpointChat, Model: "command-a", Body: chatReq(t, "hello there",
		map[string]any{"top_p": 0.5, "stop": "END", "max_tokens": 1000, "user": "u1", "stream_options": map[string]any{"include_usage": true}})})
	if err != nil {
		t.Fatal(err)
	}
	out := decode(t, resp.Body)
	msg := out["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)
	if msg["content"] != "Cohere says: hello there" || out["object"] != "chat.completion" || out["model"] != "command-a" {
		t.Fatalf("chat: %s", resp.Body)
	}
	usage := out["usage"].(map[string]any)
	sent := mock.LastBody("/cohere/v2/chat")
	// billed_units, not the larger tokens counts, are what the caller is charged.
	if usage["prompt_tokens"].(float64) >= 60 || usage["completion_tokens"].(float64) <= 0 {
		t.Fatalf("usage should be billed_units: %v", usage)
	}
	if sent["p"] != 0.5 || sent["model"] != "command-a" || sent["stream"] != false || sent["stop_sequences"].([]any)[0] != "END" {
		t.Fatalf("request: %v", sent)
	}

	// Tool call, non-stream and stream.
	resp, err = c.Do(ctx, dep, Call{Endpoint: core.EndpointChat, Body: chatReq(t, "weather in Paris?", map[string]any{"tools": weatherTool, "tool_choice": "required"})})
	if err != nil {
		t.Fatal(err)
	}
	choice := decode(t, resp.Body)["choices"].([]any)[0].(map[string]any)
	tc := choice["message"].(map[string]any)["tool_calls"].([]any)[0].(map[string]any)
	if choice["finish_reason"] != "tool_calls" || tc["function"].(map[string]any)["arguments"] != `{"city":"Paris"}` || tc["id"] == "" {
		t.Fatalf("tool call: %s", resp.Body)
	}
	if mock.LastBody("/cohere/v2/chat")["tool_choice"] != "REQUIRED" {
		t.Fatal("tool_choice not mapped")
	}
	resp, err = c.Do(ctx, dep, Call{Endpoint: core.EndpointChat, Stream: true, Body: chatReq(t, "weather in Paris?",
		map[string]any{"tools": weatherTool, "stream": true, "stream_options": map[string]any{"include_usage": true}})})
	if err != nil {
		t.Fatal(err)
	}
	content, calls, finish, su, serr := collectChat(t, resp.Stream)
	if serr != nil || finish != "tool_calls" || len(calls) != 1 || !strings.Contains(calls[0], `get_weather_abc123|get_weather|`) ||
		!strings.HasSuffix(strings.ReplaceAll(calls[0], "||", ""), `{"city":"Paris"};`) && !strings.Contains(strings.Join(strings.Split(calls[0], ";"), ""), `{"city"`) {
		t.Fatalf("stream tool call: %q %v %s %v", content, calls, finish, serr)
	}
	if content != "I will look up the weather." || su == nil {
		t.Fatalf("tool plan / usage: %q %v", content, su)
	}

	// Tool result round trip.
	body := jsonBody(t, map[string]any{"messages": []any{
		map[string]any{"role": "user", "content": "weather in Paris?"},
		map[string]any{"role": "assistant", "content": nil, "tool_calls": []any{map[string]any{"id": "c1", "type": "function", "function": map[string]any{"name": "get_weather", "arguments": `{"city":"Paris"}`}}}},
		map[string]any{"role": "tool", "tool_call_id": "c1", "content": "sunny"}}, "tools": weatherTool})
	resp, err = c.Do(ctx, dep, Call{Endpoint: core.EndpointChat, Body: body})
	if err != nil || !strings.Contains(string(resp.Body), "The tool said: sunny") {
		t.Fatalf("tool result: %v %s", err, resp.Body)
	}

	// Text stream; a stream cut before message-end is an error, never a silent short answer.
	resp, err = c.Do(ctx, dep, Call{Endpoint: core.EndpointChat, Stream: true, Body: chatReq(t, "stream me", map[string]any{"stream": true})})
	if err != nil {
		t.Fatal(err)
	}
	content, _, finish, su, serr = collectChat(t, resp.Stream)
	if serr != nil || content != "Cohere says: stream me" || finish != "stop" || su != nil {
		t.Fatalf("stream: %q %s %v %v", content, finish, su, serr)
	}
	resp, err = c.Do(ctx, dep, Call{Endpoint: core.EndpointChat, Stream: true, Body: chatReq(t, "TRIGGER_CUT", map[string]any{"stream": true})})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, serr = collectChat(t, resp.Stream); serr == nil {
		t.Fatal("a cut stream must end in an error")
	}

	// Errors: rate limit; unsupported content; unsupported endpoint is refused locally.
	_, err = c.Do(ctx, dep, Call{Endpoint: core.EndpointChat, Body: chatReq(t, "TRIGGER_429", nil)})
	if ce := asCore(t, err); ce.Status != 429 || ce.Code != core.CodeRateLimited {
		t.Fatalf("429: %+v", ce)
	}
	_, err = c.Do(ctx, dep, Call{Endpoint: core.EndpointChat, Body: jsonBody(t, map[string]any{"messages": []any{map[string]any{"role": "user",
		"content": []any{map[string]any{"type": "input_audio", "input_audio": map[string]any{"data": "AAAA"}}}}}})})
	if ce := asCore(t, err); ce.Status != 400 {
		t.Fatalf("audio part: %+v", ce)
	}
	before := mock.Total()
	_, err = c.Do(ctx, dep, Call{Endpoint: core.EndpointImages, Body: []byte(`{"prompt":"x"}`)})
	if ce := asCore(t, err); ce.Status != 400 || mock.Total() != before {
		t.Fatalf("images on cohere must be refused without an upstream call: %+v", ce)
	}

	// Embeddings.
	resp, err = c.Do(ctx, dep, Call{Endpoint: core.EndpointEmbeddings, Model: "embed-v4", Body: []byte(`{"input":["a b","c"],"dimensions":8,"input_type":"search_query"}`)})
	if err != nil {
		t.Fatal(err)
	}
	eo := decode(t, resp.Body)
	data := eo["data"].([]any)
	if len(data) != 2 || len(data[0].(map[string]any)["embedding"].([]any)) != 8 || eo["usage"].(map[string]any)["prompt_tokens"].(float64) <= 0 {
		t.Fatalf("embed: %s", resp.Body)
	}
	if s := mock.LastBody("/cohere/v2/embed"); s["input_type"] != "search_query" || s["output_dimension"].(float64) != 8 || s["model"] != "embed-v4" {
		t.Fatalf("embed request: %v", s)
	}
}

func TestDashScopeNativeAdapter(t *testing.T) {
	c, mock, base := vendorStack(t)
	ctx := context.Background()
	dep := vdep("dashscope_native", base+"/dashscope/api/v1")
	const genPath = "/dashscope/api/v1/services/aigc/text-generation/generation"

	resp, err := c.Do(ctx, dep, Call{Endpoint: core.EndpointChat, Model: "qwen-plus", Body: chatReq(t, "你好", map[string]any{"enable_search": true, "max_tokens": 50, "stop": []any{"x"}})})
	if err != nil {
		t.Fatal(err)
	}
	out := decode(t, resp.Body)
	if out["choices"].([]any)[0].(map[string]any)["message"].(map[string]any)["content"] != "DashScope(qwen-plus): 你好" ||
		out["usage"].(map[string]any)["completion_tokens"].(float64) <= 0 {
		t.Fatalf("chat: %s", resp.Body)
	}
	sent := mock.LastBody(genPath)
	params := sent["parameters"].(map[string]any)
	if params["result_format"] != "message" || params["enable_search"] != true || params["max_tokens"].(float64) != 50 || params["incremental_output"] != nil {
		t.Fatalf("parameters: %v", params)
	}

	// Streaming: incremental text, "null" finish reasons, cumulative usage, no [DONE].
	resp, err = c.Do(ctx, dep, Call{Endpoint: core.EndpointChat, Model: "qwen-plus", Stream: true,
		Body: chatReq(t, "流式输出", map[string]any{"stream": true, "stream_options": map[string]any{"include_usage": true}})})
	if err != nil {
		t.Fatal(err)
	}
	content, _, finish, usage, serr := collectChat(t, resp.Stream)
	if serr != nil || content != "DashScope(qwen-plus): 流式输出" || finish != "stop" || usage == nil || usage["completion_tokens"].(float64) <= 0 {
		t.Fatalf("stream: %q %s %v %v", content, finish, usage, serr)
	}
	if mock.LastBody(genPath)["parameters"].(map[string]any)["incremental_output"] != true {
		t.Fatal("incremental_output not requested")
	}
	resp, err = c.Do(ctx, dep, Call{Endpoint: core.EndpointChat, Stream: true, Body: chatReq(t, "TRIGGER_CUT", map[string]any{"stream": true})})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, serr = collectChat(t, resp.Stream); serr == nil {
		t.Fatal("a cut stream must end in an error")
	}

	// Tool calls: whole in a document, in fragments in a stream.
	resp, err = c.Do(ctx, dep, Call{Endpoint: core.EndpointChat, Body: chatReq(t, "weather?", map[string]any{"tools": weatherTool})})
	if err != nil || !strings.Contains(string(resp.Body), `"finish_reason":"tool_calls"`) || !strings.Contains(string(resp.Body), `get_weather`) {
		t.Fatalf("tool call: %v %s", err, resp.Body)
	}
	resp, err = c.Do(ctx, dep, Call{Endpoint: core.EndpointChat, Stream: true, Body: chatReq(t, "weather?", map[string]any{"tools": weatherTool, "stream": true})})
	if err != nil {
		t.Fatal(err)
	}
	_, calls, finish, _, serr := collectChat(t, resp.Stream)
	if serr != nil || finish != "tool_calls" || calls[0] != `call_ds_1|get_weather|{"city":;||"杭州"};` {
		t.Fatalf("stream tool call: %v %s %v", calls, finish, serr)
	}

	// Multimodal content selects the multimodal endpoint and its content-list form.
	resp, err = c.Do(ctx, dep, Call{Endpoint: core.EndpointChat, Model: "qwen-vl-max", Body: jsonBody(t, map[string]any{"messages": []any{map[string]any{"role": "user",
		"content": []any{map[string]any{"type": "text", "text": "what is this"}, map[string]any{"type": "image_url", "image_url": map[string]any{"url": "https://example.com/a.png"}}}}}})})
	if err != nil || !strings.Contains(string(resp.Body), "what is this [images=1]") {
		t.Fatalf("multimodal: %v %s", err, resp.Body)
	}

	// Errors keep their class.
	_, err = c.Do(ctx, dep, Call{Endpoint: core.EndpointChat, Body: chatReq(t, "TRIGGER_THROTTLE", nil)})
	if ce := asCore(t, err); ce.Status != 429 || ce.Code != core.CodeRateLimited {
		t.Fatalf("throttle: %+v", ce)
	}
	_, err = c.Do(ctx, dep, Call{Endpoint: core.EndpointChat, Body: chatReq(t, "TRIGGER_INSPECTION", nil)})
	if ce := asCore(t, err); ce.Status != 400 || ce.Code != core.CodeContentPolicy {
		t.Fatalf("inspection: %+v", ce)
	}

	// Embeddings: reordered by text_index.
	resp, err = c.Do(ctx, dep, Call{Endpoint: core.EndpointEmbeddings, Model: "text-embedding-v4", Body: []byte(`{"input":["first text","second"],"dimensions":16}`)})
	if err != nil {
		t.Fatal(err)
	}
	data := decode(t, resp.Body)["data"].([]any)
	want := mockllm.Embed("first text")
	if len(data) != 2 || data[0].(map[string]any)["embedding"].([]any)[0].(float64) != want[0] || len(data[0].(map[string]any)["embedding"].([]any)) != 16 {
		t.Fatalf("embeddings: %s", resp.Body)
	}
}

func TestWatsonxAdapter(t *testing.T) {
	c, mock, base := vendorStack(t)
	t.Setenv("STLLM_WATSONX_IAM_URL", base+"/watsonx/identity/token")
	ctx := context.Background()
	dep := vdep("watsonx", base+"/watsonx")
	dep.APIKey = mockllm.WatsonxAPIKey
	extra := map[string]any{"project_id": "proj-1", "tool_choice": "auto"}

	for i := 0; i < 3; i++ {
		resp, err := c.Do(ctx, dep, Call{Endpoint: core.EndpointChat, Model: "ibm/granite-3-8b-instruct", Body: chatReq(t, "hi", extra)})
		if err != nil {
			t.Fatal(err)
		}
		if out := decode(t, resp.Body); out["model"] != "ibm/granite-3-8b-instruct" || out["object"] != "chat.completion" ||
			!strings.Contains(string(resp.Body), "watsonx: hi") || out["usage"].(map[string]any)["prompt_tokens"].(float64) <= 0 {
			t.Fatalf("chat: %s", resp.Body)
		}
	}
	if n := mock.WatsonxExchanges(); n != 1 {
		t.Fatalf("IAM exchanges = %d, want 1 (token must be cached)", n)
	}
	sent := mock.LastBody("/watsonx/ml/v1/text/chat")
	if sent["model_id"] != "ibm/granite-3-8b-instruct" || sent["tool_choice_option"] != "auto" || sent["project_id"] != "proj-1" {
		t.Fatalf("request: %v", sent)
	}
	resp, err := c.Do(ctx, dep, Call{Endpoint: core.EndpointChat, Stream: true, Body: chatReq(t, "stream", map[string]any{"project_id": "p", "stream": true, "stream_options": map[string]any{"include_usage": true}})})
	if err != nil {
		t.Fatal(err)
	}
	content, _, finish, usage, serr := collectChat(t, resp.Stream)
	if serr != nil || content != "watsonx: stream" || finish != "stop" || usage == nil {
		t.Fatalf("stream: %q %s %v %v", content, finish, usage, serr)
	}
	resp, err = c.Do(ctx, dep, Call{Endpoint: core.EndpointEmbeddings, Model: "ibm/slate", Body: []byte(`{"input":"abc","space_id":"s1"}`)})
	if err != nil || len(decode(t, resp.Body)["data"].([]any)) != 1 {
		t.Fatalf("embed: %v", err)
	}
	// Missing project: refused before any upstream call. watsonx's error document is read.
	_, err = c.Do(ctx, dep, Call{Endpoint: core.EndpointChat, Body: chatReq(t, "hi", nil)})
	if ce := asCore(t, err); ce.Status != 400 || !strings.Contains(ce.Message, "project_id") {
		t.Fatalf("no project: %+v", ce)
	}
	// A wrong API key fails at IAM as an authentication error; the key is not echoed.
	bad := vdep("watsonx", base+"/watsonx")
	bad.APIKey = "wrong-ibm-key-123456"
	_, err = c.Do(ctx, bad, Call{Endpoint: core.EndpointChat, Body: chatReq(t, "hi", extra)})
	if ce := asCore(t, err); ce.Status != 401 || ce.Code != core.CodeInvalidAPIKey || strings.Contains(ce.Error(), "wrong-ibm-key") {
		t.Fatalf("bad key: %+v", ce)
	}
}

func TestReplicateAdapter(t *testing.T) {
	c, mock, base := vendorStack(t)
	ctx := context.Background()
	dep := vdep("replicate", base+"/replicate/v1")

	resp, err := c.Do(ctx, dep, Call{Endpoint: core.EndpointChat, Model: "meta/meta-llama-3-70b-instruct", Body: chatReq(t, "hello", map[string]any{"max_tokens": 64, "replicate_input": map[string]any{"top_k": 5}})})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(resp.Body), `"content":"Replicate says: hello"`) || strings.Contains(string(resp.Body), `"usage"`) {
		t.Fatalf("chat: %s", resp.Body)
	}
	input := mock.LastBody("/replicate/v1/models/predictions")["input"].(map[string]any)
	if input["prompt"] != "hello" || input["system_prompt"] != "be brief" || input["max_tokens"].(float64) != 64 || input["top_k"].(float64) != 5 {
		t.Fatalf("input: %v", input)
	}
	// A versioned model goes to /predictions with "version"; a slow prediction is polled on the deployment's own
	// base URL (the fake's urls.get points at another host and must never be followed).
	resp, err = c.Do(ctx, dep, Call{Endpoint: core.EndpointChat, Model: "acme/llm:abc123", Body: chatReq(t, "TRIGGER_SLOW please", nil)})
	if err != nil || !strings.Contains(string(resp.Body), "TRIGGER_SLOW please") {
		t.Fatalf("polled: %v", err)
	}
	if mock.LastBody("/replicate/v1/predictions")["version"] != "acme/llm:abc123" || mock.Hits("replicate-poll") < 2 {
		t.Fatalf("polling: version=%v polls=%d", mock.LastBody("/replicate/v1/predictions")["version"], mock.Hits("replicate-poll"))
	}
	resp, err = c.Do(ctx, dep, Call{Endpoint: core.EndpointChat, Model: "a/b", Body: chatReq(t, "TRIGGER_TOKENS", nil)})
	if err != nil || decode(t, resp.Body)["usage"].(map[string]any)["prompt_tokens"].(float64) != 11 {
		t.Fatalf("metrics usage: %v", err)
	}
	// Stream request: the finished answer replayed as a stream.
	resp, err = c.Do(ctx, dep, Call{Endpoint: core.EndpointChat, Model: "a/b", Stream: true, Body: chatReq(t, "as a stream", map[string]any{"stream": true})})
	if err != nil {
		t.Fatal(err)
	}
	if content, _, finish, _, serr := collectChat(t, resp.Stream); serr != nil || content != "Replicate says: as a stream" || finish != "stop" {
		t.Fatalf("stream: %q %s %v", content, finish, serr)
	}
	_, err = c.Do(ctx, dep, Call{Endpoint: core.EndpointChat, Model: "a/b", Body: chatReq(t, "TRIGGER_FAIL", nil)})
	if ce := asCore(t, err); ce.Status != 502 || !strings.Contains(ce.Message, "CUDA out of memory") {
		t.Fatalf("failed prediction: %+v", ce)
	}
	_, err = c.Do(ctx, dep, Call{Endpoint: core.EndpointChat, Model: "a/b", Body: chatReq(t, "TRIGGER_429", nil)})
	if ce := asCore(t, err); ce.Status != 429 {
		t.Fatalf("429: %+v", ce)
	}
	// A prediction that never finishes ends at the deployment timeout.
	slow := vdep("replicate", base+"/replicate/v1")
	slow.Timeout = 700 * time.Millisecond
	start := time.Now()
	_, err = c.Do(ctx, slow, Call{Endpoint: core.EndpointChat, Model: "a/b", Body: chatReq(t, "TRIGGER_NEVER", nil)})
	if ce := asCore(t, err); ce.Code != core.CodeUpstreamTimeout || time.Since(start) > 5*time.Second {
		t.Fatalf("timeout: %+v after %v", ce, time.Since(start))
	}
	_, err = c.Do(ctx, dep, Call{Endpoint: core.EndpointChat, Model: "a/b", Body: chatReq(t, "x", map[string]any{"tools": weatherTool})})
	if ce := asCore(t, err); ce.Status != 400 {
		t.Fatalf("tools: %+v", ce)
	}
}

func TestSageMakerAdapter(t *testing.T) {
	c, mock, base := vendorStack(t)
	ctx := context.Background()
	dep := &core.Deployment{ID: "sm", Provider: "sagemaker", Format: core.FormatOpenAI, APIBase: base + "/sagemaker", UpstreamModel: "my-endpoint",
		Cloud:     &core.CloudParams{AWSRegion: "us-east-1", AWSAccessKeyID: mockllm.SageMakerAccessKey, AWSSecretKey: mockllm.BedrockSecret(mockllm.SageMakerAccessKey)},
		ExtraBody: map[string]any{"sagemaker_inference_component": "ic-1"}}
	// The server merges extra_body into the request body before the provider sees it.
	resp, err := c.Do(ctx, dep, Call{Endpoint: core.EndpointChat, Model: "my-endpoint", Body: chatReq(t, "hello", map[string]any{"sagemaker_inference_component": "ic-1", "max_tokens": 5})})
	if err != nil {
		t.Fatal(err)
	}
	out := decode(t, resp.Body)
	if out["model"] != "my-endpoint" || !strings.Contains(string(resp.Body), "SageMaker(my-endpoint): hello") || out["usage"] == nil || out["id"] == "" {
		t.Fatalf("chat: %s", resp.Body)
	}
	if h := mock.LastBody("/sagemaker/headers"); h["component"] != "ic-1" {
		t.Fatalf("headers: %v", h)
	}
	if sent := mock.LastBody("/sagemaker/invocations"); sent["sagemaker_inference_component"] != nil || sent["model"] != nil {
		t.Fatalf("payload: %v", sent)
	}
	// A client cannot pick the payload template or the routing headers: only the deployment's extra_body counts.
	plain := *dep
	plain.ExtraBody = nil
	_, err = c.Do(ctx, &plain, Call{Endpoint: core.EndpointChat, Model: "my-endpoint", Body: chatReq(t, "hello", map[string]any{"sagemaker_payload": "tgi", "sagemaker_target_variant": "evil"})})
	if err != nil {
		t.Fatal(err)
	}
	if h := mock.LastBody("/sagemaker/headers"); h["variant"] != "" || mock.LastBody("/sagemaker/invocations")["inputs"] != nil {
		t.Fatalf("client-controlled deployment settings were honoured: %v", h)
	}
	tgi := *dep
	tgi.ExtraBody = map[string]any{"sagemaker_payload": "tgi"}
	resp, err = c.Do(ctx, &tgi, Call{Endpoint: core.EndpointChat, Model: "my-endpoint", Stream: true, Body: chatReq(t, "hello", map[string]any{"stream": true})})
	if err != nil {
		t.Fatal(err)
	}
	if content, _, finish, _, serr := collectChat(t, resp.Stream); serr != nil || content != "TGI: be brief\n\nhello" || finish != "stop" {
		t.Fatalf("tgi stream: %q %s %v", content, finish, serr)
	}
	// Wrong secret: the fake's independent SigV4 verifier refuses; nothing of the secret is echoed.
	bad := *dep
	bad.Cloud = &core.CloudParams{AWSRegion: "us-east-1", AWSAccessKeyID: mockllm.SageMakerAccessKey, AWSSecretKey: "wrong-secret-0000000000"}
	_, err = c.Do(ctx, &bad, Call{Endpoint: core.EndpointChat, Model: "my-endpoint", Body: chatReq(t, "hello", nil)})
	if ce := asCore(t, err); ce.Status != 401 && ce.Status != 403 || strings.Contains(ce.Error(), "wrong-secret") {
		t.Fatalf("bad signature: %+v", ce)
	}
	_, err = c.Do(ctx, dep, Call{Endpoint: core.EndpointChat, Model: "broken", Body: chatReq(t, "hello", nil)})
	if ce := asCore(t, err); ce.Status < 500 && ce.Status != 424 {
		t.Fatalf("model error: %+v", ce)
	}
	none := *dep
	none.Cloud = &core.CloudParams{AWSRegion: "us-east-1"}
	_, err = c.Do(ctx, &none, Call{Endpoint: core.EndpointChat, Model: "my-endpoint", Body: chatReq(t, "hello", nil)})
	if ce := asCore(t, err); ce.Status != 401 {
		t.Fatalf("no credentials: %+v", ce)
	}
	if isBedrock(dep) || VendorOf(dep) != "" || RealtimeSupported(dep) {
		t.Fatal("a SageMaker deployment must not be treated as a Bedrock or OpenAI-compatible one")
	}
	for _, name := range []string{"cohere", "dashscope_native", "watsonx", "replicate"} {
		if d := vdep(name, base); VendorOf(d) != "" || RealtimeSupported(d) {
			t.Fatalf("%s: adapter deployments are not OpenAI-compatible hosts", name)
		}
	}
	if d := vdep("jina_ai", base); VendorOf(d) != VendorOpenAI || !RealtimeSupported(vdep("openai", base)) {
		t.Fatal("OpenAI-compatible presets keep their pass-through vendor")
	}
}
