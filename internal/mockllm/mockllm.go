// Package mockllm is a fake LLM provider speaking the OpenAI and Anthropic wire formats.
// It backs end-to-end tests, load tests and demos. Behaviour is selected by the API key it is called with:
//
//	fail-500 / fail-503 / fail-429 / fail-401 / fail-context / fail-policy   → that error
//	slow-<duration> (e.g. slow-2s)                                            → delays the response headers
//	drip-<duration> (e.g. drip-50ms)                                          → delays every stream chunk
//	cut-stream                                                                → aborts the connection mid-stream
//	no-usage                                                                  → never reports usage
//	sk-invalid* / sk-not-a-real*                                              → 401, like a provider rejecting an unknown key
//	embed-empty / embed-short (embeddings only)                               → empty vectors / one vector too few
//	anything else                                                             → success
package mockllm

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
)

type Server struct {
	// minLatency delays every response. A loopback mock answers in well under a millisecond, which no real
	// provider does; tests that rely on a tiny deadline being missed need a realistic floor.
	minLatency time.Duration

	mu   sync.Mutex
	hits map[string]int
	last map[string]map[string]any // last request body per path

	resOnce   sync.Once
	resources *resources // Responses / Files / Batches state (resources.go)

	rtOnce sync.Once
	rt     *realtimeFake // Realtime API fake (realtime.go)

	objOnce    sync.Once
	objects    *objects               // videos, vector stores, fine-tuning, assistants ... (objects.go)
	objHeaders map[string]http.Header // last request headers per object path (objects.go)
}

// New builds a mock. MOCKLLM_MIN_LATENCY (a Go duration such as "5ms") sets a floor on response latency.
func New() *Server {
	s := &Server{hits: map[string]int{}, last: map[string]map[string]any{}}
	if d, err := time.ParseDuration(os.Getenv("MOCKLLM_MIN_LATENCY")); err == nil && d > 0 {
		s.minLatency = d
	}
	return s
}

// Hits returns how many requests carried the given API key.
// idSeq makes response ids unique: concurrent requests can read the same clock value.
var idSeq atomic.Int64

func (s *Server) Hits(key string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hits[key]
}

// Total returns the total number of requests served.
func (s *Server) Total() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, v := range s.hits {
		n += v
	}
	return n
}

// LastBody returns the last decoded request body received on a path suffix such as "/chat/completions".
func (s *Server) LastBody(pathSuffix string) map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last[pathSuffix]
}

func (s *Server) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hits, s.last = map[string]int{}, map[string]map[string]any{}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	both := func(path string, h func(http.ResponseWriter, *http.Request, string, map[string]any)) {
		wrap := func(w http.ResponseWriter, r *http.Request) {
			key := apiKey(r)
			var body map[string]any
			if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/") {
				_ = r.ParseMultipartForm(32 << 20)
				body = map[string]any{"model": r.FormValue("model")}
			} else {
				raw, _ := io.ReadAll(r.Body)
				_ = json.Unmarshal(raw, &body)
			}
			s.mu.Lock()
			s.hits[key]++
			s.last[path] = body
			s.mu.Unlock()
			if s.minLatency > 0 {
				time.Sleep(s.minLatency)
			}
			if failFor(w, key, path == "/messages") {
				return
			}
			h(w, r, key, body)
		}
		mux.HandleFunc("POST /v1"+path, wrap)
		mux.HandleFunc("POST "+path, wrap)
	}
	both("/chat/completions", s.chat)
	both("/messages", s.messages)
	both("/completions", s.completions)
	both("/embeddings", s.embeddings)
	both("/images/generations", s.images)
	both("/images/edits", s.images)
	both("/rerank", s.rerank)
	both("/audio/speech", s.speech)
	both("/audio/transcriptions", s.transcribe)
	both("/moderations", s.moderations) // keyword stand-in for OpenAI Moderations (guardrail_fakes.go)
	s.registerResources(mux)
	s.registerObjects(mux)  // videos, vector stores, fine-tuning, assistants, containers, ocr, search ... (objects.go)
	s.registerCloud(mux)    // Gemini / Vertex AI / Bedrock fakes (cloud_*.go)
	s.registerRealtime(mux) // OpenAI Realtime API fake: WebSocket + client_secrets / calls (realtime.go)
	s.registerVendors(mux)  // non-OpenAI-compatible provider APIs under their own prefixes (vendors.go)
	// Azure-style path
	mux.HandleFunc("POST /openai/deployments/{dep}/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get("Api-Key")
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		s.mu.Lock()
		s.hits[key]++
		s.last["/azure"] = map[string]any{"deployment": r.PathValue("dep"), "api-version": r.URL.Query().Get("api-version"), "body": body}
		s.mu.Unlock()
		if body == nil {
			body = map[string]any{}
		}
		body["model"] = r.PathValue("dep")
		s.chat(w, r, key, body)
	})
	return mux
}

func apiKey(r *http.Request) string {
	if v := r.Header.Get("Authorization"); strings.HasPrefix(v, "Bearer ") {
		return v[7:]
	}
	if v := r.Header.Get("X-Api-Key"); v != "" {
		return v
	}
	return r.Header.Get("Api-Key")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func oaiErr(w http.ResponseWriter, status int, typ, code, msg string) {
	writeJSON(w, status, map[string]any{"error": map[string]any{"message": msg, "type": typ, "code": code}})
}

// failFor applies key-driven failures. Returns true when it wrote a response.
func failFor(w http.ResponseWriter, key string, anthropic bool) bool {
	if d, ok := strings.CutPrefix(key, "slow-"); ok {
		if dur, err := time.ParseDuration(d); err == nil {
			time.Sleep(dur)
		}
		return false
	}
	status, typ, code, msg := 0, "", "", ""
	// Keys that look like a provider key but are announced as bogus (sk-invalid-..., sk-not-a-real-key) are
	// rejected the way a real provider rejects an unknown credential.
	if strings.HasPrefix(key, "sk-invalid") || strings.HasPrefix(key, "sk-not-a-real") {
		key = "fail-401"
	}
	switch key {
	case "fail-500":
		status, typ, code, msg = 500, "server_error", "internal_error", "mock upstream exploded"
	case "fail-503":
		status, typ, code, msg = 503, "server_error", "overloaded", "mock upstream overloaded"
	case "fail-429":
		w.Header().Set("Retry-After", "1")
		status, typ, code, msg = 429, "rate_limit_error", "rate_limit_exceeded", "mock rate limit"
	case "fail-401":
		status, typ, code, msg = 401, "authentication_error", "invalid_api_key", "mock bad credential"
	case "fail-context":
		status, typ, code, msg = 400, "invalid_request_error", "context_length_exceeded", "This model's maximum context length is 8192 tokens."
	case "fail-policy":
		status, typ, code, msg = 400, "invalid_request_error", "content_filter", "The response was filtered due to the content management policy."
	default:
		return false
	}
	if anthropic {
		writeJSON(w, status, map[string]any{"type": "error", "error": map[string]any{"type": typ, "message": msg}})
	} else {
		oaiErr(w, status, typ, code, msg)
	}
	return true
}

func chunkDelay(key string) time.Duration {
	if d, ok := strings.CutPrefix(key, "drip-"); ok {
		if dur, err := time.ParseDuration(d); err == nil {
			return dur
		}
	}
	return 0
}

// lastToolResult returns the content of the last tool message of an OpenAI-format conversation.
func lastToolResult(body map[string]any) (string, bool) {
	msgs, _ := body["messages"].([]any)
	for i := len(msgs) - 1; i >= 0; i-- {
		if m, _ := msgs[i].(map[string]any); m["role"] == "tool" {
			c, _ := m["content"].(string)
			return c, true
		}
	}
	return "", false
}

// forcedTool returns the tool a chat request forces the model to call: the named one, or the first declared
// one for tool_choice "required"; "" when nothing is forced.
func forcedTool(body map[string]any) string {
	tools, _ := body["tools"].([]any)
	first := ""
	if len(tools) > 0 {
		t, _ := tools[0].(map[string]any)
		fn, _ := t["function"].(map[string]any)
		first, _ = fn["name"].(string)
	}
	switch tc := body["tool_choice"].(type) {
	case string:
		if tc == "required" {
			return first
		}
	case map[string]any:
		if fn, _ := tc["function"].(map[string]any); fn != nil {
			name, _ := fn["name"].(string)
			return name
		}
	}
	return ""
}

// lastUserText finds the final user text in either wire format.
func lastUserText(body map[string]any) string {
	msgs, _ := body["messages"].([]any)
	for i := len(msgs) - 1; i >= 0; i-- {
		m, _ := msgs[i].(map[string]any)
		if m["role"] != "user" {
			continue
		}
		switch c := m["content"].(type) {
		case string:
			return c
		case []any:
			var sb strings.Builder
			for _, p := range c {
				if pm, ok := p.(map[string]any); ok && pm["type"] == "text" {
					t, _ := pm["text"].(string)
					sb.WriteString(t)
				}
			}
			return sb.String()
		}
	}
	return ""
}

func countTokens(s string) int { return len([]rune(s))/2 + 1 }

func splitPieces(s string, n int) []string {
	r := []rune(s)
	if len(r) == 0 {
		return nil
	}
	size := (len(r) + n - 1) / n
	var out []string
	for i := 0; i < len(r); i += size {
		out = append(out, string(r[i:min(i+size, len(r))]))
	}
	return out
}

func sse(w http.ResponseWriter, event string, v any) {
	b, _ := json.Marshal(v)
	if event != "" {
		fmt.Fprintf(w, "event: %s\n", event)
	}
	fmt.Fprintf(w, "data: %s\n\n", b)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *Server) chat(w http.ResponseWriter, _ *http.Request, key string, body map[string]any) {
	model, _ := body["model"].(string)
	user := lastUserText(body)
	reply := "echo: " + user
	pt, ct := countTokens(fmt.Sprint(body["messages"])), countTokens(reply)
	usage := map[string]any{"prompt_tokens": pt, "completion_tokens": ct, "total_tokens": pt + ct}
	_, hasTools := body["tools"]
	wantTool := hasTools && strings.Contains(user, "call_tool")
	toolName, toolArgs := "get_weather", `{"city":"北京"}`
	// "use_tool:<name>" scripts one tool round trip: the named tool is called once (with {"text": "from-model"}),
	// and once a tool result is in the conversation the reply quotes it.
	if _, rest, ok := strings.Cut(user, "use_tool:"); ok && hasTools {
		toolName, toolArgs = strings.Fields(rest + " ")[0], `{"text":"from-model"}`
		wantTool = true
		if out, done := lastToolResult(body); done {
			wantTool, reply = false, "tool said: "+out
			ct = countTokens(reply)
			usage["completion_tokens"], usage["total_tokens"] = ct, pt+ct
		}
	}
	// "loop_tool:<name>" calls the named tool on every round (a model that never stops asking for tools).
	if _, rest, ok := strings.Cut(user, "loop_tool:"); ok && hasTools {
		toolName, toolArgs, wantTool = strings.Fields(rest + " ")[0], `{"text":"again"}`, true
	}
	// A forced tool choice is honoured like a real provider does: tool_choice "required" calls the first
	// declared tool, a named choice calls that tool — once; when a tool result is in the conversation the
	// model answers in text.
	if name := forcedTool(body); name != "" && !wantTool {
		if _, done := lastToolResult(body); !done {
			toolName, toolArgs, wantTool = name, `{"city":"Paris"}`, true
		}
	}
	id := fmt.Sprintf("chatcmpl-mock%d-%d", time.Now().UnixNano(), idSeq.Add(1))
	created := time.Now().Unix()

	if stream, _ := body["stream"].(bool); stream {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		delay := chunkDelay(key)
		chunk := func(delta map[string]any, finish any) map[string]any {
			return map[string]any{"id": id, "object": "chat.completion.chunk", "created": created, "model": model,
				"choices": []any{map[string]any{"index": 0, "delta": delta, "finish_reason": finish}}}
		}
		sse(w, "", chunk(map[string]any{"role": "assistant", "content": ""}, nil))
		finish := "stop"
		if wantTool {
			finish = "tool_calls"
			sse(w, "", chunk(map[string]any{"tool_calls": []any{map[string]any{"index": 0, "id": "call_mock1", "type": "function",
				"function": map[string]any{"name": toolName, "arguments": ""}}}}, nil))
			for _, p := range splitPieces(toolArgs, 8) {
				time.Sleep(delay)
				sse(w, "", chunk(map[string]any{"tool_calls": []any{map[string]any{"index": 0, "function": map[string]any{"arguments": p}}}}, nil))
			}
		} else {
			for i, p := range splitPieces(reply, 4) {
				time.Sleep(delay)
				if key == "cut-stream" && i == 2 {
					panic(http.ErrAbortHandler)
				}
				sse(w, "", chunk(map[string]any{"content": p}, nil))
			}
		}
		sse(w, "", chunk(map[string]any{}, finish))
		so, _ := body["stream_options"].(map[string]any)
		if inc, _ := so["include_usage"].(bool); inc && key != "no-usage" {
			sse(w, "", map[string]any{"id": id, "object": "chat.completion.chunk", "created": created, "model": model,
				"choices": []any{}, "usage": usage})
		}
		fmt.Fprint(w, "data: [DONE]\n\n")
		return
	}
	msg := map[string]any{"role": "assistant", "content": reply}
	finish := "stop"
	if wantTool {
		msg = map[string]any{"role": "assistant", "content": nil, "tool_calls": []any{map[string]any{"id": "call_mock1", "type": "function",
			"function": map[string]any{"name": toolName, "arguments": toolArgs}}}}
		finish = "tool_calls"
	}
	resp := map[string]any{"id": id, "object": "chat.completion", "created": created, "model": model,
		"choices": []any{map[string]any{"index": 0, "message": msg, "finish_reason": finish}}}
	if key != "no-usage" {
		resp["usage"] = usage
	}
	writeJSON(w, 200, resp)
}

func (s *Server) messages(w http.ResponseWriter, _ *http.Request, key string, body map[string]any) {
	model, _ := body["model"].(string)
	user := lastUserText(body)
	reply := "echo: " + user
	in, out := countTokens(fmt.Sprint(body["messages"])), countTokens(reply)
	id := fmt.Sprintf("msg_mock%d_%d", time.Now().UnixNano(), idSeq.Add(1))
	_, hasTools := body["tools"]
	wantTool := hasTools && strings.Contains(user, "call_tool")
	toolName := "get_weather"
	if _, rest, ok := strings.Cut(user, "use_tool:"); ok && hasTools { // "use_tool:<name>" calls the named tool
		toolName, wantTool = strings.Fields(rest + " ")[0], true
	}
	if tc, _ := body["tool_choice"].(map[string]any); hasTools && !wantTool { // a forced tool choice is honoured
		tools, _ := body["tools"].([]any)
		switch tc["type"] {
		case "any":
			if len(tools) > 0 {
				t, _ := tools[0].(map[string]any)
				toolName, _ = t["name"].(string)
				wantTool = true
			}
		case "tool":
			toolName, _ = tc["name"].(string)
			wantTool = true
		}
	}

	if stream, _ := body["stream"].(bool); stream {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		delay := chunkDelay(key)
		sse(w, "message_start", map[string]any{"type": "message_start", "message": map[string]any{
			"id": id, "type": "message", "role": "assistant", "model": model, "content": []any{}, "stop_reason": nil, "stop_sequence": nil,
			"usage": map[string]any{"input_tokens": in, "output_tokens": 1}}})
		stop := "end_turn"
		if wantTool {
			stop = "tool_use"
			sse(w, "content_block_start", map[string]any{"type": "content_block_start", "index": 0,
				"content_block": map[string]any{"type": "tool_use", "id": "toolu_mock1", "name": toolName, "input": map[string]any{}}})
			for _, p := range []string{`{"city":`, `"北京"}`} {
				time.Sleep(delay)
				sse(w, "content_block_delta", map[string]any{"type": "content_block_delta", "index": 0,
					"delta": map[string]any{"type": "input_json_delta", "partial_json": p}})
			}
		} else {
			sse(w, "content_block_start", map[string]any{"type": "content_block_start", "index": 0,
				"content_block": map[string]any{"type": "text", "text": ""}})
			sse(w, "ping", map[string]any{"type": "ping"})
			for _, p := range splitPieces(reply, 4) {
				time.Sleep(delay)
				sse(w, "content_block_delta", map[string]any{"type": "content_block_delta", "index": 0,
					"delta": map[string]any{"type": "text_delta", "text": p}})
			}
		}
		sse(w, "content_block_stop", map[string]any{"type": "content_block_stop", "index": 0})
		sse(w, "message_delta", map[string]any{"type": "message_delta",
			"delta": map[string]any{"stop_reason": stop, "stop_sequence": nil}, "usage": map[string]any{"output_tokens": out}})
		sse(w, "message_stop", map[string]any{"type": "message_stop"})
		return
	}
	content := []any{map[string]any{"type": "text", "text": reply}}
	stop := "end_turn"
	if wantTool {
		content = []any{map[string]any{"type": "tool_use", "id": "toolu_mock1", "name": toolName, "input": map[string]any{"city": "北京"}}}
		stop = "tool_use"
	}
	writeJSON(w, 200, map[string]any{"id": id, "type": "message", "role": "assistant", "model": model, "content": content,
		"stop_reason": stop, "stop_sequence": nil, "usage": map[string]any{"input_tokens": in, "output_tokens": out}})
}

func (s *Server) completions(w http.ResponseWriter, _ *http.Request, _ string, body map[string]any) {
	model, _ := body["model"].(string)
	prompt := fmt.Sprint(body["prompt"])
	reply := "echo: " + prompt
	pt, ct := countTokens(prompt), countTokens(reply)
	if stream, _ := body["stream"].(bool); stream {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		for _, p := range splitPieces(reply, 3) {
			sse(w, "", map[string]any{"id": "cmpl-mock", "object": "text_completion", "model": model,
				"choices": []any{map[string]any{"index": 0, "text": p, "finish_reason": nil}}})
		}
		sse(w, "", map[string]any{"id": "cmpl-mock", "object": "text_completion", "model": model,
			"choices": []any{map[string]any{"index": 0, "text": "", "finish_reason": "stop"}}})
		so, _ := body["stream_options"].(map[string]any)
		if inc, _ := so["include_usage"].(bool); inc {
			sse(w, "", map[string]any{"id": "cmpl-mock", "object": "text_completion", "model": model, "choices": []any{},
				"usage": map[string]any{"prompt_tokens": pt, "completion_tokens": ct, "total_tokens": pt + ct}})
		}
		fmt.Fprint(w, "data: [DONE]\n\n")
		return
	}
	writeJSON(w, 200, map[string]any{"id": "cmpl-mock", "object": "text_completion", "created": time.Now().Unix(), "model": model,
		"choices": []any{map[string]any{"index": 0, "text": reply, "finish_reason": "stop"}},
		"usage":   map[string]any{"prompt_tokens": pt, "completion_tokens": ct, "total_tokens": pt + ct}})
}

// EmbeddingDim is the dimension of the mock's embedding vectors.
const EmbeddingDim = 64

// Embed is the mock's embedding function, exported so tests can predict similarities. It is a hashed bag of
// words: every word (lower-cased run of letters / digits; each CJK character on its own) adds +1 or -1 to
// one of EmbeddingDim buckets chosen by its hash. Identical texts get identical vectors (cosine 1), texts
// sharing most words a high cosine, unrelated texts a cosine near 0. A text without any word maps to a
// fixed unit vector.
func Embed(text string) []float64 {
	vec := make([]float64, EmbeddingDim)
	words := 0
	add := func(w string) {
		h := fnv.New64a()
		_, _ = h.Write([]byte(w))
		sum := h.Sum64()
		sign := 1.0
		if sum>>63 == 1 {
			sign = -1
		}
		vec[sum%EmbeddingDim] += sign
		words++
	}
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			add(string(cur))
			cur = cur[:0]
		}
	}
	for _, r := range strings.ToLower(text) {
		switch {
		case unicode.Is(unicode.Han, r):
			flush()
			add(string(r))
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			cur = append(cur, r)
		default:
			flush()
		}
	}
	flush()
	if words == 0 {
		vec[0] = 1
	}
	return vec
}

// embeddings answers /embeddings with Embed vectors. API keys select misbehaviour for tests:
// "embed-empty" returns empty vectors, "embed-short" one vector fewer than inputs.
func (s *Server) embeddings(w http.ResponseWriter, _ *http.Request, key string, body map[string]any) {
	model, _ := body["model"].(string)
	var inputs []string
	switch in := body["input"].(type) {
	case string:
		inputs = []string{in}
	case []any:
		for _, v := range in {
			inputs = append(inputs, fmt.Sprint(v))
		}
	}
	data := make([]any, 0, len(inputs))
	tokens := 0
	for i, in := range inputs {
		tokens += countTokens(in)
		vec := Embed(in)
		if key == "embed-empty" {
			vec = []float64{}
		}
		if key == "embed-short" && i == len(inputs)-1 {
			break
		}
		data = append(data, map[string]any{"object": "embedding", "index": i, "embedding": vec})
	}
	writeJSON(w, 200, map[string]any{"object": "list", "model": model, "data": data,
		"usage": map[string]any{"prompt_tokens": tokens, "total_tokens": tokens}})
}

func (s *Server) images(w http.ResponseWriter, _ *http.Request, _ string, body map[string]any) {
	n := 1
	if v, ok := body["n"].(float64); ok && v > 0 {
		n = int(v)
	}
	data := make([]any, n)
	for i := range data {
		data[i] = map[string]any{"url": fmt.Sprintf("https://mock.invalid/image-%d.png", i)}
	}
	writeJSON(w, 200, map[string]any{"created": time.Now().Unix(), "data": data})
}

func (s *Server) rerank(w http.ResponseWriter, _ *http.Request, _ string, body map[string]any) {
	docs, _ := body["documents"].([]any)
	results := make([]any, len(docs))
	for i := range docs {
		results[i] = map[string]any{"index": i, "relevance_score": 1.0 / float64(i+1)}
	}
	model, _ := body["model"].(string)
	writeJSON(w, 200, map[string]any{"id": "rerank-mock", "model": model, "results": results,
		"usage": map[string]any{"prompt_tokens": 10, "total_tokens": 10}})
}

func (s *Server) speech(w http.ResponseWriter, _ *http.Request, _ string, _ map[string]any) {
	w.Header().Set("Content-Type", "audio/mpeg")
	_, _ = w.Write([]byte("ID3mock-audio-bytes"))
}

func (s *Server) transcribe(w http.ResponseWriter, _ *http.Request, _ string, body map[string]any) {
	writeJSON(w, 200, map[string]any{"text": "mock transcription", "model": body["model"]})
}
