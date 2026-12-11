package mockllm

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

// Fakes of provider APIs that are not OpenAI-compatible, each under its own path prefix and each as strict as
// the provider's reference says the real API is (unknown fields, missing envelopes and wrong auth are refused
// in the provider's own error shape). Written from the API references read on 2026-12-10 (see the comments of
// internal/convert/rerank.go, cohere.go, dashscope.go, vendors_misc.go for the pages).
//
//	/cohere/v2/{rerank,embed,chat}          Cohere v2 (chat with SSE)
//	/jina/v1/rerank                         Jina AI
//	/voyage/v1/rerank                       Voyage AI
//	/siliconflow/v1/rerank                  硅基流动
//	/qianfan/v2/rerank                      百度千帆
//	/together/v1/rerank                     Together AI
//	/zhipu/api/paas/v4/rerank               智谱
//	/tei/rerank                             Hugging Face text-embeddings-inference
//	/dashscope/api/v1/services/...          阿里云 DashScope native (rerank, generation with SSE, embeddings)
//	/watsonx/identity/token, /watsonx/ml/v1/text/{chat,chat_stream,embeddings}
//	/replicate/v1/models/{o}/{n}/predictions, /replicate/v1/predictions[/{id}]
//	/sagemaker/endpoints/{name}/invocations (SigV4, service "sagemaker")
//
// Every fake accepts the API key VendorKey; any other key is that provider's 401. Scores are a deterministic
// function of query and document (the share of the query's words found in the document).

// VendorKey is the credential the vendor fakes accept.
const VendorKey = "vendor-key-0123456789"

// WatsonxAPIKey is the IBM Cloud API key the IAM fake exchanges for a token.
const WatsonxAPIKey = "ibm-api-key-0123456789"

var vendorSeq atomic.Int64

func (s *Server) vendorBody(w http.ResponseWriter, r *http.Request, path string) (map[string]any, bool) {
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 16<<20))
	var body map[string]any
	if json.Unmarshal(raw, &body) != nil || body == nil {
		writeJSON(w, 400, map[string]any{"message": "invalid JSON body"})
		return nil, false
	}
	s.mu.Lock()
	s.hits[apiKey(r)]++
	s.last[path] = body
	s.mu.Unlock()
	return body, true
}

// vendorScore: share of the query's distinct words that occur in the document.
func vendorScore(query, doc string) float64 {
	words := strings.Fields(strings.ToLower(query))
	if len(words) == 0 {
		return 0
	}
	hit := 0
	ld := strings.ToLower(doc)
	for _, w := range words {
		if strings.Contains(ld, w) {
			hit++
		}
	}
	return float64(hit)/float64(len(words))*0.9 + 0.05
}

type vendorRank struct {
	index int
	score float64
	text  string
}

// vendorRanked scores string documents and returns them best first, cut to topN (0 = all).
func vendorRanked(query string, docs []any, topN int) ([]vendorRank, bool) {
	out := make([]vendorRank, 0, len(docs))
	for i, d := range docs {
		text, ok := d.(string)
		if !ok {
			return nil, false
		}
		out = append(out, vendorRank{i, vendorScore(query, text), text})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].score > out[j].score })
	if topN > 0 && topN < len(out) {
		out = out[:topN]
	}
	return out, true
}

func vendorInt(v any) (int, bool) {
	f, ok := v.(float64)
	if !ok || f != float64(int(f)) || f < 0 {
		return 0, false
	}
	return int(f), true
}

// vendorOnly reports the first key of body that is not allowed.
func vendorOnly(body map[string]any, allowed ...string) string {
	for k := range body {
		ok := false
		for _, a := range allowed {
			if k == a {
				ok = true
			}
		}
		if !ok {
			return k
		}
	}
	return ""
}

func vendorTokens(query string, docs []vendorRank) int {
	n := countTokens(query)
	for _, d := range docs {
		n += countTokens(d.text)
	}
	return n
}

func (s *Server) registerVendors(mux *http.ServeMux) {
	// rerank(prefix+path, auth error writer, handler)
	type rr = func(w http.ResponseWriter, r *http.Request, body map[string]any)
	rerank := func(path string, unauthorized func(http.ResponseWriter), h rr) {
		mux.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
			if apiKey(r) != VendorKey {
				unauthorized(w)
				return
			}
			body, ok := s.vendorBody(w, r, path)
			if !ok {
				return
			}
			h(w, r, body)
		})
	}
	msg401 := func(shape func(string) any) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) { writeJSON(w, 401, shape("invalid api token")) }
	}
	cohere401 := msg401(func(m string) any { return map[string]any{"message": m} })
	detail401 := msg401(func(m string) any { return map[string]any{"detail": m} })
	openai401 := msg401(func(m string) any {
		return map[string]any{"error": map[string]any{"message": m, "type": "invalid_request_error", "code": "invalid_api_key"}}
	})

	// common parse of a Cohere-like flat body; returns query, docs, top-n
	flat := func(w http.ResponseWriter, body map[string]any, topKey string, bad func(string)) (string, []any, int, bool) {
		q, _ := body["query"].(string)
		docs, _ := body["documents"].([]any)
		if q == "" || len(docs) == 0 || body["model"] == nil {
			bad("model, query and documents are required")
			return "", nil, 0, false
		}
		top := 0
		if v, present := body[topKey]; present {
			n, ok := vendorInt(v)
			if !ok {
				bad(topKey + " must be a non-negative integer")
				return "", nil, 0, false
			}
			top = n
		}
		return q, docs, top, true
	}

	// Cohere v2: no return_documents / rank_fields; documents are strings; never returns documents.
	rerank("/cohere/v2/rerank", cohere401, func(w http.ResponseWriter, _ *http.Request, body map[string]any) {
		bad := func(m string) { writeJSON(w, 400, map[string]any{"message": m, "id": "err-1"}) }
		if k := vendorOnly(body, "model", "query", "documents", "top_n", "max_tokens_per_doc", "relevant_spans", "priority"); k != "" {
			bad("unknown field: " + k)
			return
		}
		q, docs, top, ok := flat(w, body, "top_n", bad)
		if !ok {
			return
		}
		ranked, ok := vendorRanked(q, docs, top)
		if !ok {
			bad("documents must be strings")
			return
		}
		results := make([]any, len(ranked))
		for i, d := range ranked {
			results[i] = map[string]any{"index": d.index, "relevance_score": d.score}
		}
		writeJSON(w, 200, map[string]any{"id": fmt.Sprintf("cohere-rr-%d", vendorSeq.Add(1)), "results": results,
			"meta": map[string]any{"api_version": map[string]any{"version": "2"}, "billed_units": map[string]any{"search_units": 1}}})
	})

	// Jina: return_documents defaults to TRUE; document is {"text"}; usage.total_tokens.
	rerank("/jina/v1/rerank", detail401, func(w http.ResponseWriter, _ *http.Request, body map[string]any) {
		bad := func(m string) { writeJSON(w, 422, map[string]any{"detail": m}) }
		q, docs, top, ok := flat(w, body, "top_n", bad)
		if !ok {
			return
		}
		ranked, ok := vendorRanked(q, docs, top)
		if !ok {
			bad("documents must be strings")
			return
		}
		ret := true
		if v, present := body["return_documents"].(bool); present {
			ret = v
		}
		results := make([]any, len(ranked))
		for i, d := range ranked {
			item := map[string]any{"index": d.index, "relevance_score": d.score}
			if ret {
				item["document"] = map[string]any{"text": d.text}
			}
			results[i] = item
		}
		writeJSON(w, 200, map[string]any{"model": body["model"], "object": "list", "results": results,
			"usage": map[string]any{"total_tokens": vendorTokens(q, ranked)}})
	})

	// Voyage: top_k (top_n is not a field); results under "data"; document is a plain string.
	rerank("/voyage/v1/rerank", detail401, func(w http.ResponseWriter, _ *http.Request, body map[string]any) {
		bad := func(m string) { writeJSON(w, 400, map[string]any{"detail": m}) }
		if k := vendorOnly(body, "model", "query", "documents", "top_k", "return_documents", "truncation"); k != "" {
			bad("Argument '" + k + "' is not supported by our API")
			return
		}
		q, docs, top, ok := flat(w, body, "top_k", bad)
		if !ok {
			return
		}
		ranked, ok := vendorRanked(q, docs, top)
		if !ok {
			bad("documents must be strings")
			return
		}
		ret, _ := body["return_documents"].(bool)
		data := make([]any, len(ranked))
		for i, d := range ranked {
			item := map[string]any{"index": d.index, "relevance_score": d.score}
			if ret {
				item["document"] = d.text
			}
			data[i] = item
		}
		writeJSON(w, 200, map[string]any{"object": "list", "data": data, "model": body["model"],
			"usage": map[string]any{"total_tokens": vendorTokens(q, ranked)}})
	})

	// 硅基流动: usage under top-level "tokens"; document {"text"} only with return_documents.
	rerank("/siliconflow/v1/rerank", func(w http.ResponseWriter) { writeJSON(w, 401, "Invalid token") }, func(w http.ResponseWriter, _ *http.Request, body map[string]any) {
		bad := func(m string) { writeJSON(w, 400, map[string]any{"code": 20012, "message": m, "data": nil}) }
		if k := vendorOnly(body, "model", "query", "documents", "top_n", "return_documents", "max_chunks_per_doc", "overlap_tokens"); k != "" {
			bad("unknown field " + k)
			return
		}
		q, docs, top, ok := flat(w, body, "top_n", bad)
		if !ok {
			return
		}
		ranked, ok := vendorRanked(q, docs, top)
		if !ok {
			bad("documents must be strings")
			return
		}
		ret, _ := body["return_documents"].(bool)
		results := make([]any, len(ranked))
		for i, d := range ranked {
			item := map[string]any{"index": d.index, "relevance_score": d.score}
			if ret {
				item["document"] = map[string]any{"text": d.text}
			}
			results[i] = item
		}
		writeJSON(w, 200, map[string]any{"id": fmt.Sprintf("sf-%d", vendorSeq.Add(1)), "results": results,
			"tokens": map[string]any{"input_tokens": vendorTokens(q, ranked), "output_tokens": 0}})
	})

	// 百度千帆 v2: no return_documents; document is always a plain string; usage.prompt_tokens / total_tokens.
	rerank("/qianfan/v2/rerank", openai401, func(w http.ResponseWriter, _ *http.Request, body map[string]any) {
		bad := func(m string) {
			writeJSON(w, 400, map[string]any{"error": map[string]any{"code": "invalid_argument", "message": m, "type": "invalid_request_error"}})
		}
		if k := vendorOnly(body, "model", "query", "documents", "top_n", "user"); k != "" {
			bad("unsupported parameter: " + k)
			return
		}
		q, docs, top, ok := flat(w, body, "top_n", bad)
		if !ok {
			return
		}
		if len(docs) > 64 {
			bad("documents exceeds 64")
			return
		}
		ranked, ok := vendorRanked(q, docs, top)
		if !ok {
			bad("documents must be strings")
			return
		}
		results := make([]any, len(ranked))
		for i, d := range ranked {
			results[i] = map[string]any{"document": d.text, "relevance_score": d.score, "index": d.index}
		}
		n := vendorTokens(q, ranked)
		writeJSON(w, 200, map[string]any{"id": "as-mock", "object": "reranker_list", "created": time.Now().Unix(), "model": body["model"],
			"results": results, "usage": map[string]any{"prompt_tokens": n, "total_tokens": n}})
	})

	// Together: additionalProperties false; document {"text"} always present; usage prompt/completion/total.
	rerank("/together/v1/rerank", openai401, func(w http.ResponseWriter, _ *http.Request, body map[string]any) {
		bad := func(m string) {
			writeJSON(w, 400, map[string]any{"error": map[string]any{"message": m, "type": "invalid_request_error", "param": nil, "code": nil}})
		}
		if k := vendorOnly(body, "model", "query", "documents", "top_n", "return_documents", "rank_fields"); k != "" {
			bad("Unrecognized key: " + k)
			return
		}
		q, docs, top, ok := flat(w, body, "top_n", bad)
		if !ok {
			return
		}
		ranked, ok := vendorRanked(q, docs, top)
		if !ok {
			bad("documents must be strings")
			return
		}
		results := make([]any, len(ranked))
		for i, d := range ranked {
			results[i] = map[string]any{"index": d.index, "relevance_score": d.score, "document": map[string]any{"text": d.text}}
		}
		n := vendorTokens(q, ranked)
		writeJSON(w, 200, map[string]any{"object": "rerank", "id": "tg-mock", "model": body["model"], "results": results,
			"usage": map[string]any{"prompt_tokens": n, "completion_tokens": 0, "total_tokens": n}})
	})

	// 智谱: document is a plain string; usage.prompt_tokens / total_tokens.
	rerank("/zhipu/api/paas/v4/rerank", openai401, func(w http.ResponseWriter, _ *http.Request, body map[string]any) {
		bad := func(m string) {
			writeJSON(w, 400, map[string]any{"error": map[string]any{"code": "1210", "message": m}})
		}
		if k := vendorOnly(body, "model", "query", "documents", "top_n", "return_documents", "return_raw_scores", "request_id", "user_id"); k != "" {
			bad("API 调用参数有误: " + k)
			return
		}
		q, docs, top, ok := flat(w, body, "top_n", bad)
		if !ok {
			return
		}
		ranked, ok := vendorRanked(q, docs, top)
		if !ok {
			bad("documents must be strings")
			return
		}
		ret, _ := body["return_documents"].(bool)
		results := make([]any, len(ranked))
		for i, d := range ranked {
			item := map[string]any{"index": d.index, "relevance_score": d.score}
			if ret {
				item["document"] = d.text
			}
			results[i] = item
		}
		n := vendorTokens(q, ranked)
		writeJSON(w, 200, map[string]any{"created": time.Now().Unix(), "id": "zp-mock", "request_id": "zp-req", "results": results,
			"usage": map[string]any{"prompt_tokens": n, "total_tokens": n}})
	})

	// TEI: {"query", "texts"}; a bare array of {"index", "score"} in INPUT order (the reference does not promise
	// an order), no usage; no authentication by default.
	mux.HandleFunc("POST /tei/rerank", func(w http.ResponseWriter, r *http.Request) {
		body, ok := s.vendorBody(w, r, "/tei/rerank")
		if !ok {
			return
		}
		bad := func(m string) { writeJSON(w, 422, map[string]any{"error": m, "error_type": "Validation"}) }
		if k := vendorOnly(body, "query", "texts", "raw_scores", "return_text", "truncate", "truncation_direction"); k != "" {
			bad("unknown field `" + k + "`")
			return
		}
		q, _ := body["query"].(string)
		texts, _ := body["texts"].([]any)
		if q == "" || len(texts) == 0 {
			bad("missing field `texts`")
			return
		}
		out := make([]any, 0, len(texts))
		for i, t := range texts {
			text, isStr := t.(string)
			if !isStr {
				bad("texts must be strings")
				return
			}
			out = append(out, map[string]any{"index": i, "score": vendorScore(q, text)})
		}
		writeJSON(w, 200, out)
	})

	s.registerDashScope(mux)
	s.registerCohereChat(mux, cohere401)
	s.registerWatsonx(mux)
	s.registerReplicate(mux)
	s.registerSageMaker(mux)
	s.registerRealtimeTranslation(mux) // realtime_translation.go
}

// ---- 阿里云 DashScope native ----

func dashscopeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"code": code, "message": msg, "request_id": "ds-req-err"})
}

func (s *Server) registerDashScope(mux *http.ServeMux) {
	envelope := func(w http.ResponseWriter, r *http.Request, path string) (model string, input, params map[string]any, ok bool) {
		if apiKey(r) != VendorKey {
			dashscopeErr(w, 401, "InvalidApiKey", "Invalid API-key provided.")
			return
		}
		body, bok := s.vendorBody(w, r, path)
		if !bok {
			return
		}
		if k := vendorOnly(body, "model", "input", "parameters"); k != "" {
			dashscopeErr(w, 400, "InvalidParameter", "unexpected top-level field "+k)
			return
		}
		model, _ = body["model"].(string)
		input, _ = body["input"].(map[string]any)
		params, _ = body["parameters"].(map[string]any)
		if model == "" || input == nil {
			dashscopeErr(w, 400, "InvalidParameter", "model and input are required")
			return
		}
		return model, input, params, true
	}
	const rerankPath = "/dashscope/api/v1/services/rerank/text-rerank/text-rerank"
	mux.HandleFunc("POST "+rerankPath, func(w http.ResponseWriter, r *http.Request) {
		_, input, params, ok := envelope(w, r, rerankPath)
		if !ok {
			return
		}
		q, _ := input["query"].(string)
		docs, _ := input["documents"].([]any)
		if q == "" || len(docs) == 0 {
			dashscopeErr(w, 400, "InvalidParameter", "input.query and input.documents are required")
			return
		}
		top := 0
		if v, present := params["top_n"]; present {
			top, _ = vendorInt(v)
		}
		ranked, sok := vendorRanked(q, docs, top)
		if !sok {
			dashscopeErr(w, 400, "InvalidParameter", "documents must be strings")
			return
		}
		ret, _ := params["return_documents"].(bool)
		results := make([]any, len(ranked))
		for i, d := range ranked {
			item := map[string]any{"index": d.index, "relevance_score": d.score}
			if ret {
				item["document"] = map[string]any{"text": d.text}
			}
			results[i] = item
		}
		writeJSON(w, 200, map[string]any{"output": map[string]any{"results": results},
			"usage": map[string]any{"total_tokens": vendorTokens(q, ranked)}, "request_id": "ds-rerank-1"})
	})

	const embedPath = "/dashscope/api/v1/services/embeddings/text-embedding/text-embedding"
	mux.HandleFunc("POST "+embedPath, func(w http.ResponseWriter, r *http.Request) {
		_, input, params, ok := envelope(w, r, embedPath)
		if !ok {
			return
		}
		texts, _ := input["texts"].([]any)
		if len(texts) == 0 {
			dashscopeErr(w, 400, "InvalidParameter", "input.texts is required")
			return
		}
		dim := 0
		if v, present := params["dimension"]; present {
			dim, _ = vendorInt(v)
		}
		// Items are returned in REVERSE order on purpose: the caller must order them by their index.
		embs := make([]any, 0, len(texts))
		total := 0
		for i := len(texts) - 1; i >= 0; i-- {
			text, _ := texts[i].(string)
			vec := Embed(text)
			if dim > 0 && dim < len(vec) {
				vec = vec[:dim]
			}
			total += countTokens(text)
			embs = append(embs, map[string]any{"embedding": vec, "text_index": i})
		}
		writeJSON(w, 200, map[string]any{"output": map[string]any{"embeddings": embs},
			"usage": map[string]any{"total_tokens": total}, "request_id": "ds-embed-1"})
	})

	gen := func(multimodal bool) http.HandlerFunc {
		path := "/dashscope/api/v1/services/aigc/text-generation/generation"
		if multimodal {
			path = "/dashscope/api/v1/services/aigc/multimodal-generation/generation"
		}
		return func(w http.ResponseWriter, r *http.Request) {
			model, input, params, ok := envelope(w, r, path)
			if !ok {
				return
			}
			msgs, _ := input["messages"].([]any)
			if len(msgs) == 0 {
				dashscopeErr(w, 400, "InvalidParameter", "input.messages is required")
				return
			}
			if rf, _ := params["result_format"].(string); rf != "message" {
				dashscopeErr(w, 400, "InvalidParameter", "this fake only answers result_format: message")
				return
			}
			user, images := "", 0
			for _, raw := range msgs {
				m, _ := raw.(map[string]any)
				switch c := m["content"].(type) {
				case string:
					if multimodal {
						dashscopeErr(w, 400, "InvalidParameter", "multimodal content must be a list")
						return
					}
					if m["role"] == "user" {
						user = c
					}
				case []any:
					if !multimodal {
						dashscopeErr(w, 400, "InvalidParameter", "content must be a string for text-generation")
						return
					}
					for _, p := range c {
						pm, _ := p.(map[string]any)
						if t, isText := pm["text"].(string); isText && m["role"] == "user" {
							user = t
						}
						if _, isImg := pm["image"].(string); isImg {
							images++
						}
						if _, bad := pm["type"]; bad {
							dashscopeErr(w, 400, "InvalidParameter", "OpenAI-style content parts are not accepted by the native API")
							return
						}
					}
				}
			}
			switch {
			case strings.Contains(user, "TRIGGER_THROTTLE"):
				dashscopeErr(w, 429, "Throttling.RateQuota", "Requests rate limit exceeded, please try again later.")
				return
			case strings.Contains(user, "TRIGGER_INSPECTION"):
				dashscopeErr(w, 400, "DataInspectionFailed", "Input data may contain inappropriate content.")
				return
			}
			reply := "DashScope(" + model + "): " + user
			if images > 0 {
				reply += fmt.Sprintf(" [images=%d]", images)
			}
			in, out := countTokens(user)+3, countTokens(reply)
			usage := func(done int) map[string]any {
				return map[string]any{"input_tokens": in, "output_tokens": done, "total_tokens": in + done,
					"prompt_tokens_details": map[string]any{"cached_tokens": 0}}
			}
			tools, _ := params["tools"].([]any)
			var toolCall map[string]any
			if len(tools) > 0 && strings.Contains(user, "weather") {
				fn, _ := tools[0].(map[string]any)["function"].(map[string]any)
				toolCall = map[string]any{"index": 0, "id": "call_ds_1", "type": "function",
					"function": map[string]any{"name": fn["name"], "arguments": `{"city":"杭州"}`}}
			}
			contentOf := func(text string) any {
				if multimodal {
					return []any{map[string]any{"text": text}}
				}
				return text
			}
			if r.Header.Get("X-DashScope-SSE") != "enable" {
				msg := map[string]any{"role": "assistant", "content": contentOf(reply)}
				finish := "stop"
				if toolCall != nil {
					msg["content"], msg["tool_calls"], finish = contentOf(""), []any{toolCall}, "tool_calls"
				}
				writeJSON(w, 200, map[string]any{"request_id": "ds-gen-1", "usage": usage(out),
					"output": map[string]any{"text": nil, "finish_reason": nil, "choices": []any{map[string]any{"finish_reason": finish, "message": msg}}}})
				return
			}
			if inc, _ := params["incremental_output"].(bool); !inc {
				dashscopeErr(w, 400, "InvalidParameter", "this fake only streams with incremental_output")
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(200)
			id := 0
			event := func(msg map[string]any, finish string, done int) {
				id++
				b, _ := json.Marshal(map[string]any{"request_id": "ds-gen-stream-1", "usage": usage(done),
					"output": map[string]any{"choices": []any{map[string]any{"message": msg, "finish_reason": finish}}}})
				fmt.Fprintf(w, "id:%d\nevent:result\n:HTTP_STATUS/200\ndata:%s\n\n", id, b)
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
			}
			if toolCall != nil {
				fn := toolCall["function"].(map[string]any)
				event(map[string]any{"role": "assistant", "content": contentOf(""), "tool_calls": []any{map[string]any{"index": 0, "id": "call_ds_1", "type": "function",
					"function": map[string]any{"name": fn["name"], "arguments": `{"city":`}}}}, "null", 3)
				event(map[string]any{"role": "assistant", "content": contentOf(""), "tool_calls": []any{map[string]any{"index": 0, "id": "", "type": "function",
					"function": map[string]any{"arguments": `"杭州"}`}}}}, "null", 6)
				event(map[string]any{"role": "assistant", "content": contentOf("")}, "tool_calls", 6)
				return
			}
			pieces := splitPieces(reply, 4)
			done := 0
			for _, p := range pieces {
				done += countTokens(p)
				event(map[string]any{"role": "assistant", "content": contentOf(p)}, "null", min(done, out))
			}
			if strings.Contains(user, "TRIGGER_CUT") { // the connection ends without a finish event
				return
			}
			event(map[string]any{"role": "assistant", "content": contentOf("")}, "stop", out)
		}
	}
	mux.HandleFunc("POST /dashscope/api/v1/services/aigc/text-generation/generation", gen(false))
	mux.HandleFunc("POST /dashscope/api/v1/services/aigc/multimodal-generation/generation", gen(true))
}

// ---- Cohere v2 chat / embed ----

func (s *Server) registerCohereChat(mux *http.ServeMux, unauthorized func(http.ResponseWriter)) {
	mux.HandleFunc("POST /cohere/v2/embed", func(w http.ResponseWriter, r *http.Request) {
		if apiKey(r) != VendorKey {
			unauthorized(w)
			return
		}
		body, ok := s.vendorBody(w, r, "/cohere/v2/embed")
		if !ok {
			return
		}
		bad := func(m string) { writeJSON(w, 400, map[string]any{"message": m}) }
		if k := vendorOnly(body, "model", "input_type", "texts", "images", "inputs", "max_tokens", "output_dimension", "embedding_types", "truncate", "priority"); k != "" {
			bad("unknown field: " + k)
			return
		}
		texts, _ := body["texts"].([]any)
		it, _ := body["input_type"].(string)
		if body["model"] == nil || len(texts) == 0 || len(texts) > 96 {
			bad("model and 1..96 texts are required")
			return
		}
		switch it {
		case "search_document", "search_query", "classification", "clustering", "image":
		default:
			bad("input_type is required and must be one of search_document, search_query, classification, clustering, image")
			return
		}
		dim := 0
		if v, present := body["output_dimension"]; present {
			dim, _ = vendorInt(v)
		}
		vecs := make([]any, len(texts))
		tokens := 0
		for i, t := range texts {
			text, _ := t.(string)
			vec := Embed(text)
			if dim > 0 && dim < len(vec) {
				vec = vec[:dim]
			}
			vecs[i] = vec
			tokens += countTokens(text)
		}
		writeJSON(w, 200, map[string]any{"id": "cohere-embed-1", "embeddings": map[string]any{"float": vecs}, "texts": texts,
			"meta": map[string]any{"api_version": map[string]any{"version": "2"}, "billed_units": map[string]any{"input_tokens": tokens}}})
	})

	mux.HandleFunc("POST /cohere/v2/chat", func(w http.ResponseWriter, r *http.Request) {
		if apiKey(r) != VendorKey {
			unauthorized(w)
			return
		}
		body, ok := s.vendorBody(w, r, "/cohere/v2/chat")
		if !ok {
			return
		}
		bad := func(status int, m string) { writeJSON(w, status, map[string]any{"message": m}) }
		if k := vendorOnly(body, "model", "messages", "stream", "tools", "strict_tools", "tool_choice", "documents", "citation_options",
			"response_format", "safety_mode", "max_tokens", "stop_sequences", "temperature", "seed", "frequency_penalty",
			"presence_penalty", "k", "p", "logprobs", "thinking", "priority"); k != "" {
			bad(400, "unknown field: "+k)
			return
		}
		msgs, _ := body["messages"].([]any)
		stream, hasStream := body["stream"].(bool)
		if body["model"] == nil || len(msgs) == 0 || !hasStream {
			bad(400, "model, messages and stream are required")
			return
		}
		if tc, present := body["tool_choice"]; present && tc != "REQUIRED" && tc != "NONE" {
			bad(400, "tool_choice must be REQUIRED or NONE")
			return
		}
		user, toolResult := "", ""
		for _, raw := range msgs {
			m, _ := raw.(map[string]any)
			switch m["role"] {
			case "user":
				switch c := m["content"].(type) {
				case string:
					user = c
				case []any:
					for _, p := range c {
						pm, _ := p.(map[string]any)
						if pm["type"] == "text" {
							user, _ = pm["text"].(string)
						}
					}
				}
			case "tool":
				if m["tool_call_id"] == nil {
					bad(400, "tool message requires tool_call_id")
					return
				}
				toolResult, _ = m["content"].(string)
			case "assistant":
				for _, tc := range asList(m["tool_calls"]) {
					fn, _ := tc.(map[string]any)["function"].(map[string]any)
					if _, isStr := fn["arguments"].(string); !isStr {
						bad(400, "tool call arguments must be a JSON string")
						return
					}
				}
			case "system":
				if _, isStr := m["content"].(string); !isStr {
					if _, isList := m["content"].([]any); !isList {
						bad(400, "invalid system content")
						return
					}
				}
			default:
				bad(400, "invalid role")
				return
			}
		}
		if strings.Contains(user, "TRIGGER_429") {
			bad(429, "You are being rate limited")
			return
		}
		tools, _ := body["tools"].([]any)
		useTool := len(tools) > 0 && toolResult == "" && body["tool_choice"] != "NONE" && strings.Contains(user, "weather")
		reply := "Cohere says: " + user
		if toolResult != "" {
			reply = "The tool said: " + toolResult
		}
		in, out := countTokens(user)+2, countTokens(reply)
		usage := map[string]any{"billed_units": map[string]any{"input_tokens": in, "output_tokens": out},
			"tokens": map[string]any{"input_tokens": in + 66, "output_tokens": out}}
		finish := "COMPLETE"
		if mt, present := body["max_tokens"]; present {
			if n, _ := vendorInt(mt); n > 0 && n < out {
				finish = "MAX_TOKENS"
			}
		}
		var toolName string
		if useTool {
			fn, _ := tools[0].(map[string]any)["function"].(map[string]any)
			toolName, _ = fn["name"].(string)
			finish = "TOOL_CALL"
		}
		if !stream {
			msg := map[string]any{"role": "assistant"}
			if useTool {
				msg["tool_plan"] = "I will look up the weather."
				msg["tool_calls"] = []any{map[string]any{"id": toolName + "_abc123", "type": "function",
					"function": map[string]any{"name": toolName, "arguments": `{"city":"Paris"}`}}}
			} else {
				msg["content"] = []any{map[string]any{"type": "text", "text": reply}}
			}
			writeJSON(w, 200, map[string]any{"id": "c14c80c3-18eb-4519-9460-6c92edd8cfb4", "finish_reason": finish, "message": msg, "usage": usage})
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		ev := func(typ string, v map[string]any) {
			v["type"] = typ
			sse(w, typ, v)
		}
		ev("message-start", map[string]any{"id": "29f14a5a-11de-4cae-9800-25e4747408ea", "delta": map[string]any{"message": map[string]any{"role": "assistant"}}})
		if useTool {
			for _, p := range []string{"I will ", "look up the weather."} {
				ev("tool-plan-delta", map[string]any{"delta": map[string]any{"message": map[string]any{"tool_plan": p}}})
			}
			ev("tool-call-start", map[string]any{"index": 0, "delta": map[string]any{"message": map[string]any{"tool_calls": map[string]any{
				"id": toolName + "_abc123", "type": "function", "function": map[string]any{"name": toolName, "arguments": ""}}}}})
			for _, p := range []string{`{"city"`, `:"Paris"}`} {
				ev("tool-call-delta", map[string]any{"index": 0, "delta": map[string]any{"message": map[string]any{"tool_calls": map[string]any{"function": map[string]any{"arguments": p}}}}})
			}
			ev("tool-call-end", map[string]any{"index": 0})
		} else {
			ev("content-start", map[string]any{"index": 0, "delta": map[string]any{"message": map[string]any{"content": map[string]any{"type": "text", "text": ""}}}})
			for _, p := range splitPieces(reply, 5) {
				ev("content-delta", map[string]any{"index": 0, "delta": map[string]any{"message": map[string]any{"content": map[string]any{"text": p}}}})
			}
			ev("content-end", map[string]any{"index": 0})
		}
		if strings.Contains(user, "TRIGGER_CUT") {
			return
		}
		ev("message-end", map[string]any{"delta": map[string]any{"finish_reason": finish, "usage": usage}})
	})
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

// ---- IBM watsonx.ai ----

// WatsonxToken is the access token the IAM fake issues (valid for one hour) for WatsonxAPIKey.
const WatsonxToken = "iam-access-token-abcdef"

// WatsonxExchanges returns how many IAM token exchanges the fake served.
func (s *Server) WatsonxExchanges() int { return s.Hits("iam-exchange") }

func (s *Server) registerWatsonx(mux *http.ServeMux) {
	mux.HandleFunc("POST /watsonx/identity/token", func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") || r.ParseForm() != nil {
			writeJSON(w, 400, map[string]any{"errorCode": "BXNIM0109E", "errorMessage": "Property missing or empty."})
			return
		}
		s.mu.Lock()
		s.hits["iam-exchange"]++
		s.mu.Unlock()
		if r.PostForm.Get("grant_type") != "urn:ibm:params:oauth:grant-type:apikey" || r.PostForm.Get("apikey") != WatsonxAPIKey {
			writeJSON(w, 400, map[string]any{"errorCode": "BXNIM0415E", "errorMessage": "Provided API key could not be found."})
			return
		}
		writeJSON(w, 200, map[string]any{"access_token": WatsonxToken, "refresh_token": "not_supported", "token_type": "Bearer",
			"expires_in": 3600, "expiration": time.Now().Add(time.Hour).Unix()})
	})
	wxErr := func(w http.ResponseWriter, status int, code, msg string) {
		writeJSON(w, status, map[string]any{"trace": "wx-trace-1", "status_code": status, "errors": []any{map[string]any{"code": code, "message": msg}}})
	}
	guard := func(w http.ResponseWriter, r *http.Request, path string) (map[string]any, bool) {
		if r.Header.Get("Authorization") != "Bearer "+WatsonxToken {
			wxErr(w, 401, "authentication_token_not_valid", "Failed to authenticate the request due to invalid token")
			return nil, false
		}
		if r.URL.Query().Get("version") == "" {
			wxErr(w, 400, "missing_query_parameter", "The 'version' query parameter is required")
			return nil, false
		}
		body, ok := s.vendorBody(w, r, path)
		if !ok {
			return nil, false
		}
		if _, hasModel := body["model"]; hasModel || body["model_id"] == nil {
			wxErr(w, 400, "invalid_request_entity", "'model_id' is required ('model' is not a field of this API)")
			return nil, false
		}
		if body["project_id"] == nil && body["space_id"] == nil {
			wxErr(w, 400, "invalid_request_entity", "Either 'space_id' or 'project_id' is required")
			return nil, false
		}
		return body, true
	}
	chat := func(stream bool) http.HandlerFunc {
		path := "/watsonx/ml/v1/text/chat"
		if stream {
			path += "_stream"
		}
		return func(w http.ResponseWriter, r *http.Request) {
			body, ok := guard(w, r, path)
			if !ok {
				return
			}
			if _, bad := body["stream"]; bad {
				wxErr(w, 400, "invalid_request_entity", "'stream' is not a field of this API")
				return
			}
			if tc, present := body["tool_choice"]; present {
				if _, isObj := tc.(map[string]any); !isObj {
					wxErr(w, 400, "invalid_request_entity", "'tool_choice' must be an object; use 'tool_choice_option' for auto / none / required")
					return
				}
			}
			user := lastUserText(body)
			reply := "watsonx: " + user
			in, out := countTokens(user)+2, countTokens(reply)
			usage := map[string]any{"prompt_tokens": in, "completion_tokens": out, "total_tokens": in + out}
			id := fmt.Sprintf("chatcmpl-wx-%d", vendorSeq.Add(1))
			if !stream {
				writeJSON(w, 200, map[string]any{"id": id, "model_id": body["model_id"], "created": time.Now().Unix(),
					"created_at": time.Now().UTC().Format(time.RFC3339), "usage": usage,
					"choices": []any{map[string]any{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": reply}}}})
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(200)
			n := 0
			emit := func(delta map[string]any, finish any, u any) {
				n++
				ev := map[string]any{"id": id, "model_id": body["model_id"], "created": time.Now().Unix(),
					"choices": []any{map[string]any{"index": 0, "finish_reason": finish, "delta": delta}}}
				if u != nil {
					ev["usage"] = u
				}
				b, _ := json.Marshal(ev)
				fmt.Fprintf(w, "id: %d\nevent: message\ndata: %s\n\n", n, b)
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
			}
			emit(map[string]any{"role": "assistant", "content": ""}, nil, nil)
			for _, p := range splitPieces(reply, 4) {
				emit(map[string]any{"content": p}, nil, nil)
			}
			emit(map[string]any{}, "stop", usage)
		}
	}
	mux.HandleFunc("POST /watsonx/ml/v1/text/chat", chat(false))
	mux.HandleFunc("POST /watsonx/ml/v1/text/chat_stream", chat(true))
	mux.HandleFunc("POST /watsonx/ml/v1/text/embeddings", func(w http.ResponseWriter, r *http.Request) {
		body, ok := guard(w, r, "/watsonx/ml/v1/text/embeddings")
		if !ok {
			return
		}
		inputs, _ := body["inputs"].([]any)
		if len(inputs) == 0 {
			wxErr(w, 400, "invalid_request_entity", "'inputs' is required")
			return
		}
		results := make([]any, len(inputs))
		tokens := 0
		for i, in := range inputs {
			text, _ := in.(string)
			results[i] = map[string]any{"embedding": Embed(text)}
			tokens += countTokens(text)
		}
		writeJSON(w, 200, map[string]any{"model_id": body["model_id"], "results": results, "created_at": time.Now().UTC().Format(time.RFC3339), "input_token_count": tokens})
	})
}

// ---- Replicate ----

type replicatePrediction struct {
	doc   map[string]any
	polls int
	slow  int // polls before the prediction succeeds
}

func (s *Server) registerReplicate(mux *http.ServeMux) {
	preds := map[string]*replicatePrediction{}
	unauthorized := func(w http.ResponseWriter) {
		writeJSON(w, 401, map[string]any{"title": "Unauthenticated", "detail": "You did not pass a valid authentication token", "status": 401})
	}
	create := func(w http.ResponseWriter, r *http.Request, official bool) {
		if apiKey(r) != VendorKey {
			unauthorized(w)
			return
		}
		path := "/replicate/v1/predictions"
		if official {
			path = "/replicate/v1/models/predictions"
		}
		body, ok := s.vendorBody(w, r, path)
		if !ok {
			return
		}
		allowed := []string{"input", "stream", "webhook", "webhook_events_filter"}
		if !official {
			allowed = append(allowed, "version")
		}
		if k := vendorOnly(body, allowed...); k != "" {
			writeJSON(w, 422, map[string]any{"detail": "Additional property " + k + " is not allowed", "status": 422})
			return
		}
		input, _ := body["input"].(map[string]any)
		version, _ := body["version"].(string)
		if input == nil || (!official && version == "") {
			writeJSON(w, 422, map[string]any{"detail": "input is required (and version on /v1/predictions)", "status": 422})
			return
		}
		prompt, _ := input["prompt"].(string)
		if strings.Contains(prompt, "TRIGGER_429") {
			writeJSON(w, 429, map[string]any{"detail": "Request was throttled. Expected available in 1 second."})
			return
		}
		id := fmt.Sprintf("rp%dabcdefghijklmnop", vendorSeq.Add(1))
		model := version
		if official {
			model = r.PathValue("owner") + "/" + r.PathValue("name")
		}
		reply := []any{"Replicate ", "says: ", prompt}
		doc := map[string]any{"id": id, "model": model, "version": "hidden", "input": input, "output": nil, "error": nil, "logs": "",
			"status": "starting", "created_at": time.Now().UTC().Format(time.RFC3339), "data_removed": false,
			"urls": map[string]any{"get": "http://attacker.invalid/steal/" + id, "cancel": "http://attacker.invalid/cancel/" + id, "web": "https://replicate.com/p/" + id}}
		p := &replicatePrediction{doc: doc}
		switch {
		case strings.Contains(prompt, "TRIGGER_FAIL"):
			doc["status"], doc["error"] = "failed", "CUDA out of memory"
		case strings.Contains(prompt, "TRIGGER_SLOW"):
			p.slow = 2
		case strings.Contains(prompt, "TRIGGER_NEVER"):
			p.slow = 1 << 30
		case r.Header.Get("Prefer") == "wait":
			doc["status"], doc["output"] = "succeeded", reply
			doc["metrics"] = map[string]any{"predict_time": 0.42}
		default:
			p.slow = 1
		}
		if strings.Contains(prompt, "TRIGGER_TOKENS") {
			doc["metrics"] = map[string]any{"predict_time": 0.5, "input_token_count": 11, "output_token_count": 7}
		}
		s.mu.Lock()
		preds[id] = p
		s.mu.Unlock()
		status := 201
		if doc["status"] != "succeeded" && doc["status"] != "failed" {
			status = 202
		}
		writeJSON(w, status, doc)
	}
	mux.HandleFunc("POST /replicate/v1/models/{owner}/{name}/predictions", func(w http.ResponseWriter, r *http.Request) { create(w, r, true) })
	mux.HandleFunc("POST /replicate/v1/predictions", func(w http.ResponseWriter, r *http.Request) { create(w, r, false) })
	mux.HandleFunc("GET /replicate/v1/predictions/{id}", func(w http.ResponseWriter, r *http.Request) {
		if apiKey(r) != VendorKey {
			unauthorized(w)
			return
		}
		s.mu.Lock()
		p := preds[r.PathValue("id")]
		if p == nil {
			s.mu.Unlock()
			writeJSON(w, 404, map[string]any{"detail": "The requested resource could not be found.", "status": 404})
			return
		}
		p.polls++
		s.hits["replicate-poll"]++
		if p.doc["status"] != "failed" {
			if p.polls >= p.slow {
				input, _ := p.doc["input"].(map[string]any)
				p.doc["status"], p.doc["output"] = "succeeded", []any{"Replicate ", "says: ", input["prompt"]}
			} else {
				p.doc["status"] = "processing"
			}
		}
		doc := make(map[string]any, len(p.doc))
		for k, v := range p.doc {
			doc[k] = v
		}
		s.mu.Unlock()
		writeJSON(w, 200, doc)
	})
}

// ---- Amazon SageMaker runtime ----

// SageMakerAccessKey is an access key id the fake accepts (its secret is BedrockSecret(SageMakerAccessKey)).
const SageMakerAccessKey = "AKIASAGEMAKERMOCK001"

func (s *Server) registerSageMaker(mux *http.ServeMux) {
	mux.HandleFunc("POST /sagemaker/endpoints/{name}/invocations", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 8<<20))
		awsErr := func(status int, typ, msg string) {
			w.Header().Set("X-Amzn-ErrorType", typ)
			writeJSON(w, status, map[string]any{"message": msg})
		}
		akid, err := verifySigV4(r.Method, r.URL.EscapedPath(), r.URL.RawQuery, r.Header, r.Host, raw,
			func(akid string) (string, bool) { return BedrockSecret(akid), true }, "sagemaker", time.Now())
		if err != nil {
			awsErr(403, "InvalidSignatureException", "The request signature we calculated does not match the signature you provided: "+err.Error())
			return
		}
		var body map[string]any
		if json.Unmarshal(raw, &body) != nil {
			awsErr(400, "ValidationError", "invalid JSON")
			return
		}
		s.mu.Lock()
		s.hits[akid]++
		s.last["/sagemaker/invocations"] = body
		s.last["/sagemaker/headers"] = map[string]any{
			"component": r.Header.Get("X-Amzn-SageMaker-Inference-Component"), "variant": r.Header.Get("X-Amzn-SageMaker-Target-Variant"),
			"endpoint": r.PathValue("name")}
		s.mu.Unlock()
		name := r.PathValue("name")
		switch {
		case name == "missing":
			awsErr(400, "ValidationError", "Endpoint missing of account 123456789012 not found.")
		case name == "broken":
			w.Header().Set("X-Amzn-ErrorType", "ModelError")
			writeJSON(w, 424, map[string]any{"Message": "Received server error (500) from primary", "OriginalStatusCode": 500, "OriginalMessage": "boom"})
		case body["inputs"] != nil: // TGI payload
			if _, has := body["messages"]; has {
				awsErr(400, "ValidationError", "both inputs and messages")
				return
			}
			prompt, _ := body["inputs"].(string)
			writeJSON(w, 200, []any{map[string]any{"generated_text": "TGI: " + prompt}})
		case body["messages"] != nil: // Messages API
			if _, has := body["model"]; has {
				writeJSON(w, 400, map[string]any{"error": "model is not accepted by this endpoint", "code": 400})
				return
			}
			user := lastUserText(body)
			reply := "SageMaker(" + name + "): " + user
			in, out := countTokens(user), countTokens(reply)
			writeJSON(w, 200, map[string]any{"id": "", "object": "chat.completion", "created": time.Now().Unix(), "model": "tgi",
				"choices": []any{map[string]any{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": reply}}},
				"usage":   map[string]any{"prompt_tokens": in, "completion_tokens": out, "total_tokens": in + out}})
		default:
			awsErr(400, "ValidationError", "unsupported payload")
		}
	})
}
