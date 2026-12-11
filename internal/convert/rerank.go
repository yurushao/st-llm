package convert

import (
	"encoding/json"
	"math"
	"sort"
	"strings"

	"stllm/internal/core"
)

// Rerank normalisation. The gateway's /v1/rerank (and /v2/rerank) speaks the Cohere shape:
//
//	request   {"model", "query", "documents": [string | {"text": ...}], "top_n", "return_documents", "rank_fields", ...}
//	response  {"id", "results": [{"index", "relevance_score", "document": {"text"}}],
//	           "meta": {"billed_units": {...}, "tokens": {...}}, "usage": {"prompt_tokens", "total_tokens"}}
//
// Providers differ in the request (Voyage: top_k; DashScope: input / parameters envelopes; TEI: texts), in where
// the results live (results | data | output.results | a bare array), in the shape of a returned document (a
// string, {"text"}, or none at all — Cohere v2) and in how usage is reported. BuildRerankRequest writes one
// provider's request; NormalizeRerankResponse reads any of the known response shapes.
//
// Wire formats as read in each provider's API reference on 2026-12-10:
//
//	cohere       https://docs.cohere.com/reference/rerank (v2: no return_documents / rank_fields; documents are strings)
//	jina         https://api.jina.ai/openapi.json (/v1/rerank; return_documents defaults to true)
//	voyage       https://docs.voyageai.com/reference/reranker-api (top_k; results under "data")
//	siliconflow  https://docs.siliconflow.cn/cn/api-reference/rerank/create-rerank (usage under "tokens")
//	dashscope    https://help.aliyun.com/zh/model-studio/text-rerank-api (native: input / parameters; output.results)
//	qianfan      https://cloud.baidu.com/doc/qianfan-api/s/2m7u4zt74 (no return_documents; document is a string)
//	together     https://docs.together.ai/reference/rerank (additionalProperties: false)
//	zhipu        https://docs.bigmodel.cn/api-reference/模型-api/文本重排序 (document is a string)
//	tei          https://huggingface.github.io/text-embeddings-inference/openapi.json (/rerank; texts; bare array, "score")

// RerankDialects lists the request dialects BuildRerankRequest knows.
var RerankDialects = []string{"generic", "cohere", "jina", "voyage", "siliconflow", "dashscope", "qianfan", "together", "zhipu", "tei"}

// MaxRerankDocuments bounds a rerank request (Cohere and Voyage recommend at most 1,000 documents).
const MaxRerankDocuments = 10000

// RerankRequest is a parsed client request.
type RerankRequest struct {
	Query           string
	Documents       []string // the text of each document, in request order
	TopN            int      // 0 = all
	ReturnDocuments bool
	body            map[string]any
	rawDocs         []any
}

// ParseRerankRequest validates a Cohere-style rerank body. Documents may be strings or objects: an object
// contributes its rank_fields (in order, one per line), else its "text" field, else its JSON text.
func ParseRerankRequest(body map[string]any) (*RerankRequest, error) {
	req := &RerankRequest{body: body}
	q, ok := body["query"].(string)
	if !ok || q == "" {
		return nil, core.ErrBadRequest("rerank 请求缺少 query (字符串)")
	}
	req.Query = q
	docs, ok := body["documents"].([]any)
	if !ok || len(docs) == 0 {
		return nil, core.ErrBadRequest("rerank 请求缺少 documents (非空数组)")
	}
	if len(docs) > MaxRerankDocuments {
		return nil, core.ErrBadRequest("rerank 请求的 documents 数量超过上限")
	}
	var fields []string
	for _, f := range asSlice(body["rank_fields"]) {
		if s, ok := f.(string); ok && s != "" {
			fields = append(fields, s)
		}
	}
	req.rawDocs = docs
	req.Documents = make([]string, len(docs))
	for i, d := range docs {
		switch v := d.(type) {
		case string:
			req.Documents[i] = v
		case map[string]any:
			req.Documents[i] = rerankDocText(v, fields)
		default:
			return nil, core.ErrBadRequest("rerank 请求的 documents 只能包含字符串或对象")
		}
	}
	if v, present := body["top_n"]; present && v != nil {
		n, ok := toInt(v)
		if !ok || n < 0 {
			return nil, core.ErrBadRequest("rerank 请求的 top_n 必须是非负整数")
		}
		req.TopN = int(min(n, int64(len(docs))))
	}
	if v, present := body["return_documents"]; present && v != nil {
		b, ok := v.(bool)
		if !ok {
			return nil, core.ErrBadRequest("rerank 请求的 return_documents 必须是布尔值")
		}
		req.ReturnDocuments = b
	}
	return req, nil
}

func rerankDocText(doc map[string]any, fields []string) string {
	if len(fields) > 0 {
		var parts []string
		for _, f := range fields {
			if s, ok := doc[f].(string); ok {
				parts = append(parts, s)
			}
		}
		if len(parts) > 0 {
			return strings.Join(parts, "\n")
		}
	}
	if s, ok := doc["text"].(string); ok {
		return s
	}
	return string(toJSON(doc))
}

func (r *RerankRequest) docsAny() []any {
	out := make([]any, len(r.Documents))
	for i, d := range r.Documents {
		out[i] = d
	}
	return out
}

// copyKeys copies the listed client fields that are present and non-null.
func (r *RerankRequest) copyKeys(dst map[string]any, keys ...string) {
	for _, k := range keys {
		if v, ok := r.body[k]; ok && v != nil {
			dst[k] = v
		}
	}
}

// BuildRerankRequest renders the request in a provider's dialect. Fields the provider does not define are not
// sent (several of these APIs reject unknown fields); the "generic" dialect forwards the client's body as it is.
func BuildRerankRequest(dialect string, r *RerankRequest, model string) ([]byte, error) {
	out := map[string]any{}
	base := func(keys ...string) {
		out["model"], out["query"], out["documents"] = model, r.Query, r.docsAny()
		if r.TopN > 0 {
			out["top_n"] = r.TopN
		}
		r.copyKeys(out, keys...)
	}
	switch dialect {
	case "cohere":
		base("max_tokens_per_doc", "priority", "relevant_spans")
	case "jina":
		base("max_doc_length", "return_embeddings")
		out["return_documents"] = false // the gateway attaches documents itself; Jina's default is true
	case "voyage":
		out["model"], out["query"], out["documents"] = model, r.Query, r.docsAny()
		if r.TopN > 0 {
			out["top_k"] = r.TopN
		}
		r.copyKeys(out, "truncation")
	case "siliconflow":
		base("max_chunks_per_doc", "overlap_tokens")
		out["return_documents"] = false
	case "dashscope":
		params := map[string]any{"return_documents": false}
		if r.TopN > 0 {
			params["top_n"] = r.TopN
		}
		if v, ok := r.body["instruct"].(string); ok && v != "" {
			params["instruct"] = v
		}
		out["model"] = model
		out["input"] = map[string]any{"query": r.Query, "documents": r.docsAny()}
		out["parameters"] = params
	case "qianfan":
		base("user")
	case "together":
		base()
		out["return_documents"] = false
	case "zhipu":
		base("return_raw_scores", "request_id", "user_id")
		out["return_documents"] = false
	case "tei":
		out["query"], out["texts"] = r.Query, r.docsAny()
		out["return_text"] = false
		r.copyKeys(out, "raw_scores", "truncate", "truncation_direction")
	case "generic", "":
		for k, v := range r.body {
			out[k] = v
		}
		out["model"] = model
	default:
		return nil, core.ErrBadRequest("unknown rerank dialect " + dialect)
	}
	return toJSON(out), nil
}

type rerankItemIn struct {
	Index          *num             `json:"index"`
	RelevanceScore *float64         `json:"relevance_score"`
	Score          *float64         `json:"score"`
	RelevantSpans  *json.RawMessage `json:"relevant_spans"`
}

type rerankUsageIn struct {
	TotalTokens  num `json:"total_tokens"`
	PromptTokens num `json:"prompt_tokens"`
	InputTokens  num `json:"input_tokens"`
	OutputTokens num `json:"output_tokens"`
}

type rerankRespIn struct {
	ID      flexString      `json:"id"`
	Results json.RawMessage `json:"results"`
	Data    json.RawMessage `json:"data"`
	Output  *struct {
		Results json.RawMessage `json:"results"`
	} `json:"output"`
	RequestID flexString     `json:"request_id"`
	Usage     *rerankUsageIn `json:"usage"`
	Tokens    *rerankUsageIn `json:"tokens"` // SiliconFlow
	Meta      *struct {
		BilledUnits *struct {
			SearchUnits *float64 `json:"search_units"`
			InputTokens *float64 `json:"input_tokens"`
			TotalTokens *float64 `json:"total_tokens"`
		} `json:"billed_units"`
		Tokens *rerankUsageIn `json:"tokens"`
	} `json:"meta"`
}

type rerankDocOut struct {
	Text string `json:"text"`
}

type rerankItemOut struct {
	Index          int              `json:"index"`
	RelevanceScore float64          `json:"relevance_score"`
	Document       *rerankDocOut    `json:"document,omitempty"`
	RelevantSpans  *json.RawMessage `json:"relevant_spans,omitempty"`
}

type rerankBilledOut struct {
	SearchUnits *int64 `json:"search_units,omitempty"`
	TotalTokens *int64 `json:"total_tokens,omitempty"`
}

type rerankTokensOut struct {
	InputTokens  int64 `json:"input_tokens"`
	OutputTokens int64 `json:"output_tokens"`
}

type rerankMetaOut struct {
	BilledUnits *rerankBilledOut `json:"billed_units,omitempty"`
	Tokens      *rerankTokensOut `json:"tokens,omitempty"`
}

type rerankUsageOut struct {
	PromptTokens int64 `json:"prompt_tokens"`
	TotalTokens  int64 `json:"total_tokens"`
	SearchUnits  int64 `json:"search_units,omitempty"`
}

type rerankRespOut struct {
	ID      string          `json:"id"`
	Object  string          `json:"object"`
	Model   string          `json:"model"`
	Results []rerankItemOut `json:"results"`
	Meta    *rerankMetaOut  `json:"meta,omitempty"`
	Usage   *rerankUsageOut `json:"usage,omitempty"`
}

// NormalizeRerankResponse converts any known provider response into the gateway's Cohere-shaped answer:
// results sorted by descending score, cut to top_n, each index checked against the request, documents attached
// from the request when the client asked for them (so providers that never return documents behave the same),
// and usage reported under "meta" (Cohere) and "usage" (OpenAI style) when the provider reported any.
func NormalizeRerankResponse(resp []byte, req *RerankRequest, model string) ([]byte, error) {
	var in rerankRespIn
	var rawItems json.RawMessage
	trimmed := strings.TrimLeft(string(resp[:min(len(resp), 64)]), " \t\r\n")
	if strings.HasPrefix(trimmed, "[") { // TEI answers with a bare array
		rawItems = resp
	} else {
		if err := lenientUnmarshal(resp, &in); err != nil {
			return nil, badUpstream("上游返回了无法解析的 rerank 响应", err)
		}
		switch {
		case len(in.Results) > 0 && string(in.Results) != "null":
			rawItems = in.Results
		case in.Output != nil && len(in.Output.Results) > 0:
			rawItems = in.Output.Results
		case len(in.Data) > 0 && string(in.Data) != "null":
			rawItems = in.Data
		}
	}
	var items []rerankItemIn
	if len(rawItems) == 0 || json.Unmarshal(rawItems, &items) != nil {
		return nil, badUpstream("上游的 rerank 响应中没有结果列表", nil)
	}
	out := rerankRespOut{ID: string(in.ID), Object: "rerank", Model: model, Results: make([]rerankItemOut, 0, len(items))}
	if out.ID == "" {
		out.ID = string(in.RequestID)
	}
	if out.ID == "" {
		out.ID = "rerank-" + randHex(12)
	}
	seen := make(map[int]bool, len(items))
	for _, it := range items {
		if it.Index == nil {
			return nil, badUpstream("上游的 rerank 结果缺少 index", nil)
		}
		idx := int(*it.Index)
		if idx < 0 || idx >= len(req.Documents) {
			return nil, badUpstream("上游的 rerank 结果 index 超出请求的文档范围", nil)
		}
		if seen[idx] {
			continue
		}
		seen[idx] = true
		score := 0.0
		switch {
		case it.RelevanceScore != nil:
			score = *it.RelevanceScore
		case it.Score != nil:
			score = *it.Score
		default:
			return nil, badUpstream("上游的 rerank 结果缺少 relevance_score", nil)
		}
		if math.IsNaN(score) || math.IsInf(score, 0) {
			return nil, badUpstream("上游的 rerank 结果分数无效", nil)
		}
		o := rerankItemOut{Index: idx, RelevanceScore: score, RelevantSpans: it.RelevantSpans}
		if req.ReturnDocuments {
			o.Document = &rerankDocOut{Text: req.Documents[idx]}
		}
		out.Results = append(out.Results, o)
	}
	sort.SliceStable(out.Results, func(i, j int) bool { return out.Results[i].RelevanceScore > out.Results[j].RelevanceScore })
	if req.TopN > 0 && len(out.Results) > req.TopN {
		out.Results = out.Results[:req.TopN]
	}

	tokens, hasTokens := int64(0), false
	take := func(u *rerankUsageIn) {
		if u == nil || hasTokens {
			return
		}
		for _, v := range []num{u.PromptTokens, u.InputTokens, u.TotalTokens} {
			if v > 0 {
				tokens, hasTokens = int64(v), true
				return
			}
		}
	}
	take(in.Usage)
	take(in.Tokens)
	var units *int64
	if in.Meta != nil {
		take(in.Meta.Tokens)
		if b := in.Meta.BilledUnits; b != nil {
			if b.SearchUnits != nil && *b.SearchUnits >= 0 {
				u := int64(math.Ceil(*b.SearchUnits))
				units = &u
			}
			for _, v := range []*float64{b.InputTokens, b.TotalTokens} {
				if v != nil && *v > 0 && !hasTokens {
					tokens, hasTokens = int64(*v), true
				}
			}
		}
	}
	if hasTokens || units != nil {
		out.Meta = &rerankMetaOut{BilledUnits: &rerankBilledOut{SearchUnits: units}}
		out.Usage = &rerankUsageOut{}
		if hasTokens {
			out.Meta.BilledUnits.TotalTokens = &tokens
			out.Meta.Tokens = &rerankTokensOut{InputTokens: tokens}
			out.Usage.PromptTokens, out.Usage.TotalTokens = tokens, tokens
		}
		if units != nil {
			out.Usage.SearchUnits = *units
		}
	}
	return toJSON(out), nil
}

// RerankUsage reads the usage of a normalized rerank response. tokens is false when the provider reported no
// token count (the caller estimates); units is the number of search units the provider billed (0 = not reported).
func RerankUsage(resp []byte) (u core.Usage, tokens bool) {
	var body struct {
		Usage *rerankUsageOut `json:"usage"`
	}
	if lenientUnmarshal(resp, &body) != nil || body.Usage == nil {
		return core.Usage{}, false
	}
	u.PromptTokens, u.SearchUnits = body.Usage.PromptTokens, body.Usage.SearchUnits
	return u, body.Usage.PromptTokens > 0
}
