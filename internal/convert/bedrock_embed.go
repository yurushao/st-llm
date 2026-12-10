package convert

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"math"
	"strings"

	"stllm/internal/core"
)

// Bedrock embedding models are called through InvokeModel with a model-specific body:
//
//	Titan  https://docs.aws.amazon.com/bedrock/latest/userguide/model-parameters-titan-embed-text.html
//	Cohere https://docs.aws.amazon.com/bedrock/latest/userguide/model-parameters-embed.html

const brCohereMaxTexts = 96

// brEmbedFamily classifies an embedding model id ("titan", "titan-v2", "titan-image", "cohere", "cohere-v4").
// Inference-profile prefixes (us./eu./apac./global./...) and ARNs are handled by matching on the model part.
func brEmbedFamily(model string) string {
	m := strings.ToLower(model)
	if i := strings.LastIndexByte(m, '/'); i >= 0 { // ARN: .../foundation-model/<id>, .../inference-profile/<id>
		m = m[i+1:]
	}
	switch {
	case strings.Contains(m, "titan-embed-image"):
		return "titan-image"
	case strings.Contains(m, "titan-embed") && strings.Contains(m, "v2"):
		return "titan-v2"
	case strings.Contains(m, "titan-embed"):
		return "titan"
	case strings.Contains(m, "cohere.embed") && strings.Contains(m, "v4"):
		return "cohere-v4"
	case strings.Contains(m, "cohere.embed"):
		return "cohere"
	}
	return ""
}

// BedrockEmbedRequests converts an OpenAI embeddings request into the InvokeModel bodies for an embedding model.
// Titan models embed one text per call, so there is one body per input string ({"inputText": s}; v2 also takes
// "dimensions" from the OpenAI `dimensions` field and a "normalize" passthrough). Cohere models take ONE body
// {"texts": [...], "input_type": body["input_type"] or "search_document"} plus "truncate" / "embedding_types"
// passthrough (at most 96 texts). input may be a string or an array of strings.
func BedrockEmbedRequests(body map[string]any, model string) (bodies [][]byte, err error) {
	family := brEmbedFamily(model)
	if family == "" {
		return nil, core.ErrBadRequest("不支持的 Bedrock 向量模型 (支持 amazon.titan-embed-* 与 cohere.embed-*)")
	}
	var inputs []string
	switch in := body["input"].(type) {
	case string:
		inputs = []string{in}
	case []any:
		for _, e := range in {
			s, ok := e.(string)
			if !ok {
				return nil, core.ErrBadRequest("Bedrock 向量模型的 input 必须是字符串或字符串数组 (token-id input is not supported)")
			}
			inputs = append(inputs, s)
		}
	default:
		return nil, core.ErrBadRequest("input 必须是字符串或字符串数组")
	}
	if len(inputs) == 0 {
		return nil, core.ErrBadRequest("input 不能为空")
	}
	dims, hasDims := toInt(body["dimensions"])
	hasDims = hasDims && dims > 0
	if strings.HasPrefix(family, "cohere") {
		if len(inputs) > brCohereMaxTexts {
			return nil, core.ErrBadRequest("Cohere 向量模型单次最多 96 条文本")
		}
		texts := make([]any, len(inputs))
		for i, s := range inputs {
			texts[i] = s
		}
		req := map[string]any{"texts": texts, "input_type": "search_document"}
		if t := str(body["input_type"]); t != "" {
			req["input_type"] = t
		}
		if t := str(body["truncate"]); t != "" {
			req["truncate"] = t
		}
		if et := asSlice(body["embedding_types"]); len(et) > 0 {
			req["embedding_types"] = deepCopy(et)
		}
		if family == "cohere-v4" && hasDims {
			req["output_dimension"] = dims
		}
		return [][]byte{toJSON(req)}, nil
	}
	for _, s := range inputs {
		req := map[string]any{"inputText": s}
		switch family {
		case "titan-v2":
			if hasDims {
				req["dimensions"] = dims
			}
			if n, ok := body["normalize"].(bool); ok {
				req["normalize"] = n
			}
		case "titan-image":
			if hasDims {
				req["embeddingConfig"] = map[string]any{"outputEmbeddingLength": dims}
			}
		}
		bodies = append(bodies, toJSON(req))
	}
	return bodies, nil
}

// BedrockEmbedResponse merges the InvokeModel responses (same order as the bodies) into an OpenAI embeddings
// response. Titan responses carry inputTextTokenCount; Cohere responses carry no token count, so headerTokens
// (the sum of X-Amzn-Bedrock-Input-Token-Count the caller read from the response headers) is used when the
// bodies report none; with neither, usage is omitted and the gateway estimates. base64 selects
// encoding_format "base64" (little-endian float32, standard base64).
func BedrockEmbedResponse(model string, responses [][]byte, headerTokens int64, asBase64 bool) ([]byte, error) {
	var vectors [][]any
	var tokens int64
	for _, raw := range responses {
		m, err := decodeObject(raw)
		if err != nil {
			return nil, badUpstream("上游返回了无法解析的响应", err)
		}
		if n, ok := toInt(m["inputTextTokenCount"]); ok && n > 0 {
			tokens += n
		}
		before := len(vectors)
		if v, ok := m["embedding"].([]any); ok { // Titan
			vectors = append(vectors, v)
		} else if byType := asMap(m["embeddingsByType"]); byType != nil { // Titan v2 without the plain field
			if v, ok := byType["float"].([]any); ok {
				vectors = append(vectors, v)
			}
		}
		switch e := m["embeddings"].(type) { // Cohere: [[..]] or {"float": [[..]]}
		case []any:
			vectors = brAppendVectors(vectors, e)
		case map[string]any:
			vectors = brAppendVectors(vectors, asSlice(e["float"]))
		}
		if len(vectors) == before {
			if e := brErrorDoc(m); e != nil {
				return nil, e
			}
			return nil, badUpstream("上游响应缺少向量数据", nil)
		}
	}
	if tokens == 0 {
		tokens = headerTokens
	}
	data := make([]any, len(vectors))
	for i, v := range vectors {
		var emb any = v
		if asBase64 {
			emb = brFloat32Base64(v)
		}
		data[i] = map[string]any{"object": "embedding", "index": i, "embedding": emb}
	}
	out := map[string]any{"object": "list", "data": data, "model": model}
	if tokens > 0 {
		out["usage"] = map[string]any{"prompt_tokens": tokens, "total_tokens": tokens}
	}
	return toJSON(out), nil
}

func brAppendVectors(dst [][]any, list []any) [][]any {
	for _, e := range list {
		if v, ok := e.([]any); ok {
			dst = append(dst, v)
		}
	}
	return dst
}

func brFloat32Base64(v []any) string {
	buf := make([]byte, 4*len(v))
	for i, e := range v {
		f, _ := toFloat(e)
		if n, ok := e.(json.Number); ok && f == 0 {
			f, _ = n.Float64()
		}
		binary.LittleEndian.PutUint32(buf[4*i:], math.Float32bits(float32(f)))
	}
	return base64.StdEncoding.EncodeToString(buf)
}
