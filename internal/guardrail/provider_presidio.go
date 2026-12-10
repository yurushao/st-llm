package guardrail

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sort"

	"stllm/internal/config"
)

// presidio calls Microsoft Presidio's REST services:
//
//	analyzer    POST {analyzer_url}/analyze    {"text","language","entities"?,"score_threshold"}
//	            -> [{"entity_type","start","end","score",...}]
//	anonymizer  POST {anonymizer_url}/anonymize {"text","analyzer_results":[...]}
//	            -> {"text": "... <EMAIL_ADDRESS> ...", "items":[...]}
//
// Any detection at or above score_threshold is a violation; categories are the entity types. With action
// mask the anonymizer's text (default operator: replace by <ENTITY_TYPE>) replaces the checked text; the
// anonymizer is not called for block / log actions, nor on streams. The analyzer results are passed to
// the anonymizer verbatim, so offsets never need converting between Python and Go string indexing.
type presidio struct {
	remoteBase
	analyzeURL, anonymizeURL string
	language                 string
	entities                 []string
	threshold                float64
	headers                  map[string]string
}

func newPresidio(c *config.GuardrailPresidio, act action, client *http.Client) (*presidio, error) {
	p := &presidio{
		remoteBase: newRemoteBase("presidio", c.Timeout, c.FailOpen, client),
		language:   c.Language, entities: append([]string(nil), c.Entities...), threshold: 0.5,
		headers: cloneHeaders(c.Headers),
	}
	base, err := endpointURL(c.AnalyzerURL, "presidio.analyzer_url")
	if err != nil {
		return nil, err
	}
	p.analyzeURL = base + "/analyze"
	if c.AnonymizerURL != "" || act == actMask {
		if base, err = endpointURL(c.AnonymizerURL, "presidio.anonymizer_url"); err != nil {
			if act == actMask {
				return nil, errors.New("presidio 的 action 为 mask 时必须配置 presidio.anonymizer_url（http 或 https 地址）")
			}
			return nil, err
		}
		p.anonymizeURL = base + "/anonymize"
	}
	if p.language == "" {
		p.language = "en"
	}
	if c.ScoreThreshold != nil {
		if *c.ScoreThreshold < 0 || *c.ScoreThreshold > 1 {
			return nil, errors.New("presidio.score_threshold 必须在 0 到 1 之间")
		}
		p.threshold = *c.ScoreThreshold
	}
	return p, nil
}

func (p *presidio) post(ctx context.Context, url string, body any) ([]byte, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return nil, errors.New("presidio: invalid request")
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range p.headers {
		req.Header.Set(k, v)
	}
	return p.do(req)
}

func (p *presidio) check(ctx context.Context, _, text string, wantMask bool) (remoteResult, error) {
	areq := map[string]any{"text": text, "language": p.language, "score_threshold": p.threshold}
	if len(p.entities) > 0 {
		areq["entities"] = p.entities
	}
	raw, err := p.post(ctx, p.analyzeURL, areq)
	if err != nil {
		return remoteResult{}, err
	}
	var found []json.RawMessage
	if err := json.Unmarshal(raw, &found); err != nil {
		return remoteResult{}, errors.New("presidio: malformed analyzer response")
	}
	// Re-apply the threshold locally: do not rely on the service honouring the request field.
	kept := found[:0]
	seen := map[string]bool{}
	var res remoteResult
	for _, f := range found {
		var r struct {
			EntityType string   `json:"entity_type"`
			Score      *float64 `json:"score"`
		}
		if err := json.Unmarshal(f, &r); err != nil || r.EntityType == "" {
			return remoteResult{}, errors.New("presidio: malformed analyzer response")
		}
		if r.Score != nil && *r.Score < p.threshold {
			continue
		}
		kept = append(kept, f)
		if !seen[r.EntityType] {
			seen[r.EntityType] = true
			res.categories = append(res.categories, r.EntityType)
		}
	}
	if len(kept) == 0 {
		return remoteResult{}, nil
	}
	sort.Strings(res.categories)
	res.flagged = true
	if !wantMask {
		return res, nil
	}
	raw, err = p.post(ctx, p.anonymizeURL, map[string]any{"text": text, "analyzer_results": kept})
	if err != nil {
		return remoteResult{}, err
	}
	var an struct {
		Text *string `json:"text"`
	}
	if err := json.Unmarshal(raw, &an); err != nil || an.Text == nil {
		return remoteResult{}, errors.New("presidio: malformed anonymizer response")
	}
	res.masked = an.Text
	return res, nil
}
