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

// openAIModeration calls an OpenAI Moderations-compatible endpoint:
//
//	POST {api_base}/moderations  {"input": "<text>", "model": "<model>"}   Authorization: Bearer <api_key>
//	-> {"results":[{"flagged":bool,"categories":{name:bool},"category_scores":{name:number}}]}
//
// Without configured categories the endpoint's `flagged` decides and the categories are the ones the
// endpoint marked true. With `categories` (name -> threshold) a text violates the guardrail when a
// listed category's score reaches its threshold, and `flagged` is ignored.
type openAIModeration struct {
	remoteBase
	url        string
	apiKey     string
	model      string
	thresholds map[string]float64
	headers    map[string]string
}

func newOpenAIModeration(c *config.GuardrailOpenAIModeration, client *http.Client) (*openAIModeration, error) {
	base := c.APIBase
	if base == "" {
		// The operator's OpenAI endpoint (a relay, an internal mirror), as the OpenAI SDKs read it.
		base = firstEnv("OPENAI_API_BASE", "OPENAI_BASE_URL")
	}
	if base == "" {
		base = "https://api.openai.com/v1"
	}
	base, err := endpointURL(base, "openai_moderation.api_base")
	if err != nil {
		return nil, err
	}
	o := &openAIModeration{
		remoteBase: newRemoteBase("openai_moderation", c.Timeout, c.FailOpen, client),
		url:        base + "/moderations", apiKey: c.APIKey, model: c.Model, headers: cloneHeaders(c.Headers),
	}
	if len(c.Categories) > 0 {
		o.thresholds = make(map[string]float64, len(c.Categories))
		for k, v := range c.Categories {
			if k == "" || v < 0 || v > 1 {
				return nil, errors.New("openai_moderation.categories 的阈值必须在 0 到 1 之间")
			}
			o.thresholds[k] = v
		}
	}
	return o, nil
}

func (o *openAIModeration) check(ctx context.Context, _, text string, _ bool) (remoteResult, error) {
	body := map[string]any{"input": text}
	if o.model != "" {
		body["model"] = o.model
	}
	b, err := json.Marshal(body)
	if err != nil {
		return remoteResult{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.url, bytes.NewReader(b))
	if err != nil {
		return remoteResult{}, errors.New("openai_moderation: invalid request")
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range o.headers {
		req.Header.Set(k, v)
	}
	if o.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+o.apiKey)
	}
	raw, err := o.do(req)
	if err != nil {
		return remoteResult{}, err
	}
	var out struct {
		Results []struct {
			Flagged    *bool              `json:"flagged"`
			Categories map[string]bool    `json:"categories"`
			Scores     map[string]float64 `json:"category_scores"`
		} `json:"results"`
	}
	if err := json.Unmarshal(raw, &out); err != nil || len(out.Results) == 0 {
		return remoteResult{}, errors.New("openai_moderation: malformed response")
	}
	var res remoteResult
	for _, r := range out.Results {
		if o.thresholds != nil {
			for name, th := range o.thresholds {
				if s, ok := r.Scores[name]; ok && s >= th {
					res.flagged = true
					res.categories = append(res.categories, name)
				}
			}
			continue
		}
		if r.Flagged == nil {
			return remoteResult{}, errors.New("openai_moderation: malformed response")
		}
		if *r.Flagged {
			res.flagged = true
			for name, on := range r.Categories {
				if on {
					res.categories = append(res.categories, name)
				}
			}
		}
	}
	sort.Strings(res.categories)
	return res, nil
}

func (o *openAIModeration) blockMessage(stage string) string {
	subject := "请求内容"
	if stage == stageOutput {
		subject = "模型输出"
	}
	return subject + "触发了内容审核策略, 已被拦截 (Violated OpenAI moderation policy)"
}
