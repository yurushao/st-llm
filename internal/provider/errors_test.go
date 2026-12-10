package provider

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"stllm/internal/core"
)

func TestClassifyError(t *testing.T) {
	cases := []struct {
		name     string
		provider string
		status   int
		body     string
		wantSt   int
		wantCode string
		wantMsg  string // substring
	}{
		{"openai 401", "openai", 401, `{"error":{"message":"Incorrect API key provided","type":"invalid_request_error","code":"invalid_api_key"}}`, 401, core.CodeInvalidAPIKey, "[openai] Incorrect API key provided"},
		{"openai 403", "openai", 403, `{"error":{"message":"Country not supported","type":"request_forbidden","code":"unsupported_country_region_territory"}}`, 403, core.CodePermissionDenied, "Country not supported"},
		{"openai 404", "openai", 404, `{"error":{"message":"The model gpt-9 does not exist","type":"invalid_request_error","code":"model_not_found"}}`, 404, core.CodeModelNotFound, "gpt-9"},
		{"openai 429", "openai", 429, `{"error":{"message":"Rate limit reached: too many tokens per minute","type":"tokens","code":"rate_limit_exceeded"}}`, 429, core.CodeRateLimited, "Rate limit"},
		{"openai 500", "openai", 500, `{"error":{"message":"The server had an error","type":"server_error","code":null}}`, 500, core.CodeUpstreamError, "server had an error"},
		{"openai ctx code", "openai", 400, `{"error":{"message":"This model's maximum context length is 8192 tokens.","type":"invalid_request_error","param":"messages","code":"context_length_exceeded"}}`, 400, core.CodeContextWindow, "maximum context length"},
		{"ctx code only", "custom", 422, `{"error":{"message":"bad","code":"context_length_exceeded"}}`, 400, core.CodeContextWindow, "bad"},
		{"plain 400", "openai", 400, `{"error":{"message":"Invalid value for 'temperature'","type":"invalid_request_error"}}`, 400, core.CodeUpstreamError, "temperature"},
		{"case sensitive is not moderation", "openai", 400, `{"error":{"message":"Parameter names are case-sensitive"}}`, 400, core.CodeUpstreamError, "case-sensitive"},
		{"anthropic 529", "anthropic", 529, `{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`, 503, core.CodeUpstreamError, "[anthropic] Overloaded"},
		{"anthropic ctx", "anthropic", 400, `{"type":"error","error":{"type":"invalid_request_error","message":"prompt is too long: 250000 tokens > 200000 maximum"}}`, 400, core.CodeContextWindow, "prompt is too long"},
		{"anthropic 401", "anthropic", 401, `{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key"}}`, 401, core.CodeInvalidAPIKey, "invalid x-api-key"},
		{"azure content filter", "azure", 400, `{"error":{"code":"content_filter","message":"The response was filtered due to the prompt triggering Azure OpenAI's content management policy.","innererror":{"code":"ResponsibleAIPolicyViolation"}}}`, 400, core.CodeContentPolicy, "content management policy"},
		{"azure inner only", "azure", 400, `{"error":{"code":"BadRequest","message":"blocked","innererror":{"code":"ResponsibleAIPolicyViolation"}}}`, 400, core.CodeContentPolicy, "blocked"},
		{"openai policy code", "openai", 400, `{"error":{"message":"Your request was rejected as a result of our safety system.","type":"invalid_request_error","code":"content_policy_violation"}}`, 400, core.CodeContentPolicy, "safety system"},
		{"deepseek ctx", "deepseek", 400, `{"error":{"message":"This model's maximum context length is 65536 tokens. However, you requested 70000 tokens","type":"invalid_request_error","param":null,"code":"invalid_request_error"}}`, 400, core.CodeContextWindow, "[deepseek] This model's maximum"},
		{"deepseek risk", "deepseek", 400, `{"error":{"message":"Content Exists Risk","type":"invalid_request_error","param":null,"code":"invalid_request_error"}}`, 400, core.CodeContentPolicy, "Content Exists Risk"},
		{"dashscope ctx", "dashscope", 400, `{"error":{"message":"Range of input length should be [1, 30720]","type":"invalid_request_error","code":"invalid_parameter_error"}}`, 400, core.CodeContextWindow, "Range of input length"},
		{"dashscope inspection", "dashscope", 400, `{"error":{"code":"data_inspection_failed","message":"Input data may contain inappropriate content.","type":"data_inspection_failed"}}`, 400, core.CodeContentPolicy, "inappropriate content"},
		{"dashscope native", "dashscope", 400, `{"code":"DataInspectionFailed","message":"Output data may contain inappropriate content.","request_id":"x"}`, 400, core.CodeContentPolicy, "Output data"},
		{"dashscope native 401", "dashscope", 401, `{"code":"InvalidApiKey","message":"Invalid API-key provided.","request_id":"x"}`, 401, core.CodeInvalidAPIKey, "Invalid API-key"},
		{"dashscope max_tokens is not ctx", "dashscope", 400, `{"error":{"message":"Range of max_tokens should be [1, 8192]","code":"invalid_parameter_error"}}`, 400, core.CodeUpstreamError, "max_tokens"},
		{"zhipu 1301", "zhipu", 400, `{"error":{"code":"1301","message":"系统检测到输入或生成内容可能包含不安全或敏感内容，请您避免输入易产生敏感内容的提示语，感谢您的配合。"}}`, 400, core.CodeContentPolicy, "[zhipu] 系统检测到"},
		{"zhipu 1301 numeric", "custom", 400, `{"error":{"code":1301,"message":"blocked"}}`, 400, core.CodeContentPolicy, "blocked"},
		{"zhipu 1261 ctx", "zhipu", 400, `{"error":{"code":"1261","message":"Prompt 超长，输入过长"}}`, 400, core.CodeContextWindow, "输入过长"},
		{"zhipu 1302 rate", "zhipu", 429, `{"error":{"code":"1302","message":"您当前使用该API的并发数过高，请降低并发"}}`, 429, core.CodeRateLimited, "并发数过高"},
		{"baidu legacy", "qianfan", 429, `{"error_code":18,"error_msg":"Open api qps request limit reached"}`, 429, core.CodeRateLimited, "[qianfan] Open api qps"},
		{"baidu v2 chinese ctx", "qianfan", 400, `{"error":{"code":"invalid_argument","message":"请求内容超出最大长度限制","type":"invalid_request_error"}}`, 400, core.CodeContextWindow, "超出最大长度"},
		{"minimax base_resp", "minimax", 400, `{"base_resp":{"status_code":1027,"status_msg":"output new_sensitive"}}`, 400, core.CodeContentPolicy, "new_sensitive"},
		{"minimax provider code", "minimax", 400, `{"base_resp":{"status_code":1026,"status_msg":"blocked"}}`, 400, core.CodeContentPolicy, "blocked"},
		{"provider code is scoped", "custom", 400, `{"base_resp":{"status_code":1026,"status_msg":"blocked"}}`, 400, core.CodeUpstreamError, "blocked"},
		{"spark header", "spark", 400, `{"header":{"code":10013,"message":"input content audit failed"}}`, 400, core.CodeContentPolicy, "audit failed"},
		{"volcengine sensitive code", "volcengine", 400, `{"error":{"code":"SensitiveContentDetected","message":"The request failed because the input text may contain sensitive information.","param":"","type":"BadRequest"}}`, 400, core.CodeContentPolicy, "sensitive information"},
		{"hunyuan chinese policy", "hunyuan", 400, `{"error":{"message":"输入内容违规，请修改后重试","type":"invalid_request_error","code":"400"}}`, 400, core.CodeContentPolicy, "违规"},
		{"moonshot content filter", "moonshot", 400, `{"error":{"message":"The request was rejected because it was considered high risk","type":"content_filter"}}`, 400, core.CodeContentPolicy, "high risk"},
		{"chinese ctx", "custom", 400, `{"msg":"请求的上下文长度超过模型限制"}`, 400, core.CodeContextWindow, "上下文长度"},
		{"vllm ctx", "vllm", 400, `{"object":"error","message":"This model's maximum context length is 4096 tokens. However, you requested 5000 tokens.","type":"BadRequestError","param":null,"code":400}`, 400, core.CodeContextWindow, "maximum context length"},
		{"ollama string error", "ollama", 404, `{"error":"model 'llama9' not found"}`, 404, core.CodeModelNotFound, "[ollama] model 'llama9' not found"},
		{"spring error+message", "custom", 400, `{"error":"Bad Request","message":"field x missing"}`, 400, core.CodeUpstreamError, "field x missing"},
		{"fastapi detail", "xinference", 422, `{"detail":"Input is too long for this model"}`, 400, core.CodeContextWindow, "Input is too long"},
		{"fastapi detail list", "custom", 422, `{"detail":[{"loc":["body","model"],"msg":"field required"}]}`, 422, core.CodeUpstreamError, "field required"},
		{"gemini array", "gemini", 400, `[{"error":{"code":400,"message":"The input token count (40000) exceeds the maximum number of tokens allowed (32768).","status":"INVALID_ARGUMENT"}}]`, 400, core.CodeContextWindow, "input token count"},
		{"413 ctx", "custom", 413, `{"error":{"message":"too many tokens in request"}}`, 400, core.CodeContextWindow, "too many tokens"},
		{"408", "custom", 408, `{"message":"request timeout"}`, 408, core.CodeUpstreamTimeout, "request timeout"},
		{"504 html", "custom", 504, "<html>\n<body>\n<h1>504 Gateway Time-out</h1>\n</body></html>", 504, core.CodeUpstreamTimeout, "504 Gateway Time-out"},
		{"502 empty", "custom", 502, ``, 502, core.CodeUpstreamError, "[custom] 上游返回 HTTP 502"},
		{"503 text", "", 503, "upstream connect error", 503, core.CodeUpstreamError, "upstream connect error"},
		{"invalid json", "custom", 500, `{"error":`, 500, core.CodeUpstreamError, `{"error":`},
		{"401 never moderation", "custom", 401, `{"error":{"message":"sensitive key revoked","code":"content_filter"}}`, 401, core.CodeInvalidAPIKey, "revoked"},
		{"403 moderation code", "custom", 403, `{"error":{"message":"forbidden","code":"content_policy_violation"}}`, 400, core.CodeContentPolicy, "forbidden"},
		{"500 mention of context is not ctx", "custom", 500, `{"error":{"message":"failed to compute context length"}}`, 500, core.CodeUpstreamError, "context length"},
	}
	if len(cases) < 25 {
		t.Fatal("table too small")
	}
	for _, c := range cases {
		e := ClassifyError(c.provider, c.status, nil, []byte(c.body))
		if e.Status != c.wantSt || e.Code != c.wantCode || !strings.Contains(e.Message, c.wantMsg) {
			t.Errorf("%s: got status=%d code=%s msg=%q; want %d %s ~%q", c.name, e.Status, e.Code, e.Message, c.wantSt, c.wantCode, c.wantMsg)
		}
		if !e.Upstream || e.Provider != c.provider {
			t.Errorf("%s: upstream=%v provider=%q", c.name, e.Upstream, e.Provider)
		}
		if c.provider == "" && strings.HasPrefix(e.Message, "[") {
			t.Errorf("%s: unexpected prefix %q", c.name, e.Message)
		}
	}
}

func TestClassifyErrorTypeAndTruncation(t *testing.T) {
	e := ClassifyError("p", 429, nil, []byte(`{"error":{"message":"x"}}`))
	if e.Type != "rate_limit_error" {
		t.Errorf("type = %q", e.Type)
	}
	long := strings.Repeat("长", 5000)
	e = ClassifyError("p", 500, nil, []byte(`{"error":{"message":"`+long+`"}}`))
	if len(e.Message) > maxUpstreamMessageBytes+16 || !strings.HasSuffix(e.Message, "…") || !strings.Contains(e.Message, "长长") {
		t.Errorf("truncation: len=%d", len(e.Message))
	}
	e = ClassifyError("p", 500, nil, []byte(strings.Repeat("z", 5000)))
	if len(e.Message) > 600 {
		t.Errorf("raw truncation: len=%d", len(e.Message))
	}
}

func TestRetryAfter(t *testing.T) {
	now := time.Now()
	cases := []struct {
		h    map[string]string
		want time.Duration
		tol  time.Duration
	}{
		{nil, 0, 0},
		{map[string]string{"Retry-After": "5"}, 5 * time.Second, 0},
		{map[string]string{"Retry-After": "1.5"}, 1500 * time.Millisecond, 0},
		{map[string]string{"Retry-After": "0"}, 0, 0},
		{map[string]string{"Retry-After": "-3"}, 0, 0},
		{map[string]string{"Retry-After": "garbage"}, 0, 0},
		{map[string]string{"Retry-After": "999999999"}, 24 * time.Hour, 0},
		{map[string]string{"Retry-After": now.Add(30 * time.Second).UTC().Format(http.TimeFormat)}, 30 * time.Second, 2 * time.Second},
		{map[string]string{"Retry-After": now.Add(-30 * time.Second).UTC().Format(http.TimeFormat)}, 0, 0},
		{map[string]string{"retry-after-ms": "250"}, 250 * time.Millisecond, 0},
		{map[string]string{"retry-after-ms": "250.5", "Retry-After": "9"}, 250500 * time.Microsecond, 0},
		{map[string]string{"retry-after-ms": "bad", "Retry-After": "9"}, 9 * time.Second, 0},
	}
	for i, c := range cases {
		h := http.Header{}
		for k, v := range c.h {
			h.Set(k, v)
		}
		e := ClassifyError("p", 429, h, nil)
		d := e.RetryAfter - c.want
		if d < 0 {
			d = -d
		}
		if d > c.tol {
			t.Errorf("#%d %v: got %v want %v", i, c.h, e.RetryAfter, c.want)
		}
	}
}
