package provider

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"stllm/internal/core"
)

// ---------------------------------------------------------------------------------------------
// Detection tables. This is the single place to extend when a provider words an error differently.
// ---------------------------------------------------------------------------------------------

// contextWindowCodes are upstream error code/type values (lower-cased) meaning "prompt too long".
var contextWindowCodes = map[string]struct{}{
	"context_length_exceeded":       {},
	"context_window_exceeded":       {},
	"model_context_window_exceeded": {},
	"string_above_max_length":       {},
}

// contextWindowRe matches upstream messages meaning "prompt too long". Only consulted for
// 400/413/422 responses so that TPM rate-limit messages ("too many tokens per minute") never match.
var contextWindowRe = regexp.MustCompile(`(?i)` + strings.Join([]string{
	`maximum context length`, // OpenAI, vLLM, DeepSeek, Moonshot
	`context[ _-]?length`,
	`context[ _-]?window`,
	`too many tokens`,
	`prompt is too long`, // Anthropic
	`input is too long`,
	`input (length )?too long`,
	`exceeds? the model'?s max`,
	`exceeds? (the )?max(imum)? (input|context|prompt) (length|tokens?)`,
	`range of input length`, // DashScope: "Range of input length should be [1, 30720]"
	`maximum prompt length`,
	`max_prompt_tokens`,
	`input token count.{0,40}exceeds`, // Gemini
	`reduce the length of`,
	`输入过长`,
	`超出最大长度`,
	`上下文长度`,
	`输入.{0,8}(太长|超长|超限)`,
	`超(过|出).{0,12}(最大|上限|限制).{0,12}(长度|tokens?|字符)`,
	`(长度|tokens?).{0,8}超(过|出).{0,8}(限制|上限|最大)`,
}, "|"))

// contentPolicyCodeRe matches upstream error code/type values meaning "blocked by moderation":
// content_filter (OpenAI/Azure), content_policy_violation, data_inspection_failed /
// DataInspectionFailed (DashScope), ResponsibleAIPolicyViolation (Azure inner error),
// *Sensitive* / *Risk* (Volcengine, Hunyuan, Qianfan ...).
var contentPolicyCodeRe = regexp.MustCompile(`(?i)content_?filter|content_?policy|data_?inspection|sensitive|risk|responsibleai|prohibited_content|moderation_blocked`)

// contentPolicyNumericCodes are numeric codes meaning "blocked by moderation" for any provider.
var contentPolicyNumericCodes = map[string]struct{}{
	"1301": {}, // Zhipu: 系统检测到输入或生成内容可能包含不安全或敏感内容
}

// contentPolicyProviderCodes are numeric codes that are only unambiguous for one provider preset.
var contentPolicyProviderCodes = map[string]map[string]struct{}{
	"minimax": {"1026": {}, "1027": {}},                // input / output sensitive
	"spark":   {"10013": {}, "10014": {}, "10019": {}}, // input / output / session audit
}

// contentPolicyRe matches upstream messages meaning "blocked by moderation". Only consulted for
// 400/422/451 responses.
var contentPolicyRe = regexp.MustCompile(`(?i)` + strings.Join([]string{
	`content management policy`, // Azure
	`content[ _-]?policy`,
	`content[ _-]?filter`,
	`inappropriate content`, // DashScope
	`data[ _]?inspection`,
	`\bsensitive\b`,
	`unsafe content`,
	`safety system`,       // OpenAI images
	`content exists risk`, // DeepSeek
	`high risk`,           // Moonshot
	`violat(es?|ed|ing|ion of).{0,40}(polic|guideline)`,
	`敏感`,
	`违规`,
	`内容安全`,
	`不安全`,
	`安全审核`,
	`审核未通过`,
	`内容审查`,
	`内容风险|风险内容`,
	`涉黄|涉政|涉恐`,
}, "|"))

// caseSensitiveRe removes the one common false positive of `\bsensitive\b`.
var caseSensitiveRe = regexp.MustCompile(`(?i)case[- ]sensitive`)

const maxUpstreamMessageBytes = 2048

// ClassifyError maps an upstream non-2xx response to *core.Error (Upstream=true).
func ClassifyError(provider string, status int, header http.Header, body []byte) *core.Error {
	f := parseErrorBody(body)
	msg := f.msg
	if msg == "" {
		msg = rawText(body)
	}
	if msg == "" {
		msg = "上游返回 HTTP " + strconv.Itoa(status)
	}
	msg = truncateUTF8(msg, maxUpstreamMessageBytes)

	outStatus := status
	if status == 529 { // Anthropic "overloaded"
		outStatus = http.StatusServiceUnavailable
	}
	var code string
	switch {
	case isContextWindow(status, f, msg):
		outStatus, code = http.StatusBadRequest, core.CodeContextWindow
	case isContentPolicy(provider, status, f, msg):
		outStatus, code = http.StatusBadRequest, core.CodeContentPolicy
	case status == http.StatusUnauthorized:
		code = core.CodeInvalidAPIKey
	case status == http.StatusForbidden:
		code = core.CodePermissionDenied
	case status == http.StatusNotFound:
		code = core.CodeModelNotFound
	case status == http.StatusRequestTimeout, status == http.StatusGatewayTimeout:
		code = core.CodeUpstreamTimeout
	case status == http.StatusTooManyRequests:
		code = core.CodeRateLimited
	default:
		code = core.CodeUpstreamError
	}
	e := core.NewError(outStatus, code, prefix(provider)+msg)
	e.Provider = provider
	e.Upstream = true
	e.RetryAfter = parseRetryAfter(header, time.Now())
	return e
}

func isContextWindow(status int, f errFields, msg string) bool {
	if status < 400 || status > 499 {
		return false
	}
	for _, c := range [...]string{f.code, f.typ, f.inner} {
		if _, ok := contextWindowCodes[strings.ToLower(c)]; ok {
			return true
		}
	}
	switch status {
	case http.StatusBadRequest, http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity:
		return contextWindowRe.MatchString(msg)
	}
	return false
}

func isContentPolicy(provider string, status int, f errFields, msg string) bool {
	switch status {
	case http.StatusUnauthorized, http.StatusNotFound, http.StatusTooManyRequests:
		return false
	}
	if status < 400 || status > 499 {
		return false
	}
	for _, c := range [...]string{f.code, f.typ, f.inner} {
		if c == "" {
			continue
		}
		if _, ok := contentPolicyNumericCodes[c]; ok {
			return true
		}
		if _, ok := contentPolicyProviderCodes[provider][c]; ok {
			return true
		}
		if contentPolicyCodeRe.MatchString(c) && !caseSensitiveRe.MatchString(c) {
			return true
		}
	}
	switch status {
	case http.StatusBadRequest, http.StatusUnprocessableEntity, http.StatusUnavailableForLegalReasons:
		if contentPolicyRe.MatchString(msg) {
			if !caseSensitiveRe.MatchString(msg) {
				return true
			}
			return contentPolicyRe.MatchString(caseSensitiveRe.ReplaceAllString(msg, ""))
		}
	}
	return false
}

// errFields is what we extract from an upstream error document.
type errFields struct {
	msg, code, typ, inner string
}

// errDoc covers the error shapes seen in the wild (field matching is case-insensitive):
//
//	OpenAI      {"error":{"message","type","code"}}
//	Azure       {"error":{"code","message","innererror":{"code"}}}
//	Anthropic   {"type":"error","error":{"type","message"}}
//	DashScope   {"code":"DataInspectionFailed","message":"...","request_id":"..."}
//	Baidu       {"error_code":17,"error_msg":"..."}
//	MiniMax     {"base_resp":{"status_code":1004,"status_msg":"..."}}
//	Spark       {"header":{"code":10013,"message":"..."}}
//	vLLM        {"object":"error","message":"...","type":"BadRequestError","code":400}
//	FastAPI     {"detail":"..."}            Spring {"error":"Bad Request","message":"..."}
//	Gemini      [{"error":{"code":400,"message":"...","status":"INVALID_ARGUMENT"}}]
type errDoc struct {
	Error        json.RawMessage `json:"error"`
	Message      json.RawMessage `json:"message"`
	Msg          json.RawMessage `json:"msg"`
	ErrorMsg     json.RawMessage `json:"error_msg"`
	ErrMsg       json.RawMessage `json:"errmsg"`
	ErrorMessage json.RawMessage `json:"error_message"`
	ErrorDesc    json.RawMessage `json:"error_description"`
	Detail       json.RawMessage `json:"detail"`
	Code         json.RawMessage `json:"code"`
	ErrorCode    json.RawMessage `json:"error_code"`
	Type         json.RawMessage `json:"type"`
	InnerError   *struct {
		Code json.RawMessage `json:"code"`
	} `json:"innererror"`
	BaseResp *struct {
		StatusCode json.RawMessage `json:"status_code"`
		StatusMsg  json.RawMessage `json:"status_msg"`
	} `json:"base_resp"`
	Header *struct {
		Code    json.RawMessage `json:"code"`
		Message json.RawMessage `json:"message"`
	} `json:"header"`
}

func parseErrorBody(body []byte) errFields {
	body = bytes.TrimSpace(bytes.TrimPrefix(body, []byte("\xef\xbb\xbf")))
	if len(body) == 0 {
		return errFields{}
	}
	if body[0] == '[' {
		var arr []json.RawMessage
		if json.Unmarshal(body, &arr) != nil || len(arr) == 0 {
			return errFields{}
		}
		body = bytes.TrimSpace(arr[0])
	}
	return parseErrorObject(body, 0)
}

func parseErrorObject(body []byte, depth int) errFields {
	if len(body) == 0 || body[0] != '{' || depth > 2 {
		return errFields{}
	}
	var d errDoc
	if json.Unmarshal(body, &d) != nil {
		return errFields{}
	}
	var f errFields
	f.msg = firstScalar(d.Message, d.Msg, d.ErrorMsg, d.ErrMsg, d.ErrorMessage, d.ErrorDesc)
	f.code = firstScalar(d.Code, d.ErrorCode)
	f.typ = scalar(d.Type)
	if d.InnerError != nil {
		f.inner = scalar(d.InnerError.Code)
	}
	if d.BaseResp != nil {
		if f.msg == "" {
			f.msg = scalar(d.BaseResp.StatusMsg)
		}
		if f.code == "" {
			f.code = scalar(d.BaseResp.StatusCode)
		}
	}
	if d.Header != nil {
		if f.msg == "" {
			f.msg = scalar(d.Header.Message)
		}
		if f.code == "" {
			f.code = scalar(d.Header.Code)
		}
	}
	if e := bytes.TrimSpace(d.Error); len(e) > 0 {
		switch e[0] {
		case '{':
			in := parseErrorObject(e, depth+1)
			if in.msg != "" {
				f.msg = in.msg
			}
			if in.code != "" {
				f.code = in.code
			}
			if in.typ != "" || f.typ == "error" {
				f.typ = in.typ
			}
			if in.inner != "" {
				f.inner = in.inner
			}
		case '"':
			if s := scalar(e); f.msg == "" {
				f.msg = s
			} else if f.typ == "" {
				f.typ = s
			}
		}
	}
	if f.msg == "" && len(d.Detail) > 0 {
		if f.msg = scalar(d.Detail); f.msg == "" {
			f.msg = string(bytes.TrimSpace(d.Detail)) // FastAPI validation list
			if f.msg == "null" {
				f.msg = ""
			}
		}
	}
	f.msg = strings.TrimSpace(f.msg)
	return f
}

func firstScalar(raws ...json.RawMessage) string {
	for _, r := range raws {
		if s := scalar(r); s != "" {
			return s
		}
	}
	return ""
}

// scalar renders a JSON string/number/bool as text; objects, arrays and null yield "".
func scalar(raw json.RawMessage) string {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return ""
	}
	switch raw[0] {
	case '"':
		var s string
		if json.Unmarshal(raw, &s) != nil {
			return ""
		}
		return strings.TrimSpace(s)
	case '{', '[', 'n':
		return ""
	}
	return string(raw)
}

// rawText is the fallback message for non-JSON bodies (HTML error pages, plain text).
func rawText(body []byte) string {
	s := strings.Join(strings.Fields(strings.ToValidUTF8(string(body), "")), " ")
	return truncateUTF8(s, 512)
}

func truncateUTF8(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

const maxRetryAfter = 24 * time.Hour

// parseRetryAfter understands `retry-after-ms` (milliseconds, takes precedence) and
// `Retry-After` (delta-seconds or HTTP date).
func parseRetryAfter(h http.Header, now time.Time) time.Duration {
	if h == nil {
		return 0
	}
	clamp := func(d time.Duration) time.Duration {
		if d <= 0 {
			return 0
		}
		if d > maxRetryAfter {
			return maxRetryAfter
		}
		return d
	}
	if v := strings.TrimSpace(h.Get("Retry-After-Ms")); v != "" {
		if ms, err := strconv.ParseFloat(v, 64); err == nil && !math.IsNaN(ms) && ms > 0 {
			if ms > float64(maxRetryAfter/time.Millisecond) {
				return maxRetryAfter
			}
			return clamp(time.Duration(ms * float64(time.Millisecond)))
		}
	}
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return 0
	}
	if sec, err := strconv.ParseFloat(v, 64); err == nil {
		if math.IsNaN(sec) || sec <= 0 {
			return 0
		}
		if sec > maxRetryAfter.Seconds() {
			return maxRetryAfter
		}
		return clamp(time.Duration(sec * float64(time.Second)))
	}
	if t, err := http.ParseTime(v); err == nil {
		return clamp(t.Sub(now))
	}
	return 0
}

// ---- transport-level errors ----

func prefix(provider string) string {
	if provider == "" {
		return ""
	}
	return "[" + provider + "] "
}

// ctxError converts the *client* context error: cancellation → 499 (not an upstream fault),
// deadline → 504.
func ctxError(provider string, ctxErr error) *core.Error {
	if errors.Is(ctxErr, context.DeadlineExceeded) {
		return timeoutError(provider, "请求超时", context.DeadlineExceeded)
	}
	e := core.NewError(StatusClientClosed, core.CodeInvalidRequest, "客户端已取消请求")
	e.Provider = provider
	e.Upstream = false
	e.Cause = context.Canceled
	return e
}

func timeoutError(provider, msg string, cause error) *core.Error {
	e := core.NewError(http.StatusGatewayTimeout, core.CodeUpstreamTimeout, prefix(provider)+msg)
	e.Provider = provider
	e.Upstream = true
	e.Cause = cause
	return e
}

const (
	phaseConnect = iota // dial, TLS, request write, waiting for headers
	phaseBody           // reading a non-stream body
	phaseStream         // reading an SSE stream
)

// transportError classifies a failed round trip / body read. The message is a fixed Chinese
// category (no addresses, URLs or credentials); the detail lives in Cause for logs only.
func transportError(ctx context.Context, dep *core.Deployment, timedOut bool, err error, phase int) *core.Error {
	return classifyTransport(ctx, dep.Provider, dep.APIKey, timedOut, err, phase)
}

func classifyTransport(ctx context.Context, provider, secret string, timedOut bool, err error, phase int) *core.Error {
	if ctx != nil {
		if ce := ctx.Err(); ce != nil {
			return ctxError(provider, ce)
		}
	}
	cause := redactErr(err, secret)
	var ne net.Error
	if timedOut || errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		msg := "上游响应超时"
		switch {
		case !timedOut && phase == phaseConnect:
			msg = "连接上游超时"
		case phase == phaseStream:
			msg = "上游流式响应超时"
		}
		return timeoutError(provider, msg, cause)
	}
	if errors.Is(err, context.Canceled) && ctx == nil {
		// No parent context to consult (exported NewSSEStream): a canceled read is the client going away.
		return ctxError(provider, context.Canceled)
	}
	msg := "上游请求失败"
	var dnsErr *net.DNSError
	var certErr *tls.CertificateVerificationError
	var unkAuth x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	var recErr tls.RecordHeaderError
	switch {
	case phase == phaseStream:
		msg = "上游流式响应中断"
	case phase == phaseBody:
		msg = "读取上游响应失败"
	case errors.As(err, &dnsErr):
		msg = "上游域名解析失败"
	case errors.As(err, &certErr), errors.As(err, &unkAuth), errors.As(err, &hostErr), errors.As(err, &recErr),
		strings.Contains(err.Error(), "tls: "), strings.Contains(err.Error(), "x509: "):
		msg = "上游 TLS 握手失败"
	case errors.Is(err, syscall.ECONNREFUSED):
		msg = "上游拒绝连接"
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, syscall.EPIPE):
		msg = "上游连接被中断"
	case strings.Contains(err.Error(), "proxyconnect"), strings.Contains(err.Error(), "socks connect"):
		msg = "出站代理连接失败"
	}
	e := core.NewError(http.StatusBadGateway, core.CodeUpstreamError, prefix(provider)+msg)
	e.Provider = provider
	e.Upstream = true
	e.Transport = phase == phaseConnect
	e.Cause = cause
	return e
}

// redact removes a secret from text (defence in depth: upstreams sometimes echo credentials).
func redact(s, secret string) string {
	if len(secret) < 4 || !strings.Contains(s, secret) {
		return s
	}
	return strings.ReplaceAll(s, secret, "***")
}

type redactedError struct {
	msg string
	err error
}

func (r *redactedError) Error() string { return r.msg }
func (r *redactedError) Unwrap() error { return r.err }

func redactErr(err error, secret string) error {
	if err == nil {
		return nil
	}
	if msg := err.Error(); len(secret) >= 4 && strings.Contains(msg, secret) {
		return &redactedError{msg: strings.ReplaceAll(msg, secret, "***"), err: err}
	}
	return err
}
