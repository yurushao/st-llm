package provider

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"time"

	"stllm/internal/core"
)

// Error vocabularies of Google (google.rpc.Status) and AWS (x-amzn-ErrorType), mapped onto the gateway's
// classes so that retries, cooldowns and the context-window / content-policy fallbacks behave like they do for
// OpenAI-compatible upstreams.

// googleErrorDoc is {"error": {"code": 429, "message": "...", "status": "RESOURCE_EXHAUSTED", "details": [...]}}
// (https://cloud.google.com/apis/design/errors); streamGenerateContent without alt=sse wraps it in an array.
type googleErrorDoc struct {
	Error struct {
		Status  string `json:"status"`
		Message string `json:"message"`
		Details []struct {
			Type       string `json:"@type"`
			Reason     string `json:"reason"`
			RetryDelay string `json:"retryDelay"`
		} `json:"details"`
	} `json:"error"`
}

func parseGoogleError(body []byte) (googleErrorDoc, bool) {
	var doc googleErrorDoc
	body = []byte(strings.TrimSpace(string(body)))
	if len(body) > 0 && body[0] == '[' {
		var arr []json.RawMessage
		if json.Unmarshal(body, &arr) != nil || len(arr) == 0 {
			return doc, false
		}
		body = arr[0]
	}
	if json.Unmarshal(body, &doc) != nil {
		return doc, false
	}
	return doc, doc.Error.Status != "" || doc.Error.Message != "" || len(doc.Error.Details) > 0
}

var googleKeyRe = regexp.MustCompile(`(?i)api key (not valid|expired|not found)|api[_ ]key[_ ]invalid|invalid authentication credentials`)

// googleClassify refines ClassifyError's result for Gemini API / Vertex AI responses.
func googleClassify(ce *core.Error, status int, _ http.Header, body []byte) *core.Error {
	doc, ok := parseGoogleError(body)
	if !ok {
		return ce
	}
	reason := ""
	for _, d := range doc.Error.Details {
		if d.Reason != "" && reason == "" {
			reason = d.Reason
		}
		// google.rpc.RetryInfo carries the server's back-off ("34s", "1.5s") when no Retry-After header does.
		if d.RetryDelay != "" && ce.RetryAfter == 0 {
			if dur, err := time.ParseDuration(d.RetryDelay); err == nil && dur > 0 {
				ce.RetryAfter = min(dur, maxRetryAfter)
			}
		}
	}
	if ce.Code == core.CodeContextWindow || ce.Code == core.CodeContentPolicy {
		return ce
	}
	st := strings.ToUpper(doc.Error.Status)
	switch {
	// The Gemini API answers a bad key with 400 INVALID_ARGUMENT + reason API_KEY_INVALID: an authentication
	// failure of the deployment, not a bad request of the caller.
	case st == "UNAUTHENTICATED", reason == "API_KEY_INVALID", reason == "API_KEY_EXPIRED", reason == "ACCESS_TOKEN_EXPIRED",
		status == http.StatusBadRequest && googleKeyRe.MatchString(doc.Error.Message):
		reclass(ce, http.StatusUnauthorized, core.CodeInvalidAPIKey)
	case st == "RESOURCE_EXHAUSTED":
		reclass(ce, http.StatusTooManyRequests, core.CodeRateLimited)
	case st == "PERMISSION_DENIED":
		reclass(ce, http.StatusForbidden, core.CodePermissionDenied)
	case st == "DEADLINE_EXCEEDED":
		reclass(ce, http.StatusGatewayTimeout, core.CodeUpstreamTimeout)
	case st == "UNAVAILABLE" && status < 500:
		reclass(ce, http.StatusServiceUnavailable, core.CodeUpstreamError)
	}
	return ce
}

// awsContextRe matches Bedrock's wordings of "prompt too long" that the shared table does not know.
var awsContextRe = regexp.MustCompile(`(?i)too many input tokens|input is too long|prompt is too long|exceeds? (the )?(model'?s? )?(maximum )?context|max(imum)? context length|input length and .max_tokens. exceed|too many total text bytes|expected maxLength`)

// awsErrorType extracts the exception name from x-amzn-ErrorType ("ThrottlingException:http://internal.amazon.com/...")
// or the body's "__type" ("com.amazon.coral.service#ThrottlingException").
func awsErrorType(h http.Header, body []byte) string {
	t := h.Get("X-Amzn-Errortype")
	if t == "" {
		var doc struct {
			Type string `json:"__type"`
		}
		if json.Unmarshal(body, &doc) == nil {
			t = doc.Type
		}
	}
	if i := strings.IndexByte(t, ':'); i >= 0 {
		t = t[:i]
	}
	if i := strings.LastIndexByte(t, '#'); i >= 0 {
		t = t[i+1:]
	}
	return strings.ToLower(strings.TrimSpace(t))
}

// awsClassify refines ClassifyError's result with the AWS exception name
// (https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_Converse.html#API_runtime_Converse_Errors).
func awsClassify(provider string, secrets []string) func(*core.Error, int, http.Header, []byte) *core.Error {
	return func(ce *core.Error, status int, h http.Header, body []byte) *core.Error {
		for _, s := range secrets {
			ce.Message = redact(ce.Message, s)
		}
		if ce.Code == core.CodeContextWindow || ce.Code == core.CodeContentPolicy {
			return ce
		}
		switch awsErrorType(h, body) {
		case "throttlingexception", "toomanyrequestsexception", "servicequotaexceededexception", "modelnotreadyexception":
			reclass(ce, http.StatusTooManyRequests, core.CodeRateLimited)
		case "modeltimeoutexception":
			reclass(ce, http.StatusGatewayTimeout, core.CodeUpstreamTimeout)
		case "modelerrorexception", "modelstreamerrorexception":
			reclass(ce, http.StatusBadGateway, core.CodeUpstreamError)
		case "unrecognizedclientexception", "invalidsignatureexception", "expiredtokenexception", "expiredtoken",
			"missingauthenticationtokenexception", "invalidclienttokenid", "incompletesignatureexception", "signaturedoesnotmatch":
			reclass(ce, http.StatusUnauthorized, core.CodeInvalidAPIKey)
		case "accessdeniedexception":
			reclass(ce, http.StatusForbidden, core.CodePermissionDenied)
		case "validationexception":
			if awsContextRe.MatchString(ce.Message) {
				reclass(ce, http.StatusBadRequest, core.CodeContextWindow)
			}
		}
		return ce
	}
}

// reclass changes the class of an error, keeping Type consistent with the new status.
func reclass(ce *core.Error, status int, code string) {
	ce.Status, ce.Code, ce.Type = status, code, core.NewError(status, code, "").Type
}
