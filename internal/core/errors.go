// Package core holds the shared types and interfaces every other package builds on.
// It must not import any other internal package.
package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
)

// Error codes used across the gateway (Error.Code).
const (
	CodeInvalidRequest   = "invalid_request_error"
	CodeInvalidAPIKey    = "invalid_api_key"
	CodeKeyBlocked       = "key_blocked"
	CodeKeyExpired       = "key_expired"
	CodeTokenExpired     = "token_expired" // an authentic JWT / console session past its expiry (not a guessing attempt)
	CodePermissionDenied = "permission_denied"
	CodeModelNotFound    = "model_not_found"
	CodeModelNotAllowed  = "model_not_allowed"
	CodeRateLimited      = "rate_limit_exceeded"
	CodeBudgetExceeded   = "budget_exceeded"
	CodeContentPolicy    = "content_policy_violation"
	CodeContextWindow    = "context_length_exceeded"
	CodeUpstreamError    = "upstream_error"
	CodeUpstreamTimeout  = "upstream_timeout"
	CodeNoDeployment     = "no_available_deployment"
	CodeDataResidency    = "data_residency_violation"
	CodeInternal         = "internal_error"
	CodeNotFound         = "not_found"
	CodeConflict         = "conflict"
	CodeBodyTooLarge     = "request_too_large"
)

// Error is the single error type that crosses package boundaries on the request path.
// Status is the HTTP status returned to the client (or received from the upstream).
type Error struct {
	Status     int           // HTTP status
	Type       string        // OpenAI-style error type, e.g. "invalid_request_error", "rate_limit_error"
	Code       string        // one of the Code* constants
	Message    string        // human readable, Chinese preferred for gateway-originated errors
	Param      string        // optional offending parameter
	Provider   string        // set when the error came from an upstream provider
	RetryAfter time.Duration // optional hint (rate limits, cooldowns)
	Upstream   bool          // true when produced by an upstream response/transport failure
	// Transport is true when the upstream could not be reached or the connection broke before any HTTP response
	// arrived (as opposed to an error status the upstream itself answered). See router.connect_error_status.
	Transport bool
	Cause     error // wrapped cause, never shown to clients
	// Limit describes the rate limit that was hit (set by the rate limiter on its 429s, nil otherwise).
	Limit *LimitInfo
}

// LimitInfo identifies a rate limit that rejected a request. It never carries the scope's id (a key hash,
// a team id): only its kind.
type LimitInfo struct {
	Scope     string // "api_key" | "team" | "user" | "organization" | "model" | "global" | "caller"
	Type      string // "requests" | "tokens" | "parallel_requests"
	Limit     int64  // the configured limit
	Remaining int64  // what is left in the current window (0 when the limit is exhausted)
}

func (e *Error) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("%s (%d %s): %v", e.Message, e.Status, e.Code, e.Cause)
	}
	return fmt.Sprintf("%s (%d %s)", e.Message, e.Status, e.Code)
}

func (e *Error) Unwrap() error { return e.Cause }

// NewError builds an Error; Type is derived from the status.
func NewError(status int, code, msg string) *Error {
	return &Error{Status: status, Type: typeForStatus(status), Code: code, Message: msg}
}

func typeForStatus(status int) string {
	switch {
	case status == http.StatusUnauthorized:
		return "authentication_error"
	case status == http.StatusForbidden:
		return "permission_error"
	case status == http.StatusNotFound:
		return "not_found_error"
	case status == http.StatusTooManyRequests:
		return "rate_limit_error"
	case status == http.StatusRequestTimeout || status == http.StatusGatewayTimeout:
		return "timeout_error"
	case status >= 500:
		return "api_error"
	default:
		return "invalid_request_error"
	}
}

func ErrBadRequest(msg string) *Error {
	return NewError(http.StatusBadRequest, CodeInvalidRequest, msg)
}
func ErrUnauthorized(msg string) *Error {
	return NewError(http.StatusUnauthorized, CodeInvalidAPIKey, msg)
}
func ErrForbidden(code, msg string) *Error { return NewError(http.StatusForbidden, code, msg) }
func ErrNotFound(msg string) *Error        { return NewError(http.StatusNotFound, CodeNotFound, msg) }
func ErrRateLimited(msg string, retryAfter time.Duration) *Error {
	e := NewError(http.StatusTooManyRequests, CodeRateLimited, msg)
	e.RetryAfter = retryAfter
	return e
}

// ErrBudget uses 400 (like LiteLLM) so SDKs do not auto-retry an exhausted budget the way they retry 429s.
func ErrBudget(msg string) *Error {
	e := NewError(http.StatusBadRequest, CodeBudgetExceeded, msg)
	e.Type = "budget_exceeded"
	return e
}
func ErrInternal(msg string, cause error) *Error {
	e := NewError(http.StatusInternalServerError, CodeInternal, msg)
	e.Cause = cause
	return e
}

// AsError converts any error into *Error (500 internal when it is not one already).
func AsError(err error) *Error {
	if err == nil {
		return nil
	}
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	return ErrInternal("网关内部错误", err)
}

// ErrStoreNotFound is returned by Store getters when the row does not exist.
var ErrStoreNotFound = errors.New("store: not found")

// OpenAIBody renders the error in OpenAI wire format.
func (e *Error) OpenAIBody() []byte {
	b, _ := json.Marshal(map[string]any{"error": map[string]any{
		"message": e.Message, "type": e.Type, "code": e.Code, "param": nilIfEmpty(e.Param),
	}})
	return b
}

// AnthropicBody renders the error in Anthropic wire format.
func (e *Error) AnthropicBody() []byte {
	t := e.Type
	switch e.Status {
	case http.StatusTooManyRequests:
		t = "rate_limit_error"
	case http.StatusServiceUnavailable, 529:
		t = "overloaded_error"
	}
	b, _ := json.Marshal(map[string]any{"type": "error", "error": map[string]any{"type": t, "message": e.Message}})
	return b
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}
