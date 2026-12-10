// Package convert translates between the OpenAI Chat Completions and Anthropic Messages wire
// formats (requests, non-stream responses and SSE streams), extracts token usage and offers
// text utilities used by guardrails, caching and token estimation.
//
// The package is pure: no I/O, no globals besides crypto/rand for id generation, standard library only.
// Request bodies are map[string]any decoded with json.Decoder.UseNumber(); inputs are never mutated.
package convert

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"

	"stllm/internal/core"
)

// toFloat reads a JSON number in any of the representations a decoded body may hold.
func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case int32:
		return float64(n), true
	}
	return 0, false
}

// toInt reads an integer-valued JSON number (floats are truncated).
func toInt(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return i, true
		}
		if f, err := n.Float64(); err == nil && f > -9e18 && f < 9e18 {
			return int64(f), true
		}
		return 0, false
	case float64:
		if n > -9e18 && n < 9e18 {
			return int64(n), true
		}
		return 0, false
	case float32:
		return int64(n), true
	case int:
		return int64(n), true
	case int64:
		return n, true
	case int32:
		return int64(n), true
	}
	return 0, false
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func asSlice(v any) []any {
	s, _ := v.([]any)
	return s
}

// deepCopy clones maps and slices recursively; scalars (immutable) are shared.
func deepCopy(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, e := range t {
			out[k] = deepCopy(e)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = deepCopy(e)
		}
		return out
	}
	return v
}

// toJSON marshals without HTML escaping. It returns nil on failure.
func toJSON(v any) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil
	}
	b := buf.Bytes()
	return b[:len(b)-1] // strip the newline Encode appends
}

// decodeObject parses a JSON object keeping numbers as json.Number.
func decodeObject(b []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if m == nil {
		return nil, errors.New("convert: JSON value is not an object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("convert: trailing data after JSON object")
	}
	return m, nil
}

// lenientUnmarshal decodes into a struct, tolerating fields of unexpected JSON types
// (the offending field is left at its zero value). Syntax errors are still reported.
func lenientUnmarshal(data []byte, v any) error {
	err := json.Unmarshal(data, v)
	if err == nil {
		return nil
	}
	var te *json.UnmarshalTypeError
	if errors.As(err, &te) {
		return nil
	}
	return err
}

// flexString accepts a JSON string and silently ignores any other JSON type (null, object, array, number).
type flexString string

func (f *flexString) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*f = flexString(s)
	}
	return nil
}

// flexArgs holds tool-call arguments: normally a JSON string fragment, but some providers send an object.
type flexArgs string

func (f *flexArgs) UnmarshalJSON(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	switch b[0] {
	case '"':
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*f = flexArgs(s)
	case '{':
		*f = flexArgs(b)
	}
	return nil
}

// num is a tolerant token counter: accepts integers, floats ("12.0") and null.
type num int64

func (n *num) UnmarshalJSON(b []byte) error {
	if len(b) == 0 || b[0] == 'n' {
		return nil
	}
	if v, err := strconv.ParseInt(string(b), 10, 64); err == nil {
		*n = num(v)
		return nil
	}
	if f, err := strconv.ParseFloat(string(b), 64); err == nil && f > -9e18 && f < 9e18 {
		*n = num(f)
	}
	return nil
}

func randHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// openAIID derives a chat completion id from an Anthropic message id (deterministic when src is non-empty).
func openAIID(src string) string {
	if src == "" {
		return "chatcmpl-" + randHex(12)
	}
	if strings.HasPrefix(src, "chatcmpl-") {
		return src
	}
	return "chatcmpl-" + strings.TrimPrefix(src, "msg_")
}

// anthropicID derives an Anthropic message id from an OpenAI completion id.
func anthropicID(src string) string {
	if src == "" {
		return "msg_" + randHex(12)
	}
	if strings.HasPrefix(src, "msg_") {
		return src
	}
	return "msg_" + strings.TrimPrefix(src, "chatcmpl-")
}

// sanitizeToolID maps a tool-call id onto the charset Anthropic accepts (^[a-zA-Z0-9_-]+$).
// The mapping is deterministic so tool_use ids and tool_result references stay consistent.
func sanitizeToolID(id string) string {
	ok := true
	for i := 0; i < len(id); i++ {
		if !toolIDChar(id[i]) {
			ok = false
			break
		}
	}
	if ok {
		return id
	}
	b := []byte(id)
	for i, c := range b {
		if !toolIDChar(c) {
			b[i] = '_'
		}
	}
	return string(b)
}

func toolIDChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}

// Finish-reason vocabularies.
func finishToOpenAI(stopReason string) string {
	switch stopReason {
	case "max_tokens", "model_context_window_exceeded":
		return "length"
	case "tool_use":
		return "tool_calls"
	case "refusal":
		return "content_filter"
	default: // end_turn, stop_sequence, pause_turn, unknown
		return "stop"
	}
}

func finishToAnthropic(finish string, hasToolCalls bool) string {
	switch finish {
	case "length":
		return "max_tokens"
	case "tool_calls", "function_call":
		return "tool_use"
	case "content_filter":
		return "refusal"
	}
	if hasToolCalls { // providers that report "stop" (or nothing) alongside tool calls
		return "tool_use"
	}
	return "end_turn"
}

// inBandError converts an error object carried inside a stream or response body into a *core.Error.
// Rate-limit and overload conditions keep their retryable statuses; everything else is a 502.
func inBandError(typ, code, msg string) *core.Error {
	status := 502
	errCode := core.CodeUpstreamError
	key := strings.ToLower(typ + " " + code)
	switch {
	case strings.Contains(key, "rate_limit") || strings.Contains(key, "429") || strings.Contains(key, "too_many_requests"):
		status, errCode = 429, core.CodeRateLimited
	case strings.Contains(key, "overloaded") || strings.Contains(key, "503") || strings.Contains(key, "529") || strings.Contains(key, "unavailable"):
		status = 503
	}
	if msg == "" {
		msg = "upstream reported an error"
		if typ != "" {
			msg += ": " + typ
		}
	}
	e := core.NewError(status, errCode, msg)
	e.Upstream = true
	return e
}

func badUpstream(msg string, cause error) *core.Error {
	e := core.NewError(502, core.CodeUpstreamError, msg)
	e.Upstream = true
	e.Cause = cause
	return e
}

// isAnthropic reports whether format is the Anthropic wire format; everything else (openai, azure) is OpenAI-shaped.
func isAnthropic(format string) bool { return format == core.FormatAnthropic }
