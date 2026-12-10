// Package mcp implements the Model Context Protocol pieces of the gateway that are independent of the HTTP
// server: JSON-RPC message types, protocol revisions, the upstream client (Streamable HTTP with fallback to
// the legacy HTTP+SSE transport, plus the stateless 2026-07-28 revision), the per-upstream session, tools
// cache and health state, and the signed session ids the gateway hands to its own clients.
//
// Two protocol eras are spoken:
//
//   - "legacy" revisions 2024-11-05 … 2025-11-25: an initialize handshake, an optional Mcp-Session-Id and
//     (from 2025-06-18) the MCP-Protocol-Version header;
//   - the "modern" stateless revision 2026-07-28: no handshake and no session, every request carries its
//     protocol version in params._meta and is mirrored in the Mcp-Method / Mcp-Name headers.
//
// stdio is deliberately absent: spawning processes on behalf of an admin API caller is a remote code
// execution primitive.
package mcp

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"
)

// Protocol revisions.
const (
	VersionModern       = "2026-07-28" // stateless revision
	VersionLatestLegacy = "2025-11-25" // newest revision with the initialize handshake
	VersionAssumed      = "2025-03-26" // what a server assumes when MCP-Protocol-Version is absent
)

// LegacyVersions are the handshake-era revisions the gateway speaks, newest first.
var LegacyVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

// IsLegacyVersion reports whether v is a supported handshake-era revision.
func IsLegacyVersion(v string) bool {
	for _, s := range LegacyVersions {
		if s == v {
			return true
		}
	}
	return false
}

// SupportedVersions lists every revision the gateway serves, newest first.
func SupportedVersions() []string {
	return append([]string{VersionModern}, LegacyVersions...)
}

// HTTP header names.
const (
	HeaderSessionID       = "Mcp-Session-Id"
	HeaderProtocolVersion = "Mcp-Protocol-Version" // canonical form of MCP-Protocol-Version
	HeaderMethod          = "Mcp-Method"
	HeaderName            = "Mcp-Name"
)

// _meta keys of the stateless revision.
const (
	MetaProtocolVersion    = "io.modelcontextprotocol/protocolVersion"
	MetaClientInfo         = "io.modelcontextprotocol/clientInfo"
	MetaClientCapabilities = "io.modelcontextprotocol/clientCapabilities"
	MetaServerInfo         = "io.modelcontextprotocol/serverInfo"
)

// JSON-RPC error codes.
const (
	CodeParseError         = -32700
	CodeInvalidRequest     = -32600
	CodeMethodNotFound     = -32601
	CodeInvalidParams      = -32602
	CodeInternalError      = -32603
	CodeHeaderMismatch     = -32020 // 2026-07-28: Mcp-* header missing or different from the body
	CodeMissingCapability  = -32021 // 2026-07-28: MissingRequiredClientCapability
	CodeUnsupportedVersion = -32022 // 2026-07-28: UnsupportedProtocolVersion
)

// Message is one JSON-RPC 2.0 message (request, notification or response).
type Message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// HasID reports whether the message carries a usable (non-null) id.
func (m *Message) HasID() bool {
	return len(m.ID) > 0 && !bytes.Equal(bytes.TrimSpace(m.ID), []byte("null"))
}

// IsRequest: method + id. IsNotification: method without id. IsResponse: no method.
func (m *Message) IsRequest() bool      { return m.Method != "" && m.HasID() }
func (m *Message) IsNotification() bool { return m.Method != "" && !m.HasID() }
func (m *Message) IsResponse() bool     { return m.Method == "" && (m.Result != nil || m.Error != nil) }

// ValidID reports whether id is a JSON string or integer, as MCP requires (never null, never fractional).
func ValidID(id json.RawMessage) bool {
	id = bytes.TrimSpace(id)
	if len(id) == 0 || len(id) > 256 {
		return false
	}
	if id[0] == '"' {
		var s string
		return json.Unmarshal(id, &s) == nil
	}
	var n json.Number
	if json.Unmarshal(id, &n) != nil {
		return false
	}
	_, err := n.Int64()
	return err == nil
}

// RPCError is a JSON-RPC error object.
type RPCError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

func (e *RPCError) Error() string { return fmt.Sprintf("mcp: rpc error %d: %s", e.Code, e.Message) }

// NewRPCError builds an error object; data may be nil.
func NewRPCError(code int, msg string, data any) *RPCError {
	e := &RPCError{Code: code, Message: msg}
	if data != nil {
		e.Data, _ = json.Marshal(data)
	}
	return e
}

// Tool is one tool definition. Raw keeps the fields the gateway passes through unchanged.
type Tool struct {
	Name        string
	Description string
	InputSchema json.RawMessage
	// Extra holds the pass-through fields (title, outputSchema, annotations).
	Extra map[string]json.RawMessage
}

// passThroughToolFields are the tool fields forwarded to clients besides name / description / inputSchema.
// icons (URLs a client would fetch), execution (tasks are not proxied) and _meta are dropped.
var passThroughToolFields = []string{"title", "outputSchema", "annotations"}

const (
	maxToolName        = 128
	maxToolDescription = 8 << 10
	maxToolSchema      = 128 << 10
)

// ValidToolName applies the specification's tool-name guidance (1–128 chars of A-Za-z0-9 _ - .); the gateway
// enforces it on upstream tools because names are spliced into namespaced names and HTTP headers.
func ValidToolName(s string) bool {
	if len(s) == 0 || len(s) > maxToolName {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

// ParseTool validates one upstream tool definition. ok is false for definitions the gateway refuses to
// relay (bad name, oversized or non-object schema).
func ParseTool(raw json.RawMessage) (Tool, bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return Tool{}, false
	}
	var t Tool
	if json.Unmarshal(m["name"], &t.Name) != nil || !ValidToolName(t.Name) {
		return Tool{}, false
	}
	_ = json.Unmarshal(m["description"], &t.Description)
	t.Description = truncateUTF8(t.Description, maxToolDescription)
	schema := bytes.TrimSpace(m["inputSchema"])
	if len(schema) > maxToolSchema {
		return Tool{}, false
	}
	if len(schema) == 0 || schema[0] != '{' || !json.Valid(schema) {
		schema = []byte(`{"type":"object"}`)
	}
	t.InputSchema = json.RawMessage(schema)
	for _, f := range passThroughToolFields {
		if v, ok := m[f]; ok && len(v) <= maxToolSchema && !bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			if t.Extra == nil {
				t.Extra = map[string]json.RawMessage{}
			}
			t.Extra[f] = v
		}
	}
	return t, true
}

// Wire renders the tool under the given public name.
func (t Tool) Wire(name, description string) map[string]any {
	out := map[string]any{"name": name, "inputSchema": t.InputSchema}
	if description != "" {
		out["description"] = description
	}
	for k, v := range t.Extra {
		out[k] = v
	}
	return out
}

func truncateUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// EncodeHeaderValue renders a value for an Mcp-* header: plain visible ASCII as is, anything else in the
// "=?base64?…?=" form of the 2026-07-28 revision.
func EncodeHeaderValue(v string) string {
	plain := v != "" && !strings.HasPrefix(v, "=?base64?")
	for i := 0; plain && i < len(v); i++ {
		if v[i] < 0x21 && v[i] != ' ' || v[i] > 0x7e {
			plain = false
		}
	}
	if plain && v == strings.TrimSpace(v) {
		return v
	}
	return "=?base64?" + base64.StdEncoding.EncodeToString([]byte(v)) + "?="
}

// DecodeHeaderValue reverses EncodeHeaderValue.
func DecodeHeaderValue(v string) (string, bool) {
	if rest, ok := strings.CutPrefix(v, "=?base64?"); ok {
		enc, ok := strings.CutSuffix(rest, "?=")
		if !ok {
			return "", false
		}
		b, err := base64.StdEncoding.DecodeString(enc)
		if err != nil {
			return "", false
		}
		return string(b), true
	}
	return v, true
}

// ValidSessionID applies the specification's rule for Mcp-Session-Id: visible ASCII only (0x21–0x7E).
func ValidSessionID(s string) bool {
	if s == "" || len(s) > 1024 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}
