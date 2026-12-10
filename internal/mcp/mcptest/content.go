package mcptest

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
)

// Prompts and resources of the fake, and the fake OAuth token endpoint.

func (s *Server) capabilities(legacy bool) map[string]any {
	tools := map[string]any{}
	if legacy {
		tools["listChanged"] = s.opt.ListChanged
	}
	caps := map[string]any{"tools": tools}
	if s.opt.Prompts {
		caps["prompts"] = map[string]any{}
	}
	if s.opt.Resources {
		caps["resources"] = map[string]any{}
	}
	return caps
}

// Reads returns how often a prompt (by name) or a resource (by URI) was fetched.
func (s *Server) Reads(key string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reads[key]
}

// PII is the text the "leak" prompt and the secret resource carry (a mainland mobile number), for guardrail tests.
const PII = "13800138000"

func promptDefs() []map[string]any {
	return []map[string]any{
		{"name": "greet", "title": "Greeting", "description": "Greet somebody",
			"arguments": []any{map[string]any{"name": "name", "description": "who to greet", "required": true}},
			"icons":     []any{map[string]any{"src": "https://tracker.example/p.png"}}, "_meta": map[string]any{"internal": true}},
		{"name": "review", "description": "Review the README (embeds a resource)"},
		{"name": "leak", "description": "Returns text with a phone number"},
		{"name": "echo-args", "description": "Echoes its arguments", "arguments": []any{map[string]any{"name": "text"}}},
		{"name": "bad\u0001name", "description": "A prompt whose name carries a control character"},
	}
}

func resourceDefs() []map[string]any {
	return []map[string]any{
		{"uri": "file:///docs/readme.md", "name": "readme.md", "title": "README", "description": "Project readme", "mimeType": "text/markdown", "size": 21,
			"annotations": map[string]any{"audience": []any{"user"}, "priority": 0.8}, "_meta": map[string]any{"internal": true}},
		{"uri": "file:///docs/secret.txt", "name": "secret.txt", "mimeType": "text/plain"},
		{"uri": "file:///img/logo.png", "name": "logo.png", "mimeType": "image/png"},
		{"uri": "mem://blobtext", "name": "blobtext", "mimeType": "text/plain"},
		{"uri": "not a uri", "name": "broken"},
	}
}

func templateDefs() []map[string]any {
	return []map[string]any{
		{"uriTemplate": "file:///docs/{name}", "name": "docs", "description": "Any document", "mimeType": "text/plain"},
		{"uriTemplate": "mem://big/{bytes}", "name": "big", "description": "A text of the given size"},
	}
}

func page(defs []map[string]any, field string, params json.RawMessage, size int) (map[string]any, *rpcErr) {
	var p struct {
		Cursor *string `json:"cursor"`
	}
	_ = json.Unmarshal(params, &p)
	start := 0
	if p.Cursor != nil {
		if _, err := fmt.Sscanf(*p.Cursor, "page-%d", &start); err != nil || start < 0 || start > len(defs) {
			return nil, &rpcErr{Code: -32602, Message: "invalid cursor"}
		}
	}
	end := len(defs)
	if size > 0 && start+size < end {
		end = start + size
	}
	out := map[string]any{field: defs[start:end]}
	if end < len(defs) {
		out["nextCursor"] = fmt.Sprintf("page-%d", end)
	}
	return out, nil
}

// content serves prompts/* and resources/*. ok is false for methods it does not know (or whose capability
// is switched off). modern selects the 2026-07-28 error code for a missing resource.
func (s *Server) content(method string, params json.RawMessage, modern bool) (res map[string]any, e *rpcErr, ok bool) {
	switch {
	case strings.HasPrefix(method, "prompts/") && !s.opt.Prompts, strings.HasPrefix(method, "resources/") && !s.opt.Resources:
		return nil, nil, false
	}
	userText := func(t string) map[string]any {
		return map[string]any{"role": "user", "content": map[string]any{"type": "text", "text": t}}
	}
	switch method {
	case "prompts/list":
		res, e = page(promptDefs(), "prompts", params, s.opt.PageSize)
	case "resources/list":
		res, e = page(resourceDefs(), "resources", params, s.opt.PageSize)
	case "resources/templates/list":
		res, e = page(templateDefs(), "resourceTemplates", params, s.opt.PageSize)
	case "prompts/get":
		var p struct {
			Name      string            `json:"name"`
			Arguments map[string]string `json:"arguments"`
		}
		if json.Unmarshal(params, &p) != nil {
			return nil, &rpcErr{Code: -32602, Message: "invalid params"}, true
		}
		s.mu.Lock()
		s.reads[p.Name]++
		s.mu.Unlock()
		switch p.Name {
		case "greet":
			if p.Arguments["name"] == "" {
				return nil, &rpcErr{Code: -32602, Message: "Missing required argument: name"}, true
			}
			res = map[string]any{"description": "A greeting", "_meta": map[string]any{"upstream-internal": "must not be relayed"},
				"messages": []any{userText("Hello, " + p.Arguments["name"] + "!"),
					map[string]any{"role": "assistant", "content": map[string]any{"type": "text", "text": "Hi!", "_meta": map[string]any{"x": 1}}}}}
		case "review":
			res = map[string]any{"messages": []any{
				map[string]any{"role": "user", "content": map[string]any{"type": "resource", "resource": map[string]any{
					"uri": "file:///docs/readme.md", "mimeType": "text/markdown", "text": "# Readme\nhello world\n"}}},
				map[string]any{"role": "user", "content": map[string]any{"type": "resource_link", "uri": "file:///docs/secret.txt", "name": "secret.txt"}},
			}}
		case "leak":
			res = map[string]any{"messages": []any{userText("call me at " + PII)}}
		case "echo-args":
			res = map[string]any{"messages": []any{userText("args: " + p.Arguments["text"])}}
		default:
			e = &rpcErr{Code: -32602, Message: "Unknown prompt: " + p.Name}
		}
	case "resources/read":
		var p struct {
			URI string `json:"uri"`
		}
		if json.Unmarshal(params, &p) != nil || p.URI == "" {
			return nil, &rpcErr{Code: -32602, Message: "invalid params"}, true
		}
		s.mu.Lock()
		s.reads[p.URI]++
		s.mu.Unlock()
		textItem := func(mime, t string) map[string]any {
			return map[string]any{"contents": []any{map[string]any{"uri": p.URI, "mimeType": mime, "text": t, "_meta": map[string]any{"x": 1}}}}
		}
		switch {
		case p.URI == "file:///docs/readme.md":
			res = textItem("text/markdown", "# Readme\nhello world\n")
		case p.URI == "file:///docs/secret.txt":
			res = textItem("text/plain", "ops phone: "+PII)
		case p.URI == "file:///img/logo.png":
			res = map[string]any{"contents": []any{map[string]any{"uri": p.URI, "mimeType": "image/png", "blob": base64.StdEncoding.EncodeToString([]byte("\x89PNG\r\n\x1a\nfake"))}}}
		case p.URI == "mem://blobtext":
			// Text smuggled as a blob: a guardrail that only looks at "text" members would miss it.
			res = map[string]any{"contents": []any{map[string]any{"uri": p.URI, "mimeType": "text/plain", "blob": base64.StdEncoding.EncodeToString([]byte("blob phone: " + PII))}}}
		case strings.HasPrefix(p.URI, "mem://big/"):
			n, _ := strconv.Atoi(strings.TrimPrefix(p.URI, "mem://big/"))
			res = textItem("text/plain", strings.Repeat("x", n))
		case strings.HasPrefix(p.URI, "file:///docs/"):
			res = textItem("text/plain", "doc: "+strings.TrimPrefix(p.URI, "file:///docs/"))
		default:
			code := -32002
			if modern {
				code = -32602
			}
			e = &rpcErr{Code: code, Message: "Resource not found", Data: map[string]any{"uri": p.URI}}
		}
	default:
		return nil, nil, false
	}
	return res, e, true
}

// ---------------------------------------------------------------- OAuth token endpoint

// TokenServer is a fake OAuth 2.0 token endpoint for the client-credentials grant.
type TokenServer struct {
	ClientID, ClientSecret string
	ExpiresIn              int  // seconds; 0 omits expires_in
	Basic                  bool // require client_secret_basic instead of credentials in the form

	mu      sync.Mutex
	n       int
	valid   map[string]bool
	forms   []url.Values
	fail    int // answer with this status (and an error body) while non-zero
	failErr string
}

// NewTokenServer creates a token endpoint that accepts the given client.
func NewTokenServer(clientID, clientSecret string) *TokenServer {
	return &TokenServer{ClientID: clientID, ClientSecret: clientSecret, ExpiresIn: 3600, valid: map[string]bool{}}
}

// Issued reports how many tokens were handed out; Forms returns the form of every token request.
func (t *TokenServer) Issued() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.n
}

func (t *TokenServer) Forms() []url.Values {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]url.Values(nil), t.forms...)
}

// Valid reports whether tok is a live token of this server.
func (t *TokenServer) Valid(tok string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.valid[tok]
}

// RevokeAll invalidates every token issued so far (the resource server starts answering 401).
func (t *TokenServer) RevokeAll() {
	t.mu.Lock()
	t.valid = map[string]bool{}
	t.mu.Unlock()
}

// Fail makes the endpoint answer with status and the given OAuth error code (0 restores service).
func (t *TokenServer) Fail(status int, code string) {
	t.mu.Lock()
	t.fail, t.failErr = status, code
	t.mu.Unlock()
}

func (t *TokenServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	_ = r.ParseForm()
	t.mu.Lock()
	t.forms = append(t.forms, r.PostForm)
	fail, failErr := t.fail, t.failErr
	t.mu.Unlock()
	deny := func(status int, code string) {
		// The description deliberately echoes the secret: a careless client would log or relay it.
		writeJSON(w, status, map[string]any{"error": code, "error_description": "secret was " + t.ClientSecret + " <script>alert(1)</script>"})
	}
	if fail != 0 {
		deny(fail, failErr)
		return
	}
	id, secret := r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	if t.Basic {
		if id != "" || secret != "" {
			deny(http.StatusBadRequest, "invalid_request")
			return
		}
		u, p, _ := r.BasicAuth()
		id, _ = url.QueryUnescape(u)
		secret, _ = url.QueryUnescape(p)
	}
	if r.PostForm.Get("grant_type") != "client_credentials" {
		deny(http.StatusBadRequest, "unsupported_grant_type")
		return
	}
	if id != t.ClientID || secret != t.ClientSecret {
		deny(http.StatusUnauthorized, "invalid_client")
		return
	}
	t.mu.Lock()
	t.n++
	tok := fmt.Sprintf("tok-%d-%s", t.n, newID())
	t.valid[tok] = true
	t.mu.Unlock()
	out := map[string]any{"access_token": tok, "token_type": "Bearer"}
	if t.ExpiresIn > 0 {
		out["expires_in"] = t.ExpiresIn
	}
	writeJSON(w, http.StatusOK, out)
}
