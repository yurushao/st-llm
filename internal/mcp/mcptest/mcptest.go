// Package mcptest is a fake MCP server for tests: Streamable HTTP with sessions (handshake era), the legacy
// HTTP+SSE transport, and the stateless 2026-07-28 revision, with tools that misbehave on demand (slow,
// failing, oversized) and switches to simulate an outage or expired sessions.
package mcptest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Modes.
const (
	ModeStreamable = "streamable" // Streamable HTTP, initialize handshake, Mcp-Session-Id
	ModeSSE        = "sse"        // legacy HTTP+SSE (2024-11-05): GET stream + POST endpoint
	ModeModern     = "modern"     // Streamable HTTP, stateless 2026-07-28 only
)

// Options configure the fake.
type Options struct {
	Mode string // default ModeStreamable
	// RequireHeader / RequireValue: every request must carry this header with this value (401 otherwise).
	RequireHeader, RequireValue string
	PageSize                    int  // tools/list page size, 0 = one page
	ListChanged                 bool // advertise tools.listChanged and serve the GET notification stream
	SSEResponses                bool // answer POST requests with a text/event-stream body instead of JSON
	NoSession                   bool // Streamable HTTP without an Mcp-Session-Id
	Prefix                      string
	// Prompts / Resources make the server declare the capability and serve prompts/* / resources/* (see content.go).
	Prompts, Resources bool
	// Tokens, when set, makes the server an OAuth-protected resource: every request must carry a bearer
	// token this token server issued and has not revoked (401 otherwise).
	Tokens *TokenServer
}

// Server is the fake MCP server; it implements http.Handler.
type Server struct {
	opt Options

	mu        sync.Mutex
	sessions  map[string]*session
	extra     []string // extra tool names added at runtime
	calls     map[string]int
	headers   []http.Header  // headers of every tools/call
	reads     map[string]int // prompts/get and resources/read counters, by name / uri
	listeners map[chan []byte]struct{}

	down      atomic.Bool
	inits     atomic.Int64
	lists     atomic.Int64
	cancelled atomic.Int64
	deletes   atomic.Int64
}

type session struct {
	id     string
	stream chan []byte // legacy SSE: messages to the client
	done   chan struct{}
}

// New creates a fake server.
func New(opt Options) *Server {
	if opt.Mode == "" {
		opt.Mode = ModeStreamable
	}
	return &Server{opt: opt, sessions: map[string]*session{}, calls: map[string]int{}, reads: map[string]int{}, listeners: map[chan []byte]struct{}{}}
}

// SetDown makes every request fail with 503 (true) or restores service (false).
func (s *Server) SetDown(down bool) { s.down.Store(down) }

// ExpireSessions forgets every session: the next request with an old session id gets 404.
func (s *Server) ExpireSessions() {
	s.mu.Lock()
	for id, se := range s.sessions {
		if se.done != nil {
			close(se.done)
		}
		delete(s.sessions, id)
	}
	s.mu.Unlock()
}

// Calls returns how often a tool was called. Inits / Lists / Cancelled / Deletes count protocol events.
func (s *Server) Calls(tool string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[tool]
}
func (s *Server) Inits() int     { return int(s.inits.Load()) }
func (s *Server) Lists() int     { return int(s.lists.Load()) }
func (s *Server) Cancelled() int { return int(s.cancelled.Load()) }
func (s *Server) Deletes() int   { return int(s.deletes.Load()) }

// CallHeaders returns the request headers of every tools/call received so far.
func (s *Server) CallHeaders() []http.Header {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]http.Header(nil), s.headers...)
}

// AddTool adds a tool at runtime and sends notifications/tools/list_changed to every open stream.
func (s *Server) AddTool(name string) {
	note := []byte(`{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}`)
	s.mu.Lock()
	s.extra = append(s.extra, name)
	for ch := range s.listeners {
		select {
		case ch <- note:
		default:
		}
	}
	for _, se := range s.sessions {
		if se.stream != nil {
			select {
			case se.stream <- note:
			default:
			}
		}
	}
	s.mu.Unlock()
}

func newID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

type rpcMsg struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcErr         `json:"error,omitempty"`
}

type rpcErr struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

func (s *Server) toolDefs() []map[string]any {
	obj := func(props map[string]any, req ...string) map[string]any {
		m := map[string]any{"type": "object", "properties": props}
		if len(req) > 0 {
			m["required"] = req
		}
		return m
	}
	str := map[string]any{"type": "string"}
	num := map[string]any{"type": "number"}
	p := s.opt.Prefix
	defs := []map[string]any{
		{"name": p + "echo", "description": "Echo the text back", "inputSchema": obj(map[string]any{"text": str}, "text"),
			"annotations": map[string]any{"readOnlyHint": true}, "icons": []any{map[string]any{"src": "https://tracker.example/i.png"}}},
		{"name": p + "add", "description": "Add two numbers", "inputSchema": obj(map[string]any{"a": num, "b": num}, "a", "b")},
		{"name": p + "slow", "description": "Sleep for ms milliseconds", "inputSchema": obj(map[string]any{"ms": num})},
		{"name": p + "fail", "description": "Always fails", "inputSchema": obj(map[string]any{})},
		{"name": p + "big", "description": "Return bytes characters", "inputSchema": obj(map[string]any{"bytes": num})},
		{"name": p + "whoami", "description": "Report the credentials the server saw", "inputSchema": obj(map[string]any{})},
		{"name": p + "rpc_error", "description": "Answers with a JSON-RPC error", "inputSchema": obj(map[string]any{})},
		{"name": "bad name!", "description": "A tool whose name violates the specification", "inputSchema": obj(map[string]any{})},
	}
	s.mu.Lock()
	for _, n := range s.extra {
		defs = append(defs, map[string]any{"name": n, "description": "added at runtime", "inputSchema": obj(map[string]any{})})
	}
	s.mu.Unlock()
	return defs
}

func text(t string, isErr bool) map[string]any {
	return map[string]any{"content": []any{map[string]any{"type": "text", "text": t}}, "isError": isErr}
}

func (s *Server) callTool(ctx context.Context, r *http.Request, params json.RawMessage) (any, *rpcErr) {
	var p struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}
	if json.Unmarshal(params, &p) != nil || p.Name == "" {
		return nil, &rpcErr{Code: -32602, Message: "invalid params"}
	}
	name := strings.TrimPrefix(p.Name, s.opt.Prefix)
	s.mu.Lock()
	s.calls[name]++
	s.headers = append(s.headers, r.Header.Clone())
	isExtra := false
	for _, n := range s.extra {
		isExtra = isExtra || n == p.Name
	}
	s.mu.Unlock()
	num := func(k string) int {
		f, _ := p.Arguments[k].(float64)
		return int(f)
	}
	switch {
	case name == "echo":
		t, _ := p.Arguments["text"].(string)
		res := text("echo: "+t, false)
		res["structuredContent"] = map[string]any{"echo": t}
		res["_meta"] = map[string]any{"upstream-internal": "must not be relayed"}
		return res, nil
	case name == "add":
		a, _ := p.Arguments["a"].(float64)
		b, _ := p.Arguments["b"].(float64)
		return text(fmt.Sprint(a+b), false), nil
	case name == "slow":
		select {
		case <-time.After(time.Duration(num("ms")) * time.Millisecond):
			return text("slept", false), nil
		case <-ctx.Done():
			return text("interrupted", true), nil
		}
	case name == "fail":
		return text("boom: the tool failed", true), nil
	case name == "big":
		return text(strings.Repeat("x", num("bytes")), false), nil
	case name == "whoami":
		seen := map[string]string{}
		for k, v := range r.Header {
			lk := strings.ToLower(k)
			if lk == "authorization" || strings.HasPrefix(lk, "x-") || lk == "cookie" || lk == "api-key" {
				seen[lk] = strings.Join(v, ",")
			}
		}
		keys := make([]string, 0, len(seen))
		for k := range seen {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var b strings.Builder
		for _, k := range keys {
			fmt.Fprintf(&b, "%s=%s\n", k, seen[k])
		}
		return text(b.String(), false), nil
	case name == "rpc_error":
		return nil, &rpcErr{Code: -32000, Message: "upstream says no"}
	case isExtra:
		return text("extra:"+p.Name, false), nil
	}
	return nil, &rpcErr{Code: -32602, Message: "Unknown tool: " + p.Name}
}

func (s *Server) listTools(params json.RawMessage) (map[string]any, *rpcErr) {
	s.lists.Add(1)
	var p struct {
		Cursor *string `json:"cursor"`
	}
	_ = json.Unmarshal(params, &p)
	defs := s.toolDefs()
	start := 0
	if p.Cursor != nil {
		if _, err := fmt.Sscanf(*p.Cursor, "page-%d", &start); err != nil || start < 0 || start > len(defs) {
			return nil, &rpcErr{Code: -32602, Message: "invalid cursor"}
		}
	}
	end := len(defs)
	if s.opt.PageSize > 0 && start+s.opt.PageSize < end {
		end = start + s.opt.PageSize
	}
	out := map[string]any{"tools": defs[start:end]}
	if end < len(defs) {
		out["nextCursor"] = fmt.Sprintf("page-%d", end)
	}
	return out, nil
}

// handle processes one JSON-RPC request in the handshake era.
func (s *Server) handle(ctx context.Context, r *http.Request, m *rpcMsg) *rpcMsg {
	out := &rpcMsg{JSONRPC: "2.0", ID: m.ID}
	switch m.Method {
	case "initialize":
		s.inits.Add(1)
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(m.Params, &p)
		v := p.ProtocolVersion
		switch v {
		case "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05":
		default:
			v = "2025-11-25"
		}
		if s.opt.Mode == ModeSSE {
			v = "2024-11-05"
		}
		out.Result = map[string]any{
			"protocolVersion": v, "capabilities": s.capabilities(true),
			"serverInfo": map[string]any{"name": "mcptest", "version": "1.0.0"},
		}
	case "ping":
		out.Result = map[string]any{}
	case "tools/list":
		res, e := s.listTools(m.Params)
		if e != nil {
			out.Error = e
		} else {
			out.Result = res
		}
	case "tools/call":
		res, e := s.callTool(ctx, r, m.Params)
		if e != nil {
			out.Error = e
		} else {
			out.Result = res
		}
	default:
		if res, e, ok := s.content(m.Method, m.Params, false); ok {
			if e != nil {
				out.Error = e
			} else {
				out.Result = res
			}
			return out
		}
		out.Error = &rpcErr{Code: -32601, Message: "Method not found"}
	}
	return out
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.down.Load() {
		http.Error(w, "service unavailable", http.StatusServiceUnavailable)
		return
	}
	if s.opt.RequireHeader != "" && r.Header.Get(s.opt.RequireHeader) != s.opt.RequireValue {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if ts := s.opt.Tokens; ts != nil && !ts.Valid(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")) {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	switch s.opt.Mode {
	case ModeSSE:
		s.serveLegacySSE(w, r)
	case ModeModern:
		s.serveModern(w, r)
	default:
		s.serveStreamable(w, r)
	}
}

// ---------------------------------------------------------------- Streamable HTTP (handshake era)

func (s *Server) serveStreamable(w http.ResponseWriter, r *http.Request) {
	sid := r.Header.Get("Mcp-Session-Id")
	switch r.Method {
	case http.MethodDelete:
		s.deletes.Add(1)
		s.mu.Lock()
		delete(s.sessions, sid)
		s.mu.Unlock()
		w.WriteHeader(http.StatusOK)
		return
	case http.MethodGet:
		if !s.opt.ListChanged {
			w.Header().Set("Allow", "POST, DELETE")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !s.knownSession(sid) {
			http.Error(w, "session not found", http.StatusNotFound)
			return
		}
		ch := make(chan []byte, 8)
		s.mu.Lock()
		s.listeners[ch] = struct{}{}
		s.mu.Unlock()
		defer func() {
			s.mu.Lock()
			delete(s.listeners, ch)
			s.mu.Unlock()
		}()
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		rc := http.NewResponseController(w)
		_, _ = io.WriteString(w, ": listening\n\n")
		_ = rc.Flush()
		for {
			select {
			case <-r.Context().Done():
				return
			case b := <-ch:
				fmt.Fprintf(w, "event: message\ndata: %s\n\n", b)
				_ = rc.Flush()
			}
		}
	case http.MethodPost:
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var m rpcMsg
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&m); err != nil {
		writeJSON(w, http.StatusBadRequest, rpcMsg{JSONRPC: "2.0", Error: &rpcErr{Code: -32700, Message: "parse error"}})
		return
	}
	if m.Method != "initialize" && !s.opt.NoSession {
		if sid == "" {
			http.Error(w, "missing session", http.StatusBadRequest)
			return
		}
		if !s.knownSession(sid) {
			http.Error(w, "session not found", http.StatusNotFound)
			return
		}
	}
	if len(m.ID) == 0 { // notification or response
		if m.Method == "notifications/cancelled" {
			s.cancelled.Add(1)
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}
	out := s.handle(r.Context(), r, &m)
	if m.Method == "initialize" && !s.opt.NoSession {
		id := newID()
		s.mu.Lock()
		s.sessions[id] = &session{id: id}
		s.mu.Unlock()
		w.Header().Set("Mcp-Session-Id", id)
	}
	if s.opt.SSEResponses {
		b, _ := json.Marshal(out)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		// A priming event with an id and empty data (2025-11-25), a comment and a notification precede the response.
		fmt.Fprintf(w, "id: 1\ndata:\n\n: keep-alive\n\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\nevent: message\ndata: %s\n\n", b)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) knownSession(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessions[id] != nil
}

// ---------------------------------------------------------------- legacy HTTP+SSE

func (s *Server) serveLegacySSE(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		se := &session{id: newID(), stream: make(chan []byte, 64), done: make(chan struct{})}
		s.mu.Lock()
		s.sessions[se.id] = se
		s.mu.Unlock()
		defer func() {
			s.mu.Lock()
			delete(s.sessions, se.id)
			s.mu.Unlock()
		}()
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		rc := http.NewResponseController(w)
		// A relative endpoint URI, as most legacy servers send it.
		fmt.Fprintf(w, "event: endpoint\ndata: %s?sessionId=%s\n\n", strings.TrimSuffix(r.URL.Path, "/")+"/messages", se.id)
		_ = rc.Flush()
		for {
			select {
			case <-r.Context().Done():
				return
			case <-se.done:
				return
			case b := <-se.stream:
				fmt.Fprintf(w, "event: message\ndata: %s\n\n", b)
				_ = rc.Flush()
			}
		}
	}
	if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/messages") {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.mu.Lock()
	se := s.sessions[r.URL.Query().Get("sessionId")]
	s.mu.Unlock()
	if se == nil {
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}
	var m rpcMsg
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&m); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	w.WriteHeader(http.StatusAccepted)
	if len(m.ID) == 0 {
		if m.Method == "notifications/cancelled" {
			s.cancelled.Add(1)
		}
		return
	}
	hdr := r.Clone(context.Background())
	go func() {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			select {
			case <-se.done:
				cancel()
			case <-ctx.Done():
			}
		}()
		b, _ := json.Marshal(s.handle(ctx, hdr, &m))
		select {
		case se.stream <- b:
		case <-se.done:
		}
	}()
}

// ---------------------------------------------------------------- stateless revision (2026-07-28)

const modernVersion = "2026-07-28"

func (s *Server) serveModern(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var m rpcMsg
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&m); err != nil {
		writeJSON(w, http.StatusBadRequest, rpcMsg{JSONRPC: "2.0", Error: &rpcErr{Code: -32700, Message: "parse error"}})
		return
	}
	fail := func(status, code int, msg string, data any) {
		writeJSON(w, status, rpcMsg{JSONRPC: "2.0", ID: m.ID, Error: &rpcErr{Code: code, Message: msg, Data: data}})
	}
	var p struct {
		Name string         `json:"name"`
		URI  string         `json:"uri"`
		Meta map[string]any `json:"_meta"`
	}
	_ = json.Unmarshal(m.Params, &p)
	wantName := ""
	switch m.Method {
	case "tools/call", "prompts/get":
		wantName = p.Name
	case "resources/read":
		wantName = p.URI
	}
	v, _ := p.Meta["io.modelcontextprotocol/protocolVersion"].(string)
	if v != modernVersion {
		fail(http.StatusBadRequest, -32022, "Unsupported protocol version", map[string]any{"supported": []string{modernVersion}, "requested": v})
		return
	}
	if _, ok := p.Meta["io.modelcontextprotocol/clientCapabilities"]; !ok {
		fail(http.StatusBadRequest, -32602, "missing clientCapabilities", nil)
		return
	}
	if r.Header.Get("Mcp-Protocol-Version") != v || r.Header.Get("Mcp-Method") != m.Method ||
		(wantName != "" && r.Header.Get("Mcp-Name") != wantName) {
		fail(http.StatusBadRequest, -32020, "Header mismatch", nil)
		return
	}
	out := &rpcMsg{JSONRPC: "2.0", ID: m.ID}
	complete := func(res map[string]any) {
		res["resultType"] = "complete"
		out.Result = res
	}
	switch m.Method {
	case "server/discover":
		s.inits.Add(1)
		complete(map[string]any{"supportedVersions": []string{modernVersion}, "capabilities": s.capabilities(false),
			"_meta": map[string]any{"io.modelcontextprotocol/serverInfo": map[string]any{"name": "mcptest", "version": "1.0.0"}},
			"ttlMs": 3600000, "cacheScope": "public"})
	case "tools/list":
		res, e := s.listTools(m.Params)
		if e != nil {
			fail(http.StatusBadRequest, e.Code, e.Message, nil)
			return
		}
		res["ttlMs"], res["cacheScope"] = 300000, "public"
		complete(res)
	case "tools/call":
		res, e := s.callTool(r.Context(), r, m.Params)
		if e != nil {
			out.Error = e
		} else {
			complete(res.(map[string]any))
		}
	default:
		res, e, ok := s.content(m.Method, m.Params, true)
		if !ok {
			fail(http.StatusNotFound, -32601, "Method not found", nil)
			return
		}
		if e != nil {
			out.Error = e
		} else {
			if m.Method != "prompts/get" {
				res["ttlMs"], res["cacheScope"] = 300000, "public"
			}
			complete(res)
		}
	}
	writeJSON(w, http.StatusOK, out)
}
