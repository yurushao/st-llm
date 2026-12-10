package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Prompts and resources of an upstream MCP server: the list caches (same rules as the tools cache: TTL,
// single flight, served stale through an outage, dropped on list_changed) and the two read operations,
// prompts/get and resources/read. Everything an upstream returns here is untrusted: definitions are
// validated and reduced to the fields the gateway relays, results are reduced to the content the
// specification defines (no _meta, no unknown members).

// Caps are the server capabilities the gateway proxies.
type Caps struct {
	Tools     bool `json:"tools"`
	Prompts   bool `json:"prompts"`
	Resources bool `json:"resources"`
}

const (
	maxPromptName  = 128
	maxURI         = 2048
	maxListEntries = 5000
	maxMetaField   = 16 << 10
)

// ValidPromptName reports whether s can be relayed as a prompt name: 1–128 bytes of printable UTF-8. (The
// specification does not restrict prompt names the way it restricts tool names; the gateway only needs them
// to be safe inside a namespaced name and an Mcp-Name header, which base64-encodes non-ASCII.)
func ValidPromptName(s string) bool {
	if s == "" || len(s) > maxPromptName || !utf8.ValidString(s) || s != strings.TrimSpace(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// ValidURI reports whether s can be relayed as a resource URI or URI template: bounded, no whitespace or
// control characters, and it starts with a URI scheme.
func ValidURI(s string) bool {
	if s == "" || len(s) > maxURI || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return false
		}
	}
	i := strings.IndexByte(s, ':')
	if i <= 0 {
		return false
	}
	for j := 0; j < i; j++ {
		c := s[j]
		alpha := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		if !(alpha || j > 0 && (c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.')) {
			return false
		}
	}
	return true
}

// PromptArgument is one declared argument of a prompt.
type PromptArgument struct {
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	Required    bool   `json:"required,omitempty"`
}

// Prompt is one prompt definition.
type Prompt struct {
	Name        string
	Title       string
	Description string
	Arguments   []PromptArgument
}

// ParsePrompt validates one upstream prompt definition (icons and _meta are dropped).
func ParsePrompt(raw json.RawMessage) (Prompt, bool) {
	var in struct {
		Name        string           `json:"name"`
		Title       string           `json:"title"`
		Description string           `json:"description"`
		Arguments   []PromptArgument `json:"arguments"`
	}
	if json.Unmarshal(raw, &in) != nil || !ValidPromptName(in.Name) || len(in.Arguments) > 100 {
		return Prompt{}, false
	}
	p := Prompt{Name: in.Name, Title: truncateUTF8(in.Title, 256), Description: truncateUTF8(in.Description, maxToolDescription)}
	for _, a := range in.Arguments {
		if a.Name == "" || len(a.Name) > maxPromptName {
			return Prompt{}, false
		}
		a.Title, a.Description = truncateUTF8(a.Title, 256), truncateUTF8(a.Description, maxToolDescription)
		p.Arguments = append(p.Arguments, a)
	}
	return p, true
}

// Wire renders the prompt under the given public name.
func (p Prompt) Wire(name string) map[string]any {
	out := map[string]any{"name": name}
	if p.Title != "" {
		out["title"] = p.Title
	}
	if p.Description != "" {
		out["description"] = p.Description
	}
	if len(p.Arguments) > 0 {
		out["arguments"] = p.Arguments
	}
	return out
}

// Resource is one resource definition.
type Resource struct {
	URI         string
	Name        string
	Title       string
	Description string
	MimeType    string
	Size        json.RawMessage // a JSON number, or nil
	Annotations json.RawMessage // passed through (audience, priority, lastModified), or nil
}

func passThroughObject(raw json.RawMessage) json.RawMessage {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || len(raw) > maxMetaField || raw[0] != '{' || !json.Valid(raw) {
		return nil
	}
	return raw
}

func cleanMime(s string) string {
	if len(s) > 255 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 && s[i] != ' ' || s[i] == 0x7f {
			return ""
		}
	}
	return s
}

// ParseResource validates one upstream resource definition.
func ParseResource(raw json.RawMessage) (Resource, bool) {
	var in struct {
		URI         string          `json:"uri"`
		Name        string          `json:"name"`
		Title       string          `json:"title"`
		Description string          `json:"description"`
		MimeType    string          `json:"mimeType"`
		Size        json.RawMessage `json:"size"`
		Annotations json.RawMessage `json:"annotations"`
	}
	if json.Unmarshal(raw, &in) != nil || !ValidURI(in.URI) {
		return Resource{}, false
	}
	r := Resource{URI: in.URI, Name: truncateUTF8(in.Name, 256), Title: truncateUTF8(in.Title, 256),
		Description: truncateUTF8(in.Description, maxToolDescription), MimeType: cleanMime(in.MimeType), Annotations: passThroughObject(in.Annotations)}
	if r.Name == "" {
		r.Name = r.URI // name is required by the schema; be lenient with servers that omit it
	}
	var n json.Number
	if len(in.Size) > 0 && len(in.Size) < 32 && json.Unmarshal(in.Size, &n) == nil {
		if v, err := n.Int64(); err == nil && v >= 0 {
			r.Size = json.RawMessage(n.String())
		}
	}
	return r, true
}

// Wire renders the resource under the given public URI.
func (r Resource) Wire(uri string) map[string]any {
	out := map[string]any{"uri": uri, "name": r.Name}
	if r.Title != "" {
		out["title"] = r.Title
	}
	if r.Description != "" {
		out["description"] = r.Description
	}
	if r.MimeType != "" {
		out["mimeType"] = r.MimeType
	}
	if r.Size != nil {
		out["size"] = r.Size
	}
	if r.Annotations != nil {
		out["annotations"] = r.Annotations
	}
	return out
}

// ResourceTemplate is one resource template definition (RFC 6570 URI template).
type ResourceTemplate struct {
	URITemplate string
	Name        string
	Title       string
	Description string
	MimeType    string
	Annotations json.RawMessage
}

// ParseResourceTemplate validates one upstream resource template.
func ParseResourceTemplate(raw json.RawMessage) (ResourceTemplate, bool) {
	var in struct {
		URITemplate string          `json:"uriTemplate"`
		Name        string          `json:"name"`
		Title       string          `json:"title"`
		Description string          `json:"description"`
		MimeType    string          `json:"mimeType"`
		Annotations json.RawMessage `json:"annotations"`
	}
	if json.Unmarshal(raw, &in) != nil || !ValidURI(in.URITemplate) {
		return ResourceTemplate{}, false
	}
	t := ResourceTemplate{URITemplate: in.URITemplate, Name: truncateUTF8(in.Name, 256), Title: truncateUTF8(in.Title, 256),
		Description: truncateUTF8(in.Description, maxToolDescription), MimeType: cleanMime(in.MimeType), Annotations: passThroughObject(in.Annotations)}
	if t.Name == "" {
		t.Name = t.URITemplate
	}
	return t, true
}

// Wire renders the template under the given public URI template.
func (t ResourceTemplate) Wire(uriTemplate string) map[string]any {
	out := map[string]any{"uriTemplate": uriTemplate, "name": t.Name}
	if t.Title != "" {
		out["title"] = t.Title
	}
	if t.Description != "" {
		out["description"] = t.Description
	}
	if t.MimeType != "" {
		out["mimeType"] = t.MimeType
	}
	if t.Annotations != nil {
		out["annotations"] = t.Annotations
	}
	return out
}

// PromptResult is the result of prompts/get reduced to what the gateway relays.
type PromptResult struct {
	Description string
	// Messages hold {"role": "user"|"assistant", "content": {…}}; content keeps the members of its type.
	Messages []map[string]any
}

// Wire renders the result. modern adds the resultType of the stateless revision.
func (r *PromptResult) Wire(modern bool) map[string]any {
	msgs := r.Messages
	if msgs == nil {
		msgs = []map[string]any{}
	}
	out := map[string]any{"messages": msgs}
	if r.Description != "" {
		out["description"] = r.Description
	}
	if modern {
		out["resultType"] = "complete"
	}
	return out
}

// ReadResult is the result of resources/read: contents of {"uri", "mimeType"?, "text" | "blob"}.
type ReadResult struct {
	Contents []map[string]any
}

// Wire renders the result.
func (r *ReadResult) Wire(modern bool) map[string]any {
	c := r.Contents
	if c == nil {
		c = []map[string]any{}
	}
	out := map[string]any{"contents": c}
	if modern {
		out["resultType"] = "complete"
	}
	return out
}

// contentMembers lists, per content block type, the members the gateway relays.
var contentMembers = map[string][]string{
	"text":          {"text", "annotations"},
	"image":         {"data", "mimeType", "annotations"},
	"audio":         {"data", "mimeType", "annotations"},
	"resource_link": {"uri", "name", "title", "description", "mimeType", "size", "annotations"},
	"resource":      {"resource", "annotations"},
}

func cleanResourceContents(in map[string]any) (map[string]any, bool) {
	uri, _ := in["uri"].(string)
	if !ValidURI(uri) {
		return nil, false
	}
	out := map[string]any{"uri": uri}
	if m, ok := in["mimeType"].(string); ok && cleanMime(m) != "" {
		out["mimeType"] = m
	}
	if t, ok := in["text"].(string); ok {
		out["text"] = t
	} else if b, ok := in["blob"].(string); ok {
		out["blob"] = b
	} else {
		return nil, false
	}
	return out, true
}

func cleanContentBlock(in map[string]any) (map[string]any, bool) {
	typ, _ := in["type"].(string)
	members, known := contentMembers[typ]
	if !known {
		return nil, false
	}
	out := map[string]any{"type": typ}
	for _, k := range members {
		if v, ok := in[k]; ok && v != nil {
			out[k] = v
		}
	}
	switch typ {
	case "text":
		if _, ok := out["text"].(string); !ok {
			return nil, false
		}
	case "image", "audio":
		if _, ok := out["data"].(string); !ok {
			return nil, false
		}
	case "resource_link":
		if u, _ := out["uri"].(string); !ValidURI(u) {
			return nil, false
		}
	case "resource":
		inner, _ := out["resource"].(map[string]any)
		clean, ok := cleanResourceContents(inner)
		if !ok {
			return nil, false
		}
		out["resource"] = clean
	}
	return out, true
}

func decodeNumberSafe(raw json.RawMessage, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return dec.Decode(v)
}

// requireComplete refuses a result of the stateless revision that asks for more input (sampling /
// elicitation round trips need client capabilities the gateway does not offer).
func requireComplete(m map[string]json.RawMessage) error {
	if rt, ok := m["resultType"]; ok {
		var s string
		if json.Unmarshal(rt, &s) != nil || s != "complete" {
			return &ProtocolError{"上游要求额外输入 (resultType 非 complete), 网关不支持"}
		}
	}
	return nil
}

func parsePromptResult(raw json.RawMessage) (*PromptResult, error) {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil, &ProtocolError{"prompts/get 结果无法解析"}
	}
	if err := requireComplete(m); err != nil {
		return nil, err
	}
	res := &PromptResult{}
	_ = json.Unmarshal(m["description"], &res.Description)
	res.Description = truncateUTF8(res.Description, maxToolDescription)
	var msgs []map[string]any
	if raw := m["messages"]; len(raw) > 0 && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		if decodeNumberSafe(raw, &msgs) != nil {
			return nil, &ProtocolError{"prompts/get 结果的 messages 不是数组"}
		}
	}
	for _, msg := range msgs {
		role, _ := msg["role"].(string)
		content, _ := msg["content"].(map[string]any)
		if role != "user" && role != "assistant" {
			return nil, &ProtocolError{"prompts/get 结果包含非法的 role"}
		}
		clean, ok := cleanContentBlock(content)
		if !ok {
			return nil, &ProtocolError{"prompts/get 结果包含无法识别的 content"}
		}
		res.Messages = append(res.Messages, map[string]any{"role": role, "content": clean})
	}
	return res, nil
}

func parseReadResult(raw json.RawMessage) (*ReadResult, error) {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil, &ProtocolError{"resources/read 结果无法解析"}
	}
	if err := requireComplete(m); err != nil {
		return nil, err
	}
	var items []map[string]any
	if raw := m["contents"]; len(raw) > 0 && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		if decodeNumberSafe(raw, &items) != nil {
			return nil, &ProtocolError{"resources/read 结果的 contents 不是数组"}
		}
	}
	res := &ReadResult{}
	for _, it := range items {
		clean, ok := cleanResourceContents(it)
		if !ok {
			return nil, &ProtocolError{"resources/read 结果包含无法识别的内容"}
		}
		res.Contents = append(res.Contents, clean)
	}
	return res, nil
}

// ---------------------------------------------------------------- list cache

type listFlight[T any] struct {
	done  chan struct{}
	items []T
	err   error
}

// listCache is the per-session cache of one upstream list.
type listCache[T any] struct {
	mu     sync.Mutex
	items  []T
	have   bool
	at     time.Time
	gen    uint64
	flight *listFlight[T]
}

func (lc *listCache[T]) cached(maxAge time.Duration) ([]T, bool) {
	lc.mu.Lock()
	defer lc.mu.Unlock()
	if lc.have && time.Since(lc.at) < maxAge {
		return lc.items, true
	}
	return nil, false
}

func (lc *listCache[T]) invalidate() {
	lc.mu.Lock()
	lc.have, lc.items = false, nil
	lc.gen++
	lc.mu.Unlock()
}

// get returns the cached list or fetches it: one fetch at a time, shared by concurrent callers, its outcome
// fed into the upstream's health state; while the upstream is failing the last known list is served.
func (lc *listCache[T]) get(ctx context.Context, c *conn, fetch func(context.Context) ([]T, error)) ([]T, error) {
	lc.mu.Lock()
	if lc.have && time.Since(lc.at) < c.up().ToolsTTL {
		items := lc.items
		lc.mu.Unlock()
		return items, nil
	}
	if f := lc.flight; f != nil {
		lc.mu.Unlock()
		select {
		case <-f.done:
			return f.items, f.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	f := &listFlight[T]{done: make(chan struct{})}
	lc.flight = f
	gen := lc.gen
	lc.mu.Unlock()

	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.up().ConnectTimeout)
	list, ferr := fetch(fctx)
	cancel()

	c.srv.report(ctx, ferr, c.key != "")
	lc.mu.Lock()
	lc.flight = nil
	switch {
	case ferr == nil:
		if lc.gen == gen {
			lc.items, lc.have, lc.at = list, true, time.Now()
		}
	case lc.have && time.Since(lc.at) < staleToolsMax:
		list, ferr = lc.items, nil
	}
	lc.mu.Unlock()
	f.items, f.err = list, ferr
	close(f.done)
	return list, ferr
}

// fetchList pages through an upstream list method. field is the result member holding the entries; key
// returns the identity used to drop duplicates.
func fetchList[T any](ctx context.Context, c *conn, method, field string, parse func(json.RawMessage) (T, bool), key func(T) string) ([]T, error) {
	var out []T
	seen := map[string]bool{}
	cursor, hasCursor := "", false
	for page := 0; page < maxToolPages; page++ {
		params := map[string]any{}
		if hasCursor {
			params["cursor"] = cursor
		}
		raw, err := c.request(ctx, method, params, "")
		if err != nil {
			return nil, err
		}
		var res map[string]json.RawMessage
		if json.Unmarshal(raw, &res) != nil {
			return nil, &ProtocolError{method + " 结果无法解析"}
		}
		var entries []json.RawMessage
		if e := res[field]; len(e) > 0 && !bytes.Equal(bytes.TrimSpace(e), []byte("null")) {
			if json.Unmarshal(e, &entries) != nil {
				return nil, &ProtocolError{method + " 结果的 " + field + " 不是数组"}
			}
		}
		for _, er := range entries {
			v, ok := parse(er)
			if !ok || seen[key(v)] {
				continue
			}
			seen[key(v)] = true
			if out = append(out, v); len(out) >= maxListEntries {
				return out, nil
			}
		}
		var next *string
		_ = json.Unmarshal(res["nextCursor"], &next)
		if next == nil || (hasCursor && *next == cursor) {
			return out, nil
		}
		if *next == "" {
			if st := c.st.Load(); st == nil || st.mode != modeModern {
				return out, nil
			}
		}
		cursor, hasCursor = *next, true
	}
	return out, nil
}

// ---------------------------------------------------------------- pool API

// Capabilities reports which of tools / prompts / resources the upstream declares. It connects when the
// session is not established yet; while the upstream is unreachable the last known answer is returned.
func (p *Pool) Capabilities(ctx context.Context, serverID string, cred http.Header) (Caps, error) {
	s, err := p.server(serverID)
	if err != nil {
		return Caps{}, err
	}
	if c := s.conn(cred); c != nil {
		if st := c.st.Load(); st != nil {
			return st.caps, nil
		}
	}
	last := func(err error) (Caps, error) {
		s.mu.Lock()
		caps, ok := s.caps, s.haveCaps
		s.mu.Unlock()
		if ok && len(cred) == 0 {
			return caps, nil
		}
		return Caps{}, err
	}
	c, err := s.admit(cred)
	if err != nil {
		return last(err)
	}
	st, err := c.ensure(ctx)
	if err != nil {
		s.report(ctx, err, len(cred) > 0)
		return last(err)
	}
	return st.caps, nil
}

// listVia is the shared shape of ListPrompts / ListResources / ListResourceTemplates.
func listVia[T any](ctx context.Context, p *Pool, serverID string, cred http.Header, cache func(*conn) *listCache[T], has func(Caps) bool,
	fetch func(context.Context, *conn) ([]T, error)) ([]T, error) {
	s, err := p.server(serverID)
	if err != nil {
		return nil, err
	}
	if c := s.conn(cred); c != nil {
		lc := cache(c)
		if items, ok := lc.cached(s.up.ToolsTTL); ok {
			return items, nil
		}
		if s.coolingDown() {
			if items, ok := lc.cached(staleToolsMax); ok {
				return items, nil
			}
		}
	}
	c, err := s.admit(cred)
	if err != nil {
		return nil, err
	}
	return cache(c).get(ctx, c, func(fctx context.Context) ([]T, error) {
		st, err := c.ensure(fctx)
		if err != nil {
			return nil, err
		}
		if !has(st.caps) {
			return nil, nil // the server does not offer this list: nothing to ask
		}
		return fetch(fctx, c)
	})
}

// ListPrompts returns the (cached) prompt list of an upstream; empty when it declares no prompts capability.
func (p *Pool) ListPrompts(ctx context.Context, serverID string, cred http.Header) ([]Prompt, error) {
	return listVia(ctx, p, serverID, cred, func(c *conn) *listCache[Prompt] { return &c.prompts }, func(c Caps) bool { return c.Prompts },
		func(ctx context.Context, c *conn) ([]Prompt, error) {
			return fetchList(ctx, c, "prompts/list", "prompts", ParsePrompt, func(p Prompt) string { return p.Name })
		})
}

// ListResources returns the (cached) resource list of an upstream.
func (p *Pool) ListResources(ctx context.Context, serverID string, cred http.Header) ([]Resource, error) {
	return listVia(ctx, p, serverID, cred, func(c *conn) *listCache[Resource] { return &c.resources }, func(c Caps) bool { return c.Resources },
		func(ctx context.Context, c *conn) ([]Resource, error) {
			return fetchList(ctx, c, "resources/list", "resources", ParseResource, func(r Resource) string { return r.URI })
		})
}

// ListResourceTemplates returns the (cached) resource templates of an upstream.
func (p *Pool) ListResourceTemplates(ctx context.Context, serverID string, cred http.Header) ([]ResourceTemplate, error) {
	return listVia(ctx, p, serverID, cred, func(c *conn) *listCache[ResourceTemplate] { return &c.templates }, func(c Caps) bool { return c.Resources },
		func(ctx context.Context, c *conn) ([]ResourceTemplate, error) {
			return fetchList(ctx, c, "resources/templates/list", "resourceTemplates", ParseResourceTemplate,
				func(t ResourceTemplate) string { return t.URITemplate })
		})
}

// readVia is the shared shape of GetPrompt / ReadResource: one upstream request under the call timeout,
// its outcome fed into the health state.
func readVia[T any](ctx context.Context, p *Pool, serverID string, cred http.Header, method string, params map[string]any, name string,
	parse func(json.RawMessage) (T, error)) (T, error) {
	var zero T
	s, err := p.server(serverID)
	if err != nil {
		return zero, err
	}
	c, err := s.admit(cred)
	if err != nil {
		return zero, err
	}
	cctx, cancel := context.WithTimeout(ctx, s.up.CallTimeout)
	defer cancel()
	raw, err := c.request(cctx, method, params, name)
	if err == nil {
		var res T
		if res, err = parse(raw); err == nil {
			s.report(ctx, nil, len(cred) > 0)
			return res, nil
		}
	}
	s.report(ctx, err, len(cred) > 0)
	return zero, err
}

// GetPrompt runs prompts/get on an upstream. args is the JSON object of string arguments (may be empty).
func (p *Pool) GetPrompt(ctx context.Context, serverID, name string, args json.RawMessage, cred http.Header) (*PromptResult, error) {
	params := map[string]any{"name": name}
	if a := bytes.TrimSpace(args); len(a) > 0 && !bytes.Equal(a, []byte("null")) {
		params["arguments"] = args
	}
	return readVia(ctx, p, serverID, cred, "prompts/get", params, name, parsePromptResult)
}

// ReadResource runs resources/read on an upstream.
func (p *Pool) ReadResource(ctx context.Context, serverID, uri string, cred http.Header) (*ReadResult, error) {
	return readVia(ctx, p, serverID, cred, "resources/read", map[string]any{"uri": uri}, uri, parseReadResult)
}
