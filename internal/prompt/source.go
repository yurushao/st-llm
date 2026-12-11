package prompt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// Ref names the prompt a request asks for.
type Ref struct {
	ID          string
	Version     int    // 0 = the latest
	Environment string // "" = the default serving environment
	Label       string // LiteLLM's prompt_label; the built-in registry and the generic contract do not use it
}

// Source is a place prompts come from: the gateway's own registry, or an external prompt service.
type Source interface {
	Get(ctx context.Context, ref Ref) (*Spec, error)
}

// StaticSource serves one compiled prompt whatever is asked for (a registry entry that holds its template).
type StaticSource struct{ Spec *Spec }

func (s StaticSource) Get(context.Context, Ref) (*Spec, error) { return s.Spec, nil }

// SourceError is a failure of an external prompt source. Its text names neither the address nor a credential.
type SourceError struct {
	Timeout bool
	Msg     string
}

func (e *SourceError) Error() string { return e.Msg }

// HTTP source defaults and bounds.
const (
	DefaultHTTPTimeout = 5 * time.Second
	MaxHTTPTimeout     = 10 * time.Second
	DefaultHTTPTTL     = 60 * time.Second
	MaxHTTPTTL         = time.Hour
	MaxHTTPBody        = 1 << 20
)

// HTTPConfig configures an HTTPSource.
type HTTPConfig struct {
	APIBase  string            // e.g. https://prompts.example.com ("/beta/litellm_prompt_management" is appended)
	APIKey   string            // sent as "Authorization: Bearer …" when set
	PromptID string            // the id the service knows the prompt by
	Query    map[string]string // provider_specific_query_params, added to every call
	Timeout  time.Duration     // one fetch, end to end (0 = DefaultHTTPTimeout)
	TTL      time.Duration     // how long a fetched prompt is reused (0 = no caching)
	// Client returns the client to call with; it is asked on every fetch so that a policy change (the
	// address policy lives in the client's dialer) applies at once. Redirects must not be followed.
	Client func() *http.Client
}

// HTTPSource fetches a prompt from a service that implements LiteLLM's generic prompt management contract:
//
//	GET {api_base}/beta/litellm_prompt_management?prompt_id=<id>[&<provider_specific_query_params>]
//	Authorization: Bearer <api_key>
//
//	200 {"prompt_id": "...", "prompt_template": [{"role": "system", "content": "..."}, ...],
//	     "prompt_template_model": "gpt-4o", "prompt_template_optional_params": {"temperature": 0.2}}
//
// The answer is compiled in the lenient dialect (Options.Lenient). It is cached for TTL; concurrent requests
// share one fetch. Any failure — transport, a status other than 200, a redirect, an oversized or malformed
// answer — is an error: the caller never proceeds without the prompt, and a failure is never cached.
type HTTPSource struct {
	cfg HTTPConfig
	url string

	mu      sync.Mutex
	spec    *Spec
	expires time.Time
	flight  *flight
}

type flight struct {
	done chan struct{}
	spec *Spec
	err  error
}

// NewHTTPSource validates the configuration. The address policy is not checked here: it belongs to the
// client's dialer (and to whoever stores the configuration).
func NewHTTPSource(cfg HTTPConfig) (*HTTPSource, error) {
	base := strings.TrimRight(strings.TrimSpace(cfg.APIBase), "/")
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, syntaxErr("api_base must be an http(s) URL without credentials, query or fragment")
	}
	if cfg.PromptID == "" {
		return nil, syntaxErr("the external prompt has no prompt_id")
	}
	if cfg.Client == nil {
		return nil, errors.New("prompt: HTTPConfig.Client is nil")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultHTTPTimeout
	}
	if cfg.Timeout > MaxHTTPTimeout {
		cfg.Timeout = MaxHTTPTimeout
	}
	if cfg.TTL > MaxHTTPTTL {
		cfg.TTL = MaxHTTPTTL
	}
	q := url.Values{}
	keys := make([]string, 0, len(cfg.Query))
	for k := range cfg.Query {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if k == "prompt_id" {
			return nil, syntaxErr("provider_specific_query_params cannot set prompt_id")
		}
		q.Set(k, cfg.Query[k])
	}
	q.Set("prompt_id", cfg.PromptID)
	return &HTTPSource{cfg: cfg, url: base + "/beta/litellm_prompt_management?" + q.Encode()}, nil
}

// Get returns the prompt, from the cache while it is fresh.
func (s *HTTPSource) Get(ctx context.Context, _ Ref) (*Spec, error) {
	s.mu.Lock()
	if s.spec != nil && time.Now().Before(s.expires) {
		spec := s.spec
		s.mu.Unlock()
		return spec, nil
	}
	f := s.flight
	if f == nil {
		f = &flight{done: make(chan struct{})}
		s.flight = f
		go s.fill(f)
	}
	s.mu.Unlock()
	select {
	case <-f.done:
		return f.spec, f.err
	case <-ctx.Done():
		return nil, &SourceError{Timeout: true, Msg: "the request ended while the external prompt was being fetched"}
	}
}

// fill runs one fetch for everybody waiting on f. It is not tied to any single caller's context: a caller
// that goes away must not fail the others.
func (s *HTTPSource) fill(f *flight) {
	defer func() {
		if r := recover(); r != nil {
			f.spec, f.err = nil, &SourceError{Msg: "the external prompt source failed"}
		}
		s.mu.Lock()
		s.flight = nil
		if f.err == nil && s.cfg.TTL > 0 {
			s.spec, s.expires = f.spec, time.Now().Add(s.cfg.TTL)
		}
		s.mu.Unlock()
		close(f.done)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.Timeout)
	defer cancel()
	f.spec, f.err = s.fetch(ctx)
}

func (s *HTTPSource) fetch(ctx context.Context) (*Spec, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return nil, &SourceError{Msg: "the external prompt source address is invalid"}
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	if s.cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+s.cfg.APIKey)
	}
	res, err := s.cfg.Client().Do(req)
	if err != nil {
		if ctx.Err() != nil || isTimeout(err) {
			return nil, &SourceError{Timeout: true, Msg: "the external prompt source did not answer in time"}
		}
		// The transport error may quote the URL (with its query): only its class is reported.
		return nil, &SourceError{Msg: "the external prompt source could not be reached (connection refused, address not allowed, or TLS failure)"}
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4<<10))
		if res.StatusCode >= 300 && res.StatusCode < 400 {
			return nil, &SourceError{Msg: fmt.Sprintf("the external prompt source answered with a redirect (%d), which is not followed", res.StatusCode)}
		}
		return nil, &SourceError{Msg: fmt.Sprintf("the external prompt source answered %d", res.StatusCode)}
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, MaxHTTPBody+1))
	if err != nil {
		if ctx.Err() != nil || isTimeout(err) {
			return nil, &SourceError{Timeout: true, Msg: "the external prompt source did not answer in time"}
		}
		return nil, &SourceError{Msg: "the answer of the external prompt source could not be read"}
	}
	if len(raw) > MaxHTTPBody {
		return nil, &SourceError{Msg: fmt.Sprintf("the answer of the external prompt source is larger than %d bytes", MaxHTTPBody)}
	}
	spec, err := ParseGenericResponse(raw)
	if err != nil {
		return nil, &SourceError{Msg: "the external prompt source returned an invalid prompt: " + err.Error()}
	}
	return spec, nil
}

func isTimeout(err error) bool {
	var t interface{ Timeout() bool }
	return errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &t) && t.Timeout())
}

// ParseGenericResponse compiles the answer of the generic prompt management contract.
func ParseGenericResponse(raw []byte) (*Spec, error) {
	var body struct {
		Template any            `json:"prompt_template"`
		Model    any            `json:"prompt_template_model"`
		Params   map[string]any `json:"prompt_template_optional_params"`
	}
	if err := DecodeJSON(bytes.NewReader(raw), &body); err != nil {
		return nil, syntaxErr("the answer is not a JSON object in the expected shape")
	}
	msgs, err := MessageDefs(body.Template)
	if err != nil {
		return nil, err
	}
	model := ""
	if body.Model != nil {
		m, ok := body.Model.(string)
		if !ok {
			return nil, syntaxErr("prompt_template_model must be a string")
		}
		model = m
	}
	spec, err := NewMessages(msgs, model, body.Params, nil, Options{Lenient: true})
	if err != nil {
		return nil, err
	}
	spec.Integration = IntegrationGeneric
	return spec, nil
}

// MessageDefs reads a prompt_template value: a list of {"role", "content"} objects with string contents, or
// one string (a single user message). nil is an empty list.
func MessageDefs(v any) ([]MessageDef, error) {
	switch t := v.(type) {
	case nil:
		return nil, nil
	case string:
		return []MessageDef{{Role: "user", Content: t}}, nil
	case []any:
		if len(t) > MaxMessages {
			return nil, limitErr("a prompt has at most %d messages", MaxMessages)
		}
		out := make([]MessageDef, 0, len(t))
		for i, e := range t {
			m, ok := e.(map[string]any)
			if !ok {
				return nil, syntaxErr("prompt_template[%d] must be an object with role and content", i)
			}
			for k := range m {
				if k != "role" && k != "content" {
					return nil, syntaxErr("prompt_template[%d]: unknown field %q (role, content)", i, clip(k))
				}
			}
			role, _ := m["role"].(string)
			content, isStr := m["content"].(string)
			if !isStr {
				return nil, syntaxErr("prompt_template[%d].content must be a string", i)
			}
			if !roles[role] {
				return nil, syntaxErr("prompt_template[%d].role must be system, developer, user or assistant", i)
			}
			out = append(out, MessageDef{Role: role, Content: content})
		}
		return out, nil
	}
	return nil, syntaxErr("prompt_template must be a list of {role, content} messages or a string")
}
