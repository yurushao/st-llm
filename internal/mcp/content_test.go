package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"stllm/internal/mcp/mcptest"
)

func promptNames(ps []Prompt) string {
	var n []string
	for _, p := range ps {
		n = append(n, p.Name)
	}
	return strings.Join(n, ",")
}

func TestPromptsAndResourcesAcrossTransports(t *testing.T) {
	for _, mode := range []string{mcptest.ModeStreamable, mcptest.ModeSSE, mcptest.ModeModern} {
		t.Run(mode, func(t *testing.T) {
			fake := mcptest.New(mcptest.Options{Mode: mode, Prompts: true, Resources: true, PageSize: 2})
			ts := serve(t, fake)
			transport := TransportHTTP
			if mode == mcptest.ModeSSE {
				transport = TransportSSE
			}
			p, _ := newPool(t, upstream(ts.URL, transport))
			ctx := context.Background()

			caps, err := p.Capabilities(ctx, "srv1", nil)
			if err != nil || !caps.Tools || !caps.Prompts || !caps.Resources {
				t.Fatalf("capabilities: %+v %v", caps, err)
			}
			prompts, err := p.ListPrompts(ctx, "srv1", nil)
			// Paged upstream (2 per page); the prompt whose name carries a control character is dropped.
			if err != nil || promptNames(prompts) != "greet,review,leak,echo-args" {
				t.Fatalf("prompts: %q %v", promptNames(prompts), err)
			}
			if w := prompts[0].Wire("fake-greet"); w["name"] != "fake-greet" || w["title"] != "Greeting" || w["icons"] != nil || w["_meta"] != nil {
				t.Fatalf("prompt wire: %v", w)
			}
			if a := prompts[0].Arguments; len(a) != 1 || a[0].Name != "name" || !a[0].Required {
				t.Fatalf("prompt arguments: %+v", a)
			}
			res, err := p.ListResources(ctx, "srv1", nil)
			if err != nil || len(res) != 4 || res[0].URI != "file:///docs/readme.md" || string(res[0].Size) != "21" || res[0].Annotations == nil {
				t.Fatalf("resources: %+v %v", res, err) // "not a uri" is dropped
			}
			tpl, err := p.ListResourceTemplates(ctx, "srv1", nil)
			if err != nil || len(tpl) != 2 || tpl[0].URITemplate != "file:///docs/{name}" {
				t.Fatalf("templates: %+v %v", tpl, err)
			}
			// Lists are cached: listing again asks nobody (prompts/get counters are the only thing that moves).
			for i := 0; i < 3; i++ {
				_, _ = p.ListPrompts(ctx, "srv1", nil)
			}

			pr, err := p.GetPrompt(ctx, "srv1", "greet", json.RawMessage(`{"name":"Ada"}`), nil)
			if err != nil || len(pr.Messages) != 2 || pr.Description != "A greeting" {
				t.Fatalf("prompts/get: %+v %v", pr, err)
			}
			wire, _ := json.Marshal(pr.Wire(false))
			if !strings.Contains(string(wire), "Hello, Ada!") || strings.Contains(string(wire), "_meta") || strings.Contains(string(wire), "upstream-internal") {
				t.Fatalf("prompts/get wire: %s", wire)
			}
			pr, err = p.GetPrompt(ctx, "srv1", "review", nil, nil)
			if err != nil || pr.Messages[0]["content"].(map[string]any)["resource"].(map[string]any)["uri"] != "file:///docs/readme.md" ||
				pr.Messages[1]["content"].(map[string]any)["type"] != "resource_link" {
				t.Fatalf("embedded resource: %+v %v", pr, err)
			}
			var re *RPCError
			if _, err = p.GetPrompt(ctx, "srv1", "greet", nil, nil); !errors.As(err, &re) || re.Code != CodeInvalidParams {
				t.Fatalf("missing argument: %v", err)
			}
			if _, err = p.GetPrompt(ctx, "srv1", "nope", nil, nil); !errors.As(err, &re) {
				t.Fatalf("unknown prompt: %v", err)
			}

			rr, err := p.ReadResource(ctx, "srv1", "file:///docs/readme.md", nil)
			if err != nil || len(rr.Contents) != 1 || rr.Contents[0]["text"] != "# Readme\nhello world\n" || rr.Contents[0]["_meta"] != nil {
				t.Fatalf("resources/read: %+v %v", rr, err)
			}
			if rr, err = p.ReadResource(ctx, "srv1", "file:///img/logo.png", nil); err != nil || rr.Contents[0]["blob"] == nil || rr.Contents[0]["mimeType"] != "image/png" {
				t.Fatalf("blob: %+v %v", rr, err)
			}
			if rr, err = p.ReadResource(ctx, "srv1", "file:///docs/via-template.txt", nil); err != nil || rr.Contents[0]["text"] != "doc: via-template.txt" {
				t.Fatalf("template read: %+v %v", rr, err)
			}
			wantCode := -32002
			if mode == mcptest.ModeModern {
				wantCode = CodeInvalidParams
			}
			if _, err = p.ReadResource(ctx, "srv1", "nope://x", nil); !errors.As(err, &re) || re.Code != wantCode {
				t.Fatalf("missing resource: %v", err)
			}
			// The upstream's own JSON-RPC errors do not make it unhealthy.
			if h := p.Health("srv1"); h.Status != "healthy" {
				t.Fatalf("health after rpc errors: %+v", h)
			}
			if fake.Reads("greet") != 2 || fake.Reads("file:///docs/readme.md") != 1 {
				t.Fatalf("upstream counters: greet=%d readme=%d", fake.Reads("greet"), fake.Reads("file:///docs/readme.md"))
			}
		})
	}
}

func TestListsOfAServerWithoutTheCapabilityAskNobody(t *testing.T) {
	var methods sync.Map
	fake := mcptest.New(mcptest.Options{}) // tools only
	ts := serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			methods.Store(r.Header.Get("X-Seen"), true)
		}
		fake.ServeHTTP(w, r)
	}))
	p, _ := newPool(t, upstream(ts.URL, TransportHTTP))
	ctx := context.Background()
	caps, err := p.Capabilities(ctx, "srv1", nil)
	if err != nil || caps.Prompts || caps.Resources || !caps.Tools {
		t.Fatalf("caps: %+v %v", caps, err)
	}
	if l, err := p.ListPrompts(ctx, "srv1", nil); err != nil || len(l) != 0 {
		t.Fatalf("prompts of a tools-only server: %v %v", l, err)
	}
	if l, err := p.ListResources(ctx, "srv1", nil); err != nil || len(l) != 0 {
		t.Fatalf("resources of a tools-only server: %v %v", l, err)
	}
	// The fake answers "Method not found" to prompts/list: had the client asked, the list call would have
	// returned an RPC error instead of an empty list.
	if h := p.Health("srv1"); h.Status != "healthy" {
		t.Fatalf("health: %+v", h)
	}
}

func TestContentListsServedStaleAndCapsRememberedThroughOutage(t *testing.T) {
	fake := mcptest.New(mcptest.Options{Prompts: true, Resources: true})
	ts := serve(t, fake)
	up := upstream(ts.URL, TransportHTTP)
	up.ToolsTTL = 30 * time.Millisecond
	p, _ := newPool(t, up)
	ctx := context.Background()
	if l, err := p.ListPrompts(ctx, "srv1", nil); err != nil || len(l) != 4 {
		t.Fatalf("warm-up: %v %v", l, err)
	}
	fake.SetDown(true)
	fake.ExpireSessions()
	time.Sleep(40 * time.Millisecond)
	if l, err := p.ListPrompts(ctx, "srv1", nil); err != nil || len(l) != 4 {
		t.Fatalf("stale list during the outage: %v %v", l, err)
	}
	if _, err := p.GetPrompt(ctx, "srv1", "greet", json.RawMessage(`{"name":"x"}`), nil); err == nil {
		t.Fatal("prompts/get must fail while the upstream is down")
	}
	_, _ = p.GetPrompt(ctx, "srv1", "greet", json.RawMessage(`{"name":"x"}`), nil)
	if caps, err := p.Capabilities(ctx, "srv1", nil); err != nil || !caps.Prompts || !caps.Resources {
		t.Fatalf("capabilities must be remembered through an outage: %+v %v", caps, err)
	}
	if _, err := p.ReadResource(ctx, "srv1", "file:///docs/readme.md", nil); ErrorKind(err) != "cooldown" {
		t.Fatalf("cooldown must fail fast: %v", err)
	}
}

func TestResultValidation(t *testing.T) {
	for name, raw := range map[string]string{
		"bad role":            `{"messages":[{"role":"system","content":{"type":"text","text":"x"}}]}`,
		"unknown content":     `{"messages":[{"role":"user","content":{"type":"widget","html":"<b>"}}]}`,
		"text without text":   `{"messages":[{"role":"user","content":{"type":"text"}}]}`,
		"input required":      `{"resultType":"input_required","inputRequests":{}}`,
		"resource bad uri":    `{"messages":[{"role":"user","content":{"type":"resource","resource":{"uri":"no scheme","text":"x"}}}]}`,
		"messages not a list": `{"messages":{}}`,
	} {
		if _, err := parsePromptResult(json.RawMessage(raw)); err == nil {
			t.Errorf("parsePromptResult accepted %s", name)
		}
	}
	for name, raw := range map[string]string{
		"no text or blob": `{"contents":[{"uri":"a:b"}]}`,
		"bad uri":         `{"contents":[{"uri":"a b","text":"x"}]}`,
		"input required":  `{"resultType":"input_required"}`,
	} {
		if _, err := parseReadResult(json.RawMessage(raw)); err == nil {
			t.Errorf("parseReadResult accepted %s", name)
		}
	}
	for s, want := range map[string]bool{"file:///a": true, "a:b": true, "x-y+z.1:rest": true, "": false, "nocolon": false, ":x": false,
		"1a:b": false, "a b:c": false, "a:b c": false, "a:b\n": false, "a:" + strings.Repeat("x", 3000): false} {
		if ValidURI(s) != want {
			t.Errorf("ValidURI(%q) = %v", s, !want)
		}
	}
	for s, want := range map[string]bool{"greet": true, "代码评审": true, "a b": true, "": false, " a": false, "a\x00": false, strings.Repeat("x", 129): false} {
		if ValidPromptName(s) != want {
			t.Errorf("ValidPromptName(%q) = %v", s, !want)
		}
	}
}

// ---------------------------------------------------------------- OAuth client credentials

func oauthUpstream(url string, ts *httptest.Server, tok *mcptest.TokenServer) *Upstream {
	up := upstream(url, TransportHTTP)
	up.OAuth = &OAuthClientCredentials{TokenURL: ts.URL + "/token", ClientID: tok.ClientID, ClientSecret: tok.ClientSecret,
		Scopes: []string{"mcp:read", "mcp:call"}, Audience: "https://api.example", Resource: url}
	return up
}

func TestOAuthClientCredentialsTokenLifecycle(t *testing.T) {
	tok := mcptest.NewTokenServer("gw-client", "s3cr3t/+=&")
	as := serve(t, tok)
	fake := mcptest.New(mcptest.Options{Tokens: tok})
	ts := serve(t, fake)
	p, _ := newPool(t, oauthUpstream(ts.URL, as, tok))
	ctx := context.Background()

	// Many concurrent first requests: one token request (single flight), every call authorised.
	var wg sync.WaitGroup
	var failed atomic.Int64
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if r, err := p.CallTool(ctx, "srv1", "echo", args(map[string]any{"text": "hi"}), nil); err != nil || firstText(t, r) != "echo: hi" {
				failed.Add(1)
			}
		}()
	}
	wg.Wait()
	if failed.Load() != 0 || tok.Issued() != 1 {
		t.Fatalf("failed=%d tokens=%d", failed.Load(), tok.Issued())
	}
	form := tok.Forms()[0]
	if form.Get("grant_type") != "client_credentials" || form.Get("scope") != "mcp:read mcp:call" || form.Get("audience") != "https://api.example" ||
		form.Get("resource") != ts.URL || form.Get("client_id") != "gw-client" || form.Get("client_secret") != "s3cr3t/+=&" {
		t.Fatalf("token request form: %v", form)
	}
	// The upstream saw the token, not the client secret.
	hdr := fake.CallHeaders()[0]
	if !strings.HasPrefix(hdr.Get("Authorization"), "Bearer tok-1-") {
		t.Fatalf("upstream Authorization: %q", hdr.Get("Authorization"))
	}

	// The authorization server revokes the token: the upstream answers 401, the gateway fetches a new token
	// and retries once — the caller sees a success.
	tok.RevokeAll()
	if r, err := p.CallTool(ctx, "srv1", "echo", args(map[string]any{"text": "again"}), nil); err != nil || firstText(t, r) != "echo: again" {
		t.Fatalf("call after revocation: %v", err)
	}
	if tok.Issued() != 2 {
		t.Fatalf("tokens after revocation: %d", tok.Issued())
	}
	if h := p.Health("srv1"); h.Status != "healthy" {
		t.Fatalf("health: %+v", h)
	}

	// A caller-supplied Authorization for this upstream takes precedence: no gateway token is attached.
	_, err := p.CallTool(ctx, "srv1", "echo", args(map[string]any{"text": "x"}), http.Header{"Authorization": {"Bearer callers-own"}})
	if ErrorKind(err) != "auth" || tok.Issued() != 2 {
		t.Fatalf("caller credential: %v (tokens %d)", err, tok.Issued())
	}
}

func TestOAuthEarlyRefreshAndBasicAuth(t *testing.T) {
	tok := mcptest.NewTokenServer("id with space", "p@ss:word")
	tok.Basic = true
	tok.ExpiresIn = 6 // refreshed 3s early (margin capped at half the lifetime)
	as := serve(t, tok)
	fake := mcptest.New(mcptest.Options{Tokens: tok})
	ts := serve(t, fake)
	up := oauthUpstream(ts.URL, as, tok)
	up.OAuth.AuthMethod, up.OAuth.Resource, up.OAuth.Audience, up.OAuth.Scopes = OAuthAuthBasic, "", "", nil
	p, _ := newPool(t, up)
	ctx := context.Background()
	if _, err := p.ListTools(ctx, "srv1", nil); err != nil {
		t.Fatalf("basic client authentication: %v", err)
	}
	form := tok.Forms()[0]
	if form.Has("client_secret") || form.Has("client_id") || form.Has("resource") || form.Has("audience") || form.Has("scope") {
		t.Fatalf("form with client_secret_basic and nothing optional: %v", form)
	}
	if got := refreshAt(time.Unix(0, 0), 6*time.Second).Unix(); got != 3 {
		t.Fatalf("refreshAt(6s) = %d", got)
	}
	if got := refreshAt(time.Unix(0, 0), time.Hour).Unix(); got != 3540 {
		t.Fatalf("refreshAt(1h) = %d", got)
	}
	if got := refreshAt(time.Unix(0, 0), 100*time.Second).Unix(); got != 90 {
		t.Fatalf("refreshAt(100s) = %d", got)
	}
	// Force the cached token past its refresh point: the next request fetches a new one before any 401.
	s, _ := p.server("srv1")
	s.tokens.mu.Lock()
	s.tokens.fresh = time.Now().Add(-time.Second)
	s.tokens.mu.Unlock()
	if _, err := p.CallTool(ctx, "srv1", "echo", args(map[string]any{"text": "x"}), nil); err != nil || tok.Issued() != 2 {
		t.Fatalf("early refresh: %v tokens=%d", err, tok.Issued())
	}
}

func TestOAuthFailuresAreSafeAndCounted(t *testing.T) {
	tok := mcptest.NewTokenServer("gw-client", "the-client-secret-value")
	as := serve(t, tok)
	fake := mcptest.New(mcptest.Options{Tokens: tok})
	ts := serve(t, fake)
	up := oauthUpstream(ts.URL, as, tok)
	up.OAuth.ClientSecret = "wrong"
	p, events := newPool(t, up)
	ctx := context.Background()

	_, err := p.ListTools(ctx, "srv1", nil)
	var oe *OAuthError
	if !errors.As(err, &oe) || oe.Status != 401 || oe.Code != "invalid_client" || ErrorKind(err) != "oauth" {
		t.Fatalf("invalid client: %v", err)
	}
	// The authorization server's description (which echoes the secret and markup) never reaches an error string.
	for _, s := range []string{err.Error(), SafeError(err), p.Health("srv1").LastError} {
		if strings.Contains(s, "the-client-secret-value") || strings.Contains(s, "wrong") || strings.Contains(s, "<script>") || strings.Contains(s, as.URL) {
			t.Fatalf("unsafe error text: %q", s)
		}
	}
	// A failing token endpoint is not hammered: the next call within the back-off reuses the failure.
	before := len(tok.Forms())
	for i := 0; i < 5; i++ {
		_, _ = p.CallTool(ctx, "srv1", "echo", args(map[string]any{"text": "x"}), nil)
	}
	if got := len(tok.Forms()); got != before {
		t.Fatalf("token endpoint asked %d more times during the back-off", got-before)
	}
	// …and the failures feed the health state (cooldown after AllowedFails).
	eventually(t, "cooldown after repeated token failures", func() bool {
		_, e := p.CallTool(ctx, "srv1", "echo", args(map[string]any{"text": "x"}), nil)
		return ErrorKind(e) == "cooldown"
	})
	_ = events

	// Token responses that must be refused.
	for name, h := range map[string]http.HandlerFunc{
		"not json": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("tok")) },
		"mac token": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"abc","token_type":"mac"}`))
		},
		"header injection": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"abc\r\nX-Evil: 1","token_type":"Bearer"}`))
		},
		"redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, ts.URL, http.StatusTemporaryRedirect)
		},
		"huge": func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"` + strings.Repeat("a", 100<<10) + `","token_type":"Bearer"}`))
		},
	} {
		bad := serve(t, h)
		src := newTokenSource(&OAuthClientCredentials{TokenURL: bad.URL, ClientID: "a", ClientSecret: "b"},
			&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, "", time.Second)
		if tk, err := src.Token(ctx); err == nil {
			t.Errorf("%s: accepted token %q", name, tk)
		}
	}
}

func TestOAuthTokenEndpointObeysTheDialGuard(t *testing.T) {
	tok := mcptest.NewTokenServer("a", "b")
	as := serve(t, tok) // loopback
	fake := mcptest.New(mcptest.Options{})
	ts := serve(t, fake)
	up := oauthUpstream(ts.URL, as, tok)
	up.Policy = GuardPolicy{AllowPrivate: true} // API-added server: loopback is refused at dial time
	p, _ := newPool(t, up)
	_, err := p.ListTools(context.Background(), "srv1", nil)
	if ErrorKind(err) != "oauth" || tok.Issued() != 0 || len(tok.Forms()) != 0 {
		t.Fatalf("token endpoint on a refused address: %v (requests %d)", err, len(tok.Forms()))
	}
}
