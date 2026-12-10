package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"stllm/internal/config"
)

func TestForwardedScheme(t *testing.T) {
	cases := []struct {
		name string
		hdr  [][2]string
		want int
	}{
		{"nothing", nil, schemeUnknown},
		{"xfp http", [][2]string{{"X-Forwarded-Proto", "http"}}, schemeInsecure},
		{"xfp https", [][2]string{{"X-Forwarded-Proto", "https"}}, schemeSecure},
		{"xfp case and space", [][2]string{{"X-Forwarded-Proto", "  HTTP "}}, schemeInsecure},
		{"xfp list, spoofed first hop", [][2]string{{"X-Forwarded-Proto", "https, http"}}, schemeInsecure},
		{"xfp list, inner hop http", [][2]string{{"X-Forwarded-Proto", "http,https"}}, schemeInsecure},
		{"xfp two header lines", [][2]string{{"X-Forwarded-Proto", "https"}, {"X-Forwarded-Proto", "http"}}, schemeInsecure},
		{"xfp ws", [][2]string{{"X-Forwarded-Proto", "ws"}}, schemeInsecure},
		{"xfp wss", [][2]string{{"X-Forwarded-Proto", "wss"}}, schemeSecure},
		{"xfp garbage", [][2]string{{"X-Forwarded-Proto", "gopher"}}, schemeUnknown},
		{"cf-visitor http", [][2]string{{"Cf-Visitor", `{"scheme":"http"}`}}, schemeInsecure},
		{"cf-visitor https", [][2]string{{"Cf-Visitor", `{"scheme":"https"}`}}, schemeSecure},
		{"cf-visitor malformed", [][2]string{{"Cf-Visitor", `{"scheme":`}}, schemeUnknown},
		{"cf-visitor http beats xfp https", [][2]string{{"X-Forwarded-Proto", "https"}, {"Cf-Visitor", `{"scheme":"http"}`}}, schemeInsecure},
		{"forwarded http", [][2]string{{"Forwarded", "for=192.0.2.60;proto=http;by=203.0.113.43"}}, schemeInsecure},
		{"forwarded https", [][2]string{{"Forwarded", "for=192.0.2.60; Proto=https"}}, schemeSecure},
		{"forwarded quoted", [][2]string{{"Forwarded", `for="[2001:db8::1]:4711";proto="http"`}}, schemeInsecure},
		{"forwarded two hops", [][2]string{{"Forwarded", "for=192.0.2.60;proto=https, for=198.51.100.17;proto=http"}}, schemeInsecure},
		{"forwarded without proto", [][2]string{{"Forwarded", "for=192.0.2.60"}}, schemeUnknown},
		{"forwarded http beats xfp https", [][2]string{{"X-Forwarded-Proto", "https"}, {"Forwarded", "proto=http"}}, schemeInsecure},
	}
	for _, c := range cases {
		h := http.Header{}
		for _, kv := range c.hdr {
			h.Add(kv[0], kv[1])
		}
		if got := forwardedScheme(h); got != c.want {
			t.Errorf("%s: got %d want %d", c.name, got, c.want)
		}
	}
}

func TestRequireHTTPSBehindTrustedProxy(t *testing.T) {
	// The test client connects from 127.0.0.1, which plays the tunnel / reverse proxy here.
	h := newHarness(t, "server:\n  trusted_proxies: [127.0.0.1/32, \"::1/128\"]\n  require_https: true\n")
	key, _ := h.genKey(map[string]any{"models": []string{"chat-ok"}})
	chat := map[string]any{"model": "chat-ok", "messages": []any{map[string]any{"role": "user", "content": "hi"}}}
	before := h.mock.Total()

	insecure := [][]string{
		{"X-Forwarded-Proto", "http"},
		{"X-Forwarded-Proto", "HTTP"},
		{"X-Forwarded-Proto", "https, http"},
		{"Cf-Visitor", `{"scheme":"http"}`},
		{"Forwarded", "for=203.0.113.7;proto=http"},
		{"X-Forwarded-Proto", "https", "Cf-Visitor", `{"scheme":"http"}`},
		{"X-Forwarded-Proto", "https", "Forwarded", `proto="http"`},
	}
	for _, hdr := range insecure {
		// The refusal comes before authentication: a valid key, an invalid key and no key get the same answer,
		// on the data plane, the management plane, MCP and the SSO entry point alike.
		for _, k := range []string{key, "sk-not-a-key-0000000000000000", ""} {
			r := h.do("POST", "/v1/chat/completions", k, chat, hdr...)
			var body struct {
				Error struct{ Message, Type, Code string }
			}
			_ = json.Unmarshal(r.Body, &body)
			if r.Status != http.StatusForbidden || body.Error.Code != codeHTTPSRequired || !strings.Contains(body.Error.Message, "https://") {
				t.Fatalf("%v key=%q: %d %s", hdr, k, r.Status, r.Body)
			}
			if r.Header.Get("Location") != "" || r.Header.Get("Strict-Transport-Security") != "" || r.Header.Get("Cache-Control") != "no-store" {
				t.Fatalf("%v: refusal headers: %v", hdr, r.Header)
			}
			if r.Header.Get("X-Request-Id") == "" || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				t.Fatalf("%v: refusal must be a JSON error with a request id: %v", hdr, r.Header)
			}
		}
		for _, p := range [][2]string{{"GET", "/key/list"}, {"POST", "/key/generate"}, {"POST", "/mcp"}, {"GET", "/v1/models"},
			{"GET", "/sso/config"}, {"GET", "/health/readiness"}, {"POST", "/ui/"}, {"GET", "/ui/extra"}, {"OPTIONS", "/v1/chat/completions"}} {
			if r := h.do(p[0], p[1], masterKey, nil, hdr...); r.Status != http.StatusForbidden || r.Header.Get("Location") != "" {
				t.Fatalf("%v %s %s: %d %v", hdr, p[0], p[1], r.Status, r.Header)
			}
		}
	}
	if got := h.mock.Total(); got != before {
		t.Fatalf("refused requests reached the upstream: %d → %d", before, got)
	}
	// A refused request with an invalid key was never authenticated: it did not feed the invalid-credential throttle.
	if r := h.do("POST", "/v1/chat/completions", key, chat, "X-Forwarded-Proto", "https"); r.Status != 200 {
		t.Fatalf("https request after the refusals: %d %s", r.Status, r.Body)
	}

	// The console page (no credential in the request) is redirected: same host, same path, query dropped.
	for _, p := range []string{"/ui", "/ui/", "/", "/ui/?next=//evil.example"} {
		for _, method := range []string{"GET", "HEAD"} {
			req, _ := http.NewRequest(method, h.gw.URL+p, nil)
			req.Host = "gw.corp.example"
			req.Header.Set("X-Forwarded-Proto", "http")
			req.Header.Set("X-Forwarded-Host", "evil.example")
			res, err := noRedirect.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			want := "https://gw.corp.example" + strings.SplitN(p, "?", 2)[0]
			if res.StatusCode != http.StatusPermanentRedirect || res.Header.Get("Location") != want || res.Header.Get("Cache-Control") != "no-store" {
				t.Fatalf("%s %s: %d → %q", method, p, res.StatusCode, res.Header.Get("Location"))
			}
		}
	}

	// https through the proxy: served, with HSTS — on successes and on errors.
	for _, hdr := range [][]string{{"X-Forwarded-Proto", "https"}, {"Cf-Visitor", `{"scheme":"https"}`}, {"Forwarded", "for=203.0.113.7;proto=https"}} {
		r := h.do("POST", "/v1/chat/completions", key, chat, hdr...)
		if r.Status != 200 || r.Header.Get("Strict-Transport-Security") != hstsValue {
			t.Fatalf("%v: %d hsts=%q", hdr, r.Status, r.Header.Get("Strict-Transport-Security"))
		}
		if r := h.do("GET", "/key/list", "sk-not-a-key-0000000000000000", nil, hdr...); r.Status != 401 || r.Header.Get("Strict-Transport-Security") != hstsValue {
			t.Fatalf("%v error response: %d hsts=%q", hdr, r.Status, r.Header.Get("Strict-Transport-Security"))
		}
		if r := h.do("GET", "/ui/", "", nil, hdr...); r.Status != 200 || r.Header.Get("Strict-Transport-Security") != hstsValue {
			t.Fatalf("%v console: %d", hdr, r.Status)
		}
	}
	// No statement from the proxy (a local health probe): served, no HSTS (the scheme is not known).
	if r := h.do("GET", "/health/readiness", "", nil); r.Status != 200 || r.Header.Get("Strict-Transport-Security") != "" {
		t.Fatalf("probe without forwarding headers: %d %v", r.Status, r.Header)
	}
}

func TestRequireHTTPSIgnoresUntrustedPeers(t *testing.T) {
	// The test client (127.0.0.1) is NOT a trusted proxy here: whatever it claims about the scheme is ignored.
	h := newHarness(t, "server:\n  trusted_proxies: [10.0.0.0/8]\n  require_https: true\n")
	key, _ := h.genKey(map[string]any{"models": []string{"chat-ok"}})
	chat := map[string]any{"model": "chat-ok", "messages": []any{map[string]any{"role": "user", "content": "hi"}}}
	for _, hdr := range [][]string{
		{"X-Forwarded-Proto", "http"}, {"Cf-Visitor", `{"scheme":"http"}`}, {"Forwarded", "proto=http"},
		{"X-Forwarded-Proto", "https"}, {"Cf-Visitor", `{"scheme":"https"}`}, {"Forwarded", "proto=https"},
		{"X-Forwarded-Proto", "http", "X-Forwarded-For", "10.1.2.3"}, // naming a trusted address does not make the peer trusted
	} {
		r := h.do("POST", "/v1/chat/completions", key, chat, hdr...)
		if r.Status != 200 {
			t.Fatalf("%v from an untrusted peer must be ignored (served as a direct request): %d %s", hdr, r.Status, r.Body)
		}
		// A spoofed "https" must not earn HSTS either: the header would pin a browser to a scheme nobody verified.
		if r.Header.Get("Strict-Transport-Security") != "" {
			t.Fatalf("%v from an untrusted peer produced HSTS", hdr)
		}
		req, _ := http.NewRequest("GET", h.gw.URL+"/ui/", nil)
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		res, err := noRedirect.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 200 || res.Header.Get("Location") != "" {
			t.Fatalf("%v: console from an untrusted peer: %d", hdr, res.StatusCode)
		}
	}
}

func TestRequireHTTPSOffByDefaultAndTLSListener(t *testing.T) {
	// Default (off): forwarded headers change nothing and no HSTS is sent, even from a trusted proxy.
	h := newHarness(t, "server:\n  trusted_proxies: [127.0.0.1/32]\n")
	for _, proto := range []string{"http", "https"} {
		r := h.do("GET", "/health/readiness", "", nil, "X-Forwarded-Proto", proto)
		if r.Status != 200 || r.Header.Get("Strict-Transport-Security") != "" {
			t.Fatalf("require_https off, proto %s: %d %v", proto, r.Status, r.Header)
		}
	}

	// TLS on the listener itself, untrusted peer: https is known first-hand (HSTS), forwarded headers are ignored.
	h2 := newHarness(t, "server:\n  trusted_proxies: [10.0.0.0/8]\n  require_https: true\n")
	ts := httptest.NewTLSServer(h2.app.Handler())
	defer ts.Close()
	req, _ := http.NewRequest("GET", ts.URL+"/health/readiness", nil)
	req.Header.Set("X-Forwarded-Proto", "http")
	res, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 || res.Header.Get("Strict-Transport-Security") != hstsValue {
		t.Fatalf("TLS listener: %d hsts=%q", res.StatusCode, res.Header.Get("Strict-Transport-Security"))
	}

	// TLS between a trusted proxy and the gateway says nothing about the client: the proxy's report decides.
	h3 := newHarness(t, "server:\n  trusted_proxies: [127.0.0.1/32, \"::1/128\"]\n  require_https: true\n")
	ts3 := httptest.NewTLSServer(h3.app.Handler())
	defer ts3.Close()
	req, _ = http.NewRequest("GET", ts3.URL+"/health/readiness", nil)
	req.Header.Set("X-Forwarded-Proto", "http")
	if res, err = ts3.Client().Do(req); err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("re-encrypting proxy reporting an http client: %d", res.StatusCode)
	}
}

func TestRequireHTTPSNeedsAProtocolSource(t *testing.T) {
	dir := t.TempDir()
	write := func(server string) string {
		p := filepath.Join(dir, "c.yaml")
		body := "general:\n  master_key: " + masterKey + "\n  secret_key: test-secret-key-0123456789abcdef\n  database_url: sqlite://" + dir + "/x.db\n" + server
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if _, err := config.Load(write("server:\n  require_https: true\n")); err == nil || !strings.Contains(err.Error(), "require_https") {
		t.Fatalf("require_https without trusted_proxies or TLS must be refused at load: %v", err)
	}
	if _, err := config.Load(write("server:\n  require_https: true\n  trusted_proxies: [127.0.0.1]\n")); err != nil {
		t.Fatalf("require_https with trusted_proxies: %v", err)
	}
}
