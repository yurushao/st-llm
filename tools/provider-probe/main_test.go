package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"stllm/internal/core"
	"stllm/internal/preset"
)

func TestClassify(t *testing.T) {
	for _, c := range []struct {
		status int
		body   string
		want   string
	}{
		{401, ``, classAuthRejected},
		{401, `<html>login</html>`, classAuthRejected},
		{403, `{"message":"Forbidden: authentication failed"}`, classAuthRejected},
		{403, `<!doctype html><title>403</title>`, classOther}, // a WAF page is not the API
		{403, ` `, classOther},
		{404, `{"error":{"message":"Invalid API key"}}`, classNotFound}, // the status decides
		{405, ``, classNotFound},
		{400, `{"error":{"message":"API key not valid. Please pass a valid API key."}}`, classAuthRejected},
		{200, `{"success":false,"error":"Authenticator is incorrect"}`, classAuthRejected},
		{500, `{"error":{"code":"invalid_api_key"}}`, classAuthRejected},
		{400, `{"error":{"message":"Invalid model id: probe"}}`, classOther},
		{410, `{"error":{"message":"try again"}}`, classOther},
		{200, `OK`, classOther},
		{400, `<html><body>please login</body></html>`, classOther},
		{302, ``, classOther},
	} {
		if got, reason := classify(c.status, []byte(c.body)); got != c.want {
			t.Errorf("classify(%d, %q) = %s (%s), want %s", c.status, c.body, got, reason, c.want)
		}
	}
}

func TestBuildTarget(t *testing.T) {
	oa := func(base string) preset.Preset {
		return preset.Preset{Name: "x", APIBase: base, Format: core.FormatOpenAI, Region: core.RegionGlobal}
	}
	for base, want := range map[string]string{
		"":                           "no default api_base",
		"http://127.0.0.1:11434/v1":  "private or placeholder host",
		"https://10.1.2.3/v1":        "private or placeholder host",
		"https://192.168.1.9/v1":     "private or placeholder host",
		"https://gateway/v1":         "private or placeholder host",
		"https://llm.internal/v1":    "private or placeholder host",
		"https://api.example.com/v1": "private or placeholder host",
		"https://{resource}.host/v1": "unparseable api_base",
		"http://api.vendor.ai/v1":    "not https",
	} {
		if _, skip := buildTarget(oa(base)); skip != want {
			t.Errorf("%q: skip %q, want %q", base, skip, want)
		}
	}
	p := oa("https://api.vendor.ai/v1")
	p.Region = core.RegionPrivate
	if _, skip := buildTarget(p); skip == "" {
		t.Error("a private-region preset must not be probed")
	}

	tg, skip := buildTarget(oa("https://api.vendor.ai/v1"))
	if skip != "" || tg.URL != "https://api.vendor.ai/v1/chat/completions" || tg.Method != "POST" ||
		tg.Header["Authorization"] != "Bearer "+invalidKey || !strings.Contains(tg.Body, `"model":"probe"`) {
		t.Errorf("openai target: %+v (%s)", tg, skip)
	}
	p = oa("https://api.vendor.ai/v1")
	p.ProbeEndpoint, p.ProbeModel = "embeddings", "embed-1"
	if tg, _ = buildTarget(p); tg.URL != "https://api.vendor.ai/v1/embeddings" || !strings.Contains(tg.Body, `"model":"embed-1"`) {
		t.Errorf("embeddings target: %+v", tg)
	}
	for base, want := range map[string]string{
		"https://api.vendor.ai":           "https://api.vendor.ai/v1/messages",
		"https://api.vendor.ai/anthropic": "https://api.vendor.ai/anthropic/v1/messages",
		"https://api.vendor.ai/v1":        "https://api.vendor.ai/v1/messages",
	} {
		tg, _ = buildTarget(preset.Preset{Name: "a", APIBase: base, Format: core.FormatAnthropic, Region: core.RegionGlobal})
		if tg.URL != want || tg.Header["X-Api-Key"] != invalidKey || tg.Header["Authorization"] != "" {
			t.Errorf("anthropic %q: %+v", base, tg)
		}
	}
	tg, _ = buildTarget(preset.Preset{Name: "g", APIBase: "https://g.vendor.ai/v1beta", Format: core.FormatGemini, Region: core.RegionGlobal})
	if tg.URL != "https://g.vendor.ai/v1beta/models/probe:generateContent" || tg.Header["X-Goog-Api-Key"] != invalidKey {
		t.Errorf("gemini target: %+v", tg)
	}
	if _, skip = buildTarget(preset.Preset{Name: "w", APIBase: "https://w.vendor.ai", Format: core.FormatOpenAI, Region: core.RegionGlobal, Adapter: "watsonx"}); skip == "" {
		t.Error("an adapter without a probe must be skipped")
	}
}

// Every request the tool would send for the real presets goes to a public https host and carries only the
// invalid key.
func TestPresetTargetsAreHarmless(t *testing.T) {
	n := 0
	for _, p := range preset.All() {
		tg, skip := buildTarget(p)
		if skip != "" {
			continue
		}
		n++
		if !strings.HasPrefix(tg.URL, "https://") || !strings.HasPrefix(tg.URL, strings.TrimRight(p.APIBase, "/")+"/") {
			t.Errorf("%s: url %q", p.Name, tg.URL)
		}
		for k, v := range tg.Header {
			if !strings.Contains(v, invalidKey) && k != "Anthropic-Version" {
				t.Errorf("%s: header %s=%q", p.Name, k, v)
			}
		}
	}
	if n < 70 {
		t.Fatalf("only %d probe targets", n)
	}
}

// The HTTP request is sent exactly once, is not redirected, and carries a neutral User-Agent.
func TestProbeSendsOneRequest(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.UserAgent() != userAgent || r.Header.Get("Authorization") != "Bearer "+invalidKey {
			t.Errorf("request headers: %v", r.Header)
		}
		switch r.URL.Path {
		case "/redirect/chat/completions":
			http.Redirect(w, r, "/v1/chat/completions", http.StatusFound)
		case "/slow/chat/completions":
			time.Sleep(1500 * time.Millisecond)
		default:
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":{"message":"bad key from 203.0.113.7"}}`))
		}
	}))
	defer srv.Close()
	client := newClient(300 * time.Millisecond)
	client.Transport = srv.Client().Transport // trust the test certificate; the redirect policy stays the probe's
	do := func(path string) Result {
		return probe(context.Background(), client, target{Name: "t", Method: http.MethodPost, URL: srv.URL + path + "/chat/completions",
			Header: map[string]string{"Authorization": "Bearer " + invalidKey}, Body: `{}`})
	}
	if r := do("/v1"); r.Class != classAuthRejected || r.Status != 401 || strings.Contains(r.Detail, "203.0.113.7") || !strings.Contains(r.Detail, "<ip>") {
		t.Errorf("auth: %+v", r)
	}
	if r := do("/redirect"); r.Class != classOther || r.Status != 302 || !strings.HasPrefix(r.Detail, "Location: ") {
		t.Errorf("redirect: %+v", r)
	}
	if hits.Load() != 2 {
		t.Fatalf("%d requests for 2 probes", hits.Load())
	}
	if r := do("/slow"); r.Class != classUnreachable || r.Reason != "timeout" {
		t.Errorf("slow: %+v", r)
	}
	if hits.Load() != 3 {
		t.Fatalf("a timed-out request was retried: %d requests", hits.Load())
	}
}

func TestScrub(t *testing.T) {
	got := scrub([]byte("a\n  b 10.0.0.1 2001:db8:0:0:0:0:0:1 " + strings.Repeat("中", 100)))
	if strings.Contains(got, "10.0.0.1") || strings.Contains(got, "2001:db8") || len(got) > detailLimit || strings.Contains(got, "\n") {
		t.Errorf("scrub: %q", got)
	}
}
