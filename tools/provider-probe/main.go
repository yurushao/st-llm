// Command provider-probe checks that the default base URL of every provider preset points at a live endpoint that
// speaks the expected protocol, without any credential.
//
// For each preset with a public default URL it sends exactly ONE request, carrying an obviously invalid key, to
// the cheapest endpoint of the preset's wire format (POST {base}/chat/completions for OpenAI-compatible
// providers, the documented equivalent for the others) and classifies the answer:
//
//	auth_rejected  401, a 403 with a non-empty non-HTML body, or an error body that complains about the key: the endpoint exists and
//	               speaks the expected protocol
//	not_found      404 / 405: the path is probably wrong (or the provider looks the model up before the key:
//	               such presets carry a documented model id in ProbeModel)
//	unreachable    DNS / TLS / connect / timeout: wrong host, or blocked from the machine the probe ran on
//	other          anything else (status and the first 120 bytes of the body are recorded)
//
// The HTTP request is never retried or redirected (only the TCP + TLS handshake before it is attempted up to
// three times: a failed handshake sends no request). Strict timeouts, at most 4 requests in flight, no real
// credentials and nothing that identifies the operator. Loopback, private and placeholder hosts are skipped. The results are written to
// internal/preset/probe_results.json, from which the preset package derives the "probed" evidence level.
//
//	go run ./tools/provider-probe                    # probe every preset, rewrite the results file
//	go run ./tools/provider-probe -only groq,xai     # re-probe some presets, merge into the results file
//	go run ./tools/provider-probe -list              # print the requests that would be sent, send nothing
//	go run ./tools/provider-probe -candidates c.json -out c-results.json
//	                                                 # probe URLs that are not presets yet: c.json is a list of
//	                                                 # {"name","api_base","format"} (format defaults to openai)
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"stllm/internal/core"
	"stllm/internal/preset"
)

const (
	toolName    = "provider-probe"
	toolVersion = "1.0.0"
	userAgent   = "provider-probe/" + toolVersion
	// invalidKey is sent as the credential of every probe. It is not a key of any provider.
	invalidKey     = "sk-invalid-probe-key-0000"
	maxConcurrency = 4
	// connectAttempts bounds the TCP + TLS handshake attempts made before the single HTTP request.
	connectAttempts = 3
	bodyLimit       = 4096
	detailLimit     = 120
)

// Classes of a probe result.
const (
	classAuthRejected = "auth_rejected"
	classNotFound     = "not_found"
	classUnreachable  = "unreachable"
	classOther        = "other"
)

// target is the single request sent for one preset.
type target struct {
	Name, Format, APIBase string
	Method, URL           string
	Header                map[string]string
	Body                  string
}

// buildTarget returns the probe request of a preset; skip says why none is sent.
func buildTarget(p preset.Preset) (t target, skip string) {
	if p.APIBase == "" {
		return t, "no default api_base"
	}
	u, err := url.Parse(p.APIBase)
	if err != nil || u.Host == "" {
		return t, "unparseable api_base"
	}
	if p.Region == core.RegionPrivate || !publicHost(u.Hostname()) {
		return t, "private or placeholder host"
	}
	if u.Scheme != "https" {
		return t, "not https"
	}
	base := strings.TrimRight(p.APIBase, "/")
	t = target{Name: p.Name, Format: p.Format, APIBase: p.APIBase, Method: http.MethodPost,
		Header: map[string]string{"Authorization": "Bearer " + invalidKey}}
	model := "probe"
	if p.ProbeModel != "" { // providers that look the model up before the key: a model id from their docs
		model = p.ProbeModel
	}
	quoted, _ := json.Marshal(model)
	chat := `{"model":` + string(quoted) + `,"messages":[{"role":"user","content":"ping"}],"max_tokens":1}`
	switch {
	case p.Adapter == "cohere": // Cohere v2 chat
		t.Format, t.URL, t.Body = "cohere", base+"/chat", chat
	case p.Adapter == "dashscope": // DashScope native text generation
		t.Format, t.URL = "dashscope", base+"/services/aigc/text-generation/generation"
		t.Body = `{"model":"probe","input":{"messages":[{"role":"user","content":"ping"}]},"parameters":{"max_tokens":1}}`
	case p.Adapter == "replicate": // GET /account: authenticated, creates nothing
		t.Format, t.Method, t.URL = "replicate", http.MethodGet, base+"/account"
	case p.Adapter != "":
		return target{}, "adapter " + p.Adapter + " has no credential-free probe"
	case p.Format == core.FormatAnthropic:
		if strings.HasSuffix(strings.ToLower(base), "/v1") {
			t.URL = base + "/messages"
		} else {
			t.URL = base + "/v1/messages"
		}
		t.Header = map[string]string{"X-Api-Key": invalidKey, "Anthropic-Version": "2023-06-01"}
		t.Body = `{"model":"probe","max_tokens":1,"messages":[{"role":"user","content":"ping"}]}`
	case p.Format == core.FormatGemini:
		t.URL = base + "/models/probe:generateContent"
		t.Header = map[string]string{"X-Goog-Api-Key": invalidKey}
		t.Body = `{"contents":[{"role":"user","parts":[{"text":"ping"}]}]}`
	case p.Format == core.FormatOpenAI && p.ProbeEndpoint == "embeddings": // embedding / rerank specialists
		t.URL, t.Body = base+"/embeddings", `{"model":`+string(quoted)+`,"input":"ping"}`
	case p.Format == core.FormatOpenAI:
		t.URL, t.Body = base+"/chat/completions", chat
	default:
		return target{}, "format " + p.Format + " has no credential-free probe"
	}
	return t, ""
}

// publicHost reports whether a host can be a public API host: not loopback, not a private or link-local
// address, not a single-label or reserved name, not a template placeholder.
func publicHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || strings.ContainsAny(host, "{}<>$ ") || !strings.Contains(host, ".") {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return !(ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() || ip.IsMulticast())
	}
	for _, suffix := range []string{".local", ".localhost", ".internal", ".example", ".invalid", ".test", ".lan",
		"example.com", "example.org", "example.net"} {
		if strings.HasSuffix(host, suffix) {
			return false
		}
	}
	return true
}

// Result is one row of probe_results.json.
type Result struct {
	Name    string `json:"name"`
	APIBase string `json:"api_base"`
	Format  string `json:"format"`
	Method  string `json:"method"`
	URL     string `json:"url"`
	Class   string `json:"class"`
	Status  int    `json:"status,omitempty"`
	Reason  string `json:"reason"`           // what decided the class
	Detail  string `json:"detail,omitempty"` // first bytes of the response body, or the transport error
	// Previous is the class an earlier run recorded for the same URL, when this row replaced it through -only
	// (a second look at an unreachable host is recorded, not hidden).
	Previous string `json:"previous_class,omitempty"`
	// ConnectAttempts is how many TCP + TLS handshakes were tried (1-3); the HTTP request was sent at most once.
	ConnectAttempts int    `json:"connect_attempts"`
	ElapsedMS       int64  `json:"elapsed_ms"`
	ProbedAt        string `json:"probed_at_utc"`
}

// File is probe_results.json.
type File struct {
	Tool           string   `json:"tool"`
	ToolVersion    string   `json:"tool_version"`
	GeneratedUTC   string   `json:"generated_at_utc"`
	GeneratedLocal string   `json:"generated_at_local"`
	Method         string   `json:"method"`
	Vantage        string   `json:"vantage"`
	Results        []Result `json:"results"`
	Skipped        []Skip   `json:"skipped"`
}

// Skip records a preset that was not probed and why.
type Skip struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

var (
	// authWords are phrases of an error body that complains about the credential.
	authWords = regexp.MustCompile(`(?i)api[\s_-]?key|apikey|unauthori[sz]ed|unauthenticated|authenticat|authoriz|` +
		`invalid[\s_-]?(access[\s_-]?)?token|access[\s_-]?token|bearer|credential|not[\s_-]?logged|login|` +
		`鉴权|认证|密钥|令牌|未授权|未登录|身份验证`)
	htmlBody = regexp.MustCompile(`(?i)^\s*<(!doctype|html|head|body|center|h1)`)
	ipv4     = regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}\b`)
	ipv6     = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{1,4}:){3,7}[0-9a-f:]{1,4}\b`)
)

// classify turns an HTTP answer into a class and the reason for it.
func classify(status int, body []byte) (class, reason string) {
	html := htmlBody.Match(body)
	auth := !html && authWords.Match(body)
	switch {
	case status == http.StatusUnauthorized:
		return classAuthRejected, "status 401"
	case status == http.StatusForbidden && html:
		return classOther, "status 403 with an HTML body (gateway / WAF page, not the API)"
	case status == http.StatusForbidden && len(strings.TrimSpace(string(body))) == 0:
		return classOther, "status 403 with an empty body (says nothing about the API)"
	case status == http.StatusForbidden:
		return classAuthRejected, "status 403 with a non-HTML body"
	case status == http.StatusNotFound || status == http.StatusMethodNotAllowed:
		return classNotFound, fmt.Sprintf("status %d", status)
	case auth:
		return classAuthRejected, fmt.Sprintf("status %d with a credential error in the body", status)
	}
	return classOther, fmt.Sprintf("status %d", status)
}

// classifyError names the transport failure.
func classifyError(err error) string {
	var dns *net.DNSError
	var certErr *tls.CertificateVerificationError
	var netErr net.Error
	switch {
	case errors.As(err, &dns):
		return "dns: " + dns.Err
	case errors.As(err, &certErr) || strings.Contains(err.Error(), "tls:") || strings.Contains(err.Error(), "x509:"):
		return "tls"
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()):
		return "timeout"
	}
	return "connect"
}

// scrub keeps the first detailLimit bytes of a body on one line and removes IP addresses (error pages often
// echo the caller's address).
func scrub(b []byte) string {
	s := strings.Join(strings.Fields(string(b)), " ")
	s = ipv6.ReplaceAllString(ipv4.ReplaceAllString(s, "<ip>"), "<ip>")
	s = strings.ToValidUTF8(s, "")
	if len(s) > detailLimit {
		s = strings.ToValidUTF8(s[:detailLimit], "")
	}
	return s
}

// attemptsKey carries a *int that the dialer sets to the number of connection attempts it made.
type attemptsKey struct{}

// newClient returns the probe's HTTP client. Establishing the connection (TCP + TLS handshake) is attempted up
// to connectAttempts times, because a failed handshake sends no HTTP request and says nothing about the
// provider when the local network path drops handshakes; the HTTP request itself is sent exactly once and is
// never retried or redirected.
func newClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: timeout / 3}
	dialTLS := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		var lastErr error
		for attempt := 1; attempt <= connectAttempts; attempt++ {
			if n, ok := ctx.Value(attemptsKey{}).(*int); ok {
				*n = attempt
			}
			hctx, cancel := context.WithTimeout(ctx, timeout/3)
			conn, err := (&tls.Dialer{NetDialer: dialer, Config: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12,
				NextProtos: []string{"http/1.1"}}}).DialContext(hctx, network, addr)
			cancel()
			if err == nil {
				return conn, nil
			}
			lastErr = err
			if reason := classifyError(err); strings.HasPrefix(reason, "dns") || reason == "tls" || ctx.Err() != nil {
				break // a name that does not resolve or a certificate that does not verify will not change
			}
		}
		return nil, lastErr
	}
	return &http.Client{
		Timeout: timeout + time.Duration(connectAttempts)*timeout/3,
		Transport: &http.Transport{
			Proxy:                 nil, // direct: the result describes this machine's vantage point
			DialTLSContext:        dialTLS,
			ResponseHeaderTimeout: timeout,
			DisableKeepAlives:     true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// probe sends the one request of a target. It never retries.
func probe(ctx context.Context, c *http.Client, t target) Result {
	r := Result{Name: t.Name, APIBase: t.APIBase, Format: t.Format, Method: t.Method, URL: t.URL,
		ProbedAt: time.Now().UTC().Format(time.RFC3339)}
	var body io.Reader
	if t.Body != "" {
		body = strings.NewReader(t.Body)
	}
	attempts := 0
	ctx = context.WithValue(ctx, attemptsKey{}, &attempts)
	req, err := http.NewRequestWithContext(ctx, t.Method, t.URL, body)
	if err != nil {
		r.Class, r.Reason, r.Detail = classOther, "request not built", err.Error()
		return r
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")
	if t.Body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range t.Header {
		req.Header.Set(k, v)
	}
	start := time.Now()
	resp, err := c.Do(req)
	r.ElapsedMS, r.ConnectAttempts = time.Since(start).Milliseconds(), attempts
	if err != nil {
		r.Class, r.Reason = classUnreachable, classifyError(err)
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		r.Detail = scrub([]byte(err.Error()))
		return r
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, bodyLimit))
	r.Status = resp.StatusCode
	r.Class, r.Reason = classify(resp.StatusCode, raw)
	r.Detail = scrub(raw)
	if loc := resp.Header.Get("Location"); loc != "" && resp.StatusCode/100 == 3 {
		r.Detail = scrub([]byte("Location: " + loc))
	}
	return r
}

// vantage describes where the probe ran from as far as the tool can tell without calling anything else.
func vantage(targets []target) string {
	note := "direct connection from the machine that ran the tool; its location is not recorded"
	if len(targets) == 0 {
		return note
	}
	u, err := url.Parse(targets[0].URL)
	if err != nil {
		return note
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	addrs, _ := net.DefaultResolver.LookupNetIP(ctx, "ip4", u.Hostname())
	benchmark := netip.MustParsePrefix("198.18.0.0/15")
	for _, a := range addrs {
		if benchmark.Contains(a.Unmap()) {
			return "the resolver answers from 198.18.0.0/15: a local TUN / fake-IP proxy carries the traffic, so " +
				"the exit location is the proxy's and transport errors may be the proxy's own"
		}
	}
	return note
}

func main() {
	out := flag.String("out", "internal/preset/probe_results.json", "results file")
	only := flag.String("only", "", "comma-separated preset names to probe; their rows are merged into the results file")
	list := flag.Bool("list", false, "print the requests that would be sent and exit")
	timeout := flag.Duration("timeout", 15*time.Second, "timeout of the request (each connection attempt gets a third of it)")
	candidates := flag.String("candidates", "", "probe the URLs of this JSON file instead of the presets (-out is then required)")
	conc := flag.Int("concurrency", maxConcurrency, "requests in flight (1-4)")
	flag.Parse()
	if *conc < 1 || *conc > maxConcurrency {
		*conc = maxConcurrency
	}
	want := map[string]bool{}
	for _, n := range strings.Split(*only, ",") {
		if n = strings.TrimSpace(n); n != "" {
			want[n] = true
		}
	}

	selective := len(want) > 0 // -only: probe exactly the named presets
	var targets []target
	var skipped []Skip
	all := preset.All()
	if *candidates != "" {
		if *out == "internal/preset/probe_results.json" {
			fmt.Fprintln(os.Stderr, "-candidates needs its own -out file")
			os.Exit(2)
		}
		raw, err := os.ReadFile(*candidates)
		var list []struct {
			Name          string `json:"name"`
			APIBase       string `json:"api_base"`
			Format        string `json:"format"`
			ProbeEndpoint string `json:"probe_endpoint"`
			ProbeModel    string `json:"probe_model"`
		}
		if err == nil {
			err = json.Unmarshal(raw, &list)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "candidates:", err)
			os.Exit(2)
		}
		all = all[:0]
		for _, c := range list {
			if c.Format == "" {
				c.Format = core.FormatOpenAI
			}
			all = append(all, preset.Preset{Name: c.Name, APIBase: strings.TrimRight(c.APIBase, "/"), Format: c.Format,
				Region: core.RegionGlobal, ProbeEndpoint: c.ProbeEndpoint, ProbeModel: c.ProbeModel})
		}
	}
	for _, p := range all {
		t, skip := buildTarget(p)
		if skip != "" {
			skipped = append(skipped, Skip{Name: p.Name, Reason: skip})
			continue
		}
		if selective && !want[p.Name] {
			continue
		}
		delete(want, p.Name)
		targets = append(targets, t)
	}
	for n := range want {
		fmt.Fprintf(os.Stderr, "%s: no such probeable preset\n", n)
	}
	if *list {
		for _, t := range targets {
			fmt.Printf("%-22s %-9s %s %s\n", t.Name, t.Format, t.Method, t.URL)
		}
		fmt.Printf("%d requests, %d presets skipped\n", len(targets), len(skipped))
		return
	}

	client := newClient(*timeout)
	results := make([]Result, len(targets))
	sem := make(chan struct{}, *conc)
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ctx, cancel := context.WithTimeout(context.Background(), client.Timeout)
			defer cancel()
			results[i] = probe(ctx, client, t)
			fmt.Fprintf(os.Stderr, "%-22s %-13s %3d  %s\n", t.Name, results[i].Class, results[i].Status, results[i].Reason)
		}()
	}
	wg.Wait()

	if *only != "" { // merge: keep the rows of presets that were not probed in this run and still exist
		var old File
		if raw, err := os.ReadFile(*out); err == nil {
			_ = json.Unmarshal(raw, &old)
		}
		fresh, probeable := map[string]bool{}, map[string]bool{}
		for _, r := range results {
			fresh[r.Name] = true
		}
		for _, p := range all {
			if _, skip := buildTarget(p); skip == "" {
				probeable[p.Name] = true
			}
		}
		for _, r := range old.Results {
			if !fresh[r.Name] && probeable[r.Name] {
				results = append(results, r)
			}
			for i := range results {
				if fresh[r.Name] && results[i].Name == r.Name && results[i].URL == r.URL {
					results[i].Previous = r.Class
				}
			}
		}
	}
	sort.Slice(results, func(i, j int) bool { return results[i].Name < results[j].Name })
	now := time.Now()
	f := File{Tool: toolName, ToolVersion: toolVersion,
		GeneratedUTC: now.UTC().Format(time.RFC3339), GeneratedLocal: now.Local().Format("2006-01-02T15:04:05Z07:00 (MST)"),
		Method: fmt.Sprintf("one HTTP request per preset with an invalid key, never retried or redirected, direct connection; "+
			"the TCP + TLS handshake before it is attempted up to %d times (connect_attempts); "+
			"see tools/provider-probe/main.go for the classes", connectAttempts),
		Vantage: vantage(targets),
		Results: results, Skipped: skipped}
	raw, err := json.MarshalIndent(f, "", "  ")
	if err == nil {
		err = os.WriteFile(*out, append(raw, '\n'), 0o644)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "write results:", err)
		os.Exit(1)
	}
	counts := map[string]int{}
	for _, r := range results {
		counts[r.Class]++
	}
	fmt.Fprintf(os.Stderr, "%d rows in %s: %v; %d presets skipped\n", len(results), *out, counts, len(skipped))
}
