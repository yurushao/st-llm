package secure

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestGenerateKey(t *testing.T) {
	re := regexp.MustCompile(`^sk-[0-9A-Za-z]{48}$`)
	seen := map[string]bool{}
	counts := map[byte]int{}
	const n = 4000
	for i := 0; i < n; i++ {
		k := GenerateKey()
		if !re.MatchString(k) {
			t.Fatalf("bad key %q", k)
		}
		if seen[k] {
			t.Fatal("duplicate key")
		}
		seen[k] = true
		for j := 3; j < len(k); j++ {
			counts[k[j]]++
		}
	}
	if len(counts) != 62 {
		t.Fatalf("charset size %d", len(counts))
	}
	// Uniformity sanity: expected count per symbol = n*48/62 ≈ 3097, σ ≈ 55. Allow ±8σ.
	exp := float64(n*48) / 62
	for c, got := range counts {
		if d := float64(got) - exp; d > 450 || d < -450 {
			t.Errorf("symbol %q count %d far from %.0f", c, got, exp)
		}
	}
}

func TestMaskKey(t *testing.T) {
	cases := map[string]string{
		"sk-ab12cdefghijklmnop9f3c": "sk-ab12...9f3c",
		"ab12cdefghijklmnop9f3c":    "ab12...9f3c",
		"sk-short":                  "sk-****",
		"sk-123456789012345":        "sk-****",
		"sk-1234567890123456":       "sk-1234...3456",
		"":                          "****",
		"tiny":                      "****",
	}
	for in, want := range cases {
		if got := MaskKey(in); got != want {
			t.Errorf("MaskKey(%q) = %q, want %q", in, got, want)
		}
	}
	k := GenerateKey()
	if m := MaskKey(k); len(m) != 14 || strings.Contains(m, k[7:47]) {
		t.Errorf("mask of generated key: %q", m)
	}
}

func TestConstantTimeEqual(t *testing.T) {
	if !ConstantTimeEqual("abc", "abc") || !ConstantTimeEqual("", "") {
		t.Error("equal inputs")
	}
	for _, p := range [][2]string{{"abc", "abd"}, {"abc", "ab"}, {"", "a"}, {"abc", "abc "}} {
		if ConstantTimeEqual(p[0], p[1]) {
			t.Errorf("%q == %q", p[0], p[1])
		}
	}
}

func TestRedact(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	cases := []struct {
		in       string
		gone     []string // must not appear in the output
		contains []string // must appear in the output
	}{
		{"Authorization: Bearer sk-abc123def456ghi789jkl", []string{"abc123def456"}, []string{"Authorization: [REDACTED]"}},
		{"authorization: Basic dXNlcjpwYXNzd29yZA==", []string{"dXNlcjpwYXNz"}, []string{"[REDACTED]"}},
		{"got header bearer abcdefghijklmnop.qrst-uv_wx", []string{"abcdefghijklmnop"}, []string{"bearer [REDACTED]"}},
		{"x-api-key: 3f9a8b7c6d5e4f3a2b1c", []string{"3f9a8b7c"}, []string{"x-api-key: [REDACTED]"}},
		{"api-key=9d8c7b6a5f4e3d2c1b0a rest", []string{"9d8c7b6a"}, []string{"api-key=[REDACTED] rest"}},
		{`{"Authorization":"Bearer zzzzyyyyxxxxwwww","model":"gpt-4o"}`, []string{"zzzzyyyy"}, []string{`"model":"gpt-4o"`}},
		{`{"api_key": "a1b2c3d4e5", "n": 1}`, []string{"a1b2c3d4e5"}, []string{`"api_key": "[REDACTED]"`, `"n": 1`}},
		{"GET https://generativelanguage.googleapis.com/v1/models?key=AIzaSyA1234567890abcdefghijklmnopqrstuv&alt=sse", []string{"AIzaSyA12345"}, []string{"key=[REDACTED]&alt=sse"}},
		{"POST /v1?api_key=qwertyuiop&x=1&access_token=asdfgh", []string{"qwertyuiop", "asdfgh"}, []string{"x=1"}},
		{"dial postgres://stllm:S3cr3t!pw@db.internal:5432/stllm failed", []string{"S3cr3t!pw"}, []string{"postgres://stllm:[REDACTED]@db.internal:5432/stllm"}},
		{"redis://:hunter2hunter2@10.0.0.5:6379/0", []string{"hunter2"}, []string{"redis://:[REDACTED]@10.0.0.5:6379/0"}},
		{"upstream said: invalid key sk-proj-AbCdEfGhIjKlMnOpQrStUvWx", []string{"AbCdEfGhIjKl"}, []string{"sk-[REDACTED]"}},
		{"aliyun ak LTAI5tAbCdEfGhIjKlMnOpQr and aws AKIAIOSFODNN7EXAMPLE", []string{"LTAI5tAbCd", "AKIAIOSFODNN7EXAMPLE"}, []string{"aliyun ak [REDACTED] and aws [REDACTED]"}},
		{"token " + jwt + " expired", []string{jwt, "dBjftJeZ4CVP"}, []string{"expired"}},
		{"password=p@ssw0rd; secret=xyz", []string{"p@ssw0rd", "xyz"}, []string{"password=[REDACTED]"}},
		{"-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----\ntrailer", []string{"MIIEow"}, []string{"[REDACTED PRIVATE KEY]", "trailer"}},
		{"ghp_abcdefghijklmnopqrstuvwxyz0123456789 xoxb-123456789012-abcdefghij", []string{"ghp_abc", "xoxb-1234"}, nil},
	}
	for _, c := range cases {
		got := Redact(c.in)
		for _, g := range c.gone {
			if strings.Contains(got, g) {
				t.Errorf("Redact(%q) = %q still contains %q", c.in, got, g)
			}
		}
		for _, k := range c.contains {
			if !strings.Contains(got, k) {
				t.Errorf("Redact(%q) = %q, missing %q", c.in, got, k)
			}
		}
	}
	// Harmless text must be left alone.
	for _, s := range []string{
		"", "ok", "模型 gpt-4o 调用失败：429 rate limited", "monkey=banana&page=2", "risk-assessment task-list",
		"https://api.example.com/v1/chat/completions", "user@example.com wrote at 10:30",
	} {
		if got := Redact(s); got != s {
			t.Errorf("Redact(%q) changed it to %q", s, got)
		}
	}
}

func TestIPSet(t *testing.T) {
	s, err := ParseCIDRs([]string{"10.0.0.0/8", " 192.168.1.5 ", "", "2001:db8::/32", "::1", "::ffff:172.16.0.0/108", "203.0.113.77/24"})
	if err != nil {
		t.Fatal(err)
	}
	if s.Empty() {
		t.Fatal("Empty")
	}
	yes := []string{"10.1.2.3", "192.168.1.5", "2001:db8::1", "::1", "::ffff:10.9.9.9", "10.1.2.3:8080", "[2001:db8::5]:443", "172.16.5.5", "203.0.113.1", "2001:db8:ffff::1"}
	no := []string{"11.0.0.1", "192.168.1.6", "2001:db9::1", "::2", "", "garbage", "10.0.0", "172.32.0.1", "203.0.114.1"}
	for _, ip := range yes {
		if !s.Contains(ip) {
			t.Errorf("should contain %q", ip)
		}
	}
	for _, ip := range no {
		if s.Contains(ip) {
			t.Errorf("should not contain %q", ip)
		}
	}
	var nilSet *IPSet
	if nilSet.Contains("10.0.0.1") || !nilSet.Empty() {
		t.Error("nil set")
	}
	empty, err := ParseCIDRs(nil)
	if err != nil || !empty.Empty() || empty.Contains("10.0.0.1") {
		t.Error("empty set")
	}
	for _, bad := range []string{"10.0.0.0/33", "300.1.1.1", "example.com", "10.0.0.1/", "::ffff:10.0.0.0/8", "1.2.3"} {
		if _, err := ParseCIDRs([]string{"10.0.0.1", bad}); err == nil {
			t.Errorf("ParseCIDRs accepted %q", bad)
		}
	}
}

func TestClientIP(t *testing.T) {
	trusted, _ := ParseCIDRs([]string{"10.0.0.0/8", "127.0.0.1", "::1"})
	cases := []struct {
		name    string
		remote  string
		xff     []string
		realIP  string
		trusted *IPSet
		want    string
	}{
		{"direct, no headers", "203.0.113.9:4711", nil, "", trusted, "203.0.113.9"},
		{"untrusted peer spoofs XFF", "203.0.113.9:4711", []string{"1.2.3.4"}, "5.6.7.8", trusted, "203.0.113.9"},
		{"no trusted list ignores headers", "10.0.0.2:1", []string{"1.2.3.4"}, "5.6.7.8", nil, "10.0.0.2"},
		{"trusted proxy, single hop", "10.0.0.2:1", []string{"198.51.100.7"}, "", trusted, "198.51.100.7"},
		{"client prepends fake hop", "10.0.0.2:1", []string{"1.1.1.1, 198.51.100.7"}, "", trusted, "198.51.100.7"},
		{"chain of trusted proxies", "10.0.0.2:1", []string{"6.6.6.6, 198.51.100.7, 10.0.0.9, 10.0.0.3"}, "", trusted, "198.51.100.7"},
		{"multiple header lines", "10.0.0.2:1", []string{"6.6.6.6", "198.51.100.7", "10.0.0.3"}, "", trusted, "198.51.100.7"},
		{"all hops trusted → left-most", "10.0.0.2:1", []string{"10.5.5.5, 10.0.0.3"}, "", trusted, "10.5.5.5"},
		{"garbage right-most entry", "10.0.0.2:1", []string{"1.1.1.1, not-an-ip"}, "9.9.9.9", trusted, "10.0.0.2"},
		{"garbage left of trusted hop", "10.0.0.2:1", []string{"evil, 10.0.0.7"}, "", trusted, "10.0.0.7"},
		{"X-Real-IP fallback", "10.0.0.2:1", nil, "198.51.100.8", trusted, "198.51.100.8"},
		{"bad X-Real-IP", "10.0.0.2:1", nil, "<script>", trusted, "10.0.0.2"},
		{"XFF with port", "127.0.0.1:1", []string{"198.51.100.7:55123"}, "", trusted, "198.51.100.7"},
		{"ipv6 peer and client", "[::1]:9", []string{"2001:db8::99"}, "", trusted, "2001:db8::99"},
		{"v4-mapped peer is trusted", "[::ffff:10.0.0.2]:9", []string{"198.51.100.7"}, "", trusted, "198.51.100.7"},
		{"v4-mapped untrusted peer", "[::ffff:203.0.113.9]:9", []string{"198.51.100.7"}, "", trusted, "203.0.113.9"},
		{"empty XFF entries", "10.0.0.2:1", []string{" , 198.51.100.7 , "}, "", trusted, "198.51.100.7"},
	}
	for _, c := range cases {
		r := &http.Request{RemoteAddr: c.remote, Header: http.Header{}}
		for _, v := range c.xff {
			r.Header.Add("X-Forwarded-For", v)
		}
		if c.realIP != "" {
			r.Header.Set("X-Real-IP", c.realIP)
		}
		if got := ClientIP(r, c.trusted); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestThrottle(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	th := NewThrottle(3, time.Minute, 10*time.Minute)
	th.now = func() time.Time { return now }

	if !th.Allow("a") {
		t.Fatal("fresh key must be allowed")
	}
	th.Fail("a")
	th.Fail("a")
	if !th.Allow("a") {
		t.Fatal("2 fails must not lock")
	}
	th.Fail("a")
	if th.Allow("a") {
		t.Fatal("3 fails must lock")
	}
	if !th.Allow("b") {
		t.Fatal("other key affected")
	}
	th.Success("a") // must not lift an active lockout
	th.Fail("a")    // must not extend it either
	now = now.Add(10*time.Minute - time.Second)
	if th.Allow("a") {
		t.Fatal("still locked")
	}
	now = now.Add(2 * time.Second)
	if !th.Allow("a") {
		t.Fatal("lockout must elapse")
	}

	// Failures spread wider than the window never accumulate.
	for i := 0; i < 10; i++ {
		th.Fail("slow")
		now = now.Add(61 * time.Second)
		if !th.Allow("slow") {
			t.Fatal("slow failures locked")
		}
	}
	// Success resets the counter.
	th.Fail("c")
	th.Fail("c")
	th.Success("c")
	th.Fail("c")
	th.Fail("c")
	if !th.Allow("c") {
		t.Fatal("Success did not reset")
	}
	th.Fail("c")
	if th.Allow("c") {
		t.Fatal("expected lock after 3 consecutive fails")
	}
}

func TestThrottleBoundedMemory(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	th := NewThrottle(2, time.Minute, time.Hour)
	th.now = func() time.Time { return now }
	th.max = 256
	th.Fail("victim")
	th.Fail("victim") // locked
	for i := 0; i < 20000; i++ {
		th.Fail(fmt.Sprintf("flood-%d", i))
		if len(th.entries) > th.max {
			t.Fatalf("entries grew to %d", len(th.entries))
		}
	}
	if th.Allow("victim") {
		t.Error("a flood of single failures must not evict a locked entry")
	}
	// A flood of locked entries is still bounded.
	for i := 0; i < 5000; i++ {
		k := fmt.Sprintf("locked-%d", i)
		th.Fail(k)
		th.Fail(k)
		if len(th.entries) > th.max {
			t.Fatalf("entries grew to %d", len(th.entries))
		}
	}
	// Expired entries are swept.
	now = now.Add(2 * time.Hour)
	th.Fail("fresh")
	if len(th.entries) > 2 {
		t.Errorf("expired entries not swept: %d", len(th.entries))
	}
}

func TestThrottleConcurrent(t *testing.T) {
	th := NewThrottle(5, time.Minute, time.Minute)
	done := make(chan struct{})
	for g := 0; g < 8; g++ {
		go func(g int) {
			for i := 0; i < 2000; i++ {
				k := fmt.Sprintf("k%d", (g*31+i)%50)
				th.Allow(k)
				th.Fail(k)
				if i%7 == 0 {
					th.Success(k)
				}
			}
			done <- struct{}{}
		}(g)
	}
	for g := 0; g < 8; g++ {
		<-done
	}
}

func TestSafeUpstreamURL(t *testing.T) {
	orig := lookupHost
	defer func() { lookupHost = orig }()
	dns := map[string][]string{
		"api.openai.com":         {"104.18.6.192", "2606:4700::6812:6c0"},
		"vllm.corp.internal":     {"10.20.30.40"},
		"rebind.attacker.test":   {"93.184.216.34", "169.254.169.254"},
		"loop.attacker.test":     {"127.0.0.1"},
		"meta.attacker.test":     {"100.100.100.200"},
		"v6loop.attacker.test":   {"::1"},
		"mapped.attacker.test":   {"::ffff:127.0.0.1"},
		"ula.corp.internal":      {"fd00::10"},
		"nat64meta.attacker.com": {"64:ff9b::a9fe:a9fe"},
	}
	lookupHost = func(_ context.Context, host string) ([]netip.Addr, error) {
		ips, ok := dns[host]
		if !ok {
			return nil, errors.New("no such host")
		}
		var out []netip.Addr
		for _, s := range ips {
			out = append(out, netip.MustParseAddr(s))
		}
		return out, nil
	}
	cases := []struct {
		url          string
		allowPrivate bool
		ok           bool
	}{
		{"https://api.openai.com/v1", false, true},
		{"http://api.openai.com:8080/v1", false, true},
		{"https://8.8.8.8/v1", false, true},
		{"https://[2001:4860:4860::8888]/v1", false, true},
		{"https://unresolvable.example.invalid/v1", false, true},
		// scheme / structure
		{"ftp://api.openai.com/v1", true, false},
		{"file:///etc/passwd", true, false},
		{"gopher://127.0.0.1:6379/_x", true, false},
		{"//api.openai.com/v1", true, false},
		{"api.openai.com/v1", true, false},
		{"", true, false},
		{"https:///v1", true, false},
		{"https://user:pw@api.openai.com/v1", true, false},
		{"https://user@api.openai.com/v1", true, false},
		{"https://api.openai.com:0/v1", true, false},
		{"https://api.openai.com:99999/v1", true, false},
		{"http://[::1", true, false},
		// loopback / private: only with allowPrivate
		{"http://127.0.0.1:8000/v1", false, false},
		{"http://127.0.0.1:8000/v1", true, true},
		{"http://127.8.9.10/v1", false, false},
		{"http://localhost:11434", false, false},
		{"http://LOCALHOST.:11434", false, false},
		{"http://foo.localhost:11434", false, false},
		{"http://localhost:11434", true, true},
		{"http://[::1]:8000", false, false},
		{"http://[::1]:8000", true, true},
		{"http://[::ffff:127.0.0.1]:8000", false, false},
		{"http://10.1.2.3/v1", false, false},
		{"http://10.1.2.3/v1", true, true},
		{"http://172.16.0.1/v1", false, false},
		{"http://192.168.1.10:8000/v1", false, false},
		{"http://192.168.1.10:8000/v1", true, true},
		{"http://100.64.1.1/v1", false, false},
		{"http://[fd00::1]/v1", false, false},
		{"http://[fd00::1]/v1", true, true},
		{"http://vllm.corp.internal:8000/v1", false, false},
		{"http://vllm.corp.internal:8000/v1", true, true},
		{"http://ula.corp.internal/v1", false, false},
		{"http://loop.attacker.test/v1", false, false},
		{"http://v6loop.attacker.test/v1", false, false},
		{"http://mapped.attacker.test/v1", false, false},
		// never allowed, even with allowPrivate
		{"http://169.254.169.254/latest/meta-data/", false, false},
		{"http://169.254.169.254/latest/meta-data/", true, false},
		{"http://[::ffff:169.254.169.254]/", true, false},
		{"http://[64:ff9b::169.254.169.254]/", true, false},
		{"http://169.254.0.23/", true, false},
		{"http://100.100.100.200/latest/meta-data/", true, false},
		{"http://[fe80::1]/", true, false},
		{"http://0.0.0.0:8000/", true, false},
		{"http://0.1.2.3/", true, false},
		{"http://[::]/", true, false},
		{"http://224.0.0.1/", true, false},
		{"http://[ff02::1]/", true, false},
		{"http://255.255.255.255/", true, false},
		{"http://rebind.attacker.test/", true, false},
		{"http://rebind.attacker.test/", false, false},
		{"http://meta.attacker.test/", true, false},
		{"http://nat64meta.attacker.com/", true, false},
	}
	for _, c := range cases {
		err := SafeUpstreamURL(c.url, c.allowPrivate)
		if (err == nil) != c.ok {
			t.Errorf("SafeUpstreamURL(%q, %v) = %v, want ok=%v", c.url, c.allowPrivate, err, c.ok)
		}
	}
}

func TestDialControl(t *testing.T) {
	strict, lax := DialControl(false), DialControl(true)
	cases := []struct {
		addr            string
		strictOK, laxOK bool
	}{
		{"93.184.216.34:443", true, true},
		{"10.0.0.1:443", false, true},
		{"127.0.0.1:8000", false, true},
		{"169.254.169.254:80", false, false},
		{"[::1]:80", false, true},
		{"[fe80::1%en0]:80", false, false},
		{"not-an-addr", false, false},
	}
	for _, c := range cases {
		if err := strict("tcp", c.addr, nil); (err == nil) != c.strictOK {
			t.Errorf("strict %s: %v", c.addr, err)
		}
		if err := lax("tcp", c.addr, nil); (err == nil) != c.laxOK {
			t.Errorf("lax %s: %v", c.addr, err)
		}
	}
}
