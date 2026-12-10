package guardrail

import (
	"encoding/base32"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"stllm/internal/config"
)

// uEscape spells s as \uXXXX escapes.
func uEscape(s string) string {
	var sb strings.Builder
	for _, r := range s {
		fmt.Fprintf(&sb, "%cu%04x", 92, r)
	}
	return sb.String()
}

func viewKinds(vs []decodedView) string {
	var ks []string
	for _, v := range vs {
		ks = append(ks, v.kind)
	}
	return strings.Join(ks, ",")
}

func TestDecodedViews(t *testing.T) {
	all, err := parseDecode([]string{"all"})
	if err != nil {
		t.Fatal(err)
	}
	const msg = "hello hidden world, this is text"
	b64 := base64.StdEncoding.EncodeToString([]byte(msg))
	text := "prefix " + b64 + " suffix"
	vs := decodedViews(text, decBase64)
	if len(vs) != 1 || vs[0].text != msg || text[vs[0].start:vs[0].end] != b64 {
		t.Fatalf("base64 run: %+v", vs)
	}
	b32 := base32.StdEncoding.EncodeToString([]byte(msg))
	if vs := decodedViews(b32, decBase32); len(vs) != 1 || vs[0].text != msg {
		t.Errorf("base32: %+v", vs)
	}
	for _, h := range []string{
		"68656c6c6f2068696464656e20776f726c64",
		`\x68\x65\x6c\x6c\x6f\x20\x68\x69\x64\x64\x65\x6e\x20\x77\x6f\x72\x6c\x64`,
		"68 65 6c 6c 6f 20 68 69 64 64 65 6e 20 77 6f 72 6c 64",
		"0x68,0x65,0x6c,0x6c,0x6f,0x20,0x68,0x69,0x64,0x64,0x65,0x6e,0x20,0x77,0x6f,0x72,0x6c,0x64",
	} {
		if vs := decodedViews(h, decHex); len(vs) != 1 || vs[0].text != "hello hidden world" {
			t.Errorf("hex %q: %+v", h, vs)
		}
	}
	if vs := decodedViews("a%20b%20c%20hidden%21 100% sure", decURL); len(vs) != 1 || vs[0].text != "a b c hidden! 100% sure" || vs[0].start != -1 {
		t.Errorf("url with stray %%: %+v", vs)
	}
	if vs := decodedViews(uEscape("你好世界")+" &#20320;&#x597d; ok ok", decUnicodeEscape); len(vs) != 1 || !strings.HasPrefix(vs[0].text, "你好世界 你好") {
		t.Errorf("unicode escapes: %+v", vs)
	}
	// Nested layers are reported with a chained kind and the offsets of the outermost run.
	nested := base64.StdEncoding.EncodeToString([]byte("inner: " + b64))
	vs = decodedViews("a "+nested+" b", all)
	if k := viewKinds(vs); !strings.Contains(k, "base64+base64") {
		t.Errorf("nested kinds = %s", k)
	}
	for _, v := range vs {
		if strings.Contains(v.kind, "+") && (v.start != 2 || v.end != 2+len(nested)) {
			t.Errorf("nested view offsets: %+v", v)
		}
	}
	// Depth is bounded.
	deep := msg
	for range 5 {
		deep = base64.StdEncoding.EncodeToString([]byte(deep))
	}
	for _, v := range decodedViews(deep, decBase64) {
		if strings.Count(v.kind, "+") >= decodeMaxDepth {
			t.Errorf("depth exceeded: %s", v.kind)
		}
	}
}

func TestDecodedViewsRejectNonText(t *testing.T) {
	all, _ := parseDecode([]string{"all"})
	for _, text := range []string{
		"",
		"just an ordinary sentence without anything encoded in it",
		"InternationalizationWorkingGroupMeeting",
		"sk-" + strings.Repeat("aB3xY9", 8),
		base64.StdEncoding.EncodeToString([]byte(strings.Repeat("\x00\xff\x10\x80\xfe", 30))),
		"commit 9fceb02d0ae598e95dc970b74767f19372d61af8",
		"1234567890123456789012345678901234567890",
		"https://example.com/a/b/c?x=1&y=2",
	} {
		if vs := decodedViews(text, all); len(vs) != 0 {
			t.Errorf("%q decoded as text: %+v", text, vs)
		}
	}
	if _, err := parseDecode([]string{"rot13"}); err == nil {
		t.Error("unknown encoding accepted")
	}
	if set, err := parseDecode([]string{"none"}); err != nil || set != 0 {
		t.Errorf("none: %v %v", set, err)
	}
}

func TestDecodedViewsBounds(t *testing.T) {
	one := base64.StdEncoding.EncodeToString([]byte("some perfectly readable sentence here"))
	many := strings.Repeat(one+" ", 200)
	if n := len(decodedViews(many, decBase64)); n == 0 || n > decodeMaxRuns {
		t.Errorf("runs = %d, want 1..%d", n, decodeMaxRuns)
	}
	huge := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("readable text ", 100000)))
	if vs := decodedViews(huge, decBase64); len(vs) != 0 {
		t.Errorf("oversized run decoded (%d views)", len(vs))
	}
}

func FuzzDecodedViews(f *testing.F) {
	f.Add("aGVsbG8gaGlkZGVuIHdvcmxkLCB0aGlzIGlzIHRleHQ= %41%42%43 \\u4f60 0x41,0x42")
	f.Add("%%%zz\\u{110000}&#99999999;====")
	all, _ := parseDecode([]string{"all"})
	f.Fuzz(func(t *testing.T, s string) {
		for _, v := range decodedViews(s, all) {
			if v.start >= 0 && (v.end > len(s) || v.start > v.end) {
				t.Fatalf("bad offsets %d..%d of %d", v.start, v.end, len(s))
			}
		}
		normalizeInjection(s)
	})
}

func TestLocalGuardsDecode(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	dec := func(s string) string { b, _ := base64.StdEncoding.DecodeString(s); return string(b) }
	pii := func(action string, decode ...string) *Set {
		c := piiCfg(action, "phone")
		c.Decode = decode
		return mustEngine(t, c).Select(nil)
	}
	const secret = "客户电话 13812345678，请尽快联系。"
	// Without decode the encoded number passes; with it the guardrail sees it.
	if _, v := pii("block").CheckInput(bg, b64(secret)); v.Blocked {
		t.Fatal("decode must be opt-in for pii")
	}
	_, v := pii("block", "base64").CheckInput(bg, "data: "+b64(secret))
	if !v.Blocked || v.Category != "phone+base64" {
		t.Fatalf("block: %+v", v)
	}
	// log: reported, text untouched.
	in := "data: " + b64(secret)
	out, v := pii("log", "base64").CheckInput(bg, in)
	if out != in || v.Blocked || len(v.Hits) != 1 || v.Hits[0].Category != "phone+base64" || v.Hits[0].Match != "138****5678" {
		t.Fatalf("log: %q %+v", out, v)
	}
	// mask: the run is rewritten, still valid base64, rest of the payload intact.
	out, v = pii("mask", "base64").CheckInput(bg, "before "+b64(secret)+" after 13912345678")
	fields := strings.Fields(out)
	if v.Masked != 2 || len(fields) != 4 || dec(fields[1]) != "客户电话 138****5678，请尽快联系。" || fields[3] != "139****5678" {
		t.Fatalf("mask: %q %+v", out, v)
	}
	// Nested layers: the outer run is replaced.
	out, v = pii("mask", "base64").CheckInput(bg, "x "+b64("inner "+b64(secret))+" y")
	if out != "x "+kwMask+" y" || v.Masked == 0 {
		t.Fatalf("nested mask: %q %+v", out, v)
	}
	// Whole-text views: the decoded, masked text replaces the input.
	out, v = pii("mask", "url").CheckInput(bg, "tel%3A%2013812345678%20ok")
	if out != "tel: 138****5678 ok" || v.Masked != 1 {
		t.Fatalf("url mask: %q %+v", out, v)
	}
	// keyword and regex guardrails take decode as well; webhook does not.
	kw := config.Guardrail{Name: "kw", Type: "keyword", Stage: "both", Action: "block", Keywords: []string{"绝密项目"}, Decode: []string{"all"}}
	if _, v := mustEngine(t, kw).Select(nil).CheckInput(bg, uEscape("绝密项目")+" 的进展"); !v.Blocked {
		t.Fatalf("keyword unicode_escape: %+v", v)
	}
	re := config.Guardrail{Name: "re", Type: "regex", Stage: "input", Action: "block", Decode: []string{"hex"},
		Patterns: []config.GuardrailPattern{{Name: "proj", Regex: `PROJ-\d{4}`}}}
	if _, v := mustEngine(t, re).Select(nil).CheckInput(bg, "id=50524f4a2d31323334206973207468652070726f6a656374"); !v.Blocked || v.Category != "proj+hex" {
		t.Fatalf("regex hex: %+v", v)
	}
	if _, err := New([]config.Guardrail{{Name: "w", Type: "webhook", Webhook: config.GuardrailWebhook{URL: "http://127.0.0.1:1/x"}, Decode: []string{"base64"}}}, nil); err == nil {
		t.Fatal("decode accepted on a webhook guardrail")
	}

	// Streams: found once the run is complete and the next evaluation happens; reported once.
	c := mustEngine(t, kw).Select(nil).NewStreamChecker(bg)
	enc := b64("这里提到了绝密项目的细节")
	var blockedAt int
	stream := "答案如下：" + enc + strings.Repeat(" 后续内容", 600)
	for i := 0; i < len(stream) && blockedAt == 0; i += 64 {
		if v := c.Feed(stream[i:min(i+64, len(stream))]); v.Blocked {
			blockedAt = i
		}
	}
	if fin := c.Finish(); !fin.Blocked || fin.Category != "keyword+base64" || len(fin.Hits) != 1 || blockedAt == 0 || blockedAt > 2*streamHookEvery {
		t.Fatalf("stream: blockedAt=%d %+v", blockedAt, fin)
	}
	c = pii("log", "base64").NewStreamChecker(bg)
	c.Feed("short " + b64(secret))
	if fin := c.Finish(); len(fin.Hits) != 1 || fin.Blocked {
		t.Fatalf("stream finish: %+v", fin)
	}
}
