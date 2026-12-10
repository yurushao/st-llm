package guardrail

import (
	"encoding/base32"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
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
	// Nested layers are reported with a chained kind and no run offsets.
	nested := base64.StdEncoding.EncodeToString([]byte("inner: " + b64))
	vs = decodedViews(nested, all)
	if k := viewKinds(vs); !strings.Contains(k, "base64+base64") {
		t.Errorf("nested kinds = %s", k)
	}
	for _, v := range vs {
		if strings.Contains(v.kind, "+") && v.start != -1 {
			t.Errorf("nested view carries offsets: %+v", v)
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
