package secure

import (
	"bytes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/emmansun/gmsm/sm3"
	"github.com/emmansun/gmsm/sm4"
)

const testSecret = "unit-test-secret-0123456789"

func mustSuite(t testing.TB, kind, secret string) Suite {
	t.Helper()
	s, err := New(kind, secret)
	if err != nil {
		t.Fatalf("New(%q): %v", kind, err)
	}
	return s
}

func unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// GB/T 32905-2016 Appendix A examples.
func TestSM3KnownAnswer(t *testing.T) {
	cases := []struct{ in, want string }{
		{"abc", "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"},
		{strings.Repeat("abcd", 16), "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732"},
	}
	for _, c := range cases {
		got := sm3.Sum([]byte(c.in))
		if hex.EncodeToString(got[:]) != c.want {
			t.Errorf("SM3(%q) = %x, want %s", c.in, got, c.want)
		}
	}
}

// GB/T 32907-2016 Appendix A example 1, plus the 1,000,000-round example 2.
func TestSM4KnownAnswer(t *testing.T) {
	key := unhex(t, "0123456789abcdeffedcba9876543210")
	block, err := sm4.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]byte, 16)
	block.Encrypt(out, key)
	if got := hex.EncodeToString(out); got != "681edf34d206965e86b3e94f536e4246" {
		t.Fatalf("SM4 example 1 = %s", got)
	}
	back := make([]byte, 16)
	block.Decrypt(back, out)
	if !bytes.Equal(back, key) {
		t.Fatalf("SM4 decrypt mismatch")
	}
	if testing.Short() {
		return
	}
	buf := append([]byte(nil), key...)
	for i := 0; i < 1000000; i++ {
		block.Encrypt(buf, buf)
	}
	if got := hex.EncodeToString(buf); got != "595298c7c6fd271f0402f804c33d3f66" {
		t.Fatalf("SM4 example 2 = %s", got)
	}
}

// RFC 8998 Appendix A.1 (SM4-GCM) proves that crypto/cipher GCM over the gmsm block is standard SM4-GCM.
func TestSM4GCMKnownAnswer(t *testing.T) {
	block, err := sm4.NewCipher(unhex(t, "0123456789ABCDEFFEDCBA9876543210"))
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := unhex(t, "00001234567800000000ABCD")
	aad := unhex(t, "FEEDFACEDEADBEEFFEEDFACEDEADBEEFABADDAD2")
	pt := unhex(t, "AAAAAAAAAAAAAAAABBBBBBBBBBBBBBBBCCCCCCCCCCCCCCCCDDDDDDDDDDDDDDDD"+
		"EEEEEEEEEEEEEEEEFFFFFFFFFFFFFFFFEEEEEEEEEEEEEEEEAAAAAAAAAAAAAAAA")
	want := "17f399f08c67d5ee19d0dc9969c4bb7d5fd46fd3756489069157b282bb200735" +
		"d82710ca5c22f0ccfa7cbf93d496ac15a56834cbcf98c397b4024a2691233b8d" +
		"83de3541e4c2b58177e065a9bf7b62ec"
	if got := hex.EncodeToString(aead.Seal(nil, nonce, pt, aad)); got != want {
		t.Fatalf("SM4-GCM = %s", got)
	}
}

func TestSuiteRoundTrip(t *testing.T) {
	for _, kind := range []string{"standard", "gm"} {
		s := mustSuite(t, kind, testSecret)
		if s.Name() != kind {
			t.Errorf("Name = %q", s.Name())
		}
		for _, pt := range []string{"", "a", "sk-上游密钥-🔑", strings.Repeat("x", 4096)} {
			ct, err := s.Encrypt(pt)
			if err != nil {
				t.Fatal(err)
			}
			if !IsEncrypted(ct) || !strings.HasPrefix(ct, "enc:") || strings.Count(ct, ":") != 2 {
				t.Errorf("%s: bad envelope %q", kind, ct)
			}
			if len(pt) > 8 && strings.Contains(ct, pt) {
				t.Errorf("%s: ciphertext leaks plaintext", kind)
			}
			got, err := s.Decrypt(ct)
			if err != nil || got != pt {
				t.Errorf("%s: Decrypt = %q, %v", kind, got, err)
			}
		}
	}
}

func TestSuiteEnvelopeLayout(t *testing.T) {
	for kind, tag := range map[string]string{"standard": "std", "gm": "gm"} {
		s := mustSuite(t, kind, testSecret)
		ct, _ := s.Encrypt("hello")
		parts := strings.SplitN(ct, ":", 3)
		if parts[1] != tag {
			t.Errorf("%s: tag %q", kind, parts[1])
		}
		raw, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil {
			t.Fatal(err)
		}
		if len(raw) != 12+5+16 { // nonce || ciphertext || tag
			t.Errorf("%s: raw len %d", kind, len(raw))
		}
	}
}

func TestSuiteTamperDetection(t *testing.T) {
	for _, kind := range []string{"standard", "gm"} {
		s := mustSuite(t, kind, testSecret)
		ct, _ := s.Encrypt("top secret provider key")
		prefix := ct[:strings.LastIndex(ct, ":")+1]
		raw, _ := base64.RawURLEncoding.DecodeString(ct[len(prefix):])
		for i := range raw { // flip one bit in every byte: nonce, ciphertext and tag
			mod := append([]byte(nil), raw...)
			mod[i] ^= 0x01
			if _, err := s.Decrypt(prefix + base64.RawURLEncoding.EncodeToString(mod)); err == nil {
				t.Fatalf("%s: tampering at byte %d not detected", kind, i)
			}
		}
		for _, bad := range []string{
			prefix, prefix + "!!!", prefix + "AAAA", "enc:", "enc:zz:AAAA", "enc:" + ct,
			prefix + base64.RawURLEncoding.EncodeToString(raw[:len(raw)-1]),
		} {
			if _, err := s.Decrypt(bad); err == nil {
				t.Errorf("%s: Decrypt(%q) should fail", kind, bad)
			}
		}
	}
}

func TestSuiteCrossSuiteAndWrongSecret(t *testing.T) {
	std := mustSuite(t, "standard", testSecret)
	gm := mustSuite(t, "gm", testSecret)
	std2 := mustSuite(t, "standard", testSecret+"x")
	gm2 := mustSuite(t, "gm", testSecret+"x")
	cs, _ := std.Encrypt("v")
	cg, _ := gm.Encrypt("v")
	for name, f := range map[string]func() (string, error){
		"gm decrypts std":       func() (string, error) { return gm.Decrypt(cs) },
		"std decrypts gm":       func() (string, error) { return std.Decrypt(cg) },
		"std wrong secret":      func() (string, error) { return std2.Decrypt(cs) },
		"gm wrong secret":       func() (string, error) { return gm2.Decrypt(cg) },
		"std with swapped tag":  func() (string, error) { return gm.Decrypt("enc:gm:" + strings.TrimPrefix(cs, "enc:std:")) },
		"gm with swapped tag":   func() (string, error) { return std.Decrypt("enc:std:" + strings.TrimPrefix(cg, "enc:gm:")) },
		"std wrong tag wrapper": func() (string, error) { return std.Decrypt("enc:gm:" + strings.TrimPrefix(cs, "enc:std:")) },
	} {
		if got, err := f(); err == nil {
			t.Errorf("%s: expected error, got %q", name, got)
		}
	}
}

func TestSuitePlaintextPassthrough(t *testing.T) {
	for _, kind := range []string{"standard", "gm"} {
		s := mustSuite(t, kind, testSecret)
		for _, v := range []string{"", "sk-plain-config-key", "encrypted? no", "ENC:std:abc"} {
			got, err := s.Decrypt(v)
			if err != nil || got != v {
				t.Errorf("passthrough %q → %q, %v", v, got, err)
			}
			if IsEncrypted(v) {
				t.Errorf("IsEncrypted(%q)", v)
			}
		}
	}
}

func TestSuiteNonceUniqueness(t *testing.T) {
	for _, kind := range []string{"standard", "gm"} {
		s := mustSuite(t, kind, testSecret)
		seenCT, seenNonce := map[string]bool{}, map[string]bool{}
		for i := 0; i < 2000; i++ {
			ct, err := s.Encrypt("same plaintext")
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := base64.RawURLEncoding.DecodeString(ct[strings.LastIndex(ct, ":")+1:])
			n := string(raw[:12])
			if seenCT[ct] || seenNonce[n] {
				t.Fatalf("%s: repeated nonce/ciphertext", kind)
			}
			seenCT[ct], seenNonce[n] = true, true
		}
	}
}

func TestHashKey(t *testing.T) {
	std := mustSuite(t, "standard", testSecret)
	stdAgain := mustSuite(t, "standard", testSecret)
	std2 := mustSuite(t, "standard", testSecret+"x")
	gm := mustSuite(t, "gm", testSecret)
	gm2 := mustSuite(t, "gm", testSecret+"x")
	k := "sk-abcdefghijklmnopqrstuvwxyz"
	h := std.HashKey(k)
	if len(h) != 64 || strings.ToLower(h) != h {
		t.Fatalf("digest format %q", h)
	}
	if _, err := hex.DecodeString(h); err != nil {
		t.Fatal(err)
	}
	if h != std.HashKey(k) || h != stdAgain.HashKey(k) {
		t.Error("HashKey not deterministic")
	}
	all := map[string]string{"std": h, "std2": std2.HashKey(k), "gm": gm.HashKey(k), "gm2": gm2.HashKey(k), "other": std.HashKey(k + "1")}
	seen := map[string]string{}
	for name, d := range all {
		if len(d) != 64 {
			t.Errorf("%s: len %d", name, len(d))
		}
		if prev, ok := seen[d]; ok {
			t.Errorf("%s and %s collide", name, prev)
		}
		seen[d] = name
	}
	// The pepper must matter: an unkeyed hash of the plaintext must not equal the digest.
	plain := sm3.Sum([]byte(k))
	if hex.EncodeToString(plain[:]) == gm.HashKey(k) {
		t.Error("gm HashKey is unkeyed")
	}
}

func TestHashKeyConcurrent(t *testing.T) {
	s := mustSuite(t, "gm", testSecret)
	want := s.HashKey("sk-concurrent")
	done := make(chan bool)
	for g := 0; g < 8; g++ {
		go func() {
			ok := true
			for i := 0; i < 2000; i++ {
				ok = ok && s.HashKey("sk-concurrent") == want && s.HashKey("other") != want
			}
			done <- ok
		}()
	}
	for g := 0; g < 8; g++ {
		if !<-done {
			t.Fatal("concurrent HashKey mismatch")
		}
	}
}

func TestNewErrors(t *testing.T) {
	if _, err := New("standard", "short"); err == nil {
		t.Error("short secret accepted")
	}
	if _, err := New("rot13", testSecret); err == nil {
		t.Error("unknown suite accepted")
	}
	if s, err := New("", testSecret); err != nil || s.Name() != "standard" {
		t.Errorf("empty kind: %v", err)
	}
}

func BenchmarkHashKey(b *testing.B) {
	for _, kind := range []string{"standard", "gm"} {
		s := mustSuite(b, kind, testSecret)
		k := GenerateKey()
		b.Run(kind, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				s.HashKey(k)
			}
		})
	}
}
