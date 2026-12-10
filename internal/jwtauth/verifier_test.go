package jwtauth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"stllm/internal/jwtauth/jwttest"
)

var bg = context.Background()

func TestVerifyAcceptsEverySupportedAlgorithm(t *testing.T) {
	idp := newIdP(t)
	v, _ := newVerifier(t, idp, "")
	for _, alg := range []string{"RS256", "RS384", "RS512", "PS256", "ES256", "ES384", "EdDSA"} {
		vt, err := v.Verify(bg, idp.SignWith(alg, idp.Claims("alice", nil)))
		if err != nil {
			t.Fatalf("%s: %v", alg, err)
		}
		if vt.claims["sub"] != "alice" || vt.iss.cfg.Name != "test" {
			t.Fatalf("%s: wrong result %+v", alg, vt.claims)
		}
	}
	if n := idp.JWKSHits.Load(); n != 1 {
		t.Fatalf("seven verifications must share one JWKS fetch, got %d", n)
	}
}

func TestRejectsUnsignedTokens(t *testing.T) {
	idp := newIdP(t)
	v, _ := newVerifier(t, idp, "")
	claims := idp.Claims("mallory", nil)
	valid := idp.Token("mallory", nil)
	sigOf := valid[strings.LastIndexByte(valid, '.')+1:]
	for _, alg := range []string{"none", "None", "NONE", "nOnE"} {
		for name, tok := range map[string]string{
			"empty signature":  jwttest.Sign(map[string]any{"alg": alg, "kid": idp.RSAKid()}, claims, nil),
			"borrowed":         strings.TrimSuffix(jwttest.Sign(map[string]any{"alg": alg, "kid": idp.RSAKid()}, claims, nil), ".") + "." + sigOf,
			"no kid, no typ":   jwttest.Sign(map[string]any{"alg": alg}, claims, nil),
			"trailing garbage": jwttest.Sign(map[string]any{"alg": alg, "typ": "JWT"}, claims, []byte("x")),
		} {
			_, err := v.Verify(bg, tok)
			wantKind(t, err, KindInvalid, alg+"/"+name)
		}
	}
	// A valid header with the signature stripped is unsigned too.
	_, err := v.Verify(bg, valid[:strings.LastIndexByte(valid, '.')+1])
	wantKind(t, err, KindInvalid, "stripped signature")
	if idp.JWKSHits.Load() != 0 {
		t.Fatal("unsigned tokens must be rejected before any key is fetched")
	}
}

// The classic algorithm-confusion attack: the attacker knows the RSA public key, declares HS256 and uses the
// public key bytes as the HMAC secret. A verifier that picks the primitive from the header would accept it.
func TestRejectsHMACSignedWithThePublicKey(t *testing.T) {
	idp := newIdP(t)
	v, _ := newVerifier(t, idp, "")
	if _, err := v.Verify(bg, idp.Token("alice", nil)); err != nil { // warm the key cache: the key IS known
		t.Fatal(err)
	}
	pub := &idp.RSA.PublicKey
	pkix, _ := x509.MarshalPKIXPublicKey(pub)
	secrets := map[string][]byte{
		"PKIX DER":    pkix,
		"PKIX PEM":    pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkix}),
		"PKCS1 DER":   x509.MarshalPKCS1PublicKey(pub),
		"PKCS1 PEM":   pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(pub)}),
		"modulus":     pub.N.Bytes(),
		"modulus b64": []byte(jwttest.B64(pub.N.Bytes())),
	}
	for _, alg := range []string{"HS256", "HS384", "HS512"} {
		for name, secret := range secrets {
			tok := jwttest.Sign(map[string]any{"alg": alg, "typ": "JWT", "kid": idp.RSAKid()}, idp.Claims("mallory", map[string]any{"roles": []string{"admin"}}), secret)
			_, err := v.Verify(bg, tok)
			wantKind(t, err, KindInvalid, alg+" with "+name)
			if !strings.Contains(err.Error(), "HMAC") {
				t.Fatalf("%s/%s: expected the HMAC rejection, got %v", alg, name, err)
			}
		}
	}
}

// A symmetric key published in the JWKS (IdP misconfiguration or injection) must never become usable.
func TestSymmetricAndUnusableJWKsAreIgnored(t *testing.T) {
	idp := newIdP(t)
	secret := []byte("0123456789abcdef0123456789abcdef")
	weak, _ := rsa.GenerateKey(rand.Reader, 1024)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	withPriv := jwttest.RSAJWK("with-private", &other.PublicKey)
	withPriv["d"] = jwttest.B64(other.D.Bytes())
	encOnly := jwttest.RSAJWK("enc-only", &other.PublicKey)
	encOnly["use"] = "enc"
	noVerify := jwttest.RSAJWK("no-verify", &other.PublicKey)
	delete(noVerify, "use")
	noVerify["key_ops"] = []string{"sign"}
	algPinned := jwttest.RSAJWK("pinned-rs512", &other.PublicKey)
	algPinned["alg"] = "RS512"
	dupKid := jwttest.RSAJWK(idp.RSAKid(), &other.PublicKey) // same kid as the real key, listed after it
	evenExp := jwttest.RSAJWK("even-e", &other.PublicKey)
	evenExp["e"] = jwttest.B64([]byte{2})
	offCurve := jwttest.ECJWK("off-curve", &idp.EC256.PublicKey)
	offCurve["y"] = offCurve["x"]
	for _, k := range []map[string]any{
		{"kty": "oct", "kid": "sym", "k": jwttest.B64(secret), "alg": "HS256"},
		jwttest.RSAJWK("weak", &weak.PublicKey), withPriv, encOnly, noVerify, algPinned, dupKid, evenExp, offCurve,
		{"kty": "EC", "kid": "p521", "crv": "P-521", "x": "AA", "y": "AA"},
		{"kty": "RSA", "kid": "garbage", "n": "!!!", "e": "AQAB"},
	} {
		idp.AddJWK(k)
	}
	v, _ := newVerifier(t, idp, "")
	if _, err := v.Verify(bg, idp.Token("alice", nil)); err != nil {
		t.Fatalf("a JWKS with unusable entries must still serve its good keys: %v", err)
	}
	sign := func(alg, kid string, key any) string {
		return jwttest.Sign(map[string]any{"alg": alg, "kid": kid}, idp.Claims("mallory", nil), key)
	}
	for name, tok := range map[string]string{
		"oct key via HS256":           sign("HS256", "sym", secret),
		"oct key declared as RS256":   sign("RS256", "sym", other),
		"1024-bit RSA key":            sign("RS256", "weak", weak),
		"key that leaked its private": sign("RS256", "with-private", other),
		"encryption-only key":         sign("RS256", "enc-only", other),
		"key_ops without verify":      sign("RS256", "no-verify", other),
		"RS256 on a key pinned RS512": sign("RS256", "pinned-rs512", other),
		"duplicate kid, second key":   sign("RS256", idp.RSAKid(), other),
		"even exponent":               sign("RS256", "even-e", other),
		"point off the curve":         sign("ES256", "off-curve", idp.EC256),
	} {
		_, err := v.Verify(bg, tok)
		wantKind(t, err, KindInvalid, name)
	}
	if _, err := v.Verify(bg, sign("RS512", "pinned-rs512", other)); err != nil {
		t.Fatalf("a key pinned to RS512 must verify RS512: %v", err)
	}
}

func TestIssuerAudienceAndTimeClaims(t *testing.T) {
	idp := newIdP(t)
	v, _ := newVerifier(t, idp, "      leeway: 30s\n      max_token_lifetime: 1h\n")
	now := time.Now().Unix()
	ok := map[string]map[string]any{
		"aud as array containing us":   {"aud": []string{"other", "stllm"}},
		"expired within leeway":        {"exp": now - 10},
		"nbf slightly ahead (leeway)":  {"nbf": now + 10},
		"iat slightly ahead (leeway)":  {"iat": now + 10},
		"fractional NumericDate":       {"exp": float64(now) + 300.5},
		"no nbf":                       {"nbf": nil},
		"no iat, short remaining life": {"iat": nil},
	}
	for name, extra := range ok {
		if _, err := v.Verify(bg, idp.Token("alice", extra)); err != nil {
			t.Errorf("%s: must be accepted: %v", name, err)
		}
	}
	bad := map[string]map[string]any{
		"wrong issuer":                {"iss": "https://evil.example"},
		"issuer with trailing slash":  {"iss": idp.Issuer + "/"},
		"issuer differing in case":    {"iss": strings.ToUpper(idp.Issuer)},
		"issuer not a string":         {"iss": []string{idp.Issuer}},
		"missing issuer":              {"iss": nil},
		"wrong audience":              {"aud": "another-app"},
		"audience array without us":   {"aud": []string{"a", "b"}},
		"audience prefix of ours":     {"aud": "stll"},
		"missing audience":            {"aud": nil},
		"audience is a number":        {"aud": 7},
		"audience array with number":  {"aud": []any{"stllm", 7}},
		"empty audience array":        {"aud": []string{}},
		"expired":                     {"exp": now - 31, "iat": now - 600},
		"missing exp":                 {"exp": nil},
		"exp as string":               {"exp": fmt.Sprint(now + 300)},
		"exp negative":                {"exp": -1},
		"exp absurdly large":          {"exp": 1e18},
		"not yet valid":               {"nbf": now + 120},
		"nbf as string":               {"nbf": "soon"},
		"issued in the future":        {"iat": now + 120},
		"iat as bool":                 {"iat": true},
		"lifetime above the cap":      {"iat": now, "exp": now + 2*3600},
		"no iat, long remaining life": {"iat": nil, "exp": now + 2*3600},
	}
	for name, extra := range bad {
		_, err := v.Verify(bg, idp.Token("alice", extra))
		wantKind(t, err, KindInvalid, name)
	}
	_, err := v.Verify(bg, idp.Token("alice", map[string]any{"exp": now - 31, "iat": now - 600}))
	if ve := err.(*Error); !ve.Expired {
		t.Fatal("an authentic expired token must be flagged Expired")
	}
}

func TestKidHandling(t *testing.T) {
	idp := newIdP(t)
	v, _ := newVerifier(t, idp, "")
	claims := idp.Claims("alice", nil)
	_, err := v.Verify(bg, jwttest.Sign(map[string]any{"alg": "RS256", "typ": "JWT"}, claims, idp.RSA))
	wantKind(t, err, KindInvalid, "missing kid")
	if !strings.Contains(err.Error(), "kid") {
		t.Fatalf("want the missing-kid message, got %v", err)
	}
	for name, kid := range map[string]any{"empty kid": "", "numeric kid": 7, "null kid": nil, "huge kid": strings.Repeat("k", 600)} {
		_, err := v.Verify(bg, jwttest.Sign(map[string]any{"alg": "RS256", "kid": kid}, claims, idp.RSA))
		wantKind(t, err, KindInvalid, name)
	}
	// Signature made with one key, kid naming another (same algorithm family or not).
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	for name, tok := range map[string]string{
		"foreign RSA key under our kid": jwttest.Sign(map[string]any{"alg": "RS256", "kid": idp.RSAKid()}, claims, other),
		"RS256 naming the EC key":       jwttest.Sign(map[string]any{"alg": "RS256", "kid": "ec256-1"}, claims, idp.RSA),
		"ES256 naming the RSA key":      jwttest.Sign(map[string]any{"alg": "ES256", "kid": idp.RSAKid()}, claims, idp.EC256),
		"ES256 naming the P-384 key":    jwttest.Sign(map[string]any{"alg": "ES256", "kid": "ec384-1"}, claims, idp.EC256),
		"ES384 naming the P-256 key":    jwttest.Sign(map[string]any{"alg": "ES384", "kid": "ec256-1"}, claims, idp.EC384),
		"EdDSA naming the RSA key":      jwttest.Sign(map[string]any{"alg": "EdDSA", "kid": idp.RSAKid()}, claims, idp.Ed),
		"PS256 signed as PKCS1":         swapAlg(idp.SignWith("RS256", claims), "PS256", idp),
	} {
		_, err := v.Verify(bg, tok)
		wantKind(t, err, KindInvalid, name)
	}

	// require_kid: false accepts a kid-less token only when exactly one key fits the algorithm.
	lax, _ := newVerifier(t, idp, "      require_kid: false\n")
	if _, err := lax.Verify(bg, jwttest.Sign(map[string]any{"alg": "RS256"}, claims, idp.RSA)); err != nil {
		t.Fatalf("require_kid=false with a single RSA key: %v", err)
	}
	idp.AddJWK(jwttest.RSAJWK("rsa-second", &other.PublicKey))
	lax2, _ := newVerifier(t, idp, "      require_kid: false\n")
	_, err = lax2.Verify(bg, jwttest.Sign(map[string]any{"alg": "RS256"}, claims, idp.RSA))
	wantKind(t, err, KindInvalid, "kid-less token with two candidate keys")
}

// swapAlg re-labels a token's header algorithm without re-signing it.
func swapAlg(tok, alg string, idp *jwttest.IdP) string {
	parts := strings.Split(tok, ".")
	hdr := fmt.Sprintf(`{"alg":%q,"typ":"JWT","kid":%q}`, alg, idp.RSAKid())
	return jwttest.B64([]byte(hdr)) + "." + parts[1] + "." + parts[2]
}

func TestECDSASignatureEncoding(t *testing.T) {
	idp := newIdP(t)
	v, _ := newVerifier(t, idp, "")
	tok := idp.SignWith("ES256", idp.Claims("alice", nil))
	i := strings.LastIndexByte(tok, '.')
	raw, _ := b64.DecodeString(tok[i+1:])
	r, s := new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:])
	der, _ := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	zero := make([]byte, 64)
	for name, sig := range map[string][]byte{
		"ASN.1 DER instead of R||S": der,
		"truncated":                 raw[:63],
		"extended":                  append(append([]byte{}, raw...), 0),
		"all zero (r = s = 0)":      zero,
		"r and s swapped":           append(append([]byte{}, raw[32:]...), raw[:32]...),
	} {
		_, err := v.Verify(bg, tok[:i+1]+jwttest.B64(sig))
		wantKind(t, err, KindInvalid, name)
	}
}

func TestTamperingIsDetected(t *testing.T) {
	idp := newIdP(t)
	v, _ := newVerifier(t, idp, "")
	for _, alg := range []string{"RS256", "PS256", "ES256", "ES384", "EdDSA"} {
		tok := idp.SignWith(alg, idp.Claims("alice", map[string]any{"groups": []string{"team-a"}}))
		parts := strings.Split(tok, ".")
		forged := jwttest.B64([]byte(strings.Replace(string(mustB64(t, parts[1])), "team-a", "team-b", 1)))
		_, err := v.Verify(bg, parts[0]+"."+forged+"."+parts[2])
		wantKind(t, err, KindInvalid, alg+": payload rewritten")

		sig := mustB64(t, parts[2])
		sig[len(sig)/2] ^= 0x01
		_, err = v.Verify(bg, parts[0]+"."+parts[1]+"."+jwttest.B64(sig))
		wantKind(t, err, KindInvalid, alg+": signature bit flipped")

		// Header rewritten (still valid JSON, same alg and kid): the signature covers the header too.
		hdr := strings.Replace(string(mustB64(t, parts[0])), `"typ":"JWT"`, `"typ":"at+jwt"`, 1)
		_, err = v.Verify(bg, jwttest.B64([]byte(hdr))+"."+parts[1]+"."+parts[2])
		wantKind(t, err, KindInvalid, alg+": header rewritten")
	}
}

func mustB64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := b64.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestStructuralRejections(t *testing.T) {
	idp := newIdP(t)
	v, _ := newVerifier(t, idp, "")
	claims := idp.Claims("alice", nil)
	kid := idp.RSAKid()
	hdr := func(extra map[string]any) string {
		h := map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid}
		for k, val := range extra {
			h[k] = val
		}
		return jwttest.Sign(h, claims, idp.RSA) // genuinely signed by the IdP key: only the header policy can stop it
	}
	good := idp.Token("alice", nil)
	payload := []byte(fmt.Sprintf(`{"iss":%q,"sub":"alice","aud":"stllm","exp":%d}`, idp.Issuer, time.Now().Unix()+300))
	evilJWKS := idp.Issuer + "/jwks"
	cases := map[string]string{
		"jku header":                 hdr(map[string]any{"jku": evilJWKS}),
		"x5u header":                 hdr(map[string]any{"x5u": evilJWKS}),
		"embedded jwk header":        hdr(map[string]any{"jwk": jwttest.RSAJWK(kid, &idp.RSA.PublicKey)}),
		"x5c header":                 hdr(map[string]any{"x5c": []string{"MIIB"}}),
		"crit header":                hdr(map[string]any{"crit": []string{"exp"}, "exp": 1}),
		"empty crit header":          hdr(map[string]any{"crit": []string{}}),
		"b64=false header":           hdr(map[string]any{"b64": false}),
		"nested JWT (cty)":           hdr(map[string]any{"cty": "JWT"}),
		"other cty":                  hdr(map[string]any{"cty": "json"}),
		"JWE marker (enc)":           hdr(map[string]any{"enc": "A256GCM"}),
		"compressed (zip)":           hdr(map[string]any{"zip": "DEF"}),
		"typ JWE":                    hdr(map[string]any{"typ": "JWE"}),
		"typ not a string":           hdr(map[string]any{"typ": 1}),
		"alg not a string":           hdr(map[string]any{"alg": []string{"RS256"}}),
		"alg lower case":             hdr(map[string]any{"alg": "rs256"}),
		"unsupported alg ES512":      hdr(map[string]any{"alg": "ES512"}),
		"unsupported alg PS384":      hdr(map[string]any{"alg": "PS384"}),
		"JWE alg RSA-OAEP":           hdr(map[string]any{"alg": "RSA-OAEP"}),
		"JWE compact (5 segments)":   good + "." + jwttest.B64([]byte("iv")) + "." + jwttest.B64([]byte("tag")),
		"two segments":               good[:strings.LastIndexByte(good, '.')],
		"four segments":              good + ".AAAA",
		"empty":                      "",
		"just dots":                  "..",
		"empty payload":              strings.Split(good, ".")[0] + ".." + strings.Split(good, ".")[2],
		"padded base64":              strings.Replace(good, ".", "=.", 1),
		"standard base64 alphabet":   strings.Replace(good, "_", "/", 1) + "+",
		"embedded newline":           good[:20] + "\n" + good[20:],
		"embedded space":             good[:20] + " " + good[20:],
		"trailing whitespace":        good + " ",
		"duplicate alg in header":    jwttest.SignRaw([]byte(fmt.Sprintf(`{"alg":"none","alg":"RS256","kid":%q}`, kid)), payload, "RS256", idp.RSA),
		"duplicate kid in header":    jwttest.SignRaw([]byte(fmt.Sprintf(`{"alg":"RS256","kid":"x","kid":%q}`, kid)), payload, "RS256", idp.RSA),
		"duplicate iss in payload":   jwttest.SignRaw([]byte(fmt.Sprintf(`{"alg":"RS256","kid":%q}`, kid)), append([]byte(`{"iss":"https://evil.example",`), payload[1:]...), "RS256", idp.RSA),
		"duplicate nested member":    jwttest.SignRaw([]byte(fmt.Sprintf(`{"alg":"RS256","kid":%q}`, kid)), append([]byte(`{"r":{"a":1,"a":2},`), payload[1:]...), "RS256", idp.RSA),
		"payload is an array":        jwttest.SignRaw([]byte(fmt.Sprintf(`{"alg":"RS256","kid":%q}`, kid)), []byte(`["a"]`), "RS256", idp.RSA),
		"payload is a nested JWT":    jwttest.SignRaw([]byte(fmt.Sprintf(`{"alg":"RS256","kid":%q}`, kid)), []byte(`"`+good+`"`), "RS256", idp.RSA),
		"payload with trailing data": jwttest.SignRaw([]byte(fmt.Sprintf(`{"alg":"RS256","kid":%q}`, kid)), append(append([]byte{}, payload...), []byte(` {"x":1}`)...), "RS256", idp.RSA),
		"payload with invalid UTF-8": jwttest.SignRaw([]byte(fmt.Sprintf(`{"alg":"RS256","kid":%q}`, kid)), append([]byte("{\"x\":\"\xff\","), payload[1:]...), "RS256", idp.RSA),
		"header is not JSON":         jwttest.SignRaw([]byte(`alg=RS256`), payload, "RS256", idp.RSA),
		"payload nested too deeply":  jwttest.SignRaw([]byte(fmt.Sprintf(`{"alg":"RS256","kid":%q}`, kid)), append([]byte(`{"d":`+strings.Repeat("[", 40)+strings.Repeat("]", 40)+`,`), payload[1:]...), "RS256", idp.RSA),
	}
	for name, tok := range cases {
		_, err := v.Verify(bg, tok)
		wantKind(t, err, KindInvalid, name)
	}
	// Control: the same builders produce an acceptable token when nothing hostile is added, including an
	// unknown, harmless header parameter and the x5t thumbprint Entra ID always sends.
	if _, err := v.Verify(bg, hdr(map[string]any{"x5t": "abc", "custom": "ignored"})); err != nil {
		t.Fatalf("control token: %v", err)
	}
	if _, err := v.Verify(bg, hdr(map[string]any{"typ": "at+jwt"})); err != nil {
		t.Fatalf("RFC 9068 typ: %v", err)
	}
}

func TestOversizedTokenIsRejectedBeforeAnyWork(t *testing.T) {
	idp := newIdP(t)
	v, _ := newVerifier(t, idp, "      max_token_bytes: 2048\n")
	big := idp.Token("alice", map[string]any{"pad": strings.Repeat("A", 4000)})
	_, err := v.Verify(bg, big)
	wantKind(t, err, KindInvalid, "oversized token")
	if idp.JWKSHits.Load() != 0 {
		t.Fatal("an oversized token must not trigger a key fetch")
	}
	_, err = v.Verify(bg, strings.Repeat("A", 1<<20))
	wantKind(t, err, KindInvalid, "1 MiB of garbage")
	if _, err := v.Verify(bg, idp.Token("alice", nil)); err != nil {
		t.Fatal(err)
	}
}

func TestAlgorithmAllowList(t *testing.T) {
	idp := newIdP(t)
	v, _ := newVerifier(t, idp, "      algorithms: [ES256]\n")
	if _, err := v.Verify(bg, idp.SignWith("ES256", idp.Claims("alice", nil))); err != nil {
		t.Fatal(err)
	}
	for _, alg := range []string{"RS256", "PS256", "ES384", "EdDSA"} {
		_, err := v.Verify(bg, idp.SignWith(alg, idp.Claims("alice", nil)))
		wantKind(t, err, KindInvalid, alg+" outside the allow-list")
	}
}

// A flood of tokens naming random kids must not turn the gateway into a load generator against the IdP.
func TestUnknownKidFloodIsRateLimited(t *testing.T) {
	idp := newIdP(t)
	v, ck := newVerifier(t, idp, "      jwks_min_refresh_interval: 30s\n")
	if _, err := v.Verify(bg, idp.Token("alice", nil)); err != nil {
		t.Fatal(err)
	}
	base := idp.JWKSHits.Load() // 1: the initial load
	flood := func(n int) {
		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				tok := jwttest.Sign(map[string]any{"alg": "RS256", "kid": fmt.Sprintf("random-%d-%d", i, time.Now().UnixNano())}, idp.Claims("mallory", nil), idp.RSA)
				_, err := v.Verify(bg, tok)
				wantKind(t, err, KindInvalid, "unknown kid")
			}(i)
		}
		wg.Wait()
	}
	flood(300)
	if n := idp.JWKSHits.Load() - base; n != 0 {
		t.Fatalf("300 unknown kids within the refresh interval caused %d JWKS fetches, want 0", n)
	}
	// Legitimate tokens keep working throughout.
	if _, err := v.Verify(bg, idp.Token("alice", nil)); err != nil {
		t.Fatal(err)
	}
	for round := 1; round <= 3; round++ {
		ck.Advance(31 * time.Second)
		flood(200)
		if n := idp.JWKSHits.Load() - base; n != int64(round) {
			t.Fatalf("after %d interval(s): %d JWKS fetches, want exactly %d", round, n, round)
		}
	}
	if d := idp.DiscoveryHits.Load(); d != 1 {
		t.Fatalf("discovery must be cached, got %d requests", d)
	}
}

func TestKeyRotationIsPickedUp(t *testing.T) {
	idp := newIdP(t)
	v, ck := newVerifier(t, idp, "      jwks_min_refresh_interval: 10s\n")
	old := idp.Token("alice", nil)
	if _, err := v.Verify(bg, old); err != nil {
		t.Fatal(err)
	}
	idp.RotateRSA()
	fresh := idp.Token("alice", nil)
	_, err := v.Verify(bg, fresh)
	wantKind(t, err, KindInvalid, "new kid inside the refresh interval")
	ck.Advance(11 * time.Second)
	if _, err := v.Verify(bg, fresh); err != nil {
		t.Fatalf("new key must be fetched once the interval has passed: %v", err)
	}
	// The retired key is gone from the published set, so tokens signed with it stop verifying.
	_, err = v.Verify(bg, old)
	wantKind(t, err, KindInvalid, "token signed with the retired key")
}

func TestIdPDownWithWarmCacheKeepsWorking(t *testing.T) {
	idp := newIdP(t)
	v, ck := newVerifier(t, idp, "      jwks_cache_ttl: 10m\n      jwks_max_stale: 2h\n      jwks_min_refresh_interval: 5s\n      max_token_lifetime: 24h\n")
	long := func() string {
		return idp.Token("alice", map[string]any{"iat": ck.Now().Unix(), "exp": ck.Now().Add(10 * time.Minute).Unix(), "nbf": nil})
	}
	if _, err := v.Verify(bg, long()); err != nil {
		t.Fatal(err)
	}
	idp.SetDown(true)
	if _, err := v.Verify(bg, long()); err != nil {
		t.Fatalf("fresh cache, IdP down: %v", err)
	}
	// Past the TTL the set is stale: still served, refreshed in the background (which fails).
	ck.Advance(11 * time.Minute)
	for i := 0; i < 20; i++ {
		if _, err := v.Verify(bg, long()); err != nil {
			t.Fatalf("stale cache, IdP down: %v", err)
		}
	}
	// A token naming an unknown kid cannot be judged while the IdP is down: unavailable, not invalid.
	ck.Advance(6 * time.Second)
	_, err := v.Verify(bg, jwttest.Sign(map[string]any{"alg": "RS256", "kid": "rotated-while-down"}, idp.Claims("alice", map[string]any{"iat": ck.Now().Unix(), "exp": ck.Now().Add(time.Minute).Unix(), "nbf": nil}), idp.RSA))
	wantKind(t, err, KindUnavailable, "unknown kid while the IdP is down")
	// Beyond TTL + max_stale the last good set is no longer trusted: fail closed.
	ck.Advance(2 * time.Hour)
	_, err = v.Verify(bg, long())
	wantKind(t, err, KindUnavailable, "cache older than ttl+max_stale")
	// Recovery.
	idp.SetDown(false)
	ck.Advance(6 * time.Second)
	if _, err := v.Verify(bg, long()); err != nil {
		t.Fatalf("after the IdP came back: %v", err)
	}
}

func TestIdPDownWithColdCacheFailsClosed(t *testing.T) {
	idp := newIdP(t)
	tok := idp.Token("alice", nil)
	idp.SetDown(true)
	v, ck := newVerifier(t, idp, "")
	for i := 0; i < 50; i++ {
		_, err := v.Verify(bg, tok)
		wantKind(t, err, KindUnavailable, "cold cache, IdP down")
	}
	if n := idp.DiscoveryHits.Load() + idp.JWKSHits.Load(); n > 1 {
		t.Fatalf("50 requests against a dead IdP caused %d outbound requests, want 1 (failure backoff)", n)
	}
	idp.SetDown(false)
	ck.Advance(failBackoff + time.Second)
	if _, err := v.Verify(bg, tok); err != nil {
		t.Fatalf("after recovery: %v", err)
	}

	// An IdP whose address does not even accept connections behaves the same.
	dead := newIdP(t)
	deadTok := dead.Token("alice", nil)
	v2, _ := newVerifier(t, dead, "      http_timeout: 500ms\n")
	dead.Server.Close()
	_, err := v2.Verify(bg, deadTok)
	wantKind(t, err, KindUnavailable, "connection refused")
}

func TestBadKeySetNeverReplacesAGoodOne(t *testing.T) {
	idp := newIdP(t)
	v, ck := newVerifier(t, idp, "      jwks_cache_ttl: 1m\n      jwks_min_refresh_interval: 1s\n")
	tok := func() string {
		return idp.Token("alice", map[string]any{"iat": ck.Now().Unix(), "exp": ck.Now().Add(5 * time.Minute).Unix(), "nbf": nil})
	}
	if _, err := v.Verify(bg, tok()); err != nil {
		t.Fatal(err)
	}
	is := v.issuers[0]
	// Simulate refreshes that return rubbish: parse errors and an empty set must leave the cache alone.
	for _, body := range []string{`{"keys":[]}`, `not json`, `{"keys":[{"kty":"oct","k":"AAAA"}]}`, `{}`} {
		keys, _, err := parseJWKS([]byte(body))
		if err == nil && len(keys) > 0 {
			t.Fatalf("%q must not yield keys", body)
		}
	}
	if len(is.keys.list) != 4 {
		t.Fatalf("want the 4 IdP keys cached, got %d", len(is.keys.list))
	}
}

func TestDiscoveryMustNameTheConfiguredIssuer(t *testing.T) {
	real := newIdP(t)
	// The verifier is pointed at an issuer URL whose discovery document claims to be a different issuer.
	cfg := loadJWT(t, fmt.Sprintf("jwt_auth:\n  issuers:\n    - issuer: %s/\n      audience: [stllm]\n      allow_insecure_http: true\n", real.Issuer))
	v := NewVerifier(cfg.Issuers, VerifierOptions{Logger: quiet})
	defer v.Close()
	tok := real.Token("alice", map[string]any{"iss": real.Issuer + "/"})
	_, err := v.Verify(bg, tok)
	wantKind(t, err, KindUnavailable, "discovery issuer mismatch")
	if real.JWKSHits.Load() != 0 {
		t.Fatal("keys must not be fetched from a discovery document for another issuer")
	}
}

func TestRequiredClaimsScopesAndClients(t *testing.T) {
	idp := newIdP(t)
	v, _ := newVerifier(t, idp, `      required_scopes: [llm.invoke]
      allowed_clients: [app-a, app-b]
      required_claims:
        - { claim: email_verified, values: "true" }
        - { claim: org.tenant, values: [acme, acme-cn] }
        - { claim: employee_id }
`)
	base := map[string]any{"scope": "openid llm.invoke", "azp": "app-a", "email_verified": true, "org": map[string]any{"tenant": "acme"}, "employee_id": 42}
	with := func(over map[string]any) string {
		c := map[string]any{}
		for k, val := range base {
			c[k] = val
		}
		for k, val := range over {
			c[k] = val
		}
		return idp.Token("alice", c)
	}
	if _, err := v.Verify(bg, with(nil)); err != nil {
		t.Fatal(err)
	}
	for name, over := range map[string]map[string]any{
		"scp as array (Okta)":             {"scope": nil, "scp": []string{"llm.invoke"}},
		"scp as string (Entra)":           {"scope": nil, "scp": "user.read llm.invoke"},
		"client_id instead of azp":        {"azp": nil, "client_id": "app-b"},
		"tenant from the second allowed":  {"org": map[string]any{"tenant": "acme-cn"}},
		"literal dotted claim name works": {"org": nil, "org.tenant": "acme"},
	} {
		if _, err := v.Verify(bg, with(over)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, over := range map[string]map[string]any{
		"scope missing":               {"scope": "openid"},
		"scope is a substring":        {"scope": "llm.invoke.read"},
		"no scope claim":              {"scope": nil},
		"client not allowed":          {"azp": "app-c"},
		"no client claim":             {"azp": nil},
		"email not verified":          {"email_verified": false},
		"email_verified as string no": {"email_verified": "no"},
		"wrong tenant":                {"org": map[string]any{"tenant": "evil"}},
		"tenant missing":              {"org": map[string]any{}},
		"employee_id null":            {"employee_id": nil},
	} {
		_, err := v.Verify(bg, with(over))
		wantKind(t, err, KindForbidden, name)
	}
}

func TestLookupClaim(t *testing.T) {
	c := map[string]any{
		"a":                      map[string]any{"b": map[string]any{"c": "deep"}, "b.c": "literal-inner"},
		"https://x.example/role": "ns",
		"x.y":                    "literal",
		"x":                      map[string]any{"y": "nested"},
		"n":                      "scalar",
	}
	// At every level a member whose literal name matches the rest of the path wins over descending further.
	for path, want := range map[string]any{"a.b.c": "literal-inner", "https://x.example/role": "ns", "x.y": "literal", "n": "scalar"} {
		got, ok := lookupClaim(c, path)
		if !ok || got != want {
			t.Errorf("%s: got %v %v, want %v", path, got, ok, want)
		}
	}
	for _, path := range []string{"", "missing", "n.sub", "a.b.c.d", "a..b", ".a", "a."} {
		if v, ok := lookupClaim(c, path); ok {
			t.Errorf("%q must not resolve, got %v", path, v)
		}
	}
}

func TestParseJWKEdgeCases(t *testing.T) {
	idp := newIdP(t)
	good := jwttest.RSAJWK("k", &idp.RSA.PublicKey)
	if _, err := parseJWK(good); err != nil {
		t.Fatal(err)
	}
	mut := func(fn func(m map[string]any)) map[string]any {
		m := map[string]any{}
		for k, v := range good {
			m[k] = v
		}
		fn(m)
		return m
	}
	for name, m := range map[string]map[string]any{
		"no kty":            mut(func(m map[string]any) { delete(m, "kty") }),
		"kty number":        mut(func(m map[string]any) { m["kty"] = 1 }),
		"n padded":          mut(func(m map[string]any) { m["n"] = m["n"].(string) + "=" }),
		"n with newline":    mut(func(m map[string]any) { m["n"] = m["n"].(string)[:10] + "\n" + m["n"].(string)[10:] }),
		"n missing":         mut(func(m map[string]any) { delete(m, "n") }),
		"e = 1":             mut(func(m map[string]any) { m["e"] = jwttest.B64([]byte{1}) }),
		"e huge":            mut(func(m map[string]any) { m["e"] = jwttest.B64([]byte{1, 0, 0, 0, 0, 0, 0, 0, 1}) }),
		"n huge":            mut(func(m map[string]any) { m["n"] = jwttest.B64(make([]byte, 4096)) }),
		"n even":            mut(func(m map[string]any) { n := idp.RSA.N.Bytes(); n[len(n)-1] &^= 1; m["n"] = jwttest.B64(n) }),
		"kid not a string":  mut(func(m map[string]any) { m["kid"] = 5 }),
		"alg contradictory": mut(func(m map[string]any) { m["alg"] = "ES256" }),
		"alg HS256":         mut(func(m map[string]any) { m["alg"] = "HS256" }),
		"use number":        mut(func(m map[string]any) { m["use"] = 1 }),
		"private p":         mut(func(m map[string]any) { m["p"] = "AA" }),
		"okp wrong size":    {"kty": "OKP", "crv": "Ed25519", "x": jwttest.B64(make([]byte, 31))},
		"okp x25519":        {"kty": "OKP", "crv": "X25519", "x": jwttest.B64(make([]byte, 32))},
		"ec short x":        {"kty": "EC", "crv": "P-256", "x": "AQ", "y": "AQ"},
		"ec identity":       {"kty": "EC", "crv": "P-256", "x": jwttest.B64(make([]byte, 32)), "y": jwttest.B64(make([]byte, 32))},
	} {
		if k, err := parseJWK(m); err == nil {
			t.Errorf("%s: must be rejected, got %+v", name, k)
		}
	}
}
