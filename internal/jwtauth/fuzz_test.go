package jwtauth

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"stllm/internal/jwtauth/jwttest"
)

// FuzzVerify throws arbitrary strings at the full verification path against a live key set. Properties:
// it never panics, and it never accepts anything but what the IdP signed: the signed part (header.payload)
// of any accepted input must be byte-identical to that of a genuine token. (The signature bytes themselves
// may differ for ECDSA, whose signatures are malleable; that grants nothing.)
func FuzzVerify(f *testing.F) {
	idp := jwttest.New()
	f.Cleanup(idp.Close)
	v, _ := newVerifier(f, idp, "      max_token_lifetime: 720h\n")
	genuine := map[string]bool{}
	far := time.Now().Add(600 * time.Hour).Unix()
	for _, alg := range []string{"RS256", "RS384", "RS512", "PS256", "ES256", "ES384", "EdDSA"} {
		tok := idp.SignWith(alg, idp.Claims("fuzz", map[string]any{"exp": far, "groups": []string{"a"}, "n": map[string]any{"x": 1.5}}))
		if _, err := v.Verify(bg, tok); err != nil {
			f.Fatal(err)
		}
		genuine[tok[:strings.LastIndexByte(tok, '.')]] = true
		f.Add(tok)
	}
	claims := idp.Claims("fuzz", map[string]any{"exp": far})
	for _, seed := range []string{
		"", ".", "..", "...", "....", "eyJ", "eyJhbGciOiJub25lIn0.e30.",
		jwttest.Sign(map[string]any{"alg": "none"}, claims, nil),
		jwttest.Sign(map[string]any{"alg": "HS256", "kid": idp.RSAKid()}, claims, idp.RSA.N.Bytes()),
		jwttest.Sign(map[string]any{"alg": "RS256", "kid": idp.RSAKid(), "jku": "https://evil.example/jwks"}, claims, idp.RSA),
		jwttest.Sign(map[string]any{"alg": "RS256", "kid": idp.RSAKid(), "crit": []string{"x"}}, claims, idp.RSA),
		jwttest.Sign(map[string]any{"alg": "ES256", "kid": "ec256-1"}, claims, idp.RSA),
		jwttest.SignRaw([]byte(`{"alg":"RS256","alg":"none","kid":"rsa-1"}`), []byte(`{"iss":"a","iss":"b"}`), "RS256", idp.RSA),
		jwttest.SignRaw([]byte(`{"alg":"RS256","kid":"rsa-1"}`), []byte(`{"exp":1e400,"aud":[[[[[[[[[[[[[[[[[[[[]]]]]]]]]]]]]]]]]]]]}`), "RS256", idp.RSA),
		"eyJhbGciOiJkaXIiLCJlbmMiOiJBMjU2R0NNIn0..aXY.Y3Q.dGFn",
		strings.Repeat("A", 9000),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, token string) {
		vt, err := v.Verify(bg, token)
		if err == nil {
			if !genuine[token[:strings.LastIndexByte(token, '.')]] {
				t.Fatalf("accepted a token that was never issued: %q", token)
			}
			if vt == nil || vt.claims["sub"] != "fuzz" {
				t.Fatalf("accepted token with wrong claims: %+v", vt)
			}
			if _, merr := mapClaims(vt.iss, vt.claims); merr != nil {
				t.Fatalf("genuine token failed to map: %v", merr)
			}
			return
		}
		if vt != nil {
			t.Fatal("result returned together with an error")
		}
		// The structural parser on its own must be total as well.
		if p, perr := parseCompact(token, 0); perr == nil {
			if p.Header.Alg == "" || p.Claims == nil || len(p.sig) == 0 {
				t.Fatalf("parseCompact returned an incomplete token: %+v", p)
			}
			if _, known := algs[p.Header.Alg]; !known {
				t.Fatalf("parseCompact let algorithm %q through", p.Header.Alg)
			}
			_, _ = mapClaims(v.issuers[0], p.Claims) // must not panic on arbitrary (unverified) claims
		}
	})
}

// FuzzJWKS feeds arbitrary documents to the key-set parser. Properties: no panic; every key it returns is a
// public signature key within the size policy; and a strictly parsed document is also valid JSON for the
// standard library (the strict decoder only ever rejects more).
func FuzzJWKS(f *testing.F) {
	idp := jwttest.New()
	f.Cleanup(idp.Close)
	good, _ := json.Marshal(idp.JWKSet())
	f.Add(good)
	for _, seed := range []string{
		`{"keys":[]}`, `{}`, `[]`, `{"keys":[{"kty":"oct","k":"AAAA"}]}`, `{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB"}]}`,
		`{"keys":[{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}]}`, `{"keys":[{"kty":"OKP","crv":"Ed25519","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}`,
		`{"keys":[{"kty":"RSA","kty":"oct"}]}`, `{"keys":[1,null,"x",{"kty":null}]}`, `{"keys":{"kty":"RSA"}}`,
		`{"keys":[{"kty":"RSA","n":"` + strings.Repeat("_", 400) + `","e":"AQAB","d":"AQ"}]}`,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		start := time.Now()
		keys, _, err := parseJWKS(data)
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("parsing %d bytes took %v", len(data), d)
		}
		if err != nil {
			if len(keys) != 0 {
				t.Fatal("keys returned together with an error")
			}
			return
		}
		var std any
		if json.Unmarshal(data, &std) != nil {
			t.Fatalf("strict decoder accepted what encoding/json rejects: %q", data)
		}
		if len(keys) > maxJWKSKeys {
			t.Fatalf("%d keys exceed the cap", len(keys))
		}
		seen := map[string]bool{}
		for _, k := range keys {
			if k.kid != "" && seen[k.kid] {
				t.Fatalf("duplicate kid %q", k.kid)
			}
			seen[k.kid] = true
			n := 0
			if k.rsa != nil {
				n++
				if bits := k.rsa.N.BitLen(); bits < minRSABits || bits > maxRSABits || k.rsa.E < 3 || k.rsa.E%2 == 0 {
					t.Fatalf("RSA key outside policy: %d bits, e=%d", bits, k.rsa.E)
				}
			}
			if k.ec != nil {
				n++
			}
			if k.ed != nil {
				n++
				if len(k.ed) != 32 {
					t.Fatal("Ed25519 key of wrong size")
				}
			}
			if n != 1 || (k.kty != "RSA" && k.kty != "EC" && k.kty != "OKP") {
				t.Fatalf("key with %d public parts and kty %q", n, k.kty)
			}
			for alg := range algs {
				if k.fits(alg) {
					// A key that claims to fit must fail cleanly (never panic) on a bogus signature.
					if verifySignature(alg, k, "a.b", []byte("not a signature")) == nil {
						t.Fatal("bogus signature verified")
					}
				}
			}
		}
	})
}
