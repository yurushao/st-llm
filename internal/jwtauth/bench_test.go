package jwtauth

import (
	"fmt"
	"testing"
	"time"

	"stllm/internal/core"
	"stllm/internal/jwtauth/jwttest"
)

// BenchmarkVerify measures full verification (parse + signature + claims) with a warm key cache and NO
// token cache: the cost of the first sighting of a token.
func BenchmarkVerify(b *testing.B) {
	idp := jwttest.New()
	b.Cleanup(idp.Close)
	v, _ := newVerifier(b, idp, "")
	for _, alg := range []string{"RS256", "PS256", "ES256", "ES384", "EdDSA"} {
		tok := idp.SignWith(alg, idp.Claims("bench", map[string]any{"groups": []string{"eng", "ml"}, "email": "bench@example.com", "realm_access": map[string]any{"roles": []string{"a", "b"}}}))
		if _, err := v.Verify(bg, tok); err != nil {
			b.Fatal(err)
		}
		b.Run(alg, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(tok)))
			for b.Loop() {
				if _, err := v.Verify(bg, tok); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkAuthenticate measures what every request pays end to end (token → Identity, including the team
// and user lookups in the auth service) with the verified-token cache warm, and without it.
func BenchmarkAuthenticate(b *testing.B) {
	for _, mode := range []struct{ name, cache string }{{"token-cache-hit", ""}, {"token-cache-off", "  token_cache_size: -1\n"}} {
		b.Run(mode.name, func(b *testing.B) {
			idp := jwttest.New()
			b.Cleanup(idp.Close)
			block := fmt.Sprintf("jwt_auth:\n%s  issuers:\n    - name: test\n      issuer: %s\n      audience: [stllm]\n      allow_insecure_http: true\n      claims: { teams: groups }\n", mode.cache, idp.Issuer)
			e := newEnvTTL(b, idp, block, time.Hour) // production-like: team/user records served from the auth cache
			e.store.putTeam(core.TeamRecord{ID: "eng"})
			e.store.putUser(core.UserRecord{ID: "bench"})
			tok := idp.Token("bench", map[string]any{"groups": []string{"eng"}, "email": "bench@example.com"})
			if _, err := e.login(tok); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					if _, _, err := e.a.Authenticate(bg, tok, ""); err != nil {
						b.Fatal(err)
					}
				}
			})
		})
	}
}
