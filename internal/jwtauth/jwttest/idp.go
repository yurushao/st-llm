// Package jwttest is a fake OpenID Connect identity provider for tests: discovery document, JWKS,
// authorization and token endpoints, and helpers that mint tokens — valid ones and the malformed or
// malicious ones a verifier must refuse. It is only ever imported from _test files.
package jwttest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	_ "crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var b64 = base64.RawURLEncoding

// B64 encodes bytes the JOSE way.
func B64(b []byte) string { return b64.EncodeToString(b) }

// IdP is a running fake identity provider.
type IdP struct {
	Server *httptest.Server
	Issuer string

	RSA   *rsa.PrivateKey
	EC256 *ecdsa.PrivateKey
	EC384 *ecdsa.PrivateKey
	Ed    ed25519.PrivateKey

	ClientID     string
	ClientSecret string

	JWKSHits      atomic.Int64
	DiscoveryHits atomic.Int64
	TokenHits     atomic.Int64
	down          atomic.Bool

	mu        sync.Mutex
	rsaKid    string
	extraJWKs []map[string]any
	codes     map[string]authCode
	// IDClaims are merged into the ID token issued by the token endpoint (sub, groups, roles ...).
	IDClaims map[string]any
	// TamperIDToken, when set, post-processes the ID token before it is returned (negative tests).
	TamperIDToken func(claims map[string]any)
}

type authCode struct {
	challenge, nonce, clientID, redirectURI string
}

// New starts an IdP with freshly generated RSA-2048, P-256, P-384 and Ed25519 keys.
func New() *IdP {
	p := &IdP{ClientID: "stllm-console", ClientSecret: "console-secret", rsaKid: "rsa-1", codes: map[string]authCode{}, IDClaims: map[string]any{}}
	var err error
	if p.RSA, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		panic(err)
	}
	if p.EC256, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		panic(err)
	}
	if p.EC384, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader); err != nil {
		panic(err)
	}
	if _, p.Ed, err = ed25519.GenerateKey(rand.Reader); err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("/jwks", p.jwks)
	mux.HandleFunc("/authorize", p.authorize)
	mux.HandleFunc("/token", p.token)
	p.Server = httptest.NewServer(mux)
	p.Issuer = p.Server.URL
	return p
}

func (p *IdP) Close() { p.Server.Close() }

// SetDown makes every endpoint answer 503 (the provider is "down" while its address still resolves).
func (p *IdP) SetDown(v bool) { p.down.Store(v) }

func (p *IdP) unavailable(w http.ResponseWriter) bool {
	if p.down.Load() {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return true
	}
	return false
}

func (p *IdP) discovery(w http.ResponseWriter, _ *http.Request) {
	p.DiscoveryHits.Add(1)
	if p.unavailable(w) {
		return
	}
	writeJSON(w, map[string]any{
		"issuer": p.Issuer, "jwks_uri": p.Issuer + "/jwks",
		"authorization_endpoint": p.Issuer + "/authorize", "token_endpoint": p.Issuer + "/token",
	})
}

// RSAKid returns the kid of the current RSA key.
func (p *IdP) RSAKid() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.rsaKid
}

// RotateRSA replaces the RSA key with a new one under a new kid (the old one is no longer published).
func (p *IdP) RotateRSA() {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.RSA = k
	p.rsaKid = fmt.Sprintf("rsa-%d", time.Now().UnixNano())
}

// AddJWK publishes an additional raw JWK (used to plant unusable or hostile entries).
func (p *IdP) AddJWK(jwk map[string]any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.extraJWKs = append(p.extraJWKs, jwk)
}

// RSAJWK renders an RSA public key as a JWK.
func RSAJWK(kid string, pub *rsa.PublicKey) map[string]any {
	return map[string]any{"kty": "RSA", "kid": kid, "use": "sig", "n": B64(pub.N.Bytes()), "e": B64(big.NewInt(int64(pub.E)).Bytes())}
}

// ECJWK renders an EC public key as a JWK.
func ECJWK(kid string, pub *ecdsa.PublicKey) map[string]any {
	size := (pub.Curve.Params().BitSize + 7) / 8
	raw, err := pub.Bytes() // 0x04 || X || Y
	if err != nil {
		panic(err)
	}
	return map[string]any{"kty": "EC", "kid": kid, "use": "sig", "crv": pub.Curve.Params().Name,
		"x": B64(raw[1 : 1+size]), "y": B64(raw[1+size:])}
}

// JWKSet returns the currently published key set.
func (p *IdP) JWKSet() map[string]any {
	p.mu.Lock()
	defer p.mu.Unlock()
	keys := []any{
		RSAJWK(p.rsaKid, &p.RSA.PublicKey),
		ECJWK("ec256-1", &p.EC256.PublicKey),
		ECJWK("ec384-1", &p.EC384.PublicKey),
		map[string]any{"kty": "OKP", "kid": "ed-1", "use": "sig", "crv": "Ed25519", "x": B64(p.Ed.Public().(ed25519.PublicKey))},
	}
	for _, k := range p.extraJWKs {
		keys = append(keys, k)
	}
	return map[string]any{"keys": keys}
}

func (p *IdP) jwks(w http.ResponseWriter, _ *http.Request) {
	p.JWKSHits.Add(1)
	if p.unavailable(w) {
		return
	}
	writeJSON(w, p.JWKSet())
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// Claims returns a valid claim set for sub (audience "stllm", 10 minutes), overlaid with extra. A nil value
// in extra removes the claim.
func (p *IdP) Claims(sub string, extra map[string]any) map[string]any {
	now := time.Now()
	c := map[string]any{"iss": p.Issuer, "sub": sub, "aud": "stllm", "iat": now.Unix(), "nbf": now.Unix() - 1, "exp": now.Add(10 * time.Minute).Unix()}
	for k, v := range extra {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	return c
}

// Token mints an RS256 access token for sub with extra claims.
func (p *IdP) Token(sub string, extra map[string]any) string {
	return p.SignWith("RS256", p.Claims(sub, extra))
}

// SignWith signs claims with the IdP's key for alg under its published kid.
func (p *IdP) SignWith(alg string, claims map[string]any) string {
	var key any
	kid := ""
	switch alg {
	case "RS256", "RS384", "RS512", "PS256":
		p.mu.Lock()
		key, kid = p.RSA, p.rsaKid
		p.mu.Unlock()
	case "ES256":
		key, kid = p.EC256, "ec256-1"
	case "ES384":
		key, kid = p.EC384, "ec384-1"
	case "EdDSA":
		key, kid = p.Ed, "ed-1"
	default:
		panic("jwttest: no key for " + alg)
	}
	return Sign(map[string]any{"alg": alg, "typ": "JWT", "kid": kid}, claims, key)
}

// Sign builds a compact JWS with exactly the given header. key is *rsa.PrivateKey, *ecdsa.PrivateKey,
// ed25519.PrivateKey, []byte (HMAC secret) or nil (no signature). The algorithm is taken from header["alg"].
func Sign(header map[string]any, claims any, key any) string {
	hb, _ := json.Marshal(header)
	cb, _ := json.Marshal(claims)
	return SignRaw(hb, cb, fmt.Sprint(header["alg"]), key)
}

// SignRaw signs pre-encoded header and payload JSON (lets tests craft duplicate members and the like).
func SignRaw(headerJSON, payloadJSON []byte, alg string, key any) string {
	signed := B64(headerJSON) + "." + B64(payloadJSON)
	return signed + "." + B64(signature(alg, key, signed))
}

func signature(alg string, key any, signed string) []byte {
	if key == nil {
		return nil
	}
	hashOf := map[string]crypto.Hash{"256": crypto.SHA256, "384": crypto.SHA384, "512": crypto.SHA512}
	var h crypto.Hash
	if len(alg) == 5 {
		h = hashOf[alg[2:]]
	}
	if h == 0 { // hostile or unknown labels still get a real signature, so only the header policy can stop them
		h = crypto.SHA256
	}
	digest := func() []byte {
		d := h.New()
		d.Write([]byte(signed))
		return d.Sum(nil)
	}
	switch k := key.(type) {
	case []byte:
		m := hmac.New(h.New, k)
		m.Write([]byte(signed))
		return m.Sum(nil)
	case *rsa.PrivateKey:
		var sig []byte
		var err error
		if strings.HasPrefix(alg, "PS") {
			sig, err = rsa.SignPSS(rand.Reader, k, h, digest(), &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		} else {
			sig, err = rsa.SignPKCS1v15(rand.Reader, k, h, digest())
		}
		if err != nil {
			panic(err)
		}
		return sig
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, k, digest())
		if err != nil {
			panic(err)
		}
		size := (k.Curve.Params().BitSize + 7) / 8
		out := make([]byte, 2*size)
		r.FillBytes(out[:size])
		s.FillBytes(out[size:])
		return out
	case ed25519.PrivateKey:
		return ed25519.Sign(k, []byte(signed))
	}
	panic(fmt.Sprintf("jwttest: unsupported key %T", key))
}

// ---------- authorization code flow ----------

func (p *IdP) authorize(w http.ResponseWriter, r *http.Request) {
	if p.unavailable(w) {
		return
	}
	q := r.URL.Query()
	if q.Get("response_type") != "code" || q.Get("client_id") != p.ClientID || q.Get("code_challenge_method") != "S256" ||
		q.Get("code_challenge") == "" || q.Get("state") == "" || q.Get("nonce") == "" || !strings.Contains(" "+q.Get("scope")+" ", " openid ") {
		http.Error(w, "invalid authorization request", http.StatusBadRequest)
		return
	}
	raw := make([]byte, 16)
	_, _ = rand.Read(raw)
	code := hex.EncodeToString(raw)
	p.mu.Lock()
	p.codes[code] = authCode{challenge: q.Get("code_challenge"), nonce: q.Get("nonce"), clientID: q.Get("client_id"), redirectURI: q.Get("redirect_uri")}
	p.mu.Unlock()
	u, err := url.Parse(q.Get("redirect_uri"))
	if err != nil {
		http.Error(w, "bad redirect_uri", http.StatusBadRequest)
		return
	}
	rq := u.Query()
	rq.Set("code", code)
	rq.Set("state", q.Get("state"))
	u.RawQuery = rq.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (p *IdP) token(w http.ResponseWriter, r *http.Request) {
	p.TokenHits.Add(1)
	if p.unavailable(w) {
		return
	}
	fail := func(code string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": code})
	}
	if r.Method != http.MethodPost || r.ParseForm() != nil {
		fail("invalid_request")
		return
	}
	id, secret, basic := r.BasicAuth()
	if basic {
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
	} else {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	if id != p.ClientID || subtle.ConstantTimeCompare([]byte(secret), []byte(p.ClientSecret)) != 1 {
		fail("invalid_client")
		return
	}
	p.mu.Lock()
	ac, ok := p.codes[r.PostForm.Get("code")]
	delete(p.codes, r.PostForm.Get("code")) // single use
	idClaims := map[string]any{}
	for k, v := range p.IDClaims {
		idClaims[k] = v
	}
	tamper := p.TamperIDToken
	p.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !ok || r.PostForm.Get("grant_type") != "authorization_code" || ac.redirectURI != r.PostForm.Get("redirect_uri") ||
		ac.clientID != id || B64(sum[:]) != ac.challenge {
		fail("invalid_grant")
		return
	}
	sub, _ := idClaims["sub"].(string)
	if sub == "" {
		sub = "console-user"
	}
	claims := p.Claims(sub, idClaims)
	claims["aud"] = p.ClientID
	claims["nonce"] = ac.nonce
	if tamper != nil {
		tamper(claims)
	}
	writeJSON(w, map[string]any{"token_type": "Bearer", "expires_in": 300, "access_token": "opaque-access-token", "id_token": p.SignWith("RS256", claims)})
}

// SetIDClaims replaces the claims the token endpoint puts into ID tokens.
func (p *IdP) SetIDClaims(c map[string]any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.IDClaims = c
}

// SetTamper installs a hook that edits ID token claims just before signing.
func (p *IdP) SetTamper(fn func(claims map[string]any)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.TamperIDToken = fn
}
