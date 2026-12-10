// Package jwtauth implements enterprise single sign-on for the gateway: verification of JWT bearer tokens
// issued by OIDC identity providers (signature via JWKS, strict claim validation), mapping of their claims
// onto gateway identities, and the OIDC authorization-code login of the admin console.
//
// JOSE handling is written against the standard library only and is deliberately narrow: compact JWS with
// an asymmetric signature and nothing else. Unsigned tokens, HMAC tokens, JWE, nested JWTs, detached or
// unencoded payloads and every header that would let a token name its own verification key are rejected.
package jwtauth

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	_ "crypto/sha256" // registers SHA-256 for crypto.Hash
	_ "crypto/sha512" // registers SHA-384 / SHA-512
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"strings"
	"unicode/utf8"
)

// Hard limits that hold regardless of configuration.
const (
	hardMaxTokenBytes = 65536
	maxHeaderBytes    = 4096 // decoded JOSE header
	maxJSONDepth      = 16
	maxJWKSBytes      = 1 << 20
	maxJWKSKeys       = 64
	minRSABits        = 2048
	maxRSABits        = 8192
)

var b64 = base64.RawURLEncoding.Strict()

// errors a caller can branch on. Everything else from this file is a plain malformed-token error.
var (
	errMalformed   = errors.New("malformed token")
	errAlgNone     = errors.New(`unsigned tokens (alg "none") are never accepted`)
	errAlgHMAC     = errors.New("HMAC-signed tokens (HS*) are never accepted")
	errAlgUnknown  = errors.New("unsupported signature algorithm")
	errEncrypted   = errors.New("encrypted tokens (JWE) are not accepted")
	errKeyInHeader = errors.New("tokens that carry or reference their own key (jku/x5u/jwk/x5c) are not accepted")
	errCritical    = errors.New(`tokens with critical header extensions ("crit") are not accepted`)
	errNested      = errors.New("nested tokens are not accepted")
	errSignature   = errors.New("signature verification failed")
	errKeyMismatch = errors.New("signature algorithm does not match the key")
)

// algSpec describes one accepted JWS algorithm.
type algSpec struct {
	hash  crypto.Hash
	kty   string // RSA | EC | OKP
	curve string // EC curve name, or "Ed25519"
	pss   bool
}

var algs = map[string]algSpec{
	"RS256": {hash: crypto.SHA256, kty: "RSA"},
	"RS384": {hash: crypto.SHA384, kty: "RSA"},
	"RS512": {hash: crypto.SHA512, kty: "RSA"},
	"PS256": {hash: crypto.SHA256, kty: "RSA", pss: true},
	"ES256": {hash: crypto.SHA256, kty: "EC", curve: "P-256"},
	"ES384": {hash: crypto.SHA384, kty: "EC", curve: "P-384"},
	"EdDSA": {kty: "OKP", curve: "Ed25519"},
}

// header is the validated JOSE header of a compact JWS.
type header struct {
	Alg string
	Kid string
}

// parsed is a structurally valid, NOT YET VERIFIED token.
type parsed struct {
	Header  header
	Claims  map[string]any
	signed  string // header.payload, the bytes the signature covers
	sig     []byte
	rawSize int
}

// tokenChars reports whether s consists only of base64url characters and dots. Go's base64 decoder skips
// CR/LF, which would make a token malleable, so anything else is rejected before decoding.
func tokenChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

// parseCompact splits and decodes a compact JWS without verifying it. maxBytes caps the whole token.
func parseCompact(token string, maxBytes int) (*parsed, error) {
	if maxBytes <= 0 || maxBytes > hardMaxTokenBytes {
		maxBytes = hardMaxTokenBytes
	}
	if len(token) == 0 || len(token) > maxBytes {
		return nil, fmt.Errorf("%w: token size %d exceeds the limit of %d bytes", errMalformed, len(token), maxBytes)
	}
	if !tokenChars(token) {
		return nil, fmt.Errorf("%w: illegal character", errMalformed)
	}
	switch strings.Count(token, ".") {
	case 2:
	case 4:
		return nil, errEncrypted
	default:
		return nil, fmt.Errorf("%w: expected three segments", errMalformed)
	}
	i := strings.IndexByte(token, '.')
	j := strings.LastIndexByte(token, '.')
	hSeg, pSeg, sSeg := token[:i], token[i+1:j], token[j+1:]
	if hSeg == "" || pSeg == "" {
		return nil, fmt.Errorf("%w: empty segment", errMalformed)
	}
	if b64.DecodedLen(len(hSeg)) > maxHeaderBytes {
		return nil, fmt.Errorf("%w: header too large", errMalformed)
	}
	hRaw, err := b64.DecodeString(hSeg)
	if err != nil {
		return nil, fmt.Errorf("%w: header is not base64url", errMalformed)
	}
	hObj, err := decodeObject(hRaw)
	if err != nil {
		return nil, fmt.Errorf("%w: header: %v", errMalformed, err)
	}
	hdr, err := checkHeader(hObj)
	if err != nil {
		return nil, err
	}
	if sSeg == "" {
		return nil, errAlgNone // a signature-less token is an unsigned token whatever its alg says
	}
	sig, err := b64.DecodeString(sSeg)
	if err != nil || len(sig) == 0 {
		return nil, fmt.Errorf("%w: signature is not base64url", errMalformed)
	}
	pRaw, err := b64.DecodeString(pSeg)
	if err != nil {
		return nil, fmt.Errorf("%w: payload is not base64url", errMalformed)
	}
	claims, err := decodeObject(pRaw)
	if err != nil {
		return nil, fmt.Errorf("%w: payload: %v", errMalformed, err)
	}
	return &parsed{Header: hdr, Claims: claims, signed: token[:j], sig: sig, rawSize: len(token)}, nil
}

// checkHeader enforces the JOSE header policy.
func checkHeader(h map[string]any) (header, error) {
	var out header
	// Anything that only exists on encrypted tokens.
	for _, k := range []string{"enc", "zip", "epk", "apu", "apv", "iv", "tag", "p2s", "p2c"} {
		if _, ok := h[k]; ok {
			return out, errEncrypted
		}
	}
	// A verifier must never take key material, or a pointer to it, from the token it is verifying.
	for _, k := range []string{"jku", "x5u", "jwk", "x5c"} {
		if _, ok := h[k]; ok {
			return out, errKeyInHeader
		}
	}
	if _, ok := h["crit"]; ok {
		return out, errCritical
	}
	if _, ok := h["b64"]; ok { // RFC 7797 unencoded payload
		return out, errCritical
	}
	if cty, ok := h["cty"]; ok {
		if s, _ := cty.(string); strings.EqualFold(strings.TrimPrefix(strings.ToLower(s), "application/"), "jwt") {
			return out, errNested
		}
		return out, fmt.Errorf("%w: unexpected cty header", errMalformed)
	}
	if typ, ok := h["typ"]; ok {
		s, isStr := typ.(string)
		t := strings.TrimPrefix(strings.ToLower(s), "application/")
		// JWT (RFC 7519), at+jwt (RFC 9068 access tokens), id_token+jwt is not registered; anything else is not ours.
		if !isStr || (t != "jwt" && t != "at+jwt") {
			return out, fmt.Errorf("%w: unsupported typ header", errMalformed)
		}
	}
	alg, ok := h["alg"].(string)
	if !ok || alg == "" {
		return out, fmt.Errorf("%w: missing alg header", errMalformed)
	}
	switch {
	case strings.EqualFold(alg, "none"):
		return out, errAlgNone
	case len(alg) == 5 && strings.EqualFold(alg[:2], "HS"):
		return out, errAlgHMAC
	}
	if _, known := algs[alg]; !known { // exact, case-sensitive match
		if strings.HasPrefix(alg, "RSA") || strings.HasPrefix(alg, "ECDH") || strings.HasPrefix(alg, "A") || alg == "dir" || strings.HasPrefix(alg, "PBES2") {
			return out, errEncrypted
		}
		return out, fmt.Errorf("%w: %q", errAlgUnknown, truncateForErr(alg))
	}
	out.Alg = alg
	if kid, present := h["kid"]; present {
		s, isStr := kid.(string)
		if !isStr || s == "" || len(s) > 512 {
			return out, fmt.Errorf("%w: invalid kid header", errMalformed)
		}
		out.Kid = s
	}
	return out, nil
}

func truncateForErr(s string) string {
	if len(s) > 16 {
		return s[:16] + "…"
	}
	return s
}

// decodeObject parses data as exactly one JSON object. Unlike encoding/json's default behaviour it rejects
// invalid UTF-8, duplicate member names at every level (two parsers must never disagree about which "iss"
// or "alg" counts), excessive nesting and trailing data. Numbers are kept as json.Number.
func decodeObject(data []byte) (map[string]any, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("invalid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return nil, errors.New("invalid JSON")
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errors.New("not a JSON object")
	}
	obj, err := readObject(dec, 1)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data")
	}
	return obj, nil
}

func readObject(dec *json.Decoder, depth int) (map[string]any, error) {
	if depth > maxJSONDepth {
		return nil, errors.New("JSON nested too deeply")
	}
	obj := map[string]any{}
	for {
		tok, err := dec.Token()
		if err != nil {
			return nil, errors.New("invalid JSON")
		}
		if d, ok := tok.(json.Delim); ok && d == '}' {
			return obj, nil
		}
		key, ok := tok.(string)
		if !ok {
			return nil, errors.New("invalid JSON")
		}
		if _, dup := obj[key]; dup {
			return nil, fmt.Errorf("duplicate member %q", truncateForErr(key))
		}
		v, err := readValue(dec, depth)
		if err != nil {
			return nil, err
		}
		obj[key] = v
	}
}

func readValue(dec *json.Decoder, depth int) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, errors.New("invalid JSON")
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	switch d {
	case '{':
		return readObject(dec, depth+1)
	case '[':
		if depth+1 > maxJSONDepth {
			return nil, errors.New("JSON nested too deeply")
		}
		arr := []any{}
		for {
			if !dec.More() {
				if _, err := dec.Token(); err != nil { // consume ']'
					return nil, errors.New("invalid JSON")
				}
				return arr, nil
			}
			v, err := readValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
	}
	return nil, errors.New("invalid JSON")
}

// numericDate converts a JWT NumericDate claim (seconds since the epoch, possibly fractional).
func numericDate(v any) (float64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	f, err := n.Float64()
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f > 253402300799 { // 9999-12-31
		return 0, false
	}
	return f, true
}

// ---------- keys ----------

// pubKey is one usable verification key from a JWKS.
type pubKey struct {
	kid   string
	kty   string // RSA | EC | OKP
	curve string // EC / OKP curve
	alg   string // optional "alg" restriction declared by the JWK
	rsa   *rsa.PublicKey
	ec    *ecdsa.PublicKey
	ed    ed25519.PublicKey
}

// fits reports whether the key may verify signatures of algorithm alg.
func (k *pubKey) fits(alg string) bool {
	spec, ok := algs[alg]
	if !ok || spec.kty != k.kty {
		return false
	}
	if spec.curve != "" && spec.curve != k.curve {
		return false
	}
	return k.alg == "" || k.alg == alg
}

func jwkString(m map[string]any, key string) (string, bool) {
	v, present := m[key]
	if !present {
		return "", true
	}
	s, ok := v.(string)
	return s, ok
}

// parseJWK converts one JWK into a verification key. It returns an error for anything that is not a public
// signature-verification key of a supported type; callers skip such entries.
func parseJWK(m map[string]any) (*pubKey, error) {
	kty, ok := m["kty"].(string)
	if !ok {
		return nil, errors.New("missing kty")
	}
	// Private or symmetric material in a published key set means the IdP is misconfigured; never use it.
	for _, priv := range []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"} {
		if _, has := m[priv]; has {
			return nil, errors.New("key carries private or symmetric material")
		}
	}
	if use, ok := jwkString(m, "use"); !ok || (use != "" && use != "sig") {
		return nil, errors.New("key is not a signature key")
	}
	if ops, has := m["key_ops"]; has {
		list, isArr := ops.([]any)
		verify := false
		for _, o := range list {
			verify = verify || o == "verify"
		}
		if !isArr || !verify {
			return nil, errors.New("key_ops does not allow verify")
		}
	}
	k := &pubKey{kty: kty}
	var sOK bool
	if k.kid, sOK = jwkString(m, "kid"); !sOK || len(k.kid) > 512 {
		return nil, errors.New("invalid kid")
	}
	if k.alg, sOK = jwkString(m, "alg"); !sOK {
		return nil, errors.New("invalid alg")
	}
	field := func(name string) ([]byte, error) {
		s, ok := m[name].(string)
		if !ok || s == "" {
			return nil, fmt.Errorf("missing %s", name)
		}
		if !tokenChars(s) || strings.Contains(s, ".") {
			return nil, fmt.Errorf("%s is not base64url", name)
		}
		b, err := b64.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("%s is not base64url", name)
		}
		return b, nil
	}
	switch kty {
	case "RSA":
		nb, err := field("n")
		if err != nil {
			return nil, err
		}
		eb, err := field("e")
		if err != nil {
			return nil, err
		}
		if len(nb) > maxRSABits/8+1 {
			return nil, errors.New("RSA modulus too large")
		}
		n := new(big.Int).SetBytes(nb)
		if bits := n.BitLen(); bits < minRSABits || bits > maxRSABits {
			return nil, fmt.Errorf("RSA modulus of %d bits is outside %d..%d", bits, minRSABits, maxRSABits)
		}
		e := new(big.Int).SetBytes(eb)
		if !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 || e.Int64()%2 == 0 {
			return nil, errors.New("invalid RSA exponent")
		}
		if n.Bit(0) == 0 {
			return nil, errors.New("invalid RSA modulus")
		}
		k.rsa = &rsa.PublicKey{N: n, E: int(e.Int64())}
	case "EC":
		crv, _ := m["crv"].(string)
		var curve elliptic.Curve
		switch crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		default:
			return nil, fmt.Errorf("unsupported curve %q", truncateForErr(crv))
		}
		size := (curve.Params().BitSize + 7) / 8
		x, err := field("x")
		if err != nil {
			return nil, err
		}
		y, err := field("y")
		if err != nil {
			return nil, err
		}
		if len(x) != size || len(y) != size {
			return nil, errors.New("EC coordinate has the wrong length")
		}
		pt := make([]byte, 0, 1+2*size)
		pt = append(append(append(pt, 4), x...), y...)
		pub, err := ecdsa.ParseUncompressedPublicKey(curve, pt) // rejects points that are not on the curve
		if err != nil {
			return nil, errors.New("EC point is not on the curve")
		}
		k.ec, k.curve = pub, crv
	case "OKP":
		crv, _ := m["crv"].(string)
		if crv != "Ed25519" {
			return nil, fmt.Errorf("unsupported curve %q", truncateForErr(crv))
		}
		x, err := field("x")
		if err != nil {
			return nil, err
		}
		if len(x) != ed25519.PublicKeySize {
			return nil, errors.New("Ed25519 key has the wrong length")
		}
		k.ed, k.curve = ed25519.PublicKey(x), crv
	default: // "oct" and anything else: a symmetric key must never verify a token
		return nil, fmt.Errorf("unsupported kty %q", truncateForErr(kty))
	}
	if k.alg != "" && !k.fits(k.alg) {
		return nil, errors.New("JWK alg does not match the key type")
	}
	return k, nil
}

// parseJWKS decodes a JWK Set document, returning the usable keys and the number of skipped entries.
func parseJWKS(data []byte) (keys []*pubKey, skipped int, err error) {
	if len(data) > maxJWKSBytes {
		return nil, 0, errors.New("key set too large")
	}
	doc, err := decodeObject(data)
	if err != nil {
		return nil, 0, fmt.Errorf("key set is not valid JSON: %v", err)
	}
	list, ok := doc["keys"].([]any)
	if !ok {
		return nil, 0, errors.New(`key set has no "keys" array`)
	}
	seen := map[string]bool{}
	for _, item := range list {
		if len(keys) >= maxJWKSKeys {
			skipped++
			continue
		}
		m, ok := item.(map[string]any)
		if !ok {
			skipped++
			continue
		}
		k, kerr := parseJWK(m)
		if kerr != nil || (k.kid != "" && seen[k.kid]) { // on a duplicate kid the first key wins
			skipped++
			continue
		}
		seen[k.kid] = true
		keys = append(keys, k)
	}
	return keys, skipped, nil
}

// verifySignature checks sig over signed with key under alg. The caller has already established that alg is
// on the issuer's allow-list; this function additionally refuses any alg/key-type mismatch, which is what
// defeats algorithm-confusion attacks.
func verifySignature(alg string, key *pubKey, signed string, sig []byte) error {
	spec, ok := algs[alg]
	if !ok {
		return errAlgUnknown
	}
	if !key.fits(alg) {
		return errKeyMismatch
	}
	var digest []byte
	if spec.hash != 0 {
		h := spec.hash.New()
		h.Write([]byte(signed))
		digest = h.Sum(nil)
	}
	switch spec.kty {
	case "RSA":
		if len(sig) != key.rsa.Size() {
			return errSignature
		}
		var err error
		if spec.pss {
			err = rsa.VerifyPSS(key.rsa, spec.hash, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: spec.hash})
		} else {
			err = rsa.VerifyPKCS1v15(key.rsa, spec.hash, digest, sig)
		}
		if err != nil {
			return errSignature
		}
	case "EC":
		size := (key.ec.Curve.Params().BitSize + 7) / 8
		if len(sig) != 2*size { // JWS uses fixed-width R||S, never ASN.1
			return errSignature
		}
		r, s := new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:])
		if !ecdsa.Verify(key.ec, digest, r, s) {
			return errSignature
		}
	case "OKP":
		if len(sig) != ed25519.SignatureSize || !ed25519.Verify(key.ed, []byte(signed), sig) {
			return errSignature
		}
	default:
		return errAlgUnknown
	}
	return nil
}
