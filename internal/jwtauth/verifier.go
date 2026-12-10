package jwtauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"stllm/internal/config"
)

// Kind classifies a verification failure for the HTTP layer.
type Kind int

const (
	KindInvalid     Kind = iota // the token is not acceptable: 401
	KindForbidden               // the token is genuine but lacks a required claim/scope/client: 403
	KindUnavailable             // the identity provider could not be reached and nothing usable is cached: 503
)

// Error is a verification failure. Msg is safe to return to the caller.
type Error struct {
	Kind    Kind
	Msg     string
	Cause   error
	Expired bool // the token is authentic and merely past its expiry
}

func (e *Error) Error() string {
	if e.Cause != nil {
		return e.Msg + ": " + e.Cause.Error()
	}
	return e.Msg
}

func (e *Error) Unwrap() error { return e.Cause }

func invalid(msg string, cause error) *Error {
	return &Error{Kind: KindInvalid, Msg: msg, Cause: cause}
}
func forbidden(msg string) *Error { return &Error{Kind: KindForbidden, Msg: msg} }

// issuer is one configured identity provider.
type issuer struct {
	cfg     config.JWTIssuer
	algs    map[string]bool
	auds    []string
	keys    *keySet
	hash8   string // short stable hash of the issuer URL, part of pseudo key hashes
	teamMap map[string]string
	client  *http.Client
}

// Verifier validates tokens of the configured issuers.
type Verifier struct {
	issuers []*issuer
	byIss   map[string]*issuer
	maxSize int
	now     func() time.Time
	log     *slog.Logger
}

// VerifierOptions carries test hooks; the zero value is right for production.
type VerifierOptions struct {
	Now    func() time.Time
	Client *http.Client // overrides the per-issuer IdP client
	Logger *slog.Logger
}

// NewVerifier builds a verifier from validated configuration. No network access happens here: keys are
// fetched on first use so an unreachable IdP never prevents the gateway from starting.
func NewVerifier(cfgs []config.JWTIssuer, o VerifierOptions) *Verifier {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	v := &Verifier{byIss: map[string]*issuer{}, now: o.Now, log: o.Logger}
	for _, c := range cfgs {
		client := o.Client
		if client == nil {
			client = newIDPClient(c.HTTPTimeout.D())
		}
		sum := sha256.Sum256([]byte(c.Issuer))
		is := &issuer{cfg: c, algs: map[string]bool{}, auds: c.Audience, hash8: hex.EncodeToString(sum[:4]), teamMap: c.Teams.Map, client: client}
		for _, a := range c.Algorithms {
			if _, ok := algs[a]; ok {
				is.algs[a] = true
			}
		}
		is.keys = newKeySet(keySetOptions{
			Issuer: c.Issuer, JWKSURI: c.JWKSURI, AllowHTTP: c.AllowInsecureHTTP, TTL: c.JWKSCacheTTL.D(),
			MaxStale: c.JWKSMaxStale.D(), MinInterval: c.JWKSMinRefreshInterval.D(), Client: client, Now: o.Now, Log: o.Logger,
		})
		if c.MaxTokenBytes > v.maxSize {
			v.maxSize = c.MaxTokenBytes
		}
		v.issuers = append(v.issuers, is)
		v.byIss[c.Issuer] = is
	}
	return v
}

// Close stops background key refreshes.
func (v *Verifier) Close() {
	for _, is := range v.issuers {
		is.keys.close()
	}
}

// verifyOptions adapts verification to the token's purpose.
type verifyOptions struct {
	only      *issuer  // the token must come from this issuer (ID tokens of the login flow)
	audiences []string // overrides the issuer's audience list (ID tokens: the client id)
	nonce     string   // required value of the nonce claim ("" = not checked)
	idToken   bool     // apply the OIDC ID-token rules for azp instead of allowed_clients/required_*
}

// verified is a token that passed every check.
type verified struct {
	iss    *issuer
	claims map[string]any
	exp    time.Time
	nbf    time.Time // zero when absent
}

// Verify validates an access token: structure, issuer, algorithm, signature, time window, audience and the
// issuer's required claims/scopes/clients.
func (v *Verifier) Verify(ctx context.Context, token string) (*verified, error) {
	return v.verify(ctx, token, verifyOptions{})
}

func (v *Verifier) verify(ctx context.Context, token string, o verifyOptions) (*verified, error) {
	p, err := parseCompact(token, v.maxSize)
	if err != nil {
		return nil, invalid("令牌格式无效 (invalid token)", err)
	}
	issClaim, ok := p.Claims["iss"].(string)
	if !ok || issClaim == "" {
		return nil, invalid("令牌缺少 iss 声明 (missing issuer)", nil)
	}
	is := v.byIss[issClaim] // exact string comparison, no normalisation
	if is == nil || (o.only != nil && is != o.only) {
		return nil, invalid("令牌签发方不受信任 (untrusted issuer)", nil)
	}
	if p.rawSize > is.cfg.MaxTokenBytes {
		return nil, invalid("令牌超过长度上限 (token too large)", nil)
	}
	if !is.algs[p.Header.Alg] {
		return nil, invalid(fmt.Sprintf("签名算法 %s 不在允许列表中 (algorithm not allowed)", p.Header.Alg), nil)
	}
	key, err := is.keys.key(ctx, p.Header.Kid, p.Header.Alg, *is.cfg.RequireKid)
	switch {
	case err == nil:
	case errors.Is(err, errUnavailable):
		return nil, &Error{Kind: KindUnavailable, Msg: "身份提供方暂时不可用, 无法校验令牌 (identity provider unavailable)", Cause: err}
	case errors.Is(err, errMissingKid):
		return nil, invalid("令牌缺少 kid 头 (missing kid)", err)
	default:
		return nil, invalid("令牌的签名密钥未知 (unknown signing key)", err)
	}
	if err := verifySignature(p.Header.Alg, key, p.signed, p.sig); err != nil {
		return nil, invalid("令牌签名无效 (invalid signature)", err)
	}

	// ---- everything below operates on authentic claims ----
	now := v.now()
	leeway := is.cfg.Leeway.D()
	c := p.Claims
	expF, ok := numericDate(c["exp"])
	if !ok {
		return nil, invalid("令牌缺少有效的 exp 声明 (missing exp)", nil)
	}
	out := &verified{iss: is, claims: c, exp: unixF(expF)}
	if !now.Before(out.exp.Add(leeway)) {
		return nil, &Error{Kind: KindInvalid, Msg: "令牌已过期 (token expired)", Expired: true}
	}
	if raw, has := c["nbf"]; has {
		f, ok := numericDate(raw)
		if !ok {
			return nil, invalid("令牌的 nbf 声明无效 (invalid nbf)", nil)
		}
		out.nbf = unixF(f)
		if now.Add(leeway).Before(out.nbf) {
			return nil, invalid("令牌尚未生效 (token not yet valid)", nil)
		}
	}
	issued := now
	if raw, has := c["iat"]; has {
		f, ok := numericDate(raw)
		if !ok {
			return nil, invalid("令牌的 iat 声明无效 (invalid iat)", nil)
		}
		issued = unixF(f)
		if issued.After(now.Add(leeway)) {
			return nil, invalid("令牌的签发时间在未来 (token issued in the future)", nil)
		}
	}
	// Without iat the remaining lifetime is measured instead, so omitting iat cannot bypass the guard.
	if out.exp.Sub(issued) > is.cfg.MaxTokenLifetime.D()+leeway {
		return nil, invalid("令牌有效期超过允许的上限 (token lifetime too long)", nil)
	}

	auds := is.auds
	if o.audiences != nil {
		auds = o.audiences
	}
	tokAud, ok := stringOrList(c["aud"])
	if !ok || len(tokAud) == 0 {
		return nil, invalid("令牌缺少 aud 声明 (missing audience)", nil)
	}
	if !intersects(tokAud, auds) {
		return nil, invalid("令牌不是签发给本网关的 (audience mismatch)", nil)
	}
	azp, _ := c["azp"].(string)
	if o.idToken {
		// OIDC Core §3.1.3.7: with several audiences azp must be present, and when present it must be us.
		if (len(tokAud) > 1 && azp == "") || (azp != "" && !contains(auds, azp)) {
			return nil, invalid("ID 令牌的授权方不匹配 (azp mismatch)", nil)
		}
		if n, _ := c["nonce"].(string); o.nonce == "" || n == "" || !constEq(n, o.nonce) {
			return nil, invalid("ID 令牌的 nonce 不匹配 (nonce mismatch)", nil)
		}
		return out, nil
	}
	if len(is.cfg.AllowedClients) > 0 {
		client := azp
		if client == "" {
			client, _ = c["client_id"].(string)
		}
		if client == "" || !contains(is.cfg.AllowedClients, client) {
			return nil, forbidden("令牌的客户端不在允许列表中 (client not allowed)")
		}
	}
	if len(is.cfg.RequiredScopes) > 0 {
		have := scopesOf(c)
		for _, s := range is.cfg.RequiredScopes {
			if !contains(have, s) {
				return nil, forbidden(fmt.Sprintf("令牌缺少必需的 scope %s (insufficient scope)", s))
			}
		}
	}
	for _, r := range is.cfg.RequiredClaims {
		val, present := lookupClaim(c, r.Claim)
		if !present || val == nil {
			return nil, forbidden(fmt.Sprintf("令牌缺少必需的声明 %s (missing required claim)", r.Claim))
		}
		if len(r.Values) == 0 {
			continue
		}
		got, _ := scalarsOf(val)
		if !intersects(got, r.Values) {
			return nil, forbidden(fmt.Sprintf("令牌的声明 %s 不满足要求 (required claim mismatch)", r.Claim))
		}
	}
	return out, nil
}

func unixF(f float64) time.Time {
	sec := int64(f)
	return time.Unix(sec, int64((f-float64(sec))*1e9))
}

// ---------- claim helpers ----------

// lookupClaim resolves a dot-notation path. A member whose name itself contains dots (namespaced claims
// such as "https://example.com/groups") wins over descending into nested objects.
func lookupClaim(obj map[string]any, path string) (any, bool) {
	if path == "" || obj == nil {
		return nil, false
	}
	if v, ok := obj[path]; ok {
		return v, true
	}
	for i := 0; i < len(path); i++ {
		if path[i] != '.' {
			continue
		}
		if sub, ok := obj[path[:i]].(map[string]any); ok {
			if v, ok := lookupClaim(sub, path[i+1:]); ok {
				return v, true
			}
		}
	}
	return nil, false
}

// scalarsOf renders a claim as strings: a scalar becomes one element, an array of scalars one per item.
// ok is false when the claim holds anything else (objects, nested arrays).
func scalarsOf(v any) (out []string, ok bool) {
	one := func(x any) (string, bool) {
		switch t := x.(type) {
		case string:
			return t, true
		case json.Number:
			return t.String(), true
		case bool:
			if t {
				return "true", true
			}
			return "false", true
		}
		return "", false
	}
	if arr, isArr := v.([]any); isArr {
		for _, x := range arr {
			s, ok := one(x)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	}
	s, ok := one(v)
	if !ok {
		return nil, false
	}
	return []string{s}, true
}

// stringOrList accepts the two shapes RFC 7519 allows for aud: a string or an array of strings.
func stringOrList(v any) ([]string, bool) {
	switch t := v.(type) {
	case string:
		return []string{t}, true
	case []any:
		out := make([]string, 0, len(t))
		for _, x := range t {
			s, ok := x.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	}
	return nil, false
}

// scopesOf collects OAuth scopes from "scope" (space-delimited string, RFC 8693/9068) and "scp" (string or
// array: Entra ID, Okta).
func scopesOf(c map[string]any) []string {
	var out []string
	for _, name := range []string{"scope", "scp"} {
		switch t := c[name].(type) {
		case string:
			out = append(out, strings.Fields(t)...)
		case []any:
			for _, x := range t {
				if s, ok := x.(string); ok {
					out = append(out, s)
				}
			}
		}
	}
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func intersects(a, b []string) bool {
	for _, x := range a {
		if contains(b, x) {
			return true
		}
	}
	return false
}

// idRe is the character set the management API accepts for user and team ids.
var idRe = regexp.MustCompile(`^[A-Za-z0-9_.:@-]{1,128}$`)

// safeID returns raw when it is a valid gateway id, otherwise a stable digest of it. Hashing (instead of
// replacing characters) keeps distinct subjects distinct.
func safeID(prefix, raw, hashTag string) string {
	if idRe.MatchString(prefix + raw) {
		return prefix + raw
	}
	sum := sha256.Sum256([]byte(raw))
	return prefix + hashTag + hex.EncodeToString(sum[:16])
}
