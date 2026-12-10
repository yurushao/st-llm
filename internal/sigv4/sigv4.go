// Package sigv4 implements AWS Signature Version 4 request signing with the
// standard library only. It is shared by every component that talks to a
// SigV4-authenticated API (S3-compatible object storage sinks, the Bedrock
// provider adapter, ...), so there is exactly one implementation to audit.
//
// The signer is a pure function of (request, payload hash, credentials, scope,
// time): no global state, no clock reads when a time is supplied, safe for
// concurrent use.
package sigv4

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	algorithm = "AWS4-HMAC-SHA256"
	// TimeFormat is the ISO-8601 basic format used in X-Amz-Date.
	TimeFormat = "20060102T150405Z"
	dateFormat = "20060102"

	// UnsignedPayload may be passed as the payload hash for services that
	// accept it (S3 over TLS). The literal is sent in X-Amz-Content-Sha256.
	UnsignedPayload = "UNSIGNED-PAYLOAD"
	// EmptyPayloadHash is hex(SHA-256("")).
	EmptyPayloadHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
)

// Credentials are AWS-style access credentials. SessionToken is optional (STS).
type Credentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
}

// Options select the service-specific canonicalisation rules.
type Options struct {
	Region  string
	Service string
	// S3 selects the S3 flavour: the URI path is encoded once (not twice) and
	// X-Amz-Content-Sha256 is always set. Use it for S3 and every
	// S3-compatible store (OSS, COS, MinIO).
	S3 bool
	// SetContentSHA256 forces the X-Amz-Content-Sha256 header for non-S3
	// services (harmless where unsupported, required by a few).
	SetContentSHA256 bool
}

// unsignable headers are never part of the signature: they are rewritten by
// proxies or by net/http after signing.
var unsignable = map[string]struct{}{
	"authorization":     {},
	"user-agent":        {},
	"x-amzn-trace-id":   {},
	"connection":        {},
	"accept-encoding":   {},
	"expect":            {},
	"transfer-encoding": {},
	"content-length":    {},
	"proxy-connection":  {},
	"te":                {},
	"upgrade":           {},
	"keep-alive":        {},
	"traceparent":       {},
	"tracestate":        {},
}

// HashPayload returns hex(SHA-256(body)), the payload hash Sign expects.
func HashPayload(body []byte) string {
	if len(body) == 0 {
		return EmptyPayloadHash
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// Sign signs req in place: it sets X-Amz-Date (and X-Amz-Security-Token /
// X-Amz-Content-Sha256 where applicable) and the Authorization header. Every
// header present on req at call time is signed, except hop-by-hop and
// client-rewritten ones, so set all request headers before calling Sign.
// payloadHash is hex(SHA-256(body)) or UnsignedPayload.
func Sign(req *http.Request, payloadHash string, creds Credentials, opt Options, now time.Time) error {
	if req == nil || req.URL == nil {
		return errors.New("sigv4: nil request")
	}
	if creds.AccessKeyID == "" || creds.SecretAccessKey == "" {
		return errors.New("sigv4: missing credentials")
	}
	if opt.Region == "" || opt.Service == "" {
		return errors.New("sigv4: region and service are required")
	}
	if payloadHash == "" {
		payloadHash = EmptyPayloadHash
	}
	now = now.UTC()
	amzDate := now.Format(TimeFormat)
	date := now.Format(dateFormat)

	req.Header.Set("X-Amz-Date", amzDate)
	if creds.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", creds.SessionToken)
	}
	if opt.S3 || opt.SetContentSHA256 {
		req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	}

	canonHeaders, signedHeaders := canonicalHeaders(req)
	canonReq := strings.Join([]string{
		req.Method,
		canonicalPath(req.URL, opt.S3),
		canonicalQuery(req.URL),
		canonHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	scope := date + "/" + opt.Region + "/" + opt.Service + "/aws4_request"
	crSum := sha256.Sum256([]byte(canonReq))
	stringToSign := algorithm + "\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(crSum[:])

	key := SigningKey(creds.SecretAccessKey, date, opt.Region, opt.Service)
	sig := hex.EncodeToString(hmacSHA256(key, stringToSign))

	req.Header.Set("Authorization", algorithm+" Credential="+creds.AccessKeyID+"/"+scope+
		", SignedHeaders="+signedHeaders+", Signature="+sig)
	return nil
}

// SigningKey derives the SigV4 signing key for (date, region, service).
func SigningKey(secret, date, region, service string) []byte {
	k := hmacSHA256([]byte("AWS4"+secret), date)
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, service)
	return hmacSHA256(k, "aws4_request")
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

func canonicalHeaders(req *http.Request) (canon, signed string) {
	type kv struct{ k, v string }
	hs := make([]kv, 0, len(req.Header)+1)
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	hs = append(hs, kv{"host", stripDefaultPort(host, req.URL.Scheme)})
	for k, vs := range req.Header {
		lk := strings.ToLower(k)
		if lk == "host" {
			continue
		}
		if _, skip := unsignable[lk]; skip {
			continue
		}
		parts := make([]string, len(vs))
		for i, v := range vs {
			parts[i] = trimAll(v)
		}
		hs = append(hs, kv{lk, strings.Join(parts, ",")})
	}
	sort.Slice(hs, func(i, j int) bool { return hs[i].k < hs[j].k })
	var cb, sb strings.Builder
	for i, h := range hs {
		cb.WriteString(h.k)
		cb.WriteByte(':')
		cb.WriteString(h.v)
		cb.WriteByte('\n')
		if i > 0 {
			sb.WriteByte(';')
		}
		sb.WriteString(h.k)
	}
	return cb.String(), sb.String()
}

// stripDefaultPort mirrors what net/http sends in the Host header.
func stripDefaultPort(host, scheme string) string {
	switch {
	case scheme == "https" && strings.HasSuffix(host, ":443"):
		return strings.TrimSuffix(host, ":443")
	case scheme == "http" && strings.HasSuffix(host, ":80"):
		return strings.TrimSuffix(host, ":80")
	}
	return host
}

// trimAll trims surrounding whitespace and collapses internal runs of spaces.
func trimAll(s string) string {
	s = strings.TrimSpace(s)
	if !strings.Contains(s, "  ") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	prevSpace := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' {
			if prevSpace {
				continue
			}
			prevSpace = true
		} else {
			prevSpace = false
		}
		b.WriteByte(c)
	}
	return b.String()
}

// canonicalPath URI-encodes each path segment. Non-S3 services encode twice.
//
// Segments are split on the literal "/" of the path AS SENT ON THE WIRE, so an encoded slash inside a segment
// (e.g. a Bedrock model ARN, "arn%3Aaws%3A...%2Ffoo") stays inside that segment and is re-encoded ("%2F", then
// "%252F" for non-S3) instead of turning into a path separator, which AWS would reject as a signature mismatch.
func canonicalPath(u *url.URL, s3 bool) string {
	p := u.EscapedPath()
	if p == "" {
		return "/"
	}
	segs := strings.Split(p, "/")
	for i, seg := range segs {
		raw, err := url.PathUnescape(seg)
		if err != nil {
			raw = seg
		}
		segs[i] = uriEncode(raw, true)
	}
	enc := strings.Join(segs, "/")
	if !s3 {
		enc = uriEncode(enc, false)
	}
	return enc
}

func canonicalQuery(u *url.URL) string {
	if u.RawQuery == "" {
		return ""
	}
	type kv struct{ k, v string }
	var qs []kv
	for _, part := range strings.Split(u.RawQuery, "&") {
		if part == "" {
			continue
		}
		k, v, _ := strings.Cut(part, "=")
		if dk, err := url.QueryUnescape(k); err == nil {
			k = dk
		}
		if dv, err := url.QueryUnescape(v); err == nil {
			v = dv
		}
		qs = append(qs, kv{uriEncode(k, true), uriEncode(v, true)})
	}
	sort.Slice(qs, func(i, j int) bool {
		if qs[i].k != qs[j].k {
			return qs[i].k < qs[j].k
		}
		return qs[i].v < qs[j].v
	})
	var b strings.Builder
	for i, q := range qs {
		if i > 0 {
			b.WriteByte('&')
		}
		b.WriteString(q.k)
		b.WriteByte('=')
		b.WriteString(q.v)
	}
	return b.String()
}

const upperHex = "0123456789ABCDEF"

// uriEncode is the AWS URI-encode: unreserved characters A-Z a-z 0-9 - _ . ~
// stay, everything else becomes %XX (uppercase). '/' is kept in paths.
func uriEncode(s string, encodeSlash bool) string {
	var b strings.Builder
	b.Grow(len(s) + 8)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			c == '-', c == '_', c == '.', c == '~':
			b.WriteByte(c)
		case c == '/' && !encodeSlash:
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(upperHex[c>>4])
			b.WriteByte(upperHex[c&15])
		}
	}
	return b.String()
}
