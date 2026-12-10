package mockllm

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

// This file is the fake's AWS Signature Version 4 VERIFIER. It is written from the specification
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html) and shares no code
// with the gateway's signer, so a request the gateway signs and this file accepts is checked by two independent
// implementations.

const sigV4Algorithm = "AWS4-HMAC-SHA256"

// sigV4Skew is how far X-Amz-Date may be from the verifier's clock.
const sigV4Skew = 5 * time.Minute

// BedrockSecret is the secret access key the fake expects for an access key id: the fake accepts ANY access key id
// and verifies the SigV4 signature with this derived secret (so the id doubles as the behaviour key, e.g. "fail-503").
func BedrockSecret(accessKeyID string) string {
	return "mock-secret/" + accessKeyID + "/wJalrXUtnFEMI"
}

// BedrockSessionToken is the session token the fake requires (header X-Amz-Security-Token) for temporary
// credentials, i.e. access key ids starting with "ASIA".
func BedrockSessionToken(accessKeyID string) string {
	return "mock-session-token/" + accessKeyID + "//IQoJb3JpZ2luX2VjEXAMPLE=="
}

type sigV4Auth struct {
	akid, date, region, service string
	signedHeaders               []string
	signature                   string
}

// parseSigV4Authorization parses
// "AWS4-HMAC-SHA256 Credential=<akid>/<date>/<region>/<service>/aws4_request, SignedHeaders=a;b, Signature=<hex>".
func parseSigV4Authorization(v string) (sigV4Auth, error) {
	var a sigV4Auth
	rest, ok := strings.CutPrefix(strings.TrimSpace(v), sigV4Algorithm)
	if !ok || rest == "" || (rest[0] != ' ' && rest[0] != '\t') {
		return a, errors.New("authorization header is not AWS4-HMAC-SHA256")
	}
	seen := map[string]bool{}
	for _, part := range strings.Split(rest, ",") {
		name, val, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok || seen[name] {
			return a, fmt.Errorf("malformed authorization component %q", part)
		}
		seen[name] = true
		switch name {
		case "Credential":
			// The access key id itself may contain '/', so the scope is the LAST four components.
			f := strings.Split(val, "/")
			if len(f) < 5 || f[len(f)-1] != "aws4_request" {
				return a, errors.New("malformed credential scope")
			}
			n := len(f)
			a.akid, a.date, a.region, a.service = strings.Join(f[:n-4], "/"), f[n-4], f[n-3], f[n-2]
		case "SignedHeaders":
			a.signedHeaders = strings.Split(val, ";")
		case "Signature":
			a.signature = val
		default:
			return a, fmt.Errorf("unknown authorization component %q", name)
		}
	}
	if a.akid == "" || a.date == "" || a.region == "" || a.service == "" || len(a.signedHeaders) == 0 || a.signature == "" {
		return a, errors.New("authorization header is missing Credential, SignedHeaders or Signature")
	}
	if !sort.StringsAreSorted(a.signedHeaders) {
		return a, errors.New("SignedHeaders is not sorted")
	}
	for _, h := range a.signedHeaders {
		if h == "" || h != strings.ToLower(h) {
			return a, errors.New("SignedHeaders must be lower-case header names")
		}
	}
	return a, nil
}

// awsURIEncode percent-encodes every byte except the RFC 3986 unreserved set (A-Z a-z 0-9 - . _ ~), upper-case hex.
func awsURIEncode(s string) string {
	const hexd = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexd[c>>4])
		b.WriteByte(hexd[c&15])
	}
	return b.String()
}

// percentDecode undoes %XX escapes only ('+' stays a plus sign).
func percentDecode(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	unhex := func(c byte) (byte, bool) {
		switch {
		case c >= '0' && c <= '9':
			return c - '0', true
		case c >= 'a' && c <= 'f':
			return c - 'a' + 10, true
		case c >= 'A' && c <= 'F':
			return c - 'A' + 10, true
		}
		return 0, false
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := unhex(s[i+1])
			lo, ok2 := unhex(s[i+2])
			if ok1 && ok2 {
				out = append(out, hi<<4|lo)
				i += 2
				continue
			}
		}
		out = append(out, s[i])
	}
	return string(out)
}

// canonicalURI encodes every segment of the path AS RECEIVED once more (the double encoding every service but S3 uses).
func sigV4CanonicalURI(escapedPath string) string {
	if escapedPath == "" {
		return "/"
	}
	segs := strings.Split(escapedPath, "/")
	for i, s := range segs {
		segs[i] = awsURIEncode(s)
	}
	return strings.Join(segs, "/")
}

func sigV4CanonicalQuery(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	type kv struct{ k, v string }
	var pairs []kv
	for _, p := range strings.Split(rawQuery, "&") {
		if p == "" {
			continue
		}
		k, v, _ := strings.Cut(p, "=")
		pairs = append(pairs, kv{awsURIEncode(percentDecode(k)), awsURIEncode(percentDecode(v))})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k != pairs[j].k {
			return pairs[i].k < pairs[j].k
		}
		return pairs[i].v < pairs[j].v
	})
	out := make([]string, len(pairs))
	for i, p := range pairs {
		out[i] = p.k + "=" + p.v
	}
	return strings.Join(out, "&")
}

// sigV4HeaderValue trims the value and collapses inner runs of spaces.
func sigV4HeaderValue(v string) string {
	return strings.Join(strings.Fields(v), " ")
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// sigV4CanonicalRequest rebuilds the canonical request of a received request for the given signed header list.
func sigV4CanonicalRequest(method, escapedPath, rawQuery string, header http.Header, host string, signed []string, body []byte) (string, error) {
	var hdrs strings.Builder
	for _, name := range signed {
		var val string
		if name == "host" {
			val = host
		} else {
			vs := header.Values(name)
			if len(vs) == 0 {
				return "", fmt.Errorf("signed header %q is not present in the request", name)
			}
			for i := range vs {
				vs[i] = sigV4HeaderValue(vs[i])
			}
			val = strings.Join(vs, ",")
		}
		hdrs.WriteString(name)
		hdrs.WriteByte(':')
		hdrs.WriteString(sigV4HeaderValue(val))
		hdrs.WriteByte('\n')
	}
	return strings.Join([]string{
		method,
		sigV4CanonicalURI(escapedPath),
		sigV4CanonicalQuery(rawQuery),
		hdrs.String(),
		strings.Join(signed, ";"),
		sha256Hex(body),
	}, "\n"), nil
}

// verifySigV4 checks the AWS Signature Version 4 of a request as received. It returns the access key id that signed
// it. secretFor supplies the secret access key of an access key id; service is the service name the credential
// scope must carry; now is the verifier's clock.
func verifySigV4(method, escapedPath, rawQuery string, header http.Header, host string, body []byte,
	secretFor func(akid string) (string, bool), service string, now time.Time) (string, error) {
	a, err := parseSigV4Authorization(header.Get("Authorization"))
	if err != nil {
		return "", err
	}
	if a.service != service {
		return a.akid, fmt.Errorf("credential scope names service %q, expected %q", a.service, service)
	}
	amzDate := header.Get("X-Amz-Date")
	if amzDate == "" {
		return a.akid, errors.New("X-Amz-Date header is missing")
	}
	t, err := time.Parse("20060102T150405Z", amzDate)
	if err != nil {
		return a.akid, errors.New("X-Amz-Date is not in YYYYMMDD'T'HHMMSS'Z' form")
	}
	if d := now.Sub(t); d > sigV4Skew || d < -sigV4Skew {
		return a.akid, errors.New("signature expired: X-Amz-Date is more than 5 minutes from the server time")
	}
	if !strings.HasPrefix(amzDate, a.date) || len(a.date) != 8 {
		return a.akid, errors.New("credential scope date does not match X-Amz-Date")
	}
	has := func(name string) bool {
		for _, h := range a.signedHeaders {
			if h == name {
				return true
			}
		}
		return false
	}
	if !has("host") || !has("x-amz-date") {
		return a.akid, errors.New("host and x-amz-date must be signed")
	}
	if header.Get("X-Amz-Security-Token") != "" && !has("x-amz-security-token") {
		return a.akid, errors.New("x-amz-security-token must be signed when present")
	}
	// Every x-amz-* header that was sent must be covered by the signature.
	for name := range header {
		if l := strings.ToLower(name); strings.HasPrefix(l, "x-amz-") && !has(l) {
			return a.akid, fmt.Errorf("header %s is present but not signed", l)
		}
	}
	if v := header.Get("X-Amz-Content-Sha256"); v != "" && v != sha256Hex(body) {
		return a.akid, errors.New("x-amz-content-sha256 does not match the payload")
	}
	secret, ok := secretFor(a.akid)
	if !ok {
		return a.akid, errors.New("unknown access key id")
	}
	canonical, err := sigV4CanonicalRequest(method, escapedPath, rawQuery, header, host, a.signedHeaders, body)
	if err != nil {
		return a.akid, err
	}
	scope := a.date + "/" + a.region + "/" + a.service + "/aws4_request"
	stringToSign := sigV4Algorithm + "\n" + amzDate + "\n" + scope + "\n" + sha256Hex([]byte(canonical))
	k := hmacSHA256([]byte("AWS4"+secret), a.date)
	k = hmacSHA256(k, a.region)
	k = hmacSHA256(k, a.service)
	k = hmacSHA256(k, "aws4_request")
	want := hex.EncodeToString(hmacSHA256(k, stringToSign))
	if subtle.ConstantTimeCompare([]byte(want), []byte(strings.ToLower(a.signature))) != 1 {
		return a.akid, errors.New("signature mismatch")
	}
	return a.akid, nil
}
