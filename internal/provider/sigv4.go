package provider

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// AWS Signature Version 4 for the Bedrock adapter, written from the specification:
//
//	https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html
//	https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-signing-elements.html
//
// Bedrock model ids travel in the URL path and may be ARNs ("arn:aws:bedrock:...:inference-profile/us.x"), sent
// percent-encoded ("%3A", "%2F"). For every service but S3 the canonical URI is the path AS SENT, URI-encoded
// once more ("%2F" -> "%252F"), so the canonical path is derived from the escaped path without decoding it
// first: decoding would turn an encoded "/" inside a model id into a path separator and the signature would
// not match what AWS computes. (The gateway's shared internal/sigv4 package decodes first, which is right for
// object keys but not for these paths; this signer is kept separate for that reason.)

const (
	sigV4Algorithm  = "AWS4-HMAC-SHA256"
	sigV4TimeFormat = "20060102T150405Z"
)

// awsCredentials is an access key pair, optionally temporary (STS session token).
type awsCredentials struct {
	AccessKeyID, SecretKey, SessionToken string
}

// sigV4Input is everything a signature depends on.
type sigV4Input struct {
	Method      string
	EscapedPath string // the path as sent on the wire (percent-encoded)
	RawQuery    string
	Host        string
	Header      http.Header // only the names listed in SignedHeaders are read (plus Host from the field above)
	Signed      []string    // lower-case header names to sign; "host" is always included
	PayloadHash string      // hex(SHA-256(body))
	Region      string
	Service     string
	Time        time.Time
}

// sigV4Result exposes the intermediate values so tests can compare them with AWS's published examples.
type sigV4Result struct {
	CanonicalRequest string
	StringToSign     string
	SignedHeaders    string
	Scope            string
	Signature        string
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

// awsURIEncode percent-encodes everything but the unreserved characters A-Z a-z 0-9 - . _ ~ ('/' is kept when
// encodeSlash is false), with upper-case hex digits.
func awsURIEncode(s string, encodeSlash bool) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s) + 16)
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '.', c == '_', c == '~':
			b.WriteByte(c)
		case c == '/' && !encodeSlash:
			b.WriteByte(c)
		default:
			b.WriteByte('%')
			b.WriteByte(hexDigits[c>>4])
			b.WriteByte(hexDigits[c&15])
		}
	}
	return b.String()
}

// sigV4CanonicalQuery sorts the parameters by encoded name (then value) and strictly re-encodes them.
func sigV4CanonicalQuery(raw string) string {
	if raw == "" {
		return ""
	}
	type kv struct{ k, v string }
	var qs []kv
	for _, part := range strings.Split(raw, "&") {
		if part == "" {
			continue
		}
		k, v, _ := strings.Cut(part, "=")
		if d, err := url.QueryUnescape(k); err == nil {
			k = d
		}
		if d, err := url.QueryUnescape(v); err == nil {
			v = d
		}
		qs = append(qs, kv{awsURIEncode(k, true), awsURIEncode(v, true)})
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

// sigV4HeaderValue trims the value and collapses runs of spaces, as the canonical form requires.
func sigV4HeaderValue(v string) string {
	return strings.Join(strings.Fields(v), " ")
}

// sigV4Compute derives the signature of a request for the given secret.
func sigV4Compute(in sigV4Input, secret string) sigV4Result {
	names := map[string]struct{}{"host": {}}
	for _, n := range in.Signed {
		names[strings.ToLower(n)] = struct{}{}
	}
	sorted := make([]string, 0, len(names))
	for n := range names {
		sorted = append(sorted, n)
	}
	sort.Strings(sorted)
	var canonHeaders strings.Builder
	for _, n := range sorted {
		canonHeaders.WriteString(n)
		canonHeaders.WriteByte(':')
		if n == "host" {
			canonHeaders.WriteString(sigV4HeaderValue(in.Host))
		} else {
			vals := in.Header.Values(n)
			for i, v := range vals {
				if i > 0 {
					canonHeaders.WriteByte(',')
				}
				canonHeaders.WriteString(sigV4HeaderValue(v))
			}
		}
		canonHeaders.WriteByte('\n')
	}
	path := in.EscapedPath
	if path == "" {
		path = "/"
	}
	t := in.Time.UTC()
	amzDate, date := t.Format(sigV4TimeFormat), t.Format("20060102")
	res := sigV4Result{SignedHeaders: strings.Join(sorted, ";"), Scope: date + "/" + in.Region + "/" + in.Service + "/aws4_request"}
	res.CanonicalRequest = strings.Join([]string{
		in.Method, awsURIEncode(path, false), sigV4CanonicalQuery(in.RawQuery), canonHeaders.String(), res.SignedHeaders, in.PayloadHash,
	}, "\n")
	res.StringToSign = sigV4Algorithm + "\n" + amzDate + "\n" + res.Scope + "\n" + sha256Hex([]byte(res.CanonicalRequest))
	key := hmacSHA256([]byte("AWS4"+secret), date)
	key = hmacSHA256(key, in.Region)
	key = hmacSHA256(key, in.Service)
	key = hmacSHA256(key, "aws4_request")
	res.Signature = hex.EncodeToString(hmacSHA256(key, res.StringToSign))
	return res
}

// signAWSRequest signs req in place for a JSON API such as Bedrock: it sets X-Amz-Date, X-Amz-Security-Token (for
// temporary credentials) and Authorization. Signed headers: host, content-type and every x-amz* header
// (which covers x-amz-date, x-amz-security-token and the x-amzn-bedrock-* request headers). Headers that
// intermediaries rewrite (accept-encoding, user-agent, content-length ...) are deliberately left unsigned.
// Call it after every other header is final.
func signAWSRequest(req *http.Request, body []byte, cred awsCredentials, region, service string, now time.Time) {
	h := req.Header
	h.Del("Authorization")
	h.Set("X-Amz-Date", now.UTC().Format(sigV4TimeFormat))
	if cred.SessionToken != "" {
		h.Set("X-Amz-Security-Token", cred.SessionToken)
	} else {
		h.Del("X-Amz-Security-Token")
	}
	var signed []string
	for name := range h {
		ln := strings.ToLower(name)
		if ln == "content-type" || strings.HasPrefix(ln, "x-amz") {
			signed = append(signed, ln)
		}
	}
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	res := sigV4Compute(sigV4Input{
		Method: req.Method, EscapedPath: req.URL.EscapedPath(), RawQuery: req.URL.RawQuery, Host: host,
		Header: h, Signed: signed, PayloadHash: sha256Hex(body), Region: region, Service: service, Time: now,
	}, cred.SecretKey)
	h.Set("Authorization", sigV4Algorithm+" Credential="+cred.AccessKeyID+"/"+res.Scope+
		", SignedHeaders="+res.SignedHeaders+", Signature="+res.Signature)
}
