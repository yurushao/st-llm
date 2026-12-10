package sigv4

import (
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Vectors below are AWS's published ones:
//   - the "aws-sig-v4-test-suite" (get-vanilla, post-vanilla, ...): access key
//     AKIDEXAMPLE, 2015-08-30T12:36:00Z, us-east-1, service "service";
//   - the S3 API reference "Signature Calculations for the Authorization
//     Header: Transferring Payload in a Single Chunk" examples: access key
//     AKIAIOSFODNN7EXAMPLE, 2013-05-24T00:00:00Z, us-east-1, s3;
//   - the signing-key derivation example from the IAM user guide.

var suiteCreds = Credentials{AccessKeyID: "AKIDEXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"}
var suiteTime = time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)

func sigOf(t *testing.T, req *http.Request) string {
	t.Helper()
	a := req.Header.Get("Authorization")
	i := strings.Index(a, "Signature=")
	if i < 0 {
		t.Fatalf("no signature in %q", a)
	}
	return a[i+len("Signature="):]
}

func TestSuiteVectors(t *testing.T) {
	cases := []struct {
		name, method, url, body string
		hdr                     map[string]string
		want                    string
	}{
		{"get-vanilla", "GET", "https://example.amazonaws.com/", "", nil,
			"5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"},
		{"post-vanilla", "POST", "https://example.amazonaws.com/", "", nil,
			"5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b"},
		{"get-vanilla-query-order-key-case", "GET", "https://example.amazonaws.com/?Param2=value2&Param1=value1", "", nil,
			"b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"},
		{"get-vanilla-empty-query-key", "GET", "https://example.amazonaws.com/?Param1=value1", "", nil,
			"a67d582fa61cc504c4bae71f336f98b97f1ea3c7a6bfe1b6e45aec72011b9aeb"},
		{"post-x-www-form-urlencoded", "POST", "https://example.amazonaws.com/", "Param1=value1",
			map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
			"ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req, err := http.NewRequest(c.method, c.url, strings.NewReader(c.body))
			if err != nil {
				t.Fatal(err)
			}
			for k, v := range c.hdr {
				req.Header.Set(k, v)
			}
			if err := Sign(req, HashPayload([]byte(c.body)), suiteCreds, Options{Region: "us-east-1", Service: "service"}, suiteTime); err != nil {
				t.Fatal(err)
			}
			if got := sigOf(t, req); got != c.want {
				t.Fatalf("signature = %s, want %s\nauth: %s", got, c.want, req.Header.Get("Authorization"))
			}
			if !strings.Contains(req.Header.Get("Authorization"), "Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request") {
				t.Fatalf("bad scope: %s", req.Header.Get("Authorization"))
			}
		})
	}
}

var s3Creds = Credentials{AccessKeyID: "AKIAIOSFODNN7EXAMPLE", SecretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}
var s3Time = time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)

func TestS3DocVectors(t *testing.T) {
	opt := Options{Region: "us-east-1", Service: "s3", S3: true}

	t.Run("get-object-range", func(t *testing.T) {
		req, _ := http.NewRequest("GET", "https://examplebucket.s3.amazonaws.com/test.txt", nil)
		req.Header.Set("Range", "bytes=0-9")
		if err := Sign(req, EmptyPayloadHash, s3Creds, opt, s3Time); err != nil {
			t.Fatal(err)
		}
		if got, want := sigOf(t, req), "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"; got != want {
			t.Fatalf("got %s want %s", got, want)
		}
		if !strings.Contains(req.Header.Get("Authorization"), "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date") {
			t.Fatalf("signed headers: %s", req.Header.Get("Authorization"))
		}
	})

	t.Run("put-object", func(t *testing.T) {
		body := "Welcome to Amazon S3."
		req, _ := http.NewRequest("PUT", "https://examplebucket.s3.amazonaws.com/test$file.text", strings.NewReader(body))
		req.Header.Set("Date", "Fri, 24 May 2013 00:00:00 GMT")
		req.Header.Set("x-amz-storage-class", "REDUCED_REDUNDANCY")
		hash := HashPayload([]byte(body))
		if hash != "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072" {
			t.Fatalf("payload hash %s", hash)
		}
		if err := Sign(req, hash, s3Creds, opt, s3Time); err != nil {
			t.Fatal(err)
		}
		if got, want := sigOf(t, req), "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"; got != want {
			t.Fatalf("got %s want %s", got, want)
		}
	})

	t.Run("get-bucket-lifecycle", func(t *testing.T) {
		req, _ := http.NewRequest("GET", "https://examplebucket.s3.amazonaws.com/?lifecycle", nil)
		if err := Sign(req, EmptyPayloadHash, s3Creds, opt, s3Time); err != nil {
			t.Fatal(err)
		}
		if got, want := sigOf(t, req), "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"; got != want {
			t.Fatalf("got %s want %s", got, want)
		}
	})

	t.Run("list-objects", func(t *testing.T) {
		req, _ := http.NewRequest("GET", "https://examplebucket.s3.amazonaws.com/?max-keys=2&prefix=J", nil)
		if err := Sign(req, EmptyPayloadHash, s3Creds, opt, s3Time); err != nil {
			t.Fatal(err)
		}
		if got, want := sigOf(t, req), "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"; got != want {
			t.Fatalf("got %s want %s", got, want)
		}
	})
}

func TestSigningKeyDocVector(t *testing.T) {
	k := SigningKey("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "20120215", "us-east-1", "iam")
	if got, want := hex.EncodeToString(k), "f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d"; got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

func TestSessionTokenAndValidation(t *testing.T) {
	req, _ := http.NewRequest("POST", "https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.claude-3%3A0/invoke", strings.NewReader("{}"))
	c := suiteCreds
	c.SessionToken = "tok"
	if err := Sign(req, HashPayload([]byte("{}")), c, Options{Region: "us-east-1", Service: "bedrock"}, suiteTime); err != nil {
		t.Fatal(err)
	}
	if req.Header.Get("X-Amz-Security-Token") != "tok" {
		t.Fatal("session token header missing")
	}
	if !strings.Contains(req.Header.Get("Authorization"), "x-amz-security-token") {
		t.Fatal("session token not signed")
	}
	if req.Header.Get("X-Amz-Content-Sha256") != "" {
		t.Fatal("content sha header must not be set for non-S3 by default")
	}
	// Non-S3 services double-encode the path: ':' -> %3A -> %253A.
	if got := canonicalPath(req.URL, false); got != "/model/anthropic.claude-3%253A0/invoke" {
		t.Fatalf("double-encoded path = %s", got)
	}
	if got := canonicalPath(req.URL, true); got != "/model/anthropic.claude-3%3A0/invoke" {
		t.Fatalf("s3 path = %s", got)
	}
	if err := Sign(req, "", Credentials{}, Options{Region: "r", Service: "s"}, suiteTime); err == nil {
		t.Fatal("want error for empty credentials")
	}
	if err := Sign(req, "", suiteCreds, Options{}, suiteTime); err == nil {
		t.Fatal("want error for empty scope")
	}
}

func TestUnsignableHeadersSkipped(t *testing.T) {
	req, _ := http.NewRequest("GET", "https://example.amazonaws.com/", nil)
	req.Header.Set("User-Agent", "x")
	req.Header.Set("Traceparent", "00-aa-bb-01")
	req.Header.Set("Accept-Encoding", "gzip")
	if err := Sign(req, "", suiteCreds, Options{Region: "us-east-1", Service: "service"}, suiteTime); err != nil {
		t.Fatal(err)
	}
	if got := sigOf(t, req); got != "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31" {
		t.Fatalf("unsignable headers changed the signature: %s", got)
	}
}

// An encoded slash inside a path segment must stay inside it (Bedrock ARN model ids).
func TestCanonicalPathKeepsEncodedSlash(t *testing.T) {
	u, err := url.Parse("https://bedrock-runtime.us-east-1.amazonaws.com/model/arn%3Aaws%3Abedrock%3Aus-east-1%3A1%3Ainference-profile%2Fus.x/converse")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := canonicalPath(u, false), "/model/arn%253Aaws%253Abedrock%253Aus-east-1%253A1%253Ainference-profile%252Fus.x/converse"; got != want {
		t.Fatalf("non-S3 canonical path\n got %s\nwant %s", got, want)
	}
	if got, want := canonicalPath(u, true), "/model/arn%3Aaws%3Abedrock%3Aus-east-1%3A1%3Ainference-profile%2Fus.x/converse"; got != want {
		t.Fatalf("S3 canonical path\n got %s\nwant %s", got, want)
	}
	plain, _ := url.Parse("https://example.amazonaws.com/a b/c")
	if got := canonicalPath(plain, false); got != "/a%2520b/c" {
		t.Fatalf("plain path: %s", got)
	}
}
