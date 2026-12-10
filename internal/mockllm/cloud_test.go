package mockllm

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------------------------------------------
// SigV4 verifier: published vectors
// ---------------------------------------------------------------------------------------------------------------

const (
	awsExampleAKID   = "AKIDEXAMPLE"
	awsExampleSecret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
	awsExampleDate   = "20150830T123600Z"
)

func exampleSecret(akid string) (string, bool) { return awsExampleSecret, akid == awsExampleAKID }

func exampleNow(t *testing.T) time.Time {
	t.Helper()
	now, err := time.Parse("20060102T150405Z", awsExampleDate)
	if err != nil {
		t.Fatal(err)
	}
	return now
}

func TestSigV4VerifierPublishedVectors(t *testing.T) {
	now := exampleNow(t)
	cases := []struct {
		name, method, query, host, service, signed, signature string
		contentType                                           string
	}{
		// The worked example of the AWS General Reference ("GET https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08").
		{"iam-list-users", "GET", "Action=ListUsers&Version=2010-05-08", "iam.amazonaws.com", "iam", "content-type;host;x-amz-date",
			"5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7", "application/x-www-form-urlencoded; charset=utf-8"},
		// aws-sig-v4-test-suite
		{"get-vanilla", "GET", "", "example.amazonaws.com", "service", "host;x-amz-date",
			"5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31", ""},
		{"post-vanilla", "POST", "", "example.amazonaws.com", "service", "host;x-amz-date",
			"5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{}
			h.Set("X-Amz-Date", awsExampleDate)
			if tc.contentType != "" {
				h.Set("Content-Type", tc.contentType)
			}
			h.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+awsExampleAKID+"/20150830/us-east-1/"+tc.service+
				"/aws4_request, SignedHeaders="+tc.signed+", Signature="+tc.signature)
			akid, err := verifySigV4(tc.method, "/", tc.query, h, tc.host, nil, exampleSecret, tc.service, now)
			if err != nil || akid != awsExampleAKID {
				t.Fatalf("vector %s not reproduced: akid=%q err=%v", tc.name, akid, err)
			}
			// One flipped signature digit must fail.
			bad := h.Clone()
			bad.Set("Authorization", strings.Replace(h.Get("Authorization"), "Signature=5", "Signature=6", 1))
			if _, err := verifySigV4(tc.method, "/", tc.query, bad, tc.host, nil, exampleSecret, tc.service, now); err == nil {
				t.Fatal("tampered signature accepted")
			}
		})
	}
}

func TestSigV4CanonicalRequestOfDocumentedExample(t *testing.T) {
	h := http.Header{}
	h.Set("X-Amz-Date", awsExampleDate)
	h.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	got, err := sigV4CanonicalRequest("GET", "/", "Action=ListUsers&Version=2010-05-08", h, "iam.amazonaws.com",
		[]string{"content-type", "host", "x-amz-date"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := "GET\n/\nAction=ListUsers&Version=2010-05-08\ncontent-type:application/x-www-form-urlencoded; charset=utf-8\n" +
		"host:iam.amazonaws.com\nx-amz-date:20150830T123600Z\n\ncontent-type;host;x-amz-date\n" +
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if got != want {
		t.Fatalf("canonical request:\n%s\nwant:\n%s", got, want)
	}
	if sum := sha256Hex([]byte(got)); sum != "f536975d06c0309214f805bb90ccff089219ecd68b2577efef23edd43b7e1a59" {
		t.Fatalf("canonical request hash = %s", sum)
	}
}

func TestSigV4CanonicalEncoding(t *testing.T) {
	// The path is encoded once more than on the wire (non-S3 services).
	if got := sigV4CanonicalURI("/model/anthropic.claude-3%3A0/converse"); got != "/model/anthropic.claude-3%253A0/converse" {
		t.Fatalf("canonical uri = %s", got)
	}
	if got := sigV4CanonicalURI("/model/arn%3Aaws%3Abedrock%3Aus-east-1%3A1%3Ainference-profile%2Fus.x/invoke"); !strings.Contains(got, "%253A") || !strings.Contains(got, "%252F") {
		t.Fatalf("canonical uri = %s", got)
	}
	if got := sigV4CanonicalQuery("b=2&a=%20x&a=1&c"); got != "a=%20x&a=1&b=2&c=" {
		t.Fatalf("canonical query = %s", got)
	}
	if got := sigV4HeaderValue("  a   b  c "); got != "a b c" {
		t.Fatalf("header value = %q", got)
	}
}

// signForTest is a small signer used only to exercise the fake's routes and the verifier's negative cases; the
// verifier's correctness rests on the published vectors above.
func signForTest(req *http.Request, body []byte, akid, secret, region, service string, now time.Time) {
	amzDate := now.UTC().Format("20060102T150405Z")
	date := amzDate[:8]
	req.Header.Set("X-Amz-Date", amzDate)
	names := []string{"host"}
	for k := range req.Header {
		if l := strings.ToLower(k); l == "content-type" || strings.HasPrefix(l, "x-amz-") {
			names = append(names, l)
		}
	}
	sort.Strings(names)
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	canonical, err := sigV4CanonicalRequest(req.Method, req.URL.EscapedPath(), req.URL.RawQuery, req.Header, host, names, body)
	if err != nil {
		panic(err)
	}
	scope := date + "/" + region + "/" + service + "/aws4_request"
	sts := sigV4Algorithm + "\n" + amzDate + "\n" + scope + "\n" + sha256Hex([]byte(canonical))
	k := hmacSHA256([]byte("AWS4"+secret), date)
	for _, part := range []string{region, service, "aws4_request"} {
		k = hmacSHA256(k, part)
	}
	req.Header.Set("Authorization", sigV4Algorithm+" Credential="+akid+"/"+scope+", SignedHeaders="+strings.Join(names, ";")+
		", Signature="+hex.EncodeToString(hmacSHA256(k, sts)))
}

func TestSigV4VerifierNegativeCases(t *testing.T) {
	now := time.Now()
	body := []byte(`{"messages":[]}`)
	build := func() *http.Request {
		req := httptest.NewRequest("POST", "http://bedrock-runtime.us-east-1.amazonaws.com/model/m%3A0/converse", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		signForTest(req, body, "AKIAOK", BedrockSecret("AKIAOK"), "us-east-1", "bedrock", now)
		return req
	}
	secret := func(id string) (string, bool) { return BedrockSecret(id), true }
	verify := func(req *http.Request, b []byte, sf func(string) (string, bool), service string, at time.Time) error {
		_, err := verifySigV4(req.Method, req.URL.EscapedPath(), req.URL.RawQuery, req.Header, req.Host, b, sf, service, at)
		return err
	}
	if err := verify(build(), body, secret, "bedrock", now); err != nil {
		t.Fatalf("valid request rejected: %v", err)
	}
	if err := verify(build(), []byte(`{"messages":[1]}`), secret, "bedrock", now); err == nil {
		t.Error("tampered body accepted")
	}
	r := build()
	r.Header.Set("Content-Type", "text/plain")
	if err := verify(r, body, secret, "bedrock", now); err == nil {
		t.Error("tampered signed header accepted")
	}
	r = build()
	r.URL.RawPath, r.URL.Path = "/model/other/converse", "/model/other/converse"
	if err := verify(r, body, secret, "bedrock", now); err == nil {
		t.Error("tampered path accepted")
	}
	if err := verify(build(), body, func(string) (string, bool) { return "wrong", true }, "bedrock", now); err == nil {
		t.Error("wrong secret accepted")
	}
	if err := verify(build(), body, secret, "bedrock", now.Add(6*time.Minute)); err == nil {
		t.Error("stale date accepted")
	}
	if err := verify(build(), body, secret, "s3", now); err == nil {
		t.Error("wrong service accepted")
	}
	r = build()
	r.Header.Set("X-Amz-Security-Token", "tok") // present but not signed
	if err := verify(r, body, secret, "bedrock", now); err == nil {
		t.Error("unsigned security token accepted")
	}
	// host missing from SignedHeaders (signature recomputed over the reduced list so only that rule can reject it)
	r = build()
	a, _ := parseSigV4Authorization(r.Header.Get("Authorization"))
	var noHost []string
	for _, h := range a.signedHeaders {
		if h != "host" {
			noHost = append(noHost, h)
		}
	}
	canonical, _ := sigV4CanonicalRequest(r.Method, r.URL.EscapedPath(), r.URL.RawQuery, r.Header, r.Host, noHost, body)
	amz := r.Header.Get("X-Amz-Date")
	scope := amz[:8] + "/us-east-1/bedrock/aws4_request"
	k := hmacSHA256([]byte("AWS4"+BedrockSecret("AKIAOK")), amz[:8])
	for _, part := range []string{"us-east-1", "bedrock", "aws4_request"} {
		k = hmacSHA256(k, part)
	}
	sig := hex.EncodeToString(hmacSHA256(k, sigV4Algorithm+"\n"+amz+"\n"+scope+"\n"+sha256Hex([]byte(canonical))))
	r.Header.Set("Authorization", sigV4Algorithm+" Credential=AKIAOK/"+scope+", SignedHeaders="+strings.Join(noHost, ";")+", Signature="+sig)
	if err := verify(r, body, secret, "bedrock", now); err == nil || !strings.Contains(err.Error(), "host") {
		t.Errorf("missing signed host: %v", err)
	}
	for _, bad := range []string{"", "Bearer x", "AWS4-HMAC-SHA256", "AWS4-HMAC-SHA256 Credential=a/b/c, SignedHeaders=host, Signature=00",
		"AWS4-HMAC-SHA256 Credential=a/20200101/r/s/aws4_request, SignedHeaders=x-amz-date;host, Signature=00"} {
		if _, err := parseSigV4Authorization(bad); err == nil {
			t.Errorf("malformed authorization %q accepted", bad)
		}
	}
}

// ---------------------------------------------------------------------------------------------------------------
// event stream encoder
// ---------------------------------------------------------------------------------------------------------------

type testFrame struct {
	headers map[string]string
	payload []byte
}

// decodeFrames is a test-local decoder of the event stream encoding that checks both CRCs.
func decodeFrames(t *testing.T, data []byte) []testFrame {
	t.Helper()
	var out []testFrame
	for len(data) > 0 {
		if len(data) < 16 {
			t.Fatalf("truncated frame: %d bytes left", len(data))
		}
		total := int(binary.BigEndian.Uint32(data[0:4]))
		hlen := int(binary.BigEndian.Uint32(data[4:8]))
		if crc32.ChecksumIEEE(data[:8]) != binary.BigEndian.Uint32(data[8:12]) {
			t.Fatal("prelude CRC mismatch")
		}
		if total > len(data) || 12+hlen+4 > total {
			t.Fatalf("bad lengths: total=%d headers=%d have=%d", total, hlen, len(data))
		}
		if crc32.ChecksumIEEE(data[:total-4]) != binary.BigEndian.Uint32(data[total-4:total]) {
			t.Fatal("message CRC mismatch")
		}
		f := testFrame{headers: map[string]string{}, payload: data[12+hlen : total-4]}
		hb := data[12 : 12+hlen]
		for len(hb) > 0 {
			n := int(hb[0])
			name := string(hb[1 : 1+n])
			if hb[1+n] != 7 {
				t.Fatalf("header %s has type %d, want 7", name, hb[1+n])
			}
			vl := int(binary.BigEndian.Uint16(hb[2+n : 4+n]))
			f.headers[name] = string(hb[4+n : 4+n+vl])
			hb = hb[4+n+vl:]
		}
		out = append(out, f)
		data = data[total:]
	}
	return out
}

func TestEventStreamEncoder(t *testing.T) {
	a := EncodeEventStreamMessage([][2]string{{":event-type", "contentBlockDelta"}, {":content-type", "application/json"}, {":message-type", "event"}},
		[]byte(`{"delta":{"text":"你好"}}`))
	b := EncodeEventStreamMessage(nil, nil)
	if len(b) != 16 {
		t.Fatalf("empty message is %d bytes, want 16", len(b))
	}
	frames := decodeFrames(t, append(append([]byte{}, a...), b...))
	if len(frames) != 2 {
		t.Fatalf("frames = %d", len(frames))
	}
	if frames[0].headers[":event-type"] != "contentBlockDelta" || frames[0].headers[":message-type"] != "event" ||
		string(frames[0].payload) != `{"delta":{"text":"你好"}}` {
		t.Fatalf("frame 0 = %+v", frames[0])
	}
	if len(frames[1].headers) != 0 || len(frames[1].payload) != 0 {
		t.Fatalf("frame 1 = %+v", frames[1])
	}
}

// ---------------------------------------------------------------------------------------------------------------
// HTTP helpers
// ---------------------------------------------------------------------------------------------------------------

func newCloudServer(t *testing.T) (*Server, *httptest.Server) {
	t.Helper()
	s := New()
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return s, ts
}

func postJSON(t *testing.T, url string, body any, hdr ...string) (int, http.Header, []byte) {
	t.Helper()
	raw, ok := body.([]byte)
	if !ok {
		raw, _ = json.Marshal(body)
	}
	req, _ := http.NewRequest("POST", url, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header, out
}

func mustJSON(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("not JSON: %s", raw)
	}
	return m
}

type obj = map[string]any

func userContent(text string) obj {
	return obj{"role": "user", "parts": []any{obj{"text": text}}}
}

var weatherDecl = obj{"functionDeclarations": []any{obj{"name": "get_weather", "description": "weather",
	"parameters": obj{"type": "OBJECT", "properties": obj{"city": obj{"type": "STRING"}}}}}}

func firstParts(t *testing.T, m map[string]any) []any {
	t.Helper()
	cands, _ := m["candidates"].([]any)
	if len(cands) == 0 {
		t.Fatalf("no candidates: %v", m)
	}
	content, _ := cands[0].(map[string]any)["content"].(map[string]any)
	parts, _ := content["parts"].([]any)
	return parts
}

// ---------------------------------------------------------------------------------------------------------------
// Gemini
// ---------------------------------------------------------------------------------------------------------------

func TestGeminiGenerateContent(t *testing.T) {
	s, ts := newCloudServer(t)
	u := ts.URL + "/v1beta/models/gemini-2.5-flash:generateContent"

	status, _, raw := postJSON(t, u, obj{"contents": []any{userContent("你好")},
		"generationConfig": obj{"maxOutputTokens": 100, "thinkingConfig": obj{"includeThoughts": true}}}, "x-goog-api-key", "good-key")
	if status != 200 {
		t.Fatalf("status %d: %s", status, raw)
	}
	m := mustJSON(t, raw)
	parts := firstParts(t, m)
	if len(parts) != 2 || parts[0].(map[string]any)["thought"] != true || parts[1].(map[string]any)["text"] != "echo: 你好" {
		t.Fatalf("parts = %v", parts)
	}
	um := m["usageMetadata"].(map[string]any)
	if um["thoughtsTokenCount"].(float64) <= 0 ||
		um["totalTokenCount"].(float64) != um["promptTokenCount"].(float64)+um["candidatesTokenCount"].(float64)+um["thoughtsTokenCount"].(float64) {
		t.Fatalf("usage = %v", um)
	}
	if s.Hits("good-key") != 1 || s.LastBody("/gemini/generateContent")["contents"] == nil || s.LastPath("/gemini/generateContent") == "" {
		t.Fatal("request not recorded")
	}

	// ?key= works, missing key is 403, unknown fields are rejected.
	if status, _, _ := postJSON(t, u+"?key=good-key", obj{"contents": []any{userContent("x")}}); status != 200 {
		t.Fatalf("?key= status %d", status)
	}
	if s.LastQuery("/gemini/generateContent") != "key=good-key" {
		t.Fatalf("query = %q", s.LastQuery("/gemini/generateContent"))
	}
	if status, _, raw := postJSON(t, u, obj{"contents": []any{userContent("x")}}); status != 403 || !strings.Contains(string(raw), "PERMISSION_DENIED") {
		t.Fatalf("no key: %d %s", status, raw)
	}
	for name, body := range map[string]obj{
		"unknown top-level": {"contents": []any{userContent("x")}, "messages": []any{}},
		"bad role":          {"contents": []any{obj{"role": "assistant", "parts": []any{obj{"text": "x"}}}}},
		"empty parts":       {"contents": []any{obj{"role": "user", "parts": []any{}}}},
		"two data fields":   {"contents": []any{obj{"role": "user", "parts": []any{obj{"text": "x", "inlineData": obj{"mimeType": "image/png", "data": "aGk="}}}}}},
		"bad base64":        {"contents": []any{obj{"role": "user", "parts": []any{obj{"inlineData": obj{"mimeType": "image/png", "data": "!!"}}}}}},
		"unknown genconfig": {"contents": []any{userContent("x")}, "generationConfig": obj{"max_tokens": 5}},
		"level and budget":  {"contents": []any{userContent("x")}, "generationConfig": obj{"thinkingConfig": obj{"thinkingLevel": "LOW", "thinkingBudget": 100}}},
		"schema keyword": {"contents": []any{userContent("x")}, "tools": []any{obj{"functionDeclarations": []any{obj{"name": "f",
			"parameters": obj{"type": "object", "properties": obj{"a": obj{"type": "string"}}, "additionalProperties": false}}}}}},
		"orphan function response": {"contents": []any{userContent("x"),
			obj{"role": "user", "parts": []any{obj{"functionResponse": obj{"name": "f", "response": obj{"content": "1"}}}}}}},
		"allowed names with AUTO": {"contents": []any{userContent("x")}, "tools": []any{weatherDecl},
			"toolConfig": obj{"functionCallingConfig": obj{"mode": "AUTO", "allowedFunctionNames": []any{"get_weather"}}}},
	} {
		if status, _, raw := postJSON(t, u, body, "x-goog-api-key", "good-key"); status != 400 || !strings.Contains(string(raw), "INVALID_ARGUMENT") {
			t.Errorf("%s: %d %s", name, status, raw)
		}
	}
	// a property that happens to be called "default" is not a schema keyword
	if status, _, raw := postJSON(t, u, obj{"contents": []any{userContent("x")}, "tools": []any{obj{"functionDeclarations": []any{obj{"name": "f",
		"parameters": obj{"type": "object", "properties": obj{"default": obj{"type": "string"}}}}}}}}, "x-goog-api-key", "good-key"); status != 200 {
		t.Errorf("property named default: %d %s", status, raw)
	}
}

func TestGeminiToolsAndSignatures(t *testing.T) {
	_, ts := newCloudServer(t)
	u := ts.URL + "/v1beta/models/gemini-3-flash:generateContent"
	req := obj{"contents": []any{userContent("call_tool please")}, "tools": []any{weatherDecl}}
	status, _, raw := postJSON(t, u, req, "x-goog-api-key", "good-key")
	if status != 200 {
		t.Fatalf("status %d: %s", status, raw)
	}
	parts := firstParts(t, mustJSON(t, raw))
	part := parts[0].(map[string]any)
	fc := part["functionCall"].(map[string]any)
	sig, _ := part["thoughtSignature"].(string)
	if fc["name"] != "get_weather" || fc["args"].(map[string]any)["city"] != "北京" || sig == "" || fc["id"] != nil {
		t.Fatalf("part = %v", part)
	}
	followUp := func(signature any) (int, []byte) {
		call := obj{"functionCall": obj{"name": "get_weather", "args": obj{"city": "北京"}}}
		if signature != nil {
			call["thoughtSignature"] = signature
		}
		st, _, body := postJSON(t, u, obj{"tools": []any{weatherDecl}, "contents": []any{userContent("call_tool please"),
			obj{"role": "model", "parts": []any{call}},
			obj{"role": "user", "parts": []any{obj{"functionResponse": obj{"name": "get_weather", "response": obj{"content": "晴"}}}}}}},
			"x-goog-api-key", "good-key")
		return st, body
	}
	for _, good := range []string{sig, "skip_thought_signature_validator", "context_engineering_is_the_way_to_go",
		base64.StdEncoding.EncodeToString([]byte("skip_thought_signature_validator"))} {
		st, body := followUp(good)
		if st != 200 || firstParts(t, mustJSON(t, body))[0].(map[string]any)["text"] != "tool said: 晴" {
			t.Fatalf("signature %q: %d %s", good, st, body)
		}
	}
	if st, body := followUp(nil); st != 400 || !strings.Contains(string(body), "missing a thought_signature") {
		t.Fatalf("missing signature: %d %s", st, body)
	}
	if st, body := followUp("bm9wZQ=="); st != 400 || !strings.Contains(string(body), "Thought signature is not valid") {
		t.Fatalf("bad signature: %d %s", st, body)
	}
	// Gemini 2.x does not validate signatures; two_tools yields parallel calls; -withid models issue ids.
	st, _, raw := postJSON(t, ts.URL+"/v1beta/models/gemini-2.5-pro-withid:generateContent",
		obj{"contents": []any{userContent("two_tools")}, "tools": []any{weatherDecl}}, "x-goog-api-key", "good-key")
	parts = firstParts(t, mustJSON(t, raw))
	if st != 200 || len(parts) != 2 || parts[1].(map[string]any)["functionCall"].(map[string]any)["id"] != "fc_mock2" {
		t.Fatalf("two_tools: %d %s", st, raw)
	}
}

func TestGeminiFailuresAndSafety(t *testing.T) {
	_, ts := newCloudServer(t)
	u := ts.URL + "/v1beta/models/gemini-2.5-flash:generateContent"
	body := obj{"contents": []any{userContent("x")}}
	for key, want := range map[string]struct {
		status int
		text   string
	}{
		"fail-500": {500, "INTERNAL"}, "fail-503": {503, "UNAVAILABLE"}, "fail-429": {429, "retryDelay"},
		"fail-401": {400, "API_KEY_INVALID"}, "fail-context": {400, "exceeds the maximum number of tokens"},
	} {
		status, hdr, raw := postJSON(t, u, body, "x-goog-api-key", key)
		if status != want.status || !strings.Contains(string(raw), want.text) {
			t.Errorf("%s: %d %s", key, status, raw)
		}
		if key == "fail-429" && hdr.Get("Retry-After") != "1" {
			t.Errorf("fail-429 without Retry-After")
		}
	}
	status, _, raw := postJSON(t, u, body, "x-goog-api-key", "fail-policy")
	m := mustJSON(t, raw)
	if status != 200 || m["candidates"] != nil || m["promptFeedback"].(map[string]any)["blockReason"] != "SAFETY" {
		t.Fatalf("fail-policy: %d %s", status, raw)
	}
	status, _, raw = postJSON(t, u, obj{"contents": []any{userContent("UNSAFE_OUTPUT")}}, "x-goog-api-key", "good-key")
	cand := mustJSON(t, raw)["candidates"].([]any)[0].(map[string]any)
	if status != 200 || cand["finishReason"] != "SAFETY" || cand["content"] != nil {
		t.Fatalf("UNSAFE_OUTPUT: %s", raw)
	}
	_, _, raw = postJSON(t, u, obj{"contents": []any{userContent("a fairly long question to echo back")},
		"generationConfig": obj{"maxOutputTokens": 3}}, "x-goog-api-key", "good-key")
	m = mustJSON(t, raw)
	if m["candidates"].([]any)[0].(map[string]any)["finishReason"] != "MAX_TOKENS" || m["usageMetadata"].(map[string]any)["candidatesTokenCount"].(float64) != 3 {
		t.Fatalf("MAX_TOKENS: %s", raw)
	}
	_, _, raw = postJSON(t, u, obj{"contents": []any{userContent("x")}, "cachedContent": "cachedContents/abc"}, "x-goog-api-key", "no-usage")
	if mustJSON(t, raw)["usageMetadata"] != nil {
		t.Fatalf("no-usage reported usage: %s", raw)
	}
}

func TestGeminiStream(t *testing.T) {
	_, ts := newCloudServer(t)
	u := ts.URL + "/v1beta/models/gemini-3-pro:streamGenerateContent"
	body := obj{"contents": []any{userContent("stream this text please")}}
	status, hdr, raw := postJSON(t, u+"?alt=sse", body, "x-goog-api-key", "good-key")
	if status != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("status %d content-type %s", status, hdr.Get("Content-Type"))
	}
	if strings.Contains(string(raw), "[DONE]") || !strings.Contains(string(raw), "\r\n\r\n") {
		t.Fatalf("framing: %q", raw)
	}
	var text strings.Builder
	var chunks []map[string]any
	for _, ev := range strings.Split(string(raw), "\r\n\r\n") {
		data, ok := strings.CutPrefix(ev, "data: ")
		if !ok {
			continue
		}
		m := mustJSON(t, []byte(data))
		chunks = append(chunks, m)
		for _, p := range firstParts(t, m) {
			s, _ := p.(map[string]any)["text"].(string)
			text.WriteString(s)
		}
	}
	last := chunks[len(chunks)-1]
	lastPart := firstParts(t, last)[0].(map[string]any)
	if text.String() != "echo: stream this text please" || len(chunks) < 3 || lastPart["text"] != "" || lastPart["thoughtSignature"] == nil ||
		last["candidates"].([]any)[0].(map[string]any)["finishReason"] != "STOP" || last["usageMetadata"].(map[string]any)["candidatesTokenCount"] == nil ||
		chunks[0]["usageMetadata"].(map[string]any)["candidatesTokenCount"] != nil {
		t.Fatalf("stream = %s", raw)
	}
	// Without alt=sse the same chunks arrive as one JSON array.
	status, hdr, raw = postJSON(t, u, body, "x-goog-api-key", "good-key")
	var arr []map[string]any
	if err := json.Unmarshal(raw, &arr); err != nil || status != 200 || len(arr) != len(chunks) || !strings.HasPrefix(hdr.Get("Content-Type"), "application/json") {
		t.Fatalf("array stream: %v %s", err, raw)
	}
	// cut-stream aborts the connection.
	req, _ := http.NewRequest("POST", u+"?alt=sse", strings.NewReader(`{"contents":[{"role":"user","parts":[{"text":"a long enough text to split"}]}]}`))
	req.Header.Set("x-goog-api-key", "cut-stream")
	res, err := http.DefaultClient.Do(req)
	if err == nil {
		_, err = io.ReadAll(res.Body)
		res.Body.Close()
	}
	if err == nil {
		t.Fatal("cut-stream ended cleanly")
	}
}

func TestGeminiEmbeddingsAndCountTokens(t *testing.T) {
	_, ts := newCloudServer(t)
	base := ts.URL + "/v1beta/models/gemini-embedding-001"
	status, _, raw := postJSON(t, base+":embedContent", obj{"model": "models/gemini-embedding-001",
		"content": obj{"parts": []any{obj{"text": "你好 世界"}}}, "outputDimensionality": 8}, "x-goog-api-key", "good-key")
	m := mustJSON(t, raw)
	if status != 200 || len(m["embedding"].(map[string]any)["values"].([]any)) != 8 || m["usageMetadata"] == nil {
		t.Fatalf("embedContent: %d %s", status, raw)
	}
	req := func(model, text string) obj {
		return obj{"model": model, "content": obj{"parts": []any{obj{"text": text}}}}
	}
	status, _, raw = postJSON(t, base+":batchEmbedContents", obj{"requests": []any{
		req("models/gemini-embedding-001", "a"), req("models/gemini-embedding-001", "b")}}, "x-goog-api-key", "good-key")
	if status != 200 || len(mustJSON(t, raw)["embeddings"].([]any)) != 2 {
		t.Fatalf("batchEmbedContents: %d %s", status, raw)
	}
	if status, _, raw = postJSON(t, base+":batchEmbedContents", obj{"requests": []any{req("", "a")}}, "x-goog-api-key", "good-key"); status != 400 {
		t.Fatalf("batch without model: %d %s", status, raw)
	}
	ct := ts.URL + "/v1beta/models/gemini-2.5-flash:countTokens"
	status, _, raw = postJSON(t, ct, obj{"contents": []any{userContent("hello")}}, "x-goog-api-key", "good-key")
	if status != 200 || mustJSON(t, raw)["totalTokens"].(float64) <= 0 {
		t.Fatalf("countTokens: %d %s", status, raw)
	}
	status, _, _ = postJSON(t, ct, obj{"generateContentRequest": obj{"model": "models/gemini-2.5-flash", "contents": []any{userContent("hello")}}}, "x-goog-api-key", "good-key")
	if status != 200 {
		t.Fatalf("countTokens generateContentRequest: %d", status)
	}
	if status, _, _ = postJSON(t, ct, obj{"contents": []any{userContent("x")}, "generateContentRequest": obj{"contents": []any{userContent("x")}}},
		"x-goog-api-key", "good-key"); status != 400 {
		t.Fatalf("countTokens with both: %d", status)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// Vertex AI
// ---------------------------------------------------------------------------------------------------------------

type testAccount struct {
	Email, KeyID, TokenURI string
	Key                    *rsa.PrivateKey
}

func parseAccount(t *testing.T, raw string) testAccount {
	t.Helper()
	var f struct {
		Type         string `json:"type"`
		ProjectID    string `json:"project_id"`
		PrivateKeyID string `json:"private_key_id"`
		PrivateKey   string `json:"private_key"`
		ClientEmail  string `json:"client_email"`
		TokenURI     string `json:"token_uri"`
	}
	if err := json.Unmarshal([]byte(raw), &f); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(f.PrivateKey))
	if f.Type != "service_account" || f.ProjectID == "" || block == nil || block.Type != "PRIVATE KEY" {
		t.Fatalf("service account file: %s", raw)
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return testAccount{f.ClientEmail, f.PrivateKeyID, f.TokenURI, k.(*rsa.PrivateKey)}
}

func (a testAccount) assertion(t *testing.T, key *rsa.PrivateKey, aud string, iat, exp time.Time) string {
	t.Helper()
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	input := enc(obj{"alg": "RS256", "typ": "JWT", "kid": a.KeyID}) + "." +
		enc(obj{"iss": a.Email, "scope": gcpScope, "aud": aud, "iat": iat.Unix(), "exp": exp.Unix()})
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func exchange(t *testing.T, tokenURI, assertion string) (int, map[string]any) {
	t.Helper()
	res, err := http.PostForm(tokenURI, url.Values{"grant_type": {gcpGrantType}, "assertion": {assertion}})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	return res.StatusCode, mustJSON(t, raw)
}

func TestVertexTokenEndpoint(t *testing.T) {
	s, ts := newCloudServer(t)
	acct := parseAccount(t, s.ServiceAccountJSON(ts.URL, "proj-1", "good-key"))
	if acct.Email != "good-key@proj-1.iam.gserviceaccount.com" || acct.TokenURI != ts.URL+"/token" {
		t.Fatalf("account = %+v", acct)
	}
	now := time.Now()
	status, m := exchange(t, acct.TokenURI, acct.assertion(t, acct.Key, acct.TokenURI, now, now.Add(time.Hour)))
	if status != 200 || !strings.HasPrefix(m["access_token"].(string), "ya29.mock-") || m["expires_in"].(float64) != 3600 || m["token_type"] != "Bearer" {
		t.Fatalf("token response: %d %v", status, m)
	}
	if s.TokenRequests() != 1 {
		t.Fatalf("TokenRequests = %d", s.TokenRequests())
	}
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	for name, jwt := range map[string]string{
		"wrong audience": acct.assertion(t, acct.Key, "https://oauth2.googleapis.com/token", now, now.Add(time.Hour)),
		"expired":        acct.assertion(t, acct.Key, acct.TokenURI, now.Add(-2*time.Hour), now.Add(-time.Hour)),
		"too long":       acct.assertion(t, acct.Key, acct.TokenURI, now, now.Add(2*time.Hour)),
		"bad signature":  acct.assertion(t, other, acct.TokenURI, now, now.Add(time.Hour)),
		"garbage":        "a.b",
	} {
		if status, m := exchange(t, acct.TokenURI, jwt); status != 400 || m["error"] != "invalid_grant" {
			t.Errorf("%s: %d %v", name, status, m)
		}
	}
	if s.TokenRequests() != 1 {
		t.Fatalf("rejected assertions minted tokens: %d", s.TokenRequests())
	}
	failing := parseAccount(t, s.ServiceAccountJSON(ts.URL, "proj-1", "token-fail"))
	if status, _ := exchange(t, failing.TokenURI, failing.assertion(t, failing.Key, failing.TokenURI, now, now.Add(time.Hour))); status != 500 {
		t.Fatalf("token-fail: %d", status)
	}
	s.SetTokenTTL(60)
	if _, m := exchange(t, acct.TokenURI, acct.assertion(t, acct.Key, acct.TokenURI, now, now.Add(time.Hour))); m["expires_in"].(float64) != 60 {
		t.Fatalf("SetTokenTTL: %v", m)
	}
}

func vertexToken(t *testing.T, s *Server, ts *httptest.Server, key string) string {
	t.Helper()
	acct := parseAccount(t, s.ServiceAccountJSON(ts.URL, "proj-1", key))
	now := time.Now()
	status, m := exchange(t, acct.TokenURI, acct.assertion(t, acct.Key, acct.TokenURI, now, now.Add(time.Hour)))
	if status != 200 {
		t.Fatalf("token: %d %v", status, m)
	}
	return m["access_token"].(string)
}

func TestVertexGemini(t *testing.T) {
	s, ts := newCloudServer(t)
	tok := vertexToken(t, s, ts, "good-key")
	u := ts.URL + "/v1/projects/proj-1/locations/global/publishers/google/models/gemini-2.5-flash:generateContent"
	body := obj{"contents": []any{userContent("hi")}}
	status, _, raw := postJSON(t, u, body, "Authorization", "Bearer "+tok)
	if status != 200 || firstParts(t, mustJSON(t, raw))[0].(map[string]any)["text"] != "echo: hi" {
		t.Fatalf("generateContent: %d %s", status, raw)
	}
	if s.Hits("good-key") != 1 || s.LastPath("/vertex/generateContent") != "/v1/projects/proj-1/locations/global/publishers/google/models/gemini-2.5-flash:generateContent" {
		t.Fatalf("recorded path %q", s.LastPath("/vertex/generateContent"))
	}
	for name, hdr := range map[string][]string{
		"no auth": nil, "unknown token": {"Authorization", "Bearer ya29.nope"}, "api key": {"Authorization", "Bearer " + tok, "x-goog-api-key", "good-key"},
	} {
		if status, _, raw := postJSON(t, u, body, hdr...); status != 401 || !strings.Contains(string(raw), "UNAUTHENTICATED") {
			t.Errorf("%s: %d %s", name, status, raw)
		}
	}
	// Vertex requires a role and rejects function call ids.
	if status, _, _ := postJSON(t, u, obj{"contents": []any{obj{"parts": []any{obj{"text": "hi"}}}}}, "Authorization", "Bearer "+tok); status != 400 {
		t.Errorf("missing role accepted: %d", status)
	}
	withID := obj{"tools": []any{weatherDecl}, "contents": []any{userContent("call_tool"),
		obj{"role": "model", "parts": []any{obj{"functionCall": obj{"name": "get_weather", "args": obj{}, "id": "x"}}}},
		obj{"role": "user", "parts": []any{obj{"functionResponse": obj{"name": "get_weather", "response": obj{"content": "ok"}, "id": "x"}}}}}}
	if status, _, raw := postJSON(t, u, withID, "Authorization", "Bearer "+tok); status != 400 || !strings.Contains(string(raw), `Unknown name \"id\"`) {
		t.Errorf("function call id on Vertex: %d %s", status, raw)
	}
	// stream + countTokens + predict
	su := strings.Replace(u, ":generateContent", ":streamGenerateContent?alt=sse", 1)
	if status, hdr, raw := postJSON(t, su, body, "Authorization", "Bearer "+tok); status != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "text/event-stream") || !strings.Contains(string(raw), "usageMetadata") {
		t.Errorf("stream: %d %s", status, raw)
	}
	if status, _, raw := postJSON(t, strings.Replace(u, ":generateContent", ":countTokens", 1), body, "Authorization", "Bearer "+tok); status != 200 || mustJSON(t, raw)["totalTokens"] == nil {
		t.Errorf("countTokens: %d %s", status, raw)
	}
	pu := ts.URL + "/v1/projects/proj-1/locations/us-central1/publishers/google/models/text-embedding-005:predict"
	status, _, raw = postJSON(t, pu, obj{"instances": []any{obj{"content": "a", "task_type": "RETRIEVAL_QUERY"}, obj{"content": "b"}},
		"parameters": obj{"outputDimensionality": 4}}, "Authorization", "Bearer "+tok)
	preds, _ := mustJSON(t, raw)["predictions"].([]any)
	if status != 200 || len(preds) != 2 || len(preds[0].(map[string]any)["embeddings"].(map[string]any)["values"].([]any)) != 4 {
		t.Errorf("predict: %d %s", status, raw)
	}
	// revoked and expired tokens stop working
	s.RevokeTokens()
	if status, _, _ := postJSON(t, u, body, "Authorization", "Bearer "+tok); status != 401 {
		t.Errorf("revoked token accepted: %d", status)
	}
	s.SetTokenTTL(0)
	if status, _, _ := postJSON(t, u, body, "Authorization", "Bearer "+vertexToken(t, s, ts, "good-key")); status != 401 {
		t.Errorf("expired token accepted: %d", status)
	}
	// metadata server
	s.SetTokenTTL(3600)
	req, _ := http.NewRequest("GET", ts.URL+"/computeMetadata/v1/instance/service-accounts/default/token", nil)
	res, _ := http.DefaultClient.Do(req)
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Errorf("metadata without flavor header: %d", res.StatusCode)
	}
	req.Header.Set("Metadata-Flavor", "Google")
	res, _ = http.DefaultClient.Do(req)
	mraw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	mtok, _ := mustJSON(t, mraw)["access_token"].(string)
	if status, _, _ := postJSON(t, u, body, "Authorization", "Bearer "+mtok); status != 200 || s.Hits(metadataKey) != 1 {
		t.Errorf("metadata token: %d hits=%d", status, s.Hits(metadataKey))
	}
	// failure keys answer in Google's shape
	if status, _, raw := postJSON(t, u, body, "Authorization", "Bearer "+vertexToken(t, s, ts, "fail-429")); status != 429 || !strings.Contains(string(raw), "RESOURCE_EXHAUSTED") {
		t.Errorf("fail-429: %d %s", status, raw)
	}
}

func TestVertexAnthropic(t *testing.T) {
	s, ts := newCloudServer(t)
	tok := "Bearer " + vertexToken(t, s, ts, "claude-key")
	base := ts.URL + "/v1/projects/proj-1/locations/us-east5/publishers/anthropic/models/claude-sonnet-4-5@20250929"
	body := func(kv ...any) obj {
		b := obj{"anthropic_version": vertexVersion, "max_tokens": 64, "messages": []any{obj{"role": "user", "content": "你好"}}}
		for i := 0; i+1 < len(kv); i += 2 {
			b[kv[i].(string)] = kv[i+1]
		}
		return b
	}
	status, _, raw := postJSON(t, base+":rawPredict", body(), "Authorization", tok)
	m := mustJSON(t, raw)
	if status != 200 || m["model"] != "claude-sonnet-4-5@20250929" || m["content"].([]any)[0].(map[string]any)["text"] != "echo: 你好" {
		t.Fatalf("rawPredict: %d %s", status, raw)
	}
	if _, has := s.LastBody("/vertex/rawPredict")["model"]; has {
		t.Fatal("recorded body gained a model field")
	}
	status, hdr, raw := postJSON(t, base+":streamRawPredict", body("stream", true), "Authorization", tok)
	if status != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "text/event-stream") || !strings.Contains(string(raw), "message_stop") {
		t.Fatalf("streamRawPredict: %d %s", status, raw)
	}
	for name, c := range map[string]struct {
		action string
		body   obj
	}{
		"model in body":          {":rawPredict", body("model", "claude")},
		"wrong version":          {":rawPredict", body("anthropic_version", "2023-06-01")},
		"stream on rawPredict":   {":rawPredict", body("stream", true)},
		"no stream on streamRaw": {":streamRawPredict", body()},
	} {
		if status, _, raw := postJSON(t, base+c.action, c.body, "Authorization", tok); status != 400 || !strings.Contains(string(raw), "invalid_request_error") {
			t.Errorf("%s: %d %s", name, status, raw)
		}
	}
	if status, _, _ := postJSON(t, base+":rawPredict", body()); status != 401 {
		t.Errorf("no token: %d", status)
	}
	if status, _, raw := postJSON(t, base+":rawPredict", body(), "Authorization", "Bearer "+vertexToken(t, s, ts, "fail-503")); status != 503 || !strings.Contains(string(raw), `"type":"error"`) {
		t.Errorf("fail-503: %d %s", status, raw)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// Bedrock
// ---------------------------------------------------------------------------------------------------------------

func bedrockPost(t *testing.T, ts *httptest.Server, akid, escapedPath string, body any, mutate func(*http.Request)) (int, http.Header, []byte) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req, err := http.NewRequest("POST", ts.URL+escapedPath, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if strings.HasPrefix(akid, "ASIA") {
		req.Header.Set("X-Amz-Security-Token", BedrockSessionToken(akid))
	}
	signForTest(req, raw, akid, BedrockSecret(akid), "us-east-1", "bedrock", time.Now())
	if mutate != nil {
		mutate(req)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header, out
}

func converseBody(text string, kv ...any) obj {
	b := obj{"messages": []any{obj{"role": "user", "content": []any{obj{"text": text}}}}}
	for i := 0; i+1 < len(kv); i += 2 {
		b[kv[i].(string)] = kv[i+1]
	}
	return b
}

var weatherToolConfig = obj{"tools": []any{obj{"toolSpec": obj{"name": "get_weather", "description": "weather",
	"inputSchema": obj{"json": obj{"type": "object", "properties": obj{"city": obj{"type": "string"}}}}}}}}

func TestBedrockAuth(t *testing.T) {
	s, ts := newCloudServer(t)
	path := "/model/anthropic.claude-3-5-sonnet-20240620-v1%3A0/converse"
	status, _, raw := bedrockPost(t, ts, "AKIAGOOD", path, converseBody("hi"), nil)
	if status != 200 || s.Hits("AKIAGOOD") != 1 || s.SigV4Failures() != 0 {
		t.Fatalf("signed request: %d %s", status, raw)
	}
	if s.LastPath("/bedrock/converse") != path {
		t.Fatalf("recorded path %q", s.LastPath("/bedrock/converse"))
	}
	// temporary credentials need the session token
	if status, _, raw := bedrockPost(t, ts, "ASIATEMP", path, converseBody("hi"), nil); status != 200 {
		t.Fatalf("session credentials: %d %s", status, raw)
	}
	raw0, _ := json.Marshal(converseBody("hi"))
	req, _ := http.NewRequest("POST", ts.URL+path, bytes.NewReader(raw0))
	req.Header.Set("Content-Type", "application/json")
	signForTest(req, raw0, "ASIATEMP", BedrockSecret("ASIATEMP"), "us-east-1", "bedrock", time.Now()) // no token header
	res, _ := http.DefaultClient.Do(req)
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Fatalf("ASIA key without session token: %d", res.StatusCode)
	}
	before := s.SigV4Failures()
	status, hdr, raw := bedrockPost(t, ts, "AKIAGOOD", path, converseBody("hi"), func(r *http.Request) {
		r.Header.Set("Authorization", strings.Replace(r.Header.Get("Authorization"), "Signature=", "Signature=0", 1))
	})
	if status != 403 || hdr.Get("X-Amzn-Errortype") != "InvalidSignatureException" || !strings.Contains(string(raw), "does not match") || s.SigV4Failures() != before+1 {
		t.Fatalf("bad signature: %d %s", status, raw)
	}
	status, hdr, _ = postJSON(t, ts.URL+path, converseBody("hi"))
	if status != 403 || hdr.Get("X-Amzn-Errortype") != "MissingAuthenticationTokenException" {
		t.Fatalf("no auth: %d", status)
	}
	// Bedrock API key
	if status, _, raw := postJSON(t, ts.URL+path, converseBody("hi"), "Authorization", "Bearer bedrock-api-key"); status != 200 || s.Hits("bedrock-api-key") != 1 {
		t.Fatalf("bearer: %d %s", status, raw)
	}
	// an inference-profile ARN stays one path segment
	arn := "/model/arn%3Aaws%3Abedrock%3Aus-east-1%3A123456789012%3Ainference-profile%2Fus.anthropic.claude-sonnet-4-20250514-v1%3A0/converse"
	if status, _, raw := bedrockPost(t, ts, "AKIAGOOD", arn, converseBody("hi"), nil); status != 200 {
		t.Fatalf("ARN model id: %d %s", status, raw)
	}
}

func TestBedrockConverse(t *testing.T) {
	_, ts := newCloudServer(t)
	path := "/model/us.anthropic.claude-sonnet-4-20250514-v1%3A0/converse"
	status, _, raw := bedrockPost(t, ts, "AKIAGOOD", path, converseBody("你好", "system", []any{obj{"text": "be brief"}},
		"inferenceConfig", obj{"maxTokens": 100, "temperature": 0.5}), nil)
	m := mustJSON(t, raw)
	msg := m["output"].(map[string]any)["message"].(map[string]any)
	usage := m["usage"].(map[string]any)
	if status != 200 || msg["content"].([]any)[0].(map[string]any)["text"] != "echo: 你好" || m["stopReason"] != "end_turn" ||
		usage["totalTokens"].(float64) != usage["inputTokens"].(float64)+usage["outputTokens"].(float64) {
		t.Fatalf("converse: %d %s", status, raw)
	}
	// tool round trip
	status, _, raw = bedrockPost(t, ts, "AKIAGOOD", path, converseBody("call_tool", "toolConfig", weatherToolConfig), nil)
	m = mustJSON(t, raw)
	tu := m["output"].(map[string]any)["message"].(map[string]any)["content"].([]any)[0].(map[string]any)["toolUse"].(map[string]any)
	if status != 200 || m["stopReason"] != "tool_use" || tu["toolUseId"] != "tooluse_mock1" || tu["input"].(map[string]any)["city"] != "北京" {
		t.Fatalf("tool call: %s", raw)
	}
	history := []any{
		obj{"role": "user", "content": []any{obj{"text": "call_tool"}}},
		obj{"role": "assistant", "content": []any{obj{"toolUse": tu}}},
		obj{"role": "user", "content": []any{obj{"toolResult": obj{"toolUseId": "tooluse_mock1", "content": []any{obj{"text": "晴"}}}}}},
	}
	status, _, raw = bedrockPost(t, ts, "AKIAGOOD", path, obj{"messages": history, "toolConfig": weatherToolConfig}, nil)
	if status != 200 || !strings.Contains(string(raw), "tool said: 晴") {
		t.Fatalf("tool result: %d %s", status, raw)
	}
	// reasoning + cache points
	status, _, raw = bedrockPost(t, ts, "AKIAGOOD", path, converseBody("think", "additionalModelRequestFields",
		obj{"thinking": obj{"type": "enabled", "budget_tokens": 1024}}), nil)
	rc := mustJSON(t, raw)["output"].(map[string]any)["message"].(map[string]any)["content"].([]any)[0].(map[string]any)["reasoningContent"].(map[string]any)
	if status != 200 || rc["reasoningText"].(map[string]any)["signature"] != "bedrock-sig-1" {
		t.Fatalf("reasoning: %s", raw)
	}
	cached := converseBody("hello there", "system", []any{obj{"text": "long system prompt"}, obj{"cachePoint": obj{"type": "default"}}})
	_, _, raw = bedrockPost(t, ts, "AKIAGOOD", path, cached, nil)
	u1 := mustJSON(t, raw)["usage"].(map[string]any)
	_, _, raw = bedrockPost(t, ts, "AKIAGOOD", path, cached, nil)
	u2 := mustJSON(t, raw)["usage"].(map[string]any)
	if u1["cacheWriteInputTokens"].(float64) <= 0 || u1["cacheReadInputTokens"].(float64) != 0 || u2["cacheReadInputTokens"].(float64) <= 0 || u2["cacheWriteInputTokens"].(float64) != 0 {
		t.Fatalf("cache usage: %v then %v", u1, u2)
	}

	for name, body := range map[string]obj{
		"unknown top-level":  converseBody("x", "max_tokens", 5),
		"blank text":         {"messages": []any{obj{"role": "user", "content": []any{obj{"text": " "}}}}},
		"not alternating":    {"messages": []any{obj{"role": "user", "content": []any{obj{"text": "a"}}}, obj{"role": "user", "content": []any{obj{"text": "b"}}}}},
		"starts with model":  {"messages": []any{obj{"role": "assistant", "content": []any{obj{"text": "a"}}}}},
		"system as string":   converseBody("x", "system", "be brief"),
		"bad inference key":  converseBody("x", "inferenceConfig", obj{"max_tokens": 5}),
		"tools w/o config":   {"messages": history},
		"unanswered toolUse": {"messages": append(append([]any{}, history[:2]...), obj{"role": "user", "content": []any{obj{"text": "never mind"}}}), "toolConfig": weatherToolConfig},
		"bad tool use id":    {"messages": []any{history[0], obj{"role": "assistant", "content": []any{obj{"toolUse": obj{"toolUseId": "bad id!", "name": "get_weather", "input": obj{}}}}}}, "toolConfig": weatherToolConfig},
		"bad image format":   {"messages": []any{obj{"role": "user", "content": []any{obj{"image": obj{"format": "bmp", "source": obj{"bytes": "aGk="}}}}}}},
		"bad signature": {"messages": []any{history[0], obj{"role": "assistant", "content": []any{
			obj{"reasoningContent": obj{"reasoningText": obj{"text": "t", "signature": "forged"}}}, obj{"text": "a"}}}, obj{"role": "user", "content": []any{obj{"text": "b"}}}}},
		"tool choice shape": converseBody("x", "toolConfig", obj{"tools": weatherToolConfig["tools"], "toolChoice": "auto"}),
	} {
		status, hdr, raw := bedrockPost(t, ts, "AKIAGOOD", path, body, nil)
		if status != 400 || hdr.Get("X-Amzn-Errortype") != "ValidationException" {
			t.Errorf("%s: %d %s", name, status, raw)
		}
	}
	for akid, want := range map[string]struct {
		status int
		typ    string
	}{
		"fail-500": {500, "InternalServerException"}, "fail-503": {503, "ServiceUnavailableException"}, "fail-429": {429, "ThrottlingException"},
		"fail-401": {403, "UnrecognizedClientException"}, "fail-context": {400, "ValidationException"},
	} {
		status, hdr, raw := bedrockPost(t, ts, akid, path, converseBody("x"), nil)
		if status != want.status || hdr.Get("X-Amzn-Errortype") != want.typ || mustJSON(t, raw)["message"] == nil {
			t.Errorf("%s: %d %s %s", akid, status, hdr.Get("X-Amzn-Errortype"), raw)
		}
	}
	status, _, raw = bedrockPost(t, ts, "fail-policy", path, converseBody("x"), nil)
	if status != 200 || mustJSON(t, raw)["stopReason"] != "guardrail_intervened" {
		t.Errorf("fail-policy: %d %s", status, raw)
	}
	for prefix, want := range map[string]int{"missing.": 404, "notready.": 429, "timeout.": 408} {
		if status, _, _ := bedrockPost(t, ts, "AKIAGOOD", "/model/"+prefix+"model/converse", converseBody("x"), nil); status != want {
			t.Errorf("%s: %d", prefix, status)
		}
	}
}

func TestBedrockConverseStream(t *testing.T) {
	_, ts := newCloudServer(t)
	path := "/model/anthropic.claude-3-haiku/converse-stream"
	status, hdr, raw := bedrockPost(t, ts, "AKIAGOOD", path, converseBody("stream me some text", "additionalModelRequestFields",
		obj{"thinking": obj{"type": "enabled", "budget_tokens": 1024}}), nil)
	if status != 200 || hdr.Get("Content-Type") != "application/vnd.amazon.eventstream" {
		t.Fatalf("status %d content-type %s", status, hdr.Get("Content-Type"))
	}
	var order []string
	var text, reasoning strings.Builder
	sig := ""
	var usage map[string]any
	for _, f := range decodeFrames(t, raw) {
		if f.headers[":message-type"] != "event" || f.headers[":content-type"] != "application/json" {
			t.Fatalf("headers = %v", f.headers)
		}
		order = append(order, f.headers[":event-type"])
		m := mustJSON(t, f.payload)
		if d, ok := m["delta"].(map[string]any); ok {
			if s, ok := d["text"].(string); ok {
				text.WriteString(s)
			}
			if rc, ok := d["reasoningContent"].(map[string]any); ok {
				if s, ok := rc["text"].(string); ok {
					reasoning.WriteString(s)
				}
				if s, ok := rc["signature"].(string); ok {
					sig = s
				}
			}
		}
		if f.headers[":event-type"] == "metadata" {
			usage, _ = m["usage"].(map[string]any)
		}
	}
	if order[0] != "messageStart" || order[len(order)-2] != "messageStop" || order[len(order)-1] != "metadata" ||
		text.String() != "echo: stream me some text" || reasoning.String() != "mock reasoning" || sig != "bedrock-sig-1" || usage["outputTokens"] == nil {
		t.Fatalf("events %v text %q reasoning %q", order, text.String(), reasoning.String())
	}
	for _, e := range order {
		if e == "contentBlockStart" {
			t.Fatal("text/reasoning blocks must not have a contentBlockStart event")
		}
	}

	// tool call: start event with id and name, input split in fragments
	_, _, raw = bedrockPost(t, ts, "AKIAGOOD", path, converseBody("call_tool", "toolConfig", weatherToolConfig), nil)
	var input strings.Builder
	started, stop := false, ""
	for _, f := range decodeFrames(t, raw) {
		m := mustJSON(t, f.payload)
		switch f.headers[":event-type"] {
		case "contentBlockStart":
			tu := m["start"].(map[string]any)["toolUse"].(map[string]any)
			started = tu["toolUseId"] == "tooluse_mock1" && tu["name"] == "get_weather"
		case "contentBlockDelta":
			input.WriteString(m["delta"].(map[string]any)["toolUse"].(map[string]any)["input"].(string))
		case "messageStop":
			stop, _ = m["stopReason"].(string)
		}
	}
	if !started || input.String() != `{"city":"北京"}` || stop != "tool_use" {
		t.Fatalf("tool stream: started=%v input=%q stop=%q", started, input.String(), stop)
	}

	// cut-stream: an exception frame, then a clean end of body
	_, _, raw = bedrockPost(t, ts, "cut-stream", path, converseBody("a text long enough to be split in pieces"), nil)
	frames := decodeFrames(t, raw)
	last := frames[len(frames)-1]
	if last.headers[":message-type"] != "exception" || last.headers[":exception-type"] != "modelStreamErrorException" || !strings.Contains(string(last.payload), "mock model stream error") {
		t.Fatalf("cut-stream last frame = %v %s", last.headers, last.payload)
	}
	// bad-crc: the third frame fails its message CRC
	_, _, raw = bedrockPost(t, ts, "bad-crc", path, converseBody("a text long enough to be split in pieces"), nil)
	n := 0
	for len(raw) >= 16 {
		total := int(binary.BigEndian.Uint32(raw[:4]))
		ok := crc32.ChecksumIEEE(raw[:total-4]) == binary.BigEndian.Uint32(raw[total-4:total])
		n++
		if (n == 3) == ok {
			t.Fatalf("bad-crc: frame %d crc ok=%v", n, ok)
		}
		raw = raw[total:]
	}
	// cut-conn: the body ends in the middle of a frame
	req, _ := http.NewRequest("POST", ts.URL+path, strings.NewReader(`{"messages":[{"role":"user","content":[{"text":"some text"}]}]}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer cut-conn")
	res, err := http.DefaultClient.Do(req)
	if err == nil {
		_, err = io.ReadAll(res.Body)
		res.Body.Close()
	}
	if err == nil {
		t.Fatal("cut-conn ended cleanly")
	}
	// no-usage: no metadata event
	_, _, raw = bedrockPost(t, ts, "no-usage", path, converseBody("x"), nil)
	for _, f := range decodeFrames(t, raw) {
		if f.headers[":event-type"] == "metadata" {
			t.Fatal("no-usage sent a metadata event")
		}
	}
}

func TestBedrockInvoke(t *testing.T) {
	_, ts := newCloudServer(t)
	claude := "/model/anthropic.claude-3-5-sonnet-20240620-v1%3A0"
	body := func(kv ...any) obj {
		b := obj{"anthropic_version": bedrockVersion, "max_tokens": 64, "messages": []any{obj{"role": "user", "content": "你好"}}}
		for i := 0; i+1 < len(kv); i += 2 {
			b[kv[i].(string)] = kv[i+1]
		}
		return b
	}
	status, hdr, raw := bedrockPost(t, ts, "AKIAGOOD", claude+"/invoke", body(), nil)
	m := mustJSON(t, raw)
	if status != 200 || m["content"].([]any)[0].(map[string]any)["text"] != "echo: 你好" || m["model"] != "anthropic.claude-3-5-sonnet-20240620-v1:0" ||
		hdr.Get("X-Amzn-Bedrock-Input-Token-Count") == "" || hdr.Get("X-Amzn-Bedrock-Output-Token-Count") == "" {
		t.Fatalf("invoke: %d %s", status, raw)
	}
	for name, b := range map[string]obj{
		"model in body": body("model", "x"), "stream in body": body("stream", true), "wrong version": body("anthropic_version", "2023-06-01"),
		"no max_tokens": {"anthropic_version": bedrockVersion, "messages": []any{obj{"role": "user", "content": "x"}}},
	} {
		if status, hdr, raw := bedrockPost(t, ts, "AKIAGOOD", claude+"/invoke", b, nil); status != 400 || hdr.Get("X-Amzn-Errortype") != "ValidationException" {
			t.Errorf("%s: %d %s", name, status, raw)
		}
	}

	// stream: chunk frames with base64 Anthropic events
	status, hdr, raw = bedrockPost(t, ts, "AKIAGOOD", claude+"/invoke-with-response-stream", body(), nil)
	if status != 200 || hdr.Get("Content-Type") != "application/vnd.amazon.eventstream" {
		t.Fatalf("invoke stream: %d %s", status, raw)
	}
	var types []string
	var text strings.Builder
	var metrics map[string]any
	for _, f := range decodeFrames(t, raw) {
		if f.headers[":event-type"] != "chunk" {
			t.Fatalf("event type %q", f.headers[":event-type"])
		}
		b64, _ := mustJSON(t, f.payload)["bytes"].(string)
		ev, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			t.Fatal(err)
		}
		em := mustJSON(t, ev)
		types = append(types, em["type"].(string))
		if d, ok := em["delta"].(map[string]any); ok {
			if s, ok := d["text"].(string); ok {
				text.WriteString(s)
			}
		}
		if em["type"] == "message_stop" {
			metrics, _ = em["amazon-bedrock-invocationMetrics"].(map[string]any)
		}
	}
	if types[0] != "message_start" || types[len(types)-1] != "message_stop" || text.String() != "echo: 你好" ||
		metrics["inputTokenCount"].(float64) <= 0 || metrics["outputTokenCount"].(float64) <= 0 {
		t.Fatalf("invoke stream events %v text %q metrics %v", types, text.String(), metrics)
	}

	// embeddings
	status, _, raw = bedrockPost(t, ts, "AKIAGOOD", "/model/amazon.titan-embed-text-v2%3A0/invoke", obj{"inputText": "你好", "dimensions": 256}, nil)
	m = mustJSON(t, raw)
	if status != 200 || len(m["embedding"].([]any)) != min(256, EmbeddingDim) || m["inputTextTokenCount"].(float64) <= 0 || m["embeddingsByType"] == nil {
		t.Fatalf("titan v2: %d %s", status, raw)
	}
	status, _, raw = bedrockPost(t, ts, "AKIAGOOD", "/model/amazon.titan-embed-text-v1/invoke", obj{"inputText": "你好"}, nil)
	if m = mustJSON(t, raw); status != 200 || m["embeddingsByType"] != nil || len(m["embedding"].([]any)) != EmbeddingDim {
		t.Fatalf("titan v1: %d %s", status, raw)
	}
	if status, _, _ = bedrockPost(t, ts, "AKIAGOOD", "/model/amazon.titan-embed-text-v2%3A0/invoke", obj{"input": "x"}, nil); status != 400 {
		t.Fatalf("titan with OpenAI body: %d", status)
	}
	status, _, raw = bedrockPost(t, ts, "AKIAGOOD", "/model/cohere.embed-multilingual-v3/invoke",
		obj{"texts": []any{"a", "b", "c"}, "input_type": "search_document"}, nil)
	m = mustJSON(t, raw)
	if status != 200 || len(m["embeddings"].([]any)) != 3 || m["response_type"] != "embeddings_floats" {
		t.Fatalf("cohere: %d %s", status, raw)
	}
	if status, _, _ = bedrockPost(t, ts, "AKIAGOOD", "/model/cohere.embed-multilingual-v3/invoke", obj{"texts": []any{"a"}}, nil); status != 400 {
		t.Fatalf("cohere without input_type: %d", status)
	}
	if status, _, raw = bedrockPost(t, ts, "AKIAGOOD", "/model/meta.llama3/invoke", obj{"prompt": "x"}, nil); status != 400 || !strings.Contains(string(raw), "model identifier is invalid") {
		t.Fatalf("unknown model: %d %s", status, raw)
	}
}

func TestCloudReset(t *testing.T) {
	s, ts := newCloudServer(t)
	_, _, _ = postJSON(t, ts.URL+"/v1beta/models/gemini-2.5-flash:generateContent", obj{"contents": []any{userContent("x")}}, "x-goog-api-key", "k", "Authorization", "Bearer client-key")
	if got := s.LastHeader("/gemini/generateContent").Get("Authorization"); got != "Bearer client-key" {
		t.Fatalf("recorded Authorization = %q", got)
	}
	s.ResetCloud()
	if s.LastHeader("/gemini/generateContent") != nil || s.LastQuery("/gemini/generateContent") != "" || s.TokenRequests() != 0 {
		t.Fatal("ResetCloud left state behind")
	}
}
