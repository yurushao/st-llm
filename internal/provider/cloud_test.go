package provider

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"hash/crc32"
	"io"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"stllm/internal/convert"
	"stllm/internal/core"
	"stllm/internal/mockllm"
)

// ---------------------------------------------------------------------------------------------
// SigV4: AWS's published vectors
// ---------------------------------------------------------------------------------------------

var sigV4Time = time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)

const sigV4ExampleSecret = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"

// The worked example of the Signature Version 4 documentation ("GET https://iam.amazonaws.com/?Action=ListUsers
// &Version=2010-05-08", access key AKIDEXAMPLE, 20150830T123600Z, us-east-1 / iam): canonical request, its
// hash, string to sign and signature as published.
func TestSigV4DocumentedExample(t *testing.T) {
	h := http.Header{}
	h.Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
	h.Set("X-Amz-Date", "20150830T123600Z")
	res := sigV4Compute(sigV4Input{
		Method: "GET", EscapedPath: "/", RawQuery: "Action=ListUsers&Version=2010-05-08", Host: "iam.amazonaws.com", Header: h,
		Signed: []string{"content-type", "x-amz-date"}, PayloadHash: sha256Hex(nil), Region: "us-east-1", Service: "iam", Time: sigV4Time,
	}, sigV4ExampleSecret)
	wantCanonical := "GET\n/\nAction=ListUsers&Version=2010-05-08\n" +
		"content-type:application/x-www-form-urlencoded; charset=utf-8\nhost:iam.amazonaws.com\nx-amz-date:20150830T123600Z\n\n" +
		"content-type;host;x-amz-date\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if res.CanonicalRequest != wantCanonical {
		t.Fatalf("canonical request:\n%s\nwant:\n%s", res.CanonicalRequest, wantCanonical)
	}
	wantSTS := "AWS4-HMAC-SHA256\n20150830T123600Z\n20150830/us-east-1/iam/aws4_request\nf536975d06c0309214f805bb90ccff089219ecd68b2577efef23edd43b7e1a59"
	if res.StringToSign != wantSTS {
		t.Fatalf("string to sign:\n%s\nwant:\n%s", res.StringToSign, wantSTS)
	}
	if res.Signature != "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7" {
		t.Fatalf("signature = %s", res.Signature)
	}
}

// Vectors of the aws-sig-v4-test-suite (AKIDEXAMPLE, 20150830T123600Z, us-east-1, service "service",
// host example.amazonaws.com).
func TestSigV4TestSuiteVectors(t *testing.T) {
	cases := []struct {
		name, method, path, query, body, contentType, want string
		extra                                              [][2]string
	}{
		{name: "get-vanilla", method: "GET", path: "/", want: "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"},
		{name: "post-vanilla", method: "POST", path: "/", want: "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b"},
		{name: "get-vanilla-query-order-key-case", method: "GET", path: "/", query: "Param2=value2&Param1=value1", want: "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"},
		{name: "get-vanilla-empty-query-key", method: "GET", path: "/", query: "Param1=value1", want: "a67d582fa61cc504c4bae71f336f98b97f1ea3c7a6bfe1b6e45aec72011b9aeb"},
		{name: "post-x-www-form-urlencoded", method: "POST", path: "/", body: "Param1=value1", contentType: "application/x-www-form-urlencoded",
			want: "ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a"},
		{name: "get-utf8", method: "GET", path: "/ሴ", want: "8318018e0b0f223aa2bbf98705b62bb787dc9c0e678f255a891fd03141be5d85"},
		{name: "get-header-value-trim", method: "GET", path: "/", extra: [][2]string{{"My-Header1", " value1"}, {"My-Header2", ` "a   b   c"`}},
			want: "acc3ed3afb60bb290fc8d2dd0098b9911fcaa05412b367055dee359757a9c736"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{}
			h.Set("X-Amz-Date", "20150830T123600Z")
			signed := []string{"x-amz-date"}
			if tc.contentType != "" {
				h.Set("Content-Type", tc.contentType)
				signed = append(signed, "content-type")
			}
			for _, kv := range tc.extra {
				h.Set(kv[0], kv[1])
				signed = append(signed, strings.ToLower(kv[0]))
			}
			res := sigV4Compute(sigV4Input{
				Method: tc.method, EscapedPath: tc.path, RawQuery: tc.query, Host: "example.amazonaws.com", Header: h, Signed: signed,
				PayloadHash: sha256Hex([]byte(tc.body)), Region: "us-east-1", Service: "service", Time: sigV4Time,
			}, sigV4ExampleSecret)
			if res.Signature != tc.want {
				t.Fatalf("signature = %s, want %s\ncanonical request:\n%s", res.Signature, tc.want, res.CanonicalRequest)
			}
		})
	}
}

// Bedrock model ids are percent-encoded path segments; the canonical URI encodes the path as sent once more.
func TestSigV4BedrockPathEncoding(t *testing.T) {
	dep := &core.Deployment{Provider: "bedrock", APIBase: "https://bedrock-runtime.us-east-1.amazonaws.com", Cloud: &core.CloudParams{AWSRegion: "us-east-1"}}
	target, uerr := bedrockURL(dep, "arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.anthropic.claude-sonnet-4-20250514-v1:0", "converse")
	if uerr != nil {
		t.Fatal(uerr)
	}
	want := "https://bedrock-runtime.us-east-1.amazonaws.com/model/arn%3Aaws%3Abedrock%3Aus-east-1%3A123456789012%3Ainference-profile%2Fus.anthropic.claude-sonnet-4-20250514-v1%3A0/converse"
	if target != want {
		t.Fatalf("url = %s", target)
	}
	body := []byte(`{"messages":[]}`)
	req, _ := http.NewRequest("POST", target, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "stllm/test")
	req.Header.Set("X-Amzn-Bedrock-Trace", "ENABLED")
	now := time.Date(2026, 12, 10, 1, 2, 3, 0, time.UTC)
	signAWSRequest(req, body, awsCredentials{AccessKeyID: "ASIAEXAMPLE", SecretKey: "secret", SessionToken: "tok"}, "us-east-1", "bedrock", now)
	if got := req.URL.EscapedPath(); !strings.Contains(got, "inference-profile%2Fus.anthropic") {
		t.Fatalf("the wire path lost its encoding: %s", got)
	}
	auth := req.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=ASIAEXAMPLE/20261210/us-east-1/bedrock/aws4_request, SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amzn-bedrock-trace, Signature=") {
		t.Fatalf("authorization = %s", auth)
	}
	if req.Header.Get("X-Amz-Date") != "20261210T010203Z" || req.Header.Get("X-Amz-Security-Token") != "tok" {
		t.Fatalf("headers = %v", req.Header)
	}
	h := req.Header.Clone()
	res := sigV4Compute(sigV4Input{Method: "POST", EscapedPath: req.URL.EscapedPath(), Host: "bedrock-runtime.us-east-1.amazonaws.com", Header: h,
		Signed: []string{"content-type", "x-amz-date", "x-amz-security-token", "x-amzn-bedrock-trace"}, PayloadHash: sha256Hex(body), Region: "us-east-1", Service: "bedrock", Time: now}, "secret")
	if !strings.HasPrefix(res.CanonicalRequest, "POST\n/model/arn%253Aaws%253Abedrock%253Aus-east-1%253A123456789012%253Ainference-profile%252Fus.anthropic.claude-sonnet-4-20250514-v1%253A0/converse\n\n") {
		t.Fatalf("canonical request:\n%s", res.CanonicalRequest)
	}
	if !strings.HasSuffix(auth, "Signature="+res.Signature) {
		t.Fatalf("signature mismatch between signAWSRequest and sigV4Compute")
	}
	// Permanent credentials: no stale security token is left behind.
	req.Header.Set("X-Amz-Security-Token", "stale")
	signAWSRequest(req, body, awsCredentials{AccessKeyID: "AKIAEXAMPLE", SecretKey: "secret"}, "us-east-1", "bedrock", now)
	if req.Header.Get("X-Amz-Security-Token") != "" || strings.Contains(req.Header.Get("Authorization"), "x-amz-security-token") {
		t.Fatalf("stale session token signed: %v", req.Header)
	}
}

// ---------------------------------------------------------------------------------------------
// AWS event stream
// ---------------------------------------------------------------------------------------------

func esFrame(eventType, payload string) []byte {
	return EncodeEventStreamMessage([][2]string{{":event-type", eventType}, {":content-type", "application/json"}, {":message-type", "event"}}, []byte(payload))
}

func TestEventStreamRoundTrip(t *testing.T) {
	var dec EventStreamDecoder
	want := []string{`{"role":"assistant"}`, `{"delta":{"text":"你好"},"contentBlockIndex":0}`, ``, strings.Repeat("x", 100000)}
	var all []byte
	for i, p := range want {
		all = append(all, esFrame([]string{"messageStart", "contentBlockDelta", "empty", "big"}[i], p)...)
	}
	// The fake's encoder was written independently: both encoders must agree bit for bit.
	if other := mockllm.EncodeEventStreamMessage([][2]string{{":event-type", "messageStart"}, {":content-type", "application/json"}, {":message-type", "event"}}, []byte(want[0])); !bytes.Equal(other, esFrame("messageStart", want[0])) {
		t.Fatal("the gateway's and the fake's encoders disagree")
	}
	_, _ = dec.Write(all)
	for i, p := range want {
		msg, ok, err := dec.Next()
		if err != nil || !ok {
			t.Fatalf("message %d: ok=%v err=%v", i, ok, err)
		}
		if string(msg.Payload) != p || msg.Headers[":message-type"] != "event" || msg.Headers[":content-type"] != "application/json" {
			t.Fatalf("message %d = %v %q", i, msg.Headers, msg.Payload)
		}
	}
	if _, ok, err := dec.Next(); ok || err != nil || dec.Buffered() != 0 {
		t.Fatalf("trailing state: ok=%v err=%v buffered=%d", ok, err, dec.Buffered())
	}
}

func TestEventStreamHeaderTypes(t *testing.T) {
	var hb []byte
	add := func(name string, typ byte, val []byte) {
		hb = append(hb, byte(len(name)))
		hb = append(hb, name...)
		hb = append(hb, typ)
		hb = append(hb, val...)
	}
	add("t", 0, nil)
	add("f", 1, nil)
	add("b", 2, []byte{0xff})
	add("s", 3, []byte{0xff, 0xfe})
	add("i", 4, []byte{0, 0, 1, 0})
	add("l", 5, []byte{0, 0, 0, 0, 0, 0, 0, 7})
	add("bytes", 6, []byte{0, 2, 0xde, 0xad})
	add("str", 7, []byte{0, 2, 'o', 'k'})
	add("ts", 8, []byte{0, 0, 0, 0, 0, 0, 3, 0xe8})
	add("uuid", 9, bytes.Repeat([]byte{1}, 16))
	frame := rawESFrame(hb, []byte("p"))
	var dec EventStreamDecoder
	_, _ = dec.Write(frame)
	msg, ok, err := dec.Next()
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	want := map[string]string{"t": "true", "f": "false", "b": "-1", "s": "-2", "i": "256", "l": "7", "bytes": "3q0=", "str": "ok", "ts": "1000", "uuid": "AQEBAQEBAQEBAQEBAQEBAQ=="}
	for k, v := range want {
		if msg.Headers[k] != v {
			t.Errorf("header %s = %q, want %q", k, msg.Headers[k], v)
		}
	}
	// Malformed header blocks are terminal errors, never panics.
	for _, bad := range [][]byte{{0}, {5, 'a'}, {1, 'a', 7, 0, 9, 'x'}, {1, 'a', 4, 0}, {1, 'a', 42}, {1, 'a', 9, 1, 2}} {
		var d EventStreamDecoder
		_, _ = d.Write(rawESFrame(bad, nil))
		if _, ok, err := d.Next(); ok || !errors.Is(err, errESHeaders) {
			t.Errorf("headers %v: ok=%v err=%v", bad, ok, err)
		}
	}
}

// rawESFrame frames arbitrary header bytes with valid checksums.
func rawESFrame(headers, payload []byte) []byte {
	total := esPreludeLen + len(headers) + len(payload) + 4
	out := binary.BigEndian.AppendUint32(nil, uint32(total))
	out = binary.BigEndian.AppendUint32(out, uint32(len(headers)))
	out = binary.BigEndian.AppendUint32(out, crc32.ChecksumIEEE(out))
	out = append(out, headers...)
	out = append(out, payload...)
	return binary.BigEndian.AppendUint32(out, crc32.ChecksumIEEE(out))
}

func TestEventStreamCorruption(t *testing.T) {
	good := esFrame("contentBlockDelta", `{"delta":{"text":"hello"}}`)
	flip := func(i int) []byte {
		b := append([]byte(nil), good...)
		b[i] ^= 0x40
		return b
	}
	cases := []struct {
		name string
		data []byte
		want error
	}{
		{"total length corrupted", flip(2), errESPreludeCRC},
		{"headers length corrupted", flip(6), errESPreludeCRC},
		{"prelude crc corrupted", flip(9), errESPreludeCRC},
		{"header byte corrupted", flip(15), errESMessageCRC},
		{"payload corrupted", flip(len(good) - 8), errESMessageCRC},
		{"message crc corrupted", flip(len(good) - 1), errESMessageCRC},
	}
	for _, tc := range cases {
		var dec EventStreamDecoder
		_, _ = dec.Write(tc.data)
		if _, ok, err := dec.Next(); ok || !errors.Is(err, tc.want) {
			t.Errorf("%s: ok=%v err=%v, want %v", tc.name, ok, err, tc.want)
		}
		// The error is sticky, and later input is ignored.
		_, _ = dec.Write(good)
		if _, ok, err := dec.Next(); ok || err == nil {
			t.Errorf("%s: decoder recovered after a framing error", tc.name)
		}
	}
	// Lengths that pass the prelude checksum but make no sense.
	for _, lens := range [][2]uint32{{8, 0}, {15, 0}, {esMaxMessage + 1, 0}, {64, 60}, {1 << 31, 0}, {64, esMaxHeaders + 1}} {
		pre := binary.BigEndian.AppendUint32(nil, lens[0])
		pre = binary.BigEndian.AppendUint32(pre, lens[1])
		pre = binary.BigEndian.AppendUint32(pre, crc32.ChecksumIEEE(pre))
		var dec EventStreamDecoder
		_, _ = dec.Write(pre)
		if _, ok, err := dec.Next(); ok || !errors.Is(err, errESLength) {
			t.Errorf("lengths %v: ok=%v err=%v", lens, ok, err)
		}
	}
	// Truncated input is "need more", at every cut point.
	for cut := 0; cut < len(good); cut++ {
		var dec EventStreamDecoder
		_, _ = dec.Write(good[:cut])
		if _, ok, err := dec.Next(); ok || err != nil {
			t.Fatalf("cut at %d: ok=%v err=%v", cut, ok, err)
		}
	}
}

// randChunkReader returns the data in pieces of random size.
type randChunkReader struct {
	data []byte
	rng  *rand.Rand
	max  int
}

func (c *randChunkReader) Read(p []byte) (int, error) {
	if len(c.data) == 0 {
		return 0, io.EOF
	}
	n := 1 + c.rng.Intn(c.max)
	n = min(n, len(c.data), len(p))
	copy(p, c.data[:n])
	c.data = c.data[n:]
	return n, nil
}

func (c *randChunkReader) Close() error { return nil }

func collectAll(t *testing.T, s core.Stream) ([]core.StreamEvent, error) {
	t.Helper()
	var out []core.StreamEvent
	for i := 0; i < 100000; i++ {
		ev, err := s.Recv()
		if err != nil {
			if _, again := s.Recv(); again == nil {
				t.Fatal("stream delivered an event after a terminal error")
			}
			_ = s.Close()
			if err == io.EOF {
				return out, nil
			}
			return out, err
		}
		out = append(out, ev)
	}
	t.Fatal("stream did not end")
	return nil, nil
}

func openAIChunkText(events []core.StreamEvent) string {
	var b strings.Builder
	for _, ev := range events {
		b.WriteString(convert.DeltaText(core.FormatOpenAI, ev))
	}
	return b.String()
}

var converseFrames = [][2]string{
	{"messageStart", `{"role":"assistant"}`},
	{"contentBlockDelta", `{"contentBlockIndex":0,"delta":{"text":"你好，"}}`},
	{"contentBlockDelta", `{"contentBlockIndex":0,"delta":{"text":"世界 🌏"}}`},
	{"contentBlockStop", `{"contentBlockIndex":0}`},
	{"contentBlockStart", `{"contentBlockIndex":1,"start":{"toolUse":{"toolUseId":"tooluse_1","name":"get_weather"}}}`},
	{"contentBlockDelta", `{"contentBlockIndex":1,"delta":{"toolUse":{"input":"{\"city\":"}}}`},
	{"contentBlockDelta", `{"contentBlockIndex":1,"delta":{"toolUse":{"input":"\"北京\"}"}}}`},
	{"contentBlockStop", `{"contentBlockIndex":1}`},
	{"messageStop", `{"stopReason":"tool_use"}`},
	{"metadata", `{"usage":{"inputTokens":11,"outputTokens":7,"totalTokens":18},"metrics":{"latencyMs":5}}`},
}

// A ConverseStream body cut at arbitrary byte boundaries decodes to the same OpenAI chunks as when read whole.
func TestBedrockStreamArbitraryChunking(t *testing.T) {
	var body []byte
	for _, f := range converseFrames {
		body = append(body, esFrame(f[0], f[1])...)
	}
	run := func(rd io.ReadCloser) []core.StreamEvent {
		src := newBedrockStream(rd, 0, nil, context.Background(), "bedrock", false, nil)
		evs, err := collectAll(t, convert.BedrockToOpenAIStream(src, "m", true))
		if err != nil {
			t.Fatalf("stream error: %v", err)
		}
		return evs
	}
	whole := run(io.NopCloser(bytes.NewReader(body)))
	if openAIChunkText(whole) != "你好，世界 🌏" {
		t.Fatalf("text = %q", openAIChunkText(whole))
	}
	last := string(whole[len(whole)-1].Data)
	if !strings.Contains(last, `"prompt_tokens":11`) || !strings.Contains(last, `"completion_tokens":7`) {
		t.Fatalf("usage chunk = %s", last)
	}
	var args strings.Builder
	for _, ev := range whole {
		if i := bytes.Index(ev.Data, []byte(`"arguments":"`)); i >= 0 && bytes.Contains(ev.Data, []byte("tool_calls")) {
			var c struct {
				Choices []struct {
					Delta struct {
						ToolCalls []struct {
							Function struct {
								Arguments string `json:"arguments"`
							} `json:"function"`
						} `json:"tool_calls"`
					} `json:"delta"`
				} `json:"choices"`
			}
			if err := jsonUnmarshal(ev.Data, &c); err == nil && len(c.Choices) > 0 && len(c.Choices[0].Delta.ToolCalls) > 0 {
				args.WriteString(c.Choices[0].Delta.ToolCalls[0].Function.Arguments)
			}
		}
	}
	if args.String() != `{"city":"北京"}` {
		t.Fatalf("tool arguments = %q", args.String())
	}
	rng := rand.New(rand.NewSource(7))
	for round := 0; round < 200; round++ {
		got := run(&randChunkReader{data: append([]byte(nil), body...), rng: rng, max: 1 + rng.Intn(40)})
		if len(got) != len(whole) {
			t.Fatalf("round %d: %d events, want %d", round, len(got), len(whole))
		}
		for i := range got {
			// ids and timestamps differ per stream; compare what the events carry
			if stripVolatile(got[i].Data) != stripVolatile(whole[i].Data) {
				t.Fatalf("round %d event %d:\n%s\nwant\n%s", round, i, got[i].Data, whole[i].Data)
			}
		}
	}
}

func TestBedrockStreamFailures(t *testing.T) {
	var body []byte
	for _, f := range converseFrames[:3] {
		body = append(body, esFrame(f[0], f[1])...)
	}
	// Truncated inside a frame.
	cut := append(append([]byte(nil), body...), esFrame("contentBlockDelta", `{"delta":{"text":"lost"}}`)[:20]...)
	src := newBedrockStream(io.NopCloser(bytes.NewReader(cut)), 0, nil, context.Background(), "bedrock", false, nil)
	evs, err := collectAll(t, src)
	if ce := core.AsError(err); err == nil || len(evs) != 3 || ce.Status != 502 || !ce.Upstream || !strings.Contains(ce.Message, "中断") {
		t.Fatalf("truncated stream: %d events, err %v", len(evs), err)
	}
	// Corrupted checksum.
	bad := append([]byte(nil), body...)
	bad[len(bad)-1] ^= 1
	src = newBedrockStream(io.NopCloser(bytes.NewReader(bad)), 0, nil, context.Background(), "bedrock", false, nil)
	evs, err = collectAll(t, src)
	if ce := core.AsError(err); err == nil || len(evs) != 2 || ce.Status != 502 || !strings.Contains(ce.Message, "校验失败") {
		t.Fatalf("corrupted stream: %d events, err %v", len(evs), err)
	}
	// Exception frames carry their class.
	for name, want := range map[string]struct {
		status int
		code   string
	}{
		"throttlingException":         {429, core.CodeRateLimited},
		"modelStreamErrorException":   {502, core.CodeUpstreamError},
		"internalServerException":     {500, core.CodeUpstreamError},
		"serviceUnavailableException": {503, core.CodeUpstreamError},
		"modelTimeoutException":       {504, core.CodeUpstreamTimeout},
		"validationException":         {400, core.CodeUpstreamError},
	} {
		exc := EncodeEventStreamMessage([][2]string{{":exception-type", name}, {":content-type", "application/json"}, {":message-type", "exception"}},
			[]byte(`{"message":"boom AKIASECRETSECRET"}`))
		src = newBedrockStream(io.NopCloser(bytes.NewReader(append(append([]byte(nil), body...), exc...))), 0, nil, context.Background(), "bedrock", false, []string{"AKIASECRETSECRET"})
		evs, err = collectAll(t, src)
		ce := core.AsError(err)
		if err == nil || len(evs) != 3 || ce.Status != want.status || ce.Code != want.code || !ce.Upstream || strings.Contains(ce.Message, "AKIASECRETSECRET") || !strings.Contains(ce.Message, "boom") {
			t.Errorf("%s: %d events, err %+v", name, len(evs), ce)
		}
	}
	// InvokeModelWithResponseStream: base64 chunks become the model's own events.
	chunk := EncodeEventStreamMessage([][2]string{{":event-type", "chunk"}, {":message-type", "event"}}, []byte(`{"bytes":"eyJ0eXBlIjoibWVzc2FnZV9zdG9wIn0="}`))
	junk := EncodeEventStreamMessage([][2]string{{":event-type", "chunk"}, {":message-type", "event"}}, []byte(`{"bytes":"!!!not base64"}`))
	src = newBedrockStream(io.NopCloser(bytes.NewReader(chunk)), 0, nil, context.Background(), "bedrock", true, nil)
	if evs, err = collectAll(t, src); err != nil || len(evs) != 1 || evs[0].Event != "message_stop" || string(evs[0].Data) != `{"type":"message_stop"}` {
		t.Fatalf("invoke chunk: %v %v", evs, err)
	}
	src = newBedrockStream(io.NopCloser(bytes.NewReader(junk)), 0, nil, context.Background(), "bedrock", true, nil)
	if _, err = collectAll(t, src); err == nil {
		t.Fatal("undecodable chunk accepted")
	}
	// Idle watchdog.
	pr, pw := io.Pipe()
	defer pw.Close()
	src = newBedrockStream(pr, 30*time.Millisecond, nil, context.Background(), "bedrock", false, nil)
	go func() { _, _ = pw.Write(esFrame("messageStart", `{"role":"assistant"}`)) }()
	if _, err := src.Recv(); err != nil {
		t.Fatalf("first event: %v", err)
	}
	start := time.Now()
	_, err = src.Recv()
	if ce := core.AsError(err); err == nil || ce.Code != core.CodeUpstreamTimeout || time.Since(start) > 2*time.Second {
		t.Fatalf("idle stream: err %v after %v", err, time.Since(start))
	}
}

// A Gemini SSE body cut at arbitrary byte boundaries converts to the same OpenAI chunks.
func TestGeminiStreamArbitraryChunking(t *testing.T) {
	body := "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"想一想\",\"thought\":true}]},\"index\":0}],\"usageMetadata\":{\"promptTokenCount\":9,\"totalTokenCount\":9},\"responseId\":\"r1\"}\r\n\r\n" +
		"data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"你好，\"}]},\"index\":0}]}\r\n\r\n" +
		"data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"世界 🌏\"},{\"functionCall\":{\"name\":\"get_weather\",\"args\":{\"city\":\"北京\"}},\"thoughtSignature\":\"c2ln\"}]},\"index\":0}]}\r\n\r\n" +
		"data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"\"}]},\"finishReason\":\"STOP\",\"index\":0}],\"usageMetadata\":{\"promptTokenCount\":9,\"candidatesTokenCount\":6,\"thoughtsTokenCount\":3,\"totalTokenCount\":18}}\r\n\r\n"
	run := func(rd io.ReadCloser) []core.StreamEvent {
		evs, err := collectAll(t, convert.GeminiToOpenAIStream(NewSSEStream(rd, 0, nil), "gemini-3-flash", true))
		if err != nil {
			t.Fatalf("stream error: %v", err)
		}
		return evs
	}
	whole := run(io.NopCloser(strings.NewReader(body)))
	if openAIChunkText(whole) != "你好，世界 🌏" {
		t.Fatalf("text = %q", openAIChunkText(whole))
	}
	joined := ""
	for _, ev := range whole {
		joined += string(ev.Data) + "\n"
	}
	for _, want := range []string{`"reasoning_content":"想一想"`, `"finish_reason":"tool_calls"`, `"name":"get_weather"`, `"prompt_tokens":9`, `"completion_tokens":9`, `"reasoning_tokens":3`, `"id":"chatcmpl-r1"`} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing %s in\n%s", want, joined)
		}
	}
	rng := rand.New(rand.NewSource(11))
	for round := 0; round < 200; round++ {
		got := run(&randChunkReader{data: []byte(body), rng: rng, max: 1 + rng.Intn(30)})
		if len(got) != len(whole) {
			t.Fatalf("round %d: %d events, want %d", round, len(got), len(whole))
		}
		for i := range got {
			if stripVolatile(got[i].Data) != stripVolatile(whole[i].Data) {
				t.Fatalf("round %d event %d:\n%s\nwant\n%s", round, i, got[i].Data, whole[i].Data)
			}
		}
	}
}

// ---------------------------------------------------------------------------------------------
// Google access tokens
// ---------------------------------------------------------------------------------------------

func vertexDep(up, project, creds string) *core.Deployment {
	return &core.Deployment{Provider: "vertex_ai", Format: core.FormatGemini, UpstreamModel: "gemini-2.5-flash", APIBase: up,
		Cloud: &core.CloudParams{VertexProject: project, VertexLocation: "us-central1", VertexCredentials: creds}}
}

func TestVertexTokenCacheSingleflightAndRefresh(t *testing.T) {
	mock := mockllm.New()
	up := httptest.NewServer(mock.Handler())
	defer up.Close()
	c := New(Options{})
	defer c.Close()
	// 32 concurrent first calls on a slow token endpoint: one fetch, everyone gets the token.
	slow := vertexDep(up.URL, "p", mock.ServiceAccountJSON(up.URL, "p", "token-slow"))
	var wg sync.WaitGroup
	tokens := make([]string, 32)
	for i := range tokens {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			tok, err := c.vertexToken(context.Background(), slow)
			if err != nil {
				t.Errorf("token: %v", err)
			}
			tokens[i] = tok
		}(i)
	}
	wg.Wait()
	if mock.TokenRequests() != 1 {
		t.Fatalf("minted %d tokens for 32 concurrent callers", mock.TokenRequests())
	}
	for _, tok := range tokens {
		if tok == "" || tok != tokens[0] {
			t.Fatalf("callers got different tokens: %q vs %q", tok, tokens[0])
		}
	}
	// Cached while fresh.
	if tok, err := c.vertexToken(context.Background(), slow); err != nil || tok != tokens[0] || mock.TokenRequests() != 1 {
		t.Fatalf("fresh token not reused: %q %v (%d fetches)", tok, err, mock.TokenRequests())
	}
	// A token within five minutes of its expiry is still handed out, and a refresh runs in the background.
	mock.SetTokenTTL(240)
	short := vertexDep(up.URL, "p", mock.ServiceAccountJSON(up.URL, "p", "short-lived"))
	first, err := c.vertexToken(context.Background(), short)
	if err != nil || mock.TokenRequests() != 2 {
		t.Fatalf("short-lived token: %v (%d fetches)", err, mock.TokenRequests())
	}
	start := time.Now()
	if tok, err := c.vertexToken(context.Background(), short); err != nil || tok != first || time.Since(start) > time.Second {
		t.Fatalf("token near expiry was not served from the cache: %q %v", tok, err)
	}
	deadline := time.Now().Add(5 * time.Second)
	fresh := first
	for fresh == first && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
		c.gcp.entries.Range(func(_, v any) bool {
			e := v.(*gcpTokenEntry)
			e.mu.Lock()
			if e.token != first && e.token != tokens[0] && e.token != "" {
				fresh = e.token
			}
			e.mu.Unlock()
			return true
		})
	}
	if fresh == first || mock.TokenRequests() < 3 {
		t.Fatalf("no background refresh happened (%d fetches)", mock.TokenRequests())
	}
	// A token that is already unusable when it arrives is an error, not a fetch loop.
	mock.SetTokenTTL(5)
	before := mock.TokenRequests()
	dead := vertexDep(up.URL, "p", mock.ServiceAccountJSON(up.URL, "p", "dead-on-arrival"))
	if _, err := c.vertexToken(context.Background(), dead); err == nil || mock.TokenRequests() != before+1 {
		t.Fatalf("dead-on-arrival token: err %v, %d fetches", err, mock.TokenRequests()-before)
	}
	mock.SetTokenTTL(3600)

	// A failing token endpoint: an error without key material, and fail-fast instead of hammering it.
	bad := vertexDep(up.URL, "p", mock.ServiceAccountJSON(up.URL, "p", "token-fail"))
	fails := mock.TokenRequests()
	_, err = c.vertexToken(context.Background(), bad)
	if _, again := c.vertexToken(context.Background(), bad); again == nil || mock.TokenRequests() != fails {
		t.Fatalf("failing token endpoint: second call err %v", again)
	}
	if err == nil || strings.Contains(err.Error(), "PRIVATE KEY") || strings.Contains(err.Error(), "eyJ") {
		t.Fatalf("token-fail error = %v", err)
	}
	// A cancelled caller returns promptly with a cancellation, not a provider failure.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cdep := vertexDep(up.URL, "p", mock.ServiceAccountJSON(up.URL, "p", "token-slow-3"))
	if _, err := c.vertexToken(ctx, cdep); err == nil || err.Status != StatusClientClosed {
		t.Fatalf("cancelled caller: %v", err)
	}
}

func TestVertexCredentialRules(t *testing.T) {
	c := New(Options{})
	defer c.Close()
	// No credential and not a configuration-file deployment: refused without any network call.
	dep := vertexDep("http://127.0.0.1:1", "p", "")
	if _, err := c.vertexToken(context.Background(), dep); err == nil || err.Status != 401 || !strings.Contains(err.Message, "vertex_credentials") {
		t.Fatalf("ambient credentials for an API-defined model: %v", err)
	}
	for _, doc := range []string{
		`not json`, `{}`, `{"type":"authorized_user","client_email":"a","private_key":"b"}`,
		`{"type":"service_account","client_email":"a@b","private_key":"SECRET-NOT-PEM"}`,
		`{"type":"service_account","client_email":"a@b","private_key":"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"}`,
		`{"type":"service_account","client_email":"a@b","private_key":"x","token_uri":"file:///etc/passwd"}`,
		`{"type":"service_account","client_email":"a@b","private_key":"x","token_uri":"https://user:pw@evil.example/token"}`,
	} {
		err := ValidateServiceAccount(doc)
		if err == nil {
			t.Errorf("accepted credential %q", doc)
		} else if strings.Contains(err.Error(), "SECRET-NOT-PEM") || strings.Contains(err.Error(), "AAAA") {
			t.Errorf("error echoes key material: %v", err)
		}
	}
	mock := mockllm.New()
	if err := ValidateServiceAccount(mock.ServiceAccountJSON("http://127.0.0.1:1", "p", "k")); err != nil {
		t.Fatalf("valid credential rejected: %v", err)
	}
}

// ---------------------------------------------------------------------------------------------
// Error classification
// ---------------------------------------------------------------------------------------------

func TestGoogleAndAWSErrorClassification(t *testing.T) {
	google := []struct {
		name       string
		status     int
		body       string
		wantStatus int
		wantCode   string
		retryAfter time.Duration
	}{
		{"bad key", 400, `{"error":{"code":400,"message":"API key not valid. Please pass a valid API key.","status":"INVALID_ARGUMENT","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"API_KEY_INVALID"}]}}`, 401, core.CodeInvalidAPIKey, 0},
		{"unauthenticated", 401, `{"error":{"code":401,"message":"Request had invalid authentication credentials.","status":"UNAUTHENTICATED"}}`, 401, core.CodeInvalidAPIKey, 0},
		{"quota with retry info", 429, `{"error":{"code":429,"message":"Quota exceeded","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"34s"}]}}`, 429, core.CodeRateLimited, 34 * time.Second},
		{"quota in array form", 429, `[{"error":{"code":429,"message":"Quota exceeded","status":"RESOURCE_EXHAUSTED","details":[{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"1.5s"}]}}]`, 429, core.CodeRateLimited, 1500 * time.Millisecond},
		{"context window", 400, `{"error":{"code":400,"message":"The input token count (1200000) exceeds the maximum number of tokens allowed (1048576).","status":"INVALID_ARGUMENT"}}`, 400, core.CodeContextWindow, 0},
		{"permission", 403, `{"error":{"code":403,"message":"Permission denied on resource project x.","status":"PERMISSION_DENIED"}}`, 403, core.CodePermissionDenied, 0},
		{"not found", 404, `{"error":{"code":404,"message":"models/x is not found","status":"NOT_FOUND"}}`, 404, core.CodeModelNotFound, 0},
		{"overloaded", 503, `{"error":{"code":503,"message":"The model is overloaded.","status":"UNAVAILABLE"}}`, 503, core.CodeUpstreamError, 0},
		{"deadline", 504, `{"error":{"code":504,"message":"Deadline expired","status":"DEADLINE_EXCEEDED"}}`, 504, core.CodeUpstreamTimeout, 0},
		{"plain bad request", 400, `{"error":{"code":400,"message":"Invalid JSON payload received.","status":"INVALID_ARGUMENT"}}`, 400, core.CodeUpstreamError, 0},
		{"not json", 502, `<html>bad gateway</html>`, 502, core.CodeUpstreamError, 0},
	}
	for _, tc := range google {
		ce := googleClassify(ClassifyError("gemini_native", tc.status, http.Header{}, []byte(tc.body)), tc.status, http.Header{}, []byte(tc.body))
		if ce.Status != tc.wantStatus || ce.Code != tc.wantCode || ce.RetryAfter != tc.retryAfter || !ce.Upstream {
			t.Errorf("google %s: %d %s retry %v, want %d %s retry %v", tc.name, ce.Status, ce.Code, ce.RetryAfter, tc.wantStatus, tc.wantCode, tc.retryAfter)
		}
	}
	aws := []struct {
		name, errType string
		status        int
		body          string
		wantStatus    int
		wantCode      string
	}{
		{"throttling", "ThrottlingException", 429, `{"message":"Too many requests, please wait before trying again."}`, 429, core.CodeRateLimited},
		{"throttling with uri", "ThrottlingException:http://internal.amazon.com/coral/com.amazon.bedrock/", 429, `{"message":"Too many tokens, please wait before trying again."}`, 429, core.CodeRateLimited},
		{"quota", "ServiceQuotaExceededException", 400, `{"message":"quota"}`, 429, core.CodeRateLimited},
		{"not ready", "ModelNotReadyException", 429, `{"message":"not ready"}`, 429, core.CodeRateLimited},
		{"timeout", "ModelTimeoutException", 408, `{"message":"timed out"}`, 504, core.CodeUpstreamTimeout},
		{"model error", "ModelErrorException", 424, `{"message":"model failed"}`, 502, core.CodeUpstreamError},
		{"bad signature", "InvalidSignatureException", 403, `{"message":"The request signature we calculated does not match"}`, 401, core.CodeInvalidAPIKey},
		{"unknown client", "UnrecognizedClientException", 403, `{"message":"The security token included in the request is invalid."}`, 401, core.CodeInvalidAPIKey},
		{"expired", "ExpiredTokenException", 403, `{"message":"The security token included in the request is expired"}`, 401, core.CodeInvalidAPIKey},
		{"access denied", "AccessDeniedException", 403, `{"message":"User is not authorized to perform: bedrock:InvokeModel"}`, 403, core.CodePermissionDenied},
		{"not found", "ResourceNotFoundException", 404, `{"message":"Could not resolve the foundation model"}`, 404, core.CodeModelNotFound},
		{"too long", "ValidationException", 400, `{"message":"Input is too long for requested model."}`, 400, core.CodeContextWindow},
		{"too many input tokens", "ValidationException", 400, `{"message":"Too many input tokens. Max input tokens: 200000"}`, 400, core.CodeContextWindow},
		{"plain validation", "ValidationException", 400, `{"message":"Malformed input request"}`, 400, core.CodeUpstreamError},
		{"type in body", "", 429, `{"__type":"com.amazon.coral.availability#ThrottlingException","message":"slow down"}`, 429, core.CodeRateLimited},
		{"unavailable", "ServiceUnavailableException", 503, `{"message":"busy"}`, 503, core.CodeUpstreamError},
	}
	for _, tc := range aws {
		h := http.Header{}
		if tc.errType != "" {
			h.Set("x-amzn-ErrorType", tc.errType)
		}
		ce := awsClassify("bedrock", []string{"super-secret-value"})(ClassifyError("bedrock", tc.status, h, []byte(tc.body)), tc.status, h, []byte(tc.body))
		if ce.Status != tc.wantStatus || ce.Code != tc.wantCode || !ce.Upstream {
			t.Errorf("aws %s: %d %s, want %d %s", tc.name, ce.Status, ce.Code, tc.wantStatus, tc.wantCode)
		}
	}
	h := http.Header{}
	ce := awsClassify("bedrock", []string{"super-secret-value"})(ClassifyError("bedrock", 400, h, []byte(`{"message":"bad super-secret-value here"}`)), 400, h, nil)
	if strings.Contains(ce.Message, "super-secret-value") {
		t.Fatalf("secret echoed: %s", ce.Message)
	}
}

// ---------------------------------------------------------------------------------------------
// Pass-through URL safety
// ---------------------------------------------------------------------------------------------

func TestCleanVendorPath(t *testing.T) {
	good := []string{
		"/v1beta/models/gemini-2.5-flash:generateContent", "/v1/messages", "/chat/completions",
		"/model/arn%3Aaws%3Abedrock%3Aus-east-1%3A1%3Ainference-profile%2Fus.anthropic.claude-x%3A0/converse",
		"/v1/projects/p/locations/l/publishers/google/models/m:streamGenerateContent", "/v1/files/file-..abc", "/v1/a.b/c..d",
	}
	for _, p := range good {
		if got, ok := CleanVendorPath(p); !ok || got != p {
			t.Errorf("rejected %q", p)
		}
	}
	bad := []string{
		"", "v1/messages", "/../admin", "/v1/../admin", "/v1/..", "/v1/./x", "/v1/%2e%2e/admin", "/v1/%2E%2E/admin", "/v1/.%2e/admin",
		"/v1/..%2fadmin", "/v1/x%2f..%2f..%2fadmin", "/v1/%2e%2e%2fadmin", "/v1/x%5c..%5cadmin", "/v1/x\\..\\admin",
		"/v1/%252e%252e/admin", "/v1/%252e%252e%252fadmin", "/v1/x?y=1", "/v1/x#frag", "/v1/x%00y", "/v1/x%0d%0aHost:evil", "/v1/%zz",
		"/model/..%2F..%2Fadmin/converse", "/" + strings.Repeat("a", 5000),
	}
	for _, p := range bad {
		if _, ok := CleanVendorPath(p); ok {
			t.Errorf("accepted %q", p)
		}
	}
}

func TestPassURLStaysOnTheDeploymentHost(t *testing.T) {
	cases := []struct {
		dep              *core.Deployment
		path, query, out string
	}{
		{&core.Deployment{Format: core.FormatGemini, APIBase: "https://generativelanguage.googleapis.com/v1beta", APIKey: "k"},
			"/v1beta/models/g:generateContent", "key=sk-gateway&alt=sse", "https://generativelanguage.googleapis.com/v1beta/models/g:generateContent?alt=sse"},
		{&core.Deployment{Format: core.FormatGemini, APIBase: "https://generativelanguage.googleapis.com"},
			"/v1/models/g:generateContent", "", "https://generativelanguage.googleapis.com/v1/models/g:generateContent"},
		{&core.Deployment{Format: core.FormatAnthropic, APIBase: "https://api.anthropic.com"}, "/v1/messages", "", "https://api.anthropic.com/v1/messages"},
		{&core.Deployment{Format: core.FormatAnthropic, APIBase: "https://proxy.example/anthropic/v1"}, "/v1/messages", "beta=true", "https://proxy.example/anthropic/v1/messages?beta=true"},
		{&core.Deployment{Format: core.FormatAnthropic, APIBase: "https://api.anthropic.com"}, "/messages", "", "https://api.anthropic.com/v1/messages"},
		{&core.Deployment{Format: core.FormatOpenAI, APIBase: "https://api.openai.com/v1"}, "/v1/chat/completions", "api_key=sk-x", "https://api.openai.com/v1/chat/completions"},
		{&core.Deployment{Format: core.FormatOpenAI, APIBase: "https://api.deepseek.com/v1"}, "/chat/completions", "", "https://api.deepseek.com/v1/chat/completions"},
		{&core.Deployment{Format: core.FormatAzure, APIBase: "https://r.openai.azure.com/openai/deployments/d", APIVersion: "2024-10-21"},
			"/openai/deployments/d/chat/completions", "", "https://r.openai.azure.com/openai/deployments/d/chat/completions?api-version=2024-10-21"},
		{&core.Deployment{Format: core.FormatAzure, APIBase: "https://r.openai.azure.com", APIVersion: "2024-10-21"},
			"/openai/deployments/d/chat/completions", "api-version=2025-01-01&api-key=secret", "https://r.openai.azure.com/openai/deployments/d/chat/completions?api-version=2025-01-01"},
		{&core.Deployment{Format: core.FormatBedrock, APIBase: "https://bedrock-runtime.us-east-1.amazonaws.com", Cloud: &core.CloudParams{AWSRegion: "us-east-1"}},
			"/model/a%3A0/converse", "", "https://bedrock-runtime.us-east-1.amazonaws.com/model/a%3A0/converse"},
		{&core.Deployment{Format: core.FormatGemini, APIBase: "https://us-central1-aiplatform.googleapis.com", Cloud: &core.CloudParams{VertexProject: "p", VertexLocation: "us-central1"}},
			"/v1/projects/p/locations/us-central1/publishers/google/models/g:generateContent", "", "https://us-central1-aiplatform.googleapis.com/v1/projects/p/locations/us-central1/publishers/google/models/g:generateContent"},
	}
	for _, tc := range cases {
		got, err := passURL(tc.dep, VendorOf(tc.dep), PassRequest{Path: tc.path, RawQuery: tc.query})
		if err != nil || got != tc.out {
			t.Errorf("%s %s -> %q (%v), want %q", tc.dep.APIBase, tc.path, got, err, tc.out)
		}
	}
}

// The pass-through sends the deployment's credential and none of the client's.
func TestPassthroughCredentialSwap(t *testing.T) {
	var got http.Header
	var gotURL string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, gotURL = r.Header.Clone(), r.URL.String()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer up.Close()
	c := New(Options{})
	defer c.Close()
	client := http.Header{}
	for k, v := range map[string]string{
		"Authorization": "Bearer sk-gateway-key", "X-Api-Key": "sk-gateway-key", "Api-Key": "sk-gateway-key", "X-Goog-Api-Key": "sk-gateway-key",
		"Cookie": "session=1", "X-Amz-Security-Token": "client-token", "X-Amz-Date": "20200101T000000Z", "X-Stllm-Api-Key": "sk-gateway-key",
		"X-Litellm-Api-Key": "sk-gateway-key", "X-Forwarded-For": "10.0.0.1", "Host": "evil.example", "Content-Type": "application/json",
		"Anthropic-Beta": "b1", "X-Custom": "kept", "Proxy-Authorization": "Basic abc",
	} {
		client.Set(k, v)
	}
	deps := []*core.Deployment{
		{Provider: "gemini_native", Format: core.FormatGemini, APIBase: up.URL, APIKey: "provider-key"},
		{Provider: "anthropic", Format: core.FormatAnthropic, APIBase: up.URL, APIKey: "provider-key"},
		{Provider: "openai", Format: core.FormatOpenAI, APIBase: up.URL + "/v1", APIKey: "provider-key"},
		{Provider: "azure", Format: core.FormatAzure, APIBase: up.URL, APIKey: "provider-key", APIVersion: "2024-10-21"},
		{Provider: "bedrock", Format: core.FormatBedrock, APIBase: up.URL, Cloud: &core.CloudParams{AWSRegion: "us-east-1", AWSAccessKeyID: "AKIDX", AWSSecretKey: "provider-secret"}},
	}
	for _, dep := range deps {
		got = nil
		resp, err := c.Passthrough(context.Background(), dep, PassRequest{Method: "POST", Path: "/v1/x", RawQuery: "key=sk-gateway-key&a=1", Header: client, Body: []byte(`{}`)})
		if err != nil {
			t.Fatalf("%s: %v", dep.Provider, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		for name, vs := range got {
			for _, v := range vs {
				if strings.Contains(v, "sk-gateway-key") || strings.Contains(v, "client-token") || strings.Contains(v, "session=1") || strings.Contains(v, "evil.example") {
					t.Errorf("%s: client credential forwarded in %s: %q", dep.Provider, name, v)
				}
			}
		}
		if strings.Contains(gotURL, "sk-gateway-key") || !strings.Contains(gotURL, "a=1") {
			t.Errorf("%s: upstream URL = %s", dep.Provider, gotURL)
		}
		if got.Get("X-Custom") != "kept" || got.Get("X-Forwarded-For") != "" {
			t.Errorf("%s: header filtering: %v", dep.Provider, got)
		}
		all := strings.Join([]string{got.Get("Authorization"), got.Get("X-Api-Key"), got.Get("Api-Key"), got.Get("X-Goog-Api-Key")}, "|")
		if dep.Provider == "bedrock" {
			if !strings.Contains(all, "Credential=AKIDX/") || got.Get("X-Amz-Security-Token") != "" || got.Get("X-Amz-Date") == "20200101T000000Z" {
				t.Errorf("bedrock: auth headers %v", got)
			}
		} else if !strings.Contains(all, "provider-key") {
			t.Errorf("%s: provider credential missing: %q", dep.Provider, all)
		}
	}
}

func stripVolatile(data []byte) string {
	s := string(data)
	for _, key := range []string{`"id":"`, `"created":`} {
		for {
			i := strings.Index(s, key)
			if i < 0 {
				break
			}
			j := i + len(key)
			for j < len(s) && s[j] != ',' && s[j] != '}' {
				j++
			}
			s = s[:i] + s[j:]
		}
	}
	return s
}

func jsonUnmarshal(data []byte, v any) error { return json.Unmarshal(data, v) }
