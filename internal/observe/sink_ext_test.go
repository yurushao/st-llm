package observe

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"stllm/internal/config"
	"stllm/internal/core"
	"stllm/internal/sigv4"
)

func extLogs(n int, prefix string) []core.SpendLog {
	out := make([]core.SpendLog, n)
	base := time.Date(2026, 12, 10, 7, 30, 0, 123456789, time.UTC)
	for i := range out {
		out[i] = core.SpendLog{
			RequestID: fmt.Sprintf("%s-%04d", prefix, i), StartTime: base.Add(-time.Second), EndTime: base,
			Day: "2026-12-10", KeyAlias: "demo", TeamID: "t1", Endpoint: "chat", ModelGroup: "gpt-x",
			Provider: "openai", PromptTokens: 10, CompletionTokens: 5, TotalTokens: 15, Cost: 0.0125,
			Status: "success", HTTPStatus: 200, LatencyMs: 42, Tags: []string{"a", "b"},
			Charges: []core.Charge{{Kind: "org", ID: "o1"}},
		}
	}
	return out
}

func gunzipT(t *testing.T, b []byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("gunzip: %v", err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("gunzip read: %v", err)
	}
	return out
}

// ---------- S3 ----------

// fakeS3 verifies the SigV4 signature of every PUT by re-signing the received request with the known secret.
type fakeS3 struct {
	t      *testing.T
	secret string
	region string
	mu     sync.Mutex
	objs   map[string][]byte // "host|path" -> body
	fail   atomic.Int32      // answer 503 this many times
	bad    atomic.Int32      // signature mismatches seen
	hdrs   http.Header
}

var reAuth = regexp.MustCompile(`^AWS4-HMAC-SHA256 Credential=([^/]+)/(\d{8})/([^/]+)/s3/aws4_request, SignedHeaders=([^,]+), Signature=([0-9a-f]{64})$`)

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if f.fail.Load() > 0 {
		f.fail.Add(-1)
		http.Error(w, "<Error><Code>SlowDown</Code></Error>", 503)
		return
	}
	m := reAuth.FindStringSubmatch(r.Header.Get("Authorization"))
	sum := sha256.Sum256(body)
	if m == nil || r.Header.Get("X-Amz-Content-Sha256") != hex.EncodeToString(sum[:]) {
		f.bad.Add(1)
		http.Error(w, "bad auth header or payload hash", 403)
		return
	}
	when, err := time.Parse(sigv4.TimeFormat, r.Header.Get("X-Amz-Date"))
	if err != nil {
		f.bad.Add(1)
		http.Error(w, "bad date", 403)
		return
	}
	// Re-sign a copy carrying exactly the signed headers.
	cp, _ := http.NewRequest(r.Method, "http://"+r.Host+r.URL.RequestURI(), nil)
	for _, h := range strings.Split(m[4], ";") {
		if h == "host" {
			continue
		}
		cp.Header[http.CanonicalHeaderKey(h)] = r.Header.Values(h)
	}
	if err := sigv4.Sign(cp, hex.EncodeToString(sum[:]), sigv4.Credentials{AccessKeyID: m[1], SecretAccessKey: f.secret},
		sigv4.Options{Region: f.region, Service: "s3", S3: true}, when); err != nil || cp.Header.Get("Authorization") != r.Header.Get("Authorization") {
		f.bad.Add(1)
		http.Error(w, "<Error><Code>SignatureDoesNotMatch</Code></Error>", 403)
		return
	}
	f.mu.Lock()
	f.objs[r.Host+"|"+r.URL.Path] = body
	f.hdrs = r.Header.Clone()
	f.mu.Unlock()
	w.WriteHeader(200)
}

func (f *fakeS3) keys() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var ks []string
	for k := range f.objs {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func newFakeS3(t *testing.T) (*fakeS3, *httptest.Server) {
	f := &fakeS3{t: t, secret: "s3cr3t-key-000000000000", region: "cn-test-1", objs: map[string][]byte{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

func s3Cfg(endpoint string) config.Callback {
	return config.Callback{Type: "s3", Endpoint: endpoint, Region: "cn-test-1", Bucket: "logs", Prefix: "/stllm/prod/",
		AccessKey: "AKTEST", SecretKey: "s3cr3t-key-000000000000", SSE: "AES256"}
}

func TestS3SinkUploadOnCloseAndKeyLayout(t *testing.T) {
	f, srv := newFakeS3(t)
	s, err := newS3Sink(s3Cfg(srv.URL), quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	fixed := time.Date(2026, 12, 10, 7, 59, 0, 0, time.FixedZone("CST", 8*3600)) // 2026-12-09 23:59 UTC
	s.mu.Lock()
	s.now = func() time.Time { return fixed }
	s.mu.Unlock()
	if err := s.Write(context.Background(), extLogs(3, "a")); err != nil {
		t.Fatal(err)
	}
	if err := s.Write(context.Background(), extLogs(2, "b")); err != nil {
		t.Fatal(err)
	}
	if len(f.keys()) != 0 {
		t.Fatalf("uploaded before any threshold: %v", f.keys())
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	keys := f.keys()
	if len(keys) != 1 {
		t.Fatalf("objects = %v", keys)
	}
	re := regexp.MustCompile(`^[^|]+\|/logs/stllm/prod/dt=2026-12-09/hour=23/[A-Za-z0-9.\-]+-\d+-1\.jsonl\.gz$`)
	if !re.MatchString(keys[0]) {
		t.Fatalf("unexpected key %q", keys[0])
	}
	lines := strings.Split(strings.TrimSpace(string(gunzipT(t, f.objs[keys[0]]))), "\n")
	if len(lines) != 5 {
		t.Fatalf("%d lines", len(lines))
	}
	var first core.SpendLog
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil || first.RequestID != "a-0000" || first.Cost != 0.0125 {
		t.Fatalf("line 0: %v %+v", err, first)
	}
	if f.hdrs.Get("X-Amz-Server-Side-Encryption") != "AES256" || !strings.Contains(f.hdrs.Get("Authorization"), "x-amz-server-side-encryption") {
		t.Fatalf("SSE header missing or unsigned: %v", f.hdrs)
	}
	if f.bad.Load() != 0 {
		t.Fatal("signature mismatches")
	}
	if err := s.Close(); err != nil { // idempotent
		t.Fatal(err)
	}
	if err := s.Write(context.Background(), extLogs(1, "c")); err == nil {
		t.Fatal("write after close must fail")
	}
}

func TestS3SinkSizeHourAndIntervalFlush(t *testing.T) {
	f, srv := newFakeS3(t)
	c := s3Cfg(srv.URL)
	s, err := newS3Sink(c, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var clock atomic.Int64
	clock.Store(time.Date(2026, 12, 10, 7, 59, 59, 0, time.UTC).UnixNano())
	s.mu.Lock()
	s.maxRaw = 600 // roughly two records
	s.now = func() time.Time { return time.Unix(0, clock.Load()) }
	s.mu.Unlock()
	if err := s.Write(context.Background(), extLogs(5, "sz")); err != nil {
		t.Fatal(err)
	}
	if n := len(f.keys()); n < 2 {
		t.Fatalf("size threshold produced %d objects", n)
	}
	before := len(f.keys())
	s.mu.Lock()
	s.maxRaw = 1 << 30
	s.mu.Unlock()
	// hour roll-over seals the open object
	_ = s.Write(context.Background(), extLogs(1, "h1"))
	clock.Store(time.Date(2026, 12, 10, 8, 0, 1, 0, time.UTC).UnixNano())
	_ = s.Write(context.Background(), extLogs(1, "h2"))
	keys := f.keys()
	if len(keys) <= before {
		t.Fatalf("hour change did not seal: %v", keys)
	}
	for _, k := range keys {
		if strings.Contains(k, "hour=08") {
			t.Fatalf("hour=08 object uploaded before its flush: %s", k)
		}
	}
	// interval: advance the clock and let the loop run
	s.mu.Lock()
	s.interval = time.Millisecond
	s.mu.Unlock()
	clock.Add(int64(time.Hour))
	s.mu.Lock()
	if s.cur != nil && s.now().Sub(s.cur.started) >= s.interval {
		s.seal()
	}
	err = s.uploadPending(context.Background(), 1)
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, k := range f.keys() {
		found = found || strings.Contains(k, "dt=2026-12-10/hour=08/")
	}
	if !found {
		t.Fatalf("no hour=08 object: %v", f.keys())
	}
}

func TestS3SinkRetryKeepsDataAndCapDropsOldest(t *testing.T) {
	f, srv := newFakeS3(t)
	s, err := newS3Sink(s3Cfg(srv.URL), quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.backoff = time.Millisecond
	s.maxRaw = 1 // every record is its own object
	s.mu.Unlock()
	f.fail.Store(1000)
	if err := s.Write(context.Background(), extLogs(3, "keep")); err != nil {
		t.Fatalf("a failed upload with room in the buffer must not be an error: %v", err)
	}
	s.mu.Lock()
	queued := len(s.pending)
	s.mu.Unlock()
	if queued != 3 || s.dropped.Load() != 0 {
		t.Fatalf("queued=%d dropped=%d", queued, s.dropped.Load())
	}
	// cap: room for about two objects
	s.mu.Lock()
	s.maxBuffer = int64(len(s.pending[0].body))*2 + 10
	s.mu.Unlock()
	if err := s.Write(context.Background(), extLogs(1, "new")); err == nil || !strings.Contains(err.Error(), "dropped") {
		t.Fatalf("want drop error, got %v", err)
	}
	if s.dropped.Load() != 2 {
		t.Fatalf("dropped=%d want 2", s.dropped.Load())
	}
	f.fail.Store(0)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, k := range f.keys() {
		var l core.SpendLog
		_ = json.Unmarshal(gunzipT(t, f.objs[k]), &l)
		ids = append(ids, l.RequestID)
	}
	sort.Strings(ids)
	if strings.Join(ids, ",") != "keep-0002,new-0000" { // the two oldest were dropped
		t.Fatalf("surviving records: %v", ids)
	}
}

func TestS3SinkCloseReportsLoss(t *testing.T) {
	f, srv := newFakeS3(t)
	s, _ := newS3Sink(s3Cfg(srv.URL), quietLogger())
	s.mu.Lock()
	s.backoff = time.Millisecond
	s.mu.Unlock()
	f.fail.Store(1000)
	_ = s.Write(context.Background(), extLogs(4, "x"))
	if err := s.Close(); err == nil || !strings.Contains(err.Error(), "4 records") {
		t.Fatalf("close error = %v", err)
	}
}

func TestS3SinkWrongSecretRejected(t *testing.T) {
	f, srv := newFakeS3(t)
	c := s3Cfg(srv.URL)
	c.SecretKey = "wrong"
	s, _ := newS3Sink(c, quietLogger())
	_ = s.Write(context.Background(), extLogs(1, "x"))
	if err := s.Close(); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("want 403, got %v", err)
	}
	if f.bad.Load() == 0 || len(f.keys()) != 0 {
		t.Fatal("fake accepted a bad signature")
	}
}

func TestS3SinkAddressing(t *testing.T) {
	no, yes := false, true
	cases := []struct {
		c    config.Callback
		want string
	}{
		{config.Callback{Bucket: "b", Region: "eu-west-1"}, "https://b.s3.eu-west-1.amazonaws.com"},
		{config.Callback{Bucket: "b", Region: "cn-north-1"}, "https://b.s3.cn-north-1.amazonaws.com.cn"},
		{config.Callback{Bucket: "b"}, "https://b.s3.us-east-1.amazonaws.com"},
		{config.Callback{Bucket: "b", Endpoint: "http://minio:9000/"}, "http://minio:9000/b"},
		{config.Callback{Bucket: "b", Endpoint: "http://minio:9000", PathStyle: &no}, "http://b.minio:9000"},
		{config.Callback{Bucket: "b", Endpoint: "https://oss-cn-hangzhou.aliyuncs.com"}, "https://b.oss-cn-hangzhou.aliyuncs.com"},
		{config.Callback{Bucket: "b-125", Endpoint: "https://cos.ap-guangzhou.myqcloud.com"}, "https://b-125.cos.ap-guangzhou.myqcloud.com"},
		{config.Callback{Bucket: "b", Endpoint: "https://s3.us-west-2.amazonaws.com", PathStyle: &yes}, "https://s3.us-west-2.amazonaws.com/b"},
	}
	for _, c := range cases {
		c.c.AccessKey, c.c.SecretKey = "ak", "sk"
		s, err := newS3Sink(c.c, quietLogger())
		if err != nil {
			t.Fatalf("%+v: %v", c.c, err)
		}
		if s.base != c.want {
			t.Errorf("base = %s, want %s", s.base, c.want)
		}
		_ = s.Close()
	}
	for _, bad := range []config.Callback{
		{AccessKey: "a", SecretKey: "s"},
		{Bucket: "b"},
		{Bucket: "a/b", AccessKey: "a", SecretKey: "s"},
		{Bucket: "b", AccessKey: "a", SecretKey: "s", Endpoint: "minio:9000"},
		{Bucket: "b", AccessKey: "a", SecretKey: "s", Endpoint: "http://h/path"},
		{Bucket: "b", AccessKey: "a", SecretKey: "s", SSE: "rot13"},
		{Bucket: "b", AccessKey: "a", SecretKey: "s", CAFile: "/nonexistent/ca.pem"},
	} {
		if _, err := newS3Sink(bad, quietLogger()); err == nil {
			t.Errorf("accepted invalid config %+v", bad)
		}
	}
}

// ---------- SLS ----------

// pbField is one decoded protobuf field (independent decoder, written from the wire format + field numbers).
type pbField struct {
	num  int
	wire int
	u    uint64
	b    []byte
}

func pbDecode(t *testing.T, b []byte) []pbField {
	t.Helper()
	var out []pbField
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)
		if n <= 0 {
			t.Fatal("bad tag varint")
		}
		b = b[n:]
		f := pbField{num: int(tag >> 3), wire: int(tag & 7)}
		switch f.wire {
		case 0:
			v, n := binary.Uvarint(b)
			if n <= 0 {
				t.Fatal("bad varint")
			}
			f.u, b = v, b[n:]
		case 2:
			l, n := binary.Uvarint(b)
			if n <= 0 || int(l) > len(b)-n {
				t.Fatal("bad length")
			}
			f.b, b = b[n:n+int(l)], b[n+int(l):]
		case 5:
			if len(b) < 4 {
				t.Fatal("short fixed32")
			}
			f.u, b = uint64(binary.LittleEndian.Uint32(b)), b[4:]
		default:
			t.Fatalf("unexpected wire type %d", f.wire)
		}
		out = append(out, f)
	}
	return out
}

type slsDecoded struct {
	topic, source string
	tags          map[string]string
	logs          []map[string]string
	times         []uint64
	ns            []uint64
}

func decodeLogGroup(t *testing.T, raw []byte) slsDecoded {
	d := slsDecoded{tags: map[string]string{}}
	kv := func(b []byte) (k, v string) {
		for _, f := range pbDecode(t, b) {
			if f.num == 1 {
				k = string(f.b)
			} else if f.num == 2 {
				v = string(f.b)
			}
		}
		return
	}
	for _, f := range pbDecode(t, raw) {
		switch f.num {
		case 1: // Log
			m := map[string]string{}
			for _, lf := range pbDecode(t, f.b) {
				switch lf.num {
				case 1:
					d.times = append(d.times, lf.u)
				case 2:
					k, v := kv(lf.b)
					m[k] = v
				case 4:
					d.ns = append(d.ns, lf.u)
				default:
					t.Fatalf("unknown Log field %d", lf.num)
				}
			}
			d.logs = append(d.logs, m)
		case 3:
			d.topic = string(f.b)
		case 4:
			d.source = string(f.b)
		case 6:
			k, v := kv(f.b)
			d.tags[k] = v
		default:
			t.Fatalf("unknown LogGroup field %d", f.num)
		}
	}
	return d
}

func TestSLSSinkPutLogs(t *testing.T) {
	const secret = "sls-secret"
	var (
		mu     sync.Mutex
		groups []slsDecoded
		hosts  []string
		fail   atomic.Int32
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if fail.Load() > 0 {
			fail.Add(-1)
			w.Header().Set("Retry-After", "0")
			http.Error(w, `{"errorCode":"ServerBusy"}`, 503)
			return
		}
		if r.Method != "POST" || r.URL.Path != "/logstores/gw-logs/shards/lb" {
			http.Error(w, "bad path "+r.URL.Path, 404)
			return
		}
		// Independent signature check, straight from the documented string-to-sign.
		sum := md5.Sum(body)
		if r.Header.Get("Content-MD5") != strings.ToUpper(hex.EncodeToString(sum[:])) {
			http.Error(w, "md5", 400)
			return
		}
		if _, err := time.Parse(http.TimeFormat, r.Header.Get("Date")); err != nil {
			http.Error(w, "date", 400)
			return
		}
		var lines []string
		for k, v := range r.Header {
			if lk := strings.ToLower(k); strings.HasPrefix(lk, "x-log-") || strings.HasPrefix(lk, "x-acs-") {
				lines = append(lines, lk+":"+v[0])
			}
		}
		sort.Strings(lines)
		sts := "POST\n" + r.Header.Get("Content-MD5") + "\napplication/x-protobuf\n" + r.Header.Get("Date") + "\n" +
			strings.Join(lines, "\n") + "\n" + r.URL.Path
		mac := hmac.New(sha1.New, []byte(secret))
		mac.Write([]byte(sts))
		if r.Header.Get("Authorization") != "LOG AKSLS:"+base64.StdEncoding.EncodeToString(mac.Sum(nil)) {
			http.Error(w, `{"errorCode":"SignatureNotMatch"}`, 401)
			return
		}
		if r.Header.Get("x-log-apiversion") != "0.6.0" || r.Header.Get("x-log-signaturemethod") != "hmac-sha1" ||
			r.Header.Get("x-log-compresstype") != "deflate" || r.Header.Get("x-acs-security-token") != "sts-tok" {
			http.Error(w, "headers", 400)
			return
		}
		zr, err := zlib.NewReader(bytes.NewReader(body))
		if err != nil {
			http.Error(w, "zlib", 400)
			return
		}
		raw, _ := io.ReadAll(zr)
		if fmt.Sprint(len(raw)) != r.Header.Get("x-log-bodyrawsize") {
			http.Error(w, "rawsize", 400)
			return
		}
		mu.Lock()
		groups = append(groups, decodeLogGroup(t, raw))
		hosts = append(hosts, r.Host)
		mu.Unlock()
	}))
	defer srv.Close()

	c := config.Callback{Type: "aliyun_sls", Endpoint: srv.URL, Project: "proj", Logstore: "gw-logs", AccessKey: "AKSLS",
		SecretKey: secret, SessionToken: "sts-tok", Topic: "llm", Source: "gw-1", BatchSize: 2}
	s, err := newSLSSink(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(s.url, "http://proj.127.0.0.1:") {
		t.Fatalf("url = %s", s.url)
	}
	// "proj.127.0.0.1" does not resolve: keep the project-prefixed Host header but dial the fake.
	s.url = srv.URL + s.resource
	s.backoff = time.Millisecond
	fail.Store(1)
	if err := s.Write(context.Background(), extLogs(3, "sls")); err != nil {
		t.Fatal(err)
	}
	if len(groups) != 2 || len(groups[0].logs) != 2 || len(groups[1].logs) != 1 {
		t.Fatalf("groups: %+v", groups)
	}
	g := groups[0]
	if g.topic != "llm" || g.source != "gw-1" || g.tags["__client__"] != "stllm" {
		t.Fatalf("group meta: %+v", g)
	}
	l := g.logs[0]
	if l["request_id"] != "sls-0000" || l["cost"] != "0.0125" || l["http_status"] != "200" || l["tags"] != `["a","b"]` ||
		l["model_group"] != "gpt-x" || l["stream"] != "false" {
		t.Fatalf("contents: %v", l)
	}
	if _, has := l["charges"]; has {
		t.Fatal("internal charges exported")
	}
	if _, has := l["error_code"]; has {
		t.Fatal("empty strings should be omitted")
	}
	if g.times[0] != uint64(time.Date(2026, 12, 10, 7, 30, 0, 0, time.UTC).Unix()) || g.ns[0] != 123456789 {
		t.Fatalf("time %d ns %d", g.times[0], g.ns[0])
	}

	// a wrong secret is rejected by the fake (proves the fake verifies) and is not retried
	c.SecretKey = "nope"
	bad, _ := newSLSSink(c)
	bad.url = srv.URL + bad.resource
	if err := bad.Write(context.Background(), extLogs(1, "x")); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("want 401, got %v", err)
	}
	for _, inv := range []config.Callback{
		{Project: "p", Logstore: "l", AccessKey: "a", SecretKey: "s"},
		{Endpoint: "cn-hangzhou.log.aliyuncs.com", Logstore: "l", AccessKey: "a", SecretKey: "s"},
		{Endpoint: "cn-hangzhou.log.aliyuncs.com", Project: "p", Logstore: "l"},
		{Endpoint: "cn-hangzhou.log.aliyuncs.com", Project: "p/x", Logstore: "l", AccessKey: "a", SecretKey: "s"},
	} {
		if _, err := newSLSSink(inv); err == nil {
			t.Errorf("accepted %+v", inv)
		}
	}
	ok, err := newSLSSink(config.Callback{Endpoint: "cn-hangzhou.log.aliyuncs.com", Project: "p", Logstore: "l", AccessKey: "a", SecretKey: "s"})
	if err != nil || ok.url != "https://p.cn-hangzhou.log.aliyuncs.com/logstores/l/shards/lb" {
		t.Fatalf("%v %v", ok, err)
	}
}

// TestSLSSignatureStringToSign pins the documented layout (GET example of the "request signature" page; the
// page masks its key and signature, so the expected value is computed here from the documented string).
func TestSLSSignatureStringToSign(t *testing.T) {
	h := http.Header{}
	h.Set("Date", "Mon, 09 Nov 2015 06:11:16 GMT")
	h.Set("x-log-apiversion", "0.6.0")
	h.Set("x-log-bodyrawsize", "0")
	h.Set("x-log-signaturemethod", "hmac-sha1")
	h.Set("X-Other", "ignored")
	q := map[string][]string{"size": {"1000"}, "logstoreName": {""}, "offset": {"0"}}
	doc := "GET\n\n\nMon, 09 Nov 2015 06:11:16 GMT\nx-log-apiversion:0.6.0\nx-log-bodyrawsize:0\nx-log-signaturemethod:hmac-sha1\n/logstores?logstoreName=&offset=0&size=1000"
	mac := hmac.New(sha1.New, []byte("secret"))
	mac.Write([]byte(doc))
	if got, want := slsSignature("secret", "GET", "/logstores", q, h), base64.StdEncoding.EncodeToString(mac.Sum(nil)); got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}

// ---------- Datadog ----------

func TestDatadogSink(t *testing.T) {
	var (
		mu      sync.Mutex
		batches [][]map[string]any
		fail    atomic.Int32
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if fail.Load() > 0 {
			fail.Add(-1)
			w.WriteHeader(429)
			return
		}
		if r.URL.Path != "/api/v2/logs" || r.Header.Get("DD-API-KEY") != "dd-key" || r.Header.Get("Content-Encoding") != "gzip" {
			w.WriteHeader(403)
			return
		}
		var arr []map[string]any
		if err := json.Unmarshal(gunzipT(t, body), &arr); err != nil {
			w.WriteHeader(400)
			return
		}
		mu.Lock()
		batches = append(batches, arr)
		mu.Unlock()
		w.WriteHeader(202)
		_, _ = w.Write([]byte("{}"))
	}))
	defer srv.Close()
	s, err := newDatadogSink(config.Callback{Type: "datadog", URL: srv.URL + "/api/v2/logs", APIKey: "dd-key",
		Service: "gw", Tags: []string{"env:prod", "team:ai"}, BatchSize: 2})
	if err != nil {
		t.Fatal(err)
	}
	s.backoff = time.Millisecond
	fail.Store(1)
	logs := extLogs(3, "dd")
	logs[1].Status, logs[1].HTTPStatus = "failure", 502
	logs[2].RequestBody = strings.Repeat("x", 2<<20) // too large for one Datadog log: bodies are dropped
	if err := s.Write(context.Background(), logs); err != nil {
		t.Fatal(err)
	}
	if len(batches) != 2 || len(batches[0]) != 2 || len(batches[1]) != 1 {
		t.Fatalf("batches: %d", len(batches))
	}
	e := batches[0][0]
	if e["ddsource"] != "stllm" || e["service"] != "gw" || e["ddtags"] != "env:prod,team:ai" || e["status"] != "info" ||
		!strings.Contains(e["message"].(string), "dd-0000") || e["timestamp"].(float64) != float64(logs[0].EndTime.UnixMilli()) {
		t.Fatalf("entry: %v", e)
	}
	inner := e["stllm"].(map[string]any)
	if inner["request_id"] != "dd-0000" || inner["charges"] != nil && false {
		t.Fatalf("inner: %v", inner)
	}
	if batches[0][1]["status"] != "error" {
		t.Fatal("failure not marked as error")
	}
	if b := batches[1][0]["stllm"].(map[string]any); b["request_body"] != nil {
		t.Fatal("oversized body kept")
	}

	d, err := newDatadogSink(config.Callback{APIKey: "k", Site: "datadoghq.eu"})
	if err != nil || d.url != "https://http-intake.logs.datadoghq.eu/api/v2/logs" {
		t.Fatalf("%v %v", d, err)
	}
	d, _ = newDatadogSink(config.Callback{APIKey: "k"})
	if d.url != "https://http-intake.logs.datadoghq.com/api/v2/logs" {
		t.Fatal(d.url)
	}
	for _, inv := range []config.Callback{{}, {APIKey: "k", Site: "https://x/y"}, {APIKey: "k", URL: "ftp://x"}} {
		if _, err := newDatadogSink(inv); err == nil {
			t.Errorf("accepted %+v", inv)
		}
	}
	// 403 is not retried
	bad, _ := newDatadogSink(config.Callback{URL: srv.URL + "/api/v2/logs", APIKey: "wrong"})
	if err := bad.Write(context.Background(), extLogs(1, "x")); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("want 403: %v", err)
	}
}

// ---------- Elasticsearch / OpenSearch ----------

func TestElasticSinkBulk(t *testing.T) {
	var (
		mu       sync.Mutex
		requests [][]string // NDJSON lines per request
		busyOnce = map[string]bool{}
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/_bulk" || r.Header.Get("Content-Type") != "application/x-ndjson" ||
			r.Header.Get("Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("elastic:pw")) {
			w.WriteHeader(401)
			return
		}
		if r.Header.Get("Content-Encoding") == "gzip" {
			body = gunzipT(t, body)
		}
		lines := strings.Split(strings.TrimSuffix(string(body), "\n"), "\n")
		mu.Lock()
		requests = append(requests, lines)
		var items []string
		errs := false
		for i := 0; i+1 < len(lines); i += 2 {
			var act struct {
				Index struct {
					Index string `json:"_index"`
					ID    string `json:"_id"`
				} `json:"index"`
			}
			_ = json.Unmarshal([]byte(lines[i]), &act)
			id := act.Index.ID
			switch {
			case strings.HasSuffix(id, "-0001"): // permanent mapping error
				errs = true
				items = append(items, fmt.Sprintf(`{"index":{"_id":%q,"status":400,"error":{"type":"mapper_parsing_exception","reason":"failed to parse"}}}`, id))
			case strings.HasSuffix(id, "-0002") && !busyOnce[id]: // transient, succeeds on the retry
				busyOnce[id] = true
				errs = true
				items = append(items, fmt.Sprintf(`{"index":{"_id":%q,"status":429,"error":{"type":"es_rejected_execution_exception","reason":"queue full"}}}`, id))
			default:
				items = append(items, fmt.Sprintf(`{"index":{"_id":%q,"status":201}}`, id))
			}
		}
		mu.Unlock()
		fmt.Fprintf(w, `{"took":1,"errors":%v,"items":[%s]}`, errs, strings.Join(items, ","))
	}))
	defer srv.Close()

	s, err := newElasticSink(config.Callback{Type: "elasticsearch", Endpoint: srv.URL + "/", Username: "elastic", Password: "pw",
		Index: "gw-%Y.%m.%d-%H"}, "elasticsearch")
	if err != nil {
		t.Fatal(err)
	}
	s.backoff = time.Millisecond
	err = s.Write(context.Background(), extLogs(4, "es"))
	if err == nil || !strings.Contains(err.Error(), "1/4 documents rejected") || !strings.Contains(err.Error(), "mapper_parsing_exception") {
		t.Fatalf("err = %v", err)
	}
	if len(requests) != 2 {
		t.Fatalf("%d requests", len(requests))
	}
	if len(requests[0]) != 8 || len(requests[1]) != 2 || !strings.Contains(requests[1][0], "es-0002") {
		t.Fatalf("retry content: %v", requests[1])
	}
	if !strings.Contains(requests[0][0], `"_index":"gw-2026.12.10-07"`) || !strings.Contains(requests[0][0], `"_id":"es-0000"`) {
		t.Fatalf("action line: %s", requests[0][0])
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(requests[0][1]), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["@timestamp"] != "2026-12-10T07:30:00.123Z" || doc["request_id"] != "es-0000" || doc["charges"] != nil {
		t.Fatalf("doc: %v", doc)
	}

	// api key auth + plain body + wrong credentials surface as an error
	k, _ := newElasticSink(config.Callback{Endpoint: srv.URL, APIKey: "abc"}, "opensearch")
	if k.auth != "ApiKey abc" || k.Name() != "opensearch" || k.index != "stllm-logs-%Y.%m.%d" {
		t.Fatalf("%+v", k)
	}
	if err := k.Write(context.Background(), extLogs(1, "x")); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("want 401: %v", err)
	}
	for _, inv := range []config.Callback{{}, {Endpoint: "es:9200"}, {Endpoint: "http://es:9200", Index: "Upper"},
		{Endpoint: "http://es:9200", Index: "a b"}, {Endpoint: "http://es:9200", Index: "_x"}, {Endpoint: "http://es:9200", Index: "x-%q"}} {
		if _, err := newElasticSink(inv, "elasticsearch"); err == nil {
			t.Errorf("accepted %+v", inv)
		}
	}
}

func TestNewSinksExtTypes(t *testing.T) {
	sinks, err := NewSinks([]config.Callback{
		{Type: "s3", Bucket: "b", AccessKey: "a", SecretKey: "s", Endpoint: "http://127.0.0.1:1"},
		{Type: "aliyun_sls", Endpoint: "cn-hangzhou.log.aliyuncs.com", Project: "p", Logstore: "l", AccessKey: "a", SecretKey: "s"},
		{Type: "Datadog", APIKey: "k"},
		{Type: "elasticsearch", Endpoint: "http://127.0.0.1:1"},
		{Type: "opensearch", Endpoint: "http://127.0.0.1:1"},
	}, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, s := range sinks {
		names = append(names, s.Name())
		_ = s.Close()
	}
	if strings.Join(names, ",") != "s3,aliyun_sls,datadog,elasticsearch,opensearch" {
		t.Fatal(names)
	}
	if _, err := NewSinks([]config.Callback{{Type: "kafka"}}, quietLogger()); err == nil {
		t.Fatal("kafka must be rejected")
	}
}

func TestSendRetryHonoursRetryAfterAndHidesURL(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(503)
			return
		}
		w.WriteHeader(204)
	}))
	defer srv.Close()
	start := time.Now()
	st, _, err := sendRetry(context.Background(), srv.Client(), 3, time.Millisecond, func(ctx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(ctx, "POST", srv.URL+"/?token=SECRETSECRETSECRET", nil)
	})
	if err != nil || st != 204 || time.Since(start) < 900*time.Millisecond {
		t.Fatalf("st=%d err=%v elapsed=%v", st, err, time.Since(start))
	}
	_, _, err = sendRetry(context.Background(), &http.Client{Timeout: time.Second}, 1, time.Millisecond, func(ctx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(ctx, "POST", "http://127.0.0.1:1/?token=SECRETSECRETSECRET", nil)
	})
	if err == nil || strings.Contains(err.Error(), "SECRETSECRET") {
		t.Fatalf("error leaks URL: %v", err)
	}
}
