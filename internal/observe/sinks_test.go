package observe

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"stllm/internal/config"
	"stllm/internal/core"
)

func sampleLogs(n int) []core.SpendLog {
	logs := make([]core.SpendLog, n)
	for i := range logs {
		logs[i] = *mkLog("req-"+string(rune('a'+i%26))+strings.Repeat("0", 3)+itoa(i), 0.25)
	}
	return logs
}

func itoa(i int) string {
	b, _ := json.Marshal(i)
	return string(b)
}

func TestNewSinksValidation(t *testing.T) {
	for _, c := range []config.Callback{
		{Type: "kafka"},
		{Type: "webhook", URL: "ftp://x"},
		{Type: "file"},
		{Type: "langfuse", Host: "https://lf.example.com"},
	} {
		if _, err := NewSinks([]config.Callback{c}, quietLogger()); err == nil {
			t.Errorf("callback %+v: expected an error", c)
		}
	}
	sinks, err := NewSinks([]config.Callback{
		{Type: "file", Path: filepath.Join(t.TempDir(), "sub", "spend.jsonl")},
		{Type: "webhook", URL: "http://127.0.0.1:1/hook"},
		{Type: "langfuse", PublicKey: "pk", SecretKey: "sk"},
	}, nil)
	if err != nil || len(sinks) != 3 {
		t.Fatalf("sinks=%d err=%v", len(sinks), err)
	}
	names := ""
	for _, s := range sinks {
		names += s.Name() + ","
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if names != "file,webhook,langfuse," {
		t.Fatalf("names = %s", names)
	}
}

func TestWebhookSinkRetriesAndPayload(t *testing.T) {
	var calls atomic.Int32
	var mu sync.Mutex
	var got struct {
		Logs []core.SpendLog `json:"logs"`
	}
	var header, contentType string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) <= 2 {
			http.Error(w, "busy", http.StatusBadGateway)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		header, contentType = r.Header.Get("X-Token"), r.Header.Get("Content-Type")
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decode: %v", err)
		}
	}))
	defer srv.Close()

	sinks, err := NewSinks([]config.Callback{{Type: "webhook", URL: srv.URL + "/hook", Headers: map[string]string{"X-Token": "abc"}}}, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	s := sinks[0].(*webhookSink)
	s.backoff = time.Millisecond
	defer s.Close()
	if s.client.Timeout != 10*time.Second {
		t.Fatalf("timeout = %v", s.client.Timeout)
	}
	if err := s.Write(context.Background(), sampleLogs(3)); err != nil {
		t.Fatalf("write: %v", err)
	}
	if calls.Load() != 3 {
		t.Fatalf("calls = %d, want 3 (two 502 then success)", calls.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got.Logs) != 3 || got.Logs[0].RequestID == "" || got.Logs[0].Cost != 0.25 || header != "abc" ||
		!strings.HasPrefix(contentType, "application/json") {
		t.Fatalf("payload = %+v header=%q ct=%q", got, header, contentType)
	}
}

func TestWebhookSinkGivesUpAndDoesNotRetry4xx(t *testing.T) {
	var calls atomic.Int32
	status := atomic.Int32{}
	status.Store(http.StatusInternalServerError)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(int(status.Load()))
	}))
	defer srv.Close()
	s, err := newWebhookSink(config.Callback{URL: srv.URL + "/hook/0123456789abcdef0123?access_token=supersecrettoken"})
	if err != nil {
		t.Fatal(err)
	}
	s.backoff = time.Millisecond
	defer s.Close()
	err = s.Write(context.Background(), sampleLogs(1))
	if err == nil || calls.Load() != 3 {
		t.Fatalf("err=%v calls=%d, want error after 3 tries", err, calls.Load())
	}
	if strings.Contains(err.Error(), "supersecrettoken") || strings.Contains(err.Error(), "0123456789abcdef0123") {
		t.Fatalf("error leaks URL secrets: %v", err)
	}
	calls.Store(0)
	status.Store(http.StatusBadRequest)
	if err = s.Write(context.Background(), sampleLogs(1)); err == nil || calls.Load() != 1 {
		t.Fatalf("err=%v calls=%d, want a single attempt on 400", err, calls.Load())
	}
	// Network error: server gone.
	srv.Close()
	if err = s.Write(context.Background(), sampleLogs(1)); err == nil || strings.Contains(err.Error(), "supersecrettoken") {
		t.Fatalf("network error handling: %v", err)
	}
	// Cancelled context aborts promptly.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err = s.Write(ctx, sampleLogs(1)); err == nil {
		t.Fatal("expected error on cancelled context")
	}
}

func readJSONL(t *testing.T, path string) []core.SpendLog {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []core.SpendLog
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		var l core.SpendLog
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			t.Fatalf("%s: bad line %q: %v", path, sc.Text(), err)
		}
		out = append(out, l)
	}
	return out
}

func TestFileSinkAppendAndPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs", "spend.jsonl")
	s, err := newFileSink(config.Callback{Path: path}, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	if s.maxSize != 100<<20 {
		t.Fatalf("default max size = %d", s.maxSize)
	}
	if err := s.Write(context.Background(), sampleLogs(3)); err != nil {
		t.Fatal(err)
	}
	if err := s.Write(context.Background(), sampleLogs(2)); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Write(context.Background(), sampleLogs(1)); err == nil {
		t.Fatal("write after close must fail")
	}
	if got := readJSONL(t, path); len(got) != 5 || got[0].ModelGroup != "deepseek-chat" {
		t.Fatalf("lines = %d", len(got))
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("file mode = %v", info.Mode().Perm())
	}
	if dinfo, _ := os.Stat(filepath.Dir(path)); dinfo.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode = %v", dinfo.Mode().Perm())
	}
	// Reopening appends instead of truncating.
	s2, err := newFileSink(config.Callback{Path: path}, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	_ = s2.Write(context.Background(), sampleLogs(1))
	_ = s2.Close()
	if got := readJSONL(t, path); len(got) != 6 {
		t.Fatalf("lines after reopen = %d", len(got))
	}
}

func TestFileSinkRotationKeepsLastTen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "spend.jsonl")
	s, err := newFileSink(config.Callback{Path: path, MaxSizeMB: 1}, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	if s.maxSize != 1<<20 {
		t.Fatalf("max size = %d", s.maxSize)
	}
	s.maxSize = 2000 // a few records per file
	clock := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	var tick int
	s.now = func() time.Time { // two rotations share each second to exercise the collision suffix
		tick++
		return clock.Add(time.Duration(tick/2) * time.Second)
	}
	const batches, per = 40, 5
	total := 0
	for b := 0; b < batches; b++ {
		logs := sampleLogs(per)
		for i := range logs {
			logs[i].RequestID = "b" + itoa(b) + "-" + itoa(i)
		}
		if err := s.Write(context.Background(), logs); err != nil {
			t.Fatal(err)
		}
		total += per
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	re := regexp.MustCompile(`^spend\.\d{8}-\d{6}(\.\d+)?\.jsonl$`)
	rotated, suffixed := 0, 0
	var newest []core.SpendLog
	for _, e := range entries {
		info, _ := e.Info()
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %v", e.Name(), info.Mode().Perm())
		}
		if info.Size() > 2000 {
			t.Fatalf("%s is %d bytes, over the limit", e.Name(), info.Size())
		}
		if e.Name() == "spend.jsonl" {
			newest = readJSONL(t, filepath.Join(dir, e.Name()))
			continue
		}
		if !re.MatchString(e.Name()) {
			t.Fatalf("unexpected file %s", e.Name())
		}
		if strings.Count(e.Name(), ".") == 3 {
			suffixed++
		}
		rotated++
		readJSONL(t, filepath.Join(dir, e.Name())) // every line must be whole
	}
	if rotated != fileSinkKeep {
		t.Fatalf("rotated files kept = %d, want %d (entries: %v)", rotated, fileSinkKeep, entries)
	}
	if suffixed == 0 {
		t.Fatal("same-second rotations did not get a numeric suffix")
	}
	// The live file holds the most recent records.
	if len(newest) == 0 || newest[len(newest)-1].RequestID != "b39-4" {
		t.Fatalf("live file tail = %+v", newest)
	}
	// The oldest retained rotation must be newer than everything pruned: the first record overall is gone.
	for _, e := range entries {
		for _, l := range readJSONL(t, filepath.Join(dir, e.Name())) {
			if l.RequestID == "b0-0" {
				t.Fatalf("oldest record survived pruning in %s", e.Name())
			}
		}
	}
}

func TestLangfuseSinkPayload(t *testing.T) {
	var mu sync.Mutex
	var path, user, pass string
	var body map[string]any
	reject := atomic.Bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		path = r.URL.Path
		user, pass, _ = r.BasicAuth()
		raw, _ := io.ReadAll(r.Body)
		body = nil
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Errorf("bad json: %v", err)
		}
		w.WriteHeader(http.StatusMultiStatus)
		if reject.Load() {
			_, _ = w.Write([]byte(`{"successes":[],"errors":[{"id":"x","status":400,"message":"invalid body"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"successes":[{"id":"x","status":201}],"errors":[]}`))
	}))
	defer srv.Close()

	s, err := newLangfuseSink(config.Callback{Host: srv.URL + "/", PublicKey: "pk-lf-1", SecretKey: "sk-lf-2"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.backoff = time.Millisecond

	ok := *mkLog("req-ok", 0.5)
	ok.Stream, ok.TTFTMs = true, 250
	ok.RequestBody = `{"messages":[{"role":"user","content":"你好"}]}`
	ok.ResponseBody = "plain text answer"
	ok.Tags = []string{"prod"}
	bad := *mkLog("req-bad", 0)
	bad.Status, bad.HTTPStatus, bad.ErrorCode, bad.ErrorMessage = "failure", 502, core.CodeUpstreamError, "上游超时"
	if err := s.Write(context.Background(), []core.SpendLog{ok, bad}); err != nil {
		t.Fatalf("write: %v", err)
	}

	mu.Lock()
	if path != "/api/public/ingestion" || user != "pk-lf-1" || pass != "sk-lf-2" {
		t.Fatalf("path=%q user=%q pass=%q", path, user, pass)
	}
	batch, _ := body["batch"].([]any)
	mu.Unlock()
	if len(batch) != 4 {
		t.Fatalf("batch has %d events, want 4", len(batch))
	}
	ev := func(i int) (map[string]any, map[string]any) {
		e := batch[i].(map[string]any)
		return e, e["body"].(map[string]any)
	}
	ids := map[string]bool{}
	for i := range batch {
		e, _ := ev(i)
		id, _ := e["id"].(string)
		if id == "" || ids[id] {
			t.Fatalf("event id missing or duplicated: %q", id)
		}
		ids[id] = true
		if _, err := time.Parse(time.RFC3339Nano, e["timestamp"].(string)); err != nil {
			t.Fatalf("timestamp not ISO8601: %v", e["timestamp"])
		}
	}

	e0, trace := ev(0)
	if e0["type"] != "trace-create" || trace["id"] != "req-ok" || trace["name"] != "chat" || trace["userId"] != "user-1" {
		t.Fatalf("trace event = %v", e0)
	}
	e1, gen := ev(1)
	if e1["type"] != "generation-create" || gen["traceId"] != "req-ok" || gen["id"] == "req-ok" || gen["id"] == "" ||
		gen["name"] != "chat" || gen["model"] != "deepseek-chat" {
		t.Fatalf("generation event = %v", e1)
	}
	if gen["startTime"] != "2026-12-09T11:59:59.000Z" || gen["endTime"] != "2026-12-09T12:00:00.000Z" ||
		gen["completionStartTime"] != "2026-12-09T11:59:59.250Z" {
		t.Fatalf("times = %v %v %v", gen["startTime"], gen["endTime"], gen["completionStartTime"])
	}
	usage := gen["usage"].(map[string]any)
	if usage["input"] != 100.0 || usage["output"] != 20.0 || usage["total"] != 120.0 || usage["unit"] != "TOKENS" {
		t.Fatalf("usage = %v", usage)
	}
	meta := gen["metadata"].(map[string]any)
	if meta["key_alias"] != "alias" || meta["team"] != "team-a" || meta["user"] != "user-1" || meta["provider"] != "deepseek" ||
		meta["cost"] != 0.5 || meta["status"] != "success" {
		t.Fatalf("metadata = %v", meta)
	}
	if _, leaked := meta["key_hash"]; leaked {
		t.Fatal("key hash must not be sent to Langfuse")
	}
	if in, isObj := gen["input"].(map[string]any); !isObj || in["messages"] == nil {
		t.Fatalf("JSON request body should be embedded as an object: %T", gen["input"])
	}
	if gen["output"] != "plain text answer" {
		t.Fatalf("output = %v", gen["output"])
	}
	if _, has := gen["level"]; has {
		t.Fatal("successful generation must not carry a level")
	}

	_, genBad := ev(3)
	if genBad["level"] != "ERROR" || genBad["statusMessage"] != "上游超时" {
		t.Fatalf("failed generation = %v", genBad)
	}
	if _, has := genBad["input"]; has {
		t.Fatal("input must be absent when no body was stored")
	}

	// Per-event rejections in a 207 response surface as an error.
	reject.Store(true)
	if err := s.Write(context.Background(), []core.SpendLog{ok}); err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("expected rejection error, got %v", err)
	}
}

func TestLangfuseSinkAuthFailureNotRetried(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		http.Error(w, `{"message":"Invalid credentials"}`, http.StatusUnauthorized)
	}))
	defer srv.Close()
	s, _ := newLangfuseSink(config.Callback{Host: srv.URL, PublicKey: "pk", SecretKey: "sk-lf-secretsecret"})
	defer s.Close()
	err := s.Write(context.Background(), sampleLogs(2))
	if err == nil || calls.Load() != 1 || strings.Contains(err.Error(), "secretsecret") ||
		!strings.Contains(err.Error(), "legacy /api/public/ingestion") || !strings.Contains(err.Error(), "unverified") {
		t.Fatalf("err=%v calls=%d", err, calls.Load())
	}
}
