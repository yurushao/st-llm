package observe

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"stllm/internal/core"
)

// fakeStore implements the WriteSpend part of core.Store. Like the real store it is atomic per call and
// idempotent on RequestID: a delta is applied iff its RequestID is empty or its row was newly inserted by this call.
type fakeStore struct {
	core.Store // nil: any other method panics, the recorder must not call them

	mu         sync.Mutex
	rows       map[string]core.SpendLog
	spend      float64
	dupes      int
	calls      int
	batchSizes []int
	deltaErr   string

	fail       atomic.Bool   // reject before doing anything
	commitFail atomic.Int32  // commit, then report an error (ambiguous failure) this many times
	hang       atomic.Bool   // block until ctx is done
	gate       chan struct{} // when non-nil every call waits for a token
	delay      atomic.Int64  // nanoseconds slept per call (slow store)
	discard    bool          // benchmark mode: count only
	count      atomic.Int64
}

func newFakeStore() *fakeStore { return &fakeStore{rows: map[string]core.SpendLog{}} }

func (s *fakeStore) WriteSpend(ctx context.Context, logs []core.SpendLog, deltas []core.SpendDelta) error {
	if s.gate != nil {
		select {
		case <-s.gate:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if d := s.delay.Load(); d > 0 {
		time.Sleep(time.Duration(d))
	}
	if s.hang.Load() {
		<-ctx.Done()
		return ctx.Err()
	}
	if s.fail.Load() {
		return errors.New("store down: dial tcp postgres://admin:hunter2@db:5432 refused")
	}
	if s.discard {
		s.count.Add(int64(len(logs)))
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	s.batchSizes = append(s.batchSizes, len(logs))
	// The deltas must be exactly one per log with Cost > 0.
	var want []core.SpendDelta
	for _, l := range logs {
		if l.Cost > 0 {
			want = append(want, core.SpendDelta{RequestID: l.RequestID, KeyHash: l.KeyHash, TeamID: l.TeamID, UserID: l.UserID, Cost: l.Cost, At: l.EndTime})
		}
	}
	if len(want) != len(deltas) {
		s.deltaErr = fmt.Sprintf("got %d deltas, want %d", len(deltas), len(want))
	} else {
		for i := range want {
			if want[i].RequestID != deltas[i].RequestID || want[i].KeyHash != deltas[i].KeyHash || want[i].TeamID != deltas[i].TeamID || want[i].UserID != deltas[i].UserID ||
				want[i].Cost != deltas[i].Cost || !want[i].At.Equal(deltas[i].At) {
				s.deltaErr = fmt.Sprintf("delta %d mismatch: %+v vs %+v", i, deltas[i], want[i])
			}
		}
	}
	inserted := make(map[string]bool, len(logs))
	for _, l := range logs {
		if _, ok := s.rows[l.RequestID]; ok {
			s.dupes++
			continue
		}
		s.rows[l.RequestID] = l
		inserted[l.RequestID] = true
	}
	for _, d := range deltas {
		if d.RequestID == "" || inserted[d.RequestID] {
			s.spend += d.Cost
		}
	}
	if s.commitFail.Load() > 0 {
		s.commitFail.Add(-1)
		return errors.New("commit acknowledged late: connection reset")
	}
	return nil
}

func (s *fakeStore) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.rows)
}

func (s *fakeStore) snapshot() (rows int, spend float64, dupes int, sizes []int, deltaErr string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.rows), s.spend, s.dupes, append([]int(nil), s.batchSizes...), s.deltaErr
}

// captureSink records everything it is given.
type captureSink struct {
	name   string
	mu     sync.Mutex
	ids    map[string]int
	closed atomic.Bool
	block  bool // Write blocks until its ctx is done
	fail   bool
}

func newCaptureSink(name string) *captureSink { return &captureSink{name: name, ids: map[string]int{}} }

func (c *captureSink) Name() string { return c.name }
func (c *captureSink) Write(ctx context.Context, logs []core.SpendLog) error {
	if c.block {
		<-ctx.Done()
		return ctx.Err()
	}
	if c.fail {
		return errors.New("sink broken")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, l := range logs {
		c.ids[l.RequestID]++
	}
	return nil
}
func (c *captureSink) Close() error { c.closed.Store(true); return nil }
func (c *captureSink) unique() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.ids)
}

func quietLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func mkLog(id string, cost float64) *core.SpendLog {
	end := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	return &core.SpendLog{
		RequestID: id, StartTime: end.Add(-time.Second), EndTime: end, Day: "2026-12-09",
		KeyHash: "kh-" + id[:1], KeyAlias: "alias", TeamID: "team-a", UserID: "user-1",
		Endpoint: core.EndpointChat, ModelGroup: "deepseek-chat", DeploymentID: "d1", Provider: "deepseek",
		UpstreamModel: "deepseek-chat", PromptTokens: 100, CompletionTokens: 20, TotalTokens: 120,
		Cost: cost, Status: "success", HTTPStatus: 200, LatencyMs: 1000,
	}
}

func waitFor(t testing.TB, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// checkNoLeak fails the test if goroutines started after base are still running.
func checkNoLeak(t testing.TB, base int) {
	t.Helper()
	var n int
	for i := 0; i < 200; i++ {
		if n = runtime.NumGoroutine(); n <= base {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	buf := make([]byte, 1<<16)
	t.Fatalf("goroutine leak: %d running, baseline %d\n%s", n, base, buf[:runtime.Stack(buf, true)])
}

func closeRec(t testing.TB, r *Recorder) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return r.Close(ctx)
}

func spoolFiles(t testing.TB, dir string) []os.DirEntry {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

func TestRecorderBatchingAndCloseFlush(t *testing.T) {
	base := runtime.NumGoroutine()
	st := newFakeStore()
	sink := newCaptureSink("cap")
	r := NewRecorder(st, RecorderOptions{BatchSize: 10, MaxBatchSize: 10, FlushInterval: time.Hour, Sinks: []Sink{sink}, Logger: quietLogger()})
	for i := 0; i < 25; i++ {
		cost := 0.5
		if i%5 == 0 {
			cost = 0 // no delta expected for free requests
		}
		r.Record(mkLog(fmt.Sprintf("a%03d", i), cost))
	}
	waitFor(t, "two full batches", func() bool { return st.len() == 20 })
	time.Sleep(30 * time.Millisecond)
	if n := st.len(); n != 20 {
		t.Fatalf("partial batch flushed before interval/close: %d rows", n)
	}
	if err := closeRec(t, r); err != nil {
		t.Fatalf("close: %v", err)
	}
	rows, spend, dupes, sizes, derr := st.snapshot()
	if rows != 25 || dupes != 0 || derr != "" {
		t.Fatalf("rows=%d dupes=%d deltaErr=%q", rows, dupes, derr)
	}
	if fmt.Sprint(sizes) != "[10 10 5]" {
		t.Fatalf("batch sizes = %v", sizes)
	}
	if math.Abs(spend-10) > 1e-9 { // 20 paid requests * 0.5
		t.Fatalf("spend = %v", spend)
	}
	stats := r.Stats()
	if stats.Written != 25 || stats.Dropped != 0 || stats.Spooled != 0 || stats.Queued != 0 || stats.LastFlush.IsZero() {
		t.Fatalf("stats = %+v", stats)
	}
	if sink.unique() != 25 || !sink.closed.Load() {
		t.Fatalf("sink got %d, closed=%v", sink.unique(), sink.closed.Load())
	}
	// Record after Close is a counted no-op; Close is idempotent.
	r.Record(mkLog("late", 1))
	if got := r.Stats().Dropped; got != 1 {
		t.Fatalf("dropped after close = %d", got)
	}
	if st.len() != 25 {
		t.Fatal("record after close reached the store")
	}
	if err := closeRec(t, r); err != nil {
		t.Fatalf("second close: %v", err)
	}
	checkNoLeak(t, base)
}

func TestRecorderFlushInterval(t *testing.T) {
	st := newFakeStore()
	r := NewRecorder(st, RecorderOptions{BatchSize: 1000, FlushInterval: 20 * time.Millisecond, Logger: quietLogger()})
	defer closeRec(t, r)
	for i := 0; i < 3; i++ {
		r.Record(mkLog(fmt.Sprintf("f%d", i), 1))
	}
	waitFor(t, "interval flush", func() bool { return st.len() == 3 })
	if _, _, _, sizes, _ := st.snapshot(); len(sizes) > 3 || len(sizes) == 0 {
		t.Fatalf("sizes = %v", sizes)
	}
}

func TestRecorderOutageSpoolReplayExactlyOnce(t *testing.T) {
	base := runtime.NumGoroutine()
	dir := filepath.Join(t.TempDir(), "spool")
	st := newFakeStore()
	st.fail.Store(true)
	sink := newCaptureSink("cap")
	met := NewMetrics()
	r := NewRecorder(st, RecorderOptions{
		BatchSize: 50, FlushInterval: 10 * time.Millisecond, SpoolDir: dir, ReplayInterval: 20 * time.Millisecond,
		Sinks: []Sink{sink}, Logger: quietLogger(), Metrics: met,
	})
	const n = 500
	for i := 0; i < n; i++ {
		r.Record(mkLog(fmt.Sprintf("o%04d", i), 1))
	}
	waitFor(t, "everything spooled", func() bool { return r.Stats().Spooled == n })
	if st.len() != 0 {
		t.Fatal("store got rows while down")
	}
	stats := r.Stats()
	if stats.SpoolFiles == 0 || stats.SpoolBytes == 0 || stats.LastError == "" {
		t.Fatalf("stats during outage = %+v", stats)
	}
	if want := "hunter2"; containsStr(stats.LastError, want) {
		t.Fatalf("last error leaks credentials: %s", stats.LastError)
	}
	// Permissions: dir 0700, files 0600.
	if info, err := os.Stat(dir); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("spool dir mode = %v, err=%v", info.Mode().Perm(), err)
	}
	files := spoolFiles(t, dir)
	if len(files) == 0 {
		t.Fatal("no spool files")
	}
	for _, f := range files {
		info, _ := f.Info()
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("spool file %s mode = %v", f.Name(), info.Mode().Perm())
		}
	}

	// Store recovers, but the first replay calls commit and still report an error: replay must stay exact.
	st.commitFail.Store(2)
	st.fail.Store(false)
	waitFor(t, "replay", func() bool { return st.len() == n && len(spoolFiles(t, dir)) == 0 })
	// New traffic flows directly again.
	r.Record(mkLog("after", 1))
	waitFor(t, "direct write after recovery", func() bool { return st.len() == n+1 })
	if err := closeRec(t, r); err != nil {
		t.Fatalf("close: %v", err)
	}
	rows, spend, _, _, derr := st.snapshot()
	if rows != n+1 || spend != float64(n+1) || derr != "" {
		t.Fatalf("rows=%d spend=%v deltaErr=%q", rows, spend, derr)
	}
	stats = r.Stats()
	if stats.Replayed < n || stats.Dropped != 0 || stats.SpoolFiles != 0 || stats.Written != 1 {
		t.Fatalf("stats after replay = %+v", stats)
	}
	// Batches that failed at the store were already delivered to the sinks; replay must not deliver them again.
	sink.mu.Lock()
	for id, c := range sink.ids {
		if c != 1 {
			t.Fatalf("sink saw %s %d times", id, c)
		}
	}
	sink.mu.Unlock()
	if sink.unique() != n+1 {
		t.Fatalf("sink unique = %d", sink.unique())
	}
	checkNoLeak(t, base)
}

func containsStr(s, sub string) bool { return strings.Contains(s, sub) }

func TestRecorderCloseDeadlineSpoolsThenRestartReplays(t *testing.T) {
	base := runtime.NumGoroutine()
	dir := t.TempDir()
	st := newFakeStore()
	st.hang.Store(true) // store accepts the call and never answers
	r := NewRecorder(st, RecorderOptions{BatchSize: 20, FlushInterval: time.Hour, SpoolDir: dir, Logger: quietLogger()})
	const n = 130
	for i := 0; i < n; i++ {
		r.Record(mkLog(fmt.Sprintf("c%04d", i), 2))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	start := time.Now()
	err := r.Close(ctx)
	cancel()
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("close err = %v, want deadline exceeded", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("close took %v", d)
	}
	stats := r.Stats()
	if stats.Spooled != n || stats.Dropped != 0 || stats.Written != 0 {
		t.Fatalf("stats = %+v", stats)
	}
	checkNoLeak(t, base)

	// Next process start: the spool is replayed immediately.
	st.hang.Store(false)
	r2 := NewRecorder(st, RecorderOptions{SpoolDir: dir, ReplayInterval: time.Hour, Logger: quietLogger()})
	waitFor(t, "startup replay", func() bool { return st.len() == n })
	if err := closeRec(t, r2); err != nil {
		t.Fatal(err)
	}
	rows, spend, dupes, _, _ := st.snapshot()
	if rows != n || spend != 2*n || dupes != 0 {
		t.Fatalf("rows=%d spend=%v dupes=%d", rows, spend, dupes)
	}
	if got := r2.Stats(); got.Replayed != n || got.SpoolFiles != 0 {
		t.Fatalf("stats = %+v", got)
	}
	if len(spoolFiles(t, dir)) != 0 {
		t.Fatal("spool files left after replay")
	}
	checkNoLeak(t, base)
}

func TestRecorderQueueOverflowGoesToSpool(t *testing.T) {
	base := runtime.NumGoroutine()
	dir := t.TempDir()
	st := newFakeStore()
	st.gate = make(chan struct{}) // writer blocks inside the store
	sink := newCaptureSink("cap")
	r := NewRecorder(st, RecorderOptions{
		QueueSize: 4, BatchSize: 2, FlushInterval: 5 * time.Millisecond, SpoolDir: dir,
		ReplayInterval: 15 * time.Millisecond, Sinks: []Sink{sink}, Logger: quietLogger(),
	})
	const n = 60
	for i := 0; i < n; i++ {
		r.Record(mkLog(fmt.Sprintf("q%04d", i), 1))
	}
	// Overflow is spooled by the background goroutine, not by Record itself.
	waitFor(t, "overflow spooled", func() bool { return r.Stats().Spooled >= n-10 })
	stats := r.Stats()
	if stats.Dropped != 0 {
		t.Fatalf("overflow dropped: %+v", stats)
	}
	close(st.gate) // store becomes fast
	waitFor(t, "all rows", func() bool { return st.len() == n })
	waitFor(t, "sinks see overflow records after replay", func() bool { return sink.unique() == n })
	if err := closeRec(t, r); err != nil {
		t.Fatal(err)
	}
	rows, spend, _, _, _ := st.snapshot()
	stats = r.Stats()
	if rows != n || spend != n || stats.Dropped != 0 || stats.Written+stats.Replayed != n {
		t.Fatalf("rows=%d spend=%v stats=%+v", rows, spend, stats)
	}
	checkNoLeak(t, base)
}

func TestRecorderQueueOverflowWithoutSpoolDropsAfterWait(t *testing.T) {
	base := runtime.NumGoroutine()
	st := newFakeStore()
	st.gate = make(chan struct{})
	met := NewMetrics()
	r := NewRecorder(st, RecorderOptions{QueueSize: 2, BatchSize: 1, FlushInterval: time.Hour, Logger: quietLogger(), Metrics: met})
	// 1 record is held by the writer (blocked in the store), 2 fit the queue, the rest must be dropped.
	r.Record(mkLog("n0", 1))
	waitFor(t, "writer picked first record", func() bool { return r.Stats().Queued == 0 })
	r.Record(mkLog("n1", 1))
	r.Record(mkLog("n2", 1))
	start := time.Now()
	r.Record(mkLog("n3", 1))
	if d := time.Since(start); d < recordBlockWait-100*time.Millisecond || d > recordBlockWait+3*time.Second {
		t.Fatalf("Record blocked for %v, want about %v", d, recordBlockWait)
	}
	r.Record(mkLog("n4", 1))
	if got := r.Stats().Dropped; got != 2 {
		t.Fatalf("dropped = %d, want 2", got)
	}
	close(st.gate)
	if err := closeRec(t, r); err != nil {
		t.Fatal(err)
	}
	stats := r.Stats()
	if st.len() != 3 || stats.Written != 3 || stats.Dropped != 2 {
		t.Fatalf("rows=%d stats=%+v", st.len(), stats)
	}
	if body := scrape(t, met); !containsStr(body, `stllm_recorder_records_total{kind="dropped"} 2`) ||
		!containsStr(body, `stllm_recorder_records_total{kind="written"} 3`) {
		t.Fatalf("metrics missing recorder counters:\n%s", grepLines(body, "stllm_recorder"))
	}
	checkNoLeak(t, base)
}

func TestRecorderNoSpoolRetriesUntilStoreRecovers(t *testing.T) {
	st := newFakeStore()
	st.fail.Store(true)
	r := NewRecorder(st, RecorderOptions{BatchSize: 5, FlushInterval: 5 * time.Millisecond, Logger: quietLogger()})
	for i := 0; i < 10; i++ {
		r.Record(mkLog(fmt.Sprintf("r%d", i), 1))
	}
	time.Sleep(300 * time.Millisecond) // well past the quick retries
	if got := r.Stats(); got.Dropped != 0 || got.Written != 0 {
		t.Fatalf("stats during outage = %+v", got)
	}
	st.fail.Store(false)
	waitFor(t, "recovery", func() bool { return st.len() == 10 })
	if err := closeRec(t, r); err != nil {
		t.Fatal(err)
	}
}

func TestRecorderNoSpoolCloseDeadlineDropsAndReports(t *testing.T) {
	base := runtime.NumGoroutine()
	st := newFakeStore()
	st.fail.Store(true)
	r := NewRecorder(st, RecorderOptions{BatchSize: 5, FlushInterval: time.Hour, Logger: quietLogger()})
	for i := 0; i < 7; i++ {
		r.Record(mkLog(fmt.Sprintf("d%d", i), 1))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	err := r.Close(ctx)
	if err == nil {
		t.Fatal("close must report lost records")
	}
	if got := r.Stats(); got.Dropped != 7 || got.Written != 0 {
		t.Fatalf("stats = %+v", got)
	}
	checkNoLeak(t, base)
}

func TestRecorderSlowAndFailingSinksAreIsolated(t *testing.T) {
	base := runtime.NumGoroutine()
	st := newFakeStore()
	slow := newCaptureSink("slow")
	slow.block = true
	broken := newCaptureSink("broken")
	broken.fail = true
	good := newCaptureSink("good")
	r := NewRecorder(st, RecorderOptions{
		BatchSize: 10, FlushInterval: 5 * time.Millisecond, SinkQueueSize: 16,
		Sinks: []Sink{slow, broken, good}, Logger: quietLogger(),
	})
	const n = 1000
	start := time.Now()
	for i := 0; i < n; i++ {
		r.Record(mkLog(fmt.Sprintf("s%04d", i), 1))
		if i%10 == 9 {
			time.Sleep(time.Millisecond) // paced so the healthy sinks keep up; the blocked one cannot
		}
	}
	waitFor(t, "store despite slow sink", func() bool { return st.len() == n })
	waitFor(t, "good sink despite slow sink", func() bool { return good.unique() == n })
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("pipeline stalled by sink: %v", d)
	}
	waitFor(t, "broken sink errors counted", func() bool { return r.Stats().SinkErrors > 0 })
	if stats := r.Stats(); stats.SinkDropped == 0 {
		t.Fatalf("slow sink overflow not counted: %+v", stats)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start = time.Now()
	_ = r.Close(ctx)
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("close blocked by slow sink for %v", d)
	}
	if !slow.closed.Load() || !good.closed.Load() || !broken.closed.Load() {
		t.Fatal("sinks not closed")
	}
	if got := r.Stats(); got.Dropped != 0 || got.Written != n {
		t.Fatalf("store path affected by sinks: %+v", got)
	}
	checkNoLeak(t, base)
}

func TestRecorderSpoolDiskBudget(t *testing.T) {
	dir := t.TempDir()
	st := newFakeStore()
	st.fail.Store(true)
	const budget = 64 << 10
	r := NewRecorder(st, RecorderOptions{
		BatchSize: 10, MaxBatchSize: 10, FlushInterval: 2 * time.Millisecond, SpoolDir: dir, SpoolMaxBytes: budget,
		ReplayInterval: time.Hour, Logger: quietLogger(),
	})
	body := make([]byte, 2048)
	for i := range body {
		body[i] = 'x'
	}
	const n = 300 // ~700 KiB, far beyond the budget
	for i := 0; i < n; i++ {
		l := mkLog(fmt.Sprintf("b%04d", i), 1)
		l.RequestBody = string(body)
		r.Record(l)
	}
	waitFor(t, "all records accounted", func() bool { s := r.Stats(); return s.Spooled == n })
	stats := r.Stats()
	if stats.Dropped == 0 {
		t.Fatalf("nothing evicted: %+v", stats)
	}
	if stats.SpoolBytes > budget+40<<10 { // may exceed by at most the batch that triggered the check
		t.Fatalf("spool uses %d bytes with budget %d", stats.SpoolBytes, budget)
	}
	var onDisk int64
	for _, f := range spoolFiles(t, dir) {
		info, _ := f.Info()
		onDisk += info.Size()
	}
	if onDisk != stats.SpoolBytes {
		t.Fatalf("accounting drift: disk=%d stats=%d", onDisk, stats.SpoolBytes)
	}
	// Whatever survived is replayed, and survived + evicted == total.
	st.fail.Store(false)
	r.replayOnce(false)
	_ = closeRec(t, r)
	if got := int64(st.len()) + r.Stats().Dropped; got != n {
		t.Fatalf("rows(%d)+dropped(%d) != %d", st.len(), r.Stats().Dropped, n)
	}
}

func TestSpoolSkipsCorruptLines(t *testing.T) {
	dir := t.TempDir()
	sp, err := openSpool(dir, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := sp.Append(spoolBatch, []core.SpendLog{*mkLog("ok1", 1), *mkLog("ok2", 1)}); err != nil {
		t.Fatal(err)
	}
	names := sp.Sealed(true)
	if len(names) != 1 {
		t.Fatalf("segments = %v", names)
	}
	// Simulate a torn write at the end of the segment.
	f, _ := os.OpenFile(filepath.Join(dir, names[0]), os.O_WRONLY|os.O_APPEND, 0)
	_, _ = f.WriteString(`{"request_id":"torn","cos`)
	f.Close()
	logs, corrupt, ok, err := sp.Read(names[0])
	if err != nil || !ok || len(logs) != 2 || corrupt != 1 {
		t.Fatalf("logs=%d corrupt=%d ok=%v err=%v", len(logs), corrupt, ok, err)
	}
	sp.Close()
	// Reopen: existing segments are picked up and sized.
	sp2, err := openSpool(dir, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if files, bytes := sp2.Pending(); files != 1 || bytes == 0 {
		t.Fatalf("pending after reopen = %d files, %d bytes", files, bytes)
	}
}

func hammer(t *testing.T, opts RecorderOptions, mustBeLossless bool) {
	base := runtime.NumGoroutine()
	const workers, per = 32, 5000
	const total = workers * per
	st := newFakeStore()
	opts.Logger = quietLogger()
	r := NewRecorder(st, opts)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < per; i++ {
				r.Record(mkLog(fmt.Sprintf("%02d-%05d", w, i), 1))
			}
		}(w)
	}
	wg.Wait()
	if mustBeLossless {
		// Overflow records sit in the spool until the replayer picks them up.
		waitFor(t, "all rows in store", func() bool { return st.len() == total })
	}
	if err := closeRec(t, r); err != nil && mustBeLossless {
		t.Fatalf("close: %v", err)
	}
	rows, spend, _, _, derr := st.snapshot()
	stats := r.Stats()
	t.Logf("rows=%d written=%d spooled=%d replayed=%d dropped=%d", rows, stats.Written, stats.Spooled, stats.Replayed, stats.Dropped)
	if derr != "" {
		t.Fatal(derr)
	}
	if spend != float64(rows) {
		t.Fatalf("spend %v != rows %d", spend, rows)
	}
	if mustBeLossless {
		if rows != total || stats.Dropped != 0 || stats.Written+stats.Replayed != total || stats.Spooled != stats.Replayed {
			t.Fatalf("rows=%d stats=%+v", rows, stats)
		}
	} else if int64(rows)+stats.Dropped != total || stats.Written != int64(rows) {
		t.Fatalf("rows(%d)+dropped(%d) != %d (written=%d)", rows, stats.Dropped, total, stats.Written)
	}
	checkNoLeak(t, base)
}

func TestRecorderConcurrentHammer(t *testing.T) {
	t.Run("default queue with spool", func(t *testing.T) {
		hammer(t, RecorderOptions{SpoolDir: t.TempDir(), ReplayInterval: 20 * time.Millisecond}, true)
	})
	t.Run("tiny queue forces spool overflow", func(t *testing.T) {
		hammer(t, RecorderOptions{QueueSize: 64, BatchSize: 32, SpoolDir: t.TempDir(), ReplayInterval: 20 * time.Millisecond}, true)
	})
	t.Run("no spool accounts for every record", func(t *testing.T) {
		hammer(t, RecorderOptions{QueueSize: 256}, false)
	})
}

// BenchmarkRecord measures the request-path cost of Record with a store that keeps up.
func BenchmarkRecord(b *testing.B) {
	st := newFakeStore()
	st.discard = true
	r := NewRecorder(st, RecorderOptions{QueueSize: 1 << 16, BatchSize: 500, Logger: quietLogger()})
	l := mkLog("bench", 0.01)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			r.Record(l)
		}
	})
	b.StopTimer()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_ = r.Close(ctx)
	stats := r.Stats()
	b.ReportMetric(float64(stats.Dropped)/float64(b.N), "dropped/op")
	if got := st.count.Load() + stats.Dropped; got != int64(b.N) {
		b.Fatalf("written(%d)+dropped(%d) != N(%d)", st.count.Load(), stats.Dropped, b.N)
	}
}

// BenchmarkRecordSerial is the single-goroutine cost (no contention on the queue).
func BenchmarkRecordSerial(b *testing.B) {
	st := newFakeStore()
	st.discard = true
	r := NewRecorder(st, RecorderOptions{QueueSize: 1 << 16, BatchSize: 500, Logger: quietLogger()})
	l := mkLog("bench", 0.01)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.Record(l)
	}
	b.StopTimer()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_ = r.Close(ctx)
	b.ReportMetric(float64(r.Stats().Dropped)/float64(b.N), "dropped/op")
}

// TestRecorderSlowStoreKeepsRecordFast hammers Record while the store is far slower than the traffic. The request
// path must never do disk I/O: overflow goes to the spool through a background goroutine.
func TestRecorderSlowStoreKeepsRecordFast(t *testing.T) {
	base := runtime.NumGoroutine()
	st := newFakeStore()
	st.delay.Store(int64(20 * time.Millisecond))
	r := NewRecorder(st, RecorderOptions{
		QueueSize: 2000, BatchSize: 100, SpoolDir: t.TempDir(), ReplayInterval: 20 * time.Millisecond, Logger: quietLogger(),
	})
	const workers = 64
	deadline := time.Now().Add(time.Second)
	lat := make([][]time.Duration, workers)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; time.Now().Before(deadline); i++ {
				l := mkLog(fmt.Sprintf("%02d-%06d", w, i), 1)
				start := time.Now()
				r.Record(l)
				lat[w] = append(lat[w], time.Since(start))
				// One record per ~1ms and goroutine: roughly 50k req/s overall, five times what the slow
				// store can take (200 rows per 20ms call).
				time.Sleep(time.Millisecond)
			}
		}(w)
	}
	wg.Wait()
	var all []time.Duration
	for _, l := range lat {
		all = append(all, l...)
	}
	sort.Slice(all, func(i, j int) bool { return all[i] < all[j] })
	total := len(all)
	p50, p99, max := all[total/2], all[total*99/100], all[total-1]
	mid := r.Stats()
	t.Logf("records=%d p50=%v p99=%v max=%v | while slow: written=%d spooled=%d dropped=%d",
		total, p50, p99, max, mid.Written, mid.Spooled, mid.Dropped)

	st.delay.Store(0) // store speeds up: backlog and spool drain
	waitFor(t, "store holds every record", func() bool { return st.len() == total })
	if err := closeRec(t, r); err != nil {
		t.Fatalf("close: %v", err)
	}
	rows, spend, _, _, derr := st.snapshot()
	stats := r.Stats()
	t.Logf("final: written=%d spooled=%d replayed=%d dropped=%d", stats.Written, stats.Spooled, stats.Replayed, stats.Dropped)
	if rows != total || spend != float64(total) || derr != "" {
		t.Fatalf("rows=%d want %d spend=%v deltaErr=%q", rows, total, spend, derr)
	}
	if stats.Dropped != 0 || stats.Written+stats.Replayed != int64(total) {
		t.Fatalf("stats = %+v", stats)
	}
	if mid.Spooled == 0 {
		t.Fatal("test did not exercise the overflow path")
	}
	if p99 > time.Millisecond && !raceEnabled {
		t.Fatalf("Record p99 = %v, want < 1ms (no I/O on the caller)", p99)
	}
	checkNoLeak(t, base)
}

// BenchmarkRecordSlowStore measures Record while the store takes 20ms per WriteSpend and overflow goes to the spool.
func BenchmarkRecordSlowStore(b *testing.B) {
	st := newFakeStore()
	st.discard = true
	st.delay.Store(int64(20 * time.Millisecond))
	r := NewRecorder(st, RecorderOptions{SpoolDir: b.TempDir(), ReplayInterval: time.Hour, Logger: quietLogger()})
	l := mkLog("bench", 0.01)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			r.Record(l)
		}
	})
	b.StopTimer()
	stats := r.Stats()
	b.ReportMetric(float64(stats.Dropped)/float64(b.N), "dropped/op")
	st.delay.Store(0)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_ = r.Close(ctx)
	b.ReportMetric(float64(r.Stats().Spooled)/float64(b.N), "spooled/op")
}

// TestRecorderCommitThenErrorStaysExact: the store commits every call but reports an error, so the recorder
// retries the same batch, spools it, and a later process replays it in different groupings. Rows and spend must
// still be counted exactly once (deltas carry the RequestID).
func TestRecorderCommitThenErrorStaysExact(t *testing.T) {
	base := runtime.NumGoroutine()
	dir := t.TempDir()
	st := newFakeStore()
	st.commitFail.Store(1 << 30)
	r := NewRecorder(st, RecorderOptions{
		BatchSize: 7, MaxBatchSize: 7, FlushInterval: 5 * time.Millisecond, SpoolDir: dir,
		ReplayInterval: 10 * time.Millisecond, Logger: quietLogger(),
	})
	const n = 300
	want := 0.0
	for i := 0; i < n; i++ {
		cost := float64(i%4) * 0.25 // includes free requests (no delta)
		want += cost
		r.Record(mkLog(fmt.Sprintf("x%04d", i), cost))
	}
	waitFor(t, "all batches spooled after ambiguous failures", func() bool { return r.Stats().Spooled == n })
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	_ = r.Close(ctx)
	cancel()
	rows, spend, dupes, _, derr := st.snapshot()
	if rows != n || spend != want || dupes == 0 || derr != "" {
		t.Fatalf("after retries: rows=%d spend=%v (want %v) dupes=%d deltaErr=%q", rows, spend, want, dupes, derr)
	}
	if len(spoolFiles(t, dir)) == 0 {
		t.Fatal("expected spooled segments to survive for the next start")
	}

	// Restart with a healthy store and a different batch size: everything is replayed in new groupings.
	st.commitFail.Store(0)
	r2 := NewRecorder(st, RecorderOptions{BatchSize: 50, SpoolDir: dir, ReplayInterval: 10 * time.Millisecond, Logger: quietLogger()})
	r2.Record(mkLog("x0003", 0.75)) // a client-side duplicate of an already stored request is harmless too
	waitFor(t, "spool replayed", func() bool { return len(spoolFiles(t, dir)) == 0 && r2.Stats().Written == 1 })
	if err := closeRec(t, r2); err != nil {
		t.Fatal(err)
	}
	rows, spend, dupes2, _, derr := st.snapshot()
	if rows != n || spend != want || dupes2 < dupes+n || derr != "" {
		t.Fatalf("after replay: rows=%d spend=%v (want %v) dupes=%d deltaErr=%q", rows, spend, want, dupes2, derr)
	}
	checkNoLeak(t, base)
}
