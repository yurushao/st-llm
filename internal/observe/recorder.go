package observe

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"stllm/internal/core"
)

// RecorderOptions configures a Recorder. Zero values select the documented defaults.
type RecorderOptions struct {
	QueueSize     int           // default 50000
	BatchSize     int           // default 500: rows that trigger a store write without waiting for FlushInterval
	FlushInterval time.Duration // default 1s
	SpoolDir      string        // directory for the on-disk spool; "" disables spooling
	Sinks         []Sink        // callbacks (webhook/file/langfuse); failures here never affect the store path
	Logger        *slog.Logger
	Metrics       *Metrics // optional

	MaxBatchSize      int // most rows per WriteSpend when there is backlog, default 2*BatchSize
	OverflowQueueSize int // records waiting for the background spool writer when the queue is full, default max(QueueSize/5, 1000)

	SpoolMaxBytes  int64         // spool disk budget, default 1 GiB; oldest segments are dropped beyond it
	ReplayInterval time.Duration // how often spooled segments are re-submitted, default 5s
	SinkQueueSize  int           // per-sink queue length in batches, default 256
	StoreTimeout   time.Duration // per WriteSpend call, default 10s
	SinkTimeout    time.Duration // per Sink.Write call, default 30s
}

// RecorderStats is a point-in-time snapshot of the pipeline counters (all cumulative except Queued/Spool*).
type RecorderStats struct {
	Queued      int       `json:"queued"`       // records waiting in the in-memory queue
	Overflow    int       `json:"overflow"`     // records waiting for the background spool writer
	Written     int64     `json:"written"`      // records written to the store directly
	Spooled     int64     `json:"spooled"`      // records diverted to the disk spool
	Replayed    int64     `json:"replayed"`     // spooled records later written to the store
	Dropped     int64     `json:"dropped"`      // records lost (queue full without spool, spool failure/eviction, Record after Close)
	SinkDropped int64     `json:"sink_dropped"` // records not delivered to a sink (overflow or shutdown)
	SinkErrors  int64     `json:"sink_errors"`  // records in batches a sink failed to write
	SpoolFiles  int       `json:"spool_files"`  // spool segments currently on disk
	SpoolBytes  int64     `json:"spool_bytes"`
	LastError   string    `json:"last_error"`
	LastErrorAt time.Time `json:"last_error_at"`
	LastFlush   time.Time `json:"last_flush"` // last successful store write
}

// recordBlockWait is how long Record waits for room once BOTH the queue and the overflow channel are full, before a
// record is dropped. Record runs after the client already has its response, so waiting only delays a finished
// request's goroutine; losing a billing record is the worse outcome, hence seconds rather than milliseconds.
const recordBlockWait = 2 * time.Second

// Recorder is the billing pipeline: Record enqueues, a single writer goroutine batches into the store, failed
// batches go to a durable spool that a replayer drains once the store is healthy again, and sinks receive the
// same batches through their own queues.
type Recorder struct {
	store  core.Store
	opts   RecorderOptions
	logger *slog.Logger
	met    *Metrics
	spool  *spool
	sinks  []*sinkRunner

	queue    chan core.SpendLog
	overflow chan core.SpendLog // queue-full records on their way to the spool (nil without spool)
	replayCh chan replayReq     // replay chunks funnelled through the writer: one WriteSpend at a time

	mu     sync.RWMutex // guards closed against concurrent sends on queue
	closed bool

	stopOverflow chan struct{}      // closed first by Close: the overflow goroutine flushes its group and exits
	overflowWG   sync.WaitGroup     //
	stop         chan struct{}      // closed by Close: writer drains, replayer exits
	runCtx       context.Context    // cancelled when Close's deadline expires: aborts store calls and backoffs
	runCancel    context.CancelFunc //
	wg           sync.WaitGroup     // writer + replayer
	closeOnce    sync.Once
	closeErr     error

	unhealthy atomic.Bool // last store write failed: skip the retry ladder until it works again

	written, spooled, replayed, dropped atomic.Int64
	sinkDropped, sinkErrors             atomic.Int64
	lastFlush                           atomic.Int64 // unix nanos

	errMu     sync.Mutex
	lastErr   string
	lastErrAt time.Time

	replayRun  sync.Mutex // one replay round at a time
	replayMu   sync.Mutex
	replayDone map[string]int // records of a segment already written, so a retried segment resumes mid-file

	dropLogAt atomic.Int64 // rate limits the "dropped" error log
}

// NewRecorder starts the pipeline. It never fails: if the spool directory cannot be used, spooling is disabled
// and the problem is logged (and visible in Stats().LastError).
func NewRecorder(store core.Store, opts RecorderOptions) *Recorder {
	if opts.QueueSize <= 0 {
		opts.QueueSize = 50000
	}
	if opts.BatchSize <= 0 {
		opts.BatchSize = 500
	}
	if opts.MaxBatchSize < opts.BatchSize {
		opts.MaxBatchSize = 2 * opts.BatchSize
	}
	if opts.OverflowQueueSize <= 0 {
		opts.OverflowQueueSize = max(opts.QueueSize/5, 1000)
	}
	if opts.FlushInterval <= 0 {
		opts.FlushInterval = time.Second
	}
	if opts.ReplayInterval <= 0 {
		opts.ReplayInterval = 5 * time.Second
	}
	if opts.SinkQueueSize <= 0 {
		opts.SinkQueueSize = 256
	}
	if opts.StoreTimeout <= 0 {
		opts.StoreTimeout = 10 * time.Second
	}
	if opts.SinkTimeout <= 0 {
		opts.SinkTimeout = 30 * time.Second
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	r := &Recorder{
		store: store, opts: opts, logger: opts.Logger, met: opts.Metrics,
		queue:        make(chan core.SpendLog, opts.QueueSize),
		stop:         make(chan struct{}),
		stopOverflow: make(chan struct{}),
		replayCh:     make(chan replayReq),
		replayDone:   map[string]int{},
	}
	r.runCtx, r.runCancel = context.WithCancel(context.Background())

	if opts.SpoolDir != "" {
		sp, err := openSpool(opts.SpoolDir, opts.SpoolMaxBytes, r.onSpoolEvict)
		if err != nil {
			r.setErr(fmt.Errorf("spool disabled: %w", err))
			r.logger.Error("spend spool directory unusable, spooling disabled", "dir", opts.SpoolDir, "error", err.Error())
		} else {
			r.spool = sp
		}
	}
	for _, s := range opts.Sinks {
		if s != nil {
			r.sinks = append(r.sinks, newSinkRunner(r, s))
		}
	}

	r.wg.Add(1)
	go r.writer()
	if r.spool != nil {
		r.overflow = make(chan core.SpendLog, opts.OverflowQueueSize)
		r.overflowWG.Add(1)
		go r.overflowWriter()
		r.wg.Add(1)
		go r.replayer()
	}
	return r
}

// Record enqueues one finished request. The log is copied; the caller must not mutate its Tags slice afterwards.
// It never performs I/O on the caller's goroutine. If the queue is full the record is handed to a background
// goroutine that group-commits it to the disk spool; only when that hand-off channel is full too (or spooling is
// disabled) Record waits up to 50ms for space, then drops the record and counts it. Record after Close is a
// counted no-op.
func (r *Recorder) Record(log *core.SpendLog) {
	if r == nil || log == nil {
		return
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed {
		r.drop(1, "recorder closed")
		return
	}
	select {
	case r.queue <- *log:
		return
	default:
	}
	if r.overflow != nil {
		select {
		case r.overflow <- *log:
			return
		default:
		}
	}
	t := time.NewTimer(recordBlockWait)
	defer t.Stop()
	select {
	case r.queue <- *log:
	case r.overflow <- *log: // nil channel without spool: never ready
	case <-t.C:
		r.drop(1, "queue full")
	}
}

// ---- overflow → spool ----

const (
	overflowGroupMax  = 1000
	overflowGroupWait = 50 * time.Millisecond
)

// overflowWriter moves queue-full records to the spool in groups (up to 1000 records or 50ms), one fsync per
// group, so the request path never touches the disk.
func (r *Recorder) overflowWriter() {
	defer r.overflowWG.Done()
	group := make([]core.SpendLog, 0, overflowGroupMax)
	for {
		select {
		case <-r.stopOverflow:
			return // whatever is still in the channel is drained by the writer during Close
		case l := <-r.overflow:
			group = append(group, l)
		}
		timer := time.NewTimer(overflowGroupWait)
	collect:
		for len(group) < overflowGroupMax {
			select {
			case l := <-r.overflow:
				group = append(group, l)
			case <-timer.C:
				break collect
			case <-r.stopOverflow:
				break collect
			}
		}
		timer.Stop()
		r.spoolOverflow(group)
		group = group[:0]
	}
}

// spoolOverflow appends one group to the spool. If the disk refuses it, the records get a second chance in the
// live queue before being dropped.
func (r *Recorder) spoolOverflow(group []core.SpendLog) {
	err := r.spool.Append(spoolOverflow, group)
	if err == nil {
		r.spooled.Add(int64(len(group)))
		r.met.RecorderEvent("spooled", len(group))
		return
	}
	r.setErr(fmt.Errorf("spool append: %w", err))
	r.logger.Error("spend spool append failed", "records", len(group), "error", err.Error())
	lost := 0
	for i := range group {
		select {
		case r.queue <- group[i]:
		default:
			lost++
		}
	}
	if lost > 0 {
		r.drop(lost, "spool append failed and queue full")
	}
}

// drop counts lost records and logs at most once per second.
func (r *Recorder) drop(n int, reason string) {
	r.dropped.Add(int64(n))
	r.met.RecorderEvent("dropped", n)
	now := time.Now().UnixNano()
	if last := r.dropLogAt.Load(); now-last >= int64(time.Second) && r.dropLogAt.CompareAndSwap(last, now) {
		r.logger.Error("spend records dropped", "reason", reason, "count", n, "dropped_total", r.dropped.Load())
	}
}

func (r *Recorder) onSpoolEvict(file string, records int) {
	r.dropped.Add(int64(records))
	r.met.RecorderEvent("dropped", records)
	r.met.RecorderEvent("spool_evicted", records)
	r.setErr(fmt.Errorf("spool over budget: evicted %s (%d records)", file, records))
	r.logger.Error("spend spool exceeded its disk budget, oldest segment dropped", "file", file, "records", records)
}

func (r *Recorder) setErr(err error) {
	if err == nil {
		return
	}
	r.errMu.Lock()
	r.lastErr, r.lastErrAt = RedactSecrets(err.Error()), time.Now()
	r.errMu.Unlock()
}

// Stats returns a snapshot of the counters.
func (r *Recorder) Stats() RecorderStats {
	st := RecorderStats{
		Queued: len(r.queue), Overflow: len(r.overflow), Written: r.written.Load(), Spooled: r.spooled.Load(), Replayed: r.replayed.Load(),
		Dropped: r.dropped.Load(), SinkDropped: r.sinkDropped.Load(), SinkErrors: r.sinkErrors.Load(),
	}
	if ns := r.lastFlush.Load(); ns != 0 {
		st.LastFlush = time.Unix(0, ns)
	}
	if r.spool != nil {
		st.SpoolFiles, st.SpoolBytes = r.spool.Pending()
	}
	r.errMu.Lock()
	st.LastError, st.LastErrorAt = r.lastErr, r.lastErrAt
	r.errMu.Unlock()
	return st
}

// ---- writer ----

// replayReq asks the writer goroutine to submit one replay chunk, so the recorder never runs two WriteSpend
// calls at the same time.
type replayReq struct {
	logs []core.SpendLog
	resp chan error // buffered
}

func (r *Recorder) writer() {
	defer r.wg.Done()
	ticker := time.NewTicker(r.opts.FlushInterval)
	defer ticker.Stop()
	batch := make([]core.SpendLog, 0, r.opts.BatchSize)
	flush := func() {
		if len(batch) == 0 {
			return
		}
		r.dispatch(batch)
		batch = make([]core.SpendLog, 0, r.opts.BatchSize) // sinks keep the old slice
	}
	// fill greedily takes what is already queued, up to MaxBatchSize rows, without blocking.
	fill := func(ch chan core.SpendLog) {
		for len(batch) < r.opts.MaxBatchSize {
			select {
			case l := <-ch:
				batch = append(batch, l)
			default:
				return
			}
		}
	}
	for {
		select {
		case l := <-r.queue:
			batch = append(batch, l)
			fill(r.queue)
			// With backlog this writes large batches back to back; under light traffic the partial batch
			// waits for the FlushInterval tick.
			if len(batch) >= r.opts.BatchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		case req := <-r.replayCh:
			req.resp <- r.writeStore(req.logs)
		case <-r.stop:
			// Close set closed under the write lock and stopped the overflow goroutine, so nothing is being
			// sent any more: drain the queue and the overflow hand-off channel to empty.
			for {
				before := len(batch)
				fill(r.queue)
				if r.overflow != nil {
					fill(r.overflow)
				}
				if len(batch) == before || len(batch) >= r.opts.MaxBatchSize {
					if len(batch) == 0 {
						return
					}
					flush()
				}
			}
		}
	}
}

// dispatch hands one batch to the sinks and persists it.
func (r *Recorder) dispatch(batch []core.SpendLog) {
	for _, s := range r.sinks {
		s.enqueue(batch)
	}
	r.persist(batch)
}

func buildDeltas(logs []core.SpendLog) []core.SpendDelta {
	var deltas []core.SpendDelta
	for i := range logs {
		l := &logs[i]
		if l.Cost > 0 {
			deltas = append(deltas, core.SpendDelta{
				RequestID: l.RequestID, KeyHash: l.KeyHash, TeamID: l.TeamID, UserID: l.UserID, EndUser: l.EndUser,
				CreateEndUser: l.AutoCreateEndUser, SkipUserSpend: l.SkipUserSpend, Charges: l.Charges,
				Cost: l.Cost, At: l.EndTime,
			})
		}
	}
	return deltas
}

// writeStore performs one WriteSpend call, converting panics of the store into errors so the writer survives.
func (r *Recorder) writeStore(logs []core.SpendLog) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("store panic: %v", p)
		}
	}()
	if r.store == nil {
		return errors.New("no store configured")
	}
	ctx, cancel := context.WithTimeout(r.runCtx, r.opts.StoreTimeout)
	defer cancel()
	return r.store.WriteSpend(ctx, logs, buildDeltas(logs))
}

const (
	storeQuickTries = 3
	storeBackoff    = 50 * time.Millisecond
	storeBackoffMax = 5 * time.Second
)

// persist writes a batch to the store; after the quick retries fail it moves the batch to the spool. Without a
// usable spool it keeps retrying (back-pressure builds in the queue) until the store recovers or Close's
// deadline passes, at which point the batch is dropped and counted.
func (r *Recorder) persist(batch []core.SpendLog) {
	tries := storeQuickTries
	if r.unhealthy.Load() {
		tries = 1 // store is known to be down: do not stall the queue behind the retry ladder
	}
	for attempt := 0; ; attempt++ {
		if r.runCtx.Err() == nil {
			err := r.writeStore(batch)
			if err == nil {
				r.unhealthy.Store(false)
				r.written.Add(int64(len(batch)))
				r.met.RecorderEvent("written", len(batch))
				r.lastFlush.Store(time.Now().UnixNano())
				return
			}
			r.setErr(fmt.Errorf("store write: %w", err))
			if attempt == 0 && !r.unhealthy.Load() { // log the transition, not every batch of an outage
				r.logger.Warn("spend store write failed", "records", len(batch), "error", RedactSecrets(err.Error()))
			}
		}
		if attempt+1 >= tries || r.runCtx.Err() != nil {
			r.unhealthy.Store(true)
			if r.spoolBatch(batch) {
				return
			}
			if r.runCtx.Err() != nil {
				r.drop(len(batch), "store unavailable at shutdown and no usable spool")
				return
			}
		}
		_ = sleepCtx(r.runCtx, min(storeBackoff<<min(attempt, 10), storeBackoffMax))
	}
}

func (r *Recorder) spoolBatch(batch []core.SpendLog) bool {
	if r.spool == nil {
		return false
	}
	if err := r.spool.Append(spoolBatch, batch); err != nil {
		r.setErr(fmt.Errorf("spool append: %w", err))
		r.logger.Error("spend spool append failed", "records", len(batch), "error", err.Error())
		return false
	}
	r.spooled.Add(int64(len(batch)))
	r.met.RecorderEvent("spooled", len(batch))
	return true
}

// ---- replayer ----

func (r *Recorder) replayer() {
	defer r.wg.Done()
	r.replayOnce(false) // segments left by a previous process
	ticker := time.NewTicker(r.opts.ReplayInterval)
	defer ticker.Stop()
	for {
		select {
		case <-r.stop:
			return
		case <-ticker.C:
			r.replayOnce(false)
		}
	}
}

func (r *Recorder) stopping() bool {
	select {
	case <-r.stop:
		return true
	default:
		return false
	}
}

const replaySegmentPause = 10 * time.Millisecond

// busy reports whether live traffic has a backlog; replay yields to it.
func (r *Recorder) busy() bool { return len(r.queue) > cap(r.queue)/4 }

// replayWrite submits one replay chunk. While running it goes through the writer goroutine; in the final pass
// during Close (direct) the writer has already exited and the caller is the only store user.
func (r *Recorder) replayWrite(chunk []core.SpendLog, direct bool) error {
	if direct {
		return r.writeStore(chunk)
	}
	req := replayReq{logs: chunk, resp: make(chan error, 1)}
	select {
	case r.replayCh <- req:
	case <-r.stop:
		return errStopping
	}
	select {
	case err := <-req.resp:
		return err
	case <-r.stop:
		return errStopping // outcome unknown: the chunk is replayed again later, which is idempotent
	}
}

var errStopping = errors.New("recorder stopping")

// replayOnce re-submits spooled segments oldest first. It stops at the first store failure and whenever the live
// queue is a quarter full or more, so replay never competes with live traffic. Segments still being appended to
// are sealed and replayed only once every older segment went through, which keeps the number of segment files
// small during a long outage.
func (r *Recorder) replayOnce(direct bool) {
	r.replayRun.Lock()
	defer r.replayRun.Unlock()
	for pass := 0; pass < 2; pass++ {
		for _, name := range r.spool.Sealed(pass == 1) {
			if !direct && (r.stopping() || r.busy()) {
				return
			}
			if !r.replaySegment(name, direct) {
				return
			}
			if !direct {
				_ = sleepCtx(r.runCtx, replaySegmentPause)
			}
		}
	}
}

// replaySegment returns false when the round must end: the store rejected a chunk, live traffic needs the
// writer, or the recorder is stopping. The segment then stays on disk and resumes where it left off.
func (r *Recorder) replaySegment(name string, direct bool) bool {
	logs, corrupt, ok, err := r.spool.Read(name)
	if !ok {
		r.forgetProgress(name)
		return true
	}
	if err != nil {
		r.setErr(fmt.Errorf("spool read %s: %w", name, err))
		r.logger.Error("spend spool segment unreadable", "file", name, "error", err.Error())
		return true // try the other segments; this one stays for the next round
	}
	r.replayMu.Lock()
	done := r.replayDone[name]
	r.replayMu.Unlock()
	toSinks := spoolKind(name) == spoolOverflow

	for done < len(logs) {
		if direct {
			if r.runCtx.Err() != nil {
				return false
			}
		} else if r.stopping() || r.busy() {
			return false
		}
		end := min(done+r.opts.MaxBatchSize, len(logs))
		chunk := logs[done:end:end]
		if err := r.replayWrite(chunk, direct); err != nil {
			if !errors.Is(err, errStopping) {
				r.unhealthy.Store(true)
				r.setErr(fmt.Errorf("spool replay: %w", err))
			}
			return false
		}
		r.unhealthy.Store(false)
		done = end
		r.replayMu.Lock()
		r.replayDone[name] = done
		r.replayMu.Unlock()
		r.replayed.Add(int64(len(chunk)))
		r.met.RecorderEvent("replayed", len(chunk))
		r.lastFlush.Store(time.Now().UnixNano())
		if toSinks { // overflow records never went through the writer, so the sinks have not seen them yet
			for _, s := range r.sinks {
				s.enqueue(chunk)
			}
		}
	}
	if corrupt > 0 {
		r.drop(corrupt, "corrupt spool lines")
		r.logger.Error("spend spool segment had unparsable lines", "file", name, "lines", corrupt)
	}
	r.spool.Remove(name)
	r.forgetProgress(name)
	r.logger.Info("spend spool segment replayed", "file", name, "records", len(logs))
	return true
}

func (r *Recorder) forgetProgress(name string) {
	r.replayMu.Lock()
	delete(r.replayDone, name)
	r.replayMu.Unlock()
}

// ---- close ----

// Close flushes everything (queue → store, sinks) within ctx's deadline; whatever cannot be written to the store
// in time goes to the spool. It returns an error when records were lost during shutdown or ctx expired before
// the sinks were drained. A ctx without deadline is bounded to 30s. Close is idempotent; later calls return the
// first result. Sinks must honour the context passed to Write, otherwise Close waits for them.
func (r *Recorder) Close(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	r.closeOnce.Do(func() { r.closeErr = r.close(ctx) })
	return r.closeErr
}

// defaultCloseTimeout bounds Close when the caller's context carries no deadline.
const defaultCloseTimeout = 30 * time.Second

func (r *Recorder) close(ctx context.Context) error {
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultCloseTimeout)
		defer cancel()
	}
	droppedBefore := r.dropped.Load()
	sinkDroppedBefore := r.sinkDropped.Load()

	r.mu.Lock()
	r.closed = true
	r.mu.Unlock()
	// Stage 1: the overflow goroutine flushes the group it holds (local disk only) and exits.
	close(r.stopOverflow)
	r.overflowWG.Wait()
	// Stage 2: the writer drains the queue and the overflow channel into the store; the replayer exits.
	close(r.stop)

	done := make(chan struct{})
	go func() { r.wg.Wait(); close(done) }()
	expired := false
	select {
	case <-done:
	case <-ctx.Done():
		// Deadline hit: abort in-flight store calls; the writer spools what is left (local disk I/O only).
		expired = true
		r.runCancel()
		<-done
	}
	// Stage 3: with time left and a healthy store, empty the spool too instead of leaving it for the next start.
	if r.spool != nil && !expired && !r.unhealthy.Load() {
		final := make(chan struct{})
		go func() { r.replayOnce(true); close(final) }()
		select {
		case <-final:
		case <-ctx.Done():
			expired = true
			r.runCancel()
			<-final
		}
	}

	for _, s := range r.sinks {
		s.finish()
	}
	for _, s := range r.sinks {
		s.wait(ctx)
	}
	r.runCancel()
	if r.spool != nil {
		r.spool.Close()
	}

	var errs []error
	if n := r.dropped.Load() - droppedBefore; n > 0 {
		errs = append(errs, fmt.Errorf("%d spend records lost during shutdown", n))
	}
	if n := r.sinkDropped.Load() - sinkDroppedBefore; n > 0 {
		errs = append(errs, fmt.Errorf("%d records not delivered to callbacks before shutdown", n))
	}
	if expired {
		errs = append(errs, fmt.Errorf("recorder close: %w", ctx.Err()))
	}
	return errors.Join(errs...)
}

// ---- sink runner ----

// sinkRunner decouples one sink from the writer with a bounded queue of batches; when the sink is too slow the
// oldest queued batch is dropped.
type sinkRunner struct {
	r      *Recorder
	sink   Sink
	ch     chan []core.SpendLog
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	mu     sync.Mutex // serializes enqueue (writer + replayer) and finish
	closed bool
}

func newSinkRunner(r *Recorder, s Sink) *sinkRunner {
	sr := &sinkRunner{r: r, sink: s, ch: make(chan []core.SpendLog, r.opts.SinkQueueSize), done: make(chan struct{})}
	sr.ctx, sr.cancel = context.WithCancel(context.Background())
	go sr.run()
	return sr
}

func (s *sinkRunner) enqueue(batch []core.SpendLog) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		s.dropped(len(batch))
		return
	}
	for {
		select {
		case s.ch <- batch:
			return
		default:
		}
		select {
		case old := <-s.ch: // drop the oldest batch to make room
			s.dropped(len(old))
		default:
		}
	}
}

func (s *sinkRunner) dropped(n int) {
	s.r.sinkDropped.Add(int64(n))
	s.r.met.RecorderEvent("sink_dropped", n)
}

func (s *sinkRunner) run() {
	defer close(s.done)
	for batch := range s.ch {
		if s.ctx.Err() != nil {
			s.dropped(len(batch))
			continue
		}
		if err := s.write(batch); err != nil {
			s.r.sinkErrors.Add(int64(len(batch)))
			s.r.met.RecorderEvent("sink_error", len(batch))
			s.r.logger.Warn("spend callback failed", "sink", s.sink.Name(), "records", len(batch), "error", RedactSecrets(err.Error()))
		}
	}
}

func (s *sinkRunner) write(batch []core.SpendLog) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("sink panic: %v", p)
		}
	}()
	ctx, cancel := context.WithTimeout(s.ctx, s.r.opts.SinkTimeout)
	defer cancel()
	return s.sink.Write(ctx, batch)
}

// finish stops intake; the goroutine drains what is queued.
func (s *sinkRunner) finish() {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.ch)
	}
	s.mu.Unlock()
}

// wait blocks until the queue is drained or ctx expires (then the in-flight write is cancelled and the rest
// is counted as dropped), and closes the sink.
func (s *sinkRunner) wait(ctx context.Context) {
	select {
	case <-s.done:
	case <-ctx.Done():
		s.cancel()
		<-s.done
	}
	s.cancel()
	if err := s.sink.Close(); err != nil {
		s.r.logger.Warn("closing spend callback failed", "sink", s.sink.Name(), "error", RedactSecrets(err.Error()))
	}
}
