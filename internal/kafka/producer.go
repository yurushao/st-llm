package kafka

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Config configures a Producer. Zero values select the defaults documented on each field.
type Config struct {
	Brokers  []string // bootstrap "host:port" list (required)
	Topic    string   // required
	ClientID string   // default "stllm"
	// Acks: 1 = leader has written the batch, -1 = all in-sync replicas have (acks=all). Default -1.
	Acks int16
	// Compression is CompressionNone or CompressionGzip.
	Compression int8
	// Partitioner: "hash" (default; murmur2 of the key like the Java client, keyless records round-robin) or
	// "round_robin".
	Partitioner string
	// RequestTimeout bounds connecting and each request, and is sent as the broker-side produce timeout.
	// Default 10s.
	RequestTimeout time.Duration
	// Linger is how long the sender waits for more records after the first one arrives. Default 50ms.
	Linger time.Duration
	// BatchBytes is the target uncompressed size of one partition batch. Default 512 KiB (below Kafka's default
	// 1 MiB message.max.bytes even when the payload does not compress).
	BatchBytes int
	// MaxBufferBytes caps the records held in memory (queued, in flight or awaiting retry). When it is reached
	// new records are rejected. Default 64 MiB.
	MaxBufferBytes int64
	// RetryBackoff / MaxRetryBackoff: exponential backoff of retries. Defaults 200ms / 5s.
	RetryBackoff    time.Duration
	MaxRetryBackoff time.Duration
	// MetadataMaxAge forces a periodic metadata refresh. Default 5m.
	MetadataMaxAge time.Duration
	TLS            *tls.Config // nil = plaintext
	SASL           *SASL       // nil = no authentication
	Dial           DialFunc    // default: net.Dialer
	Logger         *slog.Logger
}

// Stats are cumulative counters plus the current buffer level.
type Stats struct {
	Enqueued      int64 // records accepted
	Delivered     int64 // records acknowledged by a partition leader
	Rejected      int64 // records refused because the buffer was full or the producer closed
	Failed        int64 // records dropped after a non-retriable broker error or at shutdown
	Retries       int64 // batch re-sends (each may duplicate the batch: at-least-once)
	Buffered      int64 // records currently held
	BufferedBytes int64
}

// ErrBufferFull is returned by Enqueue when MaxBufferBytes is reached.
var ErrBufferFull = errors.New("kafka: producer buffer is full")

// ErrClosed is returned by Enqueue after Close.
var ErrClosed = errors.New("kafka: producer is closed")

const (
	recordOverhead  = 48
	maxBatchRecords = 10000
)

// Producer is an asynchronous at-least-once producer for one topic.
//
// Enqueue never blocks on the network: records go to a bounded in-memory buffer that one sender goroutine
// drains. Each round it sends at most one batch per partition to that partition's leader (leaders in parallel)
// and waits for the acknowledgement before sending the partition's next batch, so records of one partition
// keep their order across retries. A batch that fails with a retriable error or a broken connection is sent
// again after a metadata refresh, indefinitely, with exponential backoff; the buffer cap is what bounds memory
// while the cluster is unreachable. There is no producer id / sequence number, so a batch whose acknowledgement
// was lost is appended twice: consumers must tolerate duplicates.
type Producer struct {
	cfg    Config
	opts   connOptions
	logger *slog.Logger

	mu       sync.Mutex
	pending  []Record // accepted, not yet assigned to a partition
	bufBytes int64
	bufCount int64
	closed   bool

	wake chan struct{}
	stop chan struct{}
	done chan struct{}
	// closeCtx is set by Close before stop is closed; the sender flushes until it expires.
	closeCtx context.Context
	// abort is cancelled when Close gives up: it interrupts connection attempts in progress.
	abort       context.Context
	abortCancel context.CancelFunc

	connMu sync.Mutex
	conns  map[string]*conn

	// Sender-goroutine state.
	brokers   map[int32]string
	parts     map[int32]*partState
	partIDs   []int32
	mdAt      time.Time
	mdStale   bool
	mdNextTry time.Time
	mdFails   int
	bootIdx   int
	rr        uint32
	throttle  time.Time
	lastLog   map[string]time.Time

	enqueued, delivered, rejected, failed, retries atomic.Int64
}

type partState struct {
	id       int32
	leader   int32
	queue    []Record
	retry    *batch
	attempts int
	nextTry  time.Time
	limit    int // max records per batch after a MESSAGE_TOO_LARGE answer (0 = default)
}

type batch struct {
	records []Record
	encoded []byte
	bytes   int64
	sends   int // produce requests that carried this batch
}

// NewProducer validates cfg and starts the sender. It does not connect: an unreachable cluster is retried in
// the background so that the caller can start regardless.
func NewProducer(cfg Config) (*Producer, error) {
	if len(cfg.Brokers) == 0 {
		return nil, errors.New("kafka: no brokers configured")
	}
	brokers := make([]string, 0, len(cfg.Brokers))
	for _, b := range cfg.Brokers {
		b = strings.TrimSpace(b)
		host, port, err := net.SplitHostPort(b)
		if err != nil || host == "" {
			return nil, fmt.Errorf("kafka: broker %q must be host:port", b)
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("kafka: broker %q has an invalid port", b)
		}
		brokers = append(brokers, b)
	}
	cfg.Brokers = brokers
	if cfg.Topic == "" || len(cfg.Topic) > 249 || strings.ContainsFunc(cfg.Topic, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-')
	}) {
		return nil, errors.New("kafka: topic must be 1–249 characters of [a-zA-Z0-9._-]")
	}
	if cfg.ClientID == "" {
		cfg.ClientID = "stllm"
	}
	switch cfg.Acks {
	case 0:
		cfg.Acks = -1
	case 1, -1:
	default:
		return nil, errors.New("kafka: acks must be 1 or -1 (all)")
	}
	if cfg.Compression != CompressionNone && cfg.Compression != CompressionGzip {
		return nil, errors.New("kafka: compression must be none or gzip")
	}
	switch cfg.Partitioner {
	case "":
		cfg.Partitioner = "hash"
	case "hash", "round_robin":
	default:
		return nil, errors.New(`kafka: partitioner must be "hash" or "round_robin"`)
	}
	if cfg.SASL != nil {
		switch cfg.SASL.Mechanism {
		case SASLPlain, SASLScramSHA256, SASLScramSHA512:
		default:
			return nil, fmt.Errorf("kafka: unsupported SASL mechanism %q (PLAIN, SCRAM-SHA-256, SCRAM-SHA-512)", cfg.SASL.Mechanism)
		}
		if cfg.SASL.Username == "" || cfg.SASL.Password == "" {
			return nil, errors.New("kafka: SASL needs a username and a password")
		}
		if strings.ContainsRune(cfg.SASL.Username, 0) || strings.ContainsRune(cfg.SASL.Password, 0) {
			return nil, errors.New("kafka: SASL credentials must not contain NUL")
		}
	}
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	def(&cfg.RequestTimeout, 10*time.Second)
	def(&cfg.Linger, 50*time.Millisecond)
	def(&cfg.RetryBackoff, 200*time.Millisecond)
	def(&cfg.MaxRetryBackoff, 5*time.Second)
	def(&cfg.MetadataMaxAge, 5*time.Minute)
	if cfg.MaxRetryBackoff < cfg.RetryBackoff {
		cfg.MaxRetryBackoff = cfg.RetryBackoff
	}
	if cfg.BatchBytes <= 0 {
		cfg.BatchBytes = 512 << 10
	}
	if cfg.MaxBufferBytes <= 0 {
		cfg.MaxBufferBytes = 64 << 20
	}
	if cfg.Dial == nil {
		d := &net.Dialer{KeepAlive: 30 * time.Second}
		cfg.Dial = d.DialContext
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	p := &Producer{
		cfg: cfg, logger: cfg.Logger,
		opts:  connOptions{clientID: cfg.ClientID, tls: cfg.TLS, sasl: cfg.SASL, dial: cfg.Dial, timeout: cfg.RequestTimeout},
		wake:  make(chan struct{}, 1),
		stop:  make(chan struct{}),
		done:  make(chan struct{}),
		conns: map[string]*conn{}, brokers: map[int32]string{}, parts: map[int32]*partState{},
		lastLog: map[string]time.Time{}, mdStale: true,
	}
	p.abort, p.abortCancel = context.WithCancel(context.Background())
	go p.run()
	return p, nil
}

func recordBytes(r *Record) int64 {
	n := int64(len(r.Key) + len(r.Value) + recordOverhead)
	for i := range r.Headers {
		n += int64(len(r.Headers[i].Key) + len(r.Headers[i].Value) + 8)
	}
	return n
}

// Enqueue buffers one record for delivery. The record's slices must not be modified afterwards.
func (p *Producer) Enqueue(r Record) error {
	n := recordBytes(&r)
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		p.rejected.Add(1)
		return ErrClosed
	}
	if p.bufBytes+n > p.cfg.MaxBufferBytes {
		p.mu.Unlock()
		p.rejected.Add(1)
		return ErrBufferFull
	}
	p.pending = append(p.pending, r)
	p.bufBytes += n
	p.bufCount++
	p.mu.Unlock()
	p.enqueued.Add(1)
	select {
	case p.wake <- struct{}{}:
	default:
	}
	return nil
}

// Stats returns a snapshot of the counters.
func (p *Producer) Stats() Stats {
	p.mu.Lock()
	buffered, bytes := p.bufCount, p.bufBytes
	p.mu.Unlock()
	return Stats{Enqueued: p.enqueued.Load(), Delivered: p.delivered.Load(), Rejected: p.rejected.Load(),
		Failed: p.failed.Load(), Retries: p.retries.Load(), Buffered: buffered, BufferedBytes: bytes}
}

// Close stops accepting records, flushes what is buffered until ctx expires, and closes the connections. It
// returns an error naming how many records could not be delivered in time. Close is idempotent.
func (p *Producer) Close(ctx context.Context) error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		<-p.done
		return nil
	}
	p.closed = true
	p.closeCtx = ctx
	p.mu.Unlock()
	close(p.stop)
	select {
	case <-p.done:
	case <-ctx.Done():
		p.abortCancel()
		p.closeConns() // unblocks a request in flight
		<-p.done
	}
	p.abortCancel()
	p.closeConns()
	p.mu.Lock()
	left := p.bufCount
	p.bufCount, p.bufBytes, p.pending = 0, 0, nil
	p.mu.Unlock()
	if left > 0 {
		p.failed.Add(left)
		return fmt.Errorf("kafka: %d records not delivered at shutdown", left)
	}
	return nil
}

func (p *Producer) closeConns() {
	p.connMu.Lock()
	defer p.connMu.Unlock()
	for addr, c := range p.conns {
		c.close()
		delete(p.conns, addr)
	}
}

// ---- sender ----

func (p *Producer) stopping() bool {
	select {
	case <-p.stop:
		return true
	default:
		return false
	}
}

func (p *Producer) buffered() int64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.bufCount
}

func (p *Producer) run() {
	defer close(p.done)
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		more, next := p.round()
		if p.stopping() {
			if p.buffered() == 0 || p.closeCtx.Err() != nil {
				return
			}
			if more {
				continue
			}
			// Waiting for a retry time while shutting down: bounded by the close context.
			wait := time.Until(next)
			if next.IsZero() || wait > 250*time.Millisecond {
				wait = 250 * time.Millisecond
			}
			select {
			case <-time.After(max(wait, time.Millisecond)):
			case <-p.closeCtx.Done():
				return
			}
			continue
		}
		if more {
			continue
		}
		wait := time.Hour
		if !next.IsZero() {
			wait = max(time.Until(next), time.Millisecond)
		}
		timer.Reset(wait)
		select {
		case <-p.stop:
		case <-timer.C:
		case <-p.wake:
			// Linger so that a burst becomes one batch; skipped when enough is already buffered.
			p.mu.Lock()
			full := p.bufBytes >= int64(p.cfg.BatchBytes)
			p.mu.Unlock()
			if !full {
				select {
				case <-time.After(p.cfg.Linger):
				case <-p.stop:
				}
			}
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
	}
}

// backoff returns the delay before retry number attempt (1-based), with ±20 % jitter.
func (p *Producer) backoff(attempt int) time.Duration {
	d := p.cfg.RetryBackoff
	for i := 1; i < attempt && d < p.cfg.MaxRetryBackoff; i++ {
		d *= 2
	}
	d = min(d, p.cfg.MaxRetryBackoff)
	return d - d/5 + time.Duration(rand.Int64N(int64(2*d/5)+1))
}

// logEvery logs a recurring condition at most once per 10 seconds per key.
func (p *Producer) logEvery(key string, level slog.Level, msg string, args ...any) {
	now := time.Now()
	if last, ok := p.lastLog[key]; ok && now.Sub(last) < 10*time.Second {
		return
	}
	p.lastLog[key] = now
	p.logger.Log(context.Background(), level, msg, args...)
}

// round runs one send cycle. It reports whether another round should follow immediately, and otherwise when
// the next one is due (zero = only when new records arrive).
func (p *Producer) round() (more bool, next time.Time) {
	now := time.Now()
	if p.buffered() == 0 {
		return false, time.Time{}
	}
	if now.Before(p.throttle) {
		return false, p.throttle
	}
	if p.mdStale || len(p.partIDs) == 0 || now.Sub(p.mdAt) > p.cfg.MetadataMaxAge {
		if now.Before(p.mdNextTry) {
			if len(p.partIDs) == 0 {
				return false, p.mdNextTry
			}
		} else if err := p.refreshMetadata(); err != nil {
			p.mdFails++
			p.mdNextTry = time.Now().Add(p.backoff(p.mdFails))
			level := slog.LevelWarn
			var ae *authError
			if errors.As(err, &ae) {
				level = slog.LevelError
			}
			p.logEvery("metadata", level, "kafka metadata refresh failed, will retry", "topic", p.cfg.Topic,
				"buffered_records", p.buffered(), "error", err.Error())
			if len(p.partIDs) == 0 {
				return false, p.mdNextTry
			}
		} else {
			p.mdFails = 0
			p.mdNextTry = time.Now().Add(p.cfg.RetryBackoff / 2) // rate-limits refreshes while leaders move
		}
	}
	p.assign()

	// Build at most one batch per ready partition, grouped by leader address.
	now = time.Now()
	groups := map[string][]*partState{}
	for _, id := range p.partIDs {
		ps := p.parts[id]
		if ps.retry == nil && len(ps.queue) == 0 {
			continue
		}
		if now.Before(ps.nextTry) {
			if next.IsZero() || ps.nextTry.Before(next) {
				next = ps.nextTry
			}
			continue
		}
		addr, ok := p.brokers[ps.leader]
		if !ok || ps.leader < 0 { // no leader right now
			p.mdStale = true
			ps.attempts++
			ps.nextTry = now.Add(p.backoff(ps.attempts))
			if next.IsZero() || ps.nextTry.Before(next) {
				next = ps.nextTry
			}
			continue
		}
		if ps.retry == nil {
			b, err := p.buildBatch(ps)
			if err != nil { // cannot happen for validated input; drop rather than loop
				p.logger.Error("kafka batch encoding failed, dropping records", "error", err.Error())
				continue
			}
			ps.retry = b
		}
		if ps.retry.sends > 0 {
			p.retries.Add(1)
		}
		ps.retry.sends++
		groups[addr] = append(groups[addr], ps)
	}
	if len(groups) == 0 {
		if p.mdStale && (next.IsZero() || p.mdNextTry.Before(next)) {
			next = p.mdNextTry
		}
		return false, next
	}

	type outcome struct {
		addr     string
		parts    []*partState
		results  []produceResult
		throttle int32
		err      error
	}
	out := make(chan outcome, len(groups))
	for addr, parts := range groups {
		go func() {
			res, throttle, err := p.produce(addr, parts)
			out <- outcome{addr, parts, res, throttle, err}
		}()
	}
	for range groups {
		o := <-out
		if o.err != nil {
			p.mdStale = true
			p.logEvery("produce:"+o.addr, slog.LevelWarn, "kafka produce request failed, will retry",
				"broker", o.addr, "partitions", len(o.parts), "error", o.err.Error())
			for _, ps := range o.parts {
				p.retryLater(ps)
			}
			continue
		}
		if o.throttle > 0 {
			until := time.Now().Add(min(time.Duration(o.throttle)*time.Millisecond, 30*time.Second))
			if until.After(p.throttle) {
				p.throttle = until
			}
		}
		byPart := make(map[int32]produceResult, len(o.results))
		for _, r := range o.results {
			byPart[r.partition] = r
		}
		for _, ps := range o.parts {
			r, ok := byPart[ps.id]
			switch {
			case !ok: // the broker did not answer for this partition
				p.mdStale = true
				p.retryLater(ps)
			case r.err == errNone:
				p.delivered.Add(int64(len(ps.retry.records)))
				p.release(ps.retry)
				ps.retry, ps.attempts, ps.nextTry = nil, 0, time.Time{}
				if len(ps.queue) > 0 {
					more = true
				}
			case r.err == ErrMessageTooLarge || r.err == ErrRecordListTooLarge:
				p.splitOrDrop(ps, r)
				more = more || len(ps.queue) > 0
			case r.err.Retriable():
				if r.err.staleMetadata() {
					p.mdStale = true
				}
				p.logEvery("part:"+strconv.Itoa(int(ps.id)), slog.LevelWarn, "kafka partition rejected a batch, will retry",
					"topic", p.cfg.Topic, "partition", ps.id, "error", r.err.Error(), "detail", r.message)
				p.retryLater(ps)
			default:
				n := len(ps.retry.records)
				p.failed.Add(int64(n))
				p.release(ps.retry)
				ps.retry, ps.attempts, ps.nextTry = nil, 0, time.Time{}
				p.logger.Error("kafka partition rejected a batch permanently, records dropped", "topic", p.cfg.Topic,
					"partition", ps.id, "records", n, "error", r.err.Error(), "detail", r.message)
				more = more || len(ps.queue) > 0
			}
		}
	}
	if !more {
		now = time.Now()
		for _, id := range p.partIDs {
			ps := p.parts[id]
			if ps.retry == nil && len(ps.queue) == 0 {
				continue
			}
			if !ps.nextTry.After(now) {
				more = true
			} else if next.IsZero() || ps.nextTry.Before(next) {
				next = ps.nextTry
			}
		}
		p.mu.Lock()
		if len(p.pending) > 0 {
			more = true
		}
		p.mu.Unlock()
	}
	return more, next
}

func (p *Producer) retryLater(ps *partState) {
	ps.attempts++
	ps.nextTry = time.Now().Add(p.backoff(ps.attempts))
}

// release returns a finished batch's bytes to the buffer budget.
func (p *Producer) release(b *batch) {
	p.mu.Lock()
	p.bufBytes -= b.bytes
	p.bufCount -= int64(len(b.records))
	p.mu.Unlock()
}

// splitOrDrop handles MESSAGE_TOO_LARGE: a multi-record batch goes back to the head of the queue and the
// partition's batch limit is halved; a single record that is too large for the topic can never be delivered.
func (p *Producer) splitOrDrop(ps *partState, r produceResult) {
	b := ps.retry
	ps.retry, ps.attempts, ps.nextTry = nil, 0, time.Time{}
	if len(b.records) <= 1 {
		p.failed.Add(int64(len(b.records)))
		p.release(b)
		p.logger.Error("kafka record exceeds the topic's max message size, dropped", "topic", p.cfg.Topic,
			"partition", ps.id, "bytes", b.bytes, "error", r.err.Error())
		return
	}
	ps.limit = max(len(b.records)/2, 1)
	ps.queue = append(b.records[:len(b.records):len(b.records)], ps.queue...)
}

// buildBatch takes records from the head of the partition's queue and encodes them.
func (p *Producer) buildBatch(ps *partState) (*batch, error) {
	limit := maxBatchRecords
	if ps.limit > 0 {
		limit = ps.limit
	}
	n, size, total := 0, 0, int64(0)
	for n < len(ps.queue) && n < limit {
		sz := EncodedRecordSize(&ps.queue[n])
		if n > 0 && size+sz > p.cfg.BatchBytes {
			break
		}
		size += sz
		total += recordBytes(&ps.queue[n])
		n++
	}
	recs := ps.queue[:n:n]
	ps.queue = ps.queue[n:]
	if len(ps.queue) == 0 {
		ps.queue = nil
	}
	enc, err := EncodeBatch(recs, p.cfg.Compression)
	b := &batch{records: recs, encoded: enc, bytes: total}
	if err != nil {
		p.failed.Add(int64(n))
		p.release(b)
		return nil, err
	}
	return b, nil
}

// assign moves accepted records to their partition queues.
func (p *Producer) assign() {
	if len(p.partIDs) == 0 {
		return
	}
	p.mu.Lock()
	recs := p.pending
	p.pending = nil
	p.mu.Unlock()
	n := uint32(len(p.partIDs))
	for i := range recs {
		var idx uint32
		if p.cfg.Partitioner == "hash" && recs[i].Key != nil {
			idx = (murmur2(recs[i].Key) & 0x7fffffff) % n
		} else {
			idx = p.rr % n
			p.rr++
		}
		ps := p.parts[p.partIDs[idx]]
		ps.queue = append(ps.queue, recs[i])
	}
}

// getConn returns the connection to addr, dialling it when there is none.
func (p *Producer) getConn(addr string) (*conn, error) {
	p.connMu.Lock()
	c := p.conns[addr]
	if c != nil && c.isBroken() {
		delete(p.conns, addr)
		c = nil
	}
	p.connMu.Unlock()
	if c != nil {
		return c, nil
	}
	c, err := dialConn(p.abort, addr, &p.opts)
	if err != nil {
		return nil, err
	}
	p.connMu.Lock()
	if p.abort.Err() != nil {
		p.connMu.Unlock()
		c.close()
		return nil, ErrClosed
	}
	if old := p.conns[addr]; old != nil {
		old.close()
	}
	p.conns[addr] = c
	p.connMu.Unlock()
	return c, nil
}

func (p *Producer) dropConn(addr string, c *conn) {
	c.close()
	p.connMu.Lock()
	if p.conns[addr] == c {
		delete(p.conns, addr)
	}
	p.connMu.Unlock()
}

// produce sends one Produce request with each partition's pending batch to the leader at addr.
func (p *Producer) produce(addr string, parts []*partState) ([]produceResult, int32, error) {
	c, err := p.getConn(addr)
	if err != nil {
		return nil, 0, err
	}
	version, err := pickVersion(c.versions, apiProduce)
	if err != nil {
		return nil, 0, err
	}
	pb := make([]partitionBatch, len(parts))
	for i, ps := range parts {
		pb[i] = partitionBatch{partition: ps.id, records: ps.retry.encoded}
	}
	timeout := p.cfg.RequestTimeout
	body := encodeProduceRequest(p.cfg.Acks, int32(timeout/time.Millisecond), p.cfg.Topic, pb)
	// The broker may hold the request for the produce timeout (acks=all waiting for replicas); allow that
	// plus a margin before declaring the connection dead.
	resp, err := c.roundTrip(apiProduce, version, body, time.Now().Add(timeout+timeout/2+time.Second))
	if err != nil {
		p.dropConn(addr, c)
		return nil, 0, err
	}
	return parseProduceResponse(version, resp, p.cfg.Topic)
}

// refreshMetadata asks a known broker, then each bootstrap address, for the topic's partitions and leaders.
func (p *Producer) refreshMetadata() error {
	var candidates []string
	seen := map[string]bool{}
	add := func(a string) {
		if a != "" && !seen[a] {
			seen[a] = true
			candidates = append(candidates, a)
		}
	}
	p.connMu.Lock()
	for addr, c := range p.conns {
		if !c.isBroken() {
			add(addr)
		}
	}
	p.connMu.Unlock()
	sort.Strings(candidates)
	for i := range p.cfg.Brokers {
		add(p.cfg.Brokers[(p.bootIdx+i)%len(p.cfg.Brokers)])
	}
	p.bootIdx++
	known := make([]string, 0, len(p.brokers))
	for _, a := range p.brokers {
		known = append(known, a)
	}
	sort.Strings(known)
	for _, a := range known {
		add(a)
	}
	var lastErr error
	for _, addr := range candidates {
		md, err := p.fetchMetadata(addr)
		if err != nil {
			lastErr = fmt.Errorf("%s: %w", addr, err)
			var ae *authError
			if errors.As(err, &ae) {
				return lastErr // the same credentials fail everywhere
			}
			continue
		}
		if !md.found {
			lastErr = errors.New("topic missing from the metadata response")
			continue
		}
		if md.topicErr != errNone {
			return fmt.Errorf("topic %q: %w", p.cfg.Topic, md.topicErr)
		}
		if len(md.partitions) == 0 {
			return fmt.Errorf("topic %q has no partitions", p.cfg.Topic)
		}
		p.applyMetadata(md)
		return nil
	}
	if lastErr == nil {
		lastErr = errors.New("no broker to ask")
	}
	return lastErr
}

func (p *Producer) fetchMetadata(addr string) (*metadata, error) {
	c, err := p.getConn(addr)
	if err != nil {
		return nil, err
	}
	version, err := pickVersion(c.versions, apiMetadata)
	if err != nil {
		return nil, err
	}
	resp, err := c.roundTrip(apiMetadata, version, encodeMetadataRequest(version, p.cfg.Topic), time.Time{})
	if err != nil {
		p.dropConn(addr, c)
		return nil, err
	}
	return parseMetadata(version, resp, p.cfg.Topic)
}

func (p *Producer) applyMetadata(md *metadata) {
	brokers := make(map[int32]string, len(md.brokers))
	for _, b := range md.brokers {
		brokers[b.id] = net.JoinHostPort(b.host, strconv.Itoa(int(b.port)))
	}
	p.brokers = brokers
	for _, pi := range md.partitions {
		ps := p.parts[pi.id]
		if ps == nil {
			ps = &partState{id: pi.id}
			p.parts[pi.id] = ps
			p.partIDs = append(p.partIDs, pi.id)
		}
		leader := pi.leader
		if pi.err != errNone && pi.err != ErrReplicaNotAvailable {
			// LEADER_NOT_AVAILABLE and friends: the leader field is not trustworthy.
			leader = -1
		}
		ps.leader = leader
	}
	sort.Slice(p.partIDs, func(i, j int) bool { return p.partIDs[i] < p.partIDs[j] })
	p.mdAt = time.Now()
	p.mdStale = false
	// Close connections to brokers that left the cluster (bootstrap addresses are re-dialled on demand).
	live := make(map[string]bool, len(brokers))
	for _, a := range brokers {
		live[a] = true
	}
	p.connMu.Lock()
	for addr, c := range p.conns {
		if !live[addr] {
			c.close()
			delete(p.conns, addr)
		}
	}
	p.connMu.Unlock()
}

// murmur2 is the 32-bit MurmurHash2 the Java client's default partitioner applies to the key, so records keyed
// the same way land on the same partition as those of other Kafka clients.
func murmur2(data []byte) uint32 {
	const (
		seed uint32 = 0x9747b28c
		m    uint32 = 0x5bd1e995
	)
	h := seed ^ uint32(len(data))
	for len(data) >= 4 {
		k := binary.LittleEndian.Uint32(data)
		k *= m
		k ^= k >> 24
		k *= m
		h *= m
		h ^= k
		data = data[4:]
	}
	switch len(data) {
	case 3:
		h ^= uint32(data[2]) << 16
		fallthrough
	case 2:
		h ^= uint32(data[1]) << 8
		fallthrough
	case 1:
		h ^= uint32(data[0])
		h *= m
	}
	h ^= h >> 13
	h *= m
	h ^= h >> 15
	return h
}
