package observe

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"stllm/internal/config"
	"stllm/internal/core"
	"stllm/internal/sigv4"
)

// s3Sink archives spend logs as gzip'd JSONL objects in an S3-compatible bucket (AWS S3, 阿里云 OSS, 腾讯云 COS,
// MinIO, ...), signed with SigV4 (internal/sigv4).
//
// Object keys are partitioned by the UTC hour in which the object was started and are unique per process, so
// replicas never overwrite each other:
//
//	<prefix>/dt=2026-12-10/hour=07/<instance>-<unixnano>-<seq>.jsonl.gz
//
// Records are appended to an in-memory gzip stream across Write calls. The stream is sealed into an object and
// uploaded when it holds max_size_mb of uncompressed JSONL (default 16), when flush_interval has passed since
// its first record (default 60s), when the hour changes, or on Close. Sealed objects that could not be
// uploaded stay queued and are retried on the next flush; the queue (plus the open stream) is capped at
// max_buffer_mb of compressed data (default 64) by dropping the oldest object, which is counted and logged.
// Nothing here runs on the request path.
type s3Sink struct {
	base      string // scheme://host[/bucket] without trailing slash
	prefix    string
	region    string
	creds     sigv4.Credentials
	sse, kms  string
	maxRaw    int64
	maxBuffer int64
	interval  time.Duration
	instance  string
	client    *http.Client
	logger    *slog.Logger
	now       func() time.Time
	backoff   time.Duration

	mu      sync.Mutex
	cur     *s3Object // open stream (nil when empty)
	pending []*s3Object
	seq     uint64
	closed  bool

	stop     chan struct{}
	done     chan struct{}
	dropped  atomic.Int64 // records dropped because the buffer cap was hit
	uploaded atomic.Int64 // objects uploaded
}

type s3Object struct {
	key     string
	hour    string
	started time.Time
	buf     bytes.Buffer
	zw      *gzip.Writer
	raw     int64
	records int
	body    []byte // sealed gzip bytes
	hash    string
}

var s3VirtualHostSuffixes = []string{".amazonaws.com", ".amazonaws.com.cn", ".aliyuncs.com", ".myqcloud.com"}

func newS3Sink(c config.Callback, logger *slog.Logger) (*s3Sink, error) {
	bucket := strings.TrimSpace(c.Bucket)
	if bucket == "" {
		return nil, errors.New("s3 回调需要配置 bucket")
	}
	if strings.ContainsAny(bucket, "/?# ") {
		return nil, errors.New("s3 回调的 bucket 名称无效")
	}
	if c.AccessKey == "" || c.SecretKey == "" {
		return nil, errors.New("s3 回调需要配置 access_key 与 secret_key")
	}
	region := strings.TrimSpace(c.Region)
	if region == "" {
		region = "us-east-1"
	}
	endpoint := strings.TrimRight(strings.TrimSpace(c.Endpoint), "/")
	pathStyle := false
	if endpoint == "" {
		endpoint = "https://s3." + region + ".amazonaws.com"
		if strings.HasPrefix(region, "cn-") {
			endpoint += ".cn"
		}
	} else {
		pathStyle = true // custom endpoints (MinIO, gateways) usually have no wildcard DNS
	}
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.User != nil {
		return nil, errors.New("s3 回调的 endpoint 必须是 http(s)://主机[:端口] 形式，不含路径")
	}
	for _, suf := range s3VirtualHostSuffixes { // the public clouds address buckets by host name (OSS and COS only so)
		if strings.HasSuffix(strings.ToLower(u.Hostname()), suf) {
			pathStyle = false
		}
	}
	pathStyle = boolOr(c.PathStyle, pathStyle)
	base := u.Scheme + "://" + u.Host + "/" + bucket
	if !pathStyle {
		base = u.Scheme + "://" + bucket + "." + u.Host
	}
	switch c.SSE {
	case "", "AES256", "aws:kms":
	default:
		return nil, errors.New("s3 回调的 sse 仅支持 AES256 或 aws:kms")
	}
	client, err := newSinkHTTPClient(30*time.Second, c.SkipTLSVerify, c.CAFile)
	if err != nil {
		return nil, err
	}
	maxMB := c.MaxSizeMB
	if maxMB <= 0 {
		maxMB = 16
	}
	bufMB := c.MaxBufferMB
	if bufMB <= 0 {
		bufMB = 64
	}
	interval := c.FlushInterval.D()
	if interval <= 0 {
		interval = 60 * time.Second
	}
	if logger == nil {
		logger = slog.Default()
	}
	s := &s3Sink{
		base: base, prefix: strings.Trim(strings.TrimSpace(c.Prefix), "/"), region: region,
		creds: sigv4.Credentials{AccessKeyID: c.AccessKey, SecretAccessKey: c.SecretKey, SessionToken: c.SessionToken},
		sse:   c.SSE, kms: c.SSEKMSKeyID,
		maxRaw: int64(maxMB) << 20, maxBuffer: int64(bufMB) << 20, interval: interval,
		instance: instanceID(), client: client, logger: logger, now: time.Now, backoff: 200 * time.Millisecond,
		stop: make(chan struct{}), done: make(chan struct{}),
	}
	go s.loop(min(s.interval, 5*time.Second))
	return s, nil
}

func (s *s3Sink) Name() string { return "s3" }

// loop seals and uploads the open stream once it is older than the flush interval, and retries queued objects.
func (s *s3Sink) loop(tick time.Duration) {
	defer close(s.done)
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-t.C:
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			s.mu.Lock()
			if s.cur != nil && s.now().Sub(s.cur.started) >= s.interval {
				s.seal()
			}
			if err := s.uploadPending(ctx, 2); err != nil {
				s.logger.Warn("s3 spend log upload failed, will retry", "queued_objects", len(s.pending), "error", RedactSecrets(err.Error()))
			}
			s.mu.Unlock()
			cancel()
		}
	}
}

func (s *s3Sink) Write(ctx context.Context, logs []core.SpendLog) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("s3 sink closed")
	}
	var line bytes.Buffer
	enc := json.NewEncoder(&line)
	enc.SetEscapeHTML(false)
	for i := range logs {
		line.Reset()
		if err := enc.Encode(&logs[i]); err != nil {
			continue
		}
		now := s.now()
		hour := now.UTC().Format("2006-01-02/15")
		if s.cur != nil && s.cur.hour != hour {
			s.seal()
		}
		if s.cur == nil {
			s.open(now, hour)
		}
		_, _ = s.cur.zw.Write(line.Bytes())
		s.cur.raw += int64(line.Len())
		s.cur.records++
		if s.cur.raw >= s.maxRaw {
			s.seal()
		}
	}
	droppedBefore := s.dropped.Load()
	s.enforceCap()
	var err error
	if len(s.pending) > 0 {
		err = s.uploadPending(ctx, 2)
	}
	if n := s.dropped.Load() - droppedBefore; n > 0 {
		return fmt.Errorf("s3: buffer cap reached, dropped %d records (last upload error: %v)", n, err)
	}
	if err != nil { // the data stays queued and is retried; not a loss yet
		s.logger.Warn("s3 spend log upload failed, will retry", "queued_objects", len(s.pending), "error", RedactSecrets(err.Error()))
	}
	return nil
}

func (s *s3Sink) open(now time.Time, hour string) {
	s.seq++
	utc := now.UTC()
	key := fmt.Sprintf("dt=%s/hour=%s/%s-%d-%d.jsonl.gz", utc.Format("2006-01-02"), utc.Format("15"), s.instance, now.UnixNano(), s.seq)
	if s.prefix != "" {
		key = s.prefix + "/" + key
	}
	o := &s3Object{key: key, hour: hour, started: now}
	o.zw = gzip.NewWriter(&o.buf)
	s.cur = o
}

// seal finishes the open stream and queues it for upload.
func (s *s3Sink) seal() {
	o := s.cur
	if o == nil {
		return
	}
	s.cur = nil
	_ = o.zw.Close()
	o.zw = nil
	o.body = o.buf.Bytes()
	o.hash = sigv4.HashPayload(o.body)
	s.pending = append(s.pending, o)
}

// enforceCap drops the oldest queued objects while the buffered compressed bytes exceed the cap.
func (s *s3Sink) enforceCap() {
	total := int64(0)
	if s.cur != nil {
		total += int64(s.cur.buf.Len())
	}
	for _, o := range s.pending {
		total += int64(len(o.body))
	}
	for total > s.maxBuffer && len(s.pending) > 0 {
		o := s.pending[0]
		s.pending = s.pending[1:]
		total -= int64(len(o.body))
		s.dropped.Add(int64(o.records))
		s.logger.Error("s3 spend log buffer full, dropping oldest object", "records", o.records, "key", o.key)
	}
	if total > s.maxBuffer && s.cur != nil { // a single open stream beyond the cap (cap smaller than one object)
		s.dropped.Add(int64(s.cur.records))
		s.logger.Error("s3 spend log buffer full, dropping open object", "records", s.cur.records)
		s.cur = nil
	}
}

// uploadPending uploads queued objects oldest first and stops at the first failure.
func (s *s3Sink) uploadPending(ctx context.Context, tries int) error {
	for len(s.pending) > 0 {
		o := s.pending[0]
		if err := s.put(ctx, o, tries); err != nil {
			return err
		}
		s.pending[0] = nil
		s.pending = s.pending[1:]
		s.uploaded.Add(1)
	}
	return nil
}

func (s *s3Sink) put(ctx context.Context, o *s3Object, tries int) error {
	target := s.base + "/" + escapeS3Key(o.key)
	_, _, err := sendRetry(ctx, s.client, tries, s.backoff, func(ctx context.Context) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, target, bytes.NewReader(o.body))
		if err != nil {
			return nil, errors.New("invalid object URL")
		}
		req.Header.Set("Content-Type", "application/gzip")
		if s.sse != "" {
			req.Header.Set("X-Amz-Server-Side-Encryption", s.sse)
			if s.kms != "" && s.sse == "aws:kms" {
				req.Header.Set("X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id", s.kms)
			}
		}
		if err := sigv4.Sign(req, o.hash, s.creds, sigv4.Options{Region: s.region, Service: "s3", S3: true}, s.now()); err != nil {
			return nil, err
		}
		return req, nil
	})
	if err != nil {
		return fmt.Errorf("s3 PutObject: %w", err)
	}
	return nil
}

// escapeS3Key percent-encodes an object key for the request path, keeping '/' and '='-free unreserved bytes.
func escapeS3Key(key string) string {
	parts := strings.Split(key, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

// Close seals the open stream and makes a last, bounded attempt to upload everything.
func (s *s3Sink) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()
	close(s.stop)
	<-s.done

	s.mu.Lock()
	defer s.mu.Unlock()
	s.seal()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	err := s.uploadPending(ctx, 3)
	s.client.CloseIdleConnections()
	if err != nil {
		lost := 0
		for _, o := range s.pending {
			lost += o.records
		}
		s.dropped.Add(int64(lost))
		s.pending = nil
		return fmt.Errorf("s3: %d records not uploaded at shutdown: %w", lost, err)
	}
	return nil
}
