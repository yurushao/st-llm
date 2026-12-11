package observe

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"stllm/internal/config"
	"stllm/internal/core"
	"stllm/internal/kafka"
)

// kafkaSink publishes each spend log as one JSON message to a Kafka topic (internal/kafka: a produce-only client
// on the standard library). The message key is the request id, so with the default hash partitioner every
// record of a request lands on one partition and consumers can de-duplicate by key.
//
// Delivery is at-least-once: there is no idempotent producer, so a batch whose acknowledgement was lost (broker
// restart, leader change, timeout) is sent again and may appear twice. Records wait in a bounded in-memory
// buffer (max_buffer_mb, default 64) while the cluster is unreachable; when it is full new records are dropped
// and counted. Nothing here runs on the request path.
type kafkaSink struct {
	p      *kafka.Producer
	logger *slog.Logger
	flush  time.Duration
}

func newKafkaSink(c config.Callback, logger *slog.Logger) (*kafkaSink, error) {
	if len(c.Brokers) == 0 {
		return nil, errors.New("kafka 回调需要配置 brokers（host:port 列表）")
	}
	if strings.TrimSpace(c.Topic) == "" {
		return nil, errors.New("kafka 回调需要配置 topic")
	}
	cfg := kafka.Config{
		Brokers: c.Brokers, Topic: strings.TrimSpace(c.Topic), ClientID: strings.TrimSpace(c.ClientID),
		Partitioner: strings.ToLower(strings.TrimSpace(c.Partitioner)), RequestTimeout: c.Timeout.D(),
		Linger: c.FlushInterval.D(), MaxBufferBytes: int64(c.MaxBufferMB) << 20, Logger: logger,
	}
	if c.BatchSize > 0 { // batch_size is in KiB for this sink (records vary too much in size to count them)
		cfg.BatchBytes = c.BatchSize << 10
	}
	switch strings.ToLower(strings.TrimSpace(c.Acks)) {
	case "", "all", "-1":
		cfg.Acks = -1
	case "1", "leader":
		cfg.Acks = 1
	default:
		return nil, errors.New(`kafka 回调的 acks 只能是 "1" 或 "all"`)
	}
	if boolOr(c.Compress, true) {
		cfg.Compression = kafka.CompressionGzip
	}
	mech := strings.ToUpper(strings.TrimSpace(c.SASLMechanism))
	if mech == "" && (c.Username != "" || c.Password != "") {
		mech = kafka.SASLPlain
	}
	if mech != "" {
		cfg.SASL = &kafka.SASL{Mechanism: mech, Username: c.Username, Password: c.Password}
	}
	if c.TLS || c.CAFile != "" || c.SkipTLSVerify || c.TLSCertFile != "" {
		tc := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: c.SkipTLSVerify} //nolint:gosec // operator opt-in
		if c.CAFile != "" {
			pem, err := os.ReadFile(c.CAFile)
			if err != nil {
				return nil, fmt.Errorf("读取 ca_file 失败: %w", err)
			}
			pool, err := x509.SystemCertPool()
			if err != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			if !pool.AppendCertsFromPEM(pem) {
				return nil, errors.New("ca_file 中没有可用的 PEM 证书")
			}
			tc.RootCAs = pool
		}
		if c.TLSCertFile != "" || c.TLSKeyFile != "" {
			cert, err := tls.LoadX509KeyPair(c.TLSCertFile, c.TLSKeyFile)
			if err != nil {
				return nil, fmt.Errorf("读取 kafka 客户端证书失败: %w", err)
			}
			tc.Certificates = []tls.Certificate{cert}
		}
		cfg.TLS = tc
	}
	if cfg.SASL != nil && cfg.SASL.Mechanism == kafka.SASLPlain && cfg.TLS == nil {
		logger.Warn("kafka callback uses SASL/PLAIN without TLS: the password is sent in clear text")
	}
	p, err := kafka.NewProducer(cfg)
	if err != nil {
		return nil, fmt.Errorf("kafka 回调配置无效: %s", strings.TrimPrefix(err.Error(), "kafka: "))
	}
	return &kafkaSink{p: p, logger: logger, flush: 20 * time.Second}, nil
}

func (s *kafkaSink) Name() string { return "kafka" }

func (s *kafkaSink) Write(_ context.Context, logs []core.SpendLog) error {
	rejected := 0
	var last error
	for i := range logs {
		var line bytes.Buffer
		enc := json.NewEncoder(&line)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(&logs[i]); err != nil {
			continue
		}
		value := bytes.TrimRight(line.Bytes(), "\n")
		ts := logs[i].EndTime
		if ts.IsZero() {
			ts = time.Now()
		}
		rec := kafka.Record{Value: value, Timestamp: ts.UnixMilli()}
		if logs[i].RequestID != "" {
			rec.Key = []byte(logs[i].RequestID)
		}
		if err := s.p.Enqueue(rec); err != nil {
			rejected++
			last = err
		}
	}
	if rejected > 0 {
		return fmt.Errorf("kafka: %d of %d records dropped: %w", rejected, len(logs), last)
	}
	return nil
}

// Close flushes the buffer for a bounded time and reports what could not be delivered.
func (s *kafkaSink) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), s.flush)
	defer cancel()
	err := s.p.Close(ctx)
	st := s.p.Stats()
	s.logger.Info("kafka callback closed", "delivered", st.Delivered, "retries", st.Retries, "failed", st.Failed, "rejected", st.Rejected)
	return err
}
