package kafka_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"sort"
	"sync"
	"testing"
	"time"

	"stllm/internal/kafka"
	"stllm/internal/kafka/kafkatest"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func newCluster(t *testing.T, o kafkatest.Options) *kafkatest.Cluster {
	t.Helper()
	if o.Topic == "" {
		o.Topic = "logs"
	}
	c, err := kafkatest.New(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func newProducer(t *testing.T, cfg kafka.Config) *kafka.Producer {
	t.Helper()
	if cfg.Topic == "" {
		cfg.Topic = "logs"
	}
	if cfg.Logger == nil {
		cfg.Logger = quiet()
	}
	if cfg.Linger == 0 {
		cfg.Linger = 2 * time.Millisecond
	}
	if cfg.RetryBackoff == 0 {
		cfg.RetryBackoff = 10 * time.Millisecond
		cfg.MaxRetryBackoff = 50 * time.Millisecond
	}
	if cfg.RequestTimeout == 0 {
		cfg.RequestTimeout = 2 * time.Second
	}
	p, err := kafka.NewProducer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = p.Close(ctx)
	})
	return p
}

func closeOK(t *testing.T, p *kafka.Producer, d time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	if err := p.Close(ctx); err != nil {
		t.Fatalf("close: %v (stats %+v)", err, p.Stats())
	}
}

// counts returns value → number of deliveries.
func counts(c *kafkatest.Cluster) map[string]int {
	m := map[string]int{}
	for _, msg := range c.Messages() {
		m[string(msg.Value)]++
	}
	return m
}

func send(t *testing.T, p *kafka.Producer, from, to int) {
	t.Helper()
	for i := from; i < to; i++ {
		if err := p.Enqueue(kafka.Record{Key: []byte(fmt.Sprintf("k%d", i)), Value: []byte(fmt.Sprintf("v%d", i)), Timestamp: int64(1000 + i)}); err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
	}
}

func TestProduceBasicAllVersions(t *testing.T) {
	for _, v := range []int16{3, 5, 7, 8} {
		for _, comp := range []int8{kafka.CompressionNone, kafka.CompressionGzip} {
			t.Run(fmt.Sprintf("produce_v%d_codec%d", v, comp), func(t *testing.T) {
				c := newCluster(t, kafkatest.Options{Brokers: 3, Partitions: 6, MaxProduceVersion: v, MaxMetadataVersion: v})
				p := newProducer(t, kafka.Config{Brokers: c.Addrs()[:1], Compression: comp, Acks: 1})
				send(t, p, 0, 500)
				closeOK(t, p, 5*time.Second)
				got := counts(c)
				if len(got) != 500 {
					t.Fatalf("delivered %d distinct records, want 500", len(got))
				}
				for k, n := range got {
					if n != 1 {
						t.Fatalf("%s delivered %d times", k, n)
					}
				}
				if c.Version(0) != v || c.Version(3) != v {
					t.Fatalf("negotiated produce v%d metadata v%d, want v%d", c.Version(0), c.Version(3), v)
				}
				st := p.Stats()
				if st.Delivered != 500 || st.Failed != 0 || st.Rejected != 0 || st.Buffered != 0 || st.BufferedBytes != 0 {
					t.Fatalf("stats %+v", st)
				}
				// Same key → same partition, and more than one partition is used.
				parts := map[int32]bool{}
				for _, m := range c.Messages() {
					parts[m.Partition] = true
					if m.Timestamp < 1000 || m.Timestamp >= 1500 {
						t.Fatalf("timestamp %d", m.Timestamp)
					}
				}
				if len(parts) < 2 {
					t.Fatalf("only %d partitions used", len(parts))
				}
			})
		}
	}
}

func TestKeyOrderWithinPartition(t *testing.T) {
	c := newCluster(t, kafkatest.Options{Brokers: 2, Partitions: 4})
	p := newProducer(t, kafka.Config{Brokers: c.Addrs(), BatchBytes: 256})
	for i := 0; i < 400; i++ {
		_ = p.Enqueue(kafka.Record{Key: []byte{byte('a' + i%5)}, Value: []byte(fmt.Sprintf("%c-%04d", 'a'+i%5, i))})
		if i == 200 {
			c.FailNext(0, 6, 7)
			c.FailNext(1, 19)
			c.FailNext(2, 5)
			c.FailNext(3, 3, 6, 6)
		}
	}
	closeOK(t, p, 10*time.Second)
	last := map[string]string{}
	keyPart := map[string]int32{}
	n := 0
	for _, m := range c.Messages() {
		k := string(m.Key)
		if pp, ok := keyPart[k]; ok && pp != m.Partition {
			t.Fatalf("key %s on partitions %d and %d", k, pp, m.Partition)
		}
		keyPart[k] = m.Partition
		if string(m.Value) <= last[k] {
			t.Fatalf("key %s out of order: %s after %s", k, m.Value, last[k])
		}
		last[k] = string(m.Value)
		n++
	}
	if n != 400 {
		t.Fatalf("got %d records", n)
	}
	if p.Stats().Retries == 0 {
		t.Fatal("expected retries")
	}
}

func TestLeaderMoveAndBrokerRestart(t *testing.T) {
	c := newCluster(t, kafkatest.Options{Brokers: 3, Partitions: 3})
	p := newProducer(t, kafka.Config{Brokers: c.Addrs()})
	send(t, p, 0, 100)
	waitDelivered(t, p, 100)
	// Broker 1 dies; its partition has no reachable leader for a while, then moves to broker 2.
	c.Stop(1)
	send(t, p, 100, 300)
	time.Sleep(150 * time.Millisecond)
	if d := p.Stats().Delivered; d >= 300 {
		t.Fatalf("delivered %d with a partition leader down", d)
	}
	c.MoveLeader(1, 2)
	waitDelivered(t, p, 300)
	// The whole cluster goes away and comes back.
	c.Stop(0)
	c.Stop(2)
	send(t, p, 300, 500)
	time.Sleep(100 * time.Millisecond)
	for _, id := range []int{0, 1, 2} {
		if err := c.Start(id); err != nil {
			t.Fatal(err)
		}
	}
	c.MoveLeader(1, 1)
	closeOK(t, p, 10*time.Second)
	got := counts(c)
	if len(got) != 500 {
		t.Fatalf("delivered %d distinct, want 500", len(got))
	}
}

func waitDelivered(t *testing.T, p *kafka.Producer, n int64) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for p.Stats().Delivered < n {
		if time.Now().After(deadline) {
			t.Fatalf("delivered %d, want %d (stats %+v)", p.Stats().Delivered, n, p.Stats())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A lost acknowledgement makes the producer resend: the records arrive twice, never zero times.
func TestLostAckDuplicatesNeverLoses(t *testing.T) {
	c := newCluster(t, kafkatest.Options{Partitions: 1})
	p := newProducer(t, kafka.Config{Brokers: c.Addrs()})
	c.DropAcks(1)
	send(t, p, 0, 50)
	closeOK(t, p, 5*time.Second)
	got := counts(c)
	dups := 0
	for i := 0; i < 50; i++ {
		n := got[fmt.Sprintf("v%d", i)]
		if n == 0 {
			t.Fatalf("record %d lost", i)
		}
		dups += n - 1
	}
	if dups == 0 {
		t.Fatal("expected duplicates after a dropped acknowledgement")
	}
	if st := p.Stats(); st.Delivered != 50 || st.Retries == 0 {
		t.Fatalf("stats %+v", st)
	}
}

func TestMessageTooLargeSplitsAndDrops(t *testing.T) {
	c := newCluster(t, kafkatest.Options{Partitions: 1, MaxBatchBytes: 600})
	p := newProducer(t, kafka.Config{Brokers: c.Addrs(), Linger: 30 * time.Millisecond})
	for i := 0; i < 40; i++ {
		_ = p.Enqueue(kafka.Record{Value: bytes.Repeat([]byte{byte('a' + i%26)}, 100)})
	}
	_ = p.Enqueue(kafka.Record{Value: bytes.Repeat([]byte("x"), 2000)}) // can never fit
	_ = p.Enqueue(kafka.Record{Value: []byte("after")})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := p.Close(ctx); err != nil {
		t.Fatalf("close: %v", err)
	}
	st := p.Stats()
	if st.Delivered != 41 || st.Failed != 1 {
		t.Fatalf("stats %+v", st)
	}
	msgs := c.Messages()
	if len(msgs) != 41 || string(msgs[40].Value) != "after" {
		t.Fatalf("got %d messages", len(msgs))
	}
}

func TestNonRetriableErrorDropsBatch(t *testing.T) {
	c := newCluster(t, kafkatest.Options{Partitions: 1})
	p := newProducer(t, kafka.Config{Brokers: c.Addrs()})
	c.FailNext(0, 29) // TOPIC_AUTHORIZATION_FAILED
	send(t, p, 0, 5)
	deadline := time.Now().Add(5 * time.Second)
	for p.Stats().Failed != 5 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	send(t, p, 5, 10)
	closeOK(t, p, 5*time.Second)
	if st := p.Stats(); st.Failed != 5 || st.Delivered != 5 {
		t.Fatalf("stats %+v", st)
	}
}

func TestBufferCapAndUnreachableCluster(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	p := newProducer(t, kafka.Config{Brokers: []string{addr}, MaxBufferBytes: 2000})
	accepted, rejected := 0, 0
	for i := 0; i < 100; i++ {
		if err := p.Enqueue(kafka.Record{Value: bytes.Repeat([]byte("x"), 100)}); err == nil {
			accepted++
		} else if err == kafka.ErrBufferFull {
			rejected++
		} else {
			t.Fatal(err)
		}
	}
	if accepted == 0 || rejected == 0 || accepted+rejected != 100 {
		t.Fatalf("accepted %d rejected %d", accepted, rejected)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	err := p.Close(ctx)
	if err == nil {
		t.Fatal("close must report undelivered records")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("close took %v", time.Since(start))
	}
	if st := p.Stats(); st.Failed != int64(accepted) || st.Rejected != int64(rejected) || st.Buffered != 0 {
		t.Fatalf("stats %+v", st)
	}
	if p.Enqueue(kafka.Record{Value: []byte("late")}) != kafka.ErrClosed {
		t.Fatal("enqueue after close must fail")
	}
}

// A broker that accepts connections but never answers must not hang Close.
func TestBlackholeBroker(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			defer nc.Close()
		}
	}()
	p := newProducer(t, kafka.Config{Brokers: []string{ln.Addr().String()}, RequestTimeout: 30 * time.Second})
	send(t, p, 0, 3)
	time.Sleep(50 * time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := p.Close(ctx); err == nil {
		t.Fatal("expected undelivered records")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("close took %v", time.Since(start))
	}
}

func TestSASL(t *testing.T) {
	for _, mech := range []string{kafka.SASLPlain, kafka.SASLScramSHA256, kafka.SASLScramSHA512} {
		t.Run(mech, func(t *testing.T) {
			c := newCluster(t, kafkatest.Options{Brokers: 2, Partitions: 2, SASLUser: "svc,a=b", SASLPassword: "p@ss word"})
			p := newProducer(t, kafka.Config{Brokers: c.Addrs(), SASL: &kafka.SASL{Mechanism: mech, Username: "svc,a=b", Password: "p@ss word"}})
			send(t, p, 0, 50)
			closeOK(t, p, 5*time.Second)
			if len(counts(c)) != 50 {
				t.Fatalf("delivered %d", len(counts(c)))
			}
			if ok, failed := c.Auth(); ok == 0 || failed != 0 {
				t.Fatalf("auth ok=%d failed=%d", ok, failed)
			}

			bad := newProducer(t, kafka.Config{Brokers: c.Addrs(), SASL: &kafka.SASL{Mechanism: mech, Username: "svc,a=b", Password: "wrong"}})
			send(t, bad, 0, 3)
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			if err := bad.Close(ctx); err == nil {
				t.Fatal("wrong password must not deliver")
			}
			if _, failed := c.Auth(); failed == 0 {
				t.Fatal("broker saw no failed authentication")
			}
			if len(counts(c)) != 50 {
				t.Fatal("records delivered with a wrong password")
			}
		})
	}
	t.Run("no credentials", func(t *testing.T) {
		c := newCluster(t, kafkatest.Options{SASLUser: "u", SASLPassword: "p"})
		p := newProducer(t, kafka.Config{Brokers: c.Addrs()})
		send(t, p, 0, 3)
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		if err := p.Close(ctx); err == nil || len(c.Messages()) != 0 {
			t.Fatal("unauthenticated producer must not deliver")
		}
	})
	t.Run("mechanism not offered", func(t *testing.T) {
		c := newCluster(t, kafkatest.Options{SASLUser: "u", SASLPassword: "p", Mechanisms: []string{"SCRAM-SHA-512"}})
		p := newProducer(t, kafka.Config{Brokers: c.Addrs(), SASL: &kafka.SASL{Mechanism: kafka.SASLPlain, Username: "u", Password: "p"}})
		send(t, p, 0, 3)
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		if err := p.Close(ctx); err == nil || len(c.Messages()) != 0 {
			t.Fatal("must not deliver")
		}
	})
}

func selfSigned(t *testing.T) (server *tls.Config, pool *x509.CertPool) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "kafka"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool = x509.NewCertPool()
	pool.AddCert(cert)
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, pool
}

func TestTLS(t *testing.T) {
	srv, pool := selfSigned(t)
	c := newCluster(t, kafkatest.Options{Brokers: 2, Partitions: 2, TLS: srv, SASLUser: "u", SASLPassword: "p"})
	p := newProducer(t, kafka.Config{Brokers: c.Addrs(), TLS: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		SASL: &kafka.SASL{Mechanism: kafka.SASLScramSHA256, Username: "u", Password: "p"}})
	send(t, p, 0, 40)
	closeOK(t, p, 5*time.Second)
	if len(counts(c)) != 40 {
		t.Fatalf("delivered %d", len(counts(c)))
	}
	// An untrusted certificate is refused; a plaintext client cannot talk to a TLS listener.
	for name, cfg := range map[string]*tls.Config{"untrusted": {MinVersion: tls.VersionTLS12}, "plaintext": nil} {
		bad := newProducer(t, kafka.Config{Brokers: c.Addrs(), TLS: cfg, SASL: &kafka.SASL{Mechanism: kafka.SASLPlain, Username: "u", Password: "p"}})
		send(t, bad, 0, 2)
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		if err := bad.Close(ctx); err == nil {
			t.Fatalf("%s: must not deliver", name)
		}
		cancel()
	}
	if len(counts(c)) != 40 {
		t.Fatal("records delivered over an untrusted connection")
	}
}

func TestRoundRobinSpreadsEvenly(t *testing.T) {
	c := newCluster(t, kafkatest.Options{Brokers: 2, Partitions: 4})
	p := newProducer(t, kafka.Config{Brokers: c.Addrs(), Partitioner: "round_robin"})
	send(t, p, 0, 400)
	closeOK(t, p, 5*time.Second)
	per := map[int32]int{}
	for _, m := range c.Messages() {
		per[m.Partition]++
	}
	for part, n := range per {
		if n != 100 {
			t.Fatalf("partition %d got %d", part, n)
		}
	}
}

func TestConcurrentEnqueue(t *testing.T) {
	c := newCluster(t, kafkatest.Options{Brokers: 3, Partitions: 5})
	p := newProducer(t, kafka.Config{Brokers: c.Addrs(), Compression: kafka.CompressionGzip})
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				_ = p.Enqueue(kafka.Record{Key: []byte(fmt.Sprintf("%d-%d", g, i)), Value: []byte(fmt.Sprintf("%d-%d", g, i))})
			}
		}()
	}
	go func() {
		time.Sleep(5 * time.Millisecond)
		c.MoveLeader(0, 1)
		c.FailNext(2, 6, 7, 5)
	}()
	wg.Wait()
	closeOK(t, p, 10*time.Second)
	got := counts(c)
	if len(got) != 4000 {
		t.Fatalf("delivered %d distinct", len(got))
	}
	keys := make([]string, 0, len(got))
	for k, n := range got {
		if n != 1 {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	if len(keys) != 0 {
		t.Fatalf("duplicates without a lost ack: %v", keys[:min(5, len(keys))])
	}
}

func TestConfigValidation(t *testing.T) {
	bad := []kafka.Config{
		{Topic: "t"},
		{Brokers: []string{"nohost"}, Topic: "t"},
		{Brokers: []string{"h:0"}, Topic: "t"},
		{Brokers: []string{"h:9092"}},
		{Brokers: []string{"h:9092"}, Topic: "bad topic"},
		{Brokers: []string{"h:9092"}, Topic: "t", Acks: 2},
		{Brokers: []string{"h:9092"}, Topic: "t", Compression: 3},
		{Brokers: []string{"h:9092"}, Topic: "t", Partitioner: "sticky"},
		{Brokers: []string{"h:9092"}, Topic: "t", SASL: &kafka.SASL{Mechanism: "GSSAPI", Username: "u", Password: "p"}},
		{Brokers: []string{"h:9092"}, Topic: "t", SASL: &kafka.SASL{Mechanism: "PLAIN", Username: "u"}},
		{Brokers: []string{"h:9092"}, Topic: "t", SASL: &kafka.SASL{Mechanism: "PLAIN", Username: "u\x00x", Password: "p"}},
	}
	for i, cfg := range bad {
		if p, err := kafka.NewProducer(cfg); err == nil {
			_ = p.Close(context.Background())
			t.Fatalf("config %d accepted", i)
		}
	}
}
