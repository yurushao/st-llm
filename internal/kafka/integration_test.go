package kafka_test

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"stllm/internal/kafka"
)

// TestRealBroker produces to a real Kafka broker. It is skipped unless STLLM_TEST_KAFKA_ADDR is set:
//
//	STLLM_TEST_KAFKA_ADDR=localhost:19092 STLLM_TEST_KAFKA_TOPIC=it-basic \
//	  [STLLM_TEST_KAFKA_SASL=PLAIN STLLM_TEST_KAFKA_USER=gw STLLM_TEST_KAFKA_PASSWORD=...] \
//	  [STLLM_TEST_KAFKA_N=3000 STLLM_TEST_KAFKA_TAG=run1 STLLM_TEST_KAFKA_GZIP=1 STLLM_TEST_KAFKA_ACKS=1] \
//	  go test ./internal/kafka -run TestRealBroker -v
//
// Every record has key "<tag>-<i>" and value `{"tag":"<tag>","i":<i>,"pad":"…"}`; what arrived is checked with
// the broker's own console consumer (see README, "对真实服务的验证情况").
func TestRealBroker(t *testing.T) {
	addr := os.Getenv("STLLM_TEST_KAFKA_ADDR")
	if addr == "" {
		t.Skip("STLLM_TEST_KAFKA_ADDR not set")
	}
	n, _ := strconv.Atoi(os.Getenv("STLLM_TEST_KAFKA_N"))
	if n <= 0 {
		n = 1000
	}
	tag := os.Getenv("STLLM_TEST_KAFKA_TAG")
	if tag == "" {
		tag = fmt.Sprintf("run%d", time.Now().UnixNano())
	}
	cfg := kafka.Config{Brokers: strings.Split(addr, ","), Topic: os.Getenv("STLLM_TEST_KAFKA_TOPIC"), RequestTimeout: 5 * time.Second}
	if os.Getenv("STLLM_TEST_KAFKA_GZIP") == "1" {
		cfg.Compression = kafka.CompressionGzip
	}
	if os.Getenv("STLLM_TEST_KAFKA_ACKS") == "1" {
		cfg.Acks = 1
	}
	if mech := os.Getenv("STLLM_TEST_KAFKA_SASL"); mech != "" {
		cfg.SASL = &kafka.SASL{Mechanism: mech, Username: os.Getenv("STLLM_TEST_KAFKA_USER"), Password: os.Getenv("STLLM_TEST_KAFKA_PASSWORD")}
	}
	p, err := kafka.NewProducer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	pad := strings.Repeat("填充", 40)
	for i := 0; i < n; i++ {
		rec := kafka.Record{Key: []byte(fmt.Sprintf("%s-%d", tag, i)), Value: []byte(fmt.Sprintf(`{"tag":%q,"i":%d,"pad":%q}`, tag, i, pad)),
			Timestamp: time.Now().UnixMilli(), Headers: []kafka.Header{{Key: "src", Value: []byte("stllm-test")}}}
		if err := p.Enqueue(rec); err != nil {
			t.Fatalf("enqueue %d: %v", i, err)
		}
		if i%500 == 499 {
			time.Sleep(20 * time.Millisecond)
		}
	}
	wantFail := os.Getenv("STLLM_TEST_KAFKA_EXPECT_FAIL") == "1"
	timeout := 30 * time.Second
	if wantFail {
		timeout = 3 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	err = p.Close(ctx)
	st := p.Stats()
	t.Logf("tag=%s stats=%+v close=%v", tag, st, err)
	if wantFail {
		if err == nil || st.Delivered != 0 {
			t.Fatalf("expected no delivery, got %+v (%v)", st, err)
		}
		return
	}
	if err != nil || st.Delivered != int64(n) || st.Failed != 0 {
		t.Fatalf("not all records delivered: %+v (%v)", st, err)
	}
}
