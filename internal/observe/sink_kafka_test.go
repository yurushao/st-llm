package observe

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"stllm/internal/config"
	"stllm/internal/core"
	"stllm/internal/kafka/kafkatest"
)

func kafkaTestLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestKafkaSinkDeliversJSONKeyedByRequestID(t *testing.T) {
	c, err := kafkatest.New(kafkatest.Options{Brokers: 2, Partitions: 3, Topic: "stllm-logs", SASLUser: "gw", SASLPassword: "secret"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	sinks, err := NewSinks([]config.Callback{{Type: "kafka", Brokers: c.Addrs(), Topic: "stllm-logs", Username: "gw", Password: "secret",
		SASLMechanism: "scram-sha-256", Acks: "all", FlushInterval: config.Duration(5 * time.Millisecond)}}, kafkaTestLogger())
	if err != nil {
		t.Fatal(err)
	}
	s := sinks[0]
	if s.Name() != "kafka" {
		t.Fatal(s.Name())
	}
	logs := extLogs(120, "kreq")
	logs[7].RequestBody = `{"messages":[{"role":"user","content":"你好 <b>&"}]}`
	if err := s.Write(context.Background(), logs[:60]); err != nil {
		t.Fatal(err)
	}
	c.FailNext(0, 6)
	c.DropAcks(1)
	if err := s.Write(context.Background(), logs[60:]); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	keyPart := map[string]int32{}
	for _, m := range c.Messages() {
		var got core.SpendLog
		if err := json.Unmarshal(m.Value, &got); err != nil {
			t.Fatalf("value is not a spend log: %v", err)
		}
		if string(m.Key) != got.RequestID {
			t.Fatalf("key %q for request %q", m.Key, got.RequestID)
		}
		if strings.HasSuffix(string(m.Value), "\n") {
			t.Fatal("value has a trailing newline")
		}
		if p, ok := keyPart[got.RequestID]; ok && p != m.Partition {
			t.Fatal("one key on two partitions")
		}
		keyPart[got.RequestID] = m.Partition
		seen[got.RequestID]++
		if got.RequestID == logs[7].RequestID && got.RequestBody != logs[7].RequestBody {
			t.Fatalf("payload changed: %q", got.RequestBody)
		}
		if m.Timestamp != logs[0].EndTime.UnixMilli() && m.Timestamp <= 0 {
			t.Fatalf("timestamp %d", m.Timestamp)
		}
	}
	if len(seen) != 120 {
		t.Fatalf("delivered %d distinct records, want 120", len(seen))
	}
	if ok, _ := c.Auth(); ok == 0 {
		t.Fatal("no SASL authentication happened")
	}
}

func TestKafkaSinkBufferFullReportsDrops(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	s, err := newKafkaSink(config.Callback{Brokers: []string{addr}, Topic: "t", MaxBufferMB: 1, Timeout: config.Duration(200 * time.Millisecond)}, kafkaTestLogger())
	if err != nil {
		t.Fatal(err)
	}
	s.flush = 200 * time.Millisecond
	logs := extLogs(50, "big")
	for i := range logs {
		logs[i].RequestBody = strings.Repeat("x", 64<<10)
	}
	if err := s.Write(context.Background(), logs); err == nil || !strings.Contains(err.Error(), "dropped") {
		t.Fatalf("want a drop report, got %v", err)
	}
	start := time.Now()
	if err := s.Close(); err == nil {
		t.Fatal("close must report undelivered records")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("close took %v", time.Since(start))
	}
}

func TestKafkaSinkConfigErrors(t *testing.T) {
	for name, c := range map[string]config.Callback{
		"no brokers":   {Type: "kafka", Topic: "t"},
		"no topic":     {Type: "kafka", Brokers: []string{"h:9092"}},
		"bad acks":     {Type: "kafka", Brokers: []string{"h:9092"}, Topic: "t", Acks: "0"},
		"bad mech":     {Type: "kafka", Brokers: []string{"h:9092"}, Topic: "t", SASLMechanism: "GSSAPI", Username: "u", Password: "p"},
		"no password":  {Type: "kafka", Brokers: []string{"h:9092"}, Topic: "t", SASLMechanism: "PLAIN", Username: "u"},
		"bad broker":   {Type: "kafka", Brokers: []string{"http://h:9092/x"}, Topic: "t"},
		"missing ca":   {Type: "kafka", Brokers: []string{"h:9092"}, Topic: "t", CAFile: "/nonexistent/ca.pem"},
		"missing cert": {Type: "kafka", Brokers: []string{"h:9092"}, Topic: "t", TLSCertFile: "/nonexistent/c.pem", TLSKeyFile: "/nonexistent/k.pem"},
		"partitioner":  {Type: "kafka", Brokers: []string{"h:9092"}, Topic: "t", Partitioner: "sticky"},
	} {
		if sinks, err := NewSinks([]config.Callback{c}, kafkaTestLogger()); err == nil {
			for _, s := range sinks {
				_ = s.Close()
			}
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "secret") {
			t.Errorf("%s: error leaks", name)
		}
	}
}
