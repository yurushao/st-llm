package config

import (
	"strings"
	"testing"
)

func TestConnectErrorStatus(t *testing.T) {
	const base = "general: { master_key: sk-master-0123456789abcdef }\n"
	for in, want := range map[string]int{
		"": 502, "router: { connect_error_status: 502 }": 502, "router: { connect_error_status: 500 }": 500,
	} {
		cfg, err := Parse([]byte(base + in))
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if cfg.Router.ConnectErrorStatus != want {
			t.Errorf("%q: status = %d, want %d", in, cfg.Router.ConnectErrorStatus, want)
		}
	}
	for _, bad := range []string{"503", "200", "408", "-1"} {
		if _, err := Parse([]byte(base + "router: { connect_error_status: " + bad + " }")); err == nil || !strings.Contains(err.Error(), "connect_error_status") {
			t.Errorf("status %s: want a connect_error_status error, got %v", bad, err)
		}
	}
}

func TestKafkaCallbackFields(t *testing.T) {
	cfg, err := Parse([]byte(`general: { master_key: sk-master-0123456789abcdef }
logging:
  callbacks:
    - type: kafka
      brokers: ["k1:9092", "k2:9092"]
      topic: stllm-logs
      acks: all
      sasl_mechanism: SCRAM-SHA-512
      username: gw
      password: pw
      tls: true
      client_id: gw-1
      partitioner: round_robin
      timeout: 5s
`))
	if err != nil {
		t.Fatal(err)
	}
	c := cfg.Logging.Callbacks[0]
	if len(c.Brokers) != 2 || c.Topic != "stllm-logs" || c.Acks != "all" || c.SASLMechanism != "SCRAM-SHA-512" || !c.TLS ||
		c.ClientID != "gw-1" || c.Partitioner != "round_robin" || c.Timeout.D().Seconds() != 5 {
		t.Fatalf("%+v", c)
	}
}
