package server

import (
	"net"
	"strings"
	"testing"
)

// router.connect_error_status: an upstream that cannot be reached at all answers 502 by default and 500 (LiteLLM's
// APIConnectionError status) with the switch; an error status the upstream itself answered is never rewritten.
func TestConnectErrorStatusIsConfigurable(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dead := "http://" + ln.Addr().String() + "/v1"
	ln.Close() // nothing listens there any more: connection refused
	for want, routerLine := range map[int]string{502: "", 500: "  connect_error_status: 500\n"} {
		h := newTunedHarness(t, "", routerLine, "")
		r := h.do("POST", "/model/new", masterKey, map[string]any{"model_name": "unreachable",
			"litellm_params": map[string]any{"model": "openai/x", "api_base": dead, "api_key": "sk-unused-000000"}})
		if r.Status != 200 {
			t.Fatalf("model/new: %d %s", r.Status, r.Body)
		}
		key, hash := h.genKey(nil)
		r = h.do("POST", "/v1/chat/completions", key, chatBody("unreachable", "x"))
		if r.Status != want {
			t.Fatalf("connect_error_status %d: got %d %s", want, r.Status, r.Body)
		}
		if strings.Contains(string(r.Body), ln.Addr().String()) {
			t.Fatalf("error leaks the upstream address: %s", r.Body)
		}
		eventually(t, "connect error row", func() bool {
			rows := h.spendRows(hash)
			return len(rows) == 1 && int(num(rows[0]["http_status"])) == want
		})
		// A status the upstream itself answered is not rewritten: "bad-request" answers 400 in both modes.
		if r := h.do("POST", "/v1/chat/completions", key, chatBody("bad-request", "x")); r.Status != 400 {
			t.Fatalf("bad-request: %d %s", r.Status, r.Body)
		}
	}
}
