package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"stllm/internal/core"
	"stllm/internal/guardrail"
	"stllm/internal/router"
)

// BenchmarkOTelRequestPath measures what trace collection adds to one request on the request goroutine:
// trace start (traceparent parsing, ids, sampling), one guardrail span, one cache span, one upstream attempt
// span with context propagation, and the final record. Export cost is measured separately
// (observe.BenchmarkOTelSinkRow).
func BenchmarkOTelRequestPath(b *testing.B) {
	a := &App{otel: &otelState{ratio: 1, parentBased: true, accept: true, propagate: true}}
	dep := &core.Deployment{ID: "dep1", ModelName: "gpt-4o", Provider: "openai", APIBase: "https://api.openai.com/v1"}
	r := httptest.NewRequest("POST", "/v1/chat/completions", nil)
	r.Header.Set("Traceparent", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	body := map[string]any{"model": "gpt-4o", "temperature": json.Number("0.2"), "max_tokens": json.Number("256")}
	up := http.Header{}
	var v guardrail.Verdict
	var fn router.Attempt = func(ctx context.Context, _ *core.Deployment, _ string) error {
		propagateTrace(ctx, up)
		return nil
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w := httptest.ResponseRecorder{HeaderMap: http.Header{}}
		st := &state{a: a, body: body, endpoint: core.EndpointChat}
		st.tr = a.startTrace(&w, r)
		t0 := st.tr.now()
		st.tr.guard("input", t0, &v)
		st.tr.cache("exact", t0, false, -1)
		_ = st.tr.wrapAttempt(st.endpoint, fn)(context.Background(), dep, "gpt-4o-2024-08-06")
		if st.tr.finish(st) == nil {
			b.Fatal("no trace")
		}
	}
}
