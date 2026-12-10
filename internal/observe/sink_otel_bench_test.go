package observe

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"stllm/internal/core"
	"stllm/internal/otel"
)

// BenchmarkOTelSinkRow measures the whole export cost of one request row with three child spans: conversion,
// queueing, protobuf encoding, gzip and the HTTP round trip to a discarding receiver.
func BenchmarkOTelSinkRow(b *testing.B) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
	}))
	defer srv.Close()
	s, err := NewOTelSink(OTelOptions{Exporter: otel.Config{Endpoint: srv.URL, Traces: true, QueueSize: 1 << 20, FlushInterval: time.Millisecond,
		Resource: otel.Resource{Attrs: []otel.KV{otel.String("service.name", "stllm")}}}, SampleAll: true})
	if err != nil {
		b.Fatal(err)
	}
	batch := make([]core.SpendLog, 500)
	for i := range batch {
		batch[i] = tracedLog()
	}
	b.ReportAllocs()
	b.ResetTimer()
	for n := 0; n < b.N; n += len(batch) {
		_ = s.Write(context.Background(), batch)
		for s.Stats().SpansExported+s.Stats().SpansDropped < int64(n+len(batch))*4 {
			time.Sleep(50 * time.Microsecond)
		}
	}
	b.StopTimer()
	_ = s.Close()
}
