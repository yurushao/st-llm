package router

import (
	"context"
	"fmt"
	"testing"

	"stllm/internal/core"
)

func benchRouter(strategy string) *Router {
	cfg := baseCfg()
	cfg.Strategy = strategy
	deps := make([]*core.Deployment, 8)
	for i := range deps {
		deps[i] = dep(fmt.Sprintf("d%d", i), "m", func(d *core.Deployment) { d.Weight = i + 1; d.RPM = 1 << 40; d.TPM = 1 << 50 })
	}
	return New(cfg, deps, Options{})
}

func BenchmarkExecuteParallel(b *testing.B) {
	for _, strategy := range []string{"simple-shuffle", "least-busy", "latency-based-routing", "usage-based-routing", "cost-based-routing"} {
		b.Run(strategy, func(b *testing.B) {
			r := benchRouter(strategy)
			ctx := context.Background()
			req := Request{Model: "m", Mode: core.ModeChat, EstTokens: 100}
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					l, err := r.Execute(ctx, req, okFn)
					if err != nil {
						b.Fatal(err)
					}
					l.Done(120, nil)
				}
			})
		})
	}
}
