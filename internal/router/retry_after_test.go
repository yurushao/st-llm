package router

import (
	"testing"
	"time"

	"stllm/internal/config"
	"stllm/internal/core"
)

// router.retry_after is a floor under the jittered backoff; it never shortens an upstream Retry-After.
func TestRetryAfterIsABackoffFloor(t *testing.T) {
	mk := func(retryAfter int) (*Router, *settings) {
		r := New(config.Router{RetryBackoff: config.Duration(10 * time.Millisecond), MaxRetryBackoff: config.Duration(40 * time.Millisecond), RetryAfter: retryAfter}, nil, Options{})
		return r, &r.snap.Load().cfg
	}
	r, cfg := mk(0)
	for i := 0; i < 50; i++ {
		if d := r.backoffFor(cfg, i%4, nil, false); d < 0 || d > 40*time.Millisecond {
			t.Fatalf("backoff without retry_after out of range: %s", d)
		}
	}
	r, cfg = mk(2)
	for i := 0; i < 50; i++ {
		if d := r.backoffFor(cfg, i%4, nil, false); d != 2*time.Second {
			t.Fatalf("backoff with retry_after=2: %s", d)
		}
	}
	// An upstream Retry-After within the cap still wins for the same deployment.
	last := &core.Error{RetryAfter: 30 * time.Millisecond}
	if d := r.backoffFor(cfg, 0, last, true); d != 30*time.Millisecond {
		t.Fatalf("upstream Retry-After: %s", d)
	}
	if _, cfg := mk(-5); cfg.retryAfter != 0 {
		t.Fatalf("negative retry_after not clamped: %s", cfg.retryAfter)
	}
}
