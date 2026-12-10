package provider

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"syscall"
	"testing"

	"stllm/internal/core"
)

// A Guarded deployment must have every direct connection vetted by GuardControl; unguarded ones must not.
func TestGuardedDeploymentDialControl(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	var checked atomic.Int32
	c := New(Options{GuardControl: func(_, _ string, _ syscall.RawConn) error {
		checked.Add(1)
		return errors.New("address not allowed")
	}})
	defer c.Close()
	dep := &core.Deployment{Provider: "custom", Format: core.FormatOpenAI, APIBase: srv.URL, UpstreamModel: "m"}
	call := Call{Endpoint: core.EndpointChat, Model: "m", Body: []byte(`{}`)}

	if _, err := c.Do(context.Background(), dep, call); err != nil {
		t.Fatalf("unguarded deployment must connect: %v", err)
	}
	guarded := *dep
	guarded.Guarded = true
	_, err := c.Do(context.Background(), &guarded, call)
	if e := core.AsError(err); err == nil || e.Status != 502 || !e.Upstream {
		t.Fatalf("guarded deployment to a rejected address must fail with 502, got %v", err)
	}
	if hits.Load() != 1 || checked.Load() == 0 {
		t.Fatalf("server hits=%d guard checks=%d", hits.Load(), checked.Load())
	}
}
