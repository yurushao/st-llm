package secretmgr

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseRef(t *testing.T) {
	good := map[string][3]string{
		"vault/secret/stllm/openai#api_key": {"vault", "secret/stllm/openai", "api_key"},
		"aliyun_kms/stllm-master#_raw":      {"aliyun_kms", "stllm-master", "_raw"},
		"v2/kv/a.b/c_d#f-1":                 {"v2", "kv/a.b/c_d", "f-1"},
	}
	for in, want := range good {
		s, p, f, ok := ParseRef(in)
		if !ok || s != want[0] || p != want[1] || f != want[2] {
			t.Errorf("ParseRef(%q) = %q %q %q %v", in, s, p, f, ok)
		}
	}
	bad := []string{
		"", "vault", "vault/", "vault/secret/x", // no field
		"vault/secret/x#", "vault//x#f", "vault/a/../b#f", "vault/./a#f", "vault/a/#f",
		"Vault/a#f", "vault/a b#f", "vault/a#f#g", "vault/a?x=1#f", "https://host/path#frag",
		"os.environ/NAME", "deepseek/deepseek-chat", "openrouter/meta/llama-3#x y", "/a#f",
		"vault/" + strings.Repeat("a", 2000) + "#f",
	}
	for _, in := range bad {
		if _, _, _, ok := ParseRef(in); ok {
			t.Errorf("ParseRef(%q) accepted", in)
		}
	}
}

type fakeResolver struct {
	scheme string
	vals   map[string]string
	closed atomic.Bool
}

func (f *fakeResolver) Scheme() string { return f.scheme }
func (f *fakeResolver) Resolve(_ context.Context, path, field string) (string, error) {
	v, ok := f.vals[path+"#"+field]
	if !ok {
		return "", ErrNotFound
	}
	return v, nil
}
func (f *fakeResolver) Close() { f.closed.Store(true) }

func TestRegistry(t *testing.T) {
	fr := &fakeResolver{scheme: "vault", vals: map[string]string{"secret/a#k": "v1", "secret/gw#master": "mk", "secret/e#k": ""}}
	reg, err := NewRegistry(fr)
	if err != nil {
		t.Fatal(err)
	}
	if !reg.IsRef("vault/secret/a#k") || reg.IsRef("other/secret/a#k") || reg.IsRef("vault/secret/a") {
		t.Fatal("IsRef")
	}
	if v, err := reg.Resolve(context.Background(), "vault/secret/a#k"); err != nil || v != "v1" {
		t.Fatalf("Resolve = %q, %v", v, err)
	}
	if _, err := reg.Resolve(context.Background(), "vault/secret/e#k"); err == nil {
		t.Fatal("empty value must be an error")
	}
	if _, err := reg.Resolve(context.Background(), "vault/secret/missing#k"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	if _, err := reg.Resolve(context.Background(), "nope/secret/a#k"); err == nil {
		t.Fatal("unknown scheme must fail")
	}

	// admin policy
	reg.Protect("vault/secret/gw#master")
	if err := reg.AdminAllowed("vault/secret/gw#other_field"); err == nil {
		t.Fatal("every field of a protected secret must be refused")
	}
	if err := reg.AdminAllowed("vault/secret/a#k"); err != nil {
		t.Fatal(err)
	}
	reg.SetAdminPrefixes("vault", []string{"secret/providers/"})
	if err := reg.AdminAllowed("vault/secret/a#k"); err == nil {
		t.Fatal("outside prefix must be refused")
	}
	if err := reg.AdminAllowed("vault/secret/providers/x#k"); err != nil {
		t.Fatal(err)
	}
	if err := reg.AdminAllowed("vault/secret/providers-evil/x#k"); err == nil {
		t.Fatal("prefix must match on a segment boundary")
	}

	// nil registry is inert
	var nilReg *Registry
	if nilReg.IsRef("vault/a/b#c") || nilReg.Has("vault") || nilReg.Version() != 0 || nilReg.Schemes() != nil {
		t.Fatal("nil registry")
	}
	nilReg.Protect("vault/a/b#c")
	if _, err := NewRegistry(fr, fr); err == nil {
		t.Fatal("duplicate scheme accepted")
	}
}

func TestPool(t *testing.T) {
	p := NewPool(2)
	var built []*fakeResolver
	get := func(key string) Resolver {
		r, err := p.Get(key, func() (Resolver, error) {
			f := &fakeResolver{scheme: "s"}
			built = append(built, f)
			return f, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	a := get("a")
	if get("a") != a {
		t.Fatal("pool did not reuse")
	}
	get("b")
	get("a") // a is now more recent than b
	get("c") // evicts b
	if p.Len() != 2 || !built[1].closed.Load() || built[0].closed.Load() {
		t.Fatalf("eviction wrong: len=%d", p.Len())
	}
	if _, err := p.Get("x", func() (Resolver, error) { return nil, errors.New("boom") }); err == nil {
		t.Fatal("build error swallowed")
	}
}

// backend is a controllable fetchFunc.
type backend struct {
	mu    sync.Mutex
	data  map[string]map[string]string
	fail  error
	lease time.Duration
	calls int
}

func (b *backend) fetch(_ context.Context, path string) (map[string]string, time.Duration, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls++
	if b.fail != nil {
		return nil, 0, b.fail
	}
	f, ok := b.data[path]
	if !ok {
		return nil, 0, ErrNotFound
	}
	cp := map[string]string{}
	for k, v := range f {
		cp[k] = v
	}
	return cp, b.lease, nil
}

func (b *backend) set(path, field, val string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.data[path] == nil {
		b.data[path] = map[string]string{}
	}
	b.data[path][field] = val
}

func (b *backend) setFail(err error) {
	b.mu.Lock()
	b.fail = err
	b.mu.Unlock()
}

func (b *backend) callCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.calls
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func TestCachedFailClosedAndKeepLastGood(t *testing.T) {
	ctx := context.Background()
	be := &backend{data: map[string]map[string]string{"p": {"k": "v1", "empty": ""}}}
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	c := newCached("vault", time.Hour, nil, be.fetch) // long ttl: the background loop never fires
	c.now = clk.now
	defer c.Close()

	// fail closed: first read of an unreadable path is an error
	be.setFail(errors.New("connection refused"))
	if _, err := c.Resolve(ctx, "p", "k"); err == nil {
		t.Fatal("first read must fail closed")
	}
	be.setFail(nil)
	if _, err := c.Resolve(ctx, "missing", "k"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing path: %v", err)
	}
	if v, err := c.Resolve(ctx, "p", "k"); err != nil || v != "v1" {
		t.Fatalf("got %q %v", v, err)
	}
	if _, err := c.Resolve(ctx, "p", "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing field: %v", err)
	}
	if _, err := c.Resolve(ctx, "p", "empty"); err == nil {
		t.Fatal("empty field must be an error")
	}

	// cached within ttl: no backend call
	n := be.callCount()
	for i := 0; i < 5; i++ {
		if v, _ := c.Resolve(ctx, "p", "k"); v != "v1" {
			t.Fatal("cache miss")
		}
	}
	if be.callCount() != n {
		t.Fatal("fresh entry hit the backend")
	}

	// rotation is seen after the ttl and bumps the version
	be.set("p", "k", "v2")
	if v, _ := c.Resolve(ctx, "p", "k"); v != "v1" {
		t.Fatal("rotation visible before ttl")
	}
	v0 := c.Version()
	clk.add(time.Hour + time.Second)
	if v, _ := c.Resolve(ctx, "p", "k"); v != "v2" {
		t.Fatalf("rotation not picked up: %q", v)
	}
	if c.Version() != v0+1 {
		t.Fatalf("version %d -> %d", v0, c.Version())
	}

	// keep-last-good: backend down after the ttl → stale value, never empty, never an error
	be.setFail(errors.New("vault is sealed"))
	clk.add(2 * time.Hour)
	if v, err := c.Resolve(ctx, "p", "k"); err != nil || v != "v2" {
		t.Fatalf("keep-last-good: %q %v", v, err)
	}
	// ... and it does not hammer the failing backend on every call
	n = be.callCount()
	if v, _ := c.Resolve(ctx, "p", "k"); v != "v2" || be.callCount() != n {
		t.Fatal("stale value should be served without a backend call for a short while")
	}
	// even a "not found" answer keeps the last good value
	be.setFail(ErrNotFound)
	clk.add(time.Minute)
	if v, err := c.Resolve(ctx, "p", "k"); err != nil || v != "v2" {
		t.Fatalf("keep-last-good on not found: %q %v", v, err)
	}
	// recovery
	be.setFail(nil)
	be.set("p", "k", "v3")
	clk.add(time.Minute)
	if v, _ := c.Resolve(ctx, "p", "k"); v != "v3" {
		t.Fatalf("recovery: %q", v)
	}
}

func TestCachedLeaseShortensTTL(t *testing.T) {
	be := &backend{data: map[string]map[string]string{"p": {"k": "v1"}}, lease: 10 * time.Second}
	clk := &clock{t: time.Unix(1_700_000_000, 0)}
	c := newCached("vault", time.Hour, nil, be.fetch)
	c.now = clk.now
	defer c.Close()
	ctx := context.Background()
	c.Resolve(ctx, "p", "k")
	be.set("p", "k", "v2")
	clk.add(9 * time.Second)
	if v, _ := c.Resolve(ctx, "p", "k"); v != "v1" {
		t.Fatal("expired before the lease")
	}
	clk.add(2 * time.Second)
	if v, _ := c.Resolve(ctx, "p", "k"); v != "v2" {
		t.Fatal("lease did not bound the cache ttl")
	}
}

func TestCachedBackgroundRefreshAndBound(t *testing.T) {
	be := &backend{data: map[string]map[string]string{"p": {"k": "v1"}}}
	c := newCached("vault", time.Second, nil, be.fetch) // minimum ttl = refresh interval
	ctx := context.Background()
	if v, _ := c.Resolve(ctx, "p", "k"); v != "v1" {
		t.Fatal("seed")
	}
	be.set("p", "k", "v2")
	deadline := time.Now().Add(5 * time.Second)
	for c.Version() == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if c.Version() == 0 {
		t.Fatal("background refresh did not notice the rotation")
	}
	c.Close()
	c.Close() // idempotent

	// bounded cache
	be2 := &backend{data: map[string]map[string]string{}}
	c2 := newCached("vault", time.Hour, nil, be2.fetch)
	defer c2.Close()
	for i := 0; i < maxCacheEntries+50; i++ {
		p := "p" + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + time.Duration(i).String()
		be2.set(p, "k", "v")
		if _, err := c2.Resolve(ctx, p, "k"); err != nil {
			t.Fatal(err)
		}
	}
	c2.mu.Lock()
	n := len(c2.entries)
	c2.mu.Unlock()
	if n > maxCacheEntries {
		t.Fatalf("cache grew to %d entries", n)
	}
}
