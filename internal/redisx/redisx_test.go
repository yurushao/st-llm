package redisx

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"stllm/internal/redisx/redistest"
)

func TestNewSingleMiniredis(t *testing.T) {
	mr := miniredis.RunT(t)
	mr.RequireUserAuth("app", "s3cret@x")
	c, err := New(context.Background(), "redis://app:s3cret%40x@"+mr.Addr()+"/2")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Set(context.Background(), "k", "v", 0).Err(); err != nil {
		t.Fatal(err)
	}
	mr.Select(2)
	if v, _ := mr.Get("k"); v != "v" {
		t.Fatalf("db 2 not selected, got %q", v)
	}
	opt := c.(*redis.Client).Options()
	if opt.ReadTimeout != readTimeout || opt.DialTimeout != dialTimeout || opt.PoolSize != defaultPoolSize() || opt.MaxRetries != maxRetries {
		t.Fatalf("defaults not applied: %+v", opt)
	}
}

func TestNewSingleExplicitParamsWin(t *testing.T) {
	c, err := build("redis://127.0.0.1:1/0?read_timeout=7s&pool_size=3")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	opt := c.(*redis.Client).Options()
	if opt.ReadTimeout != 7*time.Second || opt.PoolSize != 3 {
		t.Fatalf("explicit params overridden: %+v", opt)
	}
}

func TestNewRealRedis(t *testing.T) {
	s := redistest.Start(t)
	c, err := New(context.Background(), "redis://"+s.Addr+"/1")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Set(context.Background(), "a", "b", time.Minute).Err(); err != nil {
		t.Fatal(err)
	}
}

func TestNewPingFailureAndNoSecretLeak(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := New(ctx, "redis://u:topsecret@127.0.0.1:1/0?dial_timeout=200ms")
	if err == nil {
		t.Fatal("expected ping error")
	}
	if strings.Contains(err.Error(), "topsecret") {
		t.Fatalf("error leaks password: %v", err)
	}
	for _, bad := range []string{
		"redis://u:topsecret@host:notaport/0",
		"redis://u:topsecret@host:6379/notadb",
		"http://u:topsecret@host:6379",
		"u:topsecret@host:6379",
		"redis-sentinel://topsecret@h1:1,h2:2",
		"redis-sentinel://topsecret@h1:1,h2:2/m/x",
		"redis-cluster://topsecret@h1:1,h2:2/3",
		"redis-cluster://topsecret@",
		"redis-cluster://topsecret@h1:99999",
	} {
		_, err := build(bad)
		if err == nil {
			t.Errorf("%q: expected error", bad)
			continue
		}
		if strings.Contains(err.Error(), "topsecret") {
			t.Errorf("%q: error leaks password: %v", bad, err)
		}
	}
}

func TestBuildTLS(t *testing.T) {
	c, err := build("rediss://:pw@redis.internal:6380/0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	opt := c.(*redis.Client).Options()
	if opt.TLSConfig == nil || opt.TLSConfig.ServerName != "redis.internal" || opt.Password != "pw" {
		t.Fatalf("tls options wrong: %+v", opt)
	}
}

func TestBuildCluster(t *testing.T) {
	c, err := build("redis-cluster://app:p%40ss@10.0.0.1:7000,10.0.0.2:7001,10.0.0.3?pool_size=9")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cc, ok := c.(*redis.ClusterClient)
	if !ok {
		t.Fatalf("want cluster client, got %T", c)
	}
	opt := cc.Options()
	want := []string{"10.0.0.1:7000", "10.0.0.2:7001", "10.0.0.3:6379"}
	if strings.Join(opt.Addrs, ",") != strings.Join(want, ",") {
		t.Fatalf("addrs = %v", opt.Addrs)
	}
	if opt.Username != "app" || opt.Password != "p@ss" || opt.PoolSize != 9 || opt.TLSConfig != nil {
		t.Fatalf("options wrong: %+v", opt)
	}
	c2, err := build("rediss-cluster://10.0.0.1:7000")
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if c2.(*redis.ClusterClient).Options().TLSConfig == nil {
		t.Fatal("rediss-cluster must enable TLS")
	}
}

func TestParseSentinel(t *testing.T) {
	m, err := parseMulti("pa%3Ass@s1:26379,s2:26379,[::1]:26380/mymaster/3?sentinel_password=sp")
	if err != nil {
		t.Fatal(err)
	}
	if m.user != "" || m.pass != "pa:ss" {
		t.Fatalf("userinfo = %q %q", m.user, m.pass)
	}
	if strings.Join(m.addrs, ",") != "s1:26379,s2:26379,[::1]:26380" {
		t.Fatalf("addrs = %v", m.addrs)
	}
	if len(m.path) != 2 || m.path[0] != "mymaster" || m.path[1] != "3" || m.query.Get("sentinel_password") != "sp" {
		t.Fatalf("path/query = %v %v", m.path, m.query)
	}
	// The failover client dials lazily, so building it must succeed without a sentinel running.
	c, err := build("redis-sentinel://pw@127.0.0.1:1,127.0.0.1:2/mymaster/3")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if opt := c.(*redis.Client).Options(); opt.DB != 3 || opt.Password != "pw" {
		t.Fatalf("sentinel options wrong: db=%d", opt.DB)
	}
}

func TestBreaker(t *testing.T) {
	now := time.Unix(1000, 0)
	b := NewBreaker(3, time.Second)
	b.now = func() time.Time { return now }
	if !b.Allow() {
		t.Fatal("closed breaker must allow")
	}
	b.Failure()
	b.Failure()
	if !b.Allow() || b.Open() {
		t.Fatal("below threshold must stay closed")
	}
	b.Success()
	b.Failure()
	b.Failure()
	if b.Open() {
		t.Fatal("success must reset the failure count")
	}
	if !b.Failure() || !b.Open() || b.Allow() {
		t.Fatal("third consecutive failure must open the breaker")
	}
	now = now.Add(999 * time.Millisecond)
	if b.Allow() {
		t.Fatal("must stay open during cooldown")
	}
	now = now.Add(2 * time.Millisecond)
	if !b.Allow() {
		t.Fatal("first caller after cooldown is the probe")
	}
	if b.Allow() {
		t.Fatal("only one probe per cooldown")
	}
	b.Failure() // probe failed: re-open
	if b.Allow() {
		t.Fatal("failed probe must re-open")
	}
	now = now.Add(1001 * time.Millisecond)
	if !b.Allow() {
		t.Fatal("probe after second cooldown")
	}
	b.Success()
	if !b.Allow() || !b.Allow() || b.Open() {
		t.Fatal("successful probe must close the breaker")
	}
}
