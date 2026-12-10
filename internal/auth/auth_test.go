package auth

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"stllm/internal/core"
	"stllm/internal/secure"
)

// fakeStore implements only what the auth service touches.
type fakeStore struct {
	core.Store
	mu     sync.Mutex
	keys   map[string]*core.KeyRecord
	teams  map[string]*core.TeamRecord
	down   bool
	gets   int
	resets int
}

func (f *fakeStore) GetKey(_ context.Context, h string) (*core.KeyRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gets++
	if f.down {
		return nil, errors.New("db down")
	}
	if k, ok := f.keys[h]; ok {
		c := *k
		return &c, nil
	}
	return nil, core.ErrStoreNotFound
}
func (f *fakeStore) GetTeam(_ context.Context, id string) (*core.TeamRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return nil, errors.New("db down")
	}
	if t, ok := f.teams[id]; ok {
		c := *t
		return &c, nil
	}
	return nil, core.ErrStoreNotFound
}
func (f *fakeStore) ResetBudget(context.Context, string, string, time.Time, time.Time) error {
	f.mu.Lock()
	f.resets++
	f.mu.Unlock()
	return nil
}

type alerts struct {
	mu  sync.Mutex
	got []core.Alert
}

func (a *alerts) Notify(al core.Alert) { a.mu.Lock(); a.got = append(a.got, al); a.mu.Unlock() }

func setup(t *testing.T) (*Service, *fakeStore, secure.Suite, *alerts, *time.Time) {
	t.Helper()
	suite, err := secure.New("standard", "0123456789abcdef0123")
	if err != nil {
		t.Fatal(err)
	}
	fs := &fakeStore{keys: map[string]*core.KeyRecord{}, teams: map[string]*core.TeamRecord{}}
	al := &alerts{}
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	s := New(fs, suite, Options{MasterKey: "sk-master-0123456789abcdef", CacheTTL: time.Second, AllowStaleOnErr: true,
		BudgetThresholds: []float64{0.8, 1}, Alerter: al, Now: func() time.Time { return now }})
	t.Cleanup(s.Close)
	return s, fs, suite, al, &now
}

func f64(v float64) *float64 { return &v }

func TestAuthenticateCachingAndOutage(t *testing.T) {
	s, fs, suite, _, now := setup(t)
	ctx := context.Background()
	h := suite.HashKey("sk-user-key")
	fs.keys[h] = &core.KeyRecord{Hash: h, Alias: "a", TeamID: "t"}
	fs.teams["t"] = &core.TeamRecord{ID: "t", Models: []string{"m1"}, CNOnly: true}

	if id, err := s.Authenticate(ctx, "sk-master-0123456789abcdef", ""); err != nil || !id.IsMaster {
		t.Fatalf("master: %v %v", id, err)
	}
	if _, err := s.Authenticate(ctx, "", ""); core.AsError(err).Status != 401 {
		t.Fatalf("empty token: %v", err)
	}
	id, err := s.Authenticate(ctx, "sk-user-key", "")
	if err != nil || id.KeyHash != h || !id.CNOnly || len(id.TeamModels) != 1 {
		t.Fatalf("auth: %+v %v", id, err)
	}
	for i := 0; i < 50; i++ { // served from cache
		if _, err := s.Authenticate(ctx, "sk-user-key", ""); err != nil {
			t.Fatal(err)
		}
	}
	if fs.gets != 1 {
		t.Fatalf("store hit %d times, want 1", fs.gets)
	}
	// unknown keys are negatively cached: a brute-force loop does not hammer the store
	for i := 0; i < 20; i++ {
		if _, err := s.Authenticate(ctx, "sk-wrong", ""); core.AsError(err).Status != 401 {
			t.Fatalf("unknown key: %v", err)
		}
	}
	if fs.gets != 2 {
		t.Fatalf("negative cache not used: %d store hits", fs.gets)
	}
	// store outage after TTL: cached key still works, never-seen key is a 503 (not a 401)
	fs.down = true
	*now = now.Add(5 * time.Second)
	if _, err := s.Authenticate(ctx, "sk-user-key", ""); err != nil {
		t.Fatalf("stale key must survive a db outage: %v", err)
	}
	*now = now.Add(time.Minute)
	if _, err := s.Authenticate(ctx, "sk-never-seen", ""); core.AsError(err).Status != 503 {
		t.Fatalf("unknown key during outage: %v", err)
	}
	fs.down = false
	// invalidation picks up a block immediately
	fs.keys[h].Blocked = true
	s.Invalidate("key", h)
	if _, err := s.Authenticate(ctx, "sk-user-key", ""); core.AsError(err).Code != core.CodeKeyBlocked {
		t.Fatalf("blocked: %v", err)
	}
}

func TestIPAllowListAndExpiry(t *testing.T) {
	s, fs, suite, _, now := setup(t)
	h := suite.HashKey("k1")
	exp := now.Add(time.Hour)
	fs.keys[h] = &core.KeyRecord{Hash: h, AllowedIPs: []string{"10.0.0.0/8"}, ExpiresAt: &exp}
	if _, err := s.Authenticate(context.Background(), "k1", "10.1.2.3"); err != nil {
		t.Fatalf("allowed ip: %v", err)
	}
	if _, err := s.Authenticate(context.Background(), "k1", "8.8.8.8"); core.AsError(err).Status != 403 {
		t.Fatalf("foreign ip: %v", err)
	}
	*now = now.Add(2 * time.Hour)
	if _, err := s.Authenticate(context.Background(), "k1", "10.1.2.3"); core.AsError(err).Code != core.CodeKeyExpired {
		t.Fatalf("expired: %v", err)
	}
}

func TestBudgetSpendResetAndAlerts(t *testing.T) {
	s, fs, suite, al, now := setup(t)
	ctx := context.Background()
	h := suite.HashKey("k")
	reset := now.Add(time.Hour)
	fs.keys[h] = &core.KeyRecord{Hash: h, Alias: "app", MaxBudget: f64(10), BudgetDuration: "1d", BudgetResetAt: &reset}
	id, _ := s.Authenticate(ctx, "k", "")
	if err := s.CheckBudget(ctx, id); err != nil {
		t.Fatal(err)
	}
	s.AddSpend(id, 8.5) // crosses 80%
	if len(al.got) != 1 || al.got[0].Type != "budget" || al.got[0].Level != "warn" {
		t.Fatalf("80%% alert: %+v", al.got)
	}
	s.AddSpend(id, 2) // crosses 100%
	if len(al.got) != 2 || al.got[1].Level != "error" {
		t.Fatalf("100%% alert: %+v", al.got)
	}
	err := s.CheckBudget(ctx, id)
	if e := core.AsError(err); err == nil || e.Code != core.CodeBudgetExceeded || e.Status != 400 {
		t.Fatalf("budget exceeded: %v", err)
	}
	// a stale store row (recorder has not flushed yet) must not roll the in-memory spend back
	*now = now.Add(2 * time.Second)
	id, _ = s.Authenticate(ctx, "k", "")
	if err := s.CheckBudget(ctx, id); err == nil {
		t.Fatal("spend went backwards after re-reading a lagging store row")
	}
	// window elapses → spend resets and the store is told
	*now = now.Add(2 * time.Hour)
	id, _ = s.Authenticate(ctx, "k", "")
	if err := s.CheckBudget(ctx, id); err != nil {
		t.Fatalf("after reset: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		fs.mu.Lock()
		n := fs.resets
		fs.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("ResetBudget calls = %d", n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestModelAllowedAndCheckModel(t *testing.T) {
	cases := []struct {
		list  []string
		model string
		want  bool
	}{
		{nil, "x", true}, {[]string{"a"}, "a", true}, {[]string{"a"}, "b", false}, {[]string{"*"}, "b", true},
		{[]string{"deepseek/*"}, "deepseek/chat", true}, {[]string{"deepseek/*"}, "qwen", false}, {[]string{"qwen*"}, "qwen-plus", true},
	}
	for _, c := range cases {
		if got := ModelAllowed(c.list, c.model); got != c.want {
			t.Errorf("ModelAllowed(%v,%q)=%v", c.list, c.model, got)
		}
	}
	s, _, _, _, _ := setup(t)
	id := &Identity{KeyModels: []string{"a", "b"}, TeamModels: []string{"b"}}
	if s.CheckModel(id, "b", "b") != nil {
		t.Fatal("b allowed by both")
	}
	if e := core.AsError(s.CheckModel(id, "a", "a")); e == nil || e.Status != 403 {
		t.Fatal("a must be denied by the team list")
	}
	if s.CheckModel(id, "alias", "b") != nil {
		t.Fatal("alias resolving to an allowed group is allowed")
	}
}

func TestSpans(t *testing.T) {
	loc := time.FixedZone("CST", 8*3600)
	now := time.Date(2026, 12, 10, 15, 30, 0, 0, loc)
	for d, want := range map[string]time.Time{
		"1d":  time.Date(2026, 12, 11, 0, 0, 0, 0, loc),
		"7d":  time.Date(2026, 12, 17, 0, 0, 0, 0, loc),
		"1mo": time.Date(2027, 1, 1, 0, 0, 0, 0, loc),
		"1h":  now.Add(time.Hour),
		"30m": now.Add(30 * time.Minute),
	} {
		got, err := NextReset(now, d, loc)
		if err != nil || !got.Equal(want) {
			t.Errorf("NextReset(%s) = %v, %v; want %v", d, got, err, want)
		}
	}
	for _, bad := range []string{"", "d", "0d", "-1d", "1y", "1.5h", "abc", "01d"} {
		if _, _, err := ParseSpan(bad); err == nil {
			t.Errorf("ParseSpan(%q) should fail", bad)
		}
	}
	if got, _ := AddSpan(now, "2w"); !got.Equal(now.AddDate(0, 0, 14)) {
		t.Errorf("AddSpan 2w = %v", got)
	}
}
