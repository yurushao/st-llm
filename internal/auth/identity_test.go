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

// idStore adds the identity store to the fake: memberships and customers, with a switchable outage.
type idStore struct {
	*fakeStore
	core.IdentityStore
	mu       sync.Mutex
	members  map[string]*core.TeamMember
	endUsers map[string]*core.EndUserRecord
	budgets  map[string]*core.BudgetRecord
	idDown   bool
	lookups  int
}

func (f *idStore) GetTeamMember(_ context.Context, team, user string) (*core.TeamMember, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lookups++
	if f.idDown {
		return nil, errors.New("db down")
	}
	if m, ok := f.members[team+"/"+user]; ok {
		c := *m
		return &c, nil
	}
	return nil, core.ErrStoreNotFound
}

func (f *idStore) GetEndUser(_ context.Context, id string) (*core.EndUserRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lookups++
	if f.idDown {
		return nil, errors.New("db down")
	}
	if u, ok := f.endUsers[id]; ok {
		c := *u
		return &c, nil
	}
	return nil, core.ErrStoreNotFound
}

func (f *idStore) GetBudget(_ context.Context, id string) (*core.BudgetRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if b, ok := f.budgets[id]; ok {
		c := *b
		return &c, nil
	}
	return nil, core.ErrStoreNotFound
}

func (f *idStore) GetUser(context.Context, string) (*core.UserRecord, error) {
	return nil, core.ErrStoreNotFound
}

func (f *idStore) set(fn func()) { f.mu.Lock(); fn(); f.mu.Unlock() }

func newIdentityService(t *testing.T, stale bool) (*Service, *idStore, string, *time.Time) {
	t.Helper()
	suite, err := secure.New("", "test-secret-key-0123456789abcdef")
	if err != nil {
		t.Fatal(err)
	}
	const token = "sk-member-key-0123456789"
	st := &idStore{
		fakeStore: &fakeStore{
			keys:  map[string]*core.KeyRecord{suite.HashKey(token): {Hash: suite.HashKey(token), TeamID: "t1", UserID: "u1"}},
			teams: map[string]*core.TeamRecord{"t1": {ID: "t1"}},
		},
		members: map[string]*core.TeamMember{}, endUsers: map[string]*core.EndUserRecord{}, budgets: map[string]*core.BudgetRecord{},
	}
	now := time.Date(2026, 3, 1, 8, 0, 0, 0, time.UTC)
	s := New(st, suite, Options{MasterKey: "sk-master-0123456789abcdef", CacheTTL: time.Second, AllowStaleOnErr: stale, Now: func() time.Time { return now }})
	t.Cleanup(s.Close)
	return s, st, token, &now
}

func TestMemberBudgetEnforcedAndCached(t *testing.T) {
	s, st, token, now := newIdentityService(t, false)
	ctx := context.Background()

	// no membership: nothing attached, and the miss is cached
	id, err := s.Authenticate(ctx, token, "")
	if err != nil || id.TeamRole != "" || len(id.budgets) != 2 {
		t.Fatalf("non-member: %v %+v", err, id)
	}
	before := st.lookups
	if _, err = s.Authenticate(ctx, token, ""); err != nil || st.lookups != before {
		t.Fatalf("membership miss not cached: %v (%d lookups)", err, st.lookups-before)
	}

	st.set(func() {
		st.members["t1/u1"] = &core.TeamMember{TeamID: "t1", UserID: "u1", Role: core.TeamRoleAdmin, MaxBudget: f64(1)}
	})
	s.InvalidateMember("t1", "u1")
	id, err = s.Authenticate(ctx, token, "")
	if err != nil || id.TeamRole != core.TeamRoleAdmin || len(id.budgets) != 3 {
		t.Fatalf("member: %v %+v", err, id)
	}
	if err := s.CheckBudget(ctx, id); err != nil {
		t.Fatalf("under budget: %v", err)
	}
	s.AddSpend(id, 1.5)
	id2, _ := s.Authenticate(ctx, token, "") // the in-memory spend is shared by every identity of the member
	if err := s.CheckBudget(ctx, id2); err == nil || core.AsError(err).Code != core.CodeBudgetExceeded {
		t.Fatalf("over the member budget: %v", err)
	}
	// a store row that lags behind must not hand the budget back
	*now = now.Add(2 * time.Second)
	if id3, _ := s.Authenticate(ctx, token, ""); s.CheckBudget(ctx, id3) == nil {
		t.Fatal("a lagging store row reset the member's spend")
	}
}

func TestMemberAndCustomerLookupsFailClosed(t *testing.T) {
	ctx := context.Background()
	for _, stale := range []bool{false, true} {
		s, st, token, now := newIdentityService(t, stale)
		st.set(func() {
			st.members["t1/u1"] = &core.TeamMember{TeamID: "t1", UserID: "u1", Role: core.TeamRoleUser, MaxBudget: f64(1)}
			st.endUsers["c1"] = &core.EndUserRecord{ID: "c1", Blocked: true}
		})
		id, err := s.Authenticate(ctx, token, "")
		if err != nil {
			t.Fatal(err)
		}
		if err := s.AttachEndUser(ctx, id, "c1"); err == nil || core.AsError(err).Status != 403 {
			t.Fatalf("blocked customer: %v", err)
		}
		st.set(func() { st.idDown = true })
		*now = now.Add(2 * time.Second) // past the cache TTL
		_, aerr := s.Authenticate(ctx, token, "")
		id2 := &Identity{}
		cerr := s.AttachEndUser(ctx, id2, "c1")
		uerr := s.AttachEndUser(ctx, &Identity{}, "never-seen")
		if stale {
			// allow_on_db_unavailable: known state keeps being enforced from the cache; unknown state still fails
			if aerr != nil || cerr == nil || core.AsError(cerr).Status != 403 || uerr == nil || core.AsError(uerr).Status != 503 {
				t.Fatalf("stale mode: auth=%v known customer=%v unknown customer=%v", aerr, cerr, uerr)
			}
			continue
		}
		for what, e := range map[string]error{"membership": aerr, "known customer": cerr, "unknown customer": uerr} {
			if e == nil || core.AsError(e).Status != 503 {
				t.Fatalf("%s lookup during an outage must fail closed, got %v", what, e)
			}
		}
	}
}

func TestCustomerBudgetAndRegion(t *testing.T) {
	s, st, token, _ := newIdentityService(t, false)
	ctx := context.Background()
	st.set(func() {
		st.endUsers["c1"] = &core.EndUserRecord{ID: "c1", MaxBudget: f64(100), BudgetID: "b1", AllowedRegion: core.RegionCN}
		st.endUsers["c2"] = &core.EndUserRecord{ID: "c2", MaxBudget: f64(1), BudgetID: "deleted-budget", AllowedRegion: core.RegionPrivate}
		st.budgets["b1"] = &core.BudgetRecord{ID: "b1", MaxBudget: f64(1)}
	})
	for _, c := range []string{"c1", "c2"} { // linked budget wins; a dangling link falls back to the inline limit
		id, _ := s.Authenticate(ctx, token, "")
		if err := s.AttachEndUser(ctx, id, c); err != nil || !id.CNOnly || id.EndUser != c {
			t.Fatalf("%s attach: %v %+v", c, err, id)
		}
		if (c == "c2") != (id.RegionOnly == core.RegionPrivate) {
			t.Fatalf("%s RegionOnly = %q", c, id.RegionOnly)
		}
		s.AddSpend(id, 1)
		id, _ = s.Authenticate(ctx, token, "")
		_ = s.AttachEndUser(ctx, id, c)
		if err := s.CheckBudget(ctx, id); err == nil {
			t.Fatalf("%s: budget of 1 not enforced", c)
		}
	}
	// unknown customers are unrestricted and the miss is cached
	id, _ := s.Authenticate(ctx, token, "")
	before := st.lookups
	for i := 0; i < 3; i++ {
		if err := s.AttachEndUser(ctx, id, "ghost"); err != nil || id.EndUser != "" {
			t.Fatalf("unknown customer: %v", err)
		}
	}
	if st.lookups-before != 1 {
		t.Fatalf("unknown customer looked up %d times", st.lookups-before)
	}
	// the master key is subject to the block flag
	st.set(func() { st.endUsers["blk"] = &core.EndUserRecord{ID: "blk", Blocked: true} })
	master, _ := s.Authenticate(ctx, "sk-master-0123456789abcdef", "")
	if err := s.AttachEndUser(ctx, master, "blk"); err == nil {
		t.Fatal("blocked customer served through the master key")
	}
}

func TestAccessGroupsInModelCheck(t *testing.T) {
	s, _, _, _ := newIdentityService(t, false)
	id := &Identity{KeyModels: []string{"grp", "exact"}, TeamModels: []string{"team-grp"}}
	grants := map[string]string{"grp": "m1", "team-grp": "m1"}
	deny := func(what string, err error, typ string) {
		t.Helper()
		if err == nil || core.AsError(err).Type != typ {
			t.Fatalf("%s: %v", what, err)
		}
	}
	deny("no resolver installed", s.CheckModel(id, "m1", "m1"), "key_model_access_denied")
	s.SetAccessGroups(func(name, group string) bool { return grants[name] == group })
	if err := s.CheckModel(id, "m1", "m1"); err != nil {
		t.Fatalf("granted by both groups: %v", err)
	}
	deny("group grants another model only", s.CheckModel(id, "m2", "m2"), "key_model_access_denied")
	deny("key direct, team group does not grant", s.CheckModel(id, "exact", "exact"), "team_model_access_denied")
	if !s.ListAllows(nil, "anything") || s.ListAllows([]string{"grp"}, "m2") || !s.ListAllows([]string{"grp"}, "m1") {
		t.Fatal("ListAllows")
	}
	s.SetAccessGroups(nil)
	deny("resolver removed", s.CheckModel(id, "m1", "m1"), "key_model_access_denied")
}

func TestBudgetWindow(t *testing.T) {
	loc := time.FixedZone("CST", 8*3600)
	at := func(s string) time.Time { v, _ := time.ParseInLocation("2006-01-02 15:04:05", s, loc); return v }
	for _, c := range []struct{ now, period, start, end string }{
		{"2026-03-15 13:45:10", "1d", "2026-03-15 00:00:00", "2026-03-16 00:00:00"},
		{"2026-03-15 00:00:00", "1d", "2026-03-15 00:00:00", "2026-03-16 00:00:00"},
		{"2026-03-15 13:45:10", "1mo", "2026-03-01 00:00:00", "2026-04-01 00:00:00"},
		{"2026-12-31 23:59:59", "1mo", "2026-12-01 00:00:00", "2027-01-01 00:00:00"},
		{"2026-03-15 13:45:10", "1h", "2026-03-15 13:00:00", "2026-03-15 14:00:00"},
		{"2026-03-15 13:45:10", "30s", "2026-03-15 13:45:00", "2026-03-15 13:45:30"},
	} {
		start, end, err := budgetWindow(at(c.now), c.period, loc)
		if err != nil || !start.Equal(at(c.start)) || !end.Equal(at(c.end)) {
			t.Fatalf("%s @ %s: [%v, %v) %v", c.period, c.now, start, end, err)
		}
	}
	// multi-day windows tile the calendar: every instant is in exactly one window, and windows are stable
	prevEnd := time.Time{}
	for d := 0; d < 100; d++ {
		now := at("2026-01-01 12:00:00").AddDate(0, 0, d)
		start, end, err := budgetWindow(now, "30d", loc)
		if err != nil || now.Before(start) || !now.Before(end) || end.Sub(start) != 30*24*time.Hour {
			t.Fatalf("30d window for %v: [%v, %v) %v", now, start, end, err)
		}
		if !prevEnd.IsZero() && !end.Equal(prevEnd) && !start.Equal(prevEnd) {
			t.Fatalf("windows do not tile: %v then [%v, %v)", prevEnd, start, end)
		}
		prevEnd = end
	}
	if _, _, err := budgetWindow(time.Now(), "soon", loc); err == nil {
		t.Fatal("invalid period accepted")
	}
}
