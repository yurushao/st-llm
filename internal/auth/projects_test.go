package auth

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"stllm/internal/core"
	"stllm/internal/secure"
	"stllm/internal/store"
)

// countingStore counts project lookups, to pin down what the request path costs.
type countingStore struct {
	*store.Store
	projectGets atomic.Int64
}

func (c *countingStore) GetProject(ctx context.Context, id string) (*core.ProjectRecord, error) {
	c.projectGets.Add(1)
	return c.Store.GetProject(ctx, id)
}

// projectEnv is realEnv on a store that counts project lookups.
func projectEnv(t *testing.T) (*realEnv, *countingStore) {
	t.Helper()
	raw, err := store.Open(context.Background(), "sqlite://:memory:")
	must(t, err)
	cs := &countingStore{Store: raw.(*store.Store)}
	suite, err := secure.New("", "test-secret-key-0123456789abcdef")
	must(t, err)
	e := &realEnv{t: t, st: cs, bs: cs, suite: suite, alerts: &alerts{}, now: time.Date(2026, 3, 10, 9, 30, 0, 0, time.UTC)}
	loc, _ := time.LoadLocation("Asia/Shanghai")
	e.svc = New(cs, suite, Options{MasterKey: "sk-master-key-0123456789", CacheTTL: time.Second, Location: loc,
		Alerter: e.alerts, BudgetThresholds: []float64{1}, Now: e.clock})
	t.Cleanup(func() { e.svc.Close(); raw.Close() })
	return e, cs
}

func (e *realEnv) project(p core.ProjectRecord, pool *core.PoolBudget, ws ...core.BudgetWindow) {
	e.t.Helper()
	for i := range ws {
		next, err := NextReset(e.clock(), ws[i].Duration, e.svc.opt.Location)
		must(e.t, err)
		ws[i].ResetAt = &next
	}
	must(e.t, e.st.(core.ProjectStore).CreateProject(context.Background(), &p, pool, ws))
}

func authErr(t *testing.T, e *realEnv, token string, status int, want string) {
	t.Helper()
	_, err := e.svc.Authenticate(context.Background(), token, "10.0.0.1")
	ce := core.AsError(err)
	if err == nil || ce.Status != status || !strings.Contains(ce.Message, want) {
		t.Fatalf("want %d mentioning %q, got %v", status, want, err)
	}
}

func modelErrType(t *testing.T, svc *Service, id *Identity, model string) string {
	t.Helper()
	err := svc.CheckModel(id, model, model)
	if err == nil {
		return ""
	}
	ce := core.AsError(err)
	if ce.Status != 403 {
		t.Fatalf("model denial with status %d: %v", ce.Status, err)
	}
	return ce.Type
}

func TestProjectBindsCapsAndFailsClosed(t *testing.T) {
	e, cs := projectEnv(t)
	ctx := context.Background()
	ps := e.st.(core.ProjectStore)
	must(t, e.st.CreateTeam(ctx, &core.TeamRecord{ID: "t1", Models: []string{"m1", "m3"}}))
	must(t, e.st.CreateTeam(ctx, &core.TeamRecord{ID: "t2"}))
	e.project(core.ProjectRecord{ID: "p1", TeamID: "t1", Models: []string{"m1", "m2"}, RPM: 7, TPM: 70, MaxParallel: 2,
		ModelRPM: map[string]int64{"m1": 3}, ModelTPM: map[string]int64{"alias-of-m1": 30}}, nil)
	e.project(core.ProjectRecord{ID: "p-inherit", TeamID: "t1", Models: []string{"all-team-models"}}, nil)
	e.project(core.ProjectRecord{ID: "p-open", TeamID: "t1"}, nil)
	e.project(core.ProjectRecord{ID: "p-other", TeamID: "t2"}, nil)
	const (
		plain   = "sk-no-project-0123456789"
		inProj  = "sk-in-project-0123456789"
		narrow  = "sk-narrow-key-0123456789"
		inherit = "sk-inherit-all-0123456789"
		open    = "sk-open-project-012345678"
		foreign = "sk-foreign-team-012345678"
		orphan  = "sk-orphan-proj-0123456789"
	)
	e.key(plain, core.KeyRecord{TeamID: "t1"})
	e.key(inProj, core.KeyRecord{TeamID: "t1", ProjectID: "p1"})
	e.key(narrow, core.KeyRecord{TeamID: "t1", ProjectID: "p1", Models: []string{"m1"}})
	e.key(inherit, core.KeyRecord{TeamID: "t1", ProjectID: "p-inherit", Models: []string{"all-team-models"}})
	e.key(open, core.KeyRecord{TeamID: "t1", ProjectID: "p-open"})
	e.key(foreign, core.KeyRecord{TeamID: "t1", ProjectID: "p-other"})
	e.key(orphan, core.KeyRecord{TeamID: "t1", ProjectID: "never-existed"})

	// A key without a project never touches the project store and carries no project.
	id := e.auth(plain)
	if id.ProjectID != "" || id.Project != nil || len(id.Charges()) != 0 || cs.projectGets.Load() != 0 {
		t.Fatalf("key without a project: %+v, %d project lookups", id, cs.projectGets.Load())
	}
	if got := modelErrType(t, e.svc, id, "m2"); got != "team_model_access_denied" {
		t.Fatalf("team denial type %q", got)
	}

	// A key in a project: one lookup, then served from the cache.
	id = e.auth(inProj)
	for i := 0; i < 5; i++ {
		e.auth(inProj)
		e.auth(narrow)
	}
	if n := cs.projectGets.Load(); n != 1 {
		t.Fatalf("%d project lookups for repeated requests within the cache TTL, want 1", n)
	}
	if id.ProjectID != "p1" || id.Project == nil || id.Project.RPM != 7 || id.Project.TPM != 70 || id.Project.MaxParallel != 2 {
		t.Fatalf("project limits on the identity: %+v %+v", id, id.Project)
	}
	if rpm, tpm := id.Project.ModelLimits("alias-of-m1", "m1"); rpm != 3 || tpm != 30 {
		t.Fatalf("per-model project limits: %d %d", rpm, tpm)
	}
	if rpm, tpm := id.Project.ModelLimits("x", "y"); rpm != 0 || tpm != 0 {
		t.Fatalf("limits for an unlisted model: %d %d", rpm, tpm)
	}
	if cs := id.Charges(); len(cs) != 1 || cs[0] != (core.Charge{Kind: core.ScopeProject, ID: "p1"}) {
		t.Fatalf("charges: %+v", cs)
	}
	// Check order: key, then team, then project.
	for model, want := range map[string]string{
		"m1": "",                            // key (unrestricted), team and project all allow
		"m2": "team_model_access_denied",    // the project allows it, the team does not: the team answers first
		"m3": "project_model_access_denied", // the team allows it, the project does not
		"m9": "team_model_access_denied",
	} {
		if got := modelErrType(t, e.svc, id, model); got != want {
			t.Fatalf("model %s: denial type %q, want %q", model, got, want)
		}
	}
	if got := modelErrType(t, e.svc, e.auth(narrow), "m3"); got != "key_model_access_denied" {
		t.Fatalf("a model outside the key's own list: %q", got)
	}
	// all-team-models inherits the team's list: the denial is the team's, never the project's.
	id = e.auth(inherit)
	if got := modelErrType(t, e.svc, id, "m3"); got != "" {
		t.Fatalf("inheriting project refused a team model: %q", got)
	}
	if got := modelErrType(t, e.svc, id, "m2"); got != "team_model_access_denied" {
		t.Fatalf("inheriting project, model outside the team: %q", got)
	}
	// A project without a list adds no restriction of its own.
	if got := modelErrType(t, e.svc, e.auth(open), "m3"); got != "" {
		t.Fatalf("project without a model list refused: %q", got)
	}

	// Fail closed: project of another team, project that does not exist.
	authErr(t, e, foreign, 403, "不属于同一团队")
	authErr(t, e, orphan, 403, "项目已被删除")

	// Blocking reaches running requests at once on the replica that made the change (Invalidate) ...
	p, err := ps.GetProject(ctx, "p1")
	must(t, err)
	p.Blocked = true
	must(t, ps.UpdateProject(ctx, p))
	e.svc.Invalidate(core.ScopeProject, "p1")
	authErr(t, e, inProj, 403, "Project=p1 is blocked")
	authErr(t, e, narrow, 403, "is blocked")
	if _, err := e.svc.Authenticate(ctx, plain, "10.0.0.1"); err != nil {
		t.Fatalf("a blocked project refused a key outside it: %v", err)
	}
	// ... and within the cache TTL everywhere else (no Invalidate here).
	p.Blocked, p.Models = false, []string{"m3"}
	must(t, ps.UpdateProject(ctx, p))
	authErr(t, e, inProj, 403, "is blocked")
	e.advance(1100 * time.Millisecond)
	id = e.auth(inProj)
	if got := modelErrType(t, e.svc, id, "m1"); got != "project_model_access_denied" {
		t.Fatalf("the new model list did not arrive with the refresh: %q", got)
	}
	if got := modelErrType(t, e.svc, id, "m3"); got != "" {
		t.Fatalf("the new model list refused its own model: %q", got)
	}
	// Deleting the project (possible only once no key is attached — here the rows are removed behind the
	// API's back) leaves its keys unusable, never uncapped.
	must(t, e.st.DeleteKey(ctx, e.suite.HashKey(narrow)))
	k, err := e.st.GetKey(ctx, e.suite.HashKey(inProj))
	must(t, err)
	k.ProjectID = ""
	must(t, e.st.UpdateKey(ctx, k))
	if n, derr := ps.DeleteProject(ctx, "p1"); derr != nil || n != 0 {
		t.Fatalf("delete project: %d %v", n, derr)
	}
	k.ProjectID = "p1"
	must(t, e.st.UpdateKey(ctx, k))
	e.svc.Invalidate("key", k.Hash)
	e.svc.Invalidate(core.ScopeProject, "p1")
	authErr(t, e, inProj, 403, "项目已被删除")
	// Detached, the key works again with its own scope.
	k.ProjectID = ""
	must(t, e.st.UpdateKey(ctx, k))
	e.svc.Invalidate("key", k.Hash)
	if id = e.auth(inProj); id.ProjectID != "" || len(id.Charges()) != 0 {
		t.Fatalf("detached key still carries a project: %+v", id)
	}
}

func TestProjectBudgetIsSharedByItsKeysAndReplicas(t *testing.T) {
	e, _ := projectEnv(t)
	ctx := context.Background()
	must(t, e.st.CreateTeam(ctx, &core.TeamRecord{ID: "t1"}))
	e.project(core.ProjectRecord{ID: "p1", TeamID: "t1"}, &core.PoolBudget{MaxBudget: f64(2), SoftBudget: f64(0.5)},
		core.BudgetWindow{Duration: "1h", MaxBudget: 1})
	e.project(core.ProjectRecord{ID: "p2", TeamID: "t1"}, &core.PoolBudget{MaxBudget: f64(2)})
	const a, b, c, free = "sk-project-key-a-01234567", "sk-project-key-b-01234567", "sk-project-key-c-01234567", "sk-team-only-key-01234567"
	e.key(a, core.KeyRecord{TeamID: "t1", ProjectID: "p1"})
	e.key(b, core.KeyRecord{TeamID: "t1", ProjectID: "p1"})
	e.key(c, core.KeyRecord{TeamID: "t1", ProjectID: "p2"})
	e.key(free, core.KeyRecord{TeamID: "t1"})

	// A second service on the same database stands in for another replica.
	replica := New(e.st, e.suite, Options{MasterKey: "sk-master-key-0123456789", CacheTTL: time.Second,
		Location: e.svc.opt.Location, Now: e.clock})
	t.Cleanup(replica.Close)
	onReplica := func(token string) *Identity {
		t.Helper()
		id, err := replica.Authenticate(ctx, token, "10.0.0.1")
		must(t, err)
		return id
	}
	must(t, replica.CheckBudget(ctx, onReplica(b)))

	ida := e.auth(a)
	must(t, e.svc.CheckBudget(ctx, ida))
	e.spend(ida, 0.6)
	if n := len(e.alerts.got); n != 1 || !strings.Contains(e.alerts.got[0].Title, "项目") || !strings.Contains(e.alerts.got[0].Title, "软预算") {
		t.Fatalf("soft budget alert: %+v", e.alerts.got)
	}
	e.spend(ida, 0.6)
	// The window (1h, limit 1) is spent for every key of the project, on this replica at once ...
	budgetErr(t, e.svc.CheckBudget(ctx, e.auth(b)), "项目", "over 1h budget")
	// ... and on the other one once its cache has refreshed from the database.
	must(t, replica.CheckBudget(ctx, onReplica(b))) // still within its cache TTL
	e.advance(1100 * time.Millisecond)
	budgetErr(t, replica.CheckBudget(ctx, onReplica(b)), "over 1h budget")
	// Keys of another project, and of no project, are not affected.
	must(t, e.svc.CheckBudget(ctx, e.auth(c)))
	must(t, e.svc.CheckBudget(ctx, e.auth(free)))

	// The next hour: the window is fresh, the main budget (2) keeps counting.
	e.advance(time.Hour)
	idb := e.auth(b)
	must(t, e.svc.CheckBudget(ctx, idb))
	e.spend(idb, 0.9)
	budgetErr(t, e.svc.CheckBudget(ctx, e.auth(a)), "Budget has been exceeded! Project=p1")
	e.advance(1100 * time.Millisecond)
	budgetErr(t, replica.CheckBudget(ctx, onReplica(a)), "Project=p1")
	pool, err := e.bs.GetPool(ctx, core.ScopeProject, "p1")
	must(t, err)
	if d := pool.Spend - 2.1; d > 1e-9 || d < -1e-9 {
		t.Fatalf("stored project spend %v, want 2.1", pool.Spend)
	}
	// Raising the budget takes effect after an Invalidate here and after the TTL on the other replica.
	pool.MaxBudget = f64(10)
	must(t, e.bs.PutPool(ctx, pool))
	e.svc.Invalidate(core.ScopeProject, "p1")
	must(t, e.svc.CheckBudget(ctx, e.auth(a)))
	e.advance(1100 * time.Millisecond)
	must(t, replica.CheckBudget(ctx, onReplica(a)))
}
