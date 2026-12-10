package jwtauth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"stllm/internal/auth"
	"stllm/internal/config"
	"stllm/internal/core"
	"stllm/internal/jwtauth/jwttest"
	"stllm/internal/secure"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// clock is a controllable time source: real time plus an adjustable offset.
type clock struct{ off atomic.Int64 }

func (c *clock) Now() time.Time          { return time.Now().Add(time.Duration(c.off.Load())) }
func (c *clock) Advance(d time.Duration) { c.off.Add(int64(d)) }

// loadJWT parses a jwt_auth YAML block through the real config loader (defaults + validation).
func loadJWT(t testing.TB, block string) config.JWTAuth {
	t.Helper()
	cfg, err := config.Parse([]byte("general:\n  master_key: sk-master-test-key-0123456789\n" + block))
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	return cfg.JWTAuth
}

// issuerYAML is a one-issuer configuration for the fake IdP; extra is appended to the issuer entry
// (indented by 6 spaces).
func issuerYAML(idp *jwttest.IdP, extra string) string {
	return fmt.Sprintf(`jwt_auth:
  issuers:
    - name: test
      issuer: %s
      audience: [stllm]
      allow_insecure_http: true
%s`, idp.Issuer, extra)
}

func newIdP(t testing.TB) *jwttest.IdP {
	t.Helper()
	idp := jwttest.New()
	t.Cleanup(idp.Close)
	return idp
}

func newVerifier(t testing.TB, idp *jwttest.IdP, extra string) (*Verifier, *clock) {
	t.Helper()
	ck := &clock{}
	v := NewVerifier(loadJWT(t, issuerYAML(idp, extra)).Issuers, VerifierOptions{Now: ck.Now, Logger: quiet})
	t.Cleanup(v.Close)
	return v, ck
}

// wantKind asserts that err is a verification *Error of the given kind.
func wantKind(t *testing.T, err error, kind Kind, what string) {
	t.Helper()
	var ve *Error
	if !errors.As(err, &ve) {
		t.Fatalf("%s: want a verification error, got %v", what, err)
	}
	if ve.Kind != kind {
		t.Fatalf("%s: want kind %d, got %d (%v)", what, kind, ve.Kind, err)
	}
}

// ---- fake store: only what auth.Service and the provisioner touch ----

type fakeStore struct {
	core.Store
	mu     sync.Mutex
	teams  map[string]*core.TeamRecord
	users  map[string]*core.UserRecord
	audits []core.AuditLog
	down   bool
}

func newFakeStore() *fakeStore {
	return &fakeStore{teams: map[string]*core.TeamRecord{}, users: map[string]*core.UserRecord{}}
}

func (f *fakeStore) GetKey(context.Context, string) (*core.KeyRecord, error) {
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
func (f *fakeStore) GetUser(_ context.Context, id string) (*core.UserRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down {
		return nil, errors.New("db down")
	}
	if u, ok := f.users[id]; ok {
		c := *u
		return &c, nil
	}
	return nil, core.ErrStoreNotFound
}
func (f *fakeStore) CreateUser(_ context.Context, u *core.UserRecord) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.users[u.ID]; ok {
		return core.NewError(409, core.CodeConflict, "exists")
	}
	c := *u
	f.users[u.ID] = &c
	return nil
}
func (f *fakeStore) CreateTeam(_ context.Context, t *core.TeamRecord) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.teams[t.ID]; ok {
		return core.NewError(409, core.CodeConflict, "exists")
	}
	c := *t
	f.teams[t.ID] = &c
	return nil
}
func (f *fakeStore) InsertAudit(_ context.Context, a *core.AuditLog) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.audits = append(f.audits, *a)
	return nil
}
func (f *fakeStore) ResetBudget(context.Context, string, string, time.Time, time.Time) error {
	return nil
}
func (f *fakeStore) putTeam(t core.TeamRecord) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.teams[t.ID] = &t
}
func (f *fakeStore) putUser(u core.UserRecord) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.users[u.ID] = &u
}
func (f *fakeStore) auditCount(action string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, a := range f.audits {
		if a.Action == action {
			n++
		}
	}
	return n
}

const testSecret = "test-secret-key-0123456789abcdef"

type env struct {
	idp   *jwttest.IdP
	store *fakeStore
	auth  *auth.Service
	a     *Authenticator
	ck    *clock
}

// newEnv builds an Authenticator over a fake store. block is the full jwt_auth YAML.
func newEnv(t testing.TB, idp *jwttest.IdP, block string) *env {
	t.Helper()
	// A cache TTL of 1ns makes every lookup hit the fake store, so tests see record changes at once.
	return newEnvTTL(t, idp, block, time.Nanosecond)
}

func newEnvTTL(t testing.TB, idp *jwttest.IdP, block string, authTTL time.Duration) *env {
	t.Helper()
	suite, err := secure.New("standard", testSecret)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{idp: idp, store: newFakeStore(), ck: &clock{}}
	e.auth = auth.New(e.store, suite, auth.Options{MasterKey: "sk-master-test-key-0123456789", CacheTTL: authTTL, Logger: quiet})
	t.Cleanup(e.auth.Close)
	e.a, err = New(loadJWT(t, block), Deps{Auth: e.auth, Store: e.store, SecretKey: testSecret, Logger: quiet, Now: e.ck.Now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.a.Close)
	return e
}

// login authenticates a bearer token the way the gateway does.
func (e *env) login(token string, hint ...string) (*auth.Identity, error) {
	ctx := context.Background()
	if len(hint) > 0 {
		ctx = WithTeamHint(ctx, hint[0])
	}
	id, handled, err := e.a.Authenticate(ctx, token, "203.0.113.9")
	if !handled {
		return nil, errors.New("token was not handled as a JWT")
	}
	return id, err
}

func status(err error) int {
	var ce *core.Error
	if errors.As(err, &ce) {
		return ce.Status
	}
	if err == nil {
		return 200
	}
	return -1
}

func tryLoadJWT(block string) (config.JWTAuth, error) {
	cfg, err := config.Parse([]byte("general:\n  master_key: sk-master-test-key-0123456789\n" + block))
	if err != nil {
		return config.JWTAuth{}, err
	}
	return cfg.JWTAuth, nil
}
