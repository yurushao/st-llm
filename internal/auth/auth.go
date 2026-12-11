// Package auth resolves API keys to identities and enforces budgets and model access.
// It keeps a short-lived in-memory cache so the database is not on the hot path of every request
// and so already-seen keys keep working through a brief database outage.
package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/singleflight"

	"stllm/internal/core"
	"stllm/internal/secure"
)

// Options configures the Service.
type Options struct {
	MasterKey        string
	CacheTTL         time.Duration // how long a cached record is served before re-reading the store
	AllowStaleOnErr  bool          // serve stale cached records when the store is unavailable
	BudgetThresholds []float64     // fractions of max_budget that trigger an alert
	Location         *time.Location
	Alerter          core.Alerter
	Logger           *slog.Logger
	Now              func() time.Time
	// OnBudget, when set, is told the state of a key / team / user main budget after spend was added to it
	// (used to export remaining-budget gauges). It must not block.
	OnBudget func(kind, id, alias string, max *float64, spend float64, resetAt *time.Time)
}

// budget tracks one spend window of a key / team / user / member / customer / pool. Shared by every Identity
// referring to it. An entity has one main budget (slot "") and any number of additional windows
// (budget_limits), each its own budget with the window's duration as slot.
type budget struct {
	kind, id, alias string
	slot            string // "" = main budget; otherwise the duration that names one budget_limits window
	scope           string // budget-store scope id of window and pool budgets (see core.MemberScopeID)
	pool            bool   // organization / tag / access-group pool: its main budget lives in the budget store too

	mu       sync.Mutex
	spend    float64
	max      *float64
	soft     *float64 // alert-only threshold
	duration string
	resetAt  *time.Time
}

type keyEntry struct {
	rec      core.KeyRecord
	bud      *budget
	wins     []*budget
	lim      keyLimits // effective limits (the key's own, completed by its linked budget)
	loadedAt time.Time
	usedAt   time.Time
}

// keyLimits are the rate limits a key ends up with once its linked budget filled in what it leaves unset.
type keyLimits struct {
	rpm, tpm    int64
	maxParallel int
}

type teamEntry struct {
	rec      core.TeamRecord
	bud      *budget
	wins     []*budget
	org      *orgEntry // the team's organization; nil when it has none
	loadedAt time.Time
}

type userEntry struct {
	rec      core.UserRecord
	bud      *budget
	wins     []*budget
	loadedAt time.Time
}

// all returns the main budget followed by the windows.
func all(main *budget, wins []*budget) []*budget {
	if len(wins) == 0 {
		return []*budget{main}
	}
	return append([]*budget{main}, wins...)
}

// Identity is an authenticated caller plus the budget handles needed to charge it.
type Identity struct {
	core.Principal
	KeyModels  []string
	TeamModels []string
	// TeamMetadata is the metadata of the bound team (nil without a team): read-only, shared with the
	// cache. The data plane reads the guardrail controls from it (guardrails, disable_global_guardrails).
	TeamMetadata map[string]any
	TeamAlias    string    // alias of the bound team ("" without a team or alias): guardrail policies match on it
	TeamRole     string    // the key owner's role in the key's team ("" when not a member); see identity.go
	EndUser      string    // customer the request is attributed to, set by AttachEndUser
	RegionOnly   string    // when set, only deployments of exactly this region may serve (customer region restriction)
	budgets      []*budget // key, team, user (those that exist)
	// modelBudgets are the key's per-model limits, enforced by CheckModelBudget (identity.go).
	modelBudgets map[string]core.ModelBudget
	ext          *externalState // set only for identities built by IdentityFor (JWT/OIDC); see external.go
	// userExempt: the owner's personal budget does not cover this (team) key, so its spend must not be
	// counted against the user's personal spend either.
	userExempt bool

	// Organization of the bound team ("" = none): its model allow-list and limits cap the team's.
	OrgID          string
	OrgModels      []string
	OrgRPM, OrgTPM int64
	// Aliases are the caller's private model names (team aliases overridden by the key's own).
	Aliases map[string]string
	// BudgetFallbacks of the key: per model, the models to use once the key's budget for it is spent.
	BudgetFallbacks map[string][]string
	// CustomerDefaultModel / CustomerRegion: set by AttachEndUser from the customer record.
	CustomerDefaultModel string
	CustomerRegion       string
	charges              []core.Charge // pool scopes (tags, access groups) attached by AttachPools

	// Project of the key ("" = none): its model allow-list caps the key's, its limits and budget are shared
	// by every key of the project. See projects.go.
	ProjectID     string
	ProjectModels []string
	Project       *ProjectLimits // nil without a project
}

// Charges lists the pool scopes this identity's requests are charged to: its organization, its project and
// whatever AttachPools attached.
func (id *Identity) Charges() []core.Charge {
	if id == nil || (id.OrgID == "" && id.ProjectID == "" && len(id.charges) == 0) {
		return nil
	}
	out := make([]core.Charge, 0, len(id.charges)+2)
	if id.OrgID != "" {
		out = append(out, core.Charge{Kind: core.ScopeOrg, ID: id.OrgID})
	}
	if id.ProjectID != "" {
		out = append(out, core.Charge{Kind: core.ScopeProject, ID: id.ProjectID})
	}
	return append(out, id.charges...)
}

// ResolveAlias maps a caller-private model alias to its target model name.
func (id *Identity) ResolveAlias(model string) (string, bool) {
	if id == nil || len(id.Aliases) == 0 {
		return "", false
	}
	t, ok := id.Aliases[model]
	return t, ok && t != ""
}

func mergeAliases(team, key map[string]string) map[string]string {
	if len(team) == 0 {
		return key
	}
	if len(key) == 0 {
		return team
	}
	out := make(map[string]string, len(team)+len(key))
	for k, v := range team {
		out[k] = v
	}
	for k, v := range key { // the key's own alias wins
		out[k] = v
	}
	return out
}

// SkipUserSpend reports whether requests of this identity leave the user's personal spend counter alone
// (a team key while user_budget_applies_to_team_keys is off). Team and membership counters still apply.
func (id *Identity) SkipUserSpend() bool { return id != nil && id.userExempt }

type Service struct {
	store core.Store
	suite secure.Suite
	opt   Options

	mu    sync.RWMutex
	keys  map[string]*keyEntry
	teams map[string]*teamEntry
	users map[string]*userEntry
	neg   map[string]time.Time // hashes known not to exist (brute-force shield)
	idx   identityExt          // team memberships, customers, access groups; see identity.go

	ext   atomic.Pointer[ExternalAuthenticator] // optional JWT/OIDC authenticator; see external.go
	local atomic.Pointer[ExternalAuthenticator] // console password-login sessions; see SetLocalAuthenticator
	// userBudgetOnTeamKeys: whether a user's personal budget also covers keys that belong to a team.
	userBudgetOnTeamKeys atomic.Bool

	sf   singleflight.Group
	stop chan struct{}
	once sync.Once
}

const (
	negTTL     = 10 * time.Second
	negMax     = 200_000
	idleEvict  = 15 * time.Minute
	storeLimit = 3 * time.Second
)

func New(store core.Store, suite secure.Suite, opt Options) *Service {
	if opt.CacheTTL <= 0 {
		opt.CacheTTL = 5 * time.Second
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Location == nil {
		opt.Location = time.FixedZone("CST", 8*3600)
	}
	if opt.Logger == nil {
		opt.Logger = slog.Default()
	}
	s := &Service{
		store: store, suite: suite, opt: opt,
		keys: map[string]*keyEntry{}, teams: map[string]*teamEntry{}, users: map[string]*userEntry{},
		neg: map[string]time.Time{}, stop: make(chan struct{}),
	}
	s.idx.init(store)
	go s.janitor()
	return s
}

func (s *Service) Close() { s.once.Do(func() { close(s.stop) }) }

// SetUserBudgetOnTeamKeys chooses whether a user's personal budget also limits (and is charged by) keys
// that belong to a team. Default false: team keys answer to the team and team-member budgets only.
// Safe to call at any time; it applies to requests authenticated afterwards.
func (s *Service) SetUserBudgetOnTeamKeys(on bool) { s.userBudgetOnTeamKeys.Store(on) }

func (s *Service) janitor() {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-s.stop:
			return
		case <-t.C:
			now := s.opt.Now()
			s.mu.Lock()
			for h, e := range s.keys {
				if now.Sub(e.usedAt) > idleEvict {
					delete(s.keys, h)
				}
			}
			for h, at := range s.neg {
				if now.Sub(at) > negTTL {
					delete(s.neg, h)
				}
			}
			for id, e := range s.teams {
				if now.Sub(e.loadedAt) > idleEvict {
					delete(s.teams, id)
				}
			}
			for id, e := range s.users {
				if now.Sub(e.loadedAt) > idleEvict {
					delete(s.users, id)
				}
			}
			s.idx.evict(now)
			s.mu.Unlock()
		}
	}
}

// IsMaster reports whether token is the master key (constant time).
func (s *Service) IsMaster(token string) bool {
	return token != "" && secure.ConstantTimeEqual(token, s.opt.MasterKey)
}

// Authenticate resolves a bearer token. clientIP is checked against the key's allow-list when present.
func (s *Service) Authenticate(ctx context.Context, token, clientIP string) (*Identity, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, core.ErrUnauthorized("缺少 API Key: 请在 Authorization 头中提供 Bearer 密钥")
	}
	if s.IsMaster(token) {
		return &Identity{Principal: core.Principal{IsMaster: true, Role: core.RoleAdmin, KeyAlias: "master"}}, nil
	}
	if loc := s.local.Load(); loc != nil {
		if id, handled, err := (*loc)(ctx, token, clientIP); handled {
			return id, err
		}
	}
	if ext := s.ext.Load(); ext != nil {
		if id, handled, err := (*ext)(ctx, token, clientIP); handled {
			return id, err
		}
	}
	return s.identityForKeyHash(ctx, s.suite.HashKey(token), clientIP)
}

// identityForKeyHash builds the identity of a stored virtual key from its hash, applying every check a
// presented key goes through: blocked, expired, IP allow-list, team / organization / project / owner state.
func (s *Service) identityForKeyHash(ctx context.Context, hash, clientIP string) (*Identity, error) {
	ke, err := s.loadKey(ctx, hash)
	if err != nil {
		return nil, err
	}
	now := s.opt.Now()
	k := &ke.rec
	if k.Blocked {
		return nil, &core.Error{Status: 401, Type: "authentication_error", Code: core.CodeKeyBlocked, Message: "该 API Key 已被禁用"}
	}
	if k.ExpiresAt != nil && !now.Before(*k.ExpiresAt) {
		return nil, &core.Error{Status: 401, Type: "authentication_error", Code: core.CodeKeyExpired, Message: "该 API Key 已过期"}
	}
	if len(k.AllowedIPs) > 0 {
		set, perr := secure.ParseCIDRs(k.AllowedIPs)
		if perr != nil || !set.Contains(clientIP) {
			return nil, core.ErrForbidden(core.CodePermissionDenied, "来源 IP 不在该 API Key 的白名单内")
		}
	}
	id := &Identity{
		Principal: core.Principal{
			Role: firstNonEmpty(k.Role, core.RoleUser), KeyHash: k.Hash, KeyAlias: k.Alias, TeamID: k.TeamID, UserID: k.UserID,
			Models: k.Models, RPM: ke.lim.rpm, TPM: ke.lim.tpm, MaxParallel: ke.lim.maxParallel, CNOnly: k.CNOnly,
			Guardrails: k.Guardrails, Metadata: k.Metadata, AllowedIPs: k.AllowedIPs,
		},
		KeyModels:       k.Models,
		budgets:         all(ke.bud, ke.wins),
		Aliases:         k.Aliases,
		BudgetFallbacks: k.BudgetFallbacks,
	}
	if k.TeamID != "" {
		te, terr := s.loadTeam(ctx, k.TeamID)
		switch {
		case terr == nil:
			if te.rec.Blocked {
				return nil, core.ErrForbidden(core.CodeKeyBlocked, "该 API Key 所属团队已被禁用")
			}
			id.TeamModels = te.rec.Models
			id.TeamMetadata = te.rec.Metadata
			id.TeamAlias = te.rec.Alias
			id.TeamRPM, id.TeamTPM = te.rec.RPM, te.rec.TPM
			id.CNOnly = id.CNOnly || te.rec.CNOnly
			id.budgets = append(id.budgets, all(te.bud, te.wins)...)
			id.Aliases = mergeAliases(te.rec.ModelAliases, k.Aliases)
			if err := id.bindOrg(te.org); err != nil {
				return nil, err
			}
		case errors.Is(terr, core.ErrStoreNotFound):
			// Fail closed: a key must never outlive its team's budget and model restrictions.
			return nil, core.ErrForbidden(core.CodeKeyBlocked, "该 API Key 所属团队已被删除, 密钥已失效")
		default:
			return nil, terr
		}
	}
	if k.ProjectID != "" {
		if err := s.bindProject(ctx, id, k); err != nil {
			return nil, err
		}
	}
	if k.UserID != "" {
		ue, uerr := s.loadUser(ctx, k.UserID)
		switch {
		case uerr == nil:
			if ue.rec.Blocked {
				return nil, core.ErrForbidden(core.CodeKeyBlocked, "该 API Key 所属用户已被禁用")
			}
			// The personal budget follows the person across personal keys. A team key is governed by the
			// team budget and the member's budget inside the team, unless configured otherwise.
			if k.TeamID == "" || s.userBudgetOnTeamKeys.Load() {
				id.budgets = append(id.budgets, all(ue.bud, ue.wins)...)
			} else {
				id.userExempt = true
			}
			switch UserRoleOf(&ue.rec) { // the owner's management role extends to the key; it never reduces the key's own
			case UserRoleProxyAdmin:
				id.Role = core.RoleAdmin
			case UserRoleProxyAdminViewer:
				if id.Role != core.RoleAdmin {
					id.Role = core.RoleViewer
				}
			}
		case errors.Is(uerr, core.ErrStoreNotFound):
		default:
			return nil, uerr
		}
	}
	if err := s.attachMember(ctx, id, k); err != nil {
		return nil, err
	}
	return id, nil
}

func (s *Service) storeErr(err error) *core.Error {
	e := core.NewError(503, core.CodeInternal, "鉴权服务暂时不可用, 请稍后重试")
	e.Cause = err
	return e
}

func (s *Service) loadKey(ctx context.Context, hash string) (*keyEntry, error) {
	now := s.opt.Now()
	s.mu.RLock()
	e := s.keys[hash]
	negAt, isNeg := s.neg[hash]
	s.mu.RUnlock()
	if e != nil && now.Sub(e.loadedAt) < s.opt.CacheTTL {
		if now.Sub(e.usedAt) > time.Second {
			s.mu.Lock()
			e.usedAt = now
			s.mu.Unlock()
		}
		return e, nil
	}
	if e == nil && isNeg && now.Sub(negAt) < negTTL {
		return nil, core.ErrUnauthorized("无效的 API Key")
	}
	v, err, _ := s.sf.Do("k:"+hash, func() (any, error) {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeLimit)
		defer cancel()
		rec, gerr := s.store.GetKey(cctx, hash)
		if gerr != nil {
			return nil, gerr
		}
		alias := firstNonEmpty(rec.Alias, rec.Prefix)
		max, soft, duration := rec.MaxBudget, rec.SoftBudget, rec.BudgetDuration
		lim := keyLimits{rpm: rec.RPM, tpm: rec.TPM, maxParallel: rec.MaxParallel}
		if rec.BudgetID != "" {
			// A linked reusable budget supplies whatever the key does not set itself. A budget that was
			// deleted afterwards leaves the key with its own settings.
			b, berr := s.linkedBudget(cctx, rec.BudgetID)
			if berr != nil {
				return nil, berr
			}
			if b != nil {
				if max == nil {
					max = b.MaxBudget
				}
				if soft == nil {
					soft = b.SoftBudget
				}
				if duration == "" {
					duration = b.BudgetDuration
				}
				if lim.rpm == 0 {
					lim.rpm = b.RPM
				}
				if lim.tpm == 0 {
					lim.tpm = b.TPM
				}
				if lim.maxParallel == 0 {
					lim.maxParallel = b.MaxParallel
				}
			}
		}
		s.mu.RLock()
		var oldWins []*budget
		if old := s.keys[hash]; old != nil {
			oldWins = old.wins
		}
		s.mu.RUnlock()
		wins, werr := s.windowBudgets(cctx, "key", hash, hash, alias, rec.BudgetLimits, oldWins)
		if werr != nil {
			return nil, werr
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		ne := &keyEntry{rec: *rec, wins: wins, lim: lim, loadedAt: s.opt.Now(), usedAt: s.opt.Now()}
		if old := s.keys[hash]; old != nil {
			ne.bud = old.bud
		} else {
			ne.bud = &budget{kind: "key", id: hash}
		}
		ne.bud.sync(alias, rec.Spend, max, duration, rec.BudgetResetAt)
		ne.bud.setSoft(soft)
		s.keys[hash] = ne
		delete(s.neg, hash)
		return ne, nil
	})
	if err == nil {
		return v.(*keyEntry), nil
	}
	if errors.Is(err, core.ErrStoreNotFound) {
		s.mu.Lock()
		delete(s.keys, hash)
		if len(s.neg) >= negMax {
			s.neg = map[string]time.Time{}
		}
		s.neg[hash] = now
		s.mu.Unlock()
		return nil, core.ErrUnauthorized("无效的 API Key")
	}
	if e != nil && s.opt.AllowStaleOnErr {
		s.opt.Logger.Warn("auth: store unavailable, serving cached key", "err", err)
		return e, nil
	}
	return nil, s.storeErr(err)
}

func (s *Service) loadTeam(ctx context.Context, id string) (*teamEntry, error) {
	now := s.opt.Now()
	s.mu.RLock()
	e := s.teams[id]
	s.mu.RUnlock()
	if e != nil && now.Sub(e.loadedAt) < s.opt.CacheTTL {
		return e, nil
	}
	v, err, _ := s.sf.Do("t:"+id, func() (any, error) {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeLimit)
		defer cancel()
		rec, gerr := s.store.GetTeam(cctx, id)
		if gerr != nil {
			return nil, gerr
		}
		var org *orgEntry
		if rec.OrgID != "" {
			var oerr error
			if org, oerr = s.loadOrg(cctx, rec.OrgID); oerr != nil {
				return nil, oerr
			}
		}
		s.mu.RLock()
		var oldWins []*budget
		if old := s.teams[id]; old != nil {
			oldWins = old.wins
		}
		s.mu.RUnlock()
		wins, werr := s.windowBudgets(cctx, "team", id, id, firstNonEmpty(rec.Alias, id), rec.BudgetLimits, oldWins)
		if werr != nil {
			return nil, werr
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		ne := &teamEntry{rec: *rec, wins: wins, org: org, loadedAt: s.opt.Now()}
		if old := s.teams[id]; old != nil {
			ne.bud = old.bud
		} else {
			ne.bud = &budget{kind: "team", id: id}
		}
		ne.bud.sync(firstNonEmpty(rec.Alias, id), rec.Spend, rec.MaxBudget, rec.BudgetDuration, rec.BudgetResetAt)
		ne.bud.setSoft(rec.SoftBudget)
		s.teams[id] = ne
		return ne, nil
	})
	if err == nil {
		return v.(*teamEntry), nil
	}
	if errors.Is(err, core.ErrStoreNotFound) {
		s.mu.Lock()
		delete(s.teams, id)
		s.mu.Unlock()
		return nil, err
	}
	if e != nil && s.opt.AllowStaleOnErr {
		return e, nil
	}
	return nil, s.storeErr(err)
}

func (s *Service) loadUser(ctx context.Context, id string) (*userEntry, error) {
	now := s.opt.Now()
	s.mu.RLock()
	e := s.users[id]
	s.mu.RUnlock()
	if e != nil && now.Sub(e.loadedAt) < s.opt.CacheTTL {
		return e, nil
	}
	v, err, _ := s.sf.Do("u:"+id, func() (any, error) {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeLimit)
		defer cancel()
		rec, gerr := s.store.GetUser(cctx, id)
		if gerr != nil {
			return nil, gerr
		}
		s.mu.RLock()
		var oldWins []*budget
		if old := s.users[id]; old != nil {
			oldWins = old.wins
		}
		s.mu.RUnlock()
		wins, werr := s.windowBudgets(cctx, "user", id, id, firstNonEmpty(rec.Alias, id), rec.BudgetLimits, oldWins)
		if werr != nil {
			return nil, werr
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		ne := &userEntry{rec: *rec, wins: wins, loadedAt: s.opt.Now()}
		if old := s.users[id]; old != nil {
			ne.bud = old.bud
		} else {
			ne.bud = &budget{kind: "user", id: id}
		}
		ne.bud.sync(firstNonEmpty(rec.Alias, id), rec.Spend, rec.MaxBudget, rec.BudgetDuration, rec.BudgetResetAt)
		ne.bud.setSoft(rec.SoftBudget)
		s.users[id] = ne
		return ne, nil
	})
	if err == nil {
		return v.(*userEntry), nil
	}
	if errors.Is(err, core.ErrStoreNotFound) {
		s.mu.Lock()
		delete(s.users, id)
		s.mu.Unlock()
		return nil, err
	}
	if e != nil && s.opt.AllowStaleOnErr {
		return e, nil
	}
	return nil, s.storeErr(err)
}

// LiteLLM user roles. A user's role applies to every key the user owns: proxy_admin keys may call the whole
// management API, proxy_admin_viewer keys its read-only half.
const (
	UserRoleProxyAdmin       = "proxy_admin"
	UserRoleProxyAdminViewer = "proxy_admin_viewer"
	UserRoleInternal         = "internal_user"
	UserRoleInternalViewer   = "internal_user_viewer"

	// ReservedMetadataKey is the metadata slot the gateway owns on user records (never client-writable).
	ReservedMetadataKey = "_stllm"
)

// UserRoleOf returns the user's LiteLLM role (internal_user when unset).
func UserRoleOf(u *core.UserRecord) string {
	if sys, ok := u.Metadata[ReservedMetadataKey].(map[string]any); ok {
		if role, _ := sys["user_role"].(string); role != "" {
			return role
		}
	}
	return UserRoleInternal
}

// SetUserRole stores the role in the record's reserved metadata slot.
func SetUserRole(u *core.UserRecord, role string) {
	if u.Metadata == nil {
		u.Metadata = map[string]any{}
	}
	sys, _ := u.Metadata[ReservedMetadataKey].(map[string]any)
	if sys == nil {
		sys = map[string]any{}
	}
	sys["user_role"] = role
	u.Metadata[ReservedMetadataKey] = sys
}

// sync merges a fresh store row into the in-memory budget. The store lags behind by the recorder's flush
// interval, so within the same budget window we never let the spend go backwards.
func (b *budget) sync(alias string, spend float64, max *float64, duration string, resetAt *time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	sameWindow := (b.resetAt == nil && resetAt == nil) || (b.resetAt != nil && resetAt != nil && b.resetAt.Equal(*resetAt))
	if !sameWindow || spend > b.spend {
		b.spend = spend
	}
	b.alias, b.max, b.duration, b.resetAt = alias, max, duration, resetAt
}

func (b *budget) setSoft(soft *float64) {
	b.mu.Lock()
	b.soft = soft
	b.mu.Unlock()
}

// describe names the budget in an error or alert: "团队", "标签「x」".
func (b *budget) describe() string {
	label := kindLabel[b.kind]
	if b.pool {
		label += "「" + b.alias + "」"
	}
	return label
}

// Invalidate drops cached state so the next request re-reads the store (called after admin mutations).
// kind: "key" | "team" | "user".
func (s *Service) Invalidate(kind, id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch kind {
	case "key":
		delete(s.keys, id)
		delete(s.neg, id)
	case "team":
		delete(s.teams, id)
	case "user":
		delete(s.users, id)
	case core.ScopeOrg:
		delete(s.idx.orgs, id)
		delete(s.idx.pools, poolID(core.ScopeOrg, id))
		for tid, te := range s.teams { // teams cache their organization: re-read them too
			if te.rec.OrgID == id {
				delete(s.teams, tid)
			}
		}
	case core.ScopeTag, core.ScopeAccessGroup:
		delete(s.idx.pools, poolID(kind, id))
	case core.ScopeProject:
		s.invalidateProjectLocked(id)
	}
}

var kindLabel = map[string]string{"key": "API Key", "team": "团队", "user": "用户"}

// CheckBudget rejects the request when any of the identity's budgets is exhausted, resetting expired windows first.
func (s *Service) CheckBudget(ctx context.Context, id *Identity) error {
	if id == nil || id.IsMaster {
		return nil
	}
	now := s.opt.Now()
	for _, b := range id.budgets {
		b.mu.Lock()
		if b.duration != "" && b.resetAt != nil && !now.Before(*b.resetAt) {
			next, err := NextReset(now, b.duration, s.opt.Location)
			if err == nil {
				b.spend = 0
				b.resetAt = &next
				// Persist the reset before this request can be charged: done later (asynchronously), the
				// store-side reset could run after the first spend of the new window was written and wipe it.
				// It happens once per window and entity; concurrent requests on the same budget wait for it.
				// On failure the stored window stays the old one, so the next cache refresh retries the reset.
				cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeLimit)
				if rerr := s.resetBudget(cctx, b, now, next); rerr != nil {
					s.opt.Logger.Error("auth: reset budget failed", "kind", b.kind, "err", rerr)
				}
				cancel()
			}
		}
		exceeded := b.max != nil && b.spend >= *b.max
		spend, max := b.spend, b.max
		b.mu.Unlock()
		if exceeded {
			if b.slot != "" {
				// "over <window> budget" is LiteLLM's wording for a budget_limits window; clients match on it.
				return core.ErrBudget(fmt.Sprintf("%s的 %s 窗口预算已用尽 (over %s budget): 已使用 ¥%.4f, 上限 ¥%.4f",
					b.describe(), b.slot, b.slot, spend, *max))
			}
			if b.kind == core.ScopeOrg {
				// "Organization=<id>" is how LiteLLM names the blocker; clients and dashboards match on it.
				return core.ErrBudget(fmt.Sprintf("%s预算已用尽 (Budget has been exceeded! Organization=%s): 已使用 ¥%.4f, 上限 ¥%.4f", b.describe(), b.id, spend, *max))
			}
			if b.kind == core.ScopeProject {
				return core.ErrBudget(fmt.Sprintf("%s预算已用尽 (Budget has been exceeded! Project=%s): 已使用 ¥%.4f, 上限 ¥%.4f", b.describe(), b.id, spend, *max))
			}
			return core.ErrBudget(fmt.Sprintf("%s预算已用尽: 已使用 ¥%.4f, 上限 ¥%.4f", b.describe(), spend, *max))
		}
	}
	return nil
}

// AddSpend charges cost (CNY) to the identity's in-memory budgets immediately; the durable write is done by the recorder.
func (s *Service) AddSpend(id *Identity, cost float64) {
	if id == nil || cost <= 0 {
		return
	}
	for _, b := range id.budgets {
		b.mu.Lock()
		old := b.spend
		b.spend += cost
		cur, max, alias, soft, resetAt := b.spend, b.max, b.alias, b.soft, b.resetAt
		b.mu.Unlock()
		if s.opt.OnBudget != nil && b.slot == "" && !b.pool {
			s.opt.OnBudget(b.kind, b.id, alias, max, cur, resetAt)
		}
		if s.opt.Alerter == nil {
			continue
		}
		if soft != nil && old < *soft && cur >= *soft {
			// Soft budget: alert once per window (the reset time is part of the dedupe key), never block.
			var window int64
			if resetAt != nil {
				window = resetAt.Unix()
			}
			s.opt.Alerter.Notify(core.Alert{
				Type: "budget", Level: "warn",
				Title:     fmt.Sprintf("%s「%s」已超过软预算", kindLabel[b.kind], alias),
				Body:      fmt.Sprintf("已使用 ¥%.4f, 软预算 ¥%.4f (仅告警, 不拦截请求)", cur, *soft),
				DedupeKey: fmt.Sprintf("soft:%s:%s:%s:%d", b.kind, b.id, b.slot, window),
			})
		}
		if max == nil || *max <= 0 {
			continue
		}
		var crossed float64
		for _, th := range s.opt.BudgetThresholds {
			if old < *max*th && cur >= *max*th && th > crossed {
				crossed = th
			}
		}
		if crossed > 0 {
			level := "warn"
			if crossed >= 1 {
				level = "error"
			}
			s.opt.Alerter.Notify(core.Alert{
				Type: "budget", Level: level,
				Title:     fmt.Sprintf("%s「%s」预算已使用 %.0f%%", kindLabel[b.kind], alias, crossed*100),
				Body:      fmt.Sprintf("已使用 ¥%.2f / 上限 ¥%.2f", cur, *max),
				DedupeKey: fmt.Sprintf("budget:%s:%s:%s:%.2f", b.kind, b.id, b.slot, crossed),
			})
		}
	}
}

// CheckModel verifies the identity may call the model. requested is the client-supplied name, group the resolved group.
func (s *Service) CheckModel(id *Identity, requested, group string) error {
	if id == nil || id.IsMaster {
		return nil
	}
	// Order matters to clients that branch on the error type: key, team, project, organization. A project
	// list holding "all-team-models" inherits the team's list, which the team check has already applied.
	for i, list := range [][]string{id.KeyModels, id.TeamModels, id.ProjectModels, id.OrgModels} {
		if len(list) == 0 {
			continue
		}
		if !ModelAllowed(list, requested) && !ModelAllowed(list, group) && !s.accessGroupAllows(list, group) {
			// Error types follow LiteLLM (key_ / team_ / project_model_access_denied) so existing clients
			// and dashboards that branch on them keep working.
			e := core.ErrForbidden(core.CodeModelNotAllowed, fmt.Sprintf("当前 API Key 无权访问模型 %s", requested))
			e.Type, e.Param = "key_model_access_denied", "model"
			switch i {
			case 1:
				e.Type = "team_model_access_denied"
				e.Message = fmt.Sprintf("当前 API Key 所属团队无权访问模型 %s", requested)
			case 2:
				e.Type = "project_model_access_denied"
				e.Message = fmt.Sprintf("当前 API Key 所属项目无权访问模型 %s", requested)
			case 3:
				e.Type = "org_model_access_denied"
				e.Message = fmt.Sprintf("当前 API Key 所属组织无权访问模型 %s", requested)
			}
			return e
		}
	}
	return nil
}

// ModelAllowed matches a model against an allow-list supporting "*", "all", "prefix/*" and "prefix*" patterns
// and LiteLLM's sentinels: "all-proxy-models" (everything) and "all-team-models" (whatever the enclosing
// team allows — the team's own list is checked separately, so here it grants).
func ModelAllowed(list []string, model string) bool {
	if len(list) == 0 {
		return true
	}
	for _, p := range list {
		switch {
		case p == model, p == "*", p == "all", p == "all-team-models", p == "all-proxy-models":
			return true
		case strings.HasSuffix(p, "*") && strings.HasPrefix(model, strings.TrimSuffix(p, "*")):
			return true
		}
	}
	return false
}

// ParseSpan parses "30s", "15m", "12h", "7d", "2w", "1mo" into (n, unit).
func ParseSpan(s string) (int, string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	for _, unit := range []string{"mo", "s", "m", "h", "d", "w"} {
		if num, ok := strings.CutSuffix(s, unit); ok && num != "" {
			var n int
			if _, err := fmt.Sscanf(num, "%d", &n); err != nil || n <= 0 || fmt.Sprint(n) != num {
				break
			}
			return n, unit, nil
		}
	}
	return 0, "", fmt.Errorf("无法解析时间跨度 %q (示例: 30s, 15m, 12h, 7d, 2w, 1mo)", s)
}

// AddSpan returns from + span.
func AddSpan(from time.Time, span string) (time.Time, error) {
	n, unit, err := ParseSpan(span)
	if err != nil {
		return time.Time{}, err
	}
	switch unit {
	case "s":
		return from.Add(time.Duration(n) * time.Second), nil
	case "m":
		return from.Add(time.Duration(n) * time.Minute), nil
	case "h":
		return from.Add(time.Duration(n) * time.Hour), nil
	case "d":
		return from.AddDate(0, 0, n), nil
	case "w":
		return from.AddDate(0, 0, 7*n), nil
	default:
		return from.AddDate(0, n, 0), nil
	}
}

// NextReset computes the next budget reset after now. Day/week/month budgets align to local midnight
// (months to the 1st) so that "每月预算" resets on calendar boundaries in the configured timezone.
func NextReset(now time.Time, duration string, loc *time.Location) (time.Time, error) {
	n, unit, err := ParseSpan(duration)
	if err != nil {
		return time.Time{}, err
	}
	l := now.In(loc)
	midnight := time.Date(l.Year(), l.Month(), l.Day(), 0, 0, 0, 0, loc)
	switch unit {
	case "d":
		return midnight.AddDate(0, 0, n), nil
	case "w":
		return midnight.AddDate(0, 0, 7*n), nil
	case "mo":
		return time.Date(l.Year(), l.Month(), 1, 0, 0, 0, 0, loc).AddDate(0, n, 0), nil
	default:
		return AddSpan(now, duration)
	}
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
