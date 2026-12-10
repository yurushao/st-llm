package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"stllm/internal/core"
)

// This file holds the identity features layered on top of key / team / user authentication:
//
//   - team membership: a key that belongs to a team AND a user is additionally charged against (and limited by)
//     that user's budget inside the team (LiteLLM: max_budget_in_team);
//   - customers ("end users"): the request's `user` field may name a customer with its own budget, block flag
//     and region restriction;
//   - model access groups: an entry of a key/team `models` list may name a group of models.
//
// All of it needs core.IdentityStore. A store without it simply has no memberships and no customers.

func init() {
	kindLabel[kindMember] = "团队成员"
	kindLabel[kindEndUser] = "客户"
	kindLabel[kindKeyModel] = "API Key 的模型"
	kindLabel[core.ScopeOrg] = "组织"
	kindLabel[core.ScopeTag] = "标签"
	kindLabel[core.ScopeAccessGroup] = "模型访问组"
}

const (
	kindMember   = "member"
	kindEndUser  = "end_user"
	kindKeyModel = "key_model"

	// endUserNegMax bounds the "no such customer" cache: the `user` field is chosen by the caller.
	endUserNegMax = 100_000
)

// AccessGroupFunc reports whether the access group called name grants the model group called group.
type AccessGroupFunc func(name, group string) bool

// identityExt is the Service state behind the features above.
type identityExt struct {
	ids core.IdentityStore // nil when the store does not support identities
	bs  core.BudgetStore   // nil when the store has no budget windows / pools

	pools map[string]*poolEntry // pool budgets by poolID(kind, id), including negative entries; guarded by Service.mu
	orgs  map[string]*orgEntry  // organizations by id; guarded by Service.mu

	members     map[string]*memberEntry   // by memberID(team, user); guarded by Service.mu
	endUsers    map[string]*endUserEntry  // by customer id; guarded by Service.mu
	endUserNeg  map[string]time.Time      // customer ids known not to exist; guarded by Service.mu
	keyModels   map[string]*keyModelEntry // per-model key budgets by key hash + NUL + model; guarded by Service.mu
	proj        projectState              // projects; see projects.go
	accessGroup atomic.Pointer[AccessGroupFunc]
}

type memberEntry struct {
	rec      core.TeamMember
	bud      *budget
	wins     []*budget
	missing  bool // no membership row: cached so the store is not asked on every request
	loadedAt time.Time
}

type endUserEntry struct {
	rec      core.EndUserRecord
	bud      *budget
	wins     []*budget
	loadedAt time.Time
}

func (x *identityExt) init(store core.Store) {
	x.ids, _ = store.(core.IdentityStore)
	x.bs, _ = store.(core.BudgetStore)
	x.pools, x.orgs = map[string]*poolEntry{}, map[string]*orgEntry{}
	x.members, x.endUsers, x.endUserNeg = map[string]*memberEntry{}, map[string]*endUserEntry{}, map[string]time.Time{}
	x.keyModels = map[string]*keyModelEntry{}
	x.proj.init(store)
}

// evict drops idle entries. Called by the janitor with Service.mu held.
func (x *identityExt) evict(now time.Time) {
	for id, e := range x.members {
		if now.Sub(e.loadedAt) > idleEvict {
			delete(x.members, id)
		}
	}
	for id, e := range x.endUsers {
		if now.Sub(e.loadedAt) > idleEvict {
			delete(x.endUsers, id)
		}
	}
	for id, e := range x.keyModels {
		if now.Sub(e.loadedAt) > idleEvict {
			delete(x.keyModels, id)
		}
	}
	for id, at := range x.endUserNeg {
		if now.Sub(at) > negTTL {
			delete(x.endUserNeg, id)
		}
	}
	for id, e := range x.pools {
		if now.Sub(e.loadedAt) > idleEvict {
			delete(x.pools, id)
		}
	}
	for id, e := range x.orgs {
		if now.Sub(e.loadedAt) > idleEvict {
			delete(x.orgs, id)
		}
	}
	x.proj.evict(now)
}

// memberID addresses one (team, user) pair. NUL never occurs in ids.
func memberID(teamID, userID string) string { return teamID + "\x00" + userID }

// SetAccessGroups installs the resolver for model access groups (nil removes it).
func (s *Service) SetAccessGroups(fn AccessGroupFunc) {
	if fn == nil {
		s.idx.accessGroup.Store(nil)
		return
	}
	s.idx.accessGroup.Store(&fn)
}

// accessGroupAllows reports whether any entry of list names an access group that grants group.
func (s *Service) accessGroupAllows(list []string, group string) bool {
	fn := s.idx.accessGroup.Load()
	if fn == nil || group == "" {
		return false
	}
	for _, name := range list {
		if name != "" && (*fn)(name, group) {
			return true
		}
	}
	return false
}

// ListAllows reports whether an allow-list (a key's or a team's `models`) grants the model group, either
// directly (name / pattern) or through an access group. An empty list grants everything.
func (s *Service) ListAllows(list []string, group string) bool {
	return ModelAllowed(list, group) || s.accessGroupAllows(list, group)
}

// InvalidateMember drops the cached membership of (team, user) so the next request re-reads it.
func (s *Service) InvalidateMember(teamID, userID string) {
	s.mu.Lock()
	delete(s.idx.members, memberID(teamID, userID))
	s.mu.Unlock()
}

// InvalidateEndUser drops the cached customer so the next request re-reads it.
func (s *Service) InvalidateEndUser(id string) {
	s.mu.Lock()
	delete(s.idx.endUsers, id)
	delete(s.idx.endUserNeg, id)
	s.mu.Unlock()
}

// attachMember adds the caller's budget inside its team to the identity, when the key belongs to both a team
// and a user and that user is a member of the team. A store failure fails the request (closed) unless a
// cached membership may be served stale.
func (s *Service) attachMember(ctx context.Context, id *Identity, k *core.KeyRecord) error {
	id.modelBudgets = k.ModelMaxBudget
	if s.idx.ids == nil || k.TeamID == "" || k.UserID == "" {
		return nil
	}
	me, err := s.loadMember(ctx, k.TeamID, k.UserID)
	if err != nil {
		return err
	}
	if me.missing {
		return nil
	}
	id.TeamRole = me.rec.Role
	id.budgets = append(id.budgets, all(me.bud, me.wins)...)
	return nil
}

func (s *Service) loadMember(ctx context.Context, teamID, userID string) (*memberEntry, error) {
	mid := memberID(teamID, userID)
	now := s.opt.Now()
	s.mu.RLock()
	e := s.idx.members[mid]
	s.mu.RUnlock()
	if e != nil && now.Sub(e.loadedAt) < s.opt.CacheTTL {
		return e, nil
	}
	v, err, _ := s.sf.Do("m:"+mid, func() (any, error) {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeLimit)
		defer cancel()
		rec, gerr := s.idx.ids.GetTeamMember(cctx, teamID, userID)
		if gerr != nil && !errors.Is(gerr, core.ErrStoreNotFound) {
			return nil, gerr
		}
		var wins []*budget
		if gerr == nil {
			if rec.BudgetID != "" && rec.MaxBudget == nil {
				b, berr := s.linkedBudget(cctx, rec.BudgetID)
				if berr != nil {
					return nil, berr
				}
				if b != nil {
					rec.MaxBudget = b.MaxBudget
					if rec.BudgetDuration == "" {
						rec.BudgetDuration = b.BudgetDuration
					}
				}
			}
			s.mu.RLock()
			var oldWins []*budget
			if old := s.idx.members[mid]; old != nil {
				oldWins = old.wins
			}
			s.mu.RUnlock()
			var werr error
			if wins, werr = s.windowBudgets(cctx, kindMember, mid, core.MemberScopeID(teamID, userID), userID+"@"+teamID, rec.BudgetLimits, oldWins); werr != nil {
				return nil, werr
			}
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		ne := &memberEntry{loadedAt: s.opt.Now(), wins: wins}
		if gerr != nil {
			ne.missing = true
			s.idx.members[mid] = ne
			return ne, nil
		}
		ne.rec = *rec
		if old := s.idx.members[mid]; old != nil && old.bud != nil {
			ne.bud = old.bud
		} else {
			ne.bud = &budget{kind: kindMember, id: mid}
		}
		ne.bud.sync(userID+"@"+teamID, rec.Spend, rec.MaxBudget, rec.BudgetDuration, rec.BudgetResetAt)
		s.idx.members[mid] = ne
		return ne, nil
	})
	if err == nil {
		return v.(*memberEntry), nil
	}
	if e != nil && s.opt.AllowStaleOnErr {
		return e, nil
	}
	return nil, s.storeErr(err)
}

// AttachEndUser applies the customer named by the request's `user` field to the identity: a blocked customer
// is refused, its budget joins the identity's budgets (checked by CheckBudget, charged by AddSpend) and its
// region restriction narrows the identity's data-residency policy. Unknown customers are not restricted.
//
// The master key is still subject to the block flag and the region restriction, but like every other budget
// the customer's budget is not enforced for it.
func (s *Service) AttachEndUser(ctx context.Context, id *Identity, endUser string) error {
	if id == nil || endUser == "" || s.idx.ids == nil {
		return nil
	}
	e, err := s.loadEndUser(ctx, endUser)
	if err != nil {
		return err
	}
	if e == nil {
		return nil
	}
	if e.rec.Blocked {
		return core.ErrForbidden(core.CodeKeyBlocked, "该客户 (user) 已被禁用: "+truncateID(endUser))
	}
	switch e.rec.AllowedRegion {
	case core.RegionCN:
		id.CNOnly = true
	case core.RegionPrivate:
		id.CNOnly, id.RegionOnly = true, core.RegionPrivate
	}
	id.EndUser = e.rec.ID
	id.CustomerDefaultModel, id.CustomerRegion = e.rec.DefaultModel, e.rec.AllowedRegion
	id.budgets = append(id.budgets, all(e.bud, e.wins)...)
	return nil
}

func truncateID(s string) string {
	if len(s) > 64 {
		return strings.ToValidUTF8(s[:64], "") + "..."
	}
	return s
}

// loadEndUser returns the cached customer, nil when no such customer exists.
func (s *Service) loadEndUser(ctx context.Context, id string) (*endUserEntry, error) {
	now := s.opt.Now()
	s.mu.RLock()
	e := s.idx.endUsers[id]
	negAt, isNeg := s.idx.endUserNeg[id]
	s.mu.RUnlock()
	if e != nil && now.Sub(e.loadedAt) < s.opt.CacheTTL {
		return e, nil
	}
	if e == nil && isNeg && now.Sub(negAt) < s.opt.CacheTTL {
		return nil, nil
	}
	v, err, _ := s.sf.Do("e:"+id, func() (any, error) {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeLimit)
		defer cancel()
		rec, gerr := s.idx.ids.GetEndUser(cctx, id)
		if gerr != nil {
			return nil, gerr
		}
		max, duration := rec.MaxBudget, rec.BudgetDuration
		var soft *float64
		if rec.BudgetID != "" {
			// A linked reusable budget supplies the limit. A budget that was deleted afterwards leaves the
			// customer with its own (inline) settings.
			b, berr := s.idx.ids.GetBudget(cctx, rec.BudgetID)
			switch {
			case berr == nil:
				max, duration, soft = b.MaxBudget, b.BudgetDuration, b.SoftBudget
			case !errors.Is(berr, core.ErrStoreNotFound):
				return nil, berr
			}
		}
		s.mu.RLock()
		var oldWins []*budget
		if old := s.idx.endUsers[id]; old != nil {
			oldWins = old.wins
		}
		s.mu.RUnlock()
		wins, werr := s.windowBudgets(cctx, kindEndUser, id, id, firstNonEmpty(rec.Alias, id), rec.BudgetLimits, oldWins)
		if werr != nil {
			return nil, werr
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		ne := &endUserEntry{rec: *rec, wins: wins, loadedAt: s.opt.Now()}
		if old := s.idx.endUsers[id]; old != nil {
			ne.bud = old.bud
		} else {
			ne.bud = &budget{kind: kindEndUser, id: id}
		}
		ne.bud.sync(firstNonEmpty(rec.Alias, id), rec.Spend, max, duration, rec.BudgetResetAt)
		ne.bud.setSoft(soft)
		s.idx.endUsers[id] = ne
		delete(s.idx.endUserNeg, id)
		return ne, nil
	})
	if err == nil {
		return v.(*endUserEntry), nil
	}
	if errors.Is(err, core.ErrStoreNotFound) {
		s.mu.Lock()
		delete(s.idx.endUsers, id)
		if len(s.idx.endUserNeg) >= endUserNegMax {
			s.idx.endUserNeg = map[string]time.Time{}
		}
		s.idx.endUserNeg[id] = now
		s.mu.Unlock()
		return nil, nil
	}
	if e != nil && s.opt.AllowStaleOnErr {
		return e, nil
	}
	return nil, s.storeErr(err)
}

// resetBudget persists an elapsed budget window for any budget kind.
func (s *Service) resetBudget(ctx context.Context, b *budget, now, next time.Time) error {
	kind, id := b.kind, b.id
	if b.slot != "" || b.pool {
		if s.idx.bs == nil {
			return nil
		}
		return s.idx.bs.ResetBudgetWindow(ctx, kind, b.scope, b.slot, now, next)
	}
	switch kind {
	case kindMember:
		teamID, userID, _ := strings.Cut(id, "\x00")
		return s.idx.ids.ResetMemberBudget(ctx, teamID, userID, now, next)
	case kindEndUser:
		return s.idx.ids.ResetEndUserBudget(ctx, id, now, next)
	case kindKeyModel:
		return nil // derived from the spend logs: there is no stored counter to reset
	}
	return s.store.ResetBudget(ctx, kind, id, now, next)
}

// ---------- per-model budgets of a key ----------

type keyModelEntry struct {
	bud      *budget
	loadedAt time.Time
}

// budgetWindow returns the fixed window [start, end) that now falls into for a period like "30s", "12h",
// "1d", "2w", "1mo". Day/week/month windows are aligned to local midnight (months to the 1st), counted from
// a fixed origin, so every replica computes the same window.
func budgetWindow(now time.Time, period string, loc *time.Location) (start, end time.Time, err error) {
	n, unit, err := ParseSpan(period)
	if err != nil {
		return start, end, err
	}
	l := now.In(loc)
	switch unit {
	case "mo":
		months := (l.Year()-1970)*12 + int(l.Month()) - 1
		first := months - months%n
		start = time.Date(1970+first/12, time.Month(first%12+1), 1, 0, 0, 0, 0, loc)
		return start, start.AddDate(0, n, 0), nil
	case "d", "w":
		if unit == "w" {
			n *= 7
		}
		midnight := time.Date(l.Year(), l.Month(), l.Day(), 0, 0, 0, 0, time.UTC) // calendar day number, zone-free
		days := int(midnight.Unix() / 86400)
		first := days - days%n
		y, m, d := time.Unix(int64(first)*86400, 0).UTC().Date()
		start = time.Date(y, m, d, 0, 0, 0, 0, loc)
		return start, start.AddDate(0, 0, n), nil
	}
	span := map[string]time.Duration{"s": time.Second, "m": time.Minute, "h": time.Hour}[unit] * time.Duration(n)
	start = now.Truncate(span)
	return start, start.Add(span), nil
}

// CheckModelBudget enforces the key's per-model budget (model_max_budget) for the model being called and
// makes the request's cost count against it. Spend is read from the request log, the same rows every other
// report is built from, and tracked in memory between reads.
func (s *Service) CheckModelBudget(ctx context.Context, id *Identity, requested, group string) error {
	if id == nil || id.IsMaster || len(id.modelBudgets) == 0 || id.KeyHash == "" {
		return nil
	}
	model := group
	mb, ok := id.modelBudgets[group]
	if !ok {
		if mb, ok = id.modelBudgets[requested]; !ok {
			return nil
		}
	}
	now := s.opt.Now()
	var start, end time.Time
	if mb.TimePeriod != "" {
		var err error
		if start, end, err = budgetWindow(now, mb.TimePeriod, s.opt.Location); err != nil {
			return core.ErrBudget("API Key 的模型预算周期无效: " + mb.TimePeriod) // fail closed on a corrupt setting
		}
	}
	eid := id.KeyHash + "\x00" + model
	s.mu.RLock()
	e := s.idx.keyModels[eid]
	s.mu.RUnlock()
	if e == nil || now.Sub(e.loadedAt) >= s.opt.CacheTTL {
		v, err, _ := s.sf.Do("km:"+eid, func() (any, error) {
			cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeLimit)
			defer cancel()
			rows, qerr := s.store.Summary(cctx, core.LogFilter{KeyHash: id.KeyHash, ModelGroup: model, Start: start}, "")
			if qerr != nil {
				return nil, qerr
			}
			var spent float64
			for _, r := range rows {
				spent += r.Cost
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			ne := &keyModelEntry{loadedAt: s.opt.Now()}
			if old := s.idx.keyModels[eid]; old != nil {
				ne.bud = old.bud
			} else {
				ne.bud = &budget{kind: kindKeyModel, id: eid}
			}
			limit := mb.BudgetLimit
			var resetAt *time.Time
			if !end.IsZero() {
				resetAt = &end
			}
			ne.bud.sync(model, spent, &limit, "", resetAt)
			s.idx.keyModels[eid] = ne
			return ne, nil
		})
		switch {
		case err == nil:
			e = v.(*keyModelEntry)
		case e != nil && s.opt.AllowStaleOnErr:
		default:
			return s.storeErr(err)
		}
	}
	b := e.bud
	b.mu.Lock()
	spend, max := b.spend, b.max
	b.mu.Unlock()
	if max != nil && spend >= *max {
		return core.ErrBudget(fmt.Sprintf("%s %s 预算已用尽: 已使用 ¥%.4f, 上限 ¥%.4f", kindLabel[kindKeyModel], model, spend, *max))
	}
	id.budgets = append(id.budgets, b)
	return nil
}
