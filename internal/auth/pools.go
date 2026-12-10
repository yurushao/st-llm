package auth

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"stllm/internal/core"
)

// This file holds multi-window budgets (budget_limits), reusable budgets linked by budget_id, and the pool
// scopes whose budget is shared by every caller that draws on them: organizations, request tags and model
// access groups. All of it needs core.BudgetStore; a store without it has none of these.

// poolMax bounds the pool cache: tag names are chosen by callers, and unknown ones are cached negatively.
const poolMax = 100_000

type poolEntry struct {
	main     *budget
	wins     []*budget
	missing  bool // no pool budget declared for this scope
	loadedAt time.Time
}

type orgEntry struct {
	rec      core.OrgRecord
	pool     *poolEntry
	missing  bool // the organization record no longer exists
	loadedAt time.Time
}

func poolID(kind, id string) string { return kind + "\x00" + id }

// linkedBudget returns the reusable budget, or nil when it no longer exists.
func (s *Service) linkedBudget(ctx context.Context, id string) (*core.BudgetRecord, error) {
	if s.idx.ids == nil {
		return nil, nil
	}
	b, err := s.idx.ids.GetBudget(ctx, id)
	if errors.Is(err, core.ErrStoreNotFound) {
		return nil, nil
	}
	return b, err
}

// windowBudgets builds the in-memory budgets of an entity's budget_limits windows from its configuration
// (cfg, part of the entity record) and the counters in the budget store, reusing the budgets of the previous
// cache entry so spend added in memory since the last flush is not lost. Called outside Service.mu.
func (s *Service) windowBudgets(ctx context.Context, kind, id, scope, alias string, cfg []core.BudgetWindow, old []*budget) ([]*budget, error) {
	if len(cfg) == 0 {
		return nil, nil
	}
	if s.idx.bs == nil {
		// Fail closed: limits are configured but cannot be enforced by this store.
		return nil, errors.New("auth: budget windows configured but the store does not support them")
	}
	rows, err := s.idx.bs.ListBudgetWindows(ctx, kind, scope)
	if err != nil {
		return nil, err
	}
	out := make([]*budget, 0, len(cfg))
	now := s.opt.Now()
	for _, c := range cfg {
		var b *budget
		for _, o := range old {
			if o.slot == c.Duration {
				b = o
				break
			}
		}
		if b == nil {
			b = &budget{kind: kind, id: id, slot: c.Duration, scope: scope}
		}
		var spend float64
		var resetAt *time.Time
		for i := range rows {
			if rows[i].Duration == c.Duration {
				spend, resetAt = rows[i].Spend, rows[i].ResetAt
				break
			}
		}
		if resetAt == nil {
			// No counter row (or no schedule) yet: the window ends at its next boundary.
			if next, nerr := NextReset(now, c.Duration, s.opt.Location); nerr == nil {
				b.mu.Lock()
				if b.resetAt != nil && b.resetAt.After(now) {
					next = *b.resetAt // keep the boundary already being counted towards
				}
				b.mu.Unlock()
				resetAt = &next
			}
		}
		max := c.MaxBudget
		b.sync(alias, spend, &max, c.Duration, resetAt)
		out = append(out, b)
	}
	return out, nil
}

// loadPool returns the cached pool budget of a scope; entry.missing when none is declared.
func (s *Service) loadPool(ctx context.Context, kind, id string) (*poolEntry, error) {
	if s.idx.bs == nil {
		return &poolEntry{missing: true}, nil
	}
	pid := poolID(kind, id)
	now := s.opt.Now()
	s.mu.RLock()
	e := s.idx.pools[pid]
	s.mu.RUnlock()
	if e != nil && now.Sub(e.loadedAt) < s.opt.CacheTTL {
		return e, nil
	}
	v, err, _ := s.sf.Do("p:"+pid, func() (any, error) {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeLimit)
		defer cancel()
		p, gerr := s.idx.bs.GetPool(cctx, kind, id)
		if gerr != nil && !errors.Is(gerr, core.ErrStoreNotFound) {
			return nil, gerr
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		ne := &poolEntry{loadedAt: s.opt.Now()}
		if gerr != nil {
			ne.missing = true
		} else {
			old := s.idx.pools[pid]
			if old != nil && old.main != nil {
				ne.main = old.main
			} else {
				ne.main = &budget{kind: kind, id: id, scope: id, pool: true}
			}
			ne.main.sync(id, p.Spend, p.MaxBudget, p.BudgetDuration, p.BudgetResetAt)
			ne.main.setSoftLocked(p.SoftBudget)
			for _, w := range p.Windows {
				var b *budget
				if old != nil {
					for _, o := range old.wins {
						if o.slot == w.Duration {
							b = o
							break
						}
					}
				}
				if b == nil {
					b = &budget{kind: kind, id: id, scope: id, slot: w.Duration, pool: true}
				}
				max := w.MaxBudget
				b.sync(id, w.Spend, &max, w.Duration, w.ResetAt)
				ne.wins = append(ne.wins, b)
			}
		}
		if len(s.idx.pools) >= poolMax {
			s.idx.pools = map[string]*poolEntry{}
		}
		s.idx.pools[pid] = ne
		return ne, nil
	})
	if err == nil {
		return v.(*poolEntry), nil
	}
	if e != nil && s.opt.AllowStaleOnErr {
		return e, nil
	}
	return nil, s.storeErr(err)
}

// setSoftLocked is setSoft for callers that may hold Service.mu (the budget's own mutex is independent).
func (b *budget) setSoftLocked(soft *float64) { b.setSoft(soft) }

// loadOrg returns the cached organization (entry.missing when its record is gone). Called from loadTeam.
func (s *Service) loadOrg(ctx context.Context, id string) (*orgEntry, error) {
	if s.idx.bs == nil {
		return &orgEntry{missing: true}, nil
	}
	now := s.opt.Now()
	s.mu.RLock()
	e := s.idx.orgs[id]
	s.mu.RUnlock()
	if e != nil && now.Sub(e.loadedAt) < s.opt.CacheTTL {
		return e, nil
	}
	doc, err := s.idx.bs.GetDoc(ctx, core.DocOrg, id)
	ne := &orgEntry{loadedAt: now}
	switch {
	case errors.Is(err, core.ErrStoreNotFound):
		ne.missing = true
	case err != nil:
		if e != nil && s.opt.AllowStaleOnErr {
			return e, nil
		}
		return nil, err
	default:
		if jerr := json.Unmarshal(doc, &ne.rec); jerr != nil {
			return nil, jerr
		}
		if ne.pool, err = s.loadPool(ctx, core.ScopeOrg, id); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	s.idx.orgs[id] = ne
	s.mu.Unlock()
	return ne, nil
}

// bindOrg applies the team's organization to the identity: a blocked or deleted organization refuses the
// caller (fail closed, like a deleted team), its model allow-list and rate limits cap the team's, and its
// budget joins the identity's budgets.
func (id *Identity) bindOrg(o *orgEntry) error {
	if o == nil {
		return nil
	}
	if o.missing {
		return core.ErrForbidden(core.CodeKeyBlocked, "该 API Key 所属团队的组织已被删除, 密钥已失效")
	}
	if o.rec.Blocked {
		return core.ErrForbidden(core.CodeKeyBlocked, "该 API Key 所属组织已被禁用")
	}
	id.OrgID, id.OrgModels, id.OrgRPM, id.OrgTPM = o.rec.ID, o.rec.Models, o.rec.RPM, o.rec.TPM
	if o.pool != nil && !o.pool.missing {
		id.budgets = append(id.budgets, all(o.pool.main, o.pool.wins)...)
	}
	return nil
}

// AttachPools makes the request draw on the shared budgets of the given pool scopes (request tags, model
// access groups) where one is declared: CheckBudget then enforces them and the request's cost is charged to
// them. Scopes without a declared budget are ignored.
func (s *Service) AttachPools(ctx context.Context, id *Identity, refs []core.Charge) error {
	if id == nil || len(refs) == 0 || s.idx.bs == nil {
		return nil
	}
	for i, ref := range refs {
		if ref.ID == "" || containsCharge(refs[:i], ref) || containsCharge(id.charges, ref) {
			continue
		}
		e, err := s.loadPool(ctx, ref.Kind, ref.ID)
		if err != nil {
			return err
		}
		if e.missing {
			continue
		}
		id.budgets = append(id.budgets, all(e.main, e.wins)...)
		id.charges = append(id.charges, ref)
	}
	return nil
}

func containsCharge(list []core.Charge, c core.Charge) bool {
	for _, x := range list {
		if x == c {
			return true
		}
	}
	return false
}

// GrantingGroups lists the access-group names among the identity's key, team and project allow-lists that grant the
// model group: the pools a request for that group draws on.
func (s *Service) GrantingGroups(id *Identity, group string) []string {
	fn := s.idx.accessGroup.Load()
	if fn == nil || id == nil || group == "" {
		return nil
	}
	var out []string
	for _, list := range [][]string{id.KeyModels, id.TeamModels, id.ProjectModels} {
		for _, name := range list {
			if name == "" || name == group {
				continue
			}
			dup := false
			for _, o := range out {
				if o == name {
					dup = true
					break
				}
			}
			if !dup && (*fn)(name, group) {
				out = append(out, name)
			}
		}
	}
	return out
}
