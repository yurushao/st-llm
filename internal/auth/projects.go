package auth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"stllm/internal/core"
)

// Projects: the level between a team and its keys. A key may carry a project id; the project then caps the
// key — block flag, model allow-list, rate limits and a pooled budget (with budget windows) shared by every
// key of the project.
//
// Cost on the request path: a key without a project pays one string comparison in Authenticate. A key with
// a project pays one cached lookup (projEntry, which holds the project's pool budget), refreshed from the
// store every CacheTTL like teams and organizations — that refresh is also how a change made on another
// replica (settings, block flag, spend) reaches this one.

func init() { kindLabel[core.ScopeProject] = "项目" }

type projEntry struct {
	rec      core.ProjectRecord
	pool     *poolEntry
	missing  bool // the project no longer exists
	loadedAt time.Time
}

// projectState is the Service state behind projects (part of identityExt).
type projectState struct {
	ps       core.ProjectStore     // nil when the store has no projects
	projects map[string]*projEntry // by project id, including negative entries; guarded by Service.mu
}

func (x *projectState) init(store core.Store) {
	x.ps, _ = store.(core.ProjectStore)
	x.projects = map[string]*projEntry{}
}

func (x *projectState) evict(now time.Time) {
	for id, e := range x.projects {
		if now.Sub(e.loadedAt) > idleEvict {
			delete(x.projects, id)
		}
	}
}

// invalidateProjectLocked drops the cached project and its pool budget. Service.mu must be held.
func (s *Service) invalidateProjectLocked(id string) {
	delete(s.idx.proj.projects, id)
	delete(s.idx.pools, poolID(core.ScopeProject, id))
}

// loadProject returns the cached project; entry.missing when it does not exist.
func (s *Service) loadProject(ctx context.Context, id string) (*projEntry, error) {
	if s.idx.proj.ps == nil {
		// Fail closed: the key names a project this store cannot hold, so its caps cannot be enforced.
		return &projEntry{missing: true}, nil
	}
	now := s.opt.Now()
	s.mu.RLock()
	e := s.idx.proj.projects[id]
	s.mu.RUnlock()
	if e != nil && now.Sub(e.loadedAt) < s.opt.CacheTTL {
		return e, nil
	}
	v, err, _ := s.sf.Do("pj:"+id, func() (any, error) {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), storeLimit)
		defer cancel()
		ne := &projEntry{}
		rec, gerr := s.idx.proj.ps.GetProject(cctx, id)
		switch {
		case errors.Is(gerr, core.ErrStoreNotFound):
			ne.missing = true
		case gerr != nil:
			return nil, gerr
		default:
			ne.rec = *rec
			// The pool entry was loaded no later than the project entry it belongs to, so it has expired
			// whenever the project has: the project's spend as other replicas recorded it arrives with the
			// same refresh.
			pool, perr := s.loadPool(cctx, core.ScopeProject, id)
			if perr != nil {
				return nil, perr
			}
			ne.pool = pool
		}
		ne.loadedAt = s.opt.Now()
		s.mu.Lock()
		if len(s.idx.proj.projects) >= poolMax {
			s.idx.proj.projects = map[string]*projEntry{}
		}
		s.idx.proj.projects[id] = ne
		s.mu.Unlock()
		return ne, nil
	})
	if err == nil {
		return v.(*projEntry), nil
	}
	if e != nil && s.opt.AllowStaleOnErr {
		s.opt.Logger.Warn("auth: store unavailable, serving cached project", "err", err)
		return e, nil
	}
	var ce *core.Error
	if errors.As(err, &ce) {
		return nil, ce
	}
	return nil, s.storeErr(err)
}

// bindProject applies the key's project to the identity. It fails closed: a key whose project is gone,
// belongs to another team than the key, or is blocked is refused.
func (s *Service) bindProject(ctx context.Context, id *Identity, k *core.KeyRecord) error {
	e, err := s.loadProject(ctx, k.ProjectID)
	if err != nil {
		return err
	}
	if e.missing {
		// Like a deleted team: a key must never outlive the caps of the project it was issued under.
		return core.ErrForbidden(core.CodeKeyBlocked, "该 API Key 所属项目已被删除, 密钥已失效")
	}
	p := &e.rec
	if p.TeamID == "" || p.TeamID != k.TeamID {
		return core.ErrForbidden(core.CodeKeyBlocked, "该 API Key 与其项目不属于同一团队, 密钥已失效")
	}
	if p.Blocked {
		// "Project=<id> is blocked" is LiteLLM's wording; clients match on "is blocked".
		return core.ErrForbidden(core.CodeKeyBlocked,
			fmt.Sprintf("该 API Key 所属项目已被禁用 (Project=%s is blocked. Update via `/project/update` if you're an admin.)", p.ID))
	}
	id.ProjectID, id.ProjectModels = p.ID, p.Models
	id.Project = &ProjectLimits{RPM: p.RPM, TPM: p.TPM, MaxParallel: p.MaxParallel, ModelRPM: p.ModelRPM, ModelTPM: p.ModelTPM}
	if e.pool != nil && !e.pool.missing {
		id.budgets = append(id.budgets, all(e.pool.main, e.pool.wins)...)
	}
	return nil
}

// ProjectLimits are the rate limits of the identity's project, shared by every key of the project.
type ProjectLimits struct {
	RPM, TPM    int64
	MaxParallel int
	// ModelRPM / ModelTPM limit single model groups, for the project as a whole.
	ModelRPM, ModelTPM map[string]int64
}

// ModelLimits returns the project's limits for one model, looked up by model group first and by the name
// the client sent second.
func (l *ProjectLimits) ModelLimits(requested, group string) (rpm, tpm int64) {
	if l == nil {
		return 0, 0
	}
	pick := func(m map[string]int64) int64 {
		if len(m) == 0 {
			return 0
		}
		if v, ok := m[group]; ok {
			return v
		}
		return m[requested]
	}
	return pick(l.ModelRPM), pick(l.ModelTPM)
}

// LookupProject returns the (cached) project record, or core.ErrStoreNotFound.
func (s *Service) LookupProject(ctx context.Context, id string) (*core.ProjectRecord, error) {
	e, err := s.loadProject(ctx, id)
	if err != nil {
		return nil, err
	}
	if e.missing {
		return nil, core.ErrStoreNotFound
	}
	rec := e.rec
	return &rec, nil
}
