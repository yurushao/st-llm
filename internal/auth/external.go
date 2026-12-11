package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"stllm/internal/core"
)

// ExternalAuthenticator resolves bearer tokens that are not gateway keys (JWTs from an identity provider,
// console session tokens). handled=false means "not mine": the token is then treated as a virtual key.
// When handled is true the returned identity or error is final.
type ExternalAuthenticator func(ctx context.Context, token, clientIP string) (id *Identity, handled bool, err error)

// SetExternalAuthenticator installs (or, with nil, removes) the external authenticator consulted by
// Authenticate after the master-key check and before the virtual-key lookup. Safe to call at any time.
func (s *Service) SetExternalAuthenticator(fn ExternalAuthenticator) {
	if fn == nil {
		s.ext.Store(nil)
		return
	}
	s.ext.Store(&fn)
}

// ExternalPrincipal is an identity asserted by a trusted external authenticator. IdentityFor turns it into
// the same Identity a virtual key yields, so every downstream control applies unchanged.
type ExternalPrincipal struct {
	// KeyHash is a stable pseudo key hash (e.g. "jwt:<issuer-hash>:<sub>"): the handle for per-caller rate
	// limits, cache scoping and spend reports. It must never collide with a real key digest (hex).
	KeyHash string
	Alias   string // display label in spend and audit logs
	UserID  string
	Role    string // core.RoleAdmin | core.RoleViewer | core.RoleUser; anything else is treated as user
	// Teams are the candidate team ids, in order of preference. The identity is bound to one of them.
	Teams []string
	// TeamHint pins the binding to one of Teams (matched by id or alias). A hint that names no usable
	// candidate is an error.
	TeamHint string
	// IgnoreUnknownTeams skips candidates that do not exist instead of rejecting the principal.
	IgnoreUnknownTeams bool
	RequireTeam        bool // reject principals that end up bound to no team
	RequireUser        bool // reject principals without a user record

	Models      []string // allow-list of this principal (empty = no restriction of its own)
	RPM, TPM    int64
	MaxParallel int
	CNOnly      bool
	Guardrails  []string
	Metadata    map[string]any
	EndUser     string // when set, recorded as the end user of every request of this identity
	// ModelMaxBudget are per-model spend limits of this principal (the counterpart of a key's
	// model_max_budget), tracked per KeyHash.
	ModelMaxBudget map[string]core.ModelBudget
}

// externalState is the part of an external identity that has no counterpart on virtual keys.
type externalState struct {
	endUser    string
	baseCNOnly bool      // residency restriction of the principal itself, independent of the bound team
	alt        []extTeam // other usable teams of the principal (only when no team was pinned)
}

// extTeam is one usable team of an external principal with the principal's membership in it (nil when the
// user is not a recorded member, or memberships are not supported by the store).
type extTeam struct {
	te *teamEntry
	me *memberEntry
}

// externalMember loads the membership of user in team; nil when there is none.
func (s *Service) externalMember(ctx context.Context, teamID, userID string) (*memberEntry, error) {
	if s.idx.ids == nil || teamID == "" || userID == "" {
		return nil, nil
	}
	me, err := s.loadMember(ctx, teamID, userID)
	if err != nil {
		return nil, err
	}
	if me.missing {
		return nil, nil
	}
	return me, nil
}

// IsExternal reports whether the identity was asserted by an external authenticator rather than a key.
func (id *Identity) IsExternal() bool { return id != nil && id.ext != nil }

// ExternalEndUser returns the end user asserted for the identity ("" for keys and when not asserted).
func (id *Identity) ExternalEndUser() string {
	if id == nil || id.ext == nil {
		return ""
	}
	return id.ext.endUser
}

// LookupTeam returns the (cached) team record, or core.ErrStoreNotFound.
func (s *Service) LookupTeam(ctx context.Context, id string) (*core.TeamRecord, error) {
	e, err := s.loadTeam(ctx, id)
	if err != nil {
		return nil, err
	}
	rec := e.rec
	return &rec, nil
}

// LookupUser returns the (cached) user record, or core.ErrStoreNotFound.
func (s *Service) LookupUser(ctx context.Context, id string) (*core.UserRecord, error) {
	e, err := s.loadUser(ctx, id)
	if err != nil {
		return nil, err
	}
	rec := e.rec
	return &rec, nil
}

func externalDenied(msg string) *core.Error {
	return core.ErrForbidden(core.CodePermissionDenied, msg)
}

// IdentityFor builds the Identity of an externally authenticated principal from the same team and user
// records, budgets and block flags that govern virtual keys. It never yields a master identity.
//
// Team binding: every candidate must exist (unless IgnoreUnknownTeams) — a token must not gain anything by
// naming a team the gateway does not know. Blocked teams are unusable. With a TeamHint the identity is
// bound to exactly that team; otherwise to the first usable candidate, and the remaining ones stay
// available to SelectTeamForModel.
func (s *Service) IdentityFor(ctx context.Context, p ExternalPrincipal) (*Identity, error) {
	if p.KeyHash == "" {
		return nil, core.ErrInternal("external principal without key hash", nil)
	}
	role := core.RoleUser
	if p.Role == core.RoleAdmin || p.Role == core.RoleViewer {
		role = p.Role
	}
	id := &Identity{
		Principal: core.Principal{
			Role: role, KeyHash: p.KeyHash, KeyAlias: p.Alias, UserID: p.UserID,
			Models: p.Models, RPM: p.RPM, TPM: p.TPM, MaxParallel: p.MaxParallel, CNOnly: p.CNOnly,
			Guardrails: p.Guardrails, Metadata: p.Metadata,
		},
		KeyModels:    p.Models,
		ext:          &externalState{endUser: p.EndUser},
		modelBudgets: p.ModelMaxBudget,
	}

	var usable []extTeam
	blocked := ""
	for _, tid := range p.Teams {
		te, err := s.loadTeam(ctx, tid)
		switch {
		case err == nil:
			if te.rec.Blocked || (te.org != nil && (te.org.missing || te.org.rec.Blocked)) {
				blocked = tid
				continue
			}
			// Same rule as for keys: a recorded member is additionally limited by its budget inside the team.
			me, merr := s.externalMember(ctx, tid, p.UserID)
			if merr != nil {
				return nil, merr
			}
			usable = append(usable, extTeam{te: te, me: me})
		case errors.Is(err, core.ErrStoreNotFound):
			if !p.IgnoreUnknownTeams {
				return nil, externalDenied(fmt.Sprintf("令牌声明的团队 %s 在网关中不存在 (team not found)", tid))
			}
		default:
			return nil, err
		}
	}
	var bound *extTeam
	switch {
	case p.TeamHint != "":
		for i := range usable {
			if te := usable[i].te; te.rec.ID == p.TeamHint || (te.rec.Alias != "" && te.rec.Alias == p.TeamHint) {
				bound = &usable[i]
				break
			}
		}
		if bound == nil {
			// One message whether the team is unknown, blocked or simply not the caller's: nothing to probe.
			return nil, externalDenied(fmt.Sprintf("令牌无权使用所选团队 %s (team not found or not a member)", clip(p.TeamHint, 128)))
		}
	case len(usable) > 0:
		bound = &usable[0]
		id.ext.alt = usable[1:]
	case blocked != "":
		return nil, core.ErrForbidden(core.CodeKeyBlocked, fmt.Sprintf("令牌所属团队 %s 已被禁用", blocked))
	case p.RequireTeam:
		return nil, externalDenied("令牌未关联任何网关团队 (no team resolved from token claims)")
	}
	id.ext.baseCNOnly = p.CNOnly
	if bound != nil {
		id.bindTeam(*bound)
	}

	if p.UserID != "" {
		ue, err := s.loadUser(ctx, p.UserID)
		switch {
		case err == nil:
			if ue.rec.Blocked {
				return nil, core.ErrForbidden(core.CodeKeyBlocked, "该用户已被禁用")
			}
			// Unlike a team key, a token IS the person: there is no separate "personal" credential the
			// personal budget could follow instead, so it always applies, whichever team the token is bound to.
			id.budgets = append(id.budgets, all(ue.bud, ue.wins)...)
			switch UserRoleOf(&ue.rec) { // same rule as for keys: the user record can raise, never lower
			case UserRoleProxyAdmin:
				id.Role = core.RoleAdmin
			case UserRoleProxyAdminViewer:
				if id.Role != core.RoleAdmin {
					id.Role = core.RoleViewer
				}
			}
		case errors.Is(err, core.ErrStoreNotFound):
			if p.RequireUser {
				return nil, externalDenied(fmt.Sprintf("用户 %s 尚未在网关中开通", p.UserID))
			}
		default:
			return nil, err
		}
	} else if p.RequireUser {
		return nil, externalDenied("令牌缺少用户标识")
	}
	return id, nil
}

// bindTeam makes t the identity's team: restrictions, limits, residency, team budget and (when the user is
// a recorded member) the member's role and budget inside that team.
func (id *Identity) bindTeam(t extTeam) {
	kept := id.budgets[:0:0]
	for _, b := range id.budgets {
		if b.kind != "team" && b.kind != kindMember && b.kind != core.ScopeOrg {
			kept = append(kept, b)
		}
	}
	id.budgets = append(all(t.te.bud, t.te.wins), kept...)
	id.TeamRole = ""
	if t.me != nil {
		id.TeamRole = t.me.rec.Role
		id.budgets = append(id.budgets, all(t.me.bud, t.me.wins)...)
	}
	id.OrgID, id.OrgModels, id.OrgRPM, id.OrgTPM = "", nil, 0, 0
	_ = id.bindOrg(t.te.org) // a blocked or deleted organization was excluded when the candidates were collected
	id.Aliases = t.te.rec.ModelAliases
	id.TeamID = t.te.rec.ID
	id.TeamModels = t.te.rec.Models
	id.TeamMetadata = t.te.rec.Metadata
	id.TeamAlias = t.te.rec.Alias
	id.TeamRPM, id.TeamTPM = t.te.rec.RPM, t.te.rec.TPM
	id.CNOnly = id.ext.baseCNOnly || t.te.rec.CNOnly
}

// SelectTeamForModel lets an external identity that belongs to several teams (and did not pin one) use the
// first of them whose model list admits the requested model, when the currently bound team does not. It
// returns true when the binding changed. It only ever chooses among the caller's own usable teams and is
// not an authorization decision: CheckModel and CheckBudget must still be called afterwards.
func (s *Service) SelectTeamForModel(id *Identity, requested, group string) bool {
	if id == nil || id.ext == nil || len(id.ext.alt) == 0 {
		return false
	}
	allows := func(list []string) bool { // the same test CheckModel applies to a team's list
		return len(list) == 0 || ModelAllowed(list, requested) || ModelAllowed(list, group) || s.accessGroupAllows(list, group)
	}
	if id.TeamID != "" && allows(id.TeamModels) {
		return false
	}
	for i, t := range id.ext.alt {
		if allows(t.te.rec.Models) {
			id.ext.alt = append(id.ext.alt[:i:i], id.ext.alt[i+1:]...)
			id.bindTeam(t)
			return true
		}
	}
	return false
}

func clip(s string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	return strings.ToValidUTF8(s, "")
}

// SetLocalAuthenticator installs (or, with nil, removes) the authenticator for console sessions issued by the
// gateway's own username/password login. It is consulted before the external (JWT/OIDC) authenticator.
func (s *Service) SetLocalAuthenticator(fn ExternalAuthenticator) {
	if fn == nil {
		s.local.Store(nil)
		return
	}
	s.local.Store(&fn)
}
