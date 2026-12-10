package server

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strings"

	"stllm/internal/auth"
	"stllm/internal/core"
)

// Caller identity for consoles and scripts: who am I, and which teams may I administer.

type teamRef struct {
	TeamID    string `json:"team_id"`
	TeamAlias string `json:"team_alias"`
}

const maxWhoamiTeams = 500

// callerIdentity describes the authenticated caller. It carries no secret: of the credential only its alias
// and (for virtual keys) the first 8 characters of its digest.
func (a *App) callerIdentity(ctx context.Context, r *http.Request, id *auth.Identity) map[string]any {
	authType := "key"
	switch {
	case id.IsMaster:
		authType = "master"
	case id.IsExternal():
		authType = "sso" // console session token
		if strings.Count(bearer(r), ".") == 2 {
			authType = "jwt"
		}
	}
	role := id.Role
	if id.IsMaster {
		role = "master"
	}
	out := map[string]any{
		"role": role, "is_master": id.IsMaster, "auth_type": authType, "key_alias": nilIfBlank(id.KeyAlias),
		"user_id": nilIfBlank(id.UserID), "team_id": nilIfBlank(id.TeamID),
		"admin_of_teams": []teamRef{}, "member_of_teams": []teamRef{}, "admin_of_organizations": []string{},
	}
	if authType == "key" && len(id.KeyHash) >= 8 {
		out["key_hash_prefix"] = id.KeyHash[:8]
	}
	if id.UserID == "" {
		return out
	}
	if u, err := a.store.GetUser(ctx, id.UserID); err == nil && u.Email != "" {
		out["user_email"] = u.Email
	}
	ids, err := a.ids()
	if err != nil {
		return out
	}
	ms, err := ids.ListUserMemberships(ctx, id.UserID)
	if err != nil {
		out["teams_error"] = "团队成员关系暂时无法读取"
		return out
	}
	admins, members := []teamRef{}, []teamRef{}
	for i, m := range ms {
		if i >= maxWhoamiTeams {
			break
		}
		ref := teamRef{TeamID: m.TeamID}
		if t, terr := a.store.GetTeam(ctx, m.TeamID); terr == nil {
			ref.TeamAlias = t.Alias
		} else if errors.Is(terr, core.ErrStoreNotFound) {
			continue // a membership of a team that no longer exists grants nothing
		}
		members = append(members, ref)
		if m.Role == core.TeamRoleAdmin {
			admins = append(admins, ref)
		}
	}
	// An organization administrator administers every team of its organizations.
	if orgs, oerr := a.adminOrgsOf(ctx, id.UserID); oerr == nil && len(orgs) > 0 {
		names := make([]string, 0, len(orgs))
		for o := range orgs {
			names = append(names, o)
		}
		sort.Strings(names)
		out["admin_of_organizations"] = names
		if bs, berr := a.budgets(); berr == nil {
			for _, o := range names {
				ts, terr := bs.ListTeamsByOrg(ctx, o)
				if terr != nil {
					continue
				}
				for i := range ts {
					dup := false
					for _, have := range admins {
						if have.TeamID == ts[i].ID {
							dup = true
							break
						}
					}
					if !dup && len(admins) < maxWhoamiTeams {
						admins = append(admins, teamRef{TeamID: ts[i].ID, TeamAlias: ts[i].Alias})
					}
				}
			}
		}
	}
	sort.Slice(members, func(i, j int) bool { return members[i].TeamID < members[j].TeamID })
	sort.Slice(admins, func(i, j int) bool { return admins[i].TeamID < admins[j].TeamID })
	out["admin_of_teams"], out["member_of_teams"] = admins, members
	return out
}

// whoami serves GET /auth/whoami for any valid credential (master key, virtual key, JWT, console session).
func (a *App) whoami(w http.ResponseWriter, r *http.Request) {
	id, err := a.authenticate(r)
	if err != nil {
		writeErr(w, r, err, core.FormatOpenAI)
		return
	}
	writeJSON(w, 200, a.callerIdentity(r.Context(), r, id))
}

// taTeamList is /team/list for a team administrator: exactly the teams it administers, whatever it asks for.
func (a *App) taTeamList(w http.ResponseWriter, r *http.Request, ta *teamAdmin) error {
	tids := make([]string, 0, len(ta.teams))
	for tid := range ta.teams {
		tids = append(tids, tid)
	}
	sort.Strings(tids)
	data := []any{}
	for _, tid := range tids {
		t, err := a.store.GetTeam(r.Context(), tid)
		if errors.Is(err, core.ErrStoreNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		data = append(data, teamView(t))
	}
	q := r.URL.Query()
	if q.Has("limit") || q.Has("offset") {
		total := len(data)
		pg := page(r)
		lo := min(max(pg.Offset, 0), total)
		hi := total
		if pg.Limit > 0 {
			hi = min(lo+pg.Limit, total)
		}
		writeJSON(w, 200, map[string]any{"data": data[lo:hi], "total": total})
		return nil
	}
	writeJSON(w, 200, data)
	return nil
}

// teamModels lists what a team may call, for display: model group names with their modes and the access groups
// that contain them. No endpoint, credential or price is included.
func (a *App) teamModels(t *core.TeamRecord) []any {
	out := []any{}
	names := a.accessGroupNames()
	for _, g := range a.router.Groups() {
		if !a.auth.ListAllows(t.Models, g) {
			continue
		}
		deps := a.router.GroupDeployments(g)
		if len(deps) == 0 {
			continue
		}
		groups := []string{}
		for _, n := range names {
			if a.accessGroupGrants(n, g) {
				groups = append(groups, n)
			}
		}
		out = append(out, map[string]any{"id": g, "mode": deps[0].Mode, "access_groups": groups})
	}
	return out
}

// mayReadKey reports whether a non-global caller may read the key record: only as the administrator of the
// team the key belongs (or, for a tombstone, belonged) to.
func (a *App) mayReadKey(ctx context.Context, id *auth.Identity, teamID string) bool {
	if teamID == "" || id.UserID == "" {
		return false
	}
	teams, err := a.adminTeamsOf(ctx, id.UserID)
	return err == nil && teams[teamID]
}
