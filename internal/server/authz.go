package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync/atomic"

	"stllm/internal/auth"
	"stllm/internal/core"
)

// Management-plane authorization.
//
// Three authorities exist, from widest to narrowest:
//
//	global administrator  the master key, an admin-role key, or a key owned by a proxy_admin user: everything.
//	global viewer         a viewer-role key (or proxy_admin_viewer owner): every read-only route.
//	team administrator    a key whose owning user has the "admin" role in one or more teams: a fixed set of
//	                      routes (delegatedRoutes below), each confined to those teams.
//
// Every route is registered through admin() (global only) or delegated(). delegated() runs the unchanged
// global handler for a global authority and a SEPARATE, restrictive handler for a team administrator, so a
// route can never become reachable by a team administrator without a handler written for that authority.
// Anything else — plain team members, ordinary keys — is refused before any handler runs.
//
// Team-admin rights are read from the database on every request (never cached), so removing a membership or
// demoting an admin takes effect immediately.

// identityState is the App state owned by the identity features (see access_groups.go, team_admin.go).
type identityState struct {
	dbGroups atomic.Pointer[map[string]map[string]bool] // runtime access groups: name -> model group set
}

// errNoIdentityStore is returned when the configured store cannot hold memberships / customers / budgets.
var errNoIdentityStore = core.NewError(http.StatusNotImplemented, core.CodeInternal, "当前存储后端不支持团队成员与客户管理")

// ids returns the identity store, or an error (fail closed) when the store does not provide one.
func (a *App) ids() (core.IdentityStore, error) {
	if s, ok := a.store.(core.IdentityStore); ok {
		return s, nil
	}
	return nil, errNoIdentityStore
}

// teamAdmin is the authority of a team administrator: the identity plus the teams it administers. An
// organization administrator is a team administrator of every team of its organizations (orgs), and may in
// addition create and delete teams inside them (see organizations.go).
type teamAdmin struct {
	id    *auth.Identity
	teams map[string]bool
	orgs  map[string]bool
}

type teamAdminHandler func(w http.ResponseWriter, r *http.Request, ta *teamAdmin) error

func errNotAllowed(r *http.Request) *core.Error {
	// The English half mirrors LiteLLM's wording, which clients migrating from it match on.
	msg := "当前密钥没有管理权限 (Virtual key is not allowed to call this route: " + r.URL.Path + ")"
	if strings.HasPrefix(r.URL.Path, "/model/") {
		// LiteLLM's sentence for a key managing models without the right to.
		msg += " — this key does not have permission to make this model call"
	}
	return core.ErrForbidden(core.CodePermissionDenied, msg)
}

// errTeamScope is the refusal for a team administrator reaching outside its teams. It deliberately does not
// say whether the target exists.
func errTeamScope(what string) *core.Error {
	return core.ErrForbidden(core.CodePermissionDenied,
		"团队管理员只能管理自己担任管理员的团队 (Call not allowed. User not proxy admin OR team admin): "+what)
}

// isGlobal reports whether the identity holds a global authority sufficient for a read or a write.
func isGlobal(id *auth.Identity, write bool) bool {
	return id.IsMaster || id.Role == core.RoleAdmin || (!write && id.Role == core.RoleViewer)
}

// adminTeamsOf lists the teams whose administrator the user currently is.
func (a *App) adminTeamsOf(ctx context.Context, userID string) (map[string]bool, error) {
	if userID == "" {
		return nil, nil
	}
	ids, err := a.ids()
	if err != nil {
		return nil, nil // no membership support: nobody is a team administrator
	}
	ms, err := ids.ListUserMemberships(ctx, userID)
	if err != nil {
		return nil, err
	}
	var teams map[string]bool
	for _, m := range ms {
		if m.Role == core.TeamRoleAdmin {
			if teams == nil {
				teams = map[string]bool{}
			}
			teams[m.TeamID] = true
		}
	}
	// An organization administrator administers every team of its organizations.
	orgs, err := a.adminOrgsOf(ctx, userID)
	if err != nil {
		return nil, err
	}
	if len(orgs) > 0 {
		bs, berr := a.budgets()
		if berr != nil {
			return teams, nil
		}
		for oid := range orgs {
			ts, terr := bs.ListTeamsByOrg(ctx, oid)
			if terr != nil {
				return nil, terr
			}
			for i := range ts {
				if teams == nil {
					teams = map[string]bool{}
				}
				teams[ts[i].ID] = true
			}
		}
	}
	return teams, nil
}

// delegated registers a route that global authorities use through global and team administrators through
// team. Both handlers sit behind the same IP allow-list, brute-force throttle and authentication.
func (a *App) delegated(write bool, global adminHandler, team teamAdminHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := a.adminIdentity(w, r)
		if !ok {
			return
		}
		var err error
		switch {
		case isGlobal(id, write):
			err = global(w, r, id)
		default:
			teams, terr := a.adminTeamsOf(r.Context(), id.UserID)
			var orgs map[string]bool
			if terr == nil {
				orgs, terr = a.adminOrgsOf(r.Context(), id.UserID)
			}
			switch {
			case terr != nil:
				err = terr // fail closed: an unreadable membership table grants nothing
			case len(teams) == 0 && len(orgs) == 0:
				err = errNotAllowed(r)
			default:
				if teams == nil {
					teams = map[string]bool{}
				}
				err = team(w, r, &teamAdmin{id: id, teams: teams, orgs: orgs})
			}
		}
		if err != nil {
			e := core.AsError(translateStoreErr(err))
			if e.Status >= 500 {
				a.log.Error("admin request failed", "path", r.URL.Path, "request_id", reqID(r), "err", err.Error())
			}
			writeErr(w, r, e, core.FormatOpenAI)
		}
	}
}

// requireTeam refuses any team the caller does not administer.
func (ta *teamAdmin) requireTeam(teamID string) error {
	if teamID == "" || !ta.teams[teamID] {
		return errTeamScope("team_id")
	}
	return nil
}

// soleTeam returns the caller's team when it administers exactly one (used to default an omitted team_id).
func (ta *teamAdmin) soleTeam() string {
	if len(ta.teams) != 1 {
		return ""
	}
	for t := range ta.teams {
		return t
	}
	return ""
}

func (ta *teamAdmin) teamIDs() []string {
	out := make([]string, 0, len(ta.teams))
	for t := range ta.teams {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// elevated reports whether a user holds any authority beyond that of a plain user, and which teams it
// administers. Such a user must never be handed to (or have keys minted for it by) a narrower authority.
func (a *App) elevated(ctx context.Context, userID string) (global bool, teams map[string]bool, err error) {
	if userID == "" {
		return false, nil, nil
	}
	u, err := a.store.GetUser(ctx, userID)
	switch {
	case err == nil:
		switch auth.UserRoleOf(u) {
		case auth.UserRoleProxyAdmin, auth.UserRoleProxyAdminViewer:
			global = true
		}
	case !errors.Is(err, core.ErrStoreNotFound):
		return false, nil, err
	}
	teams, err = a.adminTeamsOf(ctx, userID)
	return global, teams, err
}

// ownerWithinAuthority reports whether a key owned by userID carries no authority beyond the caller's own:
// the owner must hold no global role and administer no team the caller does not administer. Without this
// check a team administrator could mint or rotate a key of a more powerful user and use it.
func (a *App) ownerWithinAuthority(ctx context.Context, ta *teamAdmin, userID string) (bool, error) {
	if userID == "" {
		return true, nil
	}
	global, teams, err := a.elevated(ctx, userID)
	if err != nil {
		return false, err
	}
	if global {
		return false, nil
	}
	for t := range teams {
		if !ta.teams[t] {
			return false, nil
		}
	}
	// Organization administration counts too, also for an organization that has no team yet: a key of such a
	// user could create teams there.
	orgs, err := a.adminOrgsOf(ctx, userID)
	if err != nil {
		return false, err
	}
	for o := range orgs {
		if !ta.orgs[o] {
			return false, nil
		}
	}
	return true, nil
}

// replayPatch puts a validated patch back as the request body, so the handler that runs next parses exactly
// the fields that were checked.
func replayPatch(r *http.Request, p patch) error {
	b, err := json.Marshal(p)
	if err != nil {
		return core.ErrBadRequest("请求体不是合法的 JSON 对象")
	}
	r.Body = io.NopCloser(bytes.NewReader(b))
	r.ContentLength = int64(len(b))
	return nil
}

// forceQuery overwrites one query parameter of the request (used to pin a team administrator's reads to a team).
func forceQuery(r *http.Request, key, value string) {
	q := r.URL.Query()
	q.Set(key, value)
	r.URL.RawQuery = q.Encode()
}

// scopedTeam resolves the team a team administrator's read is about: the team_id query parameter when given
// (it must be one of the caller's teams), otherwise the caller's only team.
func (ta *teamAdmin) scopedTeam(r *http.Request) (string, error) {
	tid := r.URL.Query().Get("team_id")
	if tid == "" {
		if tid = ta.soleTeam(); tid == "" {
			return "", core.ErrBadRequest("缺少参数 team_id (当前用户是多个团队的管理员)")
		}
	}
	if err := ta.requireTeam(tid); err != nil {
		return "", err
	}
	return tid, nil
}
