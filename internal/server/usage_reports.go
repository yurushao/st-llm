package server

import (
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"stllm/internal/auth"
	"stllm/internal/convert"
	"stllm/internal/core"
	"stllm/internal/observe"
)

// Usage reports served from the daily spend rollup (LiteLLM: daily activity, tag spend, spend report).
//
// The rollup is written in the same transaction as the request log, one row per day and dimension tuple, so
// these routes never scan the log table: their cost follows the number of (day, key, model, ...) buckets in
// the requested range. Days are calendar days in the gateway's timezone (server.timezone). Amounts are in
// the gateway's accounting currency.

var errNoReportStore = core.NewError(http.StatusNotImplemented, core.CodeInternal, "当前存储后端不支持用量汇总报表")

func (a *App) reports() (core.ReportStore, error) {
	if s, ok := a.store.(core.ReportStore); ok {
		return s, nil
	}
	return nil, errNoReportStore
}

func (a *App) registerUsageReports(mux *routeMux, rd func(string, adminHandler)) {
	rd("GET /spend/tags", a.spendTags)
	rd("GET /global/spend/tags", a.spendTags)
	rd("GET /global/spend/all_tag_names", a.tagNames)
	rd("GET /global/all_end_users", a.allEndUsers)
	rd("GET /global/spend/report", a.spendReport)
	rd("GET /global/activity/model", a.activityByModel)
	rd("GET /global/activity/exceptions", a.activityExceptions)
	rd("GET /global/activity/exceptions/deployment", a.activityExceptionsByDeployment)

	user := dailySpec{kind: core.DailyEntity}
	// A user may read its own activity with any of its keys (the user filter is forced to the key's owner and
	// no metadata is joined on); everything else needs a global viewer.
	mux.HandleFunc("GET /user/daily/activity", a.selfOrViewer(a.dailyActivity(user, true)))
	mux.HandleFunc("GET /user/daily/activity/aggregated", a.selfOrViewer(a.dailyActivity(user, false)))
	mux.HandleFunc("GET /user/daily/activity/export", a.selfOrViewer(a.dailyExport))
	team := dailySpec{kind: core.DailyEntity, entity: "team"}
	// A team administrator may read the activity of the teams it administers.
	mux.HandleFunc("GET /team/daily/activity", a.delegated(false, a.dailyActivity(team, true),
		func(w http.ResponseWriter, r *http.Request, ta *teamAdmin) error {
			tid, err := ta.scopedTeam(r)
			if err != nil {
				return err
			}
			forceQuery(r, "team_ids", tid)
			return a.dailyActivity(team, true)(w, r, ta.id)
		}))
	// An organization's activity is that of its teams (the rollup has no organization dimension of its own);
	// the entity breakdown is per team.
	rd("GET /organization/daily/activity", func(w http.ResponseWriter, r *http.Request, id *auth.Identity) error {
		bs, err := a.budgets()
		if err != nil {
			return err
		}
		orgIDs := csvParam(r, "organization_ids", "organization_id")
		if len(orgIDs) == 0 {
			orgs, lerr := a.listOrgs(r.Context())
			if lerr != nil {
				return lerr
			}
			for i := range orgs {
				orgIDs = append(orgIDs, orgs[i].ID)
			}
		}
		teamIDs := []string{"~no-team~"} // never a valid team id: an organization without teams has no activity
		for _, oid := range orgIDs {
			ts, terr := bs.ListTeamsByOrg(r.Context(), oid)
			if terr != nil {
				return terr
			}
			for i := range ts {
				teamIDs = append(teamIDs, ts[i].ID)
			}
		}
		forceQuery(r, "team_ids", strings.Join(teamIDs, ","))
		return a.dailyActivity(team, true)(w, r, id)
	})
	rd("GET /tag/daily/activity", a.dailyActivity(dailySpec{kind: core.DailyTag, entity: "tag"}, true))
	cust := dailySpec{kind: core.DailyCustomer, entity: "end_user"}
	rd("GET /customer/daily/activity", a.dailyActivity(cust, true))
	rd("GET /end_user/daily/activity", a.dailyActivity(cust, true))

	// Any authenticated caller may price a hypothetical request for a model it is allowed to call.
	mux.HandleFunc("POST /spend/calculate", a.spendCalculate)
}

// selfOrViewer lets a global viewer through unchanged and confines any other caller that belongs to a user
// to that user's own rows. Callers without a user (and without global rights) are refused.
func (a *App) selfOrViewer(h adminHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, ok := a.adminIdentity(w, r)
		if !ok {
			return
		}
		if !isGlobal(id, false) {
			if id.UserID == "" {
				writeErr(w, r, errNotAllowed(r), core.FormatOpenAI)
				return
			}
			forceQuery(r, "user_id", id.UserID)
			forceQuery(r, "internal_user_id", id.UserID)
			forceQuery(r, "include_metadata", "false")
			forceQuery(r, "own_view", "true")
		}
		if err := h(w, r, id); err != nil {
			e := core.AsError(translateStoreErr(err))
			if e.Status >= 500 {
				a.log.Error("report request failed", "path", r.URL.Path, "request_id", reqID(r), "err", err.Error())
			}
			writeErr(w, r, e, core.FormatOpenAI)
		}
	}
}

// ---------- shared helpers ----------

// dayParam reads a YYYY-MM-DD (or RFC3339, converted to the gateway's timezone) query parameter.
func (a *App) dayParam(r *http.Request, name string, required bool) (string, error) {
	v := strings.TrimSpace(r.URL.Query().Get(name))
	if v == "" {
		if required {
			return "", core.ErrBadRequest("缺少参数 " + name + " (Please provide start_date and end_date, format YYYY-MM-DD)")
		}
		return "", nil
	}
	if t, err := time.Parse("2006-01-02", v); err == nil {
		return t.Format("2006-01-02"), nil
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02 15:04:05"} {
		if t, err := time.Parse(layout, v); err == nil {
			return t.In(a.loc).Format("2006-01-02"), nil
		}
	}
	return "", core.ErrBadRequest("参数 " + name + " 的格式应为 YYYY-MM-DD: " + truncate(v, 40))
}

// csvParam splits a comma separated query parameter (first non-empty of names), capped at 200 values.
func csvParam(r *http.Request, names ...string) []string {
	q := r.URL.Query()
	var out []string
	for _, name := range names {
		for _, raw := range q[name] {
			for _, v := range strings.Split(raw, ",") {
				if v = strings.TrimSpace(v); v != "" && len(out) < 200 {
					out = append(out, truncate(v, 255))
				}
			}
		}
		if len(out) > 0 {
			break
		}
	}
	return out
}

// baseDailyQuery reads the filters every rollup report accepts.
func (a *App) baseDailyQuery(r *http.Request, kind string, datesRequired bool) (core.DailyQuery, error) {
	q := core.DailyQuery{Kind: kind}
	var err error
	if q.StartDay, err = a.dayParam(r, "start_date", datesRequired); err != nil {
		return q, err
	}
	if q.EndDay, err = a.dayParam(r, "end_date", datesRequired); err != nil {
		return q, err
	}
	for _, k := range csvParam(r, "api_key", "api_keys") {
		q.KeyHashes = append(q.KeyHashes, a.keyHashOf(k))
	}
	q.TeamIDs = csvParam(r, "team_ids", "team_id")
	if kind == core.DailyEntity {
		q.UserIDs = csvParam(r, "user_id", "internal_user_id")
	}
	if kind == core.DailyCustomer {
		q.EndUsers = csvParam(r, "end_user_ids", "customer_ids", "customer_id", "end_user_id")
	}
	if kind == core.DailyTag {
		q.Tags = csvParam(r, "tags", "tag")
	}
	if kind == core.DailyProject {
		q.ProjectIDs = csvParam(r, "project_ids", "project_id")
	}
	q.ModelGroup = firstNonBlank(r.URL.Query().Get("model"), r.URL.Query().Get("model_group"))
	return q, nil
}

type usageMetrics struct {
	Spend             float64 `json:"spend"`
	PromptTokens      int64   `json:"prompt_tokens"`
	CompletionTokens  int64   `json:"completion_tokens"`
	TotalTokens       int64   `json:"total_tokens"`
	APIRequests       int64   `json:"api_requests"`
	Successful        int64   `json:"successful_requests"`
	Failed            int64   `json:"failed_requests"`
	CacheReadTokens   int64   `json:"cache_read_input_tokens"`
	CacheCreateTokens int64   `json:"cache_creation_input_tokens"`
}

func (m *usageMetrics) add(r *core.DailyRow) {
	m.Spend += r.Spend
	m.PromptTokens += r.PromptTokens
	m.CompletionTokens += r.CompletionTokens
	m.TotalTokens += r.TotalTokens
	m.APIRequests += r.Requests
	m.Successful += r.Successes
	m.Failed += r.Failures
	m.CacheReadTokens += r.CacheReadTokens
}

type metricEntry struct {
	Metrics  usageMetrics   `json:"metrics"`
	Metadata map[string]any `json:"metadata"`
	// APIKeyBreakdown is filled for entities only (which keys make up the entity's usage).
	APIKeyBreakdown map[string]*metricEntry `json:"api_key_breakdown,omitempty"`
}

func bump(m map[string]*metricEntry, name string, r *core.DailyRow) *metricEntry {
	e := m[name]
	if e == nil {
		e = &metricEntry{Metadata: map[string]any{}}
		m[name] = e
	}
	e.Metrics.add(r)
	return e
}

// keyMeta resolves display metadata for key hashes (alias, team, user, e-mail), for at most maxKeyLookups
// keys per response; deleted keys are answered from their tombstones.
const maxKeyLookups = 200

func (a *App) keyMeta(r *http.Request, hashes map[string]struct{}) map[string]map[string]any {
	out := make(map[string]map[string]any, len(hashes))
	ids, _ := a.ids()
	emails := map[string]string{}
	n := 0
	for h := range hashes {
		if h == "" {
			continue
		}
		if n++; n > maxKeyLookups {
			break
		}
		meta := map[string]any{"key_alias": nil, "team_id": nil, "user_id": nil, "user_email": nil, "key_exists": false}
		k, err := a.store.GetKey(r.Context(), h)
		if err == nil {
			meta["key_exists"] = true
		} else if errors.Is(err, core.ErrStoreNotFound) && ids != nil {
			if d, derr := ids.GetDeletedKey(r.Context(), h); derr == nil {
				k = &d.Key
			}
		}
		if k != nil {
			meta["key_alias"], meta["team_id"], meta["user_id"] = nilIfBlank(k.Alias), nilIfBlank(k.TeamID), nilIfBlank(k.UserID)
			if k.UserID != "" {
				email, seen := emails[k.UserID]
				if !seen {
					if u, uerr := a.store.GetUser(r.Context(), k.UserID); uerr == nil {
						email = u.Email
					}
					emails[k.UserID] = email
				}
				meta["user_email"] = nilIfBlank(email)
			}
		}
		out[h] = meta
	}
	return out
}

// ---------- daily activity ----------

// dailySpec selects the rollup a daily-activity route reads and the dimension its "entities" are.
type dailySpec struct {
	kind   string
	entity string // "" | "team" | "tag" | "end_user"
}

func entityOf(spec dailySpec, r *core.DailyRow) string {
	switch spec.entity {
	case "team":
		return r.TeamID
	case "tag":
		return r.Tag
	case "end_user":
		return r.EndUser
	case "project":
		return r.ProjectID
	}
	return ""
}

// dailyActivity serves LiteLLM's /{user,team,tag,customer}/daily/activity:
//
//	{"results": [{"date", "metrics", "breakdown": {"models", "model_groups", "providers", "api_keys", "entities"}}],
//	 "metadata": {"total_spend", ..., "page", "total_pages", "has_more"}}
//
// Paging follows LiteLLM: the unit is one (day, entity) group, newest day first — for routes without an
// entity dimension one day — and metadata totals cover the groups of the returned page. With paged=false
// (the /aggregated variant) the whole range is returned as one page.
func (a *App) dailyActivity(spec dailySpec, paged bool) adminHandler {
	return func(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
		rs, err := a.reports()
		if err != nil {
			return err
		}
		base, err := a.baseDailyQuery(r, spec.kind, true)
		if err != nil {
			return err
		}
		if base.EndDay < base.StartDay {
			return core.ErrBadRequest("end_date 不能早于 start_date")
		}
		q := r.URL.Query()
		pg, _ := strconv.Atoi(q.Get("page"))
		size, _ := strconv.Atoi(q.Get("page_size"))
		if pg < 1 {
			pg = 1
		}
		if size < 1 {
			size = 50
		}
		size = min(size, 1000)
		if !paged {
			pg, size = 1, 50000
		}
		if pg > 1_000_000 {
			return core.ErrBadRequest("page 超出范围")
		}

		groupDims := []string{"day"}
		if spec.entity != "" {
			groupDims = append(groupDims, spec.entity)
		}
		pageQ := base
		pageQ.GroupBy, pageQ.DayDesc = groupDims, true
		pageQ.Page = core.Page{Limit: size, Offset: (pg - 1) * size}
		groups, total, err := rs.DailySpend(r.Context(), pageQ)
		if err != nil {
			return err
		}
		totalPages := (total + size - 1) / size

		type groupKey struct{ day, entity string }
		inPage := make(map[groupKey]struct{}, len(groups))
		var meta usageMetrics
		minDay, maxDay := "", ""
		entities := map[string]struct{}{}
		for i := range groups {
			g := &groups[i]
			meta.add(g)
			inPage[groupKey{g.Day, entityOf(spec, g)}] = struct{}{}
			entities[entityOf(spec, g)] = struct{}{}
			if minDay == "" || g.Day < minDay {
				minDay = g.Day
			}
			if g.Day > maxDay {
				maxDay = g.Day
			}
		}

		type dayAgg struct {
			metrics                                usageMetrics
			models, providers, keys, entityMetrics map[string]*metricEntry
		}
		days := map[string]*dayAgg{}
		var order []string
		dayOf := func(d string) *dayAgg {
			agg := days[d]
			if agg == nil {
				agg = &dayAgg{models: map[string]*metricEntry{}, providers: map[string]*metricEntry{},
					keys: map[string]*metricEntry{}, entityMetrics: map[string]*metricEntry{}}
				days[d] = agg
				order = append(order, d)
			}
			return agg
		}
		for i := range groups {
			g := &groups[i]
			agg := dayOf(g.Day)
			agg.metrics.add(g)
			if spec.entity != "" {
				bump(agg.entityMetrics, entityOf(spec, g), g)
			}
		}

		keyHashes := map[string]struct{}{}
		if len(groups) > 0 {
			detailQ := base
			detailQ.StartDay, detailQ.EndDay = minDay, maxDay
			detailQ.GroupBy = append(append([]string{}, groupDims...), "key", "model", "provider")
			detailQ.DayDesc = true
			if spec.entity != "" && len(entities) <= 200 { // narrow to the page's entities when that is a short list
				list := make([]string, 0, len(entities))
				for e := range entities {
					list = append(list, e)
				}
				sort.Strings(list)
				switch spec.entity {
				case "team":
					detailQ.TeamIDs = list
				case "tag":
					detailQ.Tags = list
				case "end_user":
					detailQ.EndUsers = list
				case "project":
					detailQ.ProjectIDs = list
				}
			}
			detail, _, err := rs.DailySpend(r.Context(), detailQ)
			if err != nil {
				return err
			}
			for i := range detail {
				d := &detail[i]
				ent := entityOf(spec, d)
				if _, ok := inPage[groupKey{d.Day, ent}]; !ok {
					continue
				}
				agg := dayOf(d.Day)
				bump(agg.models, d.ModelGroup, d)
				bump(agg.providers, d.Provider, d)
				bump(agg.keys, d.KeyHash, d)
				keyHashes[d.KeyHash] = struct{}{}
				if spec.entity != "" {
					e := agg.entityMetrics[ent]
					if e != nil {
						if e.APIKeyBreakdown == nil {
							e.APIKeyBreakdown = map[string]*metricEntry{}
						}
						bump(e.APIKeyBreakdown, d.KeyHash, d)
					}
				}
			}
		}
		km := a.keyMeta(r, keyHashes)
		withKeyMeta := func(m map[string]*metricEntry) {
			for h, e := range m {
				if md := km[h]; md != nil {
					e.Metadata = md
				}
			}
		}
		results := make([]any, 0, len(order))
		for _, d := range order {
			agg := days[d]
			withKeyMeta(agg.keys)
			for _, e := range agg.entityMetrics {
				withKeyMeta(e.APIKeyBreakdown)
			}
			results = append(results, map[string]any{
				"date": d, "metrics": agg.metrics,
				"breakdown": map[string]any{
					"models": agg.models, "model_groups": agg.models, "providers": agg.providers,
					"api_keys": agg.keys, "entities": agg.entityMetrics, "mcp_servers": map[string]any{}, "endpoints": map[string]any{},
				},
			})
		}
		writeJSON(w, 200, map[string]any{
			"results": results,
			"metadata": map[string]any{
				"total_spend": meta.Spend, "total_prompt_tokens": meta.PromptTokens, "total_completion_tokens": meta.CompletionTokens,
				"total_tokens": meta.TotalTokens, "total_api_requests": meta.APIRequests,
				"total_successful_requests": meta.Successful, "total_failed_requests": meta.Failed,
				"total_cache_read_input_tokens": meta.CacheReadTokens, "total_cache_creation_input_tokens": 0,
				"page": pg, "total_pages": totalPages, "has_more": pg < totalPages,
			},
		})
		return nil
	}
}

// credentialName reports whether a metadata field name looks like it holds a credential; such values are
// never exported.
func credentialName(name string) bool {
	n := strings.ToLower(strings.NewReplacer("_", "", "-", "", " ", "").Replace(name))
	for _, marker := range []string{"password", "passwd", "secret", "token", "apikey", "credential", "privatekey", "accesskey"} {
		if strings.Contains(n, marker) {
			return true
		}
	}
	return false
}

func exportMetadata(md map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range md {
		if k == auth.ReservedMetadataKey {
			continue
		}
		if credentialName(k) {
			v = "REDACTED"
		}
		out[k] = v
	}
	return out
}

// dailyExport serves /user/daily/activity/export (JSON only): one row per (day, key) with the key's and its
// owner's metadata joined on. Metadata values under credential-looking names are replaced by "REDACTED".
func (a *App) dailyExport(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	rs, err := a.reports()
	if err != nil {
		return err
	}
	q := r.URL.Query()
	if f := q.Get("format"); f != "" && f != "json" {
		return core.ErrBadRequest("仅支持 format=json")
	}
	dq, err := a.baseDailyQuery(r, core.DailyEntity, true)
	if err != nil {
		return err
	}
	dq.GroupBy, dq.DayDesc = []string{"day", "key"}, true
	dq.Page = core.Page{Limit: 10000}
	rows, _, err := rs.DailySpend(r.Context(), dq)
	if err != nil {
		return err
	}
	includeMeta := q.Get("include_metadata") != "false"
	ownView := q.Get("own_view") == "true" // set by selfOrViewer, never by the client (forceQuery overwrites it)
	type keyInfo struct {
		alias, team, user, email any
		userID                   string
		keyMeta, userMeta        map[string]any
	}
	cache := map[string]*keyInfo{}
	lookup := func(hash string) *keyInfo {
		if ki := cache[hash]; ki != nil {
			return ki
		}
		ki := &keyInfo{keyMeta: map[string]any{}, userMeta: map[string]any{}}
		cache[hash] = ki
		if len(cache) > maxKeyLookups {
			return ki
		}
		k, err := a.store.GetKey(r.Context(), hash)
		if err != nil {
			return ki
		}
		ki.alias, ki.team, ki.user, ki.userID = nilIfBlank(k.Alias), nilIfBlank(k.TeamID), nilIfBlank(k.UserID), k.UserID
		if includeMeta {
			ki.keyMeta = exportMetadata(k.Metadata)
		}
		if k.UserID != "" {
			if u, uerr := a.store.GetUser(r.Context(), k.UserID); uerr == nil {
				ki.email = nilIfBlank(u.Email)
				if includeMeta {
					ki.userMeta = exportMetadata(u.Metadata)
				}
			}
		}
		return ki
	}
	out := make([]any, 0, len(rows))
	for i := range rows {
		row := &rows[i]
		ki := lookup(row.KeyHash)
		var m usageMetrics
		m.add(row)
		item := map[string]any{
			"date": row.Day, "api_key": row.KeyHash, "key_alias": ki.alias, "team_id": ki.team, "user_id": ki.user, "user_email": ki.email,
			"spend": m.Spend, "api_requests": m.APIRequests, "successful_requests": m.Successful, "failed_requests": m.Failed,
			"prompt_tokens": m.PromptTokens, "completion_tokens": m.CompletionTokens, "total_tokens": m.TotalTokens,
		}
		if !ownView { // metadata is joined on for administrators only
			item["key_metadata"], item["user_metadata"] = ki.keyMeta, ki.userMeta
		}
		out = append(out, item)
	}
	writeJSON(w, 200, out)
	return nil
}

// ---------- tags, customers ----------

// spendTags serves /spend/tags and /global/spend/tags: [{"individual_request_tag", "log_count", "total_spend"}],
// highest spend first. Optional start_date / end_date / tags filters.
func (a *App) spendTags(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	rs, err := a.reports()
	if err != nil {
		return err
	}
	q, err := a.baseDailyQuery(r, core.DailyTag, false)
	if err != nil {
		return err
	}
	q.GroupBy, q.BySpend = []string{"tag"}, true
	q.Page = core.Page{Limit: 10000}
	rows, _, err := rs.DailySpend(r.Context(), q)
	if err != nil {
		return err
	}
	out := make([]any, len(rows))
	for i := range rows {
		out[i] = map[string]any{"individual_request_tag": rows[i].Tag, "log_count": rows[i].Requests, "total_spend": rows[i].Spend}
	}
	writeJSON(w, 200, out)
	return nil
}

func (a *App) distinct(r *http.Request, kind, dim string) ([]string, error) {
	rs, err := a.reports()
	if err != nil {
		return nil, err
	}
	q, err := a.baseDailyQuery(r, kind, false)
	if err != nil {
		return nil, err
	}
	q.GroupBy = []string{dim}
	q.Page = core.Page{Limit: 10000}
	rows, _, err := rs.DailySpend(r.Context(), q)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(rows))
	for i := range rows {
		if dim == "tag" {
			out = append(out, rows[i].Tag)
		} else {
			out = append(out, rows[i].EndUser)
		}
	}
	return out, nil
}

// tagNames serves /global/spend/all_tag_names: {"tag_names": [...]} (up to 10000, sorted).
func (a *App) tagNames(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	names, err := a.distinct(r, core.DailyTag, "tag")
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"tag_names": names})
	return nil
}

// allEndUsers serves /global/all_end_users: {"end_users": [...]} — every end user seen in requests (up to 10000).
func (a *App) allEndUsers(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	names, err := a.distinct(r, core.DailyCustomer, "end_user")
	if err != nil {
		return err
	}
	writeJSON(w, 200, map[string]any{"end_users": names})
	return nil
}

// ---------- spend report ----------

// spendReport serves /global/spend/report?group_by=team|customer|api_key&start_date=&end_date=
// (optional team_id / customer_id / api_key / internal_user_id filters).
//
//	team, customer: [{"group_by_day": "YYYY-MM-DD", "teams" | "customers": [{"team_id" | "customer", "total_spend",
//	                  "total_tokens", "api_requests", "metadata": [{"model", "api_key", "spend", "total_tokens", "api_requests"}]}]}]
//	api_key:        [{"api_key", "total_cost", "total_input_tokens", "total_output_tokens", "api_requests",
//	                  "model_details": [{"model", "total_cost", "total_input_tokens", "total_output_tokens"}]}]
func (a *App) spendReport(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	rs, err := a.reports()
	if err != nil {
		return err
	}
	groupBy := r.URL.Query().Get("group_by")
	if groupBy == "" {
		groupBy = "team"
	}
	kind, dim := core.DailyEntity, "team"
	switch groupBy {
	case "team", "api_key":
	case "customer":
		kind, dim = core.DailyCustomer, "end_user"
	default:
		return core.ErrBadRequest("group_by 仅支持 team / customer / api_key")
	}
	q, err := a.baseDailyQuery(r, kind, true)
	if err != nil {
		return err
	}
	q.Page = core.Page{Limit: 50000}
	if groupBy == "api_key" {
		q.GroupBy = []string{"key", "model"}
		rows, _, err := rs.DailySpend(r.Context(), q)
		if err != nil {
			return err
		}
		type keyAgg struct {
			cost         float64
			in, out, req int64
			models       []any
		}
		aggs := map[string]*keyAgg{}
		var order []string
		for i := range rows {
			row := &rows[i]
			k := aggs[row.KeyHash]
			if k == nil {
				k = &keyAgg{}
				aggs[row.KeyHash] = k
				order = append(order, row.KeyHash)
			}
			k.cost, k.in, k.out, k.req = k.cost+row.Spend, k.in+row.PromptTokens, k.out+row.CompletionTokens, k.req+row.Requests
			k.models = append(k.models, map[string]any{"model": row.ModelGroup, "total_cost": row.Spend,
				"total_input_tokens": row.PromptTokens, "total_output_tokens": row.CompletionTokens})
		}
		sort.SliceStable(order, func(i, j int) bool { return aggs[order[i]].cost > aggs[order[j]].cost })
		out := make([]any, 0, len(order))
		for _, h := range order {
			k := aggs[h]
			out = append(out, map[string]any{"api_key": h, "total_cost": k.cost, "total_input_tokens": k.in,
				"total_output_tokens": k.out, "api_requests": k.req, "model_details": k.models})
		}
		writeJSON(w, 200, out)
		return nil
	}

	q.GroupBy = []string{"day", dim, "model", "key"}
	rows, _, err := rs.DailySpend(r.Context(), q)
	if err != nil {
		return err
	}
	type entAgg struct {
		spend    float64
		tok, req int64
		meta     []any
	}
	type dayAgg struct {
		ents  map[string]*entAgg
		order []string
	}
	days := map[string]*dayAgg{}
	var dayOrder []string
	for i := range rows {
		row := &rows[i]
		d := days[row.Day]
		if d == nil {
			d = &dayAgg{ents: map[string]*entAgg{}}
			days[row.Day] = d
			dayOrder = append(dayOrder, row.Day)
		}
		name := row.TeamID
		if dim == "end_user" {
			name = row.EndUser
		}
		e := d.ents[name]
		if e == nil {
			e = &entAgg{}
			d.ents[name] = e
			d.order = append(d.order, name)
		}
		e.spend, e.tok, e.req = e.spend+row.Spend, e.tok+row.TotalTokens, e.req+row.Requests
		e.meta = append(e.meta, map[string]any{"model": row.ModelGroup, "api_key": row.KeyHash, "spend": row.Spend,
			"total_tokens": row.TotalTokens, "api_requests": row.Requests})
	}
	out := make([]any, 0, len(dayOrder))
	for _, day := range dayOrder {
		d := days[day]
		list := make([]any, 0, len(d.order))
		for _, name := range d.order {
			e := d.ents[name]
			item := map[string]any{"total_spend": e.spend, "total_tokens": e.tok, "api_requests": e.req, "metadata": e.meta}
			if dim == "end_user" {
				item["customer"], item["end_user"] = name, name
			} else {
				item["team_id"], item["team_name"] = name, name
			}
			list = append(list, item)
		}
		entry := map[string]any{"group_by_day": day}
		if dim == "end_user" {
			entry["customers"] = list
		} else {
			entry["teams"] = list
		}
		out = append(out, entry)
	}
	writeJSON(w, 200, out)
	return nil
}

// activityByModel serves /global/activity/model:
// [{"model", "daily_data": [{"date", "api_requests", "total_tokens"}], "sum_api_requests", "sum_total_tokens"}].
func (a *App) activityByModel(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	rs, err := a.reports()
	if err != nil {
		return err
	}
	q, err := a.baseDailyQuery(r, core.DailyEntity, false)
	if err != nil {
		return err
	}
	q.GroupBy = []string{"model", "day"}
	q.Page = core.Page{Limit: 50000}
	rows, _, err := rs.DailySpend(r.Context(), q)
	if err != nil {
		return err
	}
	type agg struct {
		daily     []any
		reqs, tok int64
	}
	models := map[string]*agg{}
	var order []string
	for i := range rows {
		row := &rows[i]
		m := models[row.ModelGroup]
		if m == nil {
			m = &agg{}
			models[row.ModelGroup] = m
			order = append(order, row.ModelGroup)
		}
		m.daily = append(m.daily, map[string]any{"date": row.Day, "api_requests": row.Requests, "total_tokens": row.TotalTokens})
		m.reqs, m.tok = m.reqs+row.Requests, m.tok+row.TotalTokens
	}
	sort.SliceStable(order, func(i, j int) bool { return models[order[i]].reqs > models[order[j]].reqs })
	out := make([]any, 0, len(order))
	for _, name := range order {
		m := models[name]
		out = append(out, map[string]any{"model": name, "daily_data": m.daily, "sum_api_requests": m.reqs, "sum_total_tokens": m.tok})
	}
	writeJSON(w, 200, out)
	return nil
}

// activityExceptions serves /global/activity/exceptions: failed requests per day,
// {"daily_data": [{"date", "api_exceptions"}], "sum_api_exceptions"}. Optional model_group filter.
func (a *App) activityExceptions(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	rs, err := a.reports()
	if err != nil {
		return err
	}
	q, err := a.baseDailyQuery(r, core.DailyEntity, true)
	if err != nil {
		return err
	}
	q.GroupBy = []string{"day"}
	rows, _, err := rs.DailySpend(r.Context(), q)
	if err != nil {
		return err
	}
	daily := make([]any, 0, len(rows))
	var sum int64
	for i := range rows {
		if rows[i].Failures == 0 {
			continue
		}
		daily = append(daily, map[string]any{"date": rows[i].Day, "api_exceptions": rows[i].Failures})
		sum += rows[i].Failures
	}
	writeJSON(w, 200, map[string]any{"daily_data": daily, "sum_api_exceptions": sum})
	return nil
}

// activityExceptionsByDeployment serves /global/activity/exceptions/deployment: failed requests per
// deployment in the date range. The daily rollup has no deployment dimension, so this one reads the request
// log (bounded by the required date range and the log retention).
func (a *App) activityExceptionsByDeployment(w http.ResponseWriter, r *http.Request, _ *auth.Identity) error {
	f, err := a.logFilter(r)
	if err != nil {
		return err
	}
	if f.Start.IsZero() {
		return paramErr("start_date", "缺少参数 start_date")
	}
	rows, err := a.store.Summary(r.Context(), f, "deployment")
	if err != nil {
		return err
	}
	data := []any{}
	var sum int64
	for _, row := range rows {
		if row.Failures == 0 || row.Group == "" {
			continue
		}
		item := map[string]any{"deployment_id": row.Group, "api_base": nil, "model_group": nil, "provider": nil,
			"api_exceptions": row.Failures, "requests": row.Requests}
		if d := a.findDeployment(row.Group); d != nil {
			item["api_base"], item["model_group"], item["provider"] = d.APIBase, d.ModelName, d.Provider
		}
		data = append(data, item)
		sum += row.Failures
	}
	writeJSON(w, 200, map[string]any{"data": data, "sum_api_exceptions": sum})
	return nil
}

// ---------- /spend/calculate ----------

// spendCalculate prices a hypothetical request from the configured price table, without calling any model:
// {"model", "messages"} is priced by its estimated prompt tokens (the reply is not known, so output is 0
// unless max_tokens is given and "include_max_output": true), {"model", "completion_response"} by the usage
// the response reports. The deployment priced is the first one the router lists for the model group; when a
// group mixes prices, "deployment_id" in the answer says which one was used.
//
// Answer: {"cost", "currency", "model_group", "deployment_id", "prompt_tokens", "completion_tokens"}.
func (a *App) spendCalculate(w http.ResponseWriter, r *http.Request) {
	fail := func(e *core.Error) { writeErr(w, r, e, core.FormatOpenAI) }
	id, aerr := a.authenticate(r)
	if aerr != nil {
		fail(aerr)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(a.cfg.Load().Server.MaxBodyMB)<<20))
	if err != nil {
		fail(core.ErrBadRequest("读取请求体失败"))
		return
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	var body map[string]any
	if dec.Decode(&body) != nil || body == nil {
		fail(core.ErrBadRequest("请求体不是合法的 JSON 对象"))
		return
	}
	resp, _ := body["completion_response"].(map[string]any)
	model, _ := body["model"].(string)
	if model == "" && resp != nil {
		model, _ = resp["model"].(string)
	}
	if model == "" {
		e := core.ErrBadRequest("缺少必填参数 model")
		e.Param = "model"
		fail(e)
		return
	}
	group, ok := a.router.Resolve(model)
	if !ok {
		e := core.NewError(http.StatusBadRequest, core.CodeModelNotFound, "模型 "+truncate(model, 128)+" 不存在或未配置")
		e.Param = "model"
		fail(e)
		return
	}
	if err := a.auth.CheckModel(id, model, group); err != nil {
		fail(core.AsError(err))
		return
	}
	deps := a.router.GroupDeployments(group)
	if len(deps) == 0 {
		fail(core.NewError(http.StatusBadRequest, core.CodeModelNotFound, "模型 "+group+" 没有可用部署"))
		return
	}
	dep := deps[0]
	var usage core.Usage
	if resp != nil {
		rb, _ := json.Marshal(resp)
		u, ok := convert.UsageFromOpenAI(rb)
		if !ok {
			if u, ok = convert.UsageFromAnthropic(rb); !ok {
				fail(core.ErrBadRequest("completion_response 中没有 usage"))
				return
			}
		}
		usage = u
	} else {
		if _, has := body["messages"]; !has {
			fail(core.ErrBadRequest("需要 messages 或 completion_response"))
			return
		}
		usage.PromptTokens = convert.EstimateRequestTokens(body, core.FormatOpenAI)
		usage.Estimated = true
		if inc, _ := body["include_max_output"].(bool); inc {
			if n, ok := body["max_tokens"].(json.Number); ok {
				if v, nerr := n.Int64(); nerr == nil && v > 0 {
					usage.CompletionTokens = v
				}
			}
		}
	}
	cfg := a.cfg.Load()
	cost := observe.Cost(dep.Pricing, usage, cfg.General.USDToCNY)
	if math.IsNaN(cost) || math.IsInf(cost, 0) {
		cost = 0
	}
	writeJSON(w, 200, map[string]any{
		"cost": cost, "currency": "CNY", "model_group": group, "deployment_id": dep.ID,
		"prompt_tokens": usage.PromptTokens, "completion_tokens": usage.CompletionTokens, "estimated": usage.Estimated,
	})
}
