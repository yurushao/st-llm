package server

// registerIdentity registers the membership, access-group, customer and budget routes. Routes that a team
// administrator may also use are registered with delegated(); everything else is global-only.
func (a *App) registerIdentity(mux *routeMux, rd, wr func(string, adminHandler)) {
	// keys of a team: global handler for global authorities, a confined handler for team administrators
	mux.HandleFunc("POST /key/generate", a.delegated(true, a.keyGenerate, a.taKeyGenerate))
	mux.HandleFunc("POST /key/update", a.delegated(true, a.keyUpdate, a.taKeyUpdate))
	mux.HandleFunc("POST /key/delete", a.delegated(true, a.keyDelete, a.taKeyDelete))
	mux.HandleFunc("POST /key/regenerate", a.delegated(true, a.keyRegenerate, a.taKeyAction(a.keyRegenerate, "key", "grace_period")))
	mux.HandleFunc("POST /key/block", a.delegated(true, a.keyBlock(true), a.taKeyAction(a.keyBlock(true), "key")))
	mux.HandleFunc("POST /key/unblock", a.delegated(true, a.keyBlock(false), a.taKeyAction(a.keyBlock(false), "key")))
	mux.HandleFunc("GET /key/list", a.delegated(false, a.keyList, a.taScopedRead(a.keyList)))

	// team: members, info, delegated settings
	mux.HandleFunc("POST /team/member_add", a.delegated(true, globalMembers(a.memberAdd), a.taMembers(a.memberAdd)))
	mux.HandleFunc("POST /team/member_update", a.delegated(true, globalMembers(a.memberUpdate), a.taMembers(a.memberUpdate)))
	mux.HandleFunc("POST /team/member_delete", a.delegated(true, globalMembers(a.memberDelete), a.taMembers(a.memberDelete)))
	mux.HandleFunc("GET /team/info", a.delegated(false, a.teamInfo, a.taScopedRead(a.teamInfo)))
	mux.HandleFunc("POST /team/update", a.delegated(true, a.teamUpdate, a.taTeamUpdate))

	// the team's usage
	mux.HandleFunc("GET /spend/logs", a.delegated(false, a.spendLogs, a.taScopedRead(a.spendLogs)))
	mux.HandleFunc("GET /spend/logs/v2", a.delegated(false, a.spendLogsPage, a.taScopedRead(a.spendLogsPage)))
	mux.HandleFunc("GET /spend/logs/ui", a.delegated(false, a.spendLogsPage, a.taScopedRead(a.spendLogsPage)))
	mux.HandleFunc("GET /spend/summary", a.delegated(false, a.spendSummary, a.taScopedRead(a.spendSummary)))

	// global-only
	rd("GET /get/ui_settings", a.uiSettingsGet)
	wr("PATCH /update/ui_settings", a.uiSettingsUpdate)

	wr("POST /access_group/new", a.accessGroupNew)
	rd("GET /access_group/list", a.accessGroupList)
	rd("GET /access_group/{name}/info", a.accessGroupInfo)
	wr("PUT /access_group/{name}/update", a.accessGroupUpdate)
	wr("DELETE /access_group/{name}/delete", a.accessGroupDelete)
	rd("GET /access_group/{name}/budget", a.accessGroupBudget)
	wr("PUT /access_group/{name}/budget", a.accessGroupBudget)
	wr("DELETE /access_group/{name}/budget", a.accessGroupBudget)

	wr("POST /tag/new", a.tagSave(true))
	wr("POST /tag/update", a.tagSave(false))
	wr("POST /tag/delete", a.tagDelete)
	rd("GET /tag/list", a.tagList)
	rd("POST /tag/info", a.tagInfo)

	for _, prefix := range []string{"/customer", "/end_user"} {
		wr("POST "+prefix+"/new", a.customerNew)
		wr("POST "+prefix+"/update", a.customerUpdate)
		wr("POST "+prefix+"/delete", a.customerDelete)
		wr("POST "+prefix+"/block", a.customerBlock(true))
		wr("POST "+prefix+"/unblock", a.customerBlock(false))
		rd("GET "+prefix+"/info", a.customerInfo)
		rd("GET "+prefix+"/list", a.customerList)
	}

	wr("POST /budget/new", a.budgetNew)
	wr("POST /budget/update", a.budgetUpdate)
	wr("POST /budget/delete", a.budgetDelete)
	rd("POST /budget/info", a.budgetInfo)
	rd("GET /budget/list", a.budgetList)
	rd("GET /management/v1/budgets", a.budgetListV1)
}
