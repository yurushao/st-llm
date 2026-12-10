package server

// registerRuntime registers the routes of the features that are configured or observed at runtime:
// the session view of the spend log (sessions.go), the request queue (queue.go), runtime router settings and
// fallback rules (runtime_settings.go), the credential store (credentials.go) and the spend capture-rate
// report (capture_rate.go).
func (a *App) registerRuntime(mux *routeMux, rd, wr func(pattern string, h adminHandler)) {
	// sessions: team administrators see their team's rows, like the other spend-log routes
	mux.HandleFunc("GET /spend/logs/session/ui", a.delegated(false, a.sessionLogs, a.taScopedRead(a.sessionLogs)))
	mux.HandleFunc("GET /spend/sessions", a.delegated(false, a.sessionList, a.taScopedRead(a.sessionList)))

	// request queue (data plane: authenticated like /v1/chat/completions)
	queued := a.handleQueuedChat()
	mux.HandleFunc("POST /queue/chat/completions", queued)
	mux.HandleFunc("POST /v1/queue/chat/completions", queued)
	rd("GET /queue/status", a.queueStatusHandler)

	// runtime router settings
	rd("GET /router/settings", a.routerSettingsGet)
	wr("POST /config/update", a.runtimeHandler(a.configUpdate))
	wr("POST /fallback", a.runtimeHandler(a.fallbackCreate))
	rd("GET /fallback/{model...}", a.fallbackGet)
	wr("DELETE /fallback/{model...}", a.runtimeHandler(a.fallbackDelete))

	// credential store
	wr("POST /credentials", a.credentialNew)
	rd("GET /credentials", a.credentialList)
	rd("GET /credentials/migrate-encryption/check", a.credentialEncryptionCheck)
	rd("GET /credentials/by_name/{name}", a.credentialGet)
	wr("PATCH /credentials/{name}", a.credentialUpdate)
	wr("DELETE /credentials/{name}", a.credentialDelete)

	// compares recorded spend with a provider bill; may call the provider's billing API with an admin key,
	// so it needs an administrator although it only reads
	wr("GET /spend/capture_rate", a.captureRate)
}
