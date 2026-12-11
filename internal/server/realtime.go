package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"strings"
	"sync"
	"time"

	"stllm/internal/auth"
	"stllm/internal/convert"
	"stllm/internal/core"
	"stllm/internal/provider"
	"stllm/internal/ws"
)

// OpenAI Realtime API.
//
//	GET  /v1/realtime?model=<model>          WebSocket session (also /realtime, /openai/v1/realtime)
//	POST /v1/realtime/client_secrets         mint a short-lived session token for a browser / device
//	POST /v1/realtime/sessions               legacy (beta) form of the same; /transcription_sessions too
//	POST /v1/realtime/calls                  WebRTC: exchange an SDP offer for the provider's answer
//	POST /v1/realtime/calls/{id}/hangup      end a call this gateway is metering
//
// Served by OpenAI-format and Azure OpenAI deployments (see provider/realtime.go). A deployment with
// model_info.mode "realtime" serves only these routes; see endpoint_gate.go.
//
// # WebSocket sessions
//
// The gateway terminates the client's WebSocket and opens its own to the provider (internal/ws, RFC 6455 on the
// standard library), relaying whole messages in both directions. Before the upgrade is accepted the request
// went through authentication, model access, budgets, rate limits (a session is one request against RPM and
// holds one parallel slot for as long as it lives) and the router, which dials the provider (retrying other
// deployments like any call). While the session runs (realtime_session.go):
//
//   - response.done events are metered: every response is a spend-log row with its text / audio / cached token
//     counts, cost and cost breakdown, charged to the caller's budgets as it happens; the session itself is one
//     more row (zero tokens, the session's duration and outcome) that the response rows point to by session id;
//   - the key and its budgets are re-validated after every billed response and every
//     realtime.budget_check_interval: a revoked, blocked or expired key, or an exhausted budget, ends the session
//     with close code 1008 after an "error" event that says why;
//   - input guardrails inspect the text a client sends (conversation.item.create text parts and function
//     outputs, session.update and response.create instructions): a blocking guardrail drops the event and
//     answers with an "error" event, a masking one rewrites it. Audio is not inspected, and neither is anything
//     the model says (output guardrails do not apply to realtime sessions);
//   - idle sessions, sessions older than realtime.max_session_duration, oversized messages (1009) and peers
//     that stop reading (realtime.write_timeout) are closed; on shutdown every session is closed with 1001.
//
// # Credentials and ephemeral secrets
//
// A WebSocket client authenticates with a gateway key in the Authorization (or api-key) header, or — browsers
// cannot set headers on a WebSocket — in the subprotocol list as "openai-insecure-api-key.<key>", next to
// "realtime". The gateway selects "realtime" (never the credential entry) and logs neither.
//
// A browser should not hold a gateway key at all: the application's backend calls /v1/realtime/client_secrets
// with its key and hands the returned token to the browser. The security model of that token:
//
//   - the provider mints the real ephemeral secret with the deployment's long-lived key, which never leaves
//     the gateway;
//   - the client does NOT receive the provider's secret either. It receives a gateway token ("ek_stllm_…"):
//     the provider secret sealed (AEAD, the gateway's secret_key) together with the minting key's hash, the
//     model, the deployment and the expiry. Handing out the provider's own secret would let its holder talk to
//     the provider directly — unmetered, unbudgeted, unrevocable;
//   - the token only works at this gateway (/v1/realtime/calls and the WebSocket route), only for the model and
//     deployment it was minted for, only until it expires (the provider's expiry, at most 2 h), and only while
//     the key that minted it is still valid: every use re-authenticates that key (blocked, expired, deleted,
//     IP allow-list, team / owner state) and its budgets.
//
// # WebRTC calls
//
// The SDP exchange is relayed; the media then flows between the client and the provider and never touches the
// gateway. To still meter the call, the gateway joins the call's event channel at the provider as an observer
// (WebSocket ?call_id=…, with the deployment's key) and treats it like a session of its own: responses are
// billed as they complete, and a revoked key or exhausted budget hangs the call up. A call the gateway cannot
// observe is hung up and refused with 503 (realtime.meter_webrtc_calls: false relays calls unmetered instead).
// Input guardrails cannot apply to a call: the client's events do not pass through the gateway.

const (
	rtTokenPrefix   = "ek_stllm_"
	rtTokenAudience = "stllm-realtime"
	rtMaxTokenTTL   = 2 * time.Hour
	rtCredentialSub = "openai-insecure-api-key."
	rtMaxSDPBody    = 1 << 20
)

// realtimeState is the App's bookkeeping of live realtime sessions.
type realtimeState struct {
	mu       sync.Mutex
	sessions map[*rtSession]struct{}
	calls    map[string]*rtSession // WebRTC calls under observation, by provider call id
	closing  bool
	wg       sync.WaitGroup

	prefixOnce sync.Once
	prefix     string // envelope prefix of the secure suite ("enc:<suite>:"), stripped from tokens
}

func (a *App) registerRealtime(mux *routeMux) {
	both := func(method, path string, h http.HandlerFunc) {
		mux.HandleFunc(method+" /v1"+path, h)
		mux.HandleFunc(method+" "+path, h)
	}
	both("GET", "/realtime", a.handleRealtimeWS)
	mux.HandleFunc("GET /openai/v1/realtime", a.handleRealtimeWS)
	both("POST", "/realtime/client_secrets", a.handleRealtimeSecret("client_secrets"))
	mux.HandleFunc("POST /openai/v1/realtime/client_secrets", a.handleRealtimeSecret("client_secrets"))
	both("POST", "/realtime/sessions", a.handleRealtimeSecret("sessions"))
	both("POST", "/realtime/transcription_sessions", a.handleRealtimeSecret("transcription_sessions"))
	both("POST", "/realtime/calls", a.handleRealtimeCalls)
	mux.HandleFunc("POST /openai/v1/realtime/calls", a.handleRealtimeCalls)
	both("POST", "/realtime/calls/{call_id}/hangup", a.handleRealtimeHangup)
	a.registerRealtimeTranslations(both) // /realtime/translations… (realtime_translation.go)
}

func realtimeDisabled() *core.Error {
	return core.NewError(http.StatusNotFound, core.CodeNotFound, "Realtime 接口未启用 (realtime is disabled on this gateway)")
}

// ---------- session tokens ----------

// rtToken is the content of a gateway-minted realtime session token.
type rtToken struct {
	Aud    string   `json:"aud"`
	EK     string   `json:"ek"`           // the provider's ephemeral secret
	Model  string   `json:"m"`            // gateway model name the token was minted for
	Dep    string   `json:"d"`            // deployment the provider secret belongs to
	Up     string   `json:"u"`            // upstream model of that deployment
	Key    string   `json:"k,omitempty"`  // hash of the minting key
	Master bool     `json:"mk,omitempty"` // minted with the master key
	Type   string   `json:"t"`            // realtime | transcription
	Exp    int64    `json:"exp"`          // unix seconds
	EndU   string   `json:"eu,omitempty"` // end user the minting request named
	Tags   []string `json:"tg,omitempty"` // request tags of the minting request
}

func (a *App) rtSuitePrefix() string {
	a.rt.prefixOnce.Do(func() {
		if enc, err := a.suite.Encrypt(""); err == nil {
			if i := strings.LastIndexByte(enc, ':'); i >= 0 {
				a.rt.prefix = enc[:i+1]
			}
		}
	})
	return a.rt.prefix
}

func (a *App) sealRealtimeToken(t rtToken) (string, error) {
	t.Aud = rtTokenAudience
	raw, err := json.Marshal(t)
	if err != nil {
		return "", err
	}
	enc, err := a.suite.Encrypt(string(raw))
	if err != nil {
		return "", err
	}
	prefix := a.rtSuitePrefix()
	if prefix == "" || !strings.HasPrefix(enc, prefix) {
		return "", errors.New("realtime: unexpected ciphertext envelope")
	}
	return rtTokenPrefix + enc[len(prefix):], nil
}

func rtTokenInvalid(msg string) *core.Error {
	return &core.Error{Status: http.StatusUnauthorized, Type: "authentication_error", Code: core.CodeInvalidAPIKey, Message: msg}
}

// openRealtimeToken authenticates and decodes a session token. The error never says more than "invalid or expired".
func (a *App) openRealtimeToken(tok string) (*rtToken, *core.Error) {
	bad := rtTokenInvalid("会话令牌无效或已过期 (Invalid or expired token)")
	body, ok := strings.CutPrefix(tok, rtTokenPrefix)
	prefix := a.rtSuitePrefix()
	if !ok || body == "" || len(tok) > 8192 || prefix == "" {
		return nil, bad
	}
	plain, err := a.suite.Decrypt(prefix + body)
	if err != nil {
		return nil, bad
	}
	var t rtToken
	if json.Unmarshal([]byte(plain), &t) != nil || t.Aud != rtTokenAudience || t.EK == "" || t.Model == "" || t.Dep == "" {
		return nil, bad
	}
	if t.Exp <= time.Now().Unix() {
		return nil, bad
	}
	if !t.Master && t.Key == "" {
		return nil, bad
	}
	return &t, nil
}

// realtimeTokenIdentity resolves the caller a session token stands for: the key that minted it, as it is NOW.
func (a *App) realtimeTokenIdentity(ctx context.Context, tok, ip string) (*rtToken, *auth.Identity, *core.Error) {
	if a.gate.locked(ip) {
		a.metrics.RateLimited("auth")
		return nil, nil, core.ErrRateLimited("来自该地址的无效凭证过多, 请检查 API Key 后稍后重试 (too many invalid credentials from this address)", a.gate.lockout)
	}
	t, terr := a.openRealtimeToken(tok)
	if terr != nil {
		a.gate.failed(ip)
		return nil, nil, terr
	}
	var id *auth.Identity
	var err error
	if t.Master {
		id, err = a.auth.Authenticate(ctx, a.cfg.Load().General.MasterKey, ip)
	} else {
		id, err = a.auth.AuthenticateKeyHash(ctx, t.Key, ip)
	}
	if err != nil {
		e := core.AsError(err)
		if e.Status == http.StatusUnauthorized || e.Status == http.StatusForbidden || e.Status == http.StatusNotFound {
			// One answer whatever happened to the key: the holder of a token learns nothing about it.
			return nil, nil, rtTokenInvalid("签发该令牌的密钥已不可用 (The key that created this token can no longer be used)")
		}
		return nil, nil, e
	}
	return t, id, nil
}

// useIdentity binds an identity resolved outside state.authenticate (a session token) to the request.
func (st *state) useIdentity(id *auth.Identity) {
	st.id = id
	st.log.KeyHash, st.log.KeyAlias, st.log.TeamID, st.log.UserID = id.KeyHash, id.KeyAlias, id.TeamID, id.UserID
	st.log.ProjectID = id.ProjectID
}

// ---------- WebSocket ----------

// realtimeCredential finds the client's credential (header first, then the browser subprotocol form) and the
// subprotocol to select: "realtime" when offered, else the first offered entry that is not a credential.
func realtimeCredential(r *http.Request) (cred, selected string) {
	cred = bearer(r)
	for _, p := range ws.Subprotocols(r) {
		if key, ok := strings.CutPrefix(p, rtCredentialSub); ok {
			if cred == "" {
				cred = key
			}
			continue
		}
		if p == "realtime" || selected == "" {
			if selected != "realtime" {
				selected = p
			}
		}
	}
	return cred, selected
}

// realtimeBeta returns the OpenAI-Beta value to forward: the client's header, or realtime=v1 when the client
// asked for the beta protocol through the "openai-beta.realtime-v1" subprotocol.
func realtimeBeta(r *http.Request) string {
	if v := r.Header.Get("Openai-Beta"); v != "" {
		return v
	}
	for _, p := range ws.Subprotocols(r) {
		if p == "openai-beta.realtime-v1" {
			return "realtime=v1"
		}
	}
	return ""
}

// originAllowed applies the browser-origin policy to a WebSocket upgrade: no Origin header (not a browser), the
// gateway's own origin, or an origin listed in server.cors_origins.
func originAllowed(r *http.Request, allowed []string) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	if corsAllowed(allowed, origin) {
		return true
	}
	u, err := url.Parse(origin)
	return err == nil && u.Host != "" && strings.EqualFold(u.Host, r.Host)
}

func (a *App) handleRealtimeWS(w http.ResponseWriter, r *http.Request) { a.realtimeWS(w, r, false) }

// realtimeWS serves a WebSocket session: a conversation / transcription session, or (translation) a translation
// session on the provider's /realtime/translations (realtime_translation.go).
func (a *App) realtimeWS(w http.ResponseWriter, r *http.Request, translation bool) {
	st := a.newState(w, r, core.EndpointRealtime, core.FormatOpenAI)
	st.log.Stream = true
	rc := st.cfg.Realtime
	if !*rc.Enabled {
		st.fail(realtimeDisabled())
		return
	}
	if !originAllowed(r, st.cfg.Server.CORSOrigins) {
		st.fail(core.ErrForbidden(core.CodePermissionDenied, "该来源 (Origin) 不允许建立 Realtime 连接, 请在 server.cors_origins 中配置 (origin not allowed)"))
		return
	}
	cred, selected := realtimeCredential(r)
	var tok *rtToken
	if strings.HasPrefix(cred, rtTokenPrefix) {
		t, id, terr := a.realtimeTokenIdentity(r.Context(), cred, clientIP(r))
		if terr != nil {
			st.fail(terr)
			return
		}
		tok = t
		st.useIdentity(id)
		if (tok.Type == rtTranslation) != translation {
			st.fail(rtTokenWrongEndpoint())
			return
		}
	} else {
		if cred != "" {
			rq := r.Clone(r.Context())
			rq.Header.Set("Authorization", "Bearer "+cred)
			st.r = rq
		}
		if !st.authenticate() {
			return
		}
	}
	if !ws.IsUpgrade(r) {
		e := core.NewError(http.StatusUpgradeRequired, core.CodeInvalidRequest, "该地址只接受 WebSocket 连接 (this endpoint expects a WebSocket upgrade)")
		w.Header().Set("Upgrade", "websocket")
		st.fail(e)
		return
	}
	q := r.URL.Query()
	model := q.Get("model")
	intent := q.Get("intent")
	if tok != nil {
		if model != "" && model != tok.Model {
			st.fail(core.ErrForbidden(core.CodePermissionDenied, "会话令牌不适用于该模型 (token is not valid for this model)"))
			return
		}
		model = tok.Model
	}
	st.body = map[string]any{"model": model}
	if !st.resolveModel() {
		return
	}
	st.log.Stream = true
	if tok != nil {
		st.restoreTokenAttribution(tok)
	}
	if !st.selectRealtimeGuards() {
		return
	}
	if !st.rateLimit() {
		return
	}
	a.rt.mu.Lock()
	full := a.rt.closing || (rc.MaxSessions > 0 && len(a.rt.sessions) >= rc.MaxSessions)
	a.rt.mu.Unlock()
	if full {
		e := core.NewError(http.StatusServiceUnavailable, core.CodeNoDeployment, "Realtime 会话数已达上限或网关正在关闭, 请稍后重试 (too many realtime sessions)")
		e.RetryAfter = 5 * time.Second
		st.fail(e)
		return
	}

	var up *ws.Conn
	filter := st.residencyFilter(func(d *core.Deployment) bool {
		return provider.RealtimeSupported(d) && (tok == nil || d.ID == tok.Dep)
	})
	req := st.routeRequest(filter)
	req.DisableFallbacks = tok != nil // the provider secret inside a token belongs to one deployment
	beta := realtimeBeta(r)
	lease, err := st.execute(req, func(ctx context.Context, dep *core.Deployment, upModel string) error {
		// A transcription session is selected by intent; the provider takes the model from the session then.
		uq := url.Values{}
		if !translation && (intent == "transcription" || (tok != nil && tok.Type == "transcription")) {
			uq.Set("intent", "transcription")
		} else {
			uq.Set("model", upModel)
		}
		opt := provider.RealtimeDialOptions{
			Query: uq.Encode(), Beta: beta, SafetyIdentifier: r.Header.Get("Openai-Safety-Identifier"),
			HandshakeTimeout: rc.HandshakeTimeout.D(), MaxMessageBytes: int64(rc.MaxMessageKB) << 10,
		}
		if translation {
			opt.Sub = "/translations"
		}
		if tok != nil {
			opt.Bearer = tok.EK
		}
		conn, derr := a.upstream.RealtimeDial(ctx, dep, opt)
		if derr != nil {
			return derr
		}
		up = conn
		return nil
	})
	if err != nil {
		st.fail(core.AsError(err))
		return
	}
	st.lease = lease
	hdr := http.Header{}
	hdr.Set("X-Request-Id", st.log.RequestID)
	hdr.Set("X-Litellm-Call-Id", st.log.RequestID)
	hdr.Set("X-Stllm-Model-Group", lease.Group)
	client, aerr := ws.Accept(w, r, ws.AcceptOptions{Subprotocol: selected, Header: hdr, MaxMessageBytes: int64(rc.MaxMessageKB) << 10})
	if aerr != nil {
		_ = up.WriteClose(ws.CloseNormal, "")
		_ = up.Close()
		st.finishErr(core.ErrBadRequest("WebSocket 握手失败 (websocket handshake failed)")) // Accept already answered
		return
	}
	sess := a.newRealtimeSession(st, client, up, "")
	if translation {
		sess.tr = newRTTranslationMeter(sess) // billed by audio duration (realtime_translation.go)
	}
	if !a.rt.add(sess, rc.MaxSessions) {
		sess.end(ws.CloseTryAgainLater, "too many sessions", core.NewError(http.StatusServiceUnavailable, core.CodeNoDeployment, "Realtime 会话数已达上限"))
		sess.finish()
		return
	}
	sess.run() // blocks until the session is over and recorded
}

// restoreTokenAttribution gives a token-authenticated request the end user and tags of the request that minted
// the token (the browser cannot be trusted to name them, and usually does not).
func (st *state) restoreTokenAttribution(tok *rtToken) {
	if tok.EndU != "" && st.log.EndUser == "" {
		st.log.EndUser = tok.EndU
	}
	if len(tok.Tags) > 0 && len(st.log.Tags) == 0 {
		st.log.Tags = tok.Tags
	}
}

func (rs *realtimeState) add(s *rtSession, max int) bool {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.closing || (max > 0 && len(rs.sessions) >= max) {
		return false
	}
	if rs.sessions == nil {
		rs.sessions = map[*rtSession]struct{}{}
		rs.calls = map[string]*rtSession{}
	}
	rs.sessions[s] = struct{}{}
	if s.callID != "" {
		rs.calls[s.callID] = s
	}
	rs.wg.Add(1)
	s.registered = true
	return true
}

func (rs *realtimeState) remove(s *rtSession) {
	rs.mu.Lock()
	registered := s.registered
	if registered {
		delete(rs.sessions, s)
		if s.callID != "" && rs.calls[s.callID] == s {
			delete(rs.calls, s.callID)
		}
		s.registered = false
	}
	rs.mu.Unlock()
	if registered {
		rs.wg.Done()
	}
}

// realtimeSessionCount reports the live realtime sessions (tests, health details).
func (a *App) realtimeSessionCount() int {
	a.rt.mu.Lock()
	defer a.rt.mu.Unlock()
	return len(a.rt.sessions)
}

// shutdownRealtime ends every realtime session with close code 1001 and waits (until ctx is done) for them to be
// recorded. New sessions are refused from here on. Hijacked connections are invisible to http.Server.Shutdown.
func (a *App) shutdownRealtime(ctx context.Context) {
	a.rt.mu.Lock()
	a.rt.closing = true
	live := make([]*rtSession, 0, len(a.rt.sessions))
	for s := range a.rt.sessions {
		live = append(live, s)
	}
	a.rt.mu.Unlock()
	for _, s := range live {
		go s.end(ws.CloseGoingAway, "server shutting down", nil)
	}
	done := make(chan struct{})
	go func() { a.rt.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// ---------- client secrets / sessions ----------

// rtSessionModel finds where a session object names its model and returns a setter for the upstream model.
// Realtime sessions carry it in "model"; transcription sessions in audio.input.transcription.model (GA) or
// input_audio_transcription.model (beta).
func rtSessionModel(session map[string]any, typ string) (model string, set func(dst map[string]any, upstream string)) {
	if typ != "transcription" {
		m, _ := session["model"].(string)
		return m, func(dst map[string]any, upstream string) { dst["model"] = upstream }
	}
	if audio, ok := session["audio"].(map[string]any); ok {
		if in, ok := audio["input"].(map[string]any); ok {
			if tr, ok := in["transcription"].(map[string]any); ok {
				m, _ := tr["model"].(string)
				return m, func(dst map[string]any, upstream string) {
					a2, i2, t2 := shallowCopy(audio), shallowCopy(in), shallowCopy(tr)
					t2["model"] = upstream
					i2["transcription"], a2["input"], dst["audio"] = t2, i2, a2
				}
			}
		}
	}
	if tr, ok := session["input_audio_transcription"].(map[string]any); ok {
		m, _ := tr["model"].(string)
		return m, func(dst map[string]any, upstream string) {
			t2 := shallowCopy(tr)
			t2["model"] = upstream
			dst["input_audio_transcription"] = t2
		}
	}
	// No transcription model named in the session: it is added, next to whatever audio settings are there.
	return "", func(dst map[string]any, upstream string) {
		audio, _ := session["audio"].(map[string]any)
		in, _ := audio["input"].(map[string]any)
		tr, _ := in["transcription"].(map[string]any)
		a2, i2, t2 := shallowCopy(audio), shallowCopy(in), shallowCopy(tr)
		t2["model"] = upstream
		i2["transcription"], a2["input"], dst["audio"] = t2, i2, a2
	}
}

// handleRealtimeSecret serves the three routes that mint an ephemeral session secret. kind is the provider
// route: client_secrets (GA; the session is nested under "session"), sessions / transcription_sessions (beta;
// the body is the session).
func (a *App) handleRealtimeSecret(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		st := a.newState(w, r, core.EndpointRealtime, core.FormatOpenAI)
		if !*st.cfg.Realtime.Enabled {
			st.fail(realtimeDisabled())
			return
		}
		if !st.authenticate() || !st.readJSON() {
			return
		}
		body := st.body
		session := body
		if rtNestedSession(kind) {
			session, _ = body["session"].(map[string]any)
			if session == nil {
				session = map[string]any{}
			}
		}
		typ, _ := session["type"].(string)
		switch {
		case kind == "transcription_sessions":
			typ = "transcription"
		case kind == rtTranslationSecrets: // the translations route mints translation sessions and nothing else
			typ = rtTranslation
		case typ == rtTranslation:
			st.fail(core.ErrBadRequest("translation 会话需使用 /v1/realtime/translations/client_secrets (Translation sessions require the translations endpoint)"))
			return
		case typ == "":
			typ = "realtime"
		}
		if typ != "realtime" && typ != "transcription" && typ != rtTranslation {
			st.fail(core.ErrBadRequest("不支持的会话类型 " + truncate(typ, 32) + " (supported session types: realtime, transcription; translation sessions require the translations endpoint, which this gateway does not serve)"))
			return
		}
		// The model: the request's top-level "model" (a gateway model name) wins; the session's own model field
		// is used when the request has none.
		sessionModel, setModel := rtSessionModel(session, typ)
		model, _ := body["model"].(string)
		if kind != "client_secrets" && typ == "realtime" {
			model = sessionModel // beta bodies ARE the session: the top-level model is the session model
		}
		if model == "" {
			model = sessionModel
		}
		st.body = shallowCopy(body)
		st.body["model"] = model
		if !st.resolveModel() {
			return
		}
		st.stream, st.log.Stream = false, false
		// A token must be redeemable later by re-validating the key that minted it.
		if !st.id.IsMaster {
			if _, kerr := a.auth.AuthenticateKeyHash(r.Context(), st.id.KeyHash, clientIP(r)); kerr != nil {
				st.fail(core.ErrForbidden(core.CodePermissionDenied, "Realtime 会话令牌只能由虚拟密钥或主密钥签发 (client secrets can only be minted with a virtual key or the master key)"))
				return
			}
		}
		// Input guardrails on the session instructions.
		okGuard := st.applyInputGuardrails(func(fn func(string) string) {
			if mapped, n := convert.MapRealtimeClientTexts(map[string]any{"type": "session.update", "session": session}, fn); n > 0 {
				session, _ = mapped["session"].(map[string]any)
			}
		})
		if !okGuard {
			return
		}
		if !st.checkRealtimeSessionTools(&session) {
			return
		}
		if !st.rateLimit() {
			return
		}
		var (
			resp    *provider.RealtimeHTTPResponse
			servedD *core.Deployment
			servedM string
		)
		filter := st.residencyFilter(provider.RealtimeSupported)
		lease, err := st.execute(st.routeRequest(filter), func(ctx context.Context, dep *core.Deployment, upModel string) error {
			sess := make(map[string]any, len(session)+2)
			for k, v := range session {
				if v == nil { // a null at the top of the session means "unset"; nested nulls are meaningful and kept
					continue
				}
				sess[k] = v
			}
			for _, f := range gatewayFields {
				delete(sess, f)
			}
			setModel(sess, upModel)
			var out map[string]any
			if rtNestedSession(kind) {
				sess["type"] = typ
				out = map[string]any{"session": sess}
				if ea, ok := body["expires_after"].(map[string]any); ok {
					out["expires_after"] = ea
				}
			} else {
				out = sess
			}
			raw, merr := json.Marshal(out)
			if merr != nil {
				return core.ErrBadRequest("请求体无法序列化")
			}
			rs, derr := a.upstream.RealtimeHTTP(ctx, dep, provider.RealtimeHTTPRequest{Sub: "/" + kind, Body: raw, Beta: r.Header.Get("Openai-Beta")})
			if derr != nil {
				return derr
			}
			if rs.Status >= 400 {
				ce := provider.ClassifyError(dep.Provider, rs.Status, rs.Header, rs.Body)
				return ce
			}
			resp, servedD, servedM = rs, dep, upModel
			return nil
		})
		if err != nil {
			st.fail(core.AsError(err))
			return
		}
		st.lease = lease
		st.setRouteHeaders("MISS")
		failUpstream := func(msg string) {
			e := core.NewError(http.StatusBadGateway, core.CodeUpstreamError, msg)
			e.Upstream = true
			st.fail(e)
		}
		dec := json.NewDecoder(bytes.NewReader(resp.Body))
		dec.UseNumber()
		var doc map[string]any
		if dec.Decode(&doc) != nil || doc == nil {
			failUpstream("上游返回了无法解析的响应")
			return
		}
		// Where the provider put its secret: "value" (+ "expires_at") at the top (GA), and / or under
		// "client_secret" (beta, and inside the GA "session" object of some API versions).
		var holders []map[string]any
		if _, ok := doc["value"].(string); ok {
			holders = append(holders, doc)
		}
		if cs, ok := doc["client_secret"].(map[string]any); ok {
			holders = append(holders, cs)
		}
		if so, ok := doc["session"].(map[string]any); ok {
			if cs, ok := so["client_secret"].(map[string]any); ok {
				holders = append(holders, cs)
			}
		}
		ek, exp := "", int64(0)
		for _, h := range holders {
			if v, _ := h["value"].(string); v != "" && ek == "" {
				ek = v
			}
			if n, ok := h["expires_at"].(json.Number); ok && exp == 0 {
				exp, _ = n.Int64()
			}
		}
		if ek == "" {
			failUpstream("上游没有返回会话密钥 (the provider returned no client secret)")
			return
		}
		now := time.Now()
		if exp <= now.Unix() {
			exp = now.Add(10 * time.Minute).Unix()
		}
		if limit := now.Add(rtMaxTokenTTL).Unix(); exp > limit {
			exp = limit
		}
		token, serr := a.sealRealtimeToken(rtToken{
			EK: ek, Model: st.model, Dep: servedD.ID, Up: servedM, Key: st.id.KeyHash, Master: st.id.IsMaster, Type: typ, Exp: exp,
			EndU: st.log.EndUser, Tags: st.log.Tags,
		})
		if serr != nil {
			st.fail(core.ErrInternal("无法签发会话令牌", serr))
			return
		}
		for _, h := range holders {
			h["value"] = token
			h["expires_at"] = exp
		}
		// Defence in depth: the provider secret must not survive anywhere else in the document.
		out, merr := json.Marshal(doc)
		if merr != nil || bytes.Contains(out, []byte(ek)) {
			failUpstream("上游返回了无法解析的响应")
			return
		}
		st.ttft = time.Since(st.start)
		setCostHeader(w, 0)
		writeRaw(w, http.StatusOK, "", out)
		st.finish(core.Usage{}, 0, nil)
	}
}

// ---------- WebRTC calls ----------

// rtCallBody is what the gateway understood of a POST /realtime/calls body.
type rtCallBody struct {
	sdp     []byte
	session map[string]any // nil when the client sent a bare SDP offer
}

// parseCallBody reads an SDP offer: "application/sdp" (the body is the offer) or multipart/form-data with the
// fields "sdp" and "session" (JSON).
func parseCallBody(contentType string, raw []byte) (*rtCallBody, *core.Error) {
	mt, params, _ := mime.ParseMediaType(contentType)
	if mt != "multipart/form-data" {
		if len(bytes.TrimSpace(raw)) == 0 {
			return nil, core.ErrBadRequest("缺少 SDP offer (the request body must be an SDP offer)")
		}
		return &rtCallBody{sdp: raw}, nil
	}
	mr := multipart.NewReader(bytes.NewReader(raw), params["boundary"])
	out := &rtCallBody{}
	for parts := 0; parts < 8; parts++ {
		p, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, core.ErrBadRequest("请求体不是合法的 multipart/form-data")
		}
		data, rerr := io.ReadAll(io.LimitReader(p, rtMaxSDPBody+1))
		if rerr != nil || len(data) > rtMaxSDPBody {
			return nil, core.ErrBadRequest("请求体不是合法的 multipart/form-data")
		}
		switch p.FormName() {
		case "sdp":
			out.sdp = data
		case "session":
			dec := json.NewDecoder(bytes.NewReader(data))
			dec.UseNumber()
			if dec.Decode(&out.session) != nil || out.session == nil {
				return nil, core.ErrBadRequest("session 字段必须是 JSON 对象")
			}
		}
	}
	if len(bytes.TrimSpace(out.sdp)) == 0 {
		return nil, core.ErrBadRequest("缺少 SDP offer (the form must carry an sdp field)")
	}
	return out, nil
}

// encodeCallBody renders an SDP offer and a session as the multipart form the provider's /realtime/calls takes.
func encodeCallBody(sdp []byte, session map[string]any) ([]byte, string, error) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	part := func(name, ct string, data []byte) error {
		h := textproto.MIMEHeader{}
		h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="%s"`, name))
		h.Set("Content-Type", ct)
		pw, err := mw.CreatePart(h)
		if err == nil {
			_, err = pw.Write(data)
		}
		return err
	}
	if err := part("sdp", "application/sdp", sdp); err != nil {
		return nil, "", err
	}
	sj, err := json.Marshal(session)
	if err != nil {
		return nil, "", err
	}
	if err := part("session", "application/json", sj); err != nil {
		return nil, "", err
	}
	if err := mw.Close(); err != nil {
		return nil, "", err
	}
	return buf.Bytes(), mw.FormDataContentType(), nil
}

// handleRealtimeCalls relays a WebRTC SDP offer to the provider and returns its answer.
//
// The Bearer credential is either a session token from /v1/realtime/client_secrets (the usual browser flow: the
// offer goes upstream with the provider's ephemeral secret, to the deployment that minted it) or a gateway key
// (a backend creating the call itself: the offer goes upstream with the deployment's key, as a multipart form
// with the session configuration).
func (a *App) handleRealtimeCalls(w http.ResponseWriter, r *http.Request) {
	a.realtimeCalls(w, r, false)
}

// realtimeCalls serves POST /realtime/calls and (translation) POST /realtime/translations/calls.
func (a *App) realtimeCalls(w http.ResponseWriter, r *http.Request, translation bool) {
	st := a.newState(w, r, core.EndpointRealtime, core.FormatOpenAI)
	rc := st.cfg.Realtime
	if !*rc.Enabled {
		st.fail(realtimeDisabled())
		return
	}
	cred := bearer(r)
	if cred == "" {
		st.fail(core.ErrUnauthorized("缺少凭证: 请在 Authorization 头中提供会话令牌或 API Key (Missing or invalid Authorization header)"))
		return
	}
	var tok *rtToken
	if strings.HasPrefix(cred, rtTokenPrefix) {
		t, id, terr := a.realtimeTokenIdentity(r.Context(), cred, clientIP(r))
		if terr != nil {
			st.fail(terr)
			return
		}
		tok = t
		st.useIdentity(id)
		if (tok.Type == rtTranslation) != translation { // a token only opens calls of the kind it was minted for
			st.fail(rtTokenWrongEndpoint())
			return
		}
	} else if !st.authenticate() {
		return
	} else if translation {
		st.fail(core.ErrBadRequest("translation 通话需使用 /v1/realtime/translations/client_secrets 签发的会话令牌 (translation calls take a client secret minted by the translations endpoint)"))
		return
	}
	raw, rerr := io.ReadAll(http.MaxBytesReader(w, r.Body, rtMaxSDPBody))
	if rerr != nil {
		st.fail(core.NewError(http.StatusRequestEntityTooLarge, core.CodeBodyTooLarge, "SDP 请求体过大或读取失败"))
		return
	}
	call, perr := parseCallBody(r.Header.Get("Content-Type"), raw)
	if perr != nil {
		st.fail(perr)
		return
	}
	model := r.URL.Query().Get("model")
	typ := "realtime"
	var setModel func(map[string]any, string)
	if call.session != nil {
		if t, _ := call.session["type"].(string); t != "" {
			typ = t
		}
		var sm string
		sm, setModel = rtSessionModel(call.session, typ)
		if model == "" {
			model = sm
		}
	}
	if tok != nil {
		if model != "" && model != tok.Model && model != tok.Up {
			st.fail(core.ErrForbidden(core.CodePermissionDenied, "会话令牌不适用于该模型 (token is not valid for this model)"))
			return
		}
		model, typ = tok.Model, tok.Type
	}
	st.body = map[string]any{"model": model}
	if !st.resolveModel() {
		return
	}
	st.stream, st.log.Stream = true, true
	if tok != nil {
		st.restoreTokenAttribution(tok)
	}
	if call.session != nil && tok == nil {
		okGuard := st.applyInputGuardrails(func(fn func(string) string) {
			if mapped, n := convert.MapRealtimeClientTexts(map[string]any{"type": "session.update", "session": call.session}, fn); n > 0 {
				call.session, _ = mapped["session"].(map[string]any)
			}
		})
		if !okGuard {
			return
		}
	}
	if st.refuseRealtimeUnderToolGuard() {
		return
	}
	if !st.rateLimit() {
		return
	}
	a.rt.mu.Lock()
	full := a.rt.closing || (rc.MaxSessions > 0 && len(a.rt.sessions) >= rc.MaxSessions)
	a.rt.mu.Unlock()
	if full && *rc.MeterWebRTCCalls {
		e := core.NewError(http.StatusServiceUnavailable, core.CodeNoDeployment, "Realtime 会话数已达上限或网关正在关闭, 请稍后重试 (too many realtime sessions)")
		e.RetryAfter = 5 * time.Second
		st.fail(e)
		return
	}

	var (
		resp   *provider.RealtimeHTTPResponse
		served *core.Deployment
		upErr  *core.Error
	)
	filter := st.residencyFilter(func(d *core.Deployment) bool {
		return provider.RealtimeSupported(d) && (tok == nil || d.ID == tok.Dep)
	})
	req := st.routeRequest(filter)
	req.DisableFallbacks = tok != nil
	// A call is created once: an offer that reached a provider is not replayed against another deployment.
	zero := 0
	req.NumRetries = &zero
	lease, err := st.execute(req, func(ctx context.Context, dep *core.Deployment, upModel string) error {
		hr := provider.RealtimeHTTPRequest{Sub: rtCallsSub(translation), Accept: "application/sdp", Beta: r.Header.Get("Openai-Beta")}
		if tok != nil {
			// The ephemeral secret already carries the session configuration: the offer goes up alone.
			hr.Bearer, hr.Body, hr.ContentType = tok.EK, call.sdp, "application/sdp"
		} else {
			sess := map[string]any{"type": typ}
			for k, v := range call.session {
				if v != nil {
					sess[k] = v
				}
			}
			if setModel == nil {
				_, setModel = rtSessionModel(sess, typ)
			}
			setModel(sess, upModel)
			body, ct, eerr := encodeCallBody(call.sdp, sess)
			if eerr != nil {
				return core.ErrBadRequest("请求体无法序列化")
			}
			hr.Body, hr.ContentType = body, ct
		}
		rs, derr := a.upstream.RealtimeHTTP(ctx, dep, hr)
		if derr != nil {
			return derr
		}
		if rs.Status >= 400 {
			upErr = provider.ClassifyError(dep.Provider, rs.Status, rs.Header, rs.Body)
			if tok != nil {
				upErr.Message = strings.ReplaceAll(upErr.Message, tok.EK, "***")
			}
			return upErr
		}
		resp, served = rs, dep
		return nil
	})
	if err != nil {
		st.fail(core.AsError(err))
		return
	}
	st.lease = lease
	st.setRouteHeaders("MISS")
	callID := provider.RealtimeCallID(resp.Header.Get("Location"))

	var sess *rtSession
	if *rc.MeterWebRTCCalls {
		refuse := func(msg string) {
			if callID != "" {
				a.hangupCall(served, callID)
			}
			e := core.NewError(http.StatusServiceUnavailable, "service_unavailable_error", msg)
			e.Upstream = true
			st.fail(e)
		}
		if callID == "" {
			refuse("上游没有返回通话 ID, 网关无法对该通话计量, 已拒绝 (the provider returned no call id, so the call cannot be metered and was not started)")
			return
		}
		dctx, cancel := context.WithTimeout(r.Context(), rc.HandshakeTimeout.D())
		obs, derr := a.upstream.RealtimeDial(dctx, served, provider.RealtimeDialOptions{
			Sub:   rtObserverSub(translation),
			Query: "call_id=" + url.QueryEscape(callID), HandshakeTimeout: rc.HandshakeTimeout.D(), MaxMessageBytes: int64(rc.MaxMessageKB) << 10,
		})
		cancel()
		if derr != nil {
			a.log.Warn("realtime: could not join a WebRTC call to meter it; the call was hung up", "request_id", st.log.RequestID, "err", core.AsError(derr).Message)
			refuse("网关无法加入该通话进行计量, 通话未建立 (The proxy could not join this call to meter it, so the call was not started)")
			return
		}
		sess = a.newRealtimeSession(st, nil, obs, callID)
		if translation {
			sess.tr = newRTTranslationMeter(sess)
		}
		if !a.rt.add(sess, rc.MaxSessions) {
			e := core.NewError(http.StatusServiceUnavailable, core.CodeNoDeployment, "Realtime 会话数已达上限或网关正在关闭, 通话未建立 (too many realtime sessions)")
			e.RetryAfter = 5 * time.Second
			writeErr(w, r, e, st.format)
			sess.end(ws.CloseTryAgainLater, "too many sessions", e) // hangs the call up
			sess.finish()
			return
		}
	}

	h := w.Header()
	if loc := resp.Header.Get("Location"); loc != "" && callID != "" {
		h.Set("Location", "/v1/realtime/calls/"+callID) // the gateway's own route for the call
	}
	ct := resp.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/sdp"
	}
	setCostHeader(w, 0)
	st.ttft = time.Since(st.start)
	writeRaw(w, resp.Status, ct, resp.Body)
	if sess != nil {
		// The observer owns the request's lease, rate-limit slot and spend row from here on; it lives until
		// the call ends, independently of this HTTP exchange.
		go sess.run()
		return
	}
	st.log.RouteInfo = "realtime=call;metered=false"
	st.finish(core.Usage{}, 0, nil)
}

// hangupCall ends a WebRTC call at the provider (best effort, bounded).
func (a *App) hangupCall(dep *core.Deployment, callID string) {
	if dep == nil || callID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rs, err := a.upstream.RealtimeHTTP(ctx, dep, provider.RealtimeHTTPRequest{Sub: "/calls/" + url.PathEscape(callID) + "/hangup"})
	if err != nil {
		a.log.Warn("realtime: hangup failed", "call_id", callID, "err", core.AsError(err).Message)
	} else if rs.Status >= 400 && rs.Status != http.StatusNotFound {
		a.log.Warn("realtime: hangup refused by the provider", "call_id", callID, "status", rs.Status)
	}
}

// handleRealtimeHangup ends a call the gateway is observing. Only the key that created the call (or an admin)
// may end it; an unknown call id and someone else's call are the same 404.
func (a *App) handleRealtimeHangup(w http.ResponseWriter, r *http.Request) {
	id, aerr := a.authenticate(r)
	if aerr != nil {
		writeErr(w, r, aerr, core.FormatOpenAI)
		return
	}
	callID := r.PathValue("call_id")
	a.rt.mu.Lock()
	sess := a.rt.calls[callID]
	a.rt.mu.Unlock()
	if sess == nil || !(id.IsMaster || id.Role == core.RoleAdmin || (id.KeyHash != "" && id.KeyHash == sess.keyHash)) {
		writeErr(w, r, core.NewError(http.StatusNotFound, core.CodeNotFound, "通话不存在 (call not found)"), core.FormatOpenAI)
		return
	}
	sess.end(ws.CloseNormal, "hangup", nil)
	writeJSON(w, http.StatusOK, map[string]any{"id": callID, "object": "realtime.call", "status": "ended"})
}
