package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"stllm/internal/auth"
	"stllm/internal/config"
	"stllm/internal/convert"
	"stllm/internal/core"
	"stllm/internal/guardrail"
	"stllm/internal/observe"
	"stllm/internal/ratelimit"
	"stllm/internal/router"
	"stllm/internal/ws"
)

// rtSession is one live realtime session: a proxied WebSocket (client <-> provider), or the gateway's observer
// connection on a WebRTC call (provider only; client is nil).
type rtSession struct {
	a   *App
	cfg *config.Config
	rc  config.Realtime

	id         *auth.Identity
	keyHash    string // hash of the key to re-validate ("" = nothing to re-validate: master key, external identity)
	clientIP   string
	model      string
	group      string
	dep        *core.Deployment
	upModel    string
	lease      *router.Lease
	ticket     ratelimit.Ticket
	guards     *guardrail.Set
	tg         *rtToolGuard        // tool_permission enforcement; nil when no such guardrail governs the caller
	tr         *rtTranslationMeter // duration metering of a translation session; nil for every other session
	row        core.SpendLog       // the session's own spend row (template of the response rows)
	callID     string              // WebRTC call under observation ("" for a proxied WebSocket)
	storeText  bool
	registered bool // guarded by realtimeState.mu

	client, up *ws.Conn
	last       atomic.Int64 // unix nanos of the last relayed message
	endOnce    sync.Once
	ended      chan struct{}

	mu        sync.Mutex
	endCode   int
	endReason string
	endErr    *core.Error // why the gateway ended the session (nil = a peer closed it)
	// providerEnded: the provider closed its side with a close handshake (for an observed call: the call is over).
	providerEnded bool
	total         core.Usage
	cost          float64
	responses     int
	sessionID     string               // the provider's session id (sess_…)
	started       map[string]time.Time // response id -> when response.created was seen
	userText      strings.Builder      // text the client sent since the last billed response (store_prompts only)
}

const (
	rtCloseTimeout        = 5 * time.Second // bound on writing a close frame
	rtMaxTrackedResponses = 64
	rtMaxLoggedText       = 64 << 10
)

// newRealtimeSession takes over a request that reached its upstream: the lease, the rate-limit ticket and the
// spend row now belong to the session, and st will not record anything itself.
func (a *App) newRealtimeSession(st *state, client, up *ws.Conn, callID string) *rtSession {
	s := &rtSession{
		a: a, cfg: st.cfg, rc: st.cfg.Realtime, id: st.id, clientIP: clientIP(st.r),
		model: st.model, group: st.group, dep: st.lease.Dep, upModel: st.lease.UpstreamModel,
		lease: st.lease, ticket: st.ticket, row: st.log, callID: callID,
		client: client, up: up, ended: make(chan struct{}), started: map[string]time.Time{},
	}
	s.storeText = st.cfg.General.StorePrompts && *st.cfg.Realtime.LogEvents
	s.guards = st.guards // the selection of the request that opened the session: key, team, policies (guardrail_request.go)
	if !st.gr.selected {
		s.guards = a.guard.Load().Select(st.id.Guardrails)
	}
	s.tg = newRTToolGuard(s, st.guards)
	s.row.ModelGroup, s.row.DeploymentID, s.row.Provider = st.lease.Group, s.dep.ID, s.dep.Provider
	s.row.UpstreamModel, s.row.Attempts, s.row.FallbackFrom = s.upModel, st.lease.Attempts, st.lease.FallbackFrom
	s.row.Stream = true
	s.row.SessionID = st.log.RequestID // response rows carry it too: the session view groups them
	if !st.id.IsMaster && st.id.KeyHash != "" {
		// Only a stored virtual key can be re-validated by hash (not a JWT / external identity).
		if _, err := a.auth.AuthenticateKeyHash(context.Background(), st.id.KeyHash, s.clientIP); err == nil {
			s.keyHash = st.id.KeyHash
		}
	}
	s.last.Store(time.Now().UnixNano())
	wt := s.rc.WriteTimeout.D()
	up.SetWriteTimeout(wt)
	if client != nil {
		client.SetWriteTimeout(wt)
	}
	// The request state is done: the session records itself.
	st.ticket, st.done = nil, true
	return s
}

// end closes the session once: the given close code goes to the client, the provider gets a normal close, and
// both connections are shut so the pumps return. cause is non-nil when the gateway (not a peer) ended it.
func (s *rtSession) end(code int, reason string, cause *core.Error) {
	s.endOnce.Do(func() {
		s.mu.Lock()
		s.endCode, s.endReason, s.endErr = code, reason, cause
		providerEnded := s.providerEnded
		s.mu.Unlock()
		close(s.ended)
		// A peer that stopped reading must not hold the shutdown of its session for a full write timeout.
		if wt := s.rc.WriteTimeout.D(); wt <= 0 || wt > rtCloseTimeout {
			s.up.SetWriteTimeout(rtCloseTimeout)
			if s.client != nil {
				s.client.SetWriteTimeout(rtCloseTimeout)
			}
		}
		if s.client != nil {
			_ = s.client.WriteClose(code, reason)
		}
		upCode := ws.CloseNormal
		if code == ws.CloseGoingAway {
			upCode = ws.CloseGoingAway
		}
		_ = s.up.WriteClose(upCode, "")
		if s.callID != "" && !providerEnded {
			// An observed call does not end because its observer leaves: unless the provider ended it, hang it
			// up — a call must not go on unmetered.
			s.a.hangupCall(s.dep, s.callID)
		}
		// Give the close frames a moment to leave (and the peers a chance to answer) before the sockets go away.
		time.AfterFunc(250*time.Millisecond, func() {
			if s.client != nil {
				_ = s.client.Close()
			}
			_ = s.up.Close()
		})
	})
}

// policyEnd ends the session because the caller may no longer use it (key revoked, budget exhausted): the
// client is told why in an "error" event, then closed with 1008.
func (s *rtSession) policyEnd(e *core.Error) {
	if s.client != nil {
		s.sendError(e, "")
	}
	s.end(ws.ClosePolicyViolation, e.Code, e)
}

// sendError writes an OpenAI realtime "error" event to the client.
func (s *rtSession) sendError(e *core.Error, eventID string) {
	typ := e.Type
	if typ == "" {
		typ = "invalid_request_error"
	}
	ev := map[string]any{"type": "error", "event_id": newID("event_"),
		"error": map[string]any{"type": typ, "code": e.Code, "message": e.Message, "param": nil, "event_id": nil}}
	if eventID != "" {
		ev["error"].(map[string]any)["event_id"] = eventID
	}
	if b, err := json.Marshal(ev); err == nil {
		_ = s.client.WriteMessage(ws.OpText, b)
	}
}

// run relays until the session ends, then records it. It blocks; the caller owns the goroutine.
func (s *rtSession) run() {
	var pumps sync.WaitGroup
	if s.client != nil {
		pumps.Add(1)
		go func() { defer pumps.Done(); s.pump(s.client, s.up, true) }()
	}
	pumps.Add(1)
	go func() { defer pumps.Done(); s.pump(s.up, s.client, false) }()
	s.supervise()
	pumps.Wait()
	s.finish()
}

// pump relays messages from src to dst (dst nil: observe only) until src ends.
func (s *rtSession) pump(src, dst *ws.Conn, fromClient bool) {
	for {
		op, data, err := src.ReadMessage()
		if err != nil {
			s.peerEnded(fromClient, err)
			return
		}
		s.last.Store(time.Now().UnixNano())
		if s.tg != nil { // tool_permission guardrails (realtime_toolguard.go); nil for every other caller
			var drop bool
			if fromClient {
				data, drop = s.tg.client(op, data)
			} else {
				data, drop = s.tg.upstream(op, data)
			}
			if drop {
				continue
			}
		}
		if op == ws.OpText && fromClient {
			var drop bool
			if data, drop = s.inspectClient(data); drop {
				continue
			}
			if s.tr != nil { // translation sessions are metered by the audio the client sends
				s.tr.client(data)
			}
		}
		var werr error
		if dst != nil {
			werr = dst.WriteMessage(op, data)
		}
		if op == ws.OpText && !fromClient {
			// Metered after it was passed on: the response that exhausts a budget is still delivered, and a
			// response the client never received (it is gone) was produced and is billed all the same.
			s.observeUpstream(data)
		}
		if werr != nil {
			select {
			case <-s.ended:
			default:
				if fromClient {
					e := core.NewError(http.StatusBadGateway, core.CodeUpstreamError, "上游连接中断或停止读取 (upstream connection lost)")
					e.Upstream, e.Provider, e.Cause = true, s.dep.Provider, werr
					s.end(ws.CloseInternalError, "upstream connection lost", e)
				} else {
					s.end(ws.CloseNormal, "", &core.Error{Status: 499, Code: core.CodeInvalidRequest, Message: "客户端已断开连接", Cause: werr})
				}
			}
			return
		}
	}
}

// peerEnded translates the way one side ended into the close of the other.
func (s *rtSession) peerEnded(fromClient bool, err error) {
	select {
	case <-s.ended:
		return // the session is already ending; this is its echo
	default:
	}
	var ce *ws.CloseError
	switch {
	case errors.As(err, &ce) && !ce.Local:
		if !fromClient { // a clean close from the provider: for an observed call, the call is over
			s.mu.Lock()
			s.providerEnded = true
			s.mu.Unlock()
		}
		// A close handshake: the other side sees the same code and reason.
		code := ce.Code
		if code == ws.CloseNoStatus || code == ws.CloseAbnormal {
			code = ws.CloseNormal
		}
		var cause *core.Error
		if !fromClient && code != ws.CloseNormal && code != ws.CloseGoingAway {
			cause = core.NewError(http.StatusBadGateway, core.CodeUpstreamError, fmt.Sprintf("上游关闭了会话 (close code %d)", ce.Code))
			cause.Upstream, cause.Provider = true, s.dep.Provider
		}
		s.end(code, ce.Reason, cause)
	case errors.As(err, &ce): // this side broke the protocol (too big, malformed); it was told so already
		if fromClient {
			s.end(ce.Code, ce.Reason, core.NewError(http.StatusBadRequest, core.CodeInvalidRequest, fmt.Sprintf("客户端违反了 WebSocket 协议或消息超过上限 (close code %d)", ce.Code)))
		} else {
			e := core.NewError(http.StatusBadGateway, core.CodeUpstreamError, fmt.Sprintf("上游违反了 WebSocket 协议或消息超过上限 (close code %d)", ce.Code))
			e.Upstream, e.Provider = true, s.dep.Provider
			code := ws.CloseInternalError
			if ce.Code == ws.CloseMessageTooBig {
				code = ws.CloseMessageTooBig
			}
			s.end(code, "upstream "+ce.Reason, e)
		}
	case fromClient:
		s.end(ws.CloseNormal, "", &core.Error{Status: 499, Code: core.CodeInvalidRequest, Message: "客户端已断开连接", Cause: err})
	default:
		e := core.NewError(http.StatusBadGateway, core.CodeUpstreamError, "上游连接意外中断 (upstream connection closed unexpectedly)")
		e.Upstream, e.Provider, e.Cause = true, s.dep.Provider, err
		s.end(ws.CloseInternalError, "upstream connection closed", e)
	}
}

// supervise enforces the time limits, keeps the connections alive and re-validates the caller until the
// session ends.
func (s *rtSession) supervise() {
	idle := s.rc.IdleTimeout.D()
	every := func(d time.Duration) (<-chan time.Time, func()) {
		if d <= 0 {
			return nil, func() {}
		}
		t := time.NewTicker(d)
		return t.C, t.Stop
	}
	idleC, stopIdle := every(min(max(idle/8, 50*time.Millisecond), 5*time.Second))
	if idle <= 0 {
		stopIdle()
		idleC = nil
	}
	pingC, stopPing := every(s.rc.PingInterval.D())
	checkC, stopCheck := every(s.rc.BudgetCheckInterval.D())
	defer stopIdle()
	defer stopPing()
	defer stopCheck()
	var maxC <-chan time.Time
	if d := s.rc.MaxSessionDuration.D(); d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		maxC = t.C
	}
	for {
		select {
		case <-s.ended:
			return
		case <-idleC:
			if time.Since(time.Unix(0, s.last.Load())) >= idle {
				s.end(ws.CloseGoingAway, "idle timeout", core.NewError(http.StatusRequestTimeout, "session_idle_timeout", "Realtime 会话空闲超时 (idle timeout)"))
			}
		case <-maxC:
			s.end(ws.CloseGoingAway, "maximum session duration reached", core.NewError(http.StatusRequestTimeout, "session_max_duration", "Realtime 会话达到最长时长 (maximum session duration reached)"))
		case <-pingC:
			// A failed ping is a failed write: the connection is closed by the write path and its pump ends the session.
			if s.client != nil {
				_ = s.client.WritePing(nil)
			}
			_ = s.up.WritePing(nil)
		case <-checkC:
			s.revalidate(true)
		}
	}
}

// revalidate checks that the caller may still use the session: the key (periodic checks only — it costs a key
// lookup) and every budget the session draws on. It ends the session when not.
func (s *rtSession) revalidate(withKey bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if withKey && s.keyHash != "" {
		fresh, err := s.a.auth.AuthenticateKeyHash(ctx, s.keyHash, s.clientIP)
		if err != nil {
			e := core.AsError(err)
			if e.Status >= 500 {
				return // the auth store is unavailable: not the caller's fault, checked again next round
			}
			s.policyEnd(e)
			return
		}
		// The fresh identity sees limits and spend as they are now (a lowered budget, spend from other requests).
		if err := s.a.auth.CheckBudget(ctx, fresh); err != nil {
			s.policyEnd(budgetError(err))
			return
		}
	}
	if err := s.a.auth.CheckBudget(ctx, s.id); err != nil {
		s.policyEnd(budgetError(err))
		return
	}
	if err := s.a.auth.CheckModelBudget(ctx, s.id, s.model, s.group); err != nil {
		s.policyEnd(budgetError(err))
	}
}

// inspectClient runs the input guardrails over the text of a client event. drop is true when the event was
// blocked (the client has been told); otherwise the event to forward is returned (rewritten when masked).
func (s *rtSession) inspectClient(data []byte) (out []byte, drop bool) {
	if !s.guards.HasInput() && !s.storeText {
		return data, false
	}
	switch convert.RealtimeEventType(data) {
	case "conversation.item.create", "session.update", "response.create", "transcription_session.update":
	default:
		return data, false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var ev map[string]any
	if dec.Decode(&ev) != nil || ev == nil {
		return data, false // not ours to judge: the provider answers malformed events
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var verdicts []guardrail.Verdict
	var seen []string
	mapped, n := convert.MapRealtimeClientTexts(ev, func(text string) string {
		res := text
		if s.guards.HasInput() {
			var v guardrail.Verdict
			res, v = s.guards.CheckInput(ctx, text)
			verdicts = append(verdicts, v)
		}
		seen = append(seen, res)
		return res
	})
	if n == 0 {
		return data, false
	}
	v := guardrail.MergeVerdicts(verdicts...)
	if v.Masked > 0 {
		s.a.metrics.GuardrailEvent("mask", "mask")
	}
	for _, h := range v.Hits {
		s.a.metrics.GuardrailEvent(h.Guardrail, "hit")
	}
	if v.Blocked {
		s.a.metrics.GuardrailEvent(v.Guardrail, "block")
		msg := v.Message
		if msg == "" {
			msg = "请求内容触发了内容安全策略, 已被拦截"
		}
		eventID, _ := ev["event_id"].(string)
		s.sendError(core.NewError(http.StatusBadRequest, core.CodeContentPolicy, msg), truncate(eventID, 128))
		return nil, true
	}
	if s.storeText && ev["type"] == "conversation.item.create" {
		s.mu.Lock()
		for _, t := range seen {
			if s.userText.Len() < rtMaxLoggedText {
				s.userText.WriteString(t)
				s.userText.WriteByte('\n')
			}
		}
		s.mu.Unlock()
	}
	if v.Masked > 0 {
		if b, err := json.Marshal(mapped); err == nil {
			return b, false
		}
	}
	return data, false
}

// observeUpstream meters the provider's events.
func (s *rtSession) observeUpstream(data []byte) {
	if s.tr != nil { // translation sessions carry no usage events: realtime_translation.go meters them
		s.tr.upstream(data)
	}
	switch convert.RealtimeEventType(data) {
	case "response.done":
		resp, ok := convert.ParseRealtimeResponseDone(data, s.storeText, rtMaxLoggedText)
		if ok {
			s.bill(resp.ID, resp.Usage, resp.HasUsage, resp.Text)
		}
	case "response.created":
		if id := streamEventID(data); id != "" {
			s.mu.Lock()
			if len(s.started) >= rtMaxTrackedResponses {
				clear(s.started)
			}
			s.started[id] = time.Now()
			s.mu.Unlock()
		}
	case "conversation.item.input_audio_transcription.completed":
		// Token-based transcription usage is billed at the deployment's rates. Duration-based usage (seconds)
		// has no price in model_info and is not billed.
		if u, _, ok := convert.ParseRealtimeTranscriptionUsage(data); ok {
			s.bill("", u, true, "")
		}
	case "session.created", "session.updated", "transcription_session.created":
		if id := convert.RealtimeSessionID(data); id != "" {
			s.mu.Lock()
			if s.sessionID == "" {
				s.sessionID = truncate(id, 128)
			}
			s.mu.Unlock()
		}
	}
}

// bill writes the spend row of one billed unit of the session (a response, or an input transcription), charges
// the caller's budgets and re-checks them.
func (s *rtSession) bill(respID string, u core.Usage, hasUsage bool, text string) {
	now := time.Now()
	usd := s.cfg.General.USDToCNY
	cost := 0.0
	if hasUsage {
		cost = observe.Cost(s.dep.Pricing, u, usd)
	}
	row := s.row
	row.RequestID = newID("req-")
	row.ResponseID = truncate(respID, maxResponseID)
	row.StartTime, row.EndTime = now, now
	s.mu.Lock()
	if t, ok := s.started[respID]; ok && respID != "" {
		row.StartTime = t
		delete(s.started, respID)
	}
	s.total.PromptTokens += u.PromptTokens
	s.total.CompletionTokens += u.CompletionTokens
	s.total.CacheReadTokens += u.CacheReadTokens
	s.total.AudioInputTokens += u.AudioInputTokens
	s.total.AudioOutputTokens += u.AudioOutputTokens
	s.total.AudioCacheReadTokens += u.AudioCacheReadTokens
	s.cost += cost
	s.responses++
	if s.storeText {
		max := s.cfg.General.MaxPromptLogKB << 10
		if b, err := json.Marshal(map[string]any{"model": s.model, "input_text": s.userText.String()}); err == nil {
			row.RequestBody = truncate(string(b), max)
		}
		row.ResponseBody = truncate(text, max)
		s.userText.Reset()
	}
	s.mu.Unlock()
	row.Day = row.StartTime.In(s.a.loc).Format("2006-01-02")
	row.LatencyMs = row.EndTime.Sub(row.StartTime).Milliseconds()
	row.Status, row.HTTPStatus = "success", http.StatusOK
	row.PromptTokens, row.CompletionTokens, row.CacheReadTokens, row.TotalTokens = u.PromptTokens, u.CompletionTokens, u.CacheReadTokens, u.Total()
	row.Cost = cost
	row.CostBreakdown = costBreakdown(s.dep, u, cost, usd)
	if !s.id.IsMaster {
		s.a.auth.AddSpend(s.id, cost)
	}
	row.SkipUserSpend = s.id.SkipUserSpend()
	row.Charges = s.id.Charges()
	s.a.metrics.ObserveRequest(&row)
	s.a.recorder.Record(&row)
	if cost > 0 {
		s.revalidate(false)
	}
}

// finish releases what the session held and writes its own row: no tokens and no cost (those are on the response
// rows, which carry this row's request id as their session id), the duration, how it ended, and a summary.
func (s *rtSession) finish() {
	if s.tr != nil {
		s.tr.flush() // bill what is left of a translation session before its own row is written
	}
	s.mu.Lock()
	total, cost, responses := s.total, s.cost, s.responses
	code, reason, cause := s.endCode, s.endReason, s.endErr
	sessionID := s.sessionID
	s.mu.Unlock()
	var lerr error
	if cause != nil && cause.Upstream {
		lerr = cause
	}
	s.lease.Done(total.Total(), lerr)
	if s.ticket != nil {
		s.ticket.Release(total.Total())
	}
	l := s.row
	l.EndTime = time.Now()
	l.Day = l.StartTime.In(s.a.loc).Format("2006-01-02")
	l.LatencyMs = l.EndTime.Sub(l.StartTime).Milliseconds()
	l.Status, l.HTTPStatus = "success", http.StatusSwitchingProtocols
	if s.callID != "" {
		l.HTTPStatus = http.StatusCreated
	}
	if cause != nil {
		l.Status = "failure"
		switch {
		case cause.Status == 499:
			l.Status = "cancelled"
		case cause.Code == core.CodeBudgetExceeded:
			l.Status = "blocked"
		}
		l.HTTPStatus, l.ErrorCode, l.ErrorMessage = cause.Status, cause.Code, truncate(cause.Message, 500)
	}
	kind := "session"
	if s.callID != "" {
		kind = "call"
	}
	// A compact summary of the session in the row's route-info column (free text nothing filters on).
	l.RouteInfo = truncate(fmt.Sprintf("realtime=%s;responses=%d;tokens=%d;audio_in=%d;audio_out=%d;cost=%.6f;close=%d;reason=%s;upstream_session=%s",
		kind, responses, total.Total(), total.AudioInputTokens, total.AudioOutputTokens, cost, code, strings.ReplaceAll(reason, ";", ","), sessionID), 250)
	l.SkipUserSpend = s.id.SkipUserSpend()
	s.a.metrics.InFlight(-1)
	s.a.metrics.ObserveRequest(&l)
	s.a.recorder.Record(&l)
	s.a.rt.remove(s)
}
