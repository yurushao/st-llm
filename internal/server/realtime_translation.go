package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"stllm/internal/convert"
	"stllm/internal/core"
	"stllm/internal/observe"
)

// Realtime translation sessions (OpenAI gpt-realtime-translate; LiteLLM serves the same routes):
//
//	GET  /v1/realtime/translations?model=<model>     WebSocket session
//	POST /v1/realtime/translations/client_secrets    mint a session token for a browser / device
//	POST /v1/realtime/translations/calls             WebRTC: SDP offer with such a token
//
// They are realtime sessions in every respect the gateway enforces — the same handlers serve them
// (realtime.go: authentication, model access, budgets, rate limits, the session cap, origin policy, the router,
// sealed session tokens, key re-validation, shutdown) — and differ in three places:
//
//   - the provider routes are /realtime/translations… and the session type is "translation";
//   - a session token is bound to the kind of session it was minted for: a translation token is refused by
//     /v1/realtime and /v1/realtime/calls, and any other token by the translations routes (401);
//   - metering. The protocol has no usage event (the model is priced per minute of audio), so the gateway
//     measures the audio itself: the bytes a WebSocket client sends in session.input_audio_buffer.append
//     (24 kHz PCM16 mono, the only format the API accepts: 48,000 bytes per second) and the bytes of
//     session.output_audio.delta. A spend row is written for every rtTranslationBillStep of input audio and
//     when the session ends, priced with model_info.audio_input_cost_per_second /
//     audio_output_cost_per_second (LiteLLM: input_cost_per_second / output_cost_per_second), charged to the
//     caller's budgets as it happens — an exhausted budget ends the session like any realtime session.
//
// A WebRTC translation call (media does not pass through the gateway) is metered by the observer connection on
// the call's event channel: the input duration is the call's wall-clock duration (the media track is
// continuous), never less than the model time the provider reports in elapsed_ms; output audio is not visible
// to an observer and is not billed. A translation call needs a session token (the provider documents the calls
// route with a client secret only); a call the gateway cannot observe is refused, as for other realtime calls.
//
// Input guardrails have nothing to inspect in a translation session (it carries audio only).

const (
	rtTranslation        = "translation"
	rtTranslationSecrets = "translations/client_secrets"
	// rtTranslationBillStep: a spend row is written each time this much unbilled input audio has accumulated.
	rtTranslationBillStep = 15.0 // seconds
	// rtPCM16BytesPerSecond: 24 kHz, 16 bit, mono.
	rtPCM16BytesPerSecond = 48000.0
)

func (a *App) registerRealtimeTranslations(both func(method, path string, h http.HandlerFunc)) {
	both("GET", "/realtime/translations", func(w http.ResponseWriter, r *http.Request) { a.realtimeWS(w, r, true) })
	both("POST", "/realtime/translations/client_secrets", a.handleRealtimeSecret(rtTranslationSecrets))
	both("POST", "/realtime/translations/calls", func(w http.ResponseWriter, r *http.Request) { a.realtimeCalls(w, r, true) })
}

// rtNestedSession: routes whose body nests the session under "session" (the GA client_secrets routes).
func rtNestedSession(kind string) bool {
	return kind == "client_secrets" || kind == rtTranslationSecrets
}

func rtCallsSub(translation bool) string {
	if translation {
		return "/translations/calls"
	}
	return "/calls"
}

func rtObserverSub(translation bool) string {
	if translation {
		return "/translations"
	}
	return ""
}

// rtTokenWrongEndpoint refuses a session token presented to a route of the other session kind.
func rtTokenWrongEndpoint() *core.Error {
	return rtTokenInvalid("会话令牌不适用于该接口 (Token is not valid for this Realtime endpoint)")
}

// rtTranslationMeter measures the audio of one translation session and bills it by duration.
type rtTranslationMeter struct {
	s        *rtSession
	observer bool // a WebRTC call seen through its event channel: no client audio passes
	started  time.Time
	stop     chan struct{}
	once     sync.Once

	mu        sync.Mutex
	inBytes   int64
	outSecs   float64
	elapsedMs int64
	// reported: totals the provider itself gave in session.closed (not part of the documented protocol; honoured
	// when present, like LiteLLM does).
	reportedIn, reportedOut float64
	hasReported             bool
	billedIn, billedOut     float64
	warned                  bool
}

func newRTTranslationMeter(s *rtSession) *rtTranslationMeter {
	m := &rtTranslationMeter{s: s, observer: s.client == nil, started: time.Now(), stop: make(chan struct{})}
	if m.observer {
		// Nothing a call's observer receives is guaranteed to arrive regularly: bill on a clock.
		go func() {
			t := time.NewTicker(time.Duration(rtTranslationBillStep * float64(time.Second)))
			defer t.Stop()
			for {
				select {
				case <-m.stop:
					return
				case <-s.ended:
					return
				case <-t.C:
					m.bill(false)
				}
			}
		}()
	}
	return m
}

// base64FieldBytes returns the decoded size of the base64 string field key of a JSON event without decoding or
// copying it. ok is false when the field is absent or not a plain base64 string.
func base64FieldBytes(data []byte, key string) (int64, bool) {
	pat := []byte(`"` + key + `"`)
	i := bytes.Index(data, pat)
	if i < 0 {
		return 0, false
	}
	i += len(pat)
	for i < len(data) && (data[i] == ' ' || data[i] == '\t' || data[i] == '\n' || data[i] == '\r') {
		i++
	}
	if i >= len(data) || data[i] != ':' {
		return 0, false
	}
	i++
	for i < len(data) && (data[i] == ' ' || data[i] == '\t' || data[i] == '\n' || data[i] == '\r') {
		i++
	}
	if i >= len(data) || data[i] != '"' {
		return 0, false
	}
	i++
	start := i
	pad := 0
	for i < len(data) && data[i] != '"' {
		c := data[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '+', c == '/', c == '-', c == '_':
			if pad > 0 {
				return 0, false
			}
		case c == '=':
			pad++
		default:
			return 0, false // an escape or anything else: not a plain base64 payload
		}
		i++
	}
	if i >= len(data) || pad > 2 {
		return 0, false
	}
	n := int64(i-start) - int64(pad)
	return n * 3 / 4, true
}

// jsonNumberField reads a top-level-looking numeric field ("key": 123) by scanning; the pattern cannot occur
// inside a JSON string (its closing quote would be escaped there) or inside base64.
func jsonNumberField(data []byte, key string) (float64, bool) {
	pat := []byte(`"` + key + `":`)
	i := bytes.Index(data, pat)
	if i < 0 {
		return 0, false
	}
	i += len(pat)
	for i < len(data) && data[i] == ' ' {
		i++
	}
	j := i
	for j < len(data) && (data[j] >= '0' && data[j] <= '9' || data[j] == '.' || data[j] == '-' || data[j] == 'e' || data[j] == 'E' || data[j] == '+') {
		j++
	}
	v, err := strconv.ParseFloat(string(data[i:j]), 64)
	return v, err == nil
}

// client meters an event the client sent.
func (m *rtTranslationMeter) client(data []byte) {
	if convert.RealtimeEventType(data) != "session.input_audio_buffer.append" {
		return
	}
	n, ok := base64FieldBytes(data, "audio")
	if !ok {
		var ev struct {
			Audio []byte `json:"audio"` // encoding/json decodes base64 into []byte
		}
		if json.Unmarshal(data, &ev) != nil {
			return // the provider answers malformed events; nothing was accepted, nothing is billed
		}
		n = int64(len(ev.Audio))
	}
	m.mu.Lock()
	m.inBytes += n
	due := float64(m.inBytes)/rtPCM16BytesPerSecond-m.billedIn >= rtTranslationBillStep
	m.mu.Unlock()
	if due {
		m.bill(false)
	}
}

// upstream meters an event the provider sent.
func (m *rtTranslationMeter) upstream(data []byte) {
	typ := convert.RealtimeEventType(data)
	if ms, ok := jsonNumberField(data, "elapsed_ms"); ok && ms > 0 {
		m.mu.Lock()
		if int64(ms) > m.elapsedMs {
			m.elapsedMs = int64(ms)
		}
		m.mu.Unlock()
	}
	switch typ {
	case "session.output_audio.delta":
		n, ok := base64FieldBytes(data, "delta")
		if !ok {
			return
		}
		rate, channels := 24000.0, 1.0
		if v, ok := jsonNumberField(data, "sample_rate"); ok && v >= 8000 && v <= 192000 {
			rate = v
		}
		if v, ok := jsonNumberField(data, "channels"); ok && v >= 1 && v <= 8 {
			channels = v
		}
		m.mu.Lock()
		m.outSecs += float64(n) / (rate * channels * 2)
		m.mu.Unlock()
	case "session.closed":
		var ev struct {
			Usage *struct {
				InputSeconds  *float64 `json:"input_seconds"`
				OutputSeconds *float64 `json:"output_seconds"`
			} `json:"usage"`
		}
		if json.Unmarshal(data, &ev) == nil && ev.Usage != nil {
			m.mu.Lock()
			if ev.Usage.InputSeconds != nil && *ev.Usage.InputSeconds >= 0 {
				m.reportedIn, m.hasReported = *ev.Usage.InputSeconds, true
			}
			if ev.Usage.OutputSeconds != nil && *ev.Usage.OutputSeconds >= 0 {
				m.reportedOut, m.hasReported = *ev.Usage.OutputSeconds, true
			}
			m.mu.Unlock()
		}
	}
}

// totals returns the input and output seconds the session has used so far.
func (m *rtTranslationMeter) totals(final bool) (in, out float64) {
	in, out = float64(m.inBytes)/rtPCM16BytesPerSecond, m.outSecs
	if model := float64(m.elapsedMs) / 1000; model > in {
		in = model
	}
	if m.observer {
		if wall := time.Since(m.started).Seconds(); wall > in {
			in = wall
		}
	}
	if final && m.hasReported {
		// The provider's own totals win over the measurement, but never undo what was already charged.
		if m.reportedIn > 0 {
			in = m.reportedIn
		}
		if m.reportedOut > 0 {
			out = m.reportedOut
		}
	}
	return in, out
}

// bill writes a spend row for the audio not billed yet (final: whatever is left, however little).
func (m *rtTranslationMeter) bill(final bool) {
	m.mu.Lock()
	in, out := m.totals(final)
	dIn, dOut := in-m.billedIn, out-m.billedOut
	if dIn < 0 {
		dIn = 0
	}
	if dOut < 0 {
		dOut = 0
	}
	if (!final && dIn < rtTranslationBillStep) || (dIn <= 0 && dOut <= 0) {
		m.mu.Unlock()
		return
	}
	m.billedIn += dIn
	m.billedOut += dOut
	warn := !m.warned && m.s.dep.Pricing.AudioInputPerSecond <= 0 && m.s.dep.Pricing.AudioOutputPerSecond <= 0
	if warn {
		m.warned = true
	}
	m.mu.Unlock()
	if warn {
		m.s.a.log.Warn("realtime translation session on a deployment without a per-second audio price: usage is recorded at zero cost",
			"model", m.s.model, "deployment", m.s.dep.ID)
	}
	m.s.billDuration(dIn, dOut)
}

// flush bills what is left when the session ends.
func (m *rtTranslationMeter) flush() {
	m.once.Do(func() { close(m.stop) })
	m.bill(true)
}

// billDuration writes the spend row of a stretch of translated audio, charges the caller's budgets and
// re-checks them (the duration counterpart of rtSession.bill).
func (s *rtSession) billDuration(inSecs, outSecs float64) {
	u := core.Usage{InputSeconds: inSecs, OutputSeconds: outSecs}
	usd := s.cfg.General.USDToCNY
	cost := observe.Cost(s.dep.Pricing, u, usd)
	now := time.Now()
	row := s.row
	row.RequestID = newID("req-")
	row.EndTime = now
	row.StartTime = now.Add(-time.Duration(inSecs * float64(time.Second)))
	s.mu.Lock()
	s.cost += cost
	s.responses++
	s.mu.Unlock()
	row.Day = row.StartTime.In(s.a.loc).Format("2006-01-02")
	row.LatencyMs = row.EndTime.Sub(row.StartTime).Milliseconds()
	row.Status, row.HTTPStatus = "success", http.StatusOK
	row.Cost = cost
	row.CostBreakdown = costBreakdown(s.dep, u, cost, usd)
	row.RouteInfo = fmt.Sprintf("realtime=translation;input_seconds=%.2f;output_seconds=%.2f", inSecs, outSecs)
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
