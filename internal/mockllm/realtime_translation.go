package mockllm

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"stllm/internal/ws"
)

// Fake of OpenAI's Realtime translation sessions (gpt-realtime-translate), written from the API reference as
// read on 2026-12-10 (developers.openai.com: /api/reference/resources/realtime/subresources/translations,
// translation-client-events, translation-server-events; guide: /api/docs/guides/realtime-translation):
//
//	POST /v1/realtime/translations/client_secrets   {"session": {"model", "audio": {"output": {"language"}}}, "expires_after"}
//	                                                -> {"value": "ek_…", "expires_at", "session": {"type": "translation", …}}
//	GET  /v1/realtime/translations?model=…          WebSocket
//	POST /v1/realtime/translations/calls            WebRTC: application/sdp with a client secret
//
// Client events: session.update (only audio.output.language / audio.input.transcription / noise_reduction),
// session.input_audio_buffer.append (base64 24 kHz PCM16 mono), session.close. Server events: session.created,
// session.updated, session.input_transcript.delta, session.output_transcript.delta, session.output_audio.delta
// (elapsed_ms advances in 200 ms steps), session.closed, error. No usage object exists in this protocol: the
// model is priced per minute of audio. Events of the conversational Realtime API (response.create,
// input_audio_buffer.append without the "session." prefix …) are answered with an error event, as the reference
// lists none of them.
//
// One output chunk is produced per 200 ms of input audio (9600 bytes): 200 ms of "translated" audio and one
// transcript word. The observer channel of a WebRTC call (?call_id=) plays TranslationCallEvents events of 200 ms.

// TranslationCallEvents is how many 200 ms steps the event channel of a translation call plays.
const TranslationCallEvents = 5

const trFrameBytes = 9600 // 200 ms of 24 kHz PCM16 mono

func (s *Server) registerRealtimeTranslation(mux *http.ServeMux) {
	for _, base := range []string{"/v1", "", "/openai/v1"} {
		mux.HandleFunc("GET "+base+"/realtime/translations", s.translationWS)
		mux.HandleFunc("POST "+base+"/realtime/translations/client_secrets", s.translationSecret)
		mux.HandleFunc("POST "+base+"/realtime/translations/calls", s.translationCalls)
	}
}

func (s *Server) translationSecret(w http.ResponseWriter, r *http.Request) {
	key := apiKey(r)
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	s.rtCount(key, "/realtime/translations/client_secrets", body)
	if failFor(w, key, false) {
		return
	}
	if key == "" || strings.HasPrefix(key, "ek_") {
		oaiErr(w, 401, "invalid_request_error", "invalid_api_key", "mock: client secrets are minted with an API key")
		return
	}
	if k := vendorOnly(body, "session", "expires_after"); k != "" {
		oaiErr(w, 400, "invalid_request_error", "unknown_parameter", "mock: unknown parameter "+k)
		return
	}
	session, _ := body["session"].(map[string]any)
	model, _ := session["model"].(string)
	if model == "" {
		oaiErr(w, 400, "invalid_request_error", "missing_required_parameter", "mock: session.model is required")
		return
	}
	if k := vendorOnly(session, "model", "audio", "type"); k != "" {
		oaiErr(w, 400, "invalid_request_error", "unknown_parameter", "mock: translation sessions have no session."+k)
		return
	}
	if t, present := session["type"]; present && t != "translation" {
		oaiErr(w, 400, "invalid_request_error", "invalid_value", "mock: this endpoint only mints translation sessions")
		return
	}
	f := s.rtFake()
	ek := f.next("ek_tr_mock")
	exp := time.Now().Add(10 * time.Minute).Unix()
	out := map[string]any{"id": f.next("sess_tr_mock"), "type": "translation", "model": model, "expires_at": exp}
	if audio, ok := session["audio"].(map[string]any); ok {
		out["audio"] = audio
	}
	f.mu.Lock()
	f.secrets[ek] = out
	f.mu.Unlock()
	writeJSON(w, 200, map[string]any{"value": ek, "expires_at": exp, "session": out})
}

func (s *Server) translationCalls(w http.ResponseWriter, r *http.Request) {
	key := apiKey(r)
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	f := s.rtFake()
	s.rtCount(key, "/realtime/translations/calls", map[string]any{"content_type": r.Header.Get("Content-Type"), "sdp": string(raw), "authorization": r.Header.Get("Authorization")})
	f.mu.Lock()
	sess, isEK := f.secrets[key]
	f.mu.Unlock()
	switch {
	case !isEK || sess["type"] != "translation":
		oaiErr(w, 401, "invalid_request_error", "invalid_api_key", "mock: a translation client secret is required")
		return
	case !strings.HasPrefix(r.Header.Get("Content-Type"), "application/sdp") || !strings.HasPrefix(strings.TrimSpace(string(raw)), "v=0"):
		oaiErr(w, 400, "invalid_request_error", "invalid_sdp", "mock: the body must be an SDP offer (application/sdp)")
		return
	}
	id := f.next("rtc_tr_mock")
	f.mu.Lock()
	f.calls[id] = &rtCall{id: id, script: string(raw), authEK: true}
	f.mu.Unlock()
	w.Header().Set("Location", "/v1/realtime/translations/calls/"+id)
	w.Header().Set("Content-Type", "application/sdp")
	w.WriteHeader(http.StatusCreated)
	_, _ = io.WriteString(w, "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=mock-translation-answer "+id+"\r\nt=0 0\r\n")
}

func (s *Server) translationWS(w http.ResponseWriter, r *http.Request) {
	key := apiKey(r)
	f := s.rtFake()
	hs := RealtimeHandshake{Path: r.URL.Path, Query: r.URL.RawQuery, Authorization: r.Header.Get("Authorization"),
		APIKey: r.Header.Get("Api-Key"), Beta: r.Header.Get("Openai-Beta"), Subprotocols: ws.Subprotocols(r), Origin: r.Header.Get("Origin")}
	f.mu.Lock()
	f.handshakes = append(f.handshakes, hs)
	secret, isEK := f.secrets[key]
	f.mu.Unlock()
	s.rtCount(key, "", nil)
	if failFor(w, key, false) {
		return
	}
	q := r.URL.Query()
	callID := q.Get("call_id")
	switch {
	case key == "" || (strings.HasPrefix(key, "ek_") && (!isEK || secret["type"] != "translation")):
		oaiErr(w, 401, "invalid_request_error", "invalid_api_key", "mock: missing or unknown credential")
		return
	case callID == "" && q.Get("model") == "":
		oaiErr(w, 400, "invalid_request_error", "missing_model", "mock: the model query parameter is required")
		return
	}
	var call *rtCall
	if callID != "" {
		f.mu.Lock()
		call = f.calls[callID]
		f.mu.Unlock()
		if call == nil || !strings.HasPrefix(callID, "rtc_tr_mock") {
			oaiErr(w, 404, "invalid_request_error", "call_not_found", "mock: no such translation call")
			return
		}
		if strings.Contains(call.script, "a=mock:nojoin") {
			oaiErr(w, 403, "invalid_request_error", "forbidden", "mock: the event channel refuses observers")
			return
		}
	}
	conn, err := ws.Accept(w, r, ws.AcceptOptions{MaxMessageBytes: 16 << 20})
	if err != nil {
		return
	}
	defer conn.Close()
	send := func(v map[string]any) error {
		b, _ := json.Marshal(v)
		return conn.WriteMessage(ws.OpText, b)
	}
	lang := "es"
	session := func() map[string]any {
		return map[string]any{"id": "sess_tr_ws", "type": "translation", "model": q.Get("model"), "expires_at": time.Now().Add(time.Hour).Unix(),
			"audio": map[string]any{"output": map[string]any{"language": lang}}}
	}
	_ = send(map[string]any{"type": "session.created", "event_id": "event_1", "session": session()})
	silence := base64.StdEncoding.EncodeToString(make([]byte, trFrameBytes))
	step := func(n int) {
		ms := n * 200
		_ = send(map[string]any{"type": "session.input_transcript.delta", "delta": " hear", "elapsed_ms": ms})
		_ = send(map[string]any{"type": "session.output_transcript.delta", "delta": " escuch", "elapsed_ms": ms})
		_ = send(map[string]any{"type": "session.output_audio.delta", "delta": silence, "sample_rate": 24000, "channels": 1, "format": "pcm16", "elapsed_ms": ms})
	}
	if call != nil { // observer of a WebRTC call: the media does not pass here, only the events
		f.mu.Lock()
		call.conn = conn
		f.mu.Unlock()
		go func() {
			time.Sleep(20 * time.Millisecond)
			for i := 1; i <= TranslationCallEvents; i++ {
				step(i)
				time.Sleep(5 * time.Millisecond)
			}
			if strings.Contains(call.script, "a=mock:end") {
				_ = send(map[string]any{"type": "session.closed", "event_id": "event_end"})
				_ = conn.WriteClose(ws.CloseNormal, "call ended")
			}
		}()
		for {
			if _, _, rerr := conn.ReadMessage(); rerr != nil {
				return
			}
		}
	}
	pending, frames := 0, 0
	for {
		op, data, rerr := conn.ReadMessage()
		if rerr != nil {
			return
		}
		if op != ws.OpText {
			continue
		}
		var ev map[string]any
		if json.Unmarshal(data, &ev) != nil {
			continue
		}
		typ, _ := ev["type"].(string)
		f.mu.Lock()
		f.events["translation"] = append(f.events["translation"], typ)
		f.mu.Unlock()
		switch typ {
		case "session.update":
			sess, _ := ev["session"].(map[string]any)
			if k := vendorOnly(sess, "audio"); k != "" {
				_ = send(map[string]any{"type": "error", "error": map[string]any{"type": "invalid_request_error", "code": "invalid_value",
					"message": "translation sessions cannot update session." + k, "param": "session." + k, "event_id": ev["event_id"]}})
				continue
			}
			if audio, ok := sess["audio"].(map[string]any); ok {
				if out, ok := audio["output"].(map[string]any); ok {
					if l, ok := out["language"].(string); ok {
						lang = l
					}
				}
			}
			_ = send(map[string]any{"type": "session.updated", "event_id": "event_2", "session": session()})
		case "session.input_audio_buffer.append":
			audio, _ := ev["audio"].(string)
			raw, derr := base64.StdEncoding.DecodeString(audio)
			if derr != nil {
				_ = send(map[string]any{"type": "error", "error": map[string]any{"type": "invalid_request_error", "code": "invalid_audio", "message": "audio is not base64", "param": "audio", "event_id": ev["event_id"]}})
				continue
			}
			pending += len(raw)
			for pending >= trFrameBytes {
				pending -= trFrameBytes
				frames++
				step(frames)
			}
		case "session.close":
			_ = send(map[string]any{"type": "session.closed", "event_id": "event_closed"})
			_ = conn.WriteClose(ws.CloseNormal, "")
			return
		default:
			_ = send(map[string]any{"type": "error", "error": map[string]any{"type": "invalid_request_error", "code": "invalid_event",
				"message": "Unknown event type for a translation session: " + typ, "param": nil, "event_id": ev["event_id"]}})
		}
	}
}

// TranslationEvents returns the client event types the translation WebSocket fake received.
func (s *Server) TranslationEvents() []string {
	f := s.rtFake()
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.events["translation"]...)
}
