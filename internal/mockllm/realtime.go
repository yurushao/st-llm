package mockllm

import (
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"stllm/internal/ws"
)

// Fake of the OpenAI Realtime API: the WebSocket session (GET /v1/realtime?model=…, also the Azure spelling
// /openai/v1/realtime) and the HTTP routes around it (client_secrets, sessions, calls, hangup).
//
// The WebSocket side is a real RFC 6455 server (internal/ws): the handshake is verified (version, key), client
// frames must be masked (an unmasked one fails the connection with 1002), and the exchange is scripted:
//
//	connect                         -> session.created
//	session.update                  -> session.updated
//	conversation.item.create        -> conversation.item.added (the text is remembered)
//	input_audio_buffer.append       -> (bytes counted)  input_audio_buffer.commit -> …committed + a transcription
//	                                   completed event with token usage
//	response.create                 -> response.created, response.output_text.delta ("echo: <text>"), response.done
//	                                   with deterministic usage (text / audio / cached details)
//
// Markers inside the last user text select a behaviour for the next response:
//
//	__usage:in,out,audio_in,audio_out,cached,audio_cached__   exact usage numbers
//	__slow:<duration>__      wait before response.done
//	__abrupt__               drop the TCP connection without a close frame
//	__close:<code>__         close with that code
//	__big:<KiB>__            send one text message of that size first
//	__fragment__             send response.done split over three frames with a ping between them
//	__masked__               send a masked frame (a protocol violation for a server)
//	__nousage__              response.done without usage
//
// WebRTC: POST /realtime/calls answers 201 with an SDP answer and a Location naming the call; the call's event
// channel is then served on GET /realtime?call_id=… (the gateway's metering observer joins it). Lines in the
// SDP offer script the call: "a=mock:responses=<n>" (default 1) response.done events, "a=mock:end" the provider
// ends the call after them, "a=mock:nojoin" the event channel refuses the observer, "a=mock:drop" the event
// channel drops abruptly after the responses.

// RealtimeHandshake is what one realtime WebSocket upgrade looked like to the fake.
type RealtimeHandshake struct {
	Path, Query   string
	Authorization string // as sent (tests assert the gateway never forwards a client credential)
	APIKey        string // Azure api-key header
	Beta          string
	Subprotocols  []string
	Origin        string
}

type realtimeFake struct {
	mu         sync.Mutex
	seq        int
	handshakes []RealtimeHandshake
	secrets    map[string]map[string]any // ephemeral secret -> session it was minted for
	calls      map[string]*rtCall
	events     map[string][]string // client event types received, per session id
}

type rtCall struct {
	id        string
	script    string
	conn      *ws.Conn
	hangups   int
	authEK    bool // created with an ephemeral secret
	sessionJS string
}

func (s *Server) rtFake() *realtimeFake {
	s.rtOnce.Do(func() {
		s.rt = &realtimeFake{secrets: map[string]map[string]any{}, calls: map[string]*rtCall{}, events: map[string][]string{}}
	})
	return s.rt
}

// RealtimeHandshakes returns the realtime WebSocket upgrades seen so far.
func (s *Server) RealtimeHandshakes() []RealtimeHandshake {
	f := s.rtFake()
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]RealtimeHandshake(nil), f.handshakes...)
}

// RealtimeHangups reports how often a call was hung up through the API.
func (s *Server) RealtimeHangups(callID string) int {
	f := s.rtFake()
	f.mu.Lock()
	defer f.mu.Unlock()
	if c := f.calls[callID]; c != nil {
		return c.hangups
	}
	return 0
}

// RealtimeCalls lists the ids of the calls created so far.
func (s *Server) RealtimeCalls() []string {
	f := s.rtFake()
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, 0, len(f.calls))
	for id := range f.calls {
		out = append(out, id)
	}
	return out
}

func (f *realtimeFake) next(prefix string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seq++
	return prefix + strconv.Itoa(f.seq)
}

func (s *Server) registerRealtime(mux *http.ServeMux) {
	for _, base := range []string{"/v1", "", "/openai/v1"} {
		mux.HandleFunc("GET "+base+"/realtime", s.realtimeWS)
		mux.HandleFunc("POST "+base+"/realtime/client_secrets", s.realtimeSecret("client_secrets"))
		mux.HandleFunc("POST "+base+"/realtime/sessions", s.realtimeSecret("sessions"))
		mux.HandleFunc("POST "+base+"/realtime/transcription_sessions", s.realtimeSecret("transcription_sessions"))
		mux.HandleFunc("POST "+base+"/realtime/calls", s.realtimeCalls)
		mux.HandleFunc("POST "+base+"/realtime/calls/{id}/hangup", s.realtimeHangup)
	}
}

func (s *Server) rtCount(key, path string, body map[string]any) {
	s.mu.Lock()
	s.hits[key]++
	if body != nil {
		s.last[path] = body
	}
	s.mu.Unlock()
}

// realtimeSecret mints "ek_mock_<n>" for a session.
func (s *Server) realtimeSecret(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key := apiKey(r)
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(raw, &body)
		s.rtCount(key, "/realtime/"+kind, body)
		if failFor(w, key, false) {
			return
		}
		if key == "" || strings.HasPrefix(key, "ek_") {
			oaiErr(w, 401, "invalid_request_error", "invalid_api_key", "mock: a client secret can only be minted with an API key")
			return
		}
		f := s.rtFake()
		session := body
		if kind == "client_secrets" {
			session, _ = body["session"].(map[string]any)
			if _, hasTop := body["model"]; hasTop {
				oaiErr(w, 400, "invalid_request_error", "unknown_parameter", "mock: unknown parameter 'model' (it belongs in session)")
				return
			}
		}
		if session == nil {
			session = map[string]any{}
		}
		for k, v := range session { // the real API rejects explicit nulls at the top of the session
			if v == nil {
				oaiErr(w, 400, "invalid_request_error", "invalid_type", "mock: session."+k+" must not be null")
				return
			}
		}
		out := map[string]any{}
		for k, v := range session {
			out[k] = v
		}
		if _, ok := out["type"]; !ok {
			out["type"] = "realtime"
			if kind == "transcription_sessions" {
				out["type"] = "transcription"
			}
		}
		out["id"], out["object"] = f.next("sess_mock"), "realtime.session"
		ek := f.next("ek_mock_")
		exp := time.Now().Add(10 * time.Minute).Unix()
		f.mu.Lock()
		f.secrets[ek] = out
		f.mu.Unlock()
		if kind == "client_secrets" {
			writeJSON(w, 200, map[string]any{"value": ek, "expires_at": exp, "session": out})
			return
		}
		out["client_secret"] = map[string]any{"value": ek, "expires_at": exp}
		writeJSON(w, 200, out)
	}
}

var rtScriptRe = regexp.MustCompile(`a=mock:([a-z]+)(?:=(\d+))?`)

func (s *Server) realtimeCalls(w http.ResponseWriter, r *http.Request) {
	key := apiKey(r)
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	f := s.rtFake()
	sdp, sessionJS := string(raw), ""
	mt, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mt == "multipart/form-data" {
		sdp = ""
		mr := multipart.NewReader(strings.NewReader(string(raw)), params["boundary"])
		for {
			p, err := mr.NextPart()
			if err != nil {
				break
			}
			data, _ := io.ReadAll(p)
			switch p.FormName() {
			case "sdp":
				sdp = string(data)
			case "session":
				sessionJS = string(data)
			}
		}
	}
	s.rtCount(key, "/realtime/calls", map[string]any{"content_type": mt, "sdp": sdp, "session": sessionJS, "authorization": r.Header.Get("Authorization")})
	if failFor(w, key, false) {
		return
	}
	f.mu.Lock()
	_, isEK := f.secrets[key]
	f.mu.Unlock()
	switch {
	case key == "":
		oaiErr(w, 401, "invalid_request_error", "invalid_api_key", "mock: missing credential")
		return
	case strings.HasPrefix(key, "ek_") && !isEK:
		oaiErr(w, 401, "invalid_request_error", "invalid_api_key", "mock: unknown or expired client secret")
		return
	case !isEK && mt != "multipart/form-data":
		oaiErr(w, 400, "invalid_request_error", "invalid_content_type", "mock: with an API key the call must be a multipart form with sdp and session")
		return
	}
	if !strings.HasPrefix(strings.TrimSpace(sdp), "v=0") {
		oaiErr(w, 400, "invalid_request_error", "invalid_sdp", "mock: the offer is not SDP")
		return
	}
	id := f.next("rtc_mock")
	f.mu.Lock()
	f.calls[id] = &rtCall{id: id, script: sdp, authEK: isEK, sessionJS: sessionJS}
	f.mu.Unlock()
	w.Header().Set("Location", "/v1/realtime/calls/"+id)
	w.Header().Set("Content-Type", "application/sdp")
	w.WriteHeader(http.StatusCreated)
	_, _ = io.WriteString(w, "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=mock-answer "+id+"\r\nt=0 0\r\n")
}

func (s *Server) realtimeHangup(w http.ResponseWriter, r *http.Request) {
	key := apiKey(r)
	s.rtCount(key, "", nil)
	f := s.rtFake()
	f.mu.Lock()
	c := f.calls[r.PathValue("id")]
	var conn *ws.Conn
	if c != nil {
		c.hangups++
		conn = c.conn
	}
	f.mu.Unlock()
	if c == nil {
		oaiErr(w, 404, "invalid_request_error", "call_not_found", "mock: no such call")
		return
	}
	if conn != nil {
		_ = conn.WriteClose(ws.CloseNormal, "call ended")
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Server) realtimeWS(w http.ResponseWriter, r *http.Request) {
	key := apiKey(r)
	f := s.rtFake()
	hs := RealtimeHandshake{Path: r.URL.Path, Query: r.URL.RawQuery, Authorization: r.Header.Get("Authorization"),
		APIKey: r.Header.Get("Api-Key"), Beta: r.Header.Get("Openai-Beta"), Subprotocols: ws.Subprotocols(r), Origin: r.Header.Get("Origin")}
	f.mu.Lock()
	f.handshakes = append(f.handshakes, hs)
	_, isEK := f.secrets[key]
	f.mu.Unlock()
	s.rtCount(key, "", nil)
	if s.minLatency > 0 {
		time.Sleep(s.minLatency)
	}
	if failFor(w, key, false) {
		return
	}
	if key == "" || (strings.HasPrefix(key, "ek_") && !isEK) {
		oaiErr(w, 401, "invalid_request_error", "invalid_api_key", "mock: missing or unknown credential")
		return
	}
	q := r.URL.Query()
	var call *rtCall
	if id := q.Get("call_id"); id != "" {
		f.mu.Lock()
		call = f.calls[id]
		f.mu.Unlock()
		if call == nil || isEK || strings.Contains(call.script, "a=mock:nojoin") {
			oaiErr(w, 404, "invalid_request_error", "call_not_found", "mock: no such call for this credential")
			return
		}
	} else if q.Get("model") == "" && q.Get("intent") != "transcription" && !isEK {
		oaiErr(w, 400, "invalid_request_error", "missing_model", "mock: the model query parameter is required")
		return
	}
	sub := ""
	for _, p := range hs.Subprotocols {
		if p == "realtime" {
			sub = p
		}
	}
	conn, err := ws.Accept(w, r, ws.AcceptOptions{Subprotocol: sub, MaxMessageBytes: 32 << 20})
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetWriteTimeout(10 * time.Second)
	sessID := f.next("sess_mock")
	send := func(v map[string]any) error {
		if _, ok := v["event_id"]; !ok {
			v["event_id"] = f.next("event_mock")
		}
		b, _ := json.Marshal(v)
		return conn.WriteMessage(ws.OpText, b)
	}
	model := q.Get("model")
	_ = send(map[string]any{"type": "session.created", "session": map[string]any{"id": sessID, "object": "realtime.session", "type": "realtime", "model": model}})

	if call != nil {
		s.realtimeCallChannel(conn, call, send)
		return
	}
	var lastText string
	audioBytes := 0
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
			_ = send(map[string]any{"type": "error", "error": map[string]any{"type": "invalid_request_error", "code": "invalid_json", "message": "mock: not JSON"}})
			continue
		}
		typ, _ := ev["type"].(string)
		f.mu.Lock()
		if len(f.events[sessID]) < 4096 {
			f.events[sessID] = append(f.events[sessID], typ)
		}
		f.mu.Unlock()
		switch typ {
		case "session.update":
			sess, _ := ev["session"].(map[string]any)
			if sess == nil {
				sess = map[string]any{}
			}
			sess["id"] = sessID
			s.mu.Lock()
			s.last["/realtime:session.update"] = sess
			s.mu.Unlock()
			_ = send(map[string]any{"type": "session.updated", "session": sess})
		case "conversation.item.create":
			item, _ := ev["item"].(map[string]any)
			lastText = rtItemText(item)
			s.mu.Lock()
			s.last["/realtime:item"] = item
			s.mu.Unlock()
			_ = send(map[string]any{"type": "conversation.item.added", "item": item})
		case "input_audio_buffer.append":
			a, _ := ev["audio"].(string)
			audioBytes += len(a)
		case "input_audio_buffer.commit":
			_ = send(map[string]any{"type": "input_audio_buffer.committed", "item_id": f.next("item_mock")})
			_ = send(map[string]any{"type": "conversation.item.input_audio_transcription.completed", "transcript": "mock transcript",
				"usage": map[string]any{"type": "tokens", "total_tokens": audioBytes/100 + 3, "input_tokens": audioBytes / 100, "output_tokens": 3,
					"input_token_details": map[string]any{"audio_tokens": audioBytes / 100, "text_tokens": 0}}})
		case "response.create":
			if !s.realtimeRespond(conn, send, lastText, audioBytes) {
				return
			}
			audioBytes = 0
		default:
			// Everything else is accepted silently, like events the real API acknowledges without an answer.
		}
	}
}

func rtItemText(item map[string]any) string {
	var sb strings.Builder
	parts, _ := item["content"].([]any)
	for _, p := range parts {
		if m, ok := p.(map[string]any); ok {
			if t, ok := m["text"].(string); ok {
				sb.WriteString(t)
			}
		}
	}
	if o, ok := item["output"].(string); ok {
		sb.WriteString(o)
	}
	return sb.String()
}

var rtMarkerRe = regexp.MustCompile(`__([a-z]+)(?::([^_]+))?__`)

// rtUsage is the deterministic usage of a response to text with audioBytes of appended audio.
func rtUsage(text string, audioBytes int) map[string]any {
	textIn := int64(len([]rune(text))/4 + 1)
	audioIn := int64(audioBytes / 100)
	textOut, audioOut, cached, audioCached := int64(len([]rune(text))/4+2), int64(0), int64(0), int64(0)
	if m := regexp.MustCompile(`__usage:([0-9,]+)__`).FindStringSubmatch(text); m != nil {
		var n [6]int64
		for i, p := range strings.Split(m[1], ",") {
			if i < 6 {
				n[i], _ = strconv.ParseInt(p, 10, 64)
			}
		}
		// in, out, audio_in, audio_out, cached, audio_cached (in / out are totals)
		audioIn, audioOut, cached, audioCached = n[2], n[3], n[4], n[5]
		textIn, textOut = n[0]-audioIn, n[1]-audioOut
	}
	return map[string]any{
		"total_tokens": textIn + audioIn + textOut + audioOut, "input_tokens": textIn + audioIn, "output_tokens": textOut + audioOut,
		"input_token_details": map[string]any{"text_tokens": textIn, "audio_tokens": audioIn, "image_tokens": 0, "cached_tokens": cached,
			"cached_tokens_details": map[string]any{"text_tokens": cached - audioCached, "audio_tokens": audioCached, "image_tokens": 0}},
		"output_token_details": map[string]any{"text_tokens": textOut, "audio_tokens": audioOut},
	}
}

// realtimeRespond plays one response. It returns false when the connection was ended on purpose.
func (s *Server) realtimeRespond(conn *ws.Conn, send func(map[string]any) error, text string, audioBytes int) bool {
	f := s.rtFake()
	markers := map[string]string{}
	for _, m := range rtMarkerRe.FindAllStringSubmatch(text, -1) {
		markers[m[1]] = m[2]
	}
	respID := f.next("resp_mock")
	_ = send(map[string]any{"type": "response.created", "response": map[string]any{"id": respID, "object": "realtime.response", "status": "in_progress"}})
	if _, ok := markers["abrupt"]; ok {
		_ = conn.NetConn().Close()
		return false
	}
	if c, ok := markers["close"]; ok {
		code, _ := strconv.Atoi(c)
		_ = conn.WriteClose(code, "mock close")
		time.Sleep(50 * time.Millisecond)
		return false
	}
	if kb, ok := markers["big"]; ok {
		n, _ := strconv.Atoi(kb)
		_ = send(map[string]any{"type": "response.output_audio.delta", "response_id": respID, "delta": strings.Repeat("A", n<<10)})
	}
	if _, ok := markers["masked"]; ok {
		// A server must never mask: written raw, around the Conn.
		_, _ = conn.NetConn().Write(ws.AppendFrame(nil, ws.Frame{Fin: true, Opcode: ws.OpText, Masked: true, MaskKey: [4]byte{1, 2, 3, 4}, Payload: []byte(`{"type":"noop"}`)}))
		time.Sleep(100 * time.Millisecond)
		return false
	}
	_ = send(map[string]any{"type": "response.output_text.delta", "response_id": respID, "delta": "echo: " + text})
	if d, ok := markers["slow"]; ok {
		if dur, err := time.ParseDuration(d); err == nil {
			time.Sleep(dur)
		}
	}
	resp := map[string]any{"id": respID, "object": "realtime.response", "status": "completed",
		"output": []any{map[string]any{"type": "message", "role": "assistant", "content": []any{map[string]any{"type": "output_text", "text": "echo: " + text}}}}}
	if _, ok := markers["nousage"]; !ok {
		resp["usage"] = rtUsage(text, audioBytes)
	}
	done, _ := json.Marshal(map[string]any{"type": "response.done", "event_id": f.next("event_mock"), "response": resp})
	if _, ok := markers["fragment"]; ok {
		// One message over three frames with a ping in between, written raw (the Conn only writes whole frames).
		a, b := len(done)/3, 2*len(done)/3
		var buf []byte
		buf = ws.AppendFrame(buf, ws.Frame{Fin: false, Opcode: ws.OpText, Payload: done[:a]})
		buf = ws.AppendFrame(buf, ws.Frame{Fin: true, Opcode: ws.OpPing, Payload: []byte("mid")})
		buf = ws.AppendFrame(buf, ws.Frame{Fin: false, Opcode: ws.OpContinuation, Payload: done[a:b]})
		buf = ws.AppendFrame(buf, ws.Frame{Fin: true, Opcode: ws.OpContinuation, Payload: done[b:]})
		_, err := conn.NetConn().Write(buf)
		return err == nil
	}
	return conn.WriteMessage(ws.OpText, done) == nil
}

// realtimeCallChannel plays the event channel of a WebRTC call for an observer.
func (s *Server) realtimeCallChannel(conn *ws.Conn, call *rtCall, send func(map[string]any) error) {
	f := s.rtFake()
	f.mu.Lock()
	call.conn = conn
	f.mu.Unlock()
	script := map[string]int{"responses": 1}
	for _, m := range rtScriptRe.FindAllStringSubmatch(call.script, -1) {
		n, _ := strconv.Atoi(m[2])
		if m[2] == "" {
			n = 1
		}
		script[m[1]] = n
	}
	go func() {
		time.Sleep(20 * time.Millisecond)
		for i := 0; i < script["responses"]; i++ {
			id := f.next("resp_mock")
			_ = send(map[string]any{"type": "response.created", "response": map[string]any{"id": id}})
			_ = send(map[string]any{"type": "response.done", "response": map[string]any{"id": id, "status": "completed",
				"usage": rtUsage(fmt.Sprintf("__usage:%d,%d,%d,%d,0,0__", 120, 80, 100, 60), 0)}})
			time.Sleep(10 * time.Millisecond)
		}
		switch {
		case script["drop"] > 0:
			_ = conn.NetConn().Close()
		case script["end"] > 0:
			_ = conn.WriteClose(ws.CloseNormal, "call ended")
		}
	}()
	for { // an observer only listens; reading keeps control frames and the close handshake served
		if _, _, err := conn.ReadMessage(); err != nil {
			return
		}
	}
}
