package server

import (
	"encoding/base64"
	"math"
	"net/http"
	"strings"
	"testing"

	"stllm/internal/core"
	"stllm/internal/mockllm"
	"stllm/internal/ws"
)

const translationModels = realtimeModels + `
  - model_name: tr
    params: { model: openai/gpt-realtime-translate, api_base: %[1]s/v1, api_key: rt-key }
    model_info: { mode: realtime, input_cost_per_second: 0.0005, output_cost_per_second: 0.0001 }
  - model_name: tr-pricey
    params: { model: openai/gpt-realtime-translate, api_base: %[1]s/v1, api_key: rt-key }
    model_info: { mode: realtime, audio_input_cost_per_second: 1, currency: CNY }
`

var translationFrame = base64.StdEncoding.EncodeToString(make([]byte, 9600)) // 200 ms of 24 kHz PCM16 mono

func (c *rtClient) appendAudio(frames int) {
	c.t.Helper()
	for i := 0; i < frames; i++ {
		c.send(map[string]any{"type": "session.input_audio_buffer.append", "audio": translationFrame})
	}
}

func translationRows(h *harness, hash string) (rows []map[string]any, in, out, cost float64) {
	for _, row := range h.logs("api_key=" + hash) {
		ri, _ := row["route_info"].(string)
		if !strings.HasPrefix(ri, "realtime=translation;") {
			continue
		}
		rows = append(rows, row)
		for _, f := range strings.Split(ri, ";") {
			if v, ok := strings.CutPrefix(f, "input_seconds="); ok {
				in += parseF(v)
			}
			if v, ok := strings.CutPrefix(f, "output_seconds="); ok {
				out += parseF(v)
			}
		}
		cost += num(row["spend"])
	}
	return
}

func parseF(s string) float64 {
	var whole, frac, div float64 = 0, 0, 1
	seenDot := false
	for _, ch := range s {
		switch {
		case ch == '.':
			seenDot = true
		case ch >= '0' && ch <= '9' && !seenDot:
			whole = whole*10 + float64(ch-'0')
		case ch >= '0' && ch <= '9':
			div *= 10
			frac += float64(ch-'0') / div
		}
	}
	return whole + frac
}

// A translation session over WebSocket: relayed to the provider's /realtime/translations with the deployment's
// key, metered by the audio the client sent (no usage event exists) and billed per second in steps.
func TestRealtimeTranslationSessionIsBilledByAudioDuration(t *testing.T) {
	h := newHarnessWith(t, translationModels, "")
	key, hash := h.genKey(map[string]any{"models": []string{"tr"}})
	c, _, err := h.rtDial("/v1/realtime/translations?model=tr", key)
	if err != nil {
		t.Fatal(err)
	}
	c.next("session.created")
	c.send(map[string]any{"type": "session.update", "session": map[string]any{"audio": map[string]any{"output": map[string]any{"language": "fr"}}}})
	upd := c.next("session.updated")
	if lang := upd["session"].(map[string]any)["audio"].(map[string]any)["output"].(map[string]any)["language"]; lang != "fr" {
		t.Fatalf("language: %v", upd)
	}
	c.appendAudio(100) // 20 s of audio
	seen := 0
	for seen < 100 {
		ev := c.next("session.output_audio.delta")
		if ev["format"] != "pcm16" {
			t.Fatalf("delta: %v", ev)
		}
		seen++
	}
	c.send(map[string]any{"type": "session.close"})
	wantClose(t, c.closeErr(), ws.CloseNormal)

	hs := h.mock.RealtimeHandshakes()
	last := hs[len(hs)-1]
	if last.Path != "/v1/realtime/translations" || last.Query != "model=gpt-realtime-translate" || last.Authorization != "Bearer rt-key" {
		t.Fatalf("upstream handshake: %+v", last)
	}
	for _, typ := range h.mock.TranslationEvents() {
		if typ != "session.update" && typ != "session.input_audio_buffer.append" && typ != "session.close" {
			t.Fatalf("unexpected client event reached the provider: %s", typ)
		}
	}
	usd := h.app.cfg.Load().General.USDToCNY
	var rows []map[string]any
	var in, out, cost float64
	eventually(t, "translation spend rows", func() bool {
		rows, in, out, cost = translationRows(h, hash)
		return math.Abs(in-20) < 0.011
	})
	if len(rows) != 2 { // one at 15 s of audio, the rest when the session ended
		t.Fatalf("%d billed rows, want 2: %v", len(rows), rows)
	}
	if math.Abs(out-20) > 0.011 {
		t.Fatalf("output seconds %v", out)
	}
	if want := (20*0.0005 + 20*0.0001) * usd; math.Abs(cost-want) > 1e-6 {
		t.Fatalf("cost %v, want %v", cost, want)
	}
	for _, row := range rows {
		cb, _ := row["cost_breakdown"].(map[string]any)
		if cb == nil || math.Abs(num(cb["duration_cost"])-num(row["spend"])) > 1e-9 || row["session_id"] == "" {
			t.Fatalf("row: %v", row)
		}
	}
	eventually(t, "session row", func() bool {
		for _, row := range h.logs("api_key=" + hash) {
			if ri, _ := row["route_info"].(string); strings.HasPrefix(ri, "realtime=session;") {
				return true
			}
		}
		return false
	})
	eventually(t, "key spend", func() bool {
		r := h.do("GET", "/key/info?key="+key, masterKey, nil)
		info, _ := r.JSON(t)["info"].(map[string]any)
		return info != nil && math.Abs(num(info["spend"])-cost) < 1e-6
	})
}

func TestRealtimeTranslationTokensAreBoundToTheirEndpoint(t *testing.T) {
	h := newHarnessWith(t, translationModels, "")
	key, hash := h.genKey(map[string]any{"models": []string{"tr", "rt"}})
	french := map[string]any{"session": map[string]any{"model": "tr", "audio": map[string]any{"output": map[string]any{"language": "fr"}}}}

	if r := h.do("POST", "/v1/realtime/translations/client_secrets", "", french); r.Status != 401 {
		t.Fatalf("no key: %d", r.Status)
	}
	noAccess, _ := h.genKey(map[string]any{"models": []string{"rt"}})
	if r := h.do("POST", "/v1/realtime/translations/client_secrets", noAccess, french); r.Status != 403 && r.Status != 401 {
		t.Fatalf("a key without access to the model minted a translation token: %d %s", r.Status, r.Body)
	}
	r := h.do("POST", "/v1/realtime/translations/client_secrets", key, french)
	if r.Status != 200 {
		t.Fatalf("mint: %d %s", r.Status, r.Body)
	}
	doc := r.JSON(t)
	token, _ := doc["value"].(string)
	sess, _ := doc["session"].(map[string]any)
	if !strings.HasPrefix(token, rtTokenPrefix) || strings.Contains(string(r.Body), "ek_tr_mock") || sess["type"] != "translation" ||
		sess["audio"].(map[string]any)["output"].(map[string]any)["language"] != "fr" {
		t.Fatalf("mint answer: %s", r.Body)
	}
	up := h.mock.LastBody("/realtime/translations/client_secrets")
	if us := up["session"].(map[string]any); us["model"] != "gpt-realtime-translate" || us["type"] != "translation" {
		t.Fatalf("upstream body: %v", up)
	}
	// A translation session cannot be minted on the conversation route (and the answer names the right one).
	bad := h.do("POST", "/v1/realtime/client_secrets", key, map[string]any{"model": "tr", "session": map[string]any{"type": "translation", "model": "tr"}})
	if bad.Status != 400 || !strings.Contains(string(bad.Body), "translations endpoint") {
		t.Fatalf("translation on /client_secrets: %d %s", bad.Status, bad.Body)
	}
	// The translation token does not open a conversation call or session…
	wrong := h.do("POST", "/v1/realtime/calls", token, nil)
	if wrong.Status != 401 || !strings.Contains(string(wrong.Body), "not valid for this Realtime endpoint") {
		t.Fatalf("translation token on /realtime/calls: %d %s", wrong.Status, wrong.Body)
	}
	if _, resp, err := h.rtDial("/v1/realtime", "", func(d *ws.DialOptions) { d.Subprotocols = []string{"realtime", rtCredentialSub + token} }); err == nil || resp == nil || resp.StatusCode != 401 {
		t.Fatalf("translation token on /v1/realtime: %v %v", resp, err)
	}
	// …and a conversation token does not open a translation one.
	rt := h.do("POST", "/v1/realtime/client_secrets", key, map[string]any{"model": "rt", "session": map[string]any{"type": "realtime"}})
	rtTok, _ := rt.JSON(t)["value"].(string)
	if r := h.do("POST", "/v1/realtime/translations/calls", rtTok, "v=0\r\n", "Content-Type", "application/sdp"); r.Status != 401 {
		t.Fatalf("conversation token on translations/calls: %d %s", r.Status, r.Body)
	}
	if _, resp, err := h.rtDial("/v1/realtime/translations", "", func(d *ws.DialOptions) { d.Subprotocols = []string{rtCredentialSub + rtTok} }); err == nil || resp == nil || resp.StatusCode != 401 {
		t.Fatalf("conversation token on translations: %v %v", resp, err)
	}
	// A gateway key cannot create a translation call: the provider documents that route with a client secret only.
	if r := h.do("POST", "/v1/realtime/translations/calls", key, "v=0\r\n", "Content-Type", "application/sdp"); r.Status != 400 {
		t.Fatalf("gateway key on translations/calls: %d %s", r.Status, r.Body)
	}

	// The token works where it belongs: WebSocket (the provider sees ITS secret) …
	c, _, err := h.rtDial("/v1/realtime/translations", "", func(d *ws.DialOptions) { d.Subprotocols = []string{"realtime", rtCredentialSub + token} })
	if err != nil {
		t.Fatalf("dial with a translation token: %v", err)
	}
	c.next("session.created")
	hs := h.mock.RealtimeHandshakes()
	if got := hs[len(hs)-1]; !strings.HasPrefix(got.Authorization, "Bearer ek_tr_mock") || got.Path != "/v1/realtime/translations" {
		t.Fatalf("upstream handshake of a token session: %+v", got)
	}
	c.appendAudio(10)
	c.send(map[string]any{"type": "session.close"})
	wantClose(t, c.closeErr(), ws.CloseNormal)
	eventually(t, "token session billed to the minting key", func() bool {
		_, in, _, cost := translationRows(h, hash)
		return math.Abs(in-2) < 0.011 && cost > 0
	})

	// … and WebRTC: the offer goes up with the provider's secret, the observer joins the translation event
	// channel, and the call is billed by duration (never less than the model time the provider reported).
	call := h.do("POST", "/v1/realtime/translations/calls", token, "v=0\r\na=mock:end\r\n", "Content-Type", "application/sdp")
	if call.Status != 201 || !strings.HasPrefix(string(call.Body), "v=0") || !strings.HasPrefix(call.Header.Get("Location"), "/v1/realtime/calls/rtc_tr_mock") {
		t.Fatalf("translation call: %d %q %s", call.Status, call.Header.Get("Location"), call.Body)
	}
	if upc := h.mock.LastBody("/realtime/translations/calls"); !strings.HasPrefix(upc["authorization"].(string), "Bearer ek_tr_mock") {
		t.Fatalf("upstream call: %v", upc)
	}
	hs = h.mock.RealtimeHandshakes()
	if obs := hs[len(hs)-1]; obs.Path != "/v1/realtime/translations" || !strings.HasPrefix(obs.Query, "call_id=rtc_tr_mock") || obs.Authorization != "Bearer rt-key" {
		t.Fatalf("observer handshake: %+v", obs)
	}
	want := 2 + float64(mockllm.TranslationCallEvents)*0.2
	eventually(t, "the call billed", func() bool {
		_, in, _, _ := translationRows(h, hash)
		return in >= want-0.011 && in < want+2
	})
	eventually(t, "observer released", func() bool { return h.app.realtimeSessionCount() == 0 })
	// A call whose event channel refuses the observer is not started (and is hung up at the provider).
	refused := h.do("POST", "/v1/realtime/translations/calls", token, "v=0\r\na=mock:nojoin\r\n", "Content-Type", "application/sdp")
	if refused.Status != 503 {
		t.Fatalf("unobservable translation call: %d %s", refused.Status, refused.Body)
	}
}

func TestRealtimeTranslationBudgetAndGates(t *testing.T) {
	h := newHarnessWith(t, translationModels, "\nrealtime:\n  budget_check_interval: 1s\n")
	// 1 CNY per second of input audio: the first billed step (15 s) exhausts a budget of 10.
	key, _ := h.genKey(map[string]any{"models": []string{"tr-pricey"}, "max_budget": 10.0})
	c, _, err := h.rtDial("/v1/realtime/translations?model=tr-pricey", key)
	if err != nil {
		t.Fatal(err)
	}
	c.next("session.created")
	c.appendAudio(80) // 16 s
	ev := c.next("error")
	if e := ev["error"].(map[string]any); e["code"] != core.CodeBudgetExceeded {
		t.Fatalf("error event: %v", ev)
	}
	wantClose(t, c.closeErr(), ws.ClosePolicyViolation)
	if _, resp, err := h.rtDial("/v1/realtime/translations?model=tr-pricey", key); err == nil || resp == nil || resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("a session on an exhausted budget: %v %v", resp, err)
	}
	// Before the upgrade: no credential, no access to the model, a model that is not a realtime deployment.
	if _, resp, err := h.rtDial("/v1/realtime/translations?model=tr", ""); err == nil || resp == nil || resp.StatusCode != 401 {
		t.Fatalf("no credential: %v %v", resp, err)
	}
	other, _ := h.genKey(map[string]any{"models": []string{"rt"}})
	if _, resp, err := h.rtDial("/v1/realtime/translations?model=tr", other); err == nil || resp == nil || (resp.StatusCode != 403 && resp.StatusCode != 401) {
		t.Fatalf("no model access: %v %v", resp, err)
	}
	any, _ := h.genKey(nil)
	if _, resp, err := h.rtDial("/v1/realtime/translations?model=embed", any); err == nil || resp == nil || resp.StatusCode != 400 {
		t.Fatalf("an embedding model: %v %v", resp, err)
	}
}

func TestBase64FieldBytes(t *testing.T) {
	for in, want := range map[string]int64{
		`{"type":"x","audio":""}`:                    0,
		`{"type":"x","audio":"QQ=="}`:                1,
		`{"type":"x","audio":"QUI="}`:                2,
		`{"type":"x", "audio" : "QUJD"}`:             3,
		`{"audio":"` + translationFrame + `","a":1}`: 9600,
	} {
		if got, ok := base64FieldBytes([]byte(in), "audio"); !ok || got != want {
			t.Errorf("%.40s: %d %v, want %d", in, got, ok, want)
		}
	}
	for _, bad := range []string{`{}`, `{"audio":12}`, "{\"audio\":\"a" + string(rune(92)) + "n\"}", `{"audio":"QQ=A"}`, `{"audio":"QQ`, `{"audio":"Q==="}`} {
		if _, ok := base64FieldBytes([]byte(bad), "audio"); ok {
			t.Errorf("%s accepted", bad)
		}
	}
	if v, ok := jsonNumberField([]byte(`{"delta":"abc","elapsed_ms":1200,"x":1}`), "elapsed_ms"); !ok || v != 1200 {
		t.Fatalf("elapsed_ms: %v %v", v, ok)
	}
	// The key pattern inside a JSON string is escaped there and must not match.
	if _, ok := jsonNumberField([]byte(`{"delta":"say \"elapsed_ms\":99"}`), "elapsed_ms"); ok {
		t.Fatal("matched inside a string")
	}
}

func FuzzTranslationEventScan(f *testing.F) {
	f.Add([]byte(`{"type":"session.input_audio_buffer.append","audio":"QUJD"}`))
	f.Add([]byte(`{"type":"session.output_audio.delta","delta":"QUJD","sample_rate":24000,"channels":1,"elapsed_ms":200}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if n, ok := base64FieldBytes(data, "audio"); ok && (n < 0 || n > int64(len(data))) {
			t.Fatalf("decoded size %d out of range for %d input bytes", n, len(data))
		}
		_, _ = jsonNumberField(data, "elapsed_ms")
	})
}
