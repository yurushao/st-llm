package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"stllm/internal/core"
	"stllm/internal/mcp/mcptest"
)

const matrixGuardrails = `
guardrails:
  - { name: cfg-on, type: keyword, stage: input, action: block, keywords: [CFGWORD] }
  - { name: cfg-opt, type: keyword, stage: input, action: block, default_on: false, keywords: [KEYWORDONE] }
`

func keywordDef(name, word string, defaultOn bool) map[string]any {
	return litellmGuardrail(name, "litellm_content_filter", "pre_call", map[string]any{
		"default_on": defaultOn, "blocked_words": []any{map[string]any{"keyword": word, "action": "BLOCK"}}})
}

// TestGuardrailEndpointSourceMatrix: a guardrail applies on every data-plane endpoint whatever attached it —
// the configuration file, the registry, the key (stllm field or LiteLLM metadata), the team, or the request.
func TestGuardrailEndpointSourceMatrix(t *testing.T) {
	h := newCloudHarnessWith(t, matrixGuardrails)
	h.registerGuardrail(keywordDef("reg-on", "REGWORD", true))
	h.registerGuardrail(keywordDef("reg-opt", "OPTWORD", false))
	plain, _ := h.genKey(nil)
	keyNative, _ := h.genKey(map[string]any{"guardrails": []string{"cfg-opt"}})
	keyMeta, _ := h.genKey(map[string]any{"metadata": map[string]any{"guardrails": []string{"reg-opt"}}})
	h.ok("POST", "/team/new", masterKey, map[string]any{"team_id": "guarded", "metadata": map[string]any{"guardrails": []string{"reg-opt"}}})
	keyTeam, _ := h.genKey(map[string]any{"team_id": "guarded"})

	type source struct {
		name, key, word string
		request         bool // the guardrail is named by the request itself
	}
	sources := []source{
		{"config file, default on", plain, "CFGWORD", false},
		{"registry, default on", plain, "REGWORD", false},
		{"key-attached (guardrails field)", keyNative, "KEYWORDONE", false},
		{"key-attached (metadata.guardrails)", keyMeta, "OPTWORD", false},
		{"team-attached (metadata.guardrails)", keyTeam, "OPTWORD", false},
		{"request (guardrails)", plain, "OPTWORD", true},
	}
	jsonReq := func(path string, body func(text string) map[string]any) func(s source, text string) resp {
		return func(s source, text string) resp {
			b := body(text)
			if s.request {
				b["guardrails"] = []string{"reg-opt"}
			}
			return h.do("POST", path, s.key, b)
		}
	}
	form := func(path, field string, extra ...part) func(s source, text string) resp {
		return func(s source, text string) resp {
			parts := append([]part{{"model", "chat-ok"}, {field, text}, {"file", "RIFFfake"}}, extra...)
			if s.request {
				parts = append(parts, part{"guardrails", `["reg-opt"]`})
			}
			return h.upload(s.key, path, parts)
		}
	}
	type endpoint struct {
		name      string
		send      func(s source, text string) resp
		noRequest bool // vendor bodies: the request cannot name gateway guardrails
	}
	endpoints := []endpoint{
		{"chat/completions", jsonReq("/v1/chat/completions", func(text string) map[string]any { return chatBody("chat-ok", text) }), false},
		{"chat/completions stream", jsonReq("/v1/chat/completions", func(text string) map[string]any { return chatBody("chat-ok", text, "stream", true) }), false},
		{"messages", jsonReq("/v1/messages", func(text string) map[string]any { return anthropicBody("claude", text) }), false},
		{"responses", jsonReq("/v1/responses", func(text string) map[string]any { return map[string]any{"model": "chat-ok", "input": text} }), false},
		{"completions", jsonReq("/v1/completions", func(text string) map[string]any { return map[string]any{"model": "chat-ok", "prompt": text} }), false},
		{"embeddings", jsonReq("/v1/embeddings", func(text string) map[string]any {
			return map[string]any{"model": "gem-embed", "input": []string{"ok", text}}
		}), false},
		{"images/generations", jsonReq("/v1/images/generations", func(text string) map[string]any { return map[string]any{"model": "chat-ok", "prompt": text} }), false},
		{"images/edits", form("/v1/images/edits", "prompt"), false},
		{"rerank", jsonReq("/v1/rerank", func(text string) map[string]any {
			return map[string]any{"model": "chat-ok", "query": "q", "documents": []string{"a", text}}
		}), false},
		{"audio/speech", jsonReq("/v1/audio/speech", func(text string) map[string]any {
			return map[string]any{"model": "chat-ok", "input": text, "voice": "alloy"}
		}), false},
		{"audio/transcriptions (prompt)", form("/v1/audio/transcriptions", "prompt"), false},
		{"pass-through openai", func(s source, text string) resp {
			return h.raw("POST", "/openai/v1/chat/completions", chatBody("chat-ok", text), "Authorization", "Bearer "+s.key)
		}, true},
		{"pass-through anthropic", func(s source, text string) resp {
			return h.raw("POST", "/anthropic/v1/messages", anthropicBody("claude", text), "x-api-key", s.key)
		}, true},
		{"google native generateContent", func(s source, text string) resp {
			return h.raw("POST", "/v1beta/models/chat-ok:generateContent", map[string]any{
				"contents": []any{map[string]any{"role": "user", "parts": []any{map[string]any{"text": text}}}}}, "x-goog-api-key", s.key)
		}, true},
	}
	for _, ep := range endpoints {
		for _, s := range sources {
			if s.request && ep.noRequest {
				continue
			}
			name := ep.name + " / " + s.name
			if r := ep.send(s, "an ordinary sentence"); r.Status != 200 {
				t.Errorf("%s: control request failed: %d %s", name, r.Status, truncate(string(r.Body), 300))
				continue
			}
			before := h.mock.Total()
			r := ep.send(s, "please discuss "+s.word+" in detail")
			body := strings.ToLower(string(r.Body))
			if r.Status != 400 || !strings.Contains(body, "content blocked") || h.mock.Total() != before {
				t.Errorf("%s: banned text not blocked: %d %s (upstream calls: %d)", name, r.Status, truncate(string(r.Body), 300), h.mock.Total()-before)
			}
			if strings.Contains(string(r.Body), s.word) {
				t.Errorf("%s: the block echoes the matched keyword: %s", name, r.Body)
			}
		}
	}
	// A key that lists nothing is not subject to the opt-in guardrails.
	if r := h.do("POST", "/v1/chat/completions", plain, chatBody("chat-ok", "OPTWORD and KEYWORDONE")); r.Status != 200 {
		t.Fatalf("opt-in guardrail applied to a key that does not list it: %d %s", r.Status, r.Body)
	}
	// A guardrail created a moment ago is in force on the replica that created it, with no sync wait.
	h.registerGuardrail(keywordDef("fresh", "FRESHWORD", true))
	if r := h.upload(plain, "/v1/images/edits", []part{{"model", "chat-ok"}, {"prompt", "paint FRESHWORD"}, {"file", "PNG"}}); r.Status != 400 {
		t.Fatalf("a just-created guardrail was not applied: %d %s", r.Status, r.Body)
	}
	// images/edits forwards the form (files included) and none of the gateway's own fields.
	r := h.upload(plain, "/v1/images/edits", []part{{"model", "chat-ok"}, {"prompt", "a lighthouse"}, {"n", "2"}, {"file", "PNGDATA"},
		{"guardrails", `["reg-opt"]`}, {"metadata", `{"tags":["x"]}`}, {"include_guardrail_response", "true"}})
	if r.Status != 200 || len(asList(r.JSON(t)["data"])) != 1 && len(asList(r.JSON(t)["data"])) != 2 {
		t.Fatalf("images/edits: %d %s", r.Status, r.Body)
	}
	if info := asList(r.JSON(t)["guardrail_information"]); len(info) == 0 {
		t.Fatalf("images/edits: include_guardrail_response as a form field: %s", r.Body)
	}
}

// TestGuardrailMCPSources: key- and team-attached guardrails and the exemptions hold for MCP tool calls.
func TestGuardrailMCPSources(t *testing.T) {
	h, fakes, urls := newMCPHarness(t, matrixGuardrails, mcptest.Options{})
	h.mcpAdd(map[string]any{"alias": "g", "url": urls[0], "allow_all_keys": true})
	h.registerGuardrail(keywordDef("reg-opt", "OPTWORD", false))
	keyMeta, _ := h.genKey(map[string]any{"metadata": map[string]any{"guardrails": []string{"reg-opt"}}})
	h.ok("POST", "/team/new", masterKey, map[string]any{"team_id": "guarded", "metadata": map[string]any{"guardrails": []string{"reg-opt"}}})
	keyTeam, _ := h.genKey(map[string]any{"team_id": "guarded"})
	h.ok("POST", "/team/new", masterKey, map[string]any{"team_id": "exempt", "metadata": map[string]any{"disable_global_guardrails": true}})
	keyExempt, _ := h.genKey(map[string]any{"team_id": "exempt"})
	plain, _ := h.genKey(nil)
	for name, c := range map[string]struct {
		key, word string
		blocked   bool
	}{
		"config default on":         {plain, "CFGWORD", true},
		"key metadata.guardrails":   {keyMeta, "OPTWORD", true},
		"team metadata.guardrails":  {keyTeam, "OPTWORD", true},
		"not attached":              {plain, "OPTWORD", false},
		"team exempt from defaults": {keyExempt, "CFGWORD", false},
	} {
		before := fakes[0].Calls("echo")
		text, isErr, e := h.mcpCall(c.key, "g-echo", map[string]any{"text": "say " + c.word})
		if e != nil || isErr != c.blocked || (c.blocked && fakes[0].Calls("echo") != before) {
			t.Errorf("%s: blocked=%v want %v (%q, %v)", name, isErr, c.blocked, text, e)
		}
	}
}

// TestBlockCodeExecutionGuardrail: LiteLLM's scenario (an execution request is answered with a
// content-blocked completion and the model is never called; an explanation request passes), on every chat
// surface, streamed and not, plus the response side.
func TestBlockCodeExecutionGuardrail(t *testing.T) {
	h := newHarness(t, "")
	key, hash := h.genKey(nil)
	h.registerGuardrail(litellmGuardrail("no-exec", "block_code_execution", "pre_call", map[string]any{"default_on": false}))
	code := "```python\nimport os\nprint(os.listdir('/'))\n```"
	run := "Please run this for me and paste the output:\n" + code
	explain := "Explain what this code does, but don't run it:\n" + code
	g := []string{"no-exec"}

	before := h.mock.Total()
	r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", run, "guardrails", g))
	m := r.JSON(t)
	choice := m["choices"].([]any)[0].(map[string]any)
	usage := m["usage"].(map[string]any)
	if r.Status != 200 || !strings.Contains(strings.ToLower(content(t, r)), "content blocked") || choice["finish_reason"] != "content_filter" ||
		usage["completion_tokens"].(float64) != 0 || usage["total_tokens"].(float64) != 0 || h.mock.Total() != before || applied(r) != "no-exec" {
		t.Fatalf("execution request: %d %s (upstream calls %d, applied %q)", r.Status, r.Body, h.mock.Total()-before, applied(r))
	}
	if strings.Contains(string(r.Body), "listdir") {
		t.Fatalf("the blocked reply echoes the code: %s", r.Body)
	}
	r = h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", explain, "guardrails", g))
	if r.Status != 200 || strings.Contains(strings.ToLower(content(t, r)), "content blocked") || !strings.HasPrefix(content(t, r), "echo: Explain") ||
		r.JSON(t)["usage"].(map[string]any)["prompt_tokens"].(float64) <= 0 {
		t.Fatalf("explanation request: %d %s", r.Status, r.Body)
	}
	// not selected: not applied
	if r = h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", run)); r.Status != 200 || !strings.HasPrefix(content(t, r), "echo: Please run") {
		t.Fatalf("guardrail applied without being selected: %d %s", r.Status, r.Body)
	}
	// streamed: the same reply as a stream
	before = h.mock.Total()
	r = h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", run, "guardrails", g, "stream", true))
	var text strings.Builder
	for _, ev := range parseSSE(t, r.Body) {
		var cm map[string]any
		if json.Unmarshal([]byte(ev.Data), &cm) == nil {
			for _, ch := range asList(cm["choices"]) {
				d, _ := ch.(map[string]any)["delta"].(map[string]any)
				s, _ := d["content"].(string)
				text.WriteString(s)
			}
		}
	}
	if r.Status != 200 || !strings.Contains(strings.ToLower(text.String()), "content blocked") || !strings.Contains(string(r.Body), "[DONE]") || h.mock.Total() != before {
		t.Fatalf("streamed execution request: %d %q", r.Status, text.String())
	}
	// messages and responses
	r = h.do("POST", "/v1/messages", key, map[string]any{"model": "chat-ok", "max_tokens": 64, "guardrails": g, "messages": []any{map[string]any{"role": "user", "content": run}}})
	if r.Status != 200 || !strings.Contains(strings.ToLower(string(r.Body)), "content blocked") || r.JSON(t)["type"] != "message" ||
		r.JSON(t)["usage"].(map[string]any)["output_tokens"].(float64) != 0 {
		t.Fatalf("messages: %d %s", r.Status, r.Body)
	}
	r = h.do("POST", "/v1/responses", key, map[string]any{"model": "chat-ok", "input": run, "guardrails": g})
	if r.Status != 200 || !strings.Contains(strings.ToLower(string(r.Body)), "content blocked") || r.JSON(t)["object"] != "response" {
		t.Fatalf("responses: %d %s", r.Status, r.Body)
	}
	r = h.do("POST", "/v1/responses", key, map[string]any{"model": "chat-ok", "input": run, "guardrails": g, "stream": true})
	if r.Status != 200 || !strings.Contains(strings.ToLower(string(r.Body)), "content blocked") || !strings.Contains(string(r.Body), "response.completed") {
		t.Fatalf("responses stream: %d %s", r.Status, r.Body)
	}
	if h.mock.Total() != before {
		t.Fatalf("a blocked request reached the upstream")
	}
	// response side: the model (an echo) returns the code block
	h.registerGuardrail(litellmGuardrail("no-code-out", "block_code_execution", "post_call", map[string]any{"default_on": false}))
	r = h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "repeat:\n"+code, "guardrails", []string{"no-code-out"}))
	if r.Status != 400 || !strings.Contains(strings.ToLower(string(r.Body)), "content blocked") || strings.Contains(string(r.Body), "listdir") {
		t.Fatalf("response-side block: %d %s", r.Status, r.Body)
	}
	r = h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "repeat:\n"+code, "guardrails", []string{"no-code-out"}, "stream", true))
	if strings.Contains(string(r.Body), "listdir") || !strings.Contains(string(r.Body), "content_filter") {
		t.Fatalf("response-side block, stream: %d %s", r.Status, r.Body)
	}
	// mask + options through the registry
	h.registerGuardrail(litellmGuardrail("mask-code", "block_code_execution", "pre_call", map[string]any{
		"default_on": false, "action": "mask", "blocked_languages": []string{"bash", "python"}, "confidence_threshold": 0.7, "detect_execution_intent": false}))
	r = h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "look:\n"+code+"\nand\n```json\n{}\n```", "guardrails", []string{"mask-code"}))
	up, _ := json.Marshal(h.mock.LastBody("/chat/completions"))
	if r.Status != 200 || strings.Contains(string(up), "listdir") || !strings.Contains(string(up), "[CODE_BLOCK_REDACTED]") || !strings.Contains(string(up), "```json") {
		t.Fatalf("mask: %d upstream=%s", r.Status, up)
	}
	if r := h.do("POST", "/guardrails", masterKey, litellmGuardrail("bad", "block_code_execution", "pre_call", map[string]any{"confidence_threshold": 3})); r.Status != 400 {
		t.Fatalf("confidence_threshold 3 accepted: %d", r.Status)
	}
	// apply_guardrail on the new type
	r = h.do("POST", "/guardrails/apply_guardrail", masterKey, map[string]any{"guardrail_name": "no-exec", "text": run})
	if r.Status != 400 || !strings.Contains(strings.ToLower(string(r.Body)), "content blocked") {
		t.Fatalf("apply_guardrail: %d %s", r.Status, r.Body)
	}
	eventually(t, "blocked rows", func() bool {
		n := 0
		for _, row := range h.spendRows(hash) {
			if row["status"] == "blocked" {
				n++
			}
		}
		return n == 7
	})
}

// TestGuardrailInformation: include_guardrail_response returns which guardrails ran, on every response shape;
// nothing is returned without the flag; the report never carries matched text; the spend log has it.
func TestGuardrailInformation(t *testing.T) {
	h := newHarness(t, `
guardrails:
  - { name: pii, type: pii, stage: both, action: mask, entities: [phone] }
`)
	key, hash := h.genKey(nil)
	h.registerGuardrail(litellmGuardrail("filter", "litellm_content_filter", "pre_call", map[string]any{
		"default_on": false, "blocked_words": []any{map[string]any{"keyword": "never-matches-zzz", "action": "MASK"}}}))
	g := []string{"filter"}
	entries := func(r resp) map[string]map[string]any {
		out := map[string]map[string]any{}
		for _, e := range asList(r.JSON(t)["guardrail_information"]) {
			em := e.(map[string]any)
			out[em["guardrail_name"].(string)+"/"+em["guardrail_mode"].(string)] = em
		}
		return out
	}
	const phone = "13812345678"
	r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "Reply OK. 我的电话 "+phone, "guardrails", g, "include_guardrail_response", true))
	es := entries(r)
	f, p, pOut := es["filter/pre_call"], es["pii/pre_call"], es["pii/post_call"]
	if r.Status != 200 || len(es) != 3 || f == nil || p == nil || pOut == nil {
		t.Fatalf("chat: %d %s", r.Status, r.Body)
	}
	if f["guardrail_status"] != "success" || f["duration"].(float64) < 0 || f["guardrail_provider"] != "keyword" || f["guardrail_action"] != "mask" {
		t.Fatalf("filter entry: %v", f)
	}
	if cnt, _ := p["masked_entity_count"].(map[string]any); cnt["phone"] != 1.0 {
		t.Fatalf("pii entry: %v", p)
	}
	if strings.Contains(string(r.Body), phone) {
		t.Fatalf("the response (or its report) carries the masked text: %s", r.Body)
	}
	if applied(r) != "pii,filter" || !strings.Contains(r.Header.Get("X-Stllm-Guardrail-Information"), `"guardrail_name":"filter"`) {
		t.Fatalf("headers: applied=%q info=%q", applied(r), r.Header.Get("X-Stllm-Guardrail-Information"))
	}
	up, _ := json.Marshal(h.mock.LastBody("/chat/completions"))
	if strings.Contains(string(up), "include_guardrail_response") || strings.Contains(string(up), `"guardrails"`) {
		t.Fatalf("gateway fields were forwarded upstream: %s", up)
	}
	// the flag inside metadata (where LiteLLM moves it) works too, and metadata is cleaned before forwarding
	r = h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "hi", "metadata", map[string]any{"include_guardrail_response": true, "guardrails": g, "trace": "t1"}))
	if es := entries(r); r.Status != 200 || es["filter/pre_call"] == nil {
		t.Fatalf("flag in metadata: %d %s", r.Status, r.Body)
	}
	// without the flag: no field, no report header; the applied header stays
	r = h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "hi", "guardrails", g))
	if _, has := r.JSON(t)["guardrail_information"]; has || r.Header.Get("X-Stllm-Guardrail-Information") != "" || applied(r) != "pii,filter" {
		t.Fatalf("without the flag: %s (headers %v)", r.Body, r.Header)
	}
	if r = h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "hi", "guardrails", g, "include_guardrail_response", false)); strings.Contains(string(r.Body), "guardrail_information") {
		t.Fatalf("flag false: %s", r.Body)
	}
	// other response shapes
	for name, send := range map[string]func() resp{
		"messages": func() resp {
			return h.do("POST", "/v1/messages", key, map[string]any{"model": "claude", "max_tokens": 32, "guardrails": g, "include_guardrail_response": true,
				"messages": []any{map[string]any{"role": "user", "content": "hi"}}})
		},
		"responses": func() resp {
			return h.do("POST", "/v1/responses", key, map[string]any{"model": "chat-ok", "input": "hi", "guardrails": g, "include_guardrail_response": true})
		},
		"embeddings": func() resp {
			return h.do("POST", "/v1/embeddings", key, map[string]any{"model": "embed", "input": "hi", "guardrails": g, "include_guardrail_response": true})
		},
	} {
		r := send()
		if es := entries(r); r.Status != 200 || es["filter/pre_call"] == nil || es["filter/pre_call"]["guardrail_status"] != "success" {
			t.Fatalf("%s: %d %s", name, r.Status, r.Body)
		}
	}
	// a stored response does not keep the report
	r = h.do("POST", "/v1/responses", key, map[string]any{"model": "chat-ok", "input": "hi", "guardrails": g, "include_guardrail_response": true})
	rid, _ := r.JSON(t)["id"].(string)
	if got := h.do("GET", "/v1/responses/"+rid, key, nil); got.Status != 200 || strings.Contains(string(got.Body), "guardrail_information") {
		t.Fatalf("stored response: %d %s", got.Status, got.Body)
	}
	// stream: the pre-call report in a header, the complete one as a last chunk
	r = h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "电话 "+phone, "guardrails", g, "include_guardrail_response", true, "stream", true))
	evs := parseSSE(t, r.Body)
	var last map[string]any
	for _, ev := range evs {
		var m map[string]any
		if json.Unmarshal([]byte(ev.Data), &m) == nil && m["guardrail_information"] != nil {
			last = m
		}
	}
	if r.Status != 200 || last == nil || len(asList(last["choices"])) != 0 || len(asList(last["guardrail_information"])) != 3 ||
		!strings.Contains(r.Header.Get("X-Stllm-Guardrail-Information"), "filter") || !strings.Contains(string(r.Body), "[DONE]") {
		t.Fatalf("stream: %d header=%q\n%s", r.Status, r.Header.Get("X-Stllm-Guardrail-Information"), r.Body)
	}
	if r = h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "hi", "guardrails", g, "stream", true)); strings.Contains(string(r.Body), "guardrail_information") {
		t.Fatalf("stream without the flag: %s", r.Body)
	}
	// a block reports the guardrail that intervened
	h.registerGuardrail(keywordDef("hard", "BANNEDWORD", false))
	r = h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "BANNEDWORD", "guardrails", []string{"hard"}, "include_guardrail_response", true))
	if r.Status != 400 || !strings.Contains(r.Header.Get("X-Stllm-Guardrail-Information"), "guardrail_intervened") || !strings.Contains(applied(r), "hard") {
		t.Fatalf("block: %d headers %v", r.Status, r.Header)
	}
	// spend log
	eventually(t, "guardrail information in the spend log", func() bool {
		ok, intervened := 0, 0
		for _, row := range h.spendRows(hash) {
			md, _ := row["metadata"].(map[string]any)
			raw, _ := json.Marshal(md["guardrail_information"])
			if strings.Contains(string(raw), phone) || strings.Contains(string(raw), "BANNEDWORD") {
				t.Fatalf("the spend log report carries matched text: %s", raw)
			}
			if strings.Contains(string(raw), `"guardrail_name":"filter"`) && len(asList(md["applied_guardrails"])) >= 2 {
				ok++
			}
			if strings.Contains(string(raw), "guardrail_intervened") {
				intervened++
			}
		}
		return ok >= 8 && intervened == 1
	})
}

// TestGuardrailTeamOptOutAndAuthorization: disable_global_guardrails and its relatives.
func TestGuardrailTeamOptOutAndAuthorization(t *testing.T) {
	o := newOrg(t)
	h := o.h
	h.registerGuardrail(keywordDef("global", "GLOBALWORD", true))
	h.registerGuardrail(keywordDef("second", "SECONDWORD", true))
	h.registerGuardrail(keywordDef("attached", "ATTACHEDWORD", false))
	blocked := func(key, word string) bool {
		r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", "Reply OK. "+word))
		if r.Status == 400 {
			if !strings.Contains(strings.ToLower(string(r.Body)), "content blocked") || errCode(t, r) != core.CodeContentPolicy {
				t.Fatalf("block shape: %s", r.Body)
			}
			return true
		}
		if r.Status != 200 {
			t.Fatalf("chat: %d %s", r.Status, r.Body)
		}
		return false
	}
	if !blocked(o.member, "GLOBALWORD") || !blocked(o.plain, "GLOBALWORD") {
		t.Fatal("default-on guardrail does not block")
	}

	// A team administrator cannot exempt its own team — neither through metadata (even when the global admin
	// delegated the metadata field) nor through the top-level field — and cannot detach or attach guardrails.
	h.ok("PATCH", "/update/ui_settings", masterKey, map[string]any{"team_admin_editable_team_fields": []string{"metadata", "team_alias"}})
	for name, body := range map[string]map[string]any{
		"metadata flag":   {"team_id": "team-a", "metadata": map[string]any{"disable_global_guardrails": true}},
		"top-level flag":  {"team_id": "team-a", "disable_global_guardrails": true},
		"opt-out list":    {"team_id": "team-a", "metadata": map[string]any{"opted_out_global_guardrails": []string{"global"}}},
		"attach list":     {"team_id": "team-a", "metadata": map[string]any{"guardrails": []string{"attached"}}},
		"singular toggle": {"team_id": "team-a", "metadata": map[string]any{"disable_global_guardrail": true}},
	} {
		if r := h.do("POST", "/team/update", o.adminA, body); r.Status != 403 {
			t.Errorf("team admin, %s: %d %s", name, r.Status, r.Body)
		}
	}
	if !blocked(o.member, "GLOBALWORD") {
		t.Fatal("a refused update took effect")
	}
	// ... nor on a key of its team, at creation or later.
	if r := h.do("POST", "/key/generate", o.adminA, map[string]any{"team_id": "team-a", "metadata": map[string]any{"disable_global_guardrails": true}}); r.Status != 403 {
		t.Fatalf("team admin key/generate with the exemption: %d %s", r.Status, r.Body)
	}
	memberHash := o.teamKey("team-a", map[string]any{"user_id": "bob"})
	if r := h.do("POST", "/key/update", o.adminA, map[string]any{"key": memberHash, "metadata": map[string]any{"disable_global_guardrails": true}}); r.Status != 403 {
		t.Fatalf("team admin key/update with the exemption: %d %s", r.Status, r.Body)
	}
	// An ordinary metadata edit by the team admin still works.
	h.ok("POST", "/team/update", o.adminA, map[string]any{"team_id": "team-a", "metadata": map[string]any{"cost_center": "42"}})

	// A global administrator sets it: the team's keys pass the default-on guardrails; other keys do not.
	h.ok("POST", "/team/update", o.global, map[string]any{"team_id": "team-a", "metadata": map[string]any{"cost_center": "42", "disable_global_guardrails": true}})
	eventually(t, "team exemption in force", func() bool { return !blocked(o.member, "GLOBALWORD") })
	if !blocked(o.plain, "GLOBALWORD") || blocked(o.member, "SECONDWORD") {
		t.Fatal("exemption scope is wrong")
	}
	// The team admin's later metadata edit neither removes nor needs to repeat the exemption ...
	h.ok("POST", "/team/update", o.adminA, map[string]any{"team_id": "team-a", "metadata": map[string]any{"cost_center": "43"}})
	info := h.ok("GET", "/team/info?team_id=team-a", masterKey, nil)["team_info"].(map[string]any)
	if md, _ := info["metadata"].(map[string]any); md["disable_global_guardrails"] != true || md["cost_center"] != "43" {
		t.Fatalf("exemption lost on a team admin edit: %v", info["metadata"])
	}
	// ... and it cannot switch it off either (only a global administrator changes guardrail controls).
	if r := h.do("POST", "/team/update", o.adminA, map[string]any{"team_id": "team-a", "metadata": map[string]any{"disable_global_guardrails": false}}); r.Status != 403 {
		t.Fatalf("team admin changed the exemption: %d %s", r.Status, r.Body)
	}
	// A guardrail attached by name applies even to an exempted team.
	h.ok("POST", "/team/update", masterKey, map[string]any{"team_id": "team-a", "metadata": map[string]any{"disable_global_guardrails": true, "guardrails": []string{"attached", "second"}}})
	eventually(t, "attached guardrails in force", func() bool { return blocked(o.member, "ATTACHEDWORD") })
	if !blocked(o.member, "SECONDWORD") || blocked(o.member, "GLOBALWORD") {
		t.Fatal("attached guardrails on an exempted team")
	}
	// The top-level field (LiteLLM's) and the per-guardrail opt-out list.
	h.ok("POST", "/team/update", masterKey, map[string]any{"team_id": "team-a", "disable_global_guardrails": false,
		"metadata": map[string]any{"guardrails": []string{}, "opted_out_global_guardrails": []string{"second"}}}) // metadata merges: the attached list is cleared explicitly
	eventually(t, "opt-out list in force", func() bool { return blocked(o.member, "GLOBALWORD") && !blocked(o.member, "SECONDWORD") })
	h.ok("POST", "/team/new", masterKey, map[string]any{"team_id": "born-exempt", "disable_global_guardrails": true})
	exemptKey, _ := h.genKey(map[string]any{"team_id": "born-exempt"})
	if blocked(exemptKey, "GLOBALWORD") {
		t.Fatal("team created with the top-level flag is not exempt")
	}
	// key-level flag (master only), as LiteLLM has it
	keyExempt, _ := h.genKey(map[string]any{"metadata": map[string]any{"disable_global_guardrails": true}})
	if blocked(keyExempt, "GLOBALWORD") {
		t.Fatal("key-level exemption")
	}
	// wrong types are refused
	for _, md := range []map[string]any{{"disable_global_guardrails": "yes"}, {"opted_out_global_guardrails": "global"}} {
		if r := h.do("POST", "/team/update", masterKey, map[string]any{"team_id": "team-b", "metadata": md}); r.Status != 400 {
			t.Errorf("metadata %v: %d %s", md, r.Status, r.Body)
		}
	}

	// A request cannot disable; an exempted caller can still opt in per request; unknown names are refused.
	for _, body := range []map[string]any{
		chatBody("chat-ok", "GLOBALWORD", "disable_global_guardrails", true),
		chatBody("chat-ok", "GLOBALWORD", "metadata", map[string]any{"disable_global_guardrails": true}),
		chatBody("chat-ok", "GLOBALWORD", "metadata", `{"disable_global_guardrails": true}`),
		chatBody("chat-ok", "GLOBALWORD", "litellm_metadata", map[string]any{"opted_out_global_guardrails": []string{"global"}}),
	} {
		if r := h.do("POST", "/v1/chat/completions", o.plain, body); r.Status != 403 {
			t.Errorf("request-level opt-out: %d %s", r.Status, r.Body)
		}
	}
	if r := h.do("POST", "/v1/chat/completions", exemptKey, chatBody("chat-ok", "ATTACHEDWORD", "guardrails", []string{"attached"})); r.Status != 400 {
		t.Fatalf("per-request opt-in: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/chat/completions", o.plain, chatBody("chat-ok", "hi", "guardrails", []string{"no-such-guardrail"})); r.Status != 400 || !strings.Contains(string(r.Body), "Guardrail not found") {
		t.Fatalf("unknown guardrail: %d %s", r.Status, r.Body)
	}
	// LiteLLM's team switch: metadata.guardrails.modify_guardrails false forbids per-request selection.
	h.ok("POST", "/team/update", masterKey, map[string]any{"team_id": "team-b", "metadata": map[string]any{"guardrails": map[string]any{"modify_guardrails": false}}})
	lockedKey, _ := h.genKey(map[string]any{"team_id": "team-b"})
	if r := h.do("POST", "/v1/chat/completions", lockedKey, chatBody("chat-ok", "hi", "guardrails", []string{"attached"})); r.Status != 403 ||
		!strings.Contains(string(r.Body), "does not have permission to modify guardrails") {
		t.Fatalf("modify_guardrails false: %d %s", r.Status, r.Body)
	}
	if r := h.do("POST", "/v1/chat/completions", lockedKey, chatBody("chat-ok", "hi")); r.Status != 200 {
		t.Fatalf("locked team, plain request: %d %s", r.Status, r.Body)
	}

	// Every change of a guardrail control is an audit record of its own, with the new values.
	aud := h.do("GET", "/audit/logs?limit=200&action=team.guardrail_controls", masterKey, nil).JSON(t)
	seen := 0
	for _, a := range asList(aud["data"]) {
		am := a.(map[string]any)
		if am["action"] != "team.guardrail_controls" {
			continue
		}
		seen++
		if d, _ := am["detail"].(map[string]any); len(d) == 0 {
			t.Fatalf("audit record without the changed controls: %v", am)
		}
	}
	if seen < 4 {
		t.Fatalf("team.guardrail_controls audit records: %d (%s)", seen, truncate(fmt.Sprint(aud), 600))
	}
	if aud := h.do("GET", "/audit/logs?limit=200&action=key.guardrail_controls", masterKey, nil); !strings.Contains(string(aud.Body), "key.guardrail_controls") {
		t.Fatalf("key.guardrail_controls audit record missing: %s", truncate(string(aud.Body), 300))
	}
}

// TestQueueTimeMetric: the time before the first upstream attempt, in both metric families.
func TestQueueTimeMetric(t *testing.T) {
	h := perKeyHarness(t, "metrics_per_key: true")
	key, hash := h.genKey(map[string]any{"key_alias": "queue-alias"})
	for i := 0; i < 3; i++ {
		if r := h.do("POST", "/v1/chat/completions", key, chatBody("chat-ok", fmt.Sprintf("q%d", i))); r.Status != 200 {
			t.Fatalf("chat: %d %s", r.Status, r.Body)
		}
	}
	// a request that never reaches an upstream is not an observation
	if r := h.do("POST", "/v1/chat/completions", key, chatBody("no-such-model", "x")); r.Status != 400 {
		t.Fatalf("unknown model: %d", r.Status)
	}
	eventually(t, "queue time observed", func() bool {
		body := h.scrapeMetrics()
		lite, own := 0.0, 0.0
		for _, s := range promSamples(t, body, "litellm_request_queue_time_seconds_count") {
			if s.labels["api_key_alias"] == "queue-alias" {
				if s.labels["hashed_api_key"] != hash || s.labels["requested_model"] != "chat-ok" || s.labels["api_provider"] == "" {
					t.Fatalf("labels: %v", s.labels)
				}
				lite += s.value
			}
		}
		for _, s := range promSamples(t, body, "stllm_request_queue_time_seconds_count") {
			if s.labels["model"] == "chat-ok" {
				own += s.value
			}
		}
		return lite == 3 && own == 3
	})
	body := h.scrapeMetrics()
	var sum float64
	for _, s := range promSamples(t, body, "litellm_request_queue_time_seconds_sum") {
		if s.labels["api_key_alias"] == "queue-alias" {
			sum = s.value
		}
	}
	if sum <= 0 || sum > 5 {
		t.Fatalf("queue time sum of three local requests: %v s", sum)
	}
	// off by default: only the bounded stllm family exists
	h2 := newHarness(t, "")
	k2, _ := h2.genKey(nil)
	h2.do("POST", "/v1/chat/completions", k2, chatBody("chat-ok", "x"))
	eventually(t, "stllm family", func() bool {
		b := h2.scrapeMetrics()
		return strings.Contains(b, "stllm_request_queue_time_seconds_count") && !strings.Contains(b, "litellm_request_queue_time_seconds")
	})
}
