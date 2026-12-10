package convert

import (
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"

	"stllm/internal/core"
)

func gmCanon(t *testing.T, v any) string {
	t.Helper()
	var raw []byte
	switch x := v.(type) {
	case string:
		raw = []byte(x)
	case []byte:
		raw = x
	default:
		raw = toJSON(v)
	}
	var norm any
	if err := json.Unmarshal(raw, &norm); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, raw)
	}
	out, _ := json.Marshal(norm)
	return string(out)
}

func gmBody(t *testing.T, s string) map[string]any {
	t.Helper()
	m, err := decodeObject([]byte(s))
	if err != nil {
		t.Fatalf("bad test input: %v\n%s", err, s)
	}
	return m
}

func TestOpenAIToGeminiRequest(t *testing.T) {
	sig := "c2lnbmF0dXJl" // an opaque signature as Gemini issues them
	signedID := geminiEncodeCallID("", sig)
	apiID := geminiEncodeCallID("fc-123", "")
	cases := []struct {
		name, model string
		vertex      bool
		in, want    string
	}{
		{
			name: "system, sampling and stop", model: "gemini-2.5-flash",
			in: `{"model":"x","messages":[{"role":"system","content":"你是助手"},{"role":"developer","content":[{"type":"text","text":"简短"}]},{"role":"user","content":"你好"}],
				"max_tokens":100,"temperature":0.5,"top_p":0.9,"top_k":40,"stop":["A","B","","C","D","E","F"],"seed":7,"n":2,"presence_penalty":0.1,"frequency_penalty":0.2,
				"user":"u1","metadata":{"a":"b"},"logit_bias":{},"stream":true,"stream_options":{"include_usage":true},"parallel_tool_calls":true}`,
			want: `{"contents":[{"role":"user","parts":[{"text":"你好"}]}],"systemInstruction":{"parts":[{"text":"你是助手"},{"text":"简短"}]},
				"generationConfig":{"maxOutputTokens":100,"temperature":0.5,"topP":0.9,"topK":40,"stopSequences":["A","B","C","D","E"],"seed":7,"candidateCount":2,"presencePenalty":0.1,"frequencyPenalty":0.2}}`,
		},
		{
			name: "max_completion_tokens wins, single stop string", model: "gemini-2.5-flash",
			in:   `{"messages":[{"role":"user","content":"x"}],"max_tokens":5,"max_completion_tokens":9,"stop":"END"}`,
			want: `{"contents":[{"role":"user","parts":[{"text":"x"}]}],"generationConfig":{"maxOutputTokens":9,"stopSequences":["END"]}}`,
		},
		{
			name: "multimodal parts", model: "gemini-2.5-flash",
			in: `{"messages":[{"role":"user","content":[{"type":"text","text":"看"},
				{"type":"image_url","image_url":{"url":"data:image/png;base64,QUJD"}},
				{"type":"image_url","image_url":{"url":"https://example.com/a/cat.webp?x=1"}},
				{"type":"image_url","image_url":{"url":"gs://bucket/dog"}},
				{"type":"input_audio","input_audio":{"data":"QUJD","format":"mp3"}},
				{"type":"file","file":{"file_data":"data:application/pdf;base64,QUJD","filename":"a.pdf"}},
				{"type":"file","file":{"file_id":"https://generativelanguage.googleapis.com/v1beta/files/abc","format":"video/mp4"}},
				{"type":"unknown_part","x":1}]}]}`,
			want: `{"contents":[{"role":"user","parts":[{"text":"看"},
				{"inlineData":{"mimeType":"image/png","data":"QUJD"}},
				{"fileData":{"mimeType":"image/webp","fileUri":"https://example.com/a/cat.webp?x=1"}},
				{"fileData":{"mimeType":"image/jpeg","fileUri":"gs://bucket/dog"}},
				{"inlineData":{"mimeType":"audio/mpeg","data":"QUJD"}},
				{"inlineData":{"mimeType":"application/pdf","data":"QUJD"}},
				{"fileData":{"mimeType":"video/mp4","fileUri":"https://generativelanguage.googleapis.com/v1beta/files/abc"}}]}]}`,
		},
		{
			name: "tools, schema reduction and tool_choice", model: "gemini-2.5-flash",
			in: `{"messages":[{"role":"user","content":"天气"}],"tool_choice":{"type":"function","function":{"name":"get_weather"}},"tools":[
				{"type":"function","function":{"name":"get_weather","description":"查天气","strict":true,"parameters":{"$schema":"http://json-schema.org/draft-07/schema#","type":"object","additionalProperties":false,
					"properties":{"city":{"type":["string","null"],"description":"城市","default":"北京","examples":["上海"]},"unit":{"const":"c"},"days":{"type":"integer","minimum":1,"exclusiveMaximum":9},
						"where":{"$ref":"#/$defs/Loc"},"tags":{"type":"array","items":{"type":"string","enum":["a","b"]}},"kind":{"oneOf":[{"type":"string"},{"type":"number"}]},"n":{"enum":[1,2]}},
					"required":["city","ghost"],"$defs":{"Loc":{"type":"object","properties":{"lat":{"type":"number"}},"additionalProperties":false}}}}},
				{"type":"function","function":{"name":"ping","parameters":{"type":"object","properties":{}}}},
				{"type":"function","function":{"name":"noparams"}},
				{"googleSearch":{}},{"type":"web_search_preview"}]}`,
			want: `{"contents":[{"role":"user","parts":[{"text":"天气"}]}],"tools":[{"functionDeclarations":[
				{"name":"get_weather","description":"查天气","parameters":{"type":"object","properties":{"city":{"type":"string","nullable":true,"description":"城市"},"unit":{"type":"string","enum":["c"]},
					"days":{"type":"integer","minimum":1},"where":{"type":"object","properties":{"lat":{"type":"number"}}},"tags":{"type":"array","items":{"type":"string","enum":["a","b"]}},
					"kind":{"anyOf":[{"type":"string"},{"type":"number"}]},"n":{}},"required":["city"]}},
				{"name":"ping"},{"name":"noparams"}]},{"googleSearch":{}}],
				"toolConfig":{"functionCallingConfig":{"mode":"ANY","allowedFunctionNames":["get_weather"]}}}`,
		},
		{
			name: "tool round trip: names resolved by id, results merged into one user turn", model: "gemini-2.5-flash",
			in: `{"messages":[{"role":"user","content":"两地天气"},
				{"role":"assistant","content":"","tool_calls":[{"id":"call_a","type":"function","function":{"name":"get_weather","arguments":"{\"city\":\"北京\"}"}},
					{"id":"call_b","type":"function","function":{"name":"get_time","arguments":""}},{"id":"call_c","type":"function","function":{"name":"odd","arguments":"[1,2]"}}]},
				{"role":"tool","tool_call_id":"call_a","content":"晴"},{"role":"tool","tool_call_id":"call_b","content":[{"type":"text","text":"12:00"}]},
				{"role":"tool","tool_call_id":"call_zzz","name":"fallback_name","content":"?"},{"role":"tool","tool_call_id":"call_c","content":"ok"},
				{"role":"user","content":"继续"}],"tools":[{"type":"function","function":{"name":"get_weather"}}],"tool_choice":"auto"}`,
			want: `{"contents":[{"role":"user","parts":[{"text":"两地天气"}]},
				{"role":"model","parts":[{"functionCall":{"name":"get_weather","args":{"city":"北京"}}},{"functionCall":{"name":"get_time","args":{}}},{"functionCall":{"name":"odd","args":{"value":"[1,2]"}}}]},
				{"role":"user","parts":[{"functionResponse":{"name":"get_weather","response":{"content":"晴"}}},{"functionResponse":{"name":"get_time","response":{"content":"12:00"}}},
					{"functionResponse":{"name":"fallback_name","response":{"content":"?"}}},{"functionResponse":{"name":"odd","response":{"content":"ok"}}},{"text":"继续"}]}],
				"tools":[{"functionDeclarations":[{"name":"get_weather"}]}],"toolConfig":{"functionCallingConfig":{"mode":"AUTO"}}}`,
		},
		{
			name: "thought signature and API-issued id travel in the tool-call id", model: "gemini-2.5-flash",
			in: `{"messages":[{"role":"user","content":"q"},{"role":"assistant","content":null,"tool_calls":[
				{"id":"` + signedID + `","type":"function","function":{"name":"f","arguments":"{}"}},{"id":"` + apiID + `","type":"function","function":{"name":"g","arguments":"{}"}},
				{"id":"x","type":"function","function":{"name":"h","arguments":"{}"},"extra_content":{"google":{"thought_signature":"ZXh0cmE="}}}]},
				{"role":"tool","tool_call_id":"` + signedID + `","content":"1"},{"role":"tool","tool_call_id":"` + apiID + `","content":"2"},{"role":"tool","tool_call_id":"x","content":"3"}]}`,
			want: `{"contents":[{"role":"user","parts":[{"text":"q"}]},
				{"role":"model","parts":[{"functionCall":{"name":"f","args":{}},"thoughtSignature":"` + sig + `"},{"functionCall":{"name":"g","args":{},"id":"fc-123"}},{"functionCall":{"name":"h","args":{}},"thoughtSignature":"ZXh0cmE="}]},
				{"role":"user","parts":[{"functionResponse":{"name":"f","response":{"content":"1"}}},{"functionResponse":{"name":"g","response":{"content":"2"},"id":"fc-123"}},{"functionResponse":{"name":"h","response":{"content":"3"}}}]}]}`,
		},
		{
			name: "vertex never sends call ids", model: "gemini-2.5-pro", vertex: true,
			in: `{"labels":{"team":"a"},"messages":[{"role":"user","content":"q"},{"role":"assistant","tool_calls":[{"id":"` + apiID + `","type":"function","function":{"name":"g","arguments":"{}"}}]},
				{"role":"tool","tool_call_id":"` + apiID + `","content":"2"}]}`,
			want: `{"labels":{"team":"a"},"contents":[{"role":"user","parts":[{"text":"q"}]},{"role":"model","parts":[{"functionCall":{"name":"g","args":{}}}]},
				{"role":"user","parts":[{"functionResponse":{"name":"g","response":{"content":"2"}}}]}]}`,
		},
		{
			name: "gemini 3: missing signatures get the bypass value on the first call of each model turn only", model: "gemini-3-pro-preview",
			in: `{"messages":[{"role":"user","content":"q"},{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"f","arguments":"{}"}},{"id":"call_2","type":"function","function":{"name":"g","arguments":"{}"}}]},
				{"role":"tool","tool_call_id":"call_1","content":"1"},{"role":"tool","tool_call_id":"call_2","content":"2"},
				{"role":"assistant","tool_calls":[{"id":"` + signedID + `","type":"function","function":{"name":"f","arguments":"{}"}}]},{"role":"tool","tool_call_id":"` + signedID + `","content":"3"}],
				"reasoning_effort":"minimal"}`,
			want: `{"contents":[{"role":"user","parts":[{"text":"q"}]},
				{"role":"model","parts":[{"functionCall":{"name":"f","args":{}},"thoughtSignature":"c2tpcF90aG91Z2h0X3NpZ25hdHVyZV92YWxpZGF0b3I="},{"functionCall":{"name":"g","args":{}}}]},
				{"role":"user","parts":[{"functionResponse":{"name":"f","response":{"content":"1"}}},{"functionResponse":{"name":"g","response":{"content":"2"}}}]},
				{"role":"model","parts":[{"functionCall":{"name":"f","args":{}},"thoughtSignature":"` + sig + `"}]},
				{"role":"user","parts":[{"functionResponse":{"name":"f","response":{"content":"3"}}}]}],
				"generationConfig":{"thinkingConfig":{"thinkingLevel":"low","includeThoughts":true}}}`,
		},
		{
			name: "conversation made to start with a user turn; empty turns dropped; same roles merged", model: "gemini-2.5-flash",
			in:   `{"messages":[{"role":"assistant","content":"先说"},{"role":"user","content":""},{"role":"assistant","content":"   "},{"role":"user","content":"a"},{"role":"user","content":[{"type":"text","text":"b"}]}]}`,
			want: `{"contents":[{"role":"user","parts":[{"text":"."}]},{"role":"model","parts":[{"text":"先说"}]},{"role":"user","parts":[{"text":"a"},{"text":"b"}]}]}`,
		},
		{
			name: "response_format json_schema", model: "gemini-2.5-flash",
			in: `{"messages":[{"role":"user","content":"x"}],"response_format":{"type":"json_schema","json_schema":{"name":"out","strict":true,
				"schema":{"type":"object","additionalProperties":false,"properties":{"a":{"type":"string"}},"required":["a"]}}}}`,
			want: `{"contents":[{"role":"user","parts":[{"text":"x"}]}],"generationConfig":{"responseMimeType":"application/json","responseSchema":{"type":"object","properties":{"a":{"type":"string"}},"required":["a"]}}}`,
		},
		{
			name: "native passthrough fields and tool_choice none", model: "gemini-2.5-flash",
			in: `{"messages":[{"role":"user","content":"x"}],"safety_settings":[{"category":"HARM_CATEGORY_HARASSMENT","threshold":"BLOCK_NONE"}],"cachedContent":"cachedContents/abc",
				"generationConfig":{"mediaResolution":"MEDIA_RESOLUTION_LOW","temperature":1.5},"temperature":0.1,"labels":{"ignored":"on gemini api"},
				"tools":[{"type":"function","function":{"name":"f"}}],"tool_choice":"none","modalities":["text","image"],"logprobs":true,"top_logprobs":3}`,
			want: `{"contents":[{"role":"user","parts":[{"text":"x"}]}],"safetySettings":[{"category":"HARM_CATEGORY_HARASSMENT","threshold":"BLOCK_NONE"}],"cachedContent":"cachedContents/abc",
				"generationConfig":{"mediaResolution":"MEDIA_RESOLUTION_LOW","temperature":0.1,"responseModalities":["TEXT","IMAGE"],"responseLogprobs":true,"logprobs":3}}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := gmBody(t, tc.in)
			before := gmCanon(t, in)
			out, err := OpenAIToGeminiRequest(in, tc.model, GeminiOptions{Vertex: tc.vertex})
			if err != nil {
				t.Fatalf("error: %v", err)
			}
			if got, want := gmCanon(t, out), gmCanon(t, tc.want); got != want {
				t.Fatalf("got\n%s\nwant\n%s", got, want)
			}
			if gmCanon(t, in) != before {
				t.Fatal("the input body was mutated")
			}
		})
	}
}

func TestGeminiThinkingMapping(t *testing.T) {
	cases := []struct {
		model, extra, want string
	}{
		{"gemini-2.5-flash", `"reasoning_effort":"low"`, `{"thinkingBudget":1024,"includeThoughts":true}`},
		{"gemini-2.5-flash", `"reasoning_effort":"minimal"`, `{"thinkingBudget":512,"includeThoughts":true}`},
		{"gemini-2.5-flash", `"reasoning_effort":"high"`, `{"thinkingBudget":16384,"includeThoughts":true}`},
		{"gemini-2.5-flash", `"reasoning_effort":"none"`, `{"thinkingBudget":0}`},
		{"gemini-2.5-pro", `"reasoning_effort":"none"`, `{"thinkingBudget":128}`},
		{"gemini-2.5-flash", `"thinking":{"type":"enabled","budget_tokens":2048}`, `{"thinkingBudget":2048,"includeThoughts":true}`},
		{"gemini-2.5-flash", `"thinking":{"type":"adaptive"}`, `{"thinkingBudget":-1,"includeThoughts":true}`},
		{"gemini-2.5-flash", `"thinking":{"type":"disabled"}`, `{"thinkingBudget":0}`},
		{"gemini-3-flash-preview", `"reasoning_effort":"minimal"`, `{"thinkingLevel":"minimal","includeThoughts":true}`},
		{"gemini-3-pro-preview", `"reasoning_effort":"medium"`, `{"thinkingLevel":"medium","includeThoughts":true}`},
		{"gemini-4-neon", `"reasoning_effort":"xhigh"`, `{"thinkingLevel":"high","includeThoughts":true}`},
		{"gemini-3-flash-preview", `"reasoning_effort":"none"`, `{"thinkingLevel":"minimal"}`},
		{"gemini-3-pro-preview", `"thinking":{"type":"disabled"}`, `{"thinkingLevel":"low"}`},
		{"gemini-3-pro-preview", `"thinking":{"type":"adaptive"}`, `{"includeThoughts":true}`},
		{"gemini-3-pro-preview", `"thinkingConfig":{"thinkingLevel":"HIGH"},"reasoning_effort":"low"`, `{"thinkingLevel":"HIGH"}`},
		{"gemini-2.5-flash", `"reasoning_effort":"bogus"`, ``},
		{"gemini-2.5-flash", `"temperature":1`, ``},
	}
	for _, tc := range cases {
		out, err := OpenAIToGeminiRequest(gmBody(t, `{"messages":[{"role":"user","content":"x"}],`+tc.extra+`}`), tc.model, GeminiOptions{})
		if err != nil {
			t.Fatalf("%s %s: %v", tc.model, tc.extra, err)
		}
		got := asMap(asMap(out["generationConfig"])["thinkingConfig"])
		if tc.want == "" {
			if got != nil {
				t.Errorf("%s %s: unexpected thinkingConfig %v", tc.model, tc.extra, got)
			}
			continue
		}
		if gmCanon(t, got) != gmCanon(t, tc.want) {
			t.Errorf("%s %s: thinkingConfig = %s, want %s", tc.model, tc.extra, gmCanon(t, got), tc.want)
		}
	}
}

func TestOpenAIToGeminiRequestErrors(t *testing.T) {
	for _, in := range []string{
		`{}`, `{"messages":"x"}`, `{"messages":[]}`, `{"messages":[{"role":"system","content":"only system"}]}`,
		`{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png,notbase64"}}]}]}`,
	} {
		_, err := OpenAIToGeminiRequest(gmBody(t, in), "gemini-2.5-flash", GeminiOptions{})
		var ce *core.Error
		if !errors.As(err, &ce) || ce.Status != 400 {
			t.Errorf("%s: err = %v, want a 400", in, err)
		}
	}
}

func TestGeminiCallIDCodec(t *testing.T) {
	for _, tc := range [][2]string{{"", ""}, {"fc-1", ""}, {"", "sig+/=="}, {"id with / and spaces", "c2ln/+=="}, {strings.Repeat("i", 300), strings.Repeat("s", 4096)}} {
		id := geminiEncodeCallID(tc[0], tc[1])
		for _, c := range id {
			if !toolIDChar(byte(c)) {
				t.Fatalf("id %q leaves Anthropic's charset", id)
			}
		}
		if sanitizeToolID(id) != id {
			t.Fatalf("id %q is altered by the Anthropic converter", id)
		}
		gotID, gotSig := geminiDecodeCallID(id)
		wantID := tc[0]
		if len(wantID) > 256 {
			wantID = "" // oversized API ids are not carried
		}
		if gotID != wantID || gotSig != tc[1] {
			t.Fatalf("round trip (%q, %q) -> %q -> (%q, %q)", tc[0], tc[1], id, gotID, gotSig)
		}
	}
	// Ids from other providers carry nothing.
	for _, id := range []string{"", "call_abc", "toolu_01ABC", "__ts__!!!", "x__id__***__ts__"} {
		if gid, sig := geminiDecodeCallID(id); gid != "" || sig != "" {
			t.Fatalf("foreign id %q decoded to (%q, %q)", id, gid, sig)
		}
	}
}

func gmFirstChoice(t *testing.T, out []byte) (map[string]any, map[string]any) {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatalf("bad output: %s", out)
	}
	ch := m["choices"].([]any)[0].(map[string]any)
	return m, ch
}

func TestGeminiToOpenAIResponse(t *testing.T) {
	t.Run("text, thoughts and usage", func(t *testing.T) {
		out, err := GeminiToOpenAIResponse([]byte(`{"candidates":[{"content":{"role":"model","parts":[{"text":"先想","thought":true},{"text":"你好"},{"text":"！","thoughtSignature":"c2ln"}]},"finishReason":"STOP","index":0}],
			"usageMetadata":{"promptTokenCount":100,"cachedContentTokenCount":40,"candidatesTokenCount":20,"thoughtsTokenCount":7,"toolUsePromptTokenCount":3,"totalTokenCount":130},"responseId":"abc","modelVersion":"gemini-2.5-flash-001"}`), "gemini-2.5-flash")
		if err != nil {
			t.Fatal(err)
		}
		m, ch := gmFirstChoice(t, out)
		msg := ch["message"].(map[string]any)
		if m["id"] != "chatcmpl-abc" || m["object"] != "chat.completion" || m["model"] != "gemini-2.5-flash" || ch["finish_reason"] != "stop" ||
			msg["content"] != "你好！" || msg["reasoning_content"] != "先想" || msg["role"] != "assistant" {
			t.Fatalf("out = %s", out)
		}
		want := `{"prompt_tokens":103,"completion_tokens":27,"total_tokens":130,"prompt_tokens_details":{"cached_tokens":40},"completion_tokens_details":{"reasoning_tokens":7}}`
		if gmCanon(t, m["usage"]) != gmCanon(t, want) {
			t.Fatalf("usage = %s", gmCanon(t, m["usage"]))
		}
		u, ok := UsageFromGemini(out)
		if ok {
			t.Fatalf("UsageFromGemini read an OpenAI body: %+v", u)
		}
		u, ok = UsageFromOpenAI(out)
		if !ok || u.PromptTokens != 103 || u.CompletionTokens != 27 || u.CacheReadTokens != 40 || u.ReasoningTokens != 7 {
			t.Fatalf("usage does not survive the pivot: %+v", u)
		}
	})
	t.Run("function calls", func(t *testing.T) {
		out, err := GeminiToOpenAIResponse([]byte(`{"candidates":[{"content":{"parts":[{"functionCall":{"name":"get_weather","args":{"city":"北京","n":1.5}},"thoughtSignature":"c2lnMQ=="},
			{"functionCall":{"id":"fc-9","name":"get_time"}}]},"finishReason":"STOP"}]}`), "gemini-3-pro")
		if err != nil {
			t.Fatal(err)
		}
		_, ch := gmFirstChoice(t, out)
		msg := ch["message"].(map[string]any)
		calls := msg["tool_calls"].([]any)
		if ch["finish_reason"] != "tool_calls" || msg["content"] != nil || len(calls) != 2 {
			t.Fatalf("out = %s", out)
		}
		c0, c1 := calls[0].(map[string]any), calls[1].(map[string]any)
		if c0["type"] != "function" || c0["function"].(map[string]any)["arguments"] != `{"city":"北京","n":1.5}` || c1["function"].(map[string]any)["arguments"] != `{}` {
			t.Fatalf("calls = %v", calls)
		}
		if gid, sig := geminiDecodeCallID(c0["id"].(string)); gid != "" || sig != "c2lnMQ==" {
			t.Fatalf("first call id carries (%q, %q)", gid, sig)
		}
		if gid, sig := geminiDecodeCallID(c1["id"].(string)); gid != "fc-9" || sig != "" {
			t.Fatalf("second call id carries (%q, %q)", gid, sig)
		}
		// The response feeds the next request unchanged.
		next := map[string]any{"messages": []any{map[string]any{"role": "user", "content": "q"}, msg,
			map[string]any{"role": "tool", "tool_call_id": c0["id"], "content": "晴"}, map[string]any{"role": "tool", "tool_call_id": c1["id"], "content": "12:00"}}}
		req, err := OpenAIToGeminiRequest(next, "gemini-3-pro", GeminiOptions{})
		if err != nil {
			t.Fatal(err)
		}
		want := `[{"role":"user","parts":[{"text":"q"}]},{"role":"model","parts":[{"functionCall":{"name":"get_weather","args":{"city":"北京","n":1.5}},"thoughtSignature":"c2lnMQ=="},{"functionCall":{"name":"get_time","args":{},"id":"fc-9"}}]},
			{"role":"user","parts":[{"functionResponse":{"name":"get_weather","response":{"content":"晴"}}},{"functionResponse":{"name":"get_time","response":{"content":"12:00"},"id":"fc-9"}}]}]`
		if gmCanon(t, req["contents"]) != gmCanon(t, want) {
			t.Fatalf("round trip contents = %s", gmCanon(t, req["contents"]))
		}
	})
	finishes := map[string]string{
		"STOP": "stop", "MAX_TOKENS": "length", "SAFETY": "content_filter", "RECITATION": "content_filter", "BLOCKLIST": "content_filter",
		"PROHIBITED_CONTENT": "content_filter", "SPII": "content_filter", "LANGUAGE": "content_filter", "IMAGE_SAFETY": "content_filter",
		"MALFORMED_FUNCTION_CALL": "stop", "OTHER": "stop", "FINISH_REASON_UNSPECIFIED": "stop", "": "stop", "SOMETHING_NEW": "stop",
	}
	for reason, want := range finishes {
		out, err := GeminiToOpenAIResponse([]byte(`{"candidates":[{"content":{"parts":[{"text":"x"}]},"finishReason":"`+reason+`"}]}`), "m")
		if err != nil {
			t.Fatalf("%s: %v", reason, err)
		}
		if _, ch := gmFirstChoice(t, out); ch["finish_reason"] != want {
			t.Errorf("finishReason %q -> %v, want %s", reason, ch["finish_reason"], want)
		}
	}
	t.Run("blocked prompt, missing content, several candidates, images", func(t *testing.T) {
		out, err := GeminiToOpenAIResponse([]byte(`{"promptFeedback":{"blockReason":"SAFETY"},"usageMetadata":{"promptTokenCount":5,"totalTokenCount":5}}`), "m")
		if err != nil {
			t.Fatal(err)
		}
		if _, ch := gmFirstChoice(t, out); ch["finish_reason"] != "content_filter" || ch["message"].(map[string]any)["content"] != "" {
			t.Fatalf("blocked prompt = %s", out)
		}
		out, _ = GeminiToOpenAIResponse([]byte(`{"candidates":[{"finishReason":"SAFETY","index":0}]}`), "m")
		if _, ch := gmFirstChoice(t, out); ch["finish_reason"] != "content_filter" || ch["message"].(map[string]any)["content"] != "" {
			t.Fatalf("candidate without content = %s", out)
		}
		out, _ = GeminiToOpenAIResponse([]byte(`{"candidates":[{"content":{"parts":[{"text":"a"}]},"index":0},{"content":{"parts":[{"text":"b"}]},"index":1}]}`), "m")
		var m map[string]any
		_ = json.Unmarshal(out, &m)
		if chs := m["choices"].([]any); len(chs) != 2 || chs[1].(map[string]any)["index"].(float64) != 1 || chs[1].(map[string]any)["message"].(map[string]any)["content"] != "b" {
			t.Fatalf("candidates = %s", out)
		}
		out, _ = GeminiToOpenAIResponse([]byte(`{"candidates":[{"content":{"parts":[{"inlineData":{"mimeType":"image/png","data":"QUJD"}}]},"finishReason":"STOP"}]}`), "m")
		if !strings.Contains(string(out), `"url":"data:image/png;base64,QUJD"`) {
			t.Fatalf("image = %s", out)
		}
	})
	t.Run("errors", func(t *testing.T) {
		for _, in := range []string{`not json`, `{}`, `{"candidates":[]}`, `[]`} {
			if _, err := GeminiToOpenAIResponse([]byte(in), "m"); err == nil {
				t.Errorf("%s: no error", in)
			}
		}
		_, err := GeminiToOpenAIResponse([]byte(`{"error":{"code":429,"message":"quota","status":"RESOURCE_EXHAUSTED"}}`), "m")
		var ce *core.Error
		if !errors.As(err, &ce) || ce.Status != 429 || !ce.Upstream {
			t.Fatalf("in-band error = %v", err)
		}
	})
}

func gmEvents(chunks ...string) []core.StreamEvent {
	evs := make([]core.StreamEvent, len(chunks))
	for i, c := range chunks {
		evs[i] = core.StreamEvent{Data: []byte(c)}
	}
	return evs
}

// gmAssemble reads a converted stream and reassembles the message the OpenAI client would see.
func gmAssemble(t *testing.T, s core.Stream) (text, reasoning, finish string, calls []map[string]string, usage map[string]any, n int, err error) {
	t.Helper()
	for {
		ev, rerr := s.Recv()
		if rerr != nil {
			if rerr != io.EOF {
				err = rerr
			}
			if _, again := s.Recv(); again == nil {
				t.Fatal("event after the end of the stream")
			}
			return
		}
		n++
		var c map[string]any
		if json.Unmarshal(ev.Data, &c) != nil || ev.Event != "" {
			t.Fatalf("bad chunk: %q %s", ev.Event, ev.Data)
		}
		if c["object"] != "chat.completion.chunk" || !strings.HasPrefix(c["id"].(string), "chatcmpl-") {
			t.Fatalf("not a chunk: %s", ev.Data)
		}
		if u, ok := c["usage"].(map[string]any); ok {
			usage = u
		}
		for _, ch := range c["choices"].([]any) {
			cm := ch.(map[string]any)
			if f, ok := cm["finish_reason"].(string); ok {
				finish = f
			}
			d := cm["delta"].(map[string]any)
			if s, ok := d["content"].(string); ok {
				text += s
			}
			if s, ok := d["reasoning_content"].(string); ok {
				reasoning += s
			}
			for _, tc := range asSlice(d["tool_calls"]) {
				tm := asMap(tc)
				fn := asMap(tm["function"])
				calls = append(calls, map[string]string{"id": str(tm["id"]), "name": str(fn["name"]), "args": str(fn["arguments"]), "index": string(toJSON(tm["index"]))})
			}
		}
	}
}

func TestGeminiToOpenAIStream(t *testing.T) {
	t.Run("thoughts, text, calls, usage", func(t *testing.T) {
		src := NewSliceStream(gmEvents(
			`{"candidates":[{"content":{"role":"model","parts":[{"text":"想","thought":true}]},"index":0}],"usageMetadata":{"promptTokenCount":10,"totalTokenCount":10},"responseId":"r-1"}`,
			`{"candidates":[{"content":{"role":"model","parts":[{"text":"你"}]},"index":0}],"usageMetadata":{"promptTokenCount":10,"totalTokenCount":10}}`,
			`{"candidates":[{"content":{"role":"model","parts":[{"text":"好"},{"functionCall":{"name":"f","args":{"a":1}},"thoughtSignature":"c2ln"},{"functionCall":{"name":"g","args":{}}}]},"index":0}]}`,
			`{"candidates":[{"content":{"role":"model","parts":[{"text":"","thoughtSignature":"dGV4dA=="}]},"finishReason":"STOP","index":0}],"usageMetadata":{"promptTokenCount":10,"candidatesTokenCount":4,"thoughtsTokenCount":2,"totalTokenCount":16}}`,
		))
		text, reasoning, finish, calls, usage, _, err := gmAssemble(t, GeminiToOpenAIStream(src, "gemini-3-flash", true))
		if err != nil || text != "你好" || reasoning != "想" || finish != "tool_calls" || len(calls) != 2 {
			t.Fatalf("text %q reasoning %q finish %q calls %v err %v", text, reasoning, finish, calls, err)
		}
		if calls[0]["name"] != "f" || calls[0]["args"] != `{"a":1}` || calls[0]["index"] != "0" || calls[1]["index"] != "1" {
			t.Fatalf("calls = %v", calls)
		}
		if _, sig := geminiDecodeCallID(calls[0]["id"]); sig != "c2ln" {
			t.Fatalf("signature lost: %q", calls[0]["id"])
		}
		if gmCanon(t, usage) != gmCanon(t, `{"prompt_tokens":10,"completion_tokens":6,"total_tokens":16,"completion_tokens_details":{"reasoning_tokens":2}}`) {
			t.Fatalf("usage = %s", gmCanon(t, usage))
		}
	})
	t.Run("no usage chunk unless asked; finish reasons", func(t *testing.T) {
		for reason, want := range map[string]string{"STOP": "stop", "MAX_TOKENS": "length", "SAFETY": "content_filter", "RECITATION": "content_filter"} {
			src := NewSliceStream(gmEvents(`{"candidates":[{"content":{"parts":[{"text":"x"}]},"finishReason":"` + reason + `"}],"usageMetadata":{"promptTokenCount":1,"candidatesTokenCount":1,"totalTokenCount":2}}`))
			_, _, finish, _, usage, _, err := gmAssemble(t, GeminiToOpenAIStream(src, "m", false))
			if err != nil || finish != want || usage != nil {
				t.Errorf("%s: finish %q usage %v err %v", reason, finish, usage, err)
			}
		}
	})
	t.Run("blocked prompt", func(t *testing.T) {
		src := NewSliceStream(gmEvents(`{"promptFeedback":{"blockReason":"SAFETY"},"usageMetadata":{"promptTokenCount":3,"totalTokenCount":3}}`))
		text, _, finish, _, usage, n, err := gmAssemble(t, GeminiToOpenAIStream(src, "m", true))
		if err != nil || text != "" || finish != "content_filter" || n != 3 || usage["prompt_tokens"].(float64) != 3 {
			t.Fatalf("finish %q n %d usage %v err %v", finish, n, usage, err)
		}
	})
	t.Run("in-band error and source error are terminal", func(t *testing.T) {
		src := NewSliceStream(gmEvents(`{"candidates":[{"content":{"parts":[{"text":"x"}]}}]}`, `{"error":{"code":503,"message":"overloaded","status":"UNAVAILABLE"}}`, `{"candidates":[{"content":{"parts":[{"text":"never"}]}}]}`))
		text, _, _, _, _, _, err := gmAssemble(t, GeminiToOpenAIStream(src, "m", true))
		var ce *core.Error
		if text != "x" || !errors.As(err, &ce) || ce.Status != 503 {
			t.Fatalf("text %q err %v", text, err)
		}
		boom := core.NewError(502, core.CodeUpstreamError, "cut")
		text, _, _, _, _, _, err = gmAssemble(t, GeminiToOpenAIStream(&failingStream{events: gmEvents(`{"candidates":[{"content":{"parts":[{"text":"x"}]}}]}`), err: boom}, "m", true))
		if text != "x" || err != boom {
			t.Fatalf("text %q err %v", text, err)
		}
	})
	t.Run("garbage chunks", func(t *testing.T) {
		src := NewSliceStream(gmEvents(`{}`, `{"candidates":null}`, `{"candidates":[{"content":null}]}`, `{"candidates":[{"content":{"parts":[null,{},{"text":null},{"functionCall":{}},{"text":"ok"}]}}]}`))
		text, _, _, _, _, _, err := gmAssemble(t, GeminiToOpenAIStream(src, "m", true))
		if err != nil || text != "ok" {
			t.Fatalf("text %q err %v", text, err)
		}
		_, _, _, _, _, _, err = gmAssemble(t, GeminiToOpenAIStream(NewSliceStream(gmEvents(`not json`)), "m", true))
		if err == nil {
			t.Fatal("unparseable chunk accepted")
		}
	})
	t.Run("stream equals non-stream", func(t *testing.T) {
		whole := `{"candidates":[{"content":{"role":"model","parts":[{"text":"想","thought":true},{"text":"你好世界"},{"functionCall":{"name":"f","args":{"k":"v"}}}]},"finishReason":"STOP","index":0}],"usageMetadata":{"promptTokenCount":8,"candidatesTokenCount":5,"thoughtsTokenCount":1,"totalTokenCount":14}}`
		out, err := GeminiToOpenAIResponse([]byte(whole), "m")
		if err != nil {
			t.Fatal(err)
		}
		_, ch := gmFirstChoice(t, out)
		msg := ch["message"].(map[string]any)
		src := NewSliceStream(gmEvents(
			`{"candidates":[{"content":{"role":"model","parts":[{"text":"想","thought":true}]},"index":0}]}`,
			`{"candidates":[{"content":{"role":"model","parts":[{"text":"你好"}]},"index":0}]}`,
			`{"candidates":[{"content":{"role":"model","parts":[{"text":"世界"},{"functionCall":{"name":"f","args":{"k":"v"}}}]},"finishReason":"STOP","index":0}],"usageMetadata":{"promptTokenCount":8,"candidatesTokenCount":5,"thoughtsTokenCount":1,"totalTokenCount":14}}`,
		))
		text, reasoning, finish, calls, usage, _, err := gmAssemble(t, GeminiToOpenAIStream(src, "m", true))
		var m map[string]any
		_ = json.Unmarshal(out, &m)
		if err != nil || text != msg["content"] || reasoning != msg["reasoning_content"] || finish != ch["finish_reason"] || len(calls) != 1 ||
			calls[0]["args"] != msg["tool_calls"].([]any)[0].(map[string]any)["function"].(map[string]any)["arguments"] || !reflect.DeepEqual(usage, m["usage"]) {
			t.Fatalf("stream and non-stream disagree: %q %q %q %v %v vs %s", text, reasoning, finish, calls, usage, out)
		}
	})
}

type failingStream struct {
	events []core.StreamEvent
	err    error
}

func (f *failingStream) Recv() (core.StreamEvent, error) {
	if len(f.events) == 0 {
		return core.StreamEvent{}, f.err
	}
	ev := f.events[0]
	f.events = f.events[1:]
	return ev, nil
}
func (f *failingStream) Close() error { return nil }

func TestGeminiEmbeddings(t *testing.T) {
	raw, err := GeminiEmbedRequest(gmBody(t, `{"model":"x","input":["a","b"],"dimensions":8,"task_type":"RETRIEVAL_QUERY"}`), "gemini-embedding-001")
	if err != nil {
		t.Fatal(err)
	}
	want := `{"requests":[{"model":"models/gemini-embedding-001","content":{"parts":[{"text":"a"}]},"outputDimensionality":8,"taskType":"RETRIEVAL_QUERY"},
		{"model":"models/gemini-embedding-001","content":{"parts":[{"text":"b"}]},"outputDimensionality":8,"taskType":"RETRIEVAL_QUERY"}]}`
	if gmCanon(t, raw) != gmCanon(t, want) {
		t.Fatalf("request = %s", raw)
	}
	out, err := GeminiEmbedResponse([]byte(`{"embeddings":[{"values":[0.5,-1]},{"values":[2,3]}],"usageMetadata":{"promptTokenCount":6}}`), "m", false)
	if err != nil {
		t.Fatal(err)
	}
	if gmCanon(t, out) != gmCanon(t, `{"object":"list","model":"m","data":[{"object":"embedding","index":0,"embedding":[0.5,-1]},{"object":"embedding","index":1,"embedding":[2,3]}],"usage":{"prompt_tokens":6,"total_tokens":6}}`) {
		t.Fatalf("response = %s", out)
	}
	out, _ = GeminiEmbedResponse([]byte(`{"embedding":{"values":[1,2]}}`), "m", true)
	if !strings.Contains(string(out), `"embedding":"AACAPwAAAEA="`) || strings.Contains(string(out), "usage") {
		t.Fatalf("base64 response = %s", out)
	}
	raw, _ = VertexEmbedRequest(gmBody(t, `{"input":"hello","dimensions":4}`))
	if gmCanon(t, raw) != gmCanon(t, `{"instances":[{"content":"hello"}],"parameters":{"outputDimensionality":4}}`) {
		t.Fatalf("vertex request = %s", raw)
	}
	out, err = VertexEmbedResponse([]byte(`{"predictions":[{"embeddings":{"values":[1],"statistics":{"token_count":3,"truncated":false}}},{"embeddings":{"values":[2],"statistics":{"token_count":4}}}]}`), "m", false)
	if err != nil || !strings.Contains(string(out), `"prompt_tokens":7`) {
		t.Fatalf("vertex response = %s (%v)", out, err)
	}
	for _, in := range []string{`{}`, `{"input":[]}`, `{"input":[[1,2,3]]}`, `{"input":5}`} {
		if _, err := GeminiEmbedRequest(gmBody(t, in), "m"); err == nil {
			t.Errorf("%s accepted", in)
		}
	}
	for _, in := range []string{`{}`, `x`, `{"embeddings":[]}`} {
		if _, err := GeminiEmbedResponse([]byte(in), "m", false); err == nil {
			t.Errorf("response %s accepted", in)
		}
		if _, err := VertexEmbedResponse([]byte(in), "m", false); err == nil {
			t.Errorf("vertex response %s accepted", in)
		}
	}
}

// Anthropic clients reach Gemini through the OpenAI pivot: request and response survive both hops.
func TestAnthropicToGeminiViaPivot(t *testing.T) {
	an := gmBody(t, `{"model":"g","max_tokens":64,"system":"简短","messages":[{"role":"user","content":[{"type":"text","text":"天气?"},{"type":"image","source":{"type":"base64","media_type":"image/png","data":"QUJD"}}]},
		{"role":"assistant","content":[{"type":"text","text":"查一下"},{"type":"tool_use","id":"toolu_1","name":"get_weather","input":{"city":"北京"}}]},
		{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":"晴"}]}],
		"tools":[{"name":"get_weather","description":"d","input_schema":{"type":"object","properties":{"city":{"type":"string"}},"required":["city"]}}],"tool_choice":{"type":"auto"}}`)
	oa, err := AnthropicToOpenAIRequest(an)
	if err != nil {
		t.Fatal(err)
	}
	gm, err := OpenAIToGeminiRequest(oa, "gemini-2.5-flash", GeminiOptions{})
	if err != nil {
		t.Fatal(err)
	}
	want := `{"systemInstruction":{"parts":[{"text":"简短"}]},"contents":[{"role":"user","parts":[{"text":"天气?"},{"inlineData":{"mimeType":"image/png","data":"QUJD"}}]},
		{"role":"model","parts":[{"text":"查一下"},{"functionCall":{"name":"get_weather","args":{"city":"北京"}}}]},
		{"role":"user","parts":[{"functionResponse":{"name":"get_weather","response":{"content":"晴"}}}]}],
		"tools":[{"functionDeclarations":[{"name":"get_weather","description":"d","parameters":{"type":"object","properties":{"city":{"type":"string"}},"required":["city"]}}]}],
		"toolConfig":{"functionCallingConfig":{"mode":"AUTO"}},"generationConfig":{"maxOutputTokens":64}}`
	if gmCanon(t, gm) != gmCanon(t, want) {
		t.Fatalf("gemini request = %s", gmCanon(t, gm))
	}
	oaResp, err := GeminiToOpenAIResponse([]byte(`{"candidates":[{"content":{"parts":[{"text":"想","thought":true},{"functionCall":{"name":"get_weather","args":{"city":"上海"}},"thoughtSignature":"c2ln"}]},"finishReason":"STOP"}],
		"usageMetadata":{"promptTokenCount":20,"cachedContentTokenCount":5,"candidatesTokenCount":4,"thoughtsTokenCount":2,"totalTokenCount":26}}`), "g")
	if err != nil {
		t.Fatal(err)
	}
	anResp, err := OpenAIToAnthropicResponse(oaResp, "g")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(anResp, &m)
	blocks := m["content"].([]any)
	last := blocks[len(blocks)-1].(map[string]any)
	if m["stop_reason"] != "tool_use" || last["type"] != "tool_use" || last["name"] != "get_weather" || blocks[0].(map[string]any)["type"] != "thinking" {
		t.Fatalf("anthropic response = %s", anResp)
	}
	if _, sig := geminiDecodeCallID(last["id"].(string)); sig != "c2ln" {
		t.Fatalf("the tool_use id lost the thought signature: %v", last["id"])
	}
	u := m["usage"].(map[string]any)
	if u["input_tokens"].(float64) != 15 || u["cache_read_input_tokens"].(float64) != 5 || u["output_tokens"].(float64) != 6 {
		t.Fatalf("usage = %v", u)
	}
}
