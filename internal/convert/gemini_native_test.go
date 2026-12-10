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

func mustObj(t testing.TB, s string) map[string]any {
	t.Helper()
	m, err := decodeObject([]byte(s))
	if err != nil {
		t.Fatalf("bad test JSON: %v\n%s", err, s)
	}
	return m
}

func jsonOf(v any) string { return string(toJSON(v)) }

func TestGeminiToOpenAIRequest(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string // expected pivot body (JSON, compared structurally)
		info GeminiRequestInfo
	}{
		{
			name: "text with system instruction and generation config",
			in: `{"systemInstruction":{"parts":[{"text":"be brief"},{"text":"be kind"}]},
				"contents":[{"role":"user","parts":[{"text":"hel"},{"text":"lo"}]}],
				"generationConfig":{"maxOutputTokens":128,"temperature":0.5,"topP":0.9,"topK":40,"seed":7,"candidateCount":2,
					"stopSequences":["a","b"],"presencePenalty":0.1,"frequencyPenalty":0.2,"responseLogprobs":true,"logprobs":3}}`,
			want: `{"messages":[{"role":"system","content":"be brief\nbe kind"},{"role":"user","content":"hello"}],
				"max_tokens":128,"temperature":0.5,"top_p":0.9,"top_k":40,"seed":7,"n":2,"stop":["a","b"],
				"presence_penalty":0.1,"frequency_penalty":0.2,"logprobs":true,"top_logprobs":3}`,
			info: GeminiRequestInfo{Candidates: 2},
		},
		{
			name: "snake_case spellings",
			in: `{"system_instruction":{"parts":[{"text":"s"}]},"contents":[{"parts":[{"text":"u"}]}],
				"generation_config":{"max_output_tokens":9,"top_p":0.1,"stop_sequences":["x"],"response_mime_type":"application/json"}}`,
			want: `{"messages":[{"role":"system","content":"s"},{"role":"user","content":"u"}],"max_tokens":9,"top_p":0.1,"stop":["x"],
				"response_format":{"type":"json_object"}}`,
		},
		{
			name: "inline image, audio and a file",
			in: `{"contents":[{"role":"user","parts":[{"text":"what is this"},{"inlineData":{"mimeType":"image/png","data":"QUJD"}},
				{"inline_data":{"mime_type":"audio/wav","data":"UklG"}},{"inlineData":{"mimeType":"application/pdf","data":"JVBE"}},
				{"fileData":{"mimeType":"image/jpeg","fileUri":"https://example.com/a.jpg"}}]}]}`,
			want: `{"messages":[{"role":"user","content":[{"type":"text","text":"what is this"},
				{"type":"image_url","image_url":{"url":"data:image/png;base64,QUJD"}},
				{"type":"input_audio","input_audio":{"data":"UklG","format":"wav"}},
				{"type":"file","file":{"file_data":"data:application/pdf;base64,JVBE"}},
				{"type":"image_url","image_url":{"url":"https://example.com/a.jpg"}}]}]}`,
		},
		{
			name: "function calls and responses are paired by name in order",
			in: `{"contents":[
				{"role":"user","parts":[{"text":"weather in two cities"}]},
				{"role":"model","parts":[{"text":"checking","thought":true},{"text":"let me look"},
					{"functionCall":{"name":"get_weather","args":{"city":"Paris"}}},{"functionCall":{"name":"get_weather","args":{"city":"Rome"}}}]},
				{"role":"user","parts":[{"functionResponse":{"name":"get_weather","response":{"content":"sunny"}}},
					{"functionResponse":{"name":"get_weather","response":{"temp":21,"unit":"C"}}},{"text":"thanks"}]}],
				"tools":[{"functionDeclarations":[{"name":"get_weather","description":"d",
					"parameters":{"type":"OBJECT","properties":{"city":{"type":"STRING","nullable":true},"days":{"type":"ARRAY","items":{"type":"INTEGER"},"minItems":"1"}},"required":["city"]}}]}],
				"toolConfig":{"functionCallingConfig":{"mode":"ANY","allowedFunctionNames":["get_weather"]}}}`,
			want: `{"messages":[{"role":"user","content":"weather in two cities"},
				{"role":"assistant","content":"let me look","reasoning_content":"checking","tool_calls":[
					{"id":"call_g0","type":"function","function":{"name":"get_weather","arguments":"{\"city\":\"Paris\"}"}},
					{"id":"call_g1","type":"function","function":{"name":"get_weather","arguments":"{\"city\":\"Rome\"}"}}]},
				{"role":"tool","tool_call_id":"call_g0","content":"sunny"},
				{"role":"tool","tool_call_id":"call_g1","content":"{\"temp\":21,\"unit\":\"C\"}"},
				{"role":"user","content":"thanks"}],
				"tools":[{"type":"function","function":{"name":"get_weather","description":"d",
					"parameters":{"type":"object","properties":{"city":{"type":["string","null"]},"days":{"type":"array","items":{"type":"integer"},"minItems":1}},"required":["city"]}}}],
				"tool_choice":{"type":"function","function":{"name":"get_weather"}}}`,
		},
		{
			name: "thinking config, response schema, safety settings and built-in tools",
			in: `{"contents":[{"role":"user","parts":[{"text":"q"}]}],
				"generationConfig":{"thinkingConfig":{"thinkingBudget":8192,"includeThoughts":true},
					"responseMimeType":"application/json","responseSchema":{"type":"OBJECT","properties":{"a":{"type":"NUMBER"}}}},
				"safetySettings":[{"category":"HARM_CATEGORY_HARASSMENT","threshold":"BLOCK_NONE"}],
				"cachedContent":"cachedContents/x","tools":[{"googleSearch":{}},{"code_execution":{}}]}`,
			want: `{"messages":[{"role":"user","content":"q"}],"reasoning_effort":"high",
				"thinkingConfig":{"thinkingBudget":8192,"includeThoughts":true},
				"response_format":{"type":"json_schema","json_schema":{"name":"response","schema":{"type":"object","properties":{"a":{"type":"number"}}}}},
				"safetySettings":[{"category":"HARM_CATEGORY_HARASSMENT","threshold":"BLOCK_NONE"}],"cachedContent":"cachedContents/x",
				"tools":[{"googleSearch":{}},{"codeExecution":{}}]}`,
			info: GeminiRequestInfo{IncludeThoughts: true, NativeTools: []string{"codeExecution", "googleSearch"}, CachedContent: true},
		},
		{
			name: "thinking level and a zero budget",
			in:   `{"contents":"plain string","generationConfig":{"thinkingConfig":{"thinkingLevel":"LOW","thinkingBudget":0}}}`,
			want: `{"messages":[{"role":"user","content":"plain string"}],"reasoning_effort":"low","thinkingConfig":{"thinkingLevel":"low","thinkingBudget":0}}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := mustObj(t, tc.in)
			before := jsonOf(in)
			got, info, err := GeminiToOpenAIRequest(in)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if jsonOf(in) != before {
				t.Fatal("the input was mutated")
			}
			// tool ids of functionCall parts with signatures are checked separately; here they are plain.
			var gotN, wantN any
			_ = json.Unmarshal(toJSON(got), &gotN)
			_ = json.Unmarshal([]byte(tc.want), &wantN)
			if !reflect.DeepEqual(gotN, wantN) {
				t.Fatalf("pivot mismatch\n got: %s\nwant: %s", jsonOf(gotN), jsonOf(wantN))
			}
			if !reflect.DeepEqual(info, tc.info) {
				t.Fatalf("info %+v, want %+v", info, tc.info)
			}
		})
	}
}

func TestGeminiToOpenAIRequestErrors(t *testing.T) {
	for name, in := range map[string]string{
		"no contents":                   `{}`,
		"empty contents":                `{"contents":[]}`,
		"contents entry not object":     `{"contents":[1]}`,
		"bad role":                      `{"contents":[{"role":"system","parts":[{"text":"x"}]}]}`,
		"orphan function response":      `{"contents":[{"role":"user","parts":[{"functionResponse":{"name":"f","response":{}}}]}]}`,
		"function call without name":    `{"contents":[{"role":"model","parts":[{"functionCall":{"args":{}}}]},{"role":"user","parts":[{"text":"x"}]}]}`,
		"file reference to a non-image": `{"contents":[{"role":"user","parts":[{"fileData":{"mimeType":"video/mp4","fileUri":"files/abc"}}]}]}`,
		"inline data without mime":      `{"contents":[{"role":"user","parts":[{"inlineData":{"data":"QQ=="}}]}]}`,
		"unknown part":                  `{"contents":[{"role":"user","parts":[{"mystery":{}}]}]}`,
		"only empty parts":              `{"contents":[{"role":"user","parts":[{}]}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := GeminiToOpenAIRequest(mustObj(t, in))
			var ce *core.Error
			if !errors.As(err, &ce) || ce.Status != 400 {
				t.Fatalf("want a 400, got %v", err)
			}
		})
	}
}

// A Gemini request translated to the pivot and on to a Gemini upstream keeps call ids and thought signatures.
func TestGeminiPivotRoundTripKeepsSignatures(t *testing.T) {
	in := mustObj(t, `{"contents":[{"role":"user","parts":[{"text":"q"}]},
		{"role":"model","parts":[{"functionCall":{"id":"fc_1","name":"f","args":{"a":1}},"thoughtSignature":"c2ln"}]},
		{"role":"user","parts":[{"functionResponse":{"id":"fc_1","name":"f","response":{"output":"ok"}}}]}],
		"tools":[{"functionDeclarations":[{"name":"f","parameters":{"type":"OBJECT","properties":{"a":{"type":"INTEGER"}}}}]}]}`)
	pivot, _, err := GeminiToOpenAIRequest(in)
	if err != nil {
		t.Fatal(err)
	}
	back, err := OpenAIToGeminiRequest(pivot, "gemini-3-pro", GeminiOptions{})
	if err != nil {
		t.Fatal(err)
	}
	contents := back["contents"].([]any)
	call := contents[1].(map[string]any)["parts"].([]any)[0].(map[string]any)
	if call["thoughtSignature"] != "c2ln" || call["functionCall"].(map[string]any)["id"] != "fc_1" {
		t.Fatalf("signature / id lost: %s", jsonOf(back))
	}
	fr := contents[2].(map[string]any)["parts"].([]any)[0].(map[string]any)["functionResponse"].(map[string]any)
	if fr["name"] != "f" || fr["id"] != "fc_1" {
		t.Fatalf("function response: %s", jsonOf(back))
	}
}

func TestOpenAIToGeminiResponse(t *testing.T) {
	cases := []struct {
		name string
		in   string
		opt  GeminiResponseOptions
		want string
	}{
		{
			name: "text with usage",
			in: `{"id":"chatcmpl-1","model":"m","choices":[{"index":0,"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}],
				"usage":{"prompt_tokens":10,"completion_tokens":7,"total_tokens":17,"prompt_tokens_details":{"cached_tokens":4},"completion_tokens_details":{"reasoning_tokens":3}}}`,
			want: `{"candidates":[{"content":{"role":"model","parts":[{"text":"hi"}]},"finishReason":"STOP","index":0}],
				"usageMetadata":{"promptTokenCount":10,"candidatesTokenCount":4,"thoughtsTokenCount":3,"cachedContentTokenCount":4,"totalTokenCount":17},
				"modelVersion":"m","responseId":"chatcmpl-1"}`,
		},
		{
			name: "reasoning is a thought part only when asked for",
			in:   `{"choices":[{"message":{"content":"a","reasoning_content":"because"},"finish_reason":"length"}]}`,
			opt:  GeminiResponseOptions{IncludeThoughts: true, ModelVersion: "served"},
			want: `{"candidates":[{"content":{"role":"model","parts":[{"text":"because","thought":true},{"text":"a"}]},"finishReason":"MAX_TOKENS","index":0}],"modelVersion":"served"}`,
		},
		{
			name: "reasoning dropped by default",
			in:   `{"choices":[{"message":{"content":"a","reasoning_content":"because"},"finish_reason":"stop"}]}`,
			want: `{"candidates":[{"content":{"role":"model","parts":[{"text":"a"}]},"finishReason":"STOP","index":0}]}`,
		},
		{
			name: "tool calls, content filter, several choices",
			in: `{"choices":[
				{"index":0,"message":{"content":null,"tool_calls":[{"id":"call_9","type":"function","function":{"name":"f","arguments":"{\"a\":1}"}},
					{"id":"call_x__id__ZmNfMQ__ts__c2ln","type":"function","function":{"name":"g","arguments":"not json"}}]},"finish_reason":"tool_calls"},
				{"index":1,"message":{"content":""},"finish_reason":"content_filter"}]}`,
			want: `{"candidates":[
				{"content":{"role":"model","parts":[{"functionCall":{"name":"f","args":{"a":1},"id":"call_9"}},
					{"functionCall":{"name":"g","args":{},"id":"fc_1"},"thoughtSignature":"sig"}]},"finishReason":"STOP","index":0},
				{"content":{"role":"model","parts":[{"text":""}]},"finishReason":"SAFETY","index":1}]}`,
		},
		{
			name: "content parts array and generated image",
			in:   `{"choices":[{"message":{"content":[{"type":"text","text":"see "},{"type":"text","text":"this"}],"images":[{"image_url":{"url":"data:image/png;base64,QUJD"}}]},"finish_reason":"stop"}]}`,
			want: `{"candidates":[{"content":{"role":"model","parts":[{"text":"see this"},{"inlineData":{"mimeType":"image/png","data":"QUJD"}}]},"finishReason":"STOP","index":0}]}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := OpenAIToGeminiResponse([]byte(tc.in), tc.opt)
			if err != nil {
				t.Fatal(err)
			}
			var gotN, wantN any
			_ = json.Unmarshal(got, &gotN)
			_ = json.Unmarshal([]byte(tc.want), &wantN)
			if !reflect.DeepEqual(gotN, wantN) {
				t.Fatalf("\n got: %s\nwant: %s", got, jsonOf(wantN))
			}
		})
	}
	if _, err := OpenAIToGeminiResponse([]byte(`{"error":{"message":"boom","type":"rate_limit_error"}}`), GeminiResponseOptions{}); err == nil || core.AsError(err).Status != 429 {
		t.Fatalf("in-band error: %v", err)
	}
	if _, err := OpenAIToGeminiResponse([]byte(`{"choices":[]}`), GeminiResponseOptions{}); err == nil {
		t.Fatal("no choices must be an error")
	}
	if _, err := OpenAIToGeminiResponse([]byte(`nope`), GeminiResponseOptions{}); err == nil {
		t.Fatal("garbage must be an error")
	}
}

func gnEvents(chunks ...string) core.Stream {
	evs := make([]core.StreamEvent, len(chunks))
	for i, c := range chunks {
		evs[i] = core.StreamEvent{Data: []byte(c)}
	}
	return NewSliceStream(evs)
}

func gnDrain(t *testing.T, s core.Stream) ([]map[string]any, error) {
	t.Helper()
	var out []map[string]any
	for {
		ev, err := s.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return out, nil
			}
			return out, err
		}
		if ev.Event != "" {
			t.Fatalf("Gemini chunks have no SSE event name: %q", ev.Event)
		}
		var m map[string]any
		if json.Unmarshal(ev.Data, &m) != nil {
			t.Fatalf("chunk is not JSON: %s", ev.Data)
		}
		out = append(out, m)
	}
}

func TestOpenAIToGeminiStream(t *testing.T) {
	t.Run("text then finish, usage in a trailing chunk", func(t *testing.T) {
		s := OpenAIToGeminiStream(gnEvents(
			`{"id":"c1","model":"m","choices":[{"index":0,"delta":{"role":"assistant","content":""}}]}`,
			`{"id":"c1","choices":[{"index":0,"delta":{"reasoning_content":"hmm"}}]}`,
			`{"id":"c1","choices":[{"index":0,"delta":{"content":"he"}}]}`,
			`{"id":"c1","choices":[{"index":0,"delta":{"content":"llo"}}]}`,
			`{"id":"c1","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`,
			`{"id":"c1","choices":[],"usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}}`,
			`[DONE]`,
		), GeminiResponseOptions{IncludeThoughts: true})
		chunks, err := gnDrain(t, s)
		if err != nil {
			t.Fatal(err)
		}
		if len(chunks) != 4 {
			t.Fatalf("want thought, 2 text chunks and the closing chunk, got %d: %v", len(chunks), chunks)
		}
		first := chunks[0]["candidates"].([]any)[0].(map[string]any)["content"].(map[string]any)["parts"].([]any)[0].(map[string]any)
		if first["thought"] != true || first["text"] != "hmm" {
			t.Fatalf("thought chunk: %v", chunks[0])
		}
		last := chunks[3]
		c := last["candidates"].([]any)[0].(map[string]any)
		if c["finishReason"] != "STOP" || last["usageMetadata"].(map[string]any)["totalTokenCount"].(float64) != 5 || last["responseId"] != "c1" {
			t.Fatalf("closing chunk: %v", last)
		}
		for _, ch := range chunks[:3] {
			if _, has := ch["candidates"].([]any)[0].(map[string]any)["finishReason"]; has || ch["usageMetadata"] != nil {
				t.Fatalf("only the last chunk closes: %v", ch)
			}
		}
	})
	t.Run("streamed tool call arguments are assembled into one functionCall", func(t *testing.T) {
		s := OpenAIToGeminiStream(gnEvents(
			`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"f","arguments":""}}]}}]}`,
			`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"a\":"}}]}}]}`,
			`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"1}"}},{"index":1,"id":"call_2","function":{"name":"g","arguments":"{}"}}]}}]}`,
			`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`,
		), GeminiResponseOptions{})
		chunks, err := gnDrain(t, s)
		if err != nil || len(chunks) != 1 {
			t.Fatalf("want one closing chunk: %v %v", chunks, err)
		}
		parts := chunks[0]["candidates"].([]any)[0].(map[string]any)["content"].(map[string]any)["parts"].([]any)
		f := parts[0].(map[string]any)["functionCall"].(map[string]any)
		g := parts[1].(map[string]any)["functionCall"].(map[string]any)
		if len(parts) != 2 || f["name"] != "f" || f["args"].(map[string]any)["a"].(float64) != 1 || f["id"] != "call_1" || g["name"] != "g" {
			t.Fatalf("function calls: %v", parts)
		}
	})
	t.Run("a stream cut before its finish reason still closes", func(t *testing.T) {
		chunks, err := gnDrain(t, OpenAIToGeminiStream(gnEvents(`{"choices":[{"index":0,"delta":{"content":"par"}}]}`), GeminiResponseOptions{}))
		if err != nil || len(chunks) != 2 || chunks[1]["candidates"].([]any)[0].(map[string]any)["finishReason"] != "STOP" {
			t.Fatalf("%v %v", chunks, err)
		}
	})
	t.Run("in-band error", func(t *testing.T) {
		_, err := gnDrain(t, OpenAIToGeminiStream(gnEvents(
			`{"choices":[{"index":0,"delta":{"content":"a"}}]}`, `{"error":{"message":"overloaded","type":"overloaded_error"}}`), GeminiResponseOptions{}))
		if err == nil || core.AsError(err).Status != 503 {
			t.Fatalf("want the upstream's error, got %v", err)
		}
	})
	t.Run("reasoning is dropped unless asked for, garbage chunks are skipped", func(t *testing.T) {
		chunks, err := gnDrain(t, OpenAIToGeminiStream(gnEvents(`not json`,
			`{"choices":[{"index":0,"delta":{"reasoning_content":"secret"}}]}`, `{"choices":[{"index":0,"delta":{"content":"x"},"finish_reason":"stop"}]}`), GeminiResponseOptions{}))
		if err != nil || strings.Contains(jsonOf(chunks), "secret") {
			t.Fatalf("%v %v", chunks, err)
		}
	})
}

// Through the Anthropic converter: an Anthropic upstream stream becomes Gemini chunks.
func TestAnthropicStreamToGeminiChunks(t *testing.T) {
	src := NewSliceStream([]core.StreamEvent{
		{Event: "message_start", Data: []byte(`{"type":"message_start","message":{"id":"msg_1","model":"claude","usage":{"input_tokens":5,"output_tokens":0}}}`)},
		{Event: "content_block_start", Data: []byte(`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`)},
		{Event: "content_block_delta", Data: []byte(`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"bonjour"}}`)},
		{Event: "content_block_stop", Data: []byte(`{"type":"content_block_stop","index":0}`)},
		{Event: "message_delta", Data: []byte(`{"type":"message_delta","delta":{"stop_reason":"max_tokens"},"usage":{"output_tokens":4}}`)},
		{Event: "message_stop", Data: []byte(`{"type":"message_stop"}`)},
	})
	chunks, err := gnDrain(t, OpenAIToGeminiStream(AnthropicToOpenAIStream(src, "claude", true), GeminiResponseOptions{}))
	if err != nil {
		t.Fatal(err)
	}
	all := jsonOf(chunks)
	last := chunks[len(chunks)-1]
	if !strings.Contains(all, "bonjour") || last["candidates"].([]any)[0].(map[string]any)["finishReason"] != "MAX_TOKENS" ||
		last["usageMetadata"].(map[string]any)["promptTokenCount"].(float64) != 5 || last["usageMetadata"].(map[string]any)["candidatesTokenCount"].(float64) != 4 {
		t.Fatalf("chunks: %s", all)
	}
}

func TestGeminiEmbedConversions(t *testing.T) {
	out, batch, err := GeminiEmbedToOpenAIRequest(mustObj(t, `{"content":{"parts":[{"text":"a"},{"text":"b"}]},"outputDimensionality":256,"taskType":"RETRIEVAL_QUERY"}`))
	if err != nil || batch || out["input"] != "ab" || jsonOf(out["dimensions"]) != "256" || out["task_type"] != "RETRIEVAL_QUERY" {
		t.Fatalf("embedContent: %v %v %v", out, batch, err)
	}
	out, batch, err = GeminiEmbedToOpenAIRequest(mustObj(t, `{"requests":[{"content":{"parts":[{"text":"x"}]}},{"content":{"parts":[{"text":"y"}]}}]}`))
	if err != nil || !batch || jsonOf(out["input"]) != `["x","y"]` {
		t.Fatalf("batchEmbedContents: %v %v %v", out, batch, err)
	}
	for _, bad := range []string{`{}`, `{"content":{"parts":[]}}`, `{"content":{"parts":[{"inlineData":{}}]}}`, `{"requests":[]}`, `{"requests":[1]}`} {
		if _, _, err := GeminiEmbedToOpenAIRequest(mustObj(t, bad)); err == nil {
			t.Fatalf("%s must be refused", bad)
		}
	}
	resp := `{"data":[{"index":1,"embedding":[0.3]},{"index":0,"embedding":[0.1,0.2]}],"usage":{"prompt_tokens":2}}`
	single, err := OpenAIToGeminiEmbedResponse([]byte(resp), false)
	if err != nil || string(single) != `{"embedding":{"values":[0.1,0.2]}}` {
		t.Fatalf("single: %s %v", single, err)
	}
	many, err := OpenAIToGeminiEmbedResponse([]byte(resp), true)
	if err != nil || string(many) != `{"embeddings":[{"values":[0.1,0.2]},{"values":[0.3]}]}` {
		t.Fatalf("batch: %s %v", many, err)
	}
	if _, err := OpenAIToGeminiEmbedResponse([]byte(`{"data":[{"embedding":"base64"}]}`), false); err == nil {
		t.Fatal("a non-array embedding must be an error")
	}
}

func TestRealtimeEventParsing(t *testing.T) {
	for in, want := range map[string]string{
		`{"type":"response.done","response":{}}`:    "response.done",
		` { "type" : "session.update" ,"x":1}`:      "session.update",
		`{"event_id":"e","type":"response.create"}`: "response.create",
		`{"type":"a\"b"}`:                           `a"b`,
		`[]`:                                        "",
		`{"type":5}`:                                "",
		`not json`:                                  "",
	} {
		if got := RealtimeEventType([]byte(in)); got != want {
			t.Errorf("RealtimeEventType(%s) = %q, want %q", in, got, want)
		}
	}
	done := `{"type":"response.done","response":{"id":"resp_1","status":"completed","output":[{"content":[{"type":"output_text","text":"hi "},{"type":"output_audio","transcript":"there"}]}],
		"usage":{"total_tokens":253,"input_tokens":132,"output_tokens":121,
		"input_token_details":{"text_tokens":32,"audio_tokens":100,"cached_tokens":64,"cached_tokens_details":{"text_tokens":24,"audio_tokens":40}},
		"output_token_details":{"text_tokens":30,"audio_tokens":91}}}}`
	r, ok := ParseRealtimeResponseDone([]byte(done), true, 1024)
	want := core.Usage{PromptTokens: 132, CompletionTokens: 121, CacheReadTokens: 64, AudioInputTokens: 100, AudioOutputTokens: 91, AudioCacheReadTokens: 40}
	if !ok || !r.HasUsage || r.Usage != want || r.ID != "resp_1" || r.Text != "hi there" {
		t.Fatalf("response.done: %+v", r)
	}
	if r, ok := ParseRealtimeResponseDone([]byte(`{"type":"response.done","response":{"id":"r","status":"cancelled"}}`), false, 0); !ok || r.HasUsage {
		t.Fatalf("no usage: %+v", r)
	}
	if u, _, ok := ParseRealtimeTranscriptionUsage([]byte(`{"usage":{"type":"tokens","input_tokens":9,"output_tokens":3,"input_token_details":{"audio_tokens":9}}}`)); !ok || u.PromptTokens != 9 || u.AudioInputTokens != 9 {
		t.Fatalf("transcription tokens: %+v", u)
	}
	if _, sec, ok := ParseRealtimeTranscriptionUsage([]byte(`{"usage":{"type":"duration","seconds":3}}`)); ok || sec != 3 {
		t.Fatalf("transcription duration: %v %v", sec, ok)
	}
}

func TestMapRealtimeClientTexts(t *testing.T) {
	up := strings.ToUpper
	cases := []struct{ in, want string }{
		{`{"type":"conversation.item.create","item":{"type":"message","role":"user","content":[{"type":"input_text","text":"hi"},{"type":"input_audio","audio":"QUJD","transcript":"keep"}]}}`,
			`{"type":"conversation.item.create","item":{"type":"message","role":"user","content":[{"type":"input_text","text":"HI"},{"type":"input_audio","audio":"QUJD","transcript":"keep"}]}}`},
		{`{"type":"conversation.item.create","item":{"type":"function_call_output","call_id":"c","output":"result"}}`,
			`{"type":"conversation.item.create","item":{"type":"function_call_output","call_id":"c","output":"RESULT"}}`},
		{`{"type":"session.update","session":{"type":"realtime","instructions":"be nice","voice":"alloy"}}`,
			`{"type":"session.update","session":{"type":"realtime","instructions":"BE NICE","voice":"alloy"}}`},
		{`{"type":"response.create","response":{"instructions":"short","input":[{"type":"message","content":[{"type":"input_text","text":"q"}]}]}}`,
			`{"type":"response.create","response":{"instructions":"SHORT","input":[{"type":"message","content":[{"type":"input_text","text":"Q"}]}]}}`},
		{`{"type":"input_audio_buffer.append","audio":"abc"}`, `{"type":"input_audio_buffer.append","audio":"abc"}`},
	}
	for _, tc := range cases {
		in := mustObj(t, tc.in)
		before := jsonOf(in)
		got, _ := MapRealtimeClientTexts(in, up)
		var gotN, wantN any
		_ = json.Unmarshal(toJSON(got), &gotN)
		_ = json.Unmarshal([]byte(tc.want), &wantN)
		if !reflect.DeepEqual(gotN, wantN) {
			t.Errorf("\n got: %s\nwant: %s", jsonOf(got), tc.want)
		}
		if jsonOf(in) != before {
			t.Errorf("input mutated: %s", tc.in)
		}
	}
}

func FuzzGeminiNative(f *testing.F) {
	for _, s := range []string{
		`{"contents":[{"role":"user","parts":[{"text":"hi"}]}]}`,
		`{"contents":[{"role":"model","parts":[{"functionCall":{"name":"f","args":{"a":1}},"thoughtSignature":"c2ln"}]},{"role":"user","parts":[{"functionResponse":{"name":"f","response":{"x":1}}}]}],"tools":[{"functionDeclarations":[{"name":"f","parameters":{"type":"OBJECT","properties":{"a":{"type":"INTEGER","nullable":true}}}}]}]}`,
		`{"contents":"x","generationConfig":{"thinkingConfig":{"thinkingBudget":-1},"responseSchema":{"type":"ARRAY","items":{"anyOf":[{"type":"STRING"}]}}},"toolConfig":{"functionCallingConfig":{"mode":"ANY"}}}`,
		`{"requests":[{"content":{"parts":[{"text":"x"}]}}]}`,
		`{"choices":[{"index":0,"message":{"content":"x","tool_calls":[{"id":"a__ts__!!","function":{"name":"f","arguments":"{"}}]},"finish_reason":"stop"}],"usage":{"prompt_tokens":-5,"completion_tokens":1,"completion_tokens_details":{"reasoning_tokens":99}}}`,
		`{"choices":[{"index":3,"delta":{"content":"x","tool_calls":[{"index":70000,"id":"c","function":{"name":"f","arguments":"{}"}}]},"finish_reason":"length"}],"usage":{"prompt_tokens":1}}`,
		`{"type":"response.done","response":{"usage":{"input_tokens":1,"input_token_details":{"cached_tokens":9,"audio_tokens":-3}}}}`,
		`{"type":"conversation.item.create","item":{"content":[{"type":"input_text","text":"t"}]}}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64<<10 {
			return
		}
		// Request direction: never panics, never mutates, and what it accepts converts on to Gemini and Anthropic.
		if body, err := decodeObject(data); err == nil {
			before := jsonOf(body)
			pivot, _, cerr := GeminiToOpenAIRequest(body)
			if jsonOf(body) != before {
				t.Fatalf("GeminiToOpenAIRequest mutated its input")
			}
			if cerr == nil {
				if toJSON(pivot) == nil {
					t.Fatalf("pivot is not serializable")
				}
				msgs, _ := pivot["messages"].([]any)
				if len(msgs) == 0 {
					t.Fatalf("an accepted request must have messages")
				}
				_, _ = OpenAIToGeminiRequest(pivot, "gemini-3-flash", GeminiOptions{})
				_, _ = OpenAIToAnthropicRequest(pivot, 1024)
			}
			_, _, _ = GeminiEmbedToOpenAIRequest(body)
			if mapped, n := MapRealtimeClientTexts(body, strings.ToUpper); n < 0 || mapped == nil {
				t.Fatalf("MapRealtimeClientTexts: %d %v", n, mapped)
			}
			if jsonOf(body) != before {
				t.Fatalf("a text mapper mutated its input")
			}
		}
		// Response direction.
		for _, opt := range []GeminiResponseOptions{{}, {IncludeThoughts: true, ModelVersion: "m"}} {
			if out, err := OpenAIToGeminiResponse(data, opt); err == nil {
				var doc struct {
					Candidates []json.RawMessage `json:"candidates"`
					Usage      *struct {
						Prompt, Candidates, Thoughts, Total int64
					} `json:"usageMetadata"`
				}
				if json.Unmarshal(out, &doc) != nil || len(doc.Candidates) == 0 {
					t.Fatalf("converted response is not a GenerateContentResponse: %s", out)
				}
			}
			s := OpenAIToGeminiStream(gnEvents(string(data), string(data)), opt)
			for i := 0; i < 64; i++ {
				ev, err := s.Recv()
				if err != nil {
					break
				}
				if !json.Valid(ev.Data) {
					t.Fatalf("stream chunk is not JSON: %s", ev.Data)
				}
			}
		}
		_, _ = OpenAIToGeminiEmbedResponse(data, true)
		_ = RealtimeEventType(data)
		if r, ok := ParseRealtimeResponseDone(data, true, 256); ok {
			u := r.Usage
			if u.PromptTokens < 0 || u.CompletionTokens < 0 || u.CacheReadTokens > u.PromptTokens || u.AudioInputTokens > u.PromptTokens ||
				u.AudioOutputTokens > u.CompletionTokens || u.AudioCacheReadTokens > u.CacheReadTokens || len(r.Text) > 256 {
				t.Fatalf("usage out of bounds: %+v", r)
			}
		}
		_, _, _ = ParseRealtimeTranscriptionUsage(data)
	})
}
