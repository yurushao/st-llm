package convert

import (
	"encoding/json"
	"testing"

	"stllm/internal/core"
)

var gmFuzzSeeds = []string{
	`{}`, `[]`, `null`, `"x"`, `1`, `{"messages":[]}`, `{"messages":[null,1,"x",{},{"role":"user"},{"role":"tool"},{"role":"assistant","tool_calls":[null,{},{"function":null},{"id":1,"function":{"name":2,"arguments":3}}]}]}`,
	`{"messages":[{"role":"user","content":[null,1,{"type":"text"},{"type":"image_url"},{"type":"image_url","image_url":"data:;base64,"},{"type":"file","file":null},{"type":"input_audio","input_audio":{"data":1}}]}],"tools":[null,{},{"type":"function"},{"function":{"name":"f","parameters":{"$ref":"#/a/b"}}},{"type":"function","function":{"name":"g","parameters":{"type":["x",null,1],"properties":{"p":1,"q":{"$ref":"#"}},"required":[1,"q"],"anyOf":[null,1],"items":[],"enum":[1,"a"]}}}],"tool_choice":{"function":null},"stop":[1,null],"n":"x","thinking":1,"reasoning_effort":2,"response_format":{"type":"json_schema","json_schema":null},"generationConfig":[],"modalities":[1]}`,
	`{"messages":[{"role":"assistant","tool_calls":[{"id":"call_x__id__@@@__ts__###","function":{"name":"f","arguments":"{\"a\":"}}]},{"role":"tool","tool_call_id":"call_x__id__@@@__ts__###","content":[{"type":"text","text":1}]}],"reasoning_effort":"high","thinking":{"type":"enabled","budget_tokens":"x"}}`,
	`{"candidates":[null,{"content":null},{"content":{"parts":[null,{"text":1},{"functionCall":null},{"functionCall":{"name":"f","args":[1]}},{"inlineData":{"data":1}}]},"finishReason":5,"index":"x"}],"usageMetadata":{"promptTokenCount":"x","candidatesTokenCount":-5,"thoughtsTokenCount":1e99},"promptFeedback":[],"error":[]}`,
	`{"candidates":{"a":1},"usageMetadata":[],"error":{"code":{},"message":1,"status":2}}`, `{"error":"x"}`, `{"promptFeedback":{"blockReason":"SAFETY"}}`,
	`{"candidates":[{"content":{"parts":[{"text":"a","thought":true},{"text":"b"},{"functionCall":{"id":"i","name":"f","args":{"x":1}},"thoughtSignature":"c2ln"}]},"finishReason":"STOP","index":0}],"usageMetadata":{"promptTokenCount":3,"candidatesTokenCount":2,"totalTokenCount":5},"responseId":"r"}`,
	`{"embeddings":[null,{"values":"x"},{"values":[1,"a",null]}],"usageMetadata":null}`, `{"predictions":[null,{"embeddings":{"values":[1e308,-1e308],"statistics":{"token_count":"x"}}}]}`,
	`{"input":["a",1,null],"dimensions":"x","task_type":1}`,
}

// FuzzGeminiConverters asserts that no Gemini converter panics on arbitrary input, that request converters never
// mutate their input, that everything emitted is valid JSON, and that stream errors are sticky.
func FuzzGeminiConverters(f *testing.F) {
	for _, s := range gmFuzzSeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if out, err := GeminiToOpenAIResponse(data, "m"); err == nil {
			if !json.Valid(out) {
				t.Fatalf("invalid JSON out: %s", out)
			}
			UsageFromOpenAI(out)
			if an, aerr := OpenAIToAnthropicResponse(out, "m"); aerr == nil && !json.Valid(an) {
				t.Fatalf("invalid JSON after the Anthropic pivot: %s", an)
			}
		}
		UsageFromGemini(data)
		GeminiResponseText(data)
		for _, b64 := range []bool{false, true} {
			if out, err := GeminiEmbedResponse(data, "m", b64); err == nil && !json.Valid(out) {
				t.Fatalf("invalid JSON out: %s", out)
			}
			if out, err := VertexEmbedResponse(data, "m", b64); err == nil && !json.Valid(out) {
				t.Fatalf("invalid JSON out: %s", out)
			}
		}
		for _, usage := range []bool{false, true} {
			s := GeminiToOpenAIStream(NewSliceStream([]core.StreamEvent{{Data: data}, {Data: []byte(gmFuzzSeeds[8])}, {Data: data}}), "m", usage)
			for i := 0; i < 1000; i++ {
				ev, err := s.Recv()
				if err != nil {
					if _, again := s.Recv(); again == nil {
						t.Fatal("event after a terminal error")
					}
					break
				}
				if !json.Valid(ev.Data) {
					t.Fatalf("invalid chunk: %s", ev.Data)
				}
			}
			_ = s.Close()
		}
		body, err := decodeObject(data)
		if err != nil {
			return
		}
		before := string(toJSON(body))
		for _, model := range []string{"gemini-2.5-flash", "gemini-3-pro-preview", ""} {
			for _, vertex := range []bool{false, true} {
				if out, err := OpenAIToGeminiRequest(body, model, GeminiOptions{Vertex: vertex}); err == nil {
					raw := toJSON(out)
					if raw == nil || !json.Valid(raw) {
						t.Fatalf("request not serializable: %v", out)
					}
					for k := range out {
						switch k {
						case "contents", "systemInstruction", "tools", "toolConfig", "generationConfig", "safetySettings", "cachedContent", "labels":
						default:
							t.Fatalf("unknown top-level field %q would be rejected by the API", k)
						}
					}
					contents := asSlice(out["contents"])
					if len(contents) == 0 || asMap(contents[0])["role"] != "user" {
						t.Fatalf("contents must start with a user turn: %s", raw)
					}
					for i, c := range contents {
						cm := asMap(c)
						if len(asSlice(cm["parts"])) == 0 || (cm["role"] != "user" && cm["role"] != "model") {
							t.Fatalf("content %d is malformed: %s", i, raw)
						}
						if i > 0 && asMap(contents[i-1])["role"] == cm["role"] {
							t.Fatalf("consecutive %s turns were not merged: %s", cm["role"], raw)
						}
					}
				}
			}
		}
		if out, err := GeminiEmbedRequest(body, "m"); err == nil && !json.Valid(out) {
			t.Fatalf("invalid JSON out: %s", out)
		}
		if out, err := VertexEmbedRequest(body); err == nil && !json.Valid(out) {
			t.Fatalf("invalid JSON out: %s", out)
		}
		if string(toJSON(body)) != before {
			t.Fatal("request converter mutated its input")
		}
	})
}
