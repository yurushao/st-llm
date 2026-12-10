package convert

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"testing"

	"stllm/internal/core"
)

var brFuzzSeeds = []string{
	`{}`, `[]`, `null`, `"x"`, `1`, `{"messages":[]}`, `{"messages":[null,1,"x",{},{"role":"user"}]}`,
	`{"messages":[{"role":"system","content":[null,{"type":"text","text":"s","cache_control":{}}]},{"role":"user","content":[null,1,{"type":"text"},{"type":"image_url"},{"type":"image_url","image_url":null},{"type":"file","file":null},{"type":""}]}]}`,
	`{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgo="}},{"type":"file","file":{"file_data":"data:application/pdf;base64,JVBERi0=","filename":"a b.pdf"}}]}]}`,
	`{"messages":[{"role":"assistant","content":null,"tool_calls":[null,{},{"function":null},{"id":1,"function":{"name":2,"arguments":3}},{"id":"a","function":{"name":"f","arguments":"{\"x\":1}"}},{"id":"a","function":{"name":"f","arguments":"[1]"}}],"thinking_blocks":[null,{"type":"thinking","thinking":1,"signature":"s"},{"type":"redacted_thinking","data":"d"}],"function_call":{"name":"g","arguments":{}}},{"role":"tool"},{"role":"tool","tool_call_id":"a","content":[null,{"type":"text","text":"r"},{"type":"image_url","image_url":"data:image/gif;base64,R0lGOD"}],"is_error":true},{"role":"function","name":"g","content":{"k":"v"}}],"tools":[null,{},{"function":{}},{"type":"function","function":{"name":"f","parameters":[]},"cache_control":1}],"tool_choice":{"function":null}}`,
	`{"messages":[{"role":"user","content":"x"}],"max_tokens":"x","max_completion_tokens":1e99,"temperature":"hot","top_p":[],"top_k":{},"stop":[1,null,"s"],"thinking":1,"reasoning_effort":7,"response_format":{"type":"json_schema","json_schema":{"schema":{"type":"object"}}},"additionalModelRequestFields":[1],"guardrailConfig":"g","tool_choice":"none"}`,
	`{"messages":[{"role":"user","content":"x"}],"thinking":{"type":"enabled","budget_tokens":2000},"reasoning_effort":"high","tools":[{"type":"function","function":{"name":"f"}}],"tool_choice":"required","additionalModelRequestFields":{"a":{"b":[1]}}}`,
	`{"output":{"message":{"role":"assistant","content":[null,1,{"text":1},{"text":"t"},{"toolUse":null},{"toolUse":{"toolUseId":1,"name":2,"input":"x"}},{"toolUse":{"toolUseId":"t","name":"json_tool_call","input":{"a":1}}},{"reasoningContent":{"reasoningText":{"text":"r","signature":5},"redactedContent":"d"}},{"reasoningContent":7}]}},"stopReason":5,"usage":{"inputTokens":"x","outputTokens":-5,"cacheReadInputTokens":1e99}}`,
	`{"output":[],"usage":[]}`, `{"output":{"message":[]}}`, `{"message":"boom","__type":"ThrottlingException"}`, `{"Message":1}`,
	`{"role":"assistant"}`, `{"contentBlockIndex":"x","start":{"toolUse":{"toolUseId":1,"name":"json_tool_call"}}}`,
	`{"contentBlockIndex":1,"start":{"toolUse":{"toolUseId":"a","name":"f"}}}`, `{"contentBlockIndex":1,"delta":{"toolUse":{"input":"{\"a\":"}}}`,
	`{"contentBlockIndex":-1,"delta":{"text":1,"toolUse":[],"reasoningContent":{"text":"t","signature":"s","redactedContent":"r"}}}`,
	`{"contentBlockIndex":1e99,"delta":null}`, `{"contentBlockIndex":1}`, `{"stopReason":"tool_use","additionalModelResponseFields":null}`,
	`{"usage":{"inputTokens":3,"outputTokens":4,"cacheWriteInputTokens":2},"metrics":{"latencyMs":1}}`, `{"metadata":{"usage":{"inputTokens":1}}}`,
	`{"contentBlockDelta":{"contentBlockIndex":0,"delta":{"text":"wrapped"}}}`,
	`{"input":"a","dimensions":"x"}`, `{"input":["a",1]}`, `{"input":["a","b"],"input_type":1,"embedding_types":[1],"normalize":"x"}`,
	`{"embedding":[1,"x",null,1e999],"inputTextTokenCount":"n"}`, `{"embeddings":[[1],2,null]}`, `{"embeddings":{"float":[[1.5]]}}`, `{"embeddingsByType":{"float":[1]}}`,
}

var brFuzzEventNames = []string{"messageStart", "contentBlockStart", "contentBlockDelta", "contentBlockStop", "messageStop", "metadata", "", "other"}

// FuzzBedrockConverters asserts no Bedrock entry point panics on arbitrary JSON (or arbitrary bytes), that the
// request converters never mutate their input, that whatever a converter emits is valid JSON, and that stream
// terminal states are sticky.
func FuzzBedrockConverters(f *testing.F) {
	for _, s := range brFuzzSeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		// Byte-level entry points accept anything.
		if out, err := BedrockToOpenAIResponse(data, "m"); err == nil {
			if !json.Valid(out) {
				t.Fatalf("invalid JSON out: %s", out)
			}
			if _, cerr := OpenAIToAnthropicResponse(out, "m"); cerr != nil {
				t.Fatalf("converted response is not a usable chat completion: %v\n%s", cerr, out)
			}
		} else {
			var ce *core.Error
			if !errors.As(err, &ce) {
				t.Fatalf("error is not a *core.Error: %v", err)
			}
		}
		if u, ok := UsageFromBedrock(data); ok && (u.PromptTokens < 0 || u.CompletionTokens < 0 || u.CacheReadTokens < 0 || u.CacheWriteTokens < 0) {
			t.Fatalf("negative usage: %+v", u)
		}
		for _, b64 := range []bool{false, true} {
			if out, err := BedrockEmbedResponse("m", [][]byte{data, data}, 3, b64); err == nil && !json.Valid(out) {
				t.Fatalf("invalid JSON out: %s", out)
			}
		}

		// The stream converter: the same payload under every event name, then a mid-stream failure.
		for _, includeUsage := range []bool{true, false} {
			var events []core.StreamEvent
			for _, name := range brFuzzEventNames {
				events = append(events, core.StreamEvent{Event: name, Data: data})
			}
			events = append(events, brEvents("contentBlockStart", `{"contentBlockIndex":1,"start":{"toolUse":{"toolUseId":"a","name":"f"}}}`,
				"contentBlockDelta", string(data), "contentBlockStop", string(data), "metadata", string(data), "messageStop", string(data))...)
			boom := core.NewError(502, core.CodeUpstreamError, "boom")
			for _, end := range []error{io.EOF, boom} {
				s := BedrockToOpenAIStream(&brFailingStream{events: append([]core.StreamEvent(nil), events...), err: end}, "m", includeUsage)
				for i := 0; ; i++ {
					ev, err := s.Recv()
					if err != nil {
						if err != end {
							t.Fatalf("terminal error %v, want %v", err, end)
						}
						if _, again := s.Recv(); again != end {
							t.Fatalf("terminal state not sticky: %v", again)
						}
						break
					}
					if !json.Valid(ev.Data) || ev.Event != "" {
						t.Fatalf("invalid chunk: %q %s", ev.Event, ev.Data)
					}
					if i > 10000 {
						t.Fatal("stream does not terminate")
					}
				}
				_ = s.Close()
			}
		}

		// Map-level entry points take any JSON object.
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		var body map[string]any
		if err := dec.Decode(&body); err != nil || body == nil {
			return
		}
		snapshot := toJSON(body)
		for _, model := range []string{"anthropic.claude-3-7-sonnet-20250219-v1:0", "us.amazon.nova-pro-v1:0", "meta.llama3"} {
			out, err := OpenAIToBedrockRequest(body, model, 256)
			if err != nil {
				var ce *core.Error
				if !errors.As(err, &ce) || ce.Status != 400 {
					t.Fatalf("request error is not a 400 *core.Error: %v", err)
				}
			} else {
				if j := toJSON(out); j == nil || !json.Valid(j) {
					t.Fatalf("request output is not JSON: %v", out)
				}
				brValidateConverse(t, out)
			}
		}
		for _, model := range []string{"amazon.titan-embed-text-v2:0", "amazon.titan-embed-image-v1", "cohere.embed-v4:0", "cohere.embed-english-v3", "x"} {
			bodies, err := BedrockEmbedRequests(body, model)
			if err != nil {
				var ce *core.Error
				if !errors.As(err, &ce) || ce.Status != 400 {
					t.Fatalf("embed error is not a 400 *core.Error: %v", err)
				}
			}
			for _, b := range bodies {
				if !json.Valid(b) {
					t.Fatalf("embed body is not JSON: %s", b)
				}
			}
		}
		if !bytes.Equal(snapshot, toJSON(body)) {
			t.Fatalf("input mutated:\nbefore %s\nafter  %s", snapshot, toJSON(body))
		}
	})
}
