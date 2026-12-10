package convert

import (
	"testing"

	"stllm/internal/core"
)

func TestAnthropicToOpenAIResponse(t *testing.T) {
	cases := []struct{ name, in, model, want string }{
		{
			name: "text with cache usage",
			in: `{"id":"msg_01abc","type":"message","role":"assistant","model":"claude-x","content":[{"type":"text","text":"Hello"},{"type":"text","text":" world"}],
				"stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":10,"cache_read_input_tokens":100,"cache_creation_input_tokens":20,"output_tokens":7}}`,
			want: `{"id":"chatcmpl-01abc","object":"chat.completion","created":0,"model":"claude-x","choices":[{"index":0,"message":{"role":"assistant","content":"Hello world"},"finish_reason":"stop","logprobs":null}],
				"usage":{"prompt_tokens":130,"completion_tokens":7,"total_tokens":137,"prompt_tokens_details":{"cached_tokens":100},"cache_creation_input_tokens":20}}`,
		},
		{
			name:  "thinking, tool_use, model override",
			model: "public-name",
			in: `{"id":"msg_02","type":"message","role":"assistant","model":"claude-x","content":[
				{"type":"thinking","thinking":"let me think","signature":"sig=="},
				{"type":"tool_use","id":"toolu_1","name":"get_weather","input":{"city":"上海","days":2}},
				{"type":"tool_use","id":"toolu_2","name":"noop","input":{}}],
				"stop_reason":"tool_use","usage":{"input_tokens":5,"output_tokens":9}}`,
			want: `{"id":"chatcmpl-02","object":"chat.completion","created":0,"model":"public-name","choices":[{"index":0,"message":{"role":"assistant","content":null,
				"reasoning_content":"let me think","thinking_blocks":[{"type":"thinking","thinking":"let me think","signature":"sig=="}],
				"tool_calls":[{"id":"toolu_1","type":"function","function":{"name":"get_weather","arguments":"{\"city\":\"上海\",\"days\":2}"}},
					{"id":"toolu_2","type":"function","function":{"name":"noop","arguments":"{}"}}]},"finish_reason":"tool_calls","logprobs":null}],
				"usage":{"prompt_tokens":5,"completion_tokens":9,"total_tokens":14}}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := AnthropicToOpenAIResponse([]byte(tc.in), tc.model)
			if err != nil {
				t.Fatal(err)
			}
			m := obj(t, string(got))
			if n, ok := toInt(m["created"]); !ok || n <= 0 {
				t.Fatalf("created not set: %v", m["created"])
			}
			m["created"] = 0
			jsonEq(t, tc.want, m)
		})
	}
}

func TestFinishReasonMapping(t *testing.T) {
	for stop, want := range map[string]string{
		"end_turn": "stop", "max_tokens": "length", "tool_use": "tool_calls", "stop_sequence": "stop",
		"refusal": "content_filter", "pause_turn": "stop", "model_context_window_exceeded": "length", "": "stop",
	} {
		got, err := AnthropicToOpenAIResponse([]byte(`{"id":"msg_1","content":[],"stop_reason":"`+stop+`"}`), "")
		if err != nil {
			t.Fatal(err)
		}
		if fr := str(asMap(asSlice(obj(t, string(got))["choices"])[0])["finish_reason"]); fr != want {
			t.Errorf("stop_reason %q -> %q, want %q", stop, fr, want)
		}
	}
	for finish, want := range map[string]string{
		"stop": "end_turn", "length": "max_tokens", "tool_calls": "tool_use", "function_call": "tool_use", "content_filter": "refusal", "": "end_turn",
	} {
		got, err := OpenAIToAnthropicResponse([]byte(`{"id":"x","choices":[{"message":{"content":"a"},"finish_reason":"`+finish+`"}]}`), "")
		if err != nil {
			t.Fatal(err)
		}
		if sr := str(obj(t, string(got))["stop_reason"]); sr != want {
			t.Errorf("finish_reason %q -> %q, want %q", finish, sr, want)
		}
	}
}

func TestOpenAIToAnthropicResponse(t *testing.T) {
	cases := []struct{ name, in, model, want string }{
		{
			name: "text with cached tokens and reasoning",
			in: `{"id":"chatcmpl-9x","object":"chat.completion","created":1,"model":"deepseek-reasoner","choices":[{"index":0,
				"message":{"role":"assistant","content":"答案是 4","reasoning_content":"2+2"},"finish_reason":"stop"}],
				"usage":{"prompt_tokens":120,"completion_tokens":30,"total_tokens":150,"prompt_tokens_details":{"cached_tokens":100},"completion_tokens_details":{"reasoning_tokens":12}}}`,
			want: `{"id":"msg_9x","type":"message","role":"assistant","model":"deepseek-reasoner","content":[
				{"type":"thinking","thinking":"2+2","signature":""},{"type":"text","text":"答案是 4"}],
				"stop_reason":"end_turn","stop_sequence":null,
				"usage":{"input_tokens":20,"output_tokens":30,"cache_read_input_tokens":100,"cache_creation_input_tokens":0}}`,
		},
		{
			name:  "tool calls with invalid arguments and finish_reason stop",
			model: "claude-alias",
			in: `{"id":"abc","model":"qwen","choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[
				{"id":"call_1","type":"function","function":{"name":"f","arguments":"{\"a\":1}"}},
				{"id":"call_2","type":"function","function":{"name":"g","arguments":""}},
				{"id":"call_3","type":"function","function":{"name":"h","arguments":"[1,2]"}}]},"finish_reason":"stop"}],
				"usage":{"prompt_tokens":3,"completion_tokens":4,"total_tokens":7}}`,
			want: `{"id":"msg_abc","type":"message","role":"assistant","model":"claude-alias","content":[
				{"type":"tool_use","id":"call_1","name":"f","input":{"a":1}},
				{"type":"tool_use","id":"call_2","name":"g","input":{}},
				{"type":"tool_use","id":"call_3","name":"h","input":{}}],
				"stop_reason":"tool_use","stop_sequence":null,
				"usage":{"input_tokens":3,"output_tokens":4,"cache_read_input_tokens":0,"cache_creation_input_tokens":0}}`,
		},
		{
			name: "matched stop string (vLLM stop_reason) and no usage",
			in:   `{"id":"chatcmpl-1","model":"m","choices":[{"index":0,"message":{"role":"assistant","content":"abc"},"finish_reason":"stop","stop_reason":"END"}]}`,
			want: `{"id":"msg_1","type":"message","role":"assistant","model":"m","content":[{"type":"text","text":"abc"}],
				"stop_reason":"stop_sequence","stop_sequence":"END","usage":{"input_tokens":0,"output_tokens":0,"cache_read_input_tokens":0,"cache_creation_input_tokens":0}}`,
		},
		{
			name: "empty content",
			in:   `{"id":"chatcmpl-1","model":"m","choices":[{"index":0,"message":{"role":"assistant","content":""},"finish_reason":"length"}]}`,
			want: `{"id":"msg_1","type":"message","role":"assistant","model":"m","content":[],
				"stop_reason":"max_tokens","stop_sequence":null,"usage":{"input_tokens":0,"output_tokens":0,"cache_read_input_tokens":0,"cache_creation_input_tokens":0}}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := OpenAIToAnthropicResponse([]byte(tc.in), tc.model)
			if err != nil {
				t.Fatal(err)
			}
			jsonEq(t, tc.want, got)
		})
	}
}

func TestResponseErrors(t *testing.T) {
	_, err := AnthropicToOpenAIResponse([]byte(`not json`), "")
	wantCoreErr(t, err, 502)
	_, err = OpenAIToAnthropicResponse([]byte(`[]`), "")
	wantCoreErr(t, err, 502)
	_, err = AnthropicToOpenAIResponse([]byte(`{"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}`), "")
	if ce := wantCoreErr(t, err, 503); !ce.Upstream || ce.Message != "Overloaded" {
		t.Fatalf("bad error: %+v", ce)
	}
	_, err = OpenAIToAnthropicResponse([]byte(`{"error":{"message":"slow down","type":"rate_limit_error","code":429}}`), "")
	wantCoreErr(t, err, 429)
	_, err = OpenAIToAnthropicResponse([]byte(`{"id":"x","choices":[]}`), "")
	wantCoreErr(t, err, 502)
}

func TestResponseIDs(t *testing.T) {
	if openAIID("msg_abc") != "chatcmpl-abc" || openAIID("xyz") != "chatcmpl-xyz" || openAIID("chatcmpl-1") != "chatcmpl-1" {
		t.Fatal("openAIID")
	}
	if anthropicID("chatcmpl-abc") != "msg_abc" || anthropicID("xyz") != "msg_xyz" || anthropicID("msg_1") != "msg_1" {
		t.Fatal("anthropicID")
	}
	a, b := openAIID(""), openAIID("")
	if a == b || len(a) != len("chatcmpl-")+24 {
		t.Fatalf("random ids: %q %q", a, b)
	}
	if got := anthropicID(""); len(got) != len("msg_")+24 {
		t.Fatalf("random id: %q", got)
	}
}

func TestUsageExtraction(t *testing.T) {
	oa := []struct {
		name, in string
		want     core.Usage
		ok       bool
	}{
		{"openai details", `{"usage":{"prompt_tokens":100,"completion_tokens":50,"total_tokens":150,"prompt_tokens_details":{"cached_tokens":80},"completion_tokens_details":{"reasoning_tokens":20}}}`,
			core.Usage{PromptTokens: 100, CompletionTokens: 50, CacheReadTokens: 80, ReasoningTokens: 20}, true},
		{"deepseek cache hit", `{"usage":{"prompt_tokens":100,"completion_tokens":5,"total_tokens":105,"prompt_cache_hit_tokens":64,"prompt_cache_miss_tokens":36}}`,
			core.Usage{PromptTokens: 100, CompletionTokens: 5, CacheReadTokens: 64}, true},
		{"kimi top-level cached_tokens", `{"usage":{"prompt_tokens":10,"completion_tokens":5,"cached_tokens":8}}`,
			core.Usage{PromptTokens: 10, CompletionTokens: 5, CacheReadTokens: 8}, true},
		{"embeddings", `{"object":"list","data":[],"usage":{"prompt_tokens":8,"total_tokens":8}}`, core.Usage{PromptTokens: 8}, true},
		{"float and null numbers", `{"usage":{"prompt_tokens":8.0,"completion_tokens":null,"total_tokens":10}}`, core.Usage{PromptTokens: 8, CompletionTokens: 2}, true},
		{"cache write extension", `{"usage":{"prompt_tokens":130,"completion_tokens":7,"total_tokens":137,"prompt_tokens_details":{"cached_tokens":100},"cache_creation_input_tokens":20}}`,
			core.Usage{PromptTokens: 130, CompletionTokens: 7, CacheReadTokens: 100, CacheWriteTokens: 20}, true},
		{"no usage", `{"id":"x"}`, core.Usage{}, false},
		{"null usage", `{"usage":null}`, core.Usage{}, false},
		{"garbage", `nope`, core.Usage{}, false},
	}
	for _, tc := range oa {
		got, ok := UsageFromOpenAI([]byte(tc.in))
		if ok != tc.ok || got != tc.want {
			t.Errorf("UsageFromOpenAI %s: got %+v %v, want %+v %v", tc.name, got, ok, tc.want, tc.ok)
		}
	}
	got, ok := UsageFromAnthropic([]byte(`{"usage":{"input_tokens":10,"cache_read_input_tokens":100,"cache_creation_input_tokens":20,"output_tokens":7}}`))
	want := core.Usage{PromptTokens: 130, CompletionTokens: 7, CacheReadTokens: 100, CacheWriteTokens: 20}
	if !ok || got != want {
		t.Errorf("UsageFromAnthropic: got %+v %v, want %+v", got, ok, want)
	}
	if got.Total() != 137 {
		t.Errorf("Total = %d", got.Total())
	}
	if _, ok := UsageFromAnthropic([]byte(`{"type":"message"}`)); ok {
		t.Error("UsageFromAnthropic without usage must report false")
	}
}

// Usage must survive a response translation in both directions (prompt includes cache; input excludes it).
func TestUsageRoundTripThroughResponses(t *testing.T) {
	an := `{"id":"msg_1","model":"m","content":[{"type":"text","text":"x"}],"stop_reason":"end_turn","usage":{"input_tokens":10,"cache_read_input_tokens":100,"cache_creation_input_tokens":20,"output_tokens":7}}`
	want, _ := UsageFromAnthropic([]byte(an))
	oa, err := AnthropicToOpenAIResponse([]byte(an), "")
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := UsageFromOpenAI(oa); !ok || got != want {
		t.Fatalf("after ->OpenAI: %+v, want %+v", got, want)
	}
	back, err := OpenAIToAnthropicResponse(oa, "")
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := UsageFromAnthropic(back); !ok || got != want {
		t.Fatalf("after ->Anthropic: %+v, want %+v", got, want)
	}
	jsonEq(t, `{"input_tokens":10,"output_tokens":7,"cache_read_input_tokens":100,"cache_creation_input_tokens":20}`, obj(t, string(back))["usage"])
}
