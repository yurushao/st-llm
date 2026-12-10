package convert

import (
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"testing"

	"stllm/internal/core"
)

// Recorded-style Anthropic stream: thinking, text, two tool calls with fragmented JSON, pings, cache usage.
var anthropicFullStream = []string{
	`{"type":"message_start","message":{"id":"msg_01XYZ","type":"message","role":"assistant","model":"claude-sonnet-4-5","content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":25,"cache_creation_input_tokens":5,"cache_read_input_tokens":70,"output_tokens":1}}}`,
	`{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}`,
	`{"type":"ping"}`,
	`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"The user wants "}}`,
	`{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"weather."}}`,
	`{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"EqQBCgIYAhIM"}}`,
	`{"type":"content_block_stop","index":0}`,
	`{"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}`,
	`{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"我来查一下"}}`,
	`{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"天气。"}}`,
	`{"type":"content_block_stop","index":1}`,
	`{"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"toolu_01A","name":"get_weather","input":{}}}`,
	`{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":""}}`,
	`{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\"city\": \"Bei"}}`,
	`{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"jing\"}"}}`,
	`{"type":"content_block_stop","index":2}`,
	`{"type":"content_block_start","index":3,"content_block":{"type":"tool_use","id":"toolu_01B","name":"get_time","input":{}}}`,
	`{"type":"content_block_stop","index":3}`,
	`{"type":"message_delta","delta":{"stop_reason":"tool_use","stop_sequence":null},"usage":{"output_tokens":89}}`,
	`{"type":"message_stop"}`,
}

func TestAnthropicToOpenAIStream(t *testing.T) {
	for _, includeUsage := range []bool{true, false} {
		out, err := collect(AnthropicToOpenAIStream(NewSliceStream(anEvents(anthropicFullStream...)), "public-model", includeUsage))
		if err != nil {
			t.Fatal(err)
		}
		a := aggOpenAI(t, out)
		if a.ID != "chatcmpl-01XYZ" || a.Model != "public-model" {
			t.Errorf("id/model = %q %q", a.ID, a.Model)
		}
		if a.Reasoning != "The user wants weather." || a.Text != "我来查一下天气。" || a.Finish != "tool_calls" {
			t.Errorf("agg = %+v", a)
		}
		wantTools := []aggTool{{"toolu_01A", "get_weather", `{"city": "Beijing"}`}, {"toolu_01B", "get_time", `{}`}}
		if !reflect.DeepEqual(a.Tools, wantTools) {
			t.Errorf("tools = %+v", a.Tools)
		}
		if includeUsage {
			want := core.Usage{PromptTokens: 100, CompletionTokens: 89, CacheReadTokens: 70, CacheWriteTokens: 5}
			if a.Usage == nil || *a.Usage != want {
				t.Errorf("usage = %+v, want %+v", a.Usage, want)
			}
			last := out[len(out)-1]
			if !strings.Contains(string(last.Data), `"usage"`) {
				t.Errorf("usage chunk must be last: %s", last.Data)
			}
		} else if a.Usage != nil {
			t.Errorf("usage chunk emitted without includeUsage")
		}
	}
}

func TestAnthropicToOpenAIStreamGolden(t *testing.T) {
	src := anEvents(
		`{"type":"message_start","message":{"id":"msg_1","model":"claude-x","usage":{"input_tokens":3,"output_tokens":1}}}`,
		`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hi <b>&"}}`,
		`{"type":"content_block_stop","index":0}`,
		`{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":2}}`,
		`{"type":"message_stop"}`,
	)
	out, err := collect(AnthropicToOpenAIStream(NewSliceStream(src), "", true))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		`{"id":"chatcmpl-1","object":"chat.completion.chunk","created":0,"model":"claude-x","choices":[{"index":0,"delta":{"role":"assistant","content":""},"finish_reason":null}]}`,
		`{"id":"chatcmpl-1","object":"chat.completion.chunk","created":0,"model":"claude-x","choices":[{"index":0,"delta":{"content":"Hi <b>&"},"finish_reason":null}]}`,
		`{"id":"chatcmpl-1","object":"chat.completion.chunk","created":0,"model":"claude-x","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`,
		`{"id":"chatcmpl-1","object":"chat.completion.chunk","created":0,"model":"claude-x","choices":[],"usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}}`,
	}
	if len(out) != len(want) {
		t.Fatalf("got %d chunks, want %d", len(out), len(want))
	}
	for i, ev := range out {
		m := obj(t, string(ev.Data))
		m["created"] = 0
		jsonEq(t, want[i], m)
	}
	if strings.Contains(string(out[1].Data), "\\u00"+"3c") {
		t.Errorf("HTML escaping must be off: %s", out[1].Data)
	}
}

func TestAnthropicToOpenAIStreamErrors(t *testing.T) {
	head := []string{
		`{"type":"message_start","message":{"id":"msg_1","model":"m","usage":{"input_tokens":3}}}`,
		`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"par"}}`,
	}
	for errType, status := range map[string]int{"overloaded_error": 503, "rate_limit_error": 429, "api_error": 502, "invalid_request_error": 502} {
		src := anEvents(append(append([]string{}, head...), `{"type":"error","error":{"type":"`+errType+`","message":"boom"}}`)...)
		s := AnthropicToOpenAIStream(NewSliceStream(src), "", true)
		out, err := collect(s)
		ce := wantCoreErr(t, err, status)
		if !ce.Upstream || ce.Message != "boom" {
			t.Errorf("%s: %+v", errType, ce)
		}
		if a := aggOpenAI(t, out); a.Text != "par" {
			t.Errorf("events before the error must be delivered, got %+v", a)
		}
		if _, err2 := s.Recv(); err2 != err {
			t.Errorf("error must be sticky, got %v", err2)
		}
	}

	// Abrupt transport failure mid-stream propagates unchanged, after the buffered events.
	boom := errors.New("connection reset")
	es := &errStream{events: anEvents(head...), err: boom}
	s := AnthropicToOpenAIStream(es, "", true)
	out, err := collect(s)
	if err != boom {
		t.Fatalf("want source error, got %v", err)
	}
	if a := aggOpenAI(t, out); a.Text != "par" || a.Finish != "" || a.Usage != nil {
		t.Errorf("agg = %+v", a)
	}
	if err := s.Close(); err != nil || es.closed != 1 {
		t.Errorf("Close must propagate: %v %d", err, es.closed)
	}

	// Malformed JSON is an upstream failure.
	_, err = collect(AnthropicToOpenAIStream(NewSliceStream(anEvents(`{"type":`)), "", false))
	wantCoreErr(t, err, 502)

	// Truncated but clean EOF: no finish chunk is invented, usage is still reported.
	out, err = collect(AnthropicToOpenAIStream(NewSliceStream(anEvents(head...)), "", true))
	if err != nil {
		t.Fatal(err)
	}
	if a := aggOpenAI(t, out); a.Finish != "" || a.Usage == nil || a.Usage.PromptTokens != 3 {
		t.Errorf("agg = %+v", a)
	}
}

func TestAnthropicToOpenAIStreamOddShapes(t *testing.T) {
	// No message_start, text in content_block_start, complete tool input in content_block_start,
	// server tool blocks, event type only in the SSE event field.
	src := []core.StreamEvent{
		{Event: "content_block_start", Data: []byte(`{"index":0,"content_block":{"type":"text","text":"Hel"}}`)},
		{Event: "content_block_delta", Data: []byte(`{"index":0,"delta":{"type":"text_delta","text":"lo"}}`)},
		{Event: "content_block_stop", Data: []byte(`{"index":0}`)},
		{Event: "content_block_start", Data: []byte(`{"type":"content_block_start","index":1,"content_block":{"type":"server_tool_use","id":"srvtoolu_1","name":"web_search","input":{}}}`)},
		{Event: "content_block_delta", Data: []byte(`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"query\":1}"}}`)},
		{Event: "content_block_stop", Data: []byte(`{"type":"content_block_stop","index":1}`)},
		{Event: "content_block_start", Data: []byte(`{"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"toolu_9","name":"f","input":{"a":[1,2]}}}`)},
		{Event: "content_block_stop", Data: []byte(`{"type":"content_block_stop","index":2}`)},
		{Event: "message_delta", Data: []byte(`{"type":"message_delta","delta":{"stop_reason":"pause_turn"},"usage":{"output_tokens":4,"input_tokens":11}}`)},
		{Event: "future_event", Data: []byte(`{"type":"future_event","x":1}`)},
		{Event: "message_stop", Data: []byte(`{"type":"message_stop"}`)},
	}
	out, err := collect(AnthropicToOpenAIStream(NewSliceStream(src), "m", true))
	if err != nil {
		t.Fatal(err)
	}
	a := aggOpenAI(t, out)
	if a.Text != "Hello" || a.Finish != "stop" || !strings.HasPrefix(a.ID, "chatcmpl-") {
		t.Errorf("agg = %+v", a)
	}
	if want := []aggTool{{"toolu_9", "f", `{"a":[1,2]}`}}; !reflect.DeepEqual(a.Tools, want) {
		t.Errorf("tools = %+v", a.Tools)
	}
	if a.Usage == nil || a.Usage.PromptTokens != 11 || a.Usage.CompletionTokens != 4 {
		t.Errorf("usage = %+v", a.Usage)
	}
}

// Recorded-style DeepSeek stream: reasoning then content, empty-string deltas, usage in a trailing chunk
// that arrives AFTER the finish_reason chunk.
var deepseekStream = []string{
	`{"id":"chatcmpl-ds1","object":"chat.completion.chunk","created":1,"model":"deepseek-reasoner","choices":[{"index":0,"delta":{"role":"assistant","content":"","reasoning_content":null},"finish_reason":null}]}`,
	`{"id":"chatcmpl-ds1","object":"chat.completion.chunk","created":1,"model":"deepseek-reasoner","choices":[{"index":0,"delta":{"content":null,"reasoning_content":"先算"},"finish_reason":null}]}`,
	`{"id":"chatcmpl-ds1","object":"chat.completion.chunk","created":1,"model":"deepseek-reasoner","choices":[{"index":0,"delta":{"content":null,"reasoning_content":" 2+2"},"finish_reason":null}]}`,
	`{"id":"chatcmpl-ds1","object":"chat.completion.chunk","created":1,"model":"deepseek-reasoner","choices":[{"index":0,"delta":{"content":"","reasoning_content":null},"finish_reason":null}]}`,
	`{"id":"chatcmpl-ds1","object":"chat.completion.chunk","created":1,"model":"deepseek-reasoner","choices":[{"index":0,"delta":{"content":"答案","reasoning_content":null},"finish_reason":null}]}`,
	`{"id":"chatcmpl-ds1","object":"chat.completion.chunk","created":1,"model":"deepseek-reasoner","choices":[{"index":0,"delta":{"content":"是 4"},"finish_reason":null}]}`,
	`{"id":"chatcmpl-ds1","object":"chat.completion.chunk","created":1,"model":"deepseek-reasoner","choices":[{"index":0,"delta":{"content":""},"finish_reason":"stop"}]}`,
	`{"id":"chatcmpl-ds1","object":"chat.completion.chunk","created":1,"model":"deepseek-reasoner","choices":[],"usage":{"prompt_tokens":50,"completion_tokens":20,"total_tokens":70,"prompt_cache_hit_tokens":32,"prompt_cache_miss_tokens":18,"completion_tokens_details":{"reasoning_tokens":8}}}`,
}

// Recorded-style OpenAI stream with two parallel tool calls whose arguments arrive in fragments.
var openaiToolStream = []string{
	`{"id":"chatcmpl-t1","object":"chat.completion.chunk","created":1,"model":"gpt-x","choices":[{"index":0,"delta":{"role":"assistant","content":null},"finish_reason":null}]}`,
	`{"id":"chatcmpl-t1","object":"chat.completion.chunk","created":1,"model":"gpt-x","choices":[{"index":0,"delta":{"content":"Let me look."},"finish_reason":null}]}`,
	`{"id":"chatcmpl-t1","object":"chat.completion.chunk","created":1,"model":"gpt-x","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_A","type":"function","function":{"name":"get_weather","arguments":""}}]},"finish_reason":null}]}`,
	`{"id":"chatcmpl-t1","object":"chat.completion.chunk","created":1,"model":"gpt-x","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"city\":"}}]},"finish_reason":null}]}`,
	`{"id":"chatcmpl-t1","object":"chat.completion.chunk","created":1,"model":"gpt-x","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"北京\"}"}}]},"finish_reason":null}]}`,
	`{"id":"chatcmpl-t1","object":"chat.completion.chunk","created":1,"model":"gpt-x","choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"id":"call_B","type":"function","function":{"name":"get_time","arguments":""}}]},"finish_reason":null}]}`,
	`{"id":"chatcmpl-t1","object":"chat.completion.chunk","created":1,"model":"gpt-x","choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"function":{"arguments":"{}"}}]},"finish_reason":null}]}`,
	`{"id":"chatcmpl-t1","object":"chat.completion.chunk","created":1,"model":"gpt-x","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`,
	`{"id":"chatcmpl-t1","object":"chat.completion.chunk","created":1,"model":"gpt-x","choices":[],"usage":{"prompt_tokens":30,"completion_tokens":12,"total_tokens":42,"prompt_tokens_details":{"cached_tokens":10}}}`,
}

func TestOpenAIToAnthropicStream(t *testing.T) {
	out, err := collect(OpenAIToAnthropicStream(NewSliceStream(oaEvents(deepseekStream...)), "claude-alias"))
	if err != nil {
		t.Fatal(err)
	}
	a := aggAnthropic(t, out)
	if a.ID != "msg_ds1" || a.Model != "claude-alias" || a.Reasoning != "先算 2+2" || a.Text != "答案是 4" || a.Finish != "end_turn" || len(a.Tools) != 0 {
		t.Errorf("agg = %+v", a)
	}
	if want := (core.Usage{PromptTokens: 50, CompletionTokens: 20, CacheReadTokens: 32}); *a.Usage != want {
		t.Errorf("usage = %+v, want %+v", *a.Usage, want)
	}
	// Exact event sequence: thinking block, text block, then the delayed message_delta / message_stop.
	var seq []string
	for _, ev := range out {
		seq = append(seq, ev.Event)
	}
	wantSeq := "message_start content_block_start content_block_delta content_block_delta content_block_stop " +
		"content_block_start content_block_delta content_block_delta content_block_stop message_delta message_stop"
	if got := strings.Join(seq, " "); got != wantSeq {
		t.Errorf("sequence:\n got %s\nwant %s", got, wantSeq)
	}
	jsonEq(t, `{"type":"message_start","message":{"id":"msg_ds1","type":"message","role":"assistant","model":"claude-alias","content":[],"stop_reason":null,"stop_sequence":null,
		"usage":{"input_tokens":0,"output_tokens":0,"cache_read_input_tokens":0,"cache_creation_input_tokens":0}}}`, out[0].Data)
	jsonEq(t, `{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}`, out[1].Data)
	jsonEq(t, `{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"先算"}}`, out[2].Data)
	jsonEq(t, `{"type":"content_block_stop","index":0}`, out[4].Data)
	jsonEq(t, `{"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}`, out[5].Data)
	jsonEq(t, `{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"答案"}}`, out[6].Data)
	jsonEq(t, `{"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},
		"usage":{"input_tokens":18,"output_tokens":20,"cache_read_input_tokens":32,"cache_creation_input_tokens":0}}`, out[9].Data)
	jsonEq(t, `{"type":"message_stop"}`, out[10].Data)
}

func TestOpenAIToAnthropicStreamTools(t *testing.T) {
	out, err := collect(OpenAIToAnthropicStream(NewSliceStream(oaEvents(openaiToolStream...)), ""))
	if err != nil {
		t.Fatal(err)
	}
	a := aggAnthropic(t, out)
	if a.Model != "gpt-x" || a.Text != "Let me look." || a.Finish != "tool_use" {
		t.Errorf("agg = %+v", a)
	}
	want := []aggTool{{"call_A", "get_weather", `{"city":"北京"}`}, {"call_B", "get_time", `{}`}}
	if !reflect.DeepEqual(a.Tools, want) {
		t.Errorf("tools = %+v", a.Tools)
	}
	if u := (core.Usage{PromptTokens: 30, CompletionTokens: 12, CacheReadTokens: 10}); *a.Usage != u {
		t.Errorf("usage = %+v", *a.Usage)
	}
}

func TestOpenAIToAnthropicStreamProviderQuirks(t *testing.T) {
	chunk := func(delta, finish string) string {
		return fmt.Sprintf(`{"id":"c1","model":"m","choices":[{"index":0,"delta":%s,"finish_reason":%s}]}`, delta, finish)
	}
	cases := []struct {
		name   string
		events []string
		want   agg
	}{
		{
			name: "arguments in one piece, finish_reason stop with tool calls, usage on the finish chunk",
			events: []string{
				chunk(`{"role":"assistant","tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"f","arguments":"{\"a\":1}"}}]}`, `null`),
				`{"id":"c1","model":"m","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":4,"completion_tokens":2,"total_tokens":6}}`,
			},
			want: agg{Tools: []aggTool{{"call_1", "f", `{"a":1}`}}, Finish: "tool_use", Usage: &core.Usage{PromptTokens: 4, CompletionTokens: 2}},
		},
		{
			name: "index omitted: distinct ids separate the calls, id-less fragments continue the current one",
			events: []string{
				chunk(`{"tool_calls":[{"id":"call_1","type":"function","function":{"name":"f","arguments":"{\"a\""}}]}`, `null`),
				chunk(`{"tool_calls":[{"function":{"arguments":":1}"}}]}`, `null`),
				chunk(`{"tool_calls":[{"id":"call_2","type":"function","function":{"name":"g","arguments":"{}"}}]}`, `"tool_calls"`),
			},
			want: agg{Tools: []aggTool{{"call_1", "f", `{"a":1}`}, {"call_2", "g", `{}`}}, Finish: "tool_use"},
		},
		{
			name: "every call reuses index 0 with a new id; id repeated on each fragment",
			events: []string{
				chunk(`{"tool_calls":[{"index":0,"id":"call_1","function":{"name":"f","arguments":"{"}}]}`, `null`),
				chunk(`{"tool_calls":[{"index":0,"id":"call_1","function":{"name":"f","arguments":"}"}}]}`, `null`),
				chunk(`{"tool_calls":[{"index":0,"id":"call_2","function":{"name":"g","arguments":"{}"}}]}`, `null`),
			},
			want: agg{Tools: []aggTool{{"call_1", "f", `{}`}, {"call_2", "g", `{}`}}, Finish: "tool_use"},
		},
		{
			name: "two calls in one chunk, arguments as a JSON object, name after the first fragment",
			events: []string{
				chunk(`{"tool_calls":[{"index":0,"id":"call_1","function":{"arguments":"{\"x\""}},{"index":1,"id":"call_2","function":{"name":"g","arguments":{"y":2}}}]}`, `null`),
			},
			want: agg{Tools: []aggTool{{"call_1", "", `{"x"`}, {"call_2", "g", `{"y":2}`}}, Finish: "tool_use"},
		},
		{
			name: "name arrives after buffered argument fragments",
			events: []string{
				chunk(`{"tool_calls":[{"index":0,"function":{"arguments":"{\"x\""}}]}`, `null`),
				chunk(`{"tool_calls":[{"index":0,"id":"call_1","function":{"name":"f","arguments":":1"}}]}`, `null`),
				chunk(`{"tool_calls":[{"index":0,"function":{"arguments":"}"}}]}`, `null`),
			},
			want: agg{Tools: []aggTool{{"call_1", "f", `{"x":1}`}}, Finish: "tool_use"},
		},
		{
			name: "finish_reason and content in the same chunk; reasoning field alias; length",
			events: []string{
				chunk(`{"role":"assistant","reasoning":"r"}`, `null`),
				chunk(`{"content":"all at once"}`, `"length"`),
			},
			want: agg{Reasoning: "r", Text: "all at once", Finish: "max_tokens"},
		},
		{
			name: "text, tool, then text again opens a third block; n>1 choices are ignored",
			events: []string{
				chunk(`{"content":"a"}`, `null`),
				chunk(`{"tool_calls":[{"index":0,"id":"call_1","function":{"name":"f","arguments":"{}"}}]}`, `null`),
				`{"id":"c1","model":"m","choices":[{"index":1,"delta":{"content":"IGNORED"},"finish_reason":"stop"}]}`,
				chunk(`{"content":"b"}`, `"content_filter"`),
			},
			want: agg{Text: "ab", Tools: []aggTool{{"call_1", "f", `{}`}}, Finish: "refusal"},
		},
		{
			name: "no finish_reason at all and no usage",
			events: []string{
				chunk(`{"content":"x"}`, `null`),
			},
			want: agg{Text: "x", Finish: "end_turn"},
		},
		{
			name: "missing tool id gets a generated one",
			events: []string{
				chunk(`{"tool_calls":[{"index":0,"function":{"name":"f","arguments":"{}"}}]}`, `"tool_calls"`),
			},
			want: agg{Tools: []aggTool{{"GEN", "f", `{}`}}, Finish: "tool_use"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := collect(OpenAIToAnthropicStream(NewSliceStream(oaEvents(tc.events...)), ""))
			if err != nil {
				t.Fatal(err)
			}
			a := aggAnthropic(t, out)
			for i := range a.Tools {
				if i < len(tc.want.Tools) && tc.want.Tools[i].ID == "GEN" {
					if !strings.HasPrefix(a.Tools[i].ID, "call_") {
						t.Errorf("generated id = %q", a.Tools[i].ID)
					}
					a.Tools[i].ID = "GEN"
				}
			}
			if a.Text != tc.want.Text || a.Reasoning != tc.want.Reasoning || a.Finish != tc.want.Finish || !reflect.DeepEqual(a.Tools, tc.want.Tools) {
				t.Errorf("got %+v\nwant %+v", a, tc.want)
			}
			if tc.want.Usage != nil && *a.Usage != *tc.want.Usage {
				t.Errorf("usage = %+v, want %+v", *a.Usage, *tc.want.Usage)
			}
		})
	}
}

func TestOpenAIToAnthropicStreamErrors(t *testing.T) {
	head := deepseekStream[:5]

	// In-band error objects (string or numeric code).
	for payload, status := range map[string]int{
		`{"error":{"message":"boom","type":"server_error","code":"internal_error"}}`: 502,
		`{"error":{"message":"boom","type":"rate_limit_error","code":"rate_limit"}}`: 429,
		`{"error":{"message":"boom","code":429}}`:                                    429,
		`{"error":{"message":"boom","code":503,"type":"service_unavailable"}}`:       503,
		`{"error":"boom"}`: 502,
	} {
		s := OpenAIToAnthropicStream(NewSliceStream(oaEvents(append(append([]string{}, head...), payload)...)), "")
		out, err := collect(s)
		ce := wantCoreErr(t, err, status)
		if !ce.Upstream || ce.Message != "boom" {
			t.Errorf("%s: %+v", payload, ce)
		}
		// Events before the error are delivered; no message_delta/message_stop is fabricated.
		if last := out[len(out)-1].Event; last != "content_block_delta" {
			t.Errorf("last event before error = %q", last)
		}
		if _, err2 := s.Recv(); err2 != err {
			t.Errorf("error must be sticky")
		}
	}

	// Abrupt transport failure mid-stream propagates; Close propagates.
	boom := errors.New("unexpected EOF")
	es := &errStream{events: oaEvents(head...), err: boom}
	s := OpenAIToAnthropicStream(es, "")
	out, err := collect(s)
	if err != boom {
		t.Fatalf("want source error, got %v", err)
	}
	for _, ev := range out {
		if ev.Event == "message_delta" || ev.Event == "message_stop" {
			t.Errorf("must not fabricate %s after a transport failure", ev.Event)
		}
	}
	if err := s.Close(); err != nil || es.closed != 1 {
		t.Errorf("Close must propagate: %v %d", err, es.closed)
	}

	// Malformed JSON.
	_, err = collect(OpenAIToAnthropicStream(NewSliceStream(oaEvents(`{"choices":[`)), ""))
	wantCoreErr(t, err, 502)

	// Empty source: nothing is emitted.
	out, err = collect(OpenAIToAnthropicStream(NewSliceStream(nil), ""))
	if err != nil || len(out) != 0 {
		t.Errorf("empty source: %v %v", out, err)
	}

	// Interleaved fragments for a tool call whose block was already closed fail loudly.
	_, err = collect(OpenAIToAnthropicStream(NewSliceStream(oaEvents(
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"a","function":{"name":"f","arguments":"{"}}]}}]}`,
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"id":"b","function":{"name":"g","arguments":"{"}}]}}]}`,
		`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"}"}}]}}]}`,
	)), ""))
	wantCoreErr(t, err, 502)
}

// rechunk splits a string into pieces of the given rune size.
func rechunk(s string, n int) []string {
	r := []rune(s)
	var out []string
	for len(r) > 0 {
		k := n
		if k > len(r) {
			k = len(r)
		}
		out = append(out, string(r[:k]))
		r = r[k:]
	}
	return out
}

// Round-trip property: whatever the chunking, OpenAI -> Anthropic -> OpenAI preserves the concatenated
// reasoning, text, tool calls (id, name, arguments), finish reason and usage.
func TestStreamRoundTripProperty(t *testing.T) {
	reasoning := "先想一想：2+2=4，\"引号\" and \\ backslash"
	text := "答案是 4。Emoji 🎉 <tag> & \n newline"
	tools := []aggTool{
		{"call_1", "get_weather", `{"city":"北京","unit":"℃","nested":{"a":[1,2,{"b":null}]}}`},
		{"call_2", "noop", `{}`},
		{"call_3", "search", `{"q":"a \"quoted\" string"}`},
	}
	usage := core.Usage{PromptTokens: 120, CompletionTokens: 33, CacheReadTokens: 100}

	for size := 1; size <= 9; size++ {
		var events []string
		add := func(delta string, finish string) {
			events = append(events, fmt.Sprintf(`{"id":"chatcmpl-rt","model":"m","choices":[{"index":0,"delta":%s,"finish_reason":%s}]}`, delta, finish))
		}
		q := func(s string) string { return string(toJSON(s)) }
		add(`{"role":"assistant","content":""}`, "null")
		for _, p := range rechunk(reasoning, size) {
			add(`{"reasoning_content":`+q(p)+`}`, "null")
		}
		for _, p := range rechunk(text, size) {
			add(`{"content":`+q(p)+`}`, "null")
		}
		for i, tl := range tools {
			add(fmt.Sprintf(`{"tool_calls":[{"index":%d,"id":%s,"type":"function","function":{"name":%s,"arguments":""}}]}`, i, q(tl.ID), q(tl.Name)), "null")
			for _, p := range rechunk(tl.Args, size) {
				add(fmt.Sprintf(`{"tool_calls":[{"index":%d,"function":{"arguments":%s}}]}`, i, q(p)), "null")
			}
		}
		add(`{}`, `"tool_calls"`)
		events = append(events, `{"id":"chatcmpl-rt","model":"m","choices":[],"usage":{"prompt_tokens":120,"completion_tokens":33,"total_tokens":153,"prompt_tokens_details":{"cached_tokens":100}}}`)

		an := OpenAIToAnthropicStream(NewSliceStream(oaEvents(events...)), "")
		anOut, err := collect(an)
		if err != nil {
			t.Fatal(err)
		}
		mid := aggAnthropic(t, anOut)
		back, err := collect(AnthropicToOpenAIStream(NewSliceStream(anOut), "", true))
		if err != nil {
			t.Fatal(err)
		}
		got := aggOpenAI(t, back)
		for name, a := range map[string]agg{"anthropic": mid, "openai": got} {
			if a.Reasoning != reasoning || a.Text != text || !reflect.DeepEqual(a.Tools, tools) || a.Usage == nil || *a.Usage != usage {
				t.Fatalf("size %d (%s): round trip mismatch: %+v", size, name, a)
			}
		}
		if got.Finish != "tool_calls" || got.ID != "chatcmpl-rt" || got.Model != "m" {
			t.Fatalf("size %d: %+v", size, got)
		}
	}
}

// The reverse direction: Anthropic -> OpenAI -> Anthropic.
func TestStreamRoundTripAnthropic(t *testing.T) {
	oa, err := collect(AnthropicToOpenAIStream(NewSliceStream(anEvents(anthropicFullStream...)), "", true))
	if err != nil {
		t.Fatal(err)
	}
	an, err := collect(OpenAIToAnthropicStream(NewSliceStream(oa), ""))
	if err != nil {
		t.Fatal(err)
	}
	a := aggAnthropic(t, an)
	if a.ID != "msg_01XYZ" || a.Model != "claude-sonnet-4-5" || a.Reasoning != "The user wants weather." || a.Text != "我来查一下天气。" || a.Finish != "tool_use" {
		t.Errorf("agg = %+v", a)
	}
	want := []aggTool{{"toolu_01A", "get_weather", `{"city": "Beijing"}`}, {"toolu_01B", "get_time", `{}`}}
	if !reflect.DeepEqual(a.Tools, want) {
		t.Errorf("tools = %+v", a.Tools)
	}
	if u := (core.Usage{PromptTokens: 100, CompletionTokens: 89, CacheReadTokens: 70, CacheWriteTokens: 5}); *a.Usage != u {
		t.Errorf("usage = %+v", *a.Usage)
	}
}

func TestSliceStream(t *testing.T) {
	s := NewSliceStream(oaEvents(`{"a":1}`, `{"a":2}`))
	if ev, err := s.Recv(); err != nil || string(ev.Data) != `{"a":1}` {
		t.Fatal(ev, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal("Close must be idempotent")
	}
	if _, err := s.Recv(); err != io.EOF {
		t.Fatalf("Recv after Close = %v", err)
	}
	s = NewSliceStream(nil)
	if _, err := s.Recv(); err != io.EOF {
		t.Fatal(err)
	}
	if _, err := s.Recv(); err != io.EOF {
		t.Fatal("EOF must be sticky")
	}
}
