package convert

import (
	"reflect"
	"testing"
)

func TestOpenAIToAnthropicRequest(t *testing.T) {
	cases := []struct {
		name       string
		in         string
		defaultMax int
		want       string
	}{
		{
			name:       "plain with default max_tokens",
			in:         `{"model":"claude-x","messages":[{"role":"user","content":"你好"}]}`,
			defaultMax: 2048,
			want:       `{"model":"claude-x","max_tokens":2048,"messages":[{"role":"user","content":"你好"}]}`,
		},
		{
			name: "fallback max_tokens when no default",
			in:   `{"messages":[{"role":"user","content":"hi"}]}`,
			want: `{"max_tokens":4096,"messages":[{"role":"user","content":"hi"}]}`,
		},
		{
			name: "max_completion_tokens wins over max_tokens",
			in:   `{"messages":[{"role":"user","content":"hi"}],"max_tokens":10,"max_completion_tokens":20}`,
			want: `{"max_tokens":20,"messages":[{"role":"user","content":"hi"}]}`,
		},
		{
			name: "system string, developer and parts are joined",
			in: `{"messages":[
				{"role":"system","content":"You are helpful."},
				{"role":"developer","content":[{"type":"text","text":"Be brief."},{"type":"text","text":"Use Chinese."}]},
				{"role":"user","content":"hi"},
				{"role":"system","content":"late system"}],"max_tokens":5}`,
			want: `{"max_tokens":5,"system":"You are helpful.\n\nBe brief.\n\nUse Chinese.\n\nlate system","messages":[{"role":"user","content":"hi"}]}`,
		},
		{
			name: "system with cache_control stays a block array",
			in: `{"messages":[
				{"role":"system","content":[{"type":"text","text":"big prompt","cache_control":{"type":"ephemeral"}}]},
				{"role":"system","content":"tail"},
				{"role":"user","content":"hi"}],"max_tokens":5}`,
			want: `{"max_tokens":5,"system":[{"type":"text","text":"big prompt","cache_control":{"type":"ephemeral"}},{"type":"text","text":"tail"}],
				"messages":[{"role":"user","content":"hi"}]}`,
		},
		{
			name: "multimodal data url and http url",
			in: `{"messages":[{"role":"user","content":[
				{"type":"text","text":"what is this"},
				{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgo=","detail":"high"}},
				{"type":"image_url","image_url":{"url":"https://example.com/a.jpg"}},
				{"type":"image_url","image_url":{"url":"data:;base64,/9j/4AAQ"}},
				{"type":"input_audio","input_audio":{"data":"xx","format":"wav"}}]}],"max_tokens":5}`,
			want: `{"max_tokens":5,"messages":[{"role":"user","content":[
				{"type":"text","text":"what is this"},
				{"type":"image","source":{"type":"base64","media_type":"image/png","data":"iVBORw0KGgo="}},
				{"type":"image","source":{"type":"url","url":"https://example.com/a.jpg"}},
				{"type":"image","source":{"type":"base64","media_type":"image/jpeg","data":"/9j/4AAQ"}}]}]}`,
		},
		{
			name: "tools, parallel tool calls and merged tool results",
			in: `{"messages":[
				{"role":"user","content":"weather in Beijing and Shanghai?"},
				{"role":"assistant","content":null,"tool_calls":[
					{"id":"call_1","type":"function","function":{"name":"get_weather","arguments":"{\"city\":\"Beijing\",\"days\":3}"}},
					{"id":"functions.get_weather:1","type":"function","function":{"name":"get_weather","arguments":""}},
					{"id":"call_3","type":"function","function":{"name":"get_weather","arguments":"{not json"}}]},
				{"role":"tool","tool_call_id":"call_1","content":"sunny"},
				{"role":"tool","tool_call_id":"functions.get_weather:1","content":[{"type":"text","text":"rain"}]},
				{"role":"tool","tool_call_id":"call_3","content":""},
				{"role":"user","content":"thanks"}],
				"tools":[
					{"type":"function","function":{"name":"get_weather","description":"Get weather","parameters":{"type":"object","properties":{"city":{"type":"string"}},"required":["city"]}}},
					{"type":"function","function":{"name":"noop"}}],
				"tool_choice":"required","parallel_tool_calls":false,"max_tokens":100}`,
			want: `{"max_tokens":100,"messages":[
				{"role":"user","content":"weather in Beijing and Shanghai?"},
				{"role":"assistant","content":[
					{"type":"tool_use","id":"call_1","name":"get_weather","input":{"city":"Beijing","days":3}},
					{"type":"tool_use","id":"functions_get_weather_1","name":"get_weather","input":{}},
					{"type":"tool_use","id":"call_3","name":"get_weather","input":{}}]},
				{"role":"user","content":[
					{"type":"tool_result","tool_use_id":"call_1","content":"sunny"},
					{"type":"tool_result","tool_use_id":"functions_get_weather_1","content":[{"type":"text","text":"rain"}]},
					{"type":"tool_result","tool_use_id":"call_3","content":""},
					{"type":"text","text":"thanks"}]}],
				"tools":[
					{"name":"get_weather","description":"Get weather","input_schema":{"type":"object","properties":{"city":{"type":"string"}},"required":["city"]}},
					{"name":"noop","input_schema":{"type":"object","properties":{}}}],
				"tool_choice":{"type":"any","disable_parallel_tool_use":true}}`,
		},
		{
			name: "assistant text plus tool call, consecutive users merge",
			in: `{"messages":[
				{"role":"user","content":"a"},{"role":"user","content":"b"},
				{"role":"assistant","content":"let me check","tool_calls":[{"id":"c1","type":"function","function":{"name":"f","arguments":"{}"}}]},
				{"role":"tool","tool_call_id":"c1","content":"ok"},
				{"role":"assistant","content":""},
				{"role":"assistant","content":"done"}],
				"tools":[{"type":"function","function":{"name":"f","parameters":{"type":"object"}}}],
				"tool_choice":{"type":"function","function":{"name":"f"}},"max_tokens":9}`,
			want: `{"max_tokens":9,"messages":[
				{"role":"user","content":[{"type":"text","text":"a"},{"type":"text","text":"b"}]},
				{"role":"assistant","content":[{"type":"text","text":"let me check"},{"type":"tool_use","id":"c1","name":"f","input":{}}]},
				{"role":"user","content":[{"type":"tool_result","tool_use_id":"c1","content":"ok"}]},
				{"role":"assistant","content":"done"}],
				"tools":[{"name":"f","input_schema":{"type":"object"}}],
				"tool_choice":{"type":"tool","name":"f"}}`,
		},
		{
			name: "tool_choice without tools is dropped; none and auto",
			in:   `{"messages":[{"role":"user","content":"x"}],"tool_choice":"auto","parallel_tool_calls":false,"max_tokens":1}`,
			want: `{"max_tokens":1,"messages":[{"role":"user","content":"x"}]}`,
		},
		{
			name: "tool_choice none keeps no parallel flag",
			in: `{"messages":[{"role":"user","content":"x"}],"tools":[{"type":"function","function":{"name":"f"}}],
				"tool_choice":"none","parallel_tool_calls":false,"max_tokens":1}`,
			want: `{"max_tokens":1,"messages":[{"role":"user","content":"x"}],"tools":[{"name":"f","input_schema":{"type":"object","properties":{}}}],"tool_choice":{"type":"none"}}`,
		},
		{
			name: "parallel_tool_calls false without tool_choice",
			in: `{"messages":[{"role":"user","content":"x"}],"tools":[{"type":"function","function":{"name":"f"}}],
				"parallel_tool_calls":false,"max_tokens":1}`,
			want: `{"max_tokens":1,"messages":[{"role":"user","content":"x"}],"tools":[{"name":"f","input_schema":{"type":"object","properties":{}}}],"tool_choice":{"type":"auto","disable_parallel_tool_use":true}}`,
		},
		{
			name: "sampling params, stop string, user, stream; OpenAI-only params dropped",
			in: `{"model":"m","messages":[{"role":"user","content":"x"}],"max_tokens":7,"temperature":1.7,"top_p":0.9,"top_k":40,
				"stop":"END","stream":true,"user":"u-1","n":2,"logprobs":true,"logit_bias":{"1":2},"presence_penalty":0.5,
				"frequency_penalty":0.5,"seed":7,"stream_options":{"include_usage":true},"service_tier":"auto","store":true,"unknown_field":{"a":1}}`,
			want: `{"model":"m","max_tokens":7,"messages":[{"role":"user","content":"x"}],"temperature":1,"top_p":0.9,"top_k":40,
				"stop_sequences":["END"],"stream":true,"metadata":{"user_id":"u-1"}}`,
		},
		{
			name: "temperature in range is kept, negative clamps, stop array filtered",
			in:   `{"messages":[{"role":"user","content":"x"}],"max_tokens":7,"temperature":0.3,"stop":["a","",3,"b"]}`,
			want: `{"max_tokens":7,"messages":[{"role":"user","content":"x"}],"temperature":0.3,"stop_sequences":["a","b"]}`,
		},
		{
			name: "client thinking passes through unchanged and drops conflicting sampling",
			in: `{"messages":[{"role":"user","content":"x"}],"max_tokens":20000,"thinking":{"type":"enabled","budget_tokens":8000},
				"reasoning_effort":"low","temperature":0.2,"top_k":5,"top_p":0.5,
				"tools":[{"type":"function","function":{"name":"f"}}],"tool_choice":"required"}`,
			want: `{"max_tokens":20000,"messages":[{"role":"user","content":"x"}],"thinking":{"type":"enabled","budget_tokens":8000},
				"tools":[{"name":"f","input_schema":{"type":"object","properties":{}}}],"tool_choice":{"type":"auto"}}`,
		},
		{
			name: "thinking disabled keeps sampling",
			in:   `{"messages":[{"role":"user","content":"x"}],"max_tokens":10,"thinking":{"type":"disabled"},"temperature":0.2}`,
			want: `{"max_tokens":10,"messages":[{"role":"user","content":"x"}],"thinking":{"type":"disabled"},"temperature":0.2}`,
		},
		{
			name: "reasoning_effort maps to budget and raises max_tokens above it; top_p >= 0.95 survives",
			in:   `{"messages":[{"role":"user","content":"x"}],"max_tokens":1000,"reasoning_effort":"medium","temperature":0.2,"top_p":0.95}`,
			want: `{"max_tokens":5096,"messages":[{"role":"user","content":"x"}],"thinking":{"type":"enabled","budget_tokens":4096},"top_p":0.95}`,
		},
		{
			name: "reasoning_effort high with ample max_tokens",
			in:   `{"messages":[{"role":"user","content":"x"}],"max_tokens":32000,"reasoning_effort":"high"}`,
			want: `{"max_tokens":32000,"messages":[{"role":"user","content":"x"}],"thinking":{"type":"enabled","budget_tokens":16384}}`,
		},
		{
			name: "unknown reasoning_effort is ignored",
			in:   `{"messages":[{"role":"user","content":"x"}],"max_tokens":10,"reasoning_effort":"none","temperature":0.5}`,
			want: `{"max_tokens":10,"messages":[{"role":"user","content":"x"}],"temperature":0.5}`,
		},
		{
			name: "response_format json_object appends a system instruction",
			in:   `{"messages":[{"role":"system","content":"S"},{"role":"user","content":"x"}],"max_tokens":10,"response_format":{"type":"json_object"}}`,
			want: `{"max_tokens":10,"system":"S\n\n` + jsonObjectInstruction + `","messages":[{"role":"user","content":"x"}]}`,
		},
		{
			name: "response_format json_schema embeds the schema",
			in:   `{"messages":[{"role":"user","content":"x"}],"max_tokens":10,"response_format":{"type":"json_schema","json_schema":{"name":"p","schema":{"type":"object"}}}}`,
			want: `{"max_tokens":10,"system":"` + jsonObjectInstruction + ` The JSON object must conform to this JSON Schema:\n{\"type\":\"object\"}","messages":[{"role":"user","content":"x"}]}`,
		},
		{
			name: "assistant reasoning_content is dropped, signed thinking_blocks are replayed",
			in: `{"messages":[{"role":"user","content":"x"},
				{"role":"assistant","content":"a","reasoning_content":"hidden","thinking_blocks":[{"type":"thinking","thinking":"t","signature":"sig"}]},
				{"role":"user","content":"y"}],"max_tokens":10}`,
			want: `{"max_tokens":10,"messages":[{"role":"user","content":"x"},
				{"role":"assistant","content":[{"type":"thinking","thinking":"t","signature":"sig"},{"type":"text","text":"a"}]},
				{"role":"user","content":"y"}]}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := obj(t, tc.in)
			snapshot := deepCopy(in)
			got, err := OpenAIToAnthropicRequest(in, tc.defaultMax)
			if err != nil {
				t.Fatal(err)
			}
			jsonEq(t, tc.want, got)
			if !reflect.DeepEqual(in, snapshot) {
				t.Fatal("input body was mutated")
			}
		})
	}
}

func TestAnthropicToOpenAIRequest(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{
			name: "plain",
			in:   `{"model":"deepseek-chat","max_tokens":1024,"messages":[{"role":"user","content":"你好"}]}`,
			want: `{"model":"deepseek-chat","max_tokens":1024,"messages":[{"role":"user","content":"你好"}]}`,
		},
		{
			name: "system string",
			in:   `{"system":"Be brief.","max_tokens":5,"messages":[{"role":"user","content":"hi"}]}`,
			want: `{"max_tokens":5,"messages":[{"role":"system","content":"Be brief."},{"role":"user","content":"hi"}]}`,
		},
		{
			name: "system blocks with cache_control are flattened",
			in: `{"system":[{"type":"text","text":"A","cache_control":{"type":"ephemeral"}},{"type":"text","text":"B"}],"max_tokens":5,
				"messages":[{"role":"user","content":[{"type":"text","text":"one","cache_control":{"type":"ephemeral"}},{"type":"text","text":"two"}]}]}`,
			want: `{"max_tokens":5,"messages":[{"role":"system","content":"A\n\nB"},{"role":"user","content":"one\n\ntwo"}]}`,
		},
		{
			name: "multimodal and documents",
			in: `{"max_tokens":5,"messages":[{"role":"user","content":[
				{"type":"image","source":{"type":"base64","media_type":"image/png","data":"iVBORw0KGgo="}},
				{"type":"image","source":{"type":"url","url":"https://example.com/a.jpg"}},
				{"type":"image","source":{"type":"file","file_id":"file_1"}},
				{"type":"document","source":{"type":"text","media_type":"text/plain","data":"doc text"}},
				{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"JVBERi0="}},
				{"type":"text","text":"describe"}]}]}`,
			want: `{"max_tokens":5,"messages":[{"role":"user","content":[
				{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgo="}},
				{"type":"image_url","image_url":{"url":"https://example.com/a.jpg"}},
				{"type":"text","text":"doc text"},
				{"type":"text","text":"describe"}]}]}`,
		},
		{
			name: "tools, parallel tool_use, tool_result variants, thinking dropped",
			in: `{"max_tokens":50,"messages":[
				{"role":"user","content":"weather?"},
				{"role":"assistant","content":[
					{"type":"thinking","thinking":"hmm","signature":"sig"},
					{"type":"redacted_thinking","data":"xxx"},
					{"type":"text","text":"Checking"},
					{"type":"text","text":" now."},
					{"type":"tool_use","id":"toolu_1","name":"get_weather","input":{"city":"北京","n":3}},
					{"type":"tool_use","id":"toolu_2","name":"get_weather","input":{}}]},
				{"role":"user","content":[
					{"type":"tool_result","tool_use_id":"toolu_1","content":"sunny"},
					{"type":"tool_result","tool_use_id":"toolu_2","is_error":true,"content":[
						{"type":"text","text":"boom"},{"type":"text","text":"trace"},
						{"type":"image","source":{"type":"base64","media_type":"image/png","data":"AAAA"}}]},
					{"type":"text","text":"and then?"}]},
				{"role":"assistant","content":[{"type":"tool_use","id":"toolu_3","name":"noop","input":{}}]},
				{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_3"}]}],
				"tools":[
					{"name":"get_weather","description":"Get weather","input_schema":{"type":"object","properties":{"city":{"type":"string"}}},"cache_control":{"type":"ephemeral"}},
					{"type":"custom","name":"noop","input_schema":{"type":"object"}},
					{"type":"web_search_20250305","name":"web_search","max_uses":3},
					{"type":"bash_20250124","name":"bash"}],
				"tool_choice":{"type":"any","disable_parallel_tool_use":true}}`,
			want: `{"max_tokens":50,"messages":[
				{"role":"user","content":"weather?"},
				{"role":"assistant","content":"Checking now.","tool_calls":[
					{"id":"toolu_1","type":"function","function":{"name":"get_weather","arguments":"{\"city\":\"北京\",\"n\":3}"}},
					{"id":"toolu_2","type":"function","function":{"name":"get_weather","arguments":"{}"}}]},
				{"role":"tool","tool_call_id":"toolu_1","content":"sunny"},
				{"role":"tool","tool_call_id":"toolu_2","content":"boom\ntrace"},
				{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}},{"type":"text","text":"and then?"}]},
				{"role":"assistant","content":null,"tool_calls":[{"id":"toolu_3","type":"function","function":{"name":"noop","arguments":"{}"}}]},
				{"role":"tool","tool_call_id":"toolu_3","content":""}],
				"tools":[
					{"type":"function","function":{"name":"get_weather","description":"Get weather","parameters":{"type":"object","properties":{"city":{"type":"string"}}}}},
					{"type":"function","function":{"name":"noop","parameters":{"type":"object"}}}],
				"tool_choice":"required","parallel_tool_calls":false}`,
		},
		{
			name: "tool_choice tool / none / auto",
			in: `{"max_tokens":5,"messages":[{"role":"user","content":"x"}],"tools":[{"name":"f","input_schema":{"type":"object"}}],
				"tool_choice":{"type":"tool","name":"f"}}`,
			want: `{"max_tokens":5,"messages":[{"role":"user","content":"x"}],"tools":[{"type":"function","function":{"name":"f","parameters":{"type":"object"}}}],
				"tool_choice":{"type":"function","function":{"name":"f"}}}`,
		},
		{
			name: "only server tools: tools and tool_choice vanish",
			in: `{"max_tokens":5,"messages":[{"role":"user","content":"x"}],"tools":[{"type":"web_search_20250305","name":"web_search"}],
				"tool_choice":{"type":"auto"}}`,
			want: `{"max_tokens":5,"messages":[{"role":"user","content":"x"}]}`,
		},
		{
			name: "params: stop_sequences, sampling, stream, metadata.user_id; thinking and unknown dropped",
			in: `{"model":"m","max_tokens":64,"messages":[{"role":"user","content":"x"}],"stop_sequences":["END","STOP"],"temperature":0.5,
				"top_p":0.8,"top_k":20,"stream":true,"metadata":{"user_id":"u-9"},"thinking":{"type":"enabled","budget_tokens":2048},
				"anthropic_beta":["x"],"service_tier":"auto"}`,
			want: `{"model":"m","max_tokens":64,"messages":[{"role":"user","content":"x"}],"stop":["END","STOP"],"temperature":0.5,
				"top_p":0.8,"top_k":20,"stream":true,"user":"u-9"}`,
		},
		{
			name: "assistant string content and empty assistant",
			in:   `{"max_tokens":5,"messages":[{"role":"user","content":"x"},{"role":"assistant","content":"y"},{"role":"user","content":"z"},{"role":"assistant","content":[]}]}`,
			want: `{"max_tokens":5,"messages":[{"role":"user","content":"x"},{"role":"assistant","content":"y"},{"role":"user","content":"z"},{"role":"assistant","content":""}]}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := obj(t, tc.in)
			snapshot := deepCopy(in)
			got, err := AnthropicToOpenAIRequest(in)
			if err != nil {
				t.Fatal(err)
			}
			jsonEq(t, tc.want, got)
			if !reflect.DeepEqual(in, snapshot) {
				t.Fatal("input body was mutated")
			}
		})
	}
}

func TestRequestErrors(t *testing.T) {
	for _, in := range []string{`{}`, `{"messages":"x"}`, `{"messages":null}`} {
		if _, err := OpenAIToAnthropicRequest(obj(t, in), 0); err == nil {
			t.Errorf("OpenAIToAnthropicRequest(%s): want error", in)
		} else {
			wantCoreErr(t, err, 400)
		}
		if _, err := AnthropicToOpenAIRequest(obj(t, in)); err == nil {
			t.Errorf("AnthropicToOpenAIRequest(%s): want error", in)
		} else {
			wantCoreErr(t, err, 400)
		}
	}
	_, err := OpenAIToAnthropicRequest(obj(t, `{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"file:///etc/passwd"}}]}]}`), 0)
	wantCoreErr(t, err, 400)
}

// Numbers may arrive as json.Number, float64 or int depending on who built the body.
func TestRequestNumberKinds(t *testing.T) {
	for _, v := range []any{float64(300), int(300), int64(300)} {
		body := map[string]any{"messages": []any{map[string]any{"role": "user", "content": "x"}}, "max_tokens": v, "temperature": float64(2)}
		got, err := OpenAIToAnthropicRequest(body, 0)
		if err != nil {
			t.Fatal(err)
		}
		jsonEq(t, `{"max_tokens":300,"temperature":1,"messages":[{"role":"user","content":"x"}]}`, got)
		got, err = AnthropicToOpenAIRequest(map[string]any{"messages": []any{map[string]any{"role": "user", "content": "x"}}, "max_tokens": v})
		if err != nil {
			t.Fatal(err)
		}
		jsonEq(t, `{"max_tokens":300,"messages":[{"role":"user","content":"x"}]}`, got)
	}
}

// A tool conversation must survive OpenAI -> Anthropic -> OpenAI unchanged in meaning.
func TestRequestToolRoundTrip(t *testing.T) {
	src := `{"model":"m","max_tokens":128,"messages":[
		{"role":"system","content":"sys"},
		{"role":"user","content":"q"},
		{"role":"assistant","content":"thinking aloud","tool_calls":[
			{"id":"call_a","type":"function","function":{"name":"search","arguments":"{\"q\":\"go\"}"}},
			{"id":"call_b","type":"function","function":{"name":"search","arguments":"{\"q\":\"rust\"}"}}]},
		{"role":"tool","tool_call_id":"call_a","content":"A"},
		{"role":"tool","tool_call_id":"call_b","content":"B"},
		{"role":"user","content":"continue"}],
		"tools":[{"type":"function","function":{"name":"search","description":"d","parameters":{"type":"object","properties":{"q":{"type":"string"}}}}}],
		"tool_choice":"auto","parallel_tool_calls":false,"stop":["X"],"temperature":0.4,"stream":true,"user":"u"}`
	an, err := OpenAIToAnthropicRequest(obj(t, src), 0)
	if err != nil {
		t.Fatal(err)
	}
	back, err := AnthropicToOpenAIRequest(an)
	if err != nil {
		t.Fatal(err)
	}
	jsonEq(t, src, back)
}
